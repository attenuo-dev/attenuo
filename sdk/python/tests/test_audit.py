"""Offline export verification (`attenuo.audit.verify_export`)."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path
from typing import Any

import pytest
import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from attenuo.audit import (
    EXPORT_FORMAT,
    GENESIS_HASH,
    PRUNE_TOOL,
    SHIPPED_ANCHOR_FORMAT,
    SHIPPED_FORMAT,
    AnchorCheckReport,
    CrossCheckReport,
    ExportError,
    ExportsReport,
    LinkProblem,
    ShippedAnchor,
    ShippedMismatch,
    _is_weak_ed25519_key,
    _key_id,
    cross_check,
    entry_hash,
    parse_shipped,
    parse_shipped_anchors,
    verify_export,
    verify_exports,
)

from .helpers import b64

KEY = Ed25519PrivateKey.generate()
# The server's kid of the key: a JWKS whose kid names another key is refused.
KID = _key_id(KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
JWKS = {
    "keys": [
        {
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": KID,
            "x": b64(KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)),
        }
    ]
}

# The same record and hash are asserted by the Rust test `entry_hash_golden_vector`.
GOLDEN_RECORD = {
    "agents": ["agent:planner"],
    "arguments_digest": "ab" * 32,
    "chain_depth": 1,
    "chain_digest": "cd" * 32,
    "chain_id": "l1",
    "decision": "allow",
    "id": "00000000-0000-4000-8000-000000000001",
    "kind": "decision",
    "leases": ["l1"],
    "originating_subject": "user:mudit",
    "reason": "policy_allow",
    "server": "github",
    "tool": "read_file",
    "at": "2026-10-23T12:00:00Z",
}
GOLDEN_HASH = "e8ababad86538918f6eee2d5edb7e6aa4bfa8f8f6ea032f2b5fde00dfe52d693"


def record(i: int, kind: str = "decision") -> dict[str, Any]:
    return {**GOLDEN_RECORD, "kind": kind, "reason": f"r{i}", "tool": f"t{i}"}


def sign(seq: int, head_hash: str, kid: str = KID, key: Ed25519PrivateKey = KEY) -> dict[str, Any]:
    at = "2026-10-23T12:00:00Z"
    payload = rfc8785.dumps([seq, head_hash, at, kid])
    ctx = b"attenuo-checkpoint-v1"
    sig = key.sign(struct.pack(">I", len(ctx)) + ctx + payload)
    return {"seq": seq, "head_hash": head_hash, "at": at, "kid": kid, "signature": b64(sig)}


def make_export(
    n: int = 6, *, start: int = 1, cps: tuple[int, ...] = (3, 6), end: int | None = None
) -> list[dict[str, Any]]:
    """Header, entries `start..start+n-1` (a window of a longer log if start > 1), checkpoints."""
    prev = GENESIS_HASH if start == 1 else "ee" * 32
    entries: list[dict[str, Any]] = []
    for seq in range(start, start + n):
        h = entry_hash(seq, prev, record(seq))
        entries.append(
            {"type": "entry", "seq": seq, "prev_hash": prev, "record": record(seq), "entry_hash": h}
        )
        prev = h
    last = start + n - 1
    header = {
        "type": "header",
        "format": EXPORT_FORMAT,
        "from": start,
        "to": end if end is not None else last,
        "exported_at": "2026-10-23T12:00:00Z",
    }
    by_seq = {e["seq"]: e["entry_hash"] for e in entries}
    cp_lines = [{"type": "checkpoint", **sign(s, by_seq[s])} for s in cps if s in by_seq]
    return [header, *entries, *cp_lines]


def lines(objs: list[dict[str, Any]]) -> list[str]:
    return [json.dumps(o) + "\n" for o in objs]


def verify(objs: list[dict[str, Any]], **kw: Any) -> Any:
    return verify_export(lines(objs), checkpoint_public_keys=JWKS, **kw)


def test_golden_entry_hash_matches_rust() -> None:
    assert entry_hash(7, "11" * 32, GOLDEN_RECORD) == GOLDEN_HASH


def test_a_clean_export_verifies_from_a_path_lines_bytes_and_the_json_form(tmp_path: Path) -> None:
    objs = make_export()
    r = verify(objs)
    assert r.ok and r.entries == 6 and r.first_bad_seq is None
    assert (r.first_seq, r.last_seq, r.from_genesis) == (1, 6, True)
    assert (r.checkpoints, r.last_signed_seq, r.unsigned_tail) == (2, 6, 0)
    path = tmp_path / "e.jsonl"
    path.write_text("".join(lines(objs)))
    assert verify_export(path, checkpoint_public_keys=JWKS).ok
    assert verify_export(str(path), checkpoint_public_keys=JWKS).ok
    with open(path, "rb") as f:
        assert verify_export(f, checkpoint_public_keys=JWKS).ok
    form = {
        "header": objs[0],
        "entries": [o for o in objs if o["type"] == "entry"],
        "checkpoints": [o for o in objs if o["type"] == "checkpoint"],
    }
    assert verify_export(json.dumps(form, indent=2).splitlines(), checkpoint_public_keys=JWKS).ok


def test_keys_may_be_a_kid_map_of_raw_or_base64url_keys() -> None:
    raw = KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    for keys in ({KID: raw}, {KID: b64(raw)}):
        assert verify_export(lines(make_export()), checkpoint_public_keys=keys).ok
    with pytest.raises(ExportError):
        verify_export(lines(make_export()), checkpoint_public_keys={KID: b"short"})


@pytest.mark.parametrize("seq", [1, 2, 4, 6])
def test_one_changed_byte_in_an_entry_is_reported_at_its_seq(seq: int) -> None:
    objs = make_export()
    objs[seq]["record"]["chain_digest"] = "ce" + "cd" * 31
    r = verify(objs)
    assert not r.ok and r.first_bad_seq == seq
    assert r.entries == seq


def test_a_changed_kind_or_chain_id_breaks_the_hash() -> None:
    for field, value in (("kind", "admin"), ("chain_id", "other")):
        objs = make_export()
        objs[3]["record"][field] = value
        assert verify(objs).first_bad_seq == 3


def test_a_broken_link_a_gap_and_a_reorder_are_found() -> None:
    objs = make_export()
    objs[3]["prev_hash"] = "00" * 32
    assert verify(objs).first_bad_seq == 3
    objs = make_export()
    del objs[3]  # entry 3 removed; entry 4 now follows 2
    r = verify(objs)
    assert not r.ok and r.first_bad_seq == 4
    objs = make_export()
    objs[2], objs[3] = objs[3], objs[2]
    assert verify(objs).first_bad_seq == 3


def test_checkpoint_signatures_and_head_hashes_are_checked() -> None:
    objs = make_export()
    cp = objs[-1]
    cp["signature"] = b64(b"x" * 64)
    r = verify(objs)
    assert not r.ok and [b.seq for b in r.bad_checkpoints] == [6]
    assert r.bad_checkpoints[0].reason == "signature does not verify"
    assert r.last_signed_seq == 3 and r.unsigned_tail == 3 and r.unsigned_tail_rejected

    objs = make_export()
    objs[-1] = {"type": "checkpoint", **sign(6, "ff" * 32)}  # validly signed, wrong head
    r = verify(objs)
    assert [b.reason for b in r.bad_checkpoints] == ["head hash differs from the log at that seq"]

    other = Ed25519PrivateKey.generate()
    objs = make_export()
    objs[-1] = {"type": "checkpoint", **sign(6, objs[6]["entry_hash"], key=other)}
    assert not verify(objs).ok
    objs = make_export()
    objs[-1] = {"type": "checkpoint", **sign(6, objs[6]["entry_hash"], kid="nope")}
    assert "unknown signing key `nope`" in verify(objs).bad_checkpoints[0].reason


def test_a_checkpoint_outside_the_entries_is_signature_checked_only() -> None:
    objs = make_export(cps=(3, 6))
    objs.append({"type": "checkpoint", **sign(50, "aa" * 32)})
    assert verify(objs).ok
    objs.append({"type": "checkpoint", **{**sign(51, "aa" * 32), "head_hash": "bb" * 32}})
    r = verify(objs)
    assert not r.ok and [b.seq for b in r.bad_checkpoints] == [51]


def test_a_checkpoint_past_the_last_entry_is_not_matched_but_the_header_catches_the_cut() -> None:
    # Like the Rust check: a checkpoint beyond the entries is only signature-checked, and the
    # missing entry shows as a truncated range.
    objs = make_export(n=6, cps=(3, 6))
    cut = [o for o in objs if o.get("seq") != 6 or o["type"] == "checkpoint"]
    r = verify(cut)
    assert not r.ok and r.truncated and not r.bad_checkpoints and r.last_seq == 5


def test_an_export_with_no_entry_fails_unless_it_is_accepted() -> None:
    # A new log (1..0) and a range past the head.
    for start in (1, 9):
        empty = make_export(n=0, start=start, cps=())
        assert (len(empty), empty[0]["to"]) == (1, start - 1)
        r = verify(empty)
        assert not r.ok and r.empty_rejected and not r.truncated, r
        assert (r.entries, r.first_bad_seq) == (0, None)
        r = verify(empty, allow_empty=True)
        assert r.ok and not r.empty_rejected, r
        # In a list each file is held to it.
        files = verify_exports([lines(empty)], checkpoint_public_keys=JWKS)
        assert not files.ok and files.files[0].empty_rejected
        files = verify_exports(
            [lines(empty), lines(make_export())], checkpoint_public_keys=JWKS, allow_empty=True
        )
        assert not files.ok and not files.files[0].empty_rejected
        assert verify_exports([lines(empty)], checkpoint_public_keys=JWKS, allow_empty=True).ok
    # A header that names entries the file does not hold: cut short, whatever is accepted.
    cut = [o for o in make_export() if o["type"] == "header"]
    for accept in (False, True):
        r = verify(cut, allow_empty=accept)
        assert not r.ok and r.truncated and not r.empty_rejected, r
    # A file with entries does not change.
    assert verify(make_export()) == verify(make_export(), allow_empty=True)


def test_unsigned_tail_is_rejected_unless_allowed() -> None:
    objs = make_export(n=6, cps=(3,))
    r = verify(objs)
    assert not r.ok and r.unsigned_tail == 3 and r.unsigned_tail_rejected
    r = verify(objs, allow_unsigned_tail=True)
    assert r.ok and r.unsigned_tail == 3 and not r.unsigned_tail_rejected
    # No checkpoint at all: every entry is the tail.
    r = verify(make_export(n=4, cps=()), allow_unsigned_tail=True)
    assert r.ok and r.unsigned_tail == 4 and r.last_signed_seq is None
    assert not verify(make_export(n=4, cps=())).ok


def test_the_declared_range_is_enforced() -> None:
    objs = make_export()
    objs[0]["to"] = 8  # claims more than the file holds
    r = verify(objs)
    assert not r.ok and r.truncated
    objs = make_export()
    objs[0]["from"] = 2  # file starts before the declared range
    r = verify(objs)
    assert not r.ok and r.truncated and r.outside_range == 1
    objs = make_export()
    objs[0]["to"] = 4
    r = verify(objs)
    assert not r.ok and r.outside_range == 2 and not r.truncated
    # An empty file for a non-empty range is truncated; for an empty range it is not.
    assert verify([{**make_export()[0], "from": 1, "to": 3}]).truncated
    assert not verify([{**make_export()[0], "from": 5, "to": 4}]).truncated


def test_a_window_of_the_log_verifies_without_genesis() -> None:
    objs = make_export(n=4, start=10, cps=(12,))
    r = verify(objs, allow_unsigned_tail=True)
    assert r.ok and not r.from_genesis and r.first_seq == 10
    objs[2]["record"]["reason"] = "x"
    assert verify(objs, allow_unsigned_tail=True).first_bad_seq == 11


def test_seq_u64_max_is_a_bad_entry_not_an_overflow() -> None:
    top = 2**64 - 1
    h = entry_hash(top, "aa" * 32, record(0))
    objs: list[dict[str, Any]] = [
        {"type": "header", "format": EXPORT_FORMAT, "from": top, "to": top, "exported_at": "x"},
        {"type": "entry", "seq": top, "prev_hash": "aa" * 32, "record": record(0), "entry_hash": h},
    ]
    r = verify(objs, allow_unsigned_tail=True)
    assert not r.ok and r.first_bad_seq == top


@pytest.mark.parametrize(
    ("mutate", "match"),
    [
        (lambda o: o.pop(0), "no header"),
        (lambda o: o[0].update(format="attenuo-audit-export-v1"), "v1"),
        (lambda o: o[0].update(format="nope"), "unsupported"),
        (lambda o: o[0].update(filter={"kind": "admin"}), "filtered"),
        (lambda o: o[0].update(filter={"tool": "token.exchange"}), "filtered"),
        (lambda o: o[0].update(filter={"decision": "deny"}), "filtered"),
        (lambda o: o[0].update(filter={"tool": "token.exchange", "decision": "deny"}), "filtered"),
        (lambda o: o.insert(1, dict(o[0])), "second header"),
        (lambda o: o.append({"type": "mystery"}), "unknown line type"),
        (lambda o: o[0].update(**{"from": -1}), "non-negative"),
        (lambda o: o[1].update(seq="1"), "non-negative"),
    ],
)
def test_input_that_is_not_an_export_raises(mutate: Any, match: str) -> None:
    objs = make_export()
    mutate(objs)
    with pytest.raises(ExportError, match=match):
        verify(objs)


def test_garbage_lines_duplicates_and_constants_raise() -> None:
    good = lines(make_export())
    bads = ("not json\n", "[1]\n", '{"type":"entry","type":"entry"}\n', '{"from":NaN}\n')
    for bad in bads:
        with pytest.raises(ExportError):
            verify_export([good[0], bad, *good[1:]], checkpoint_public_keys=JWKS)
    with pytest.raises(ExportError, match="cannot read"):
        verify_export("/nonexistent/export.jsonl", checkpoint_public_keys=JWKS)


@pytest.mark.parametrize("deep", [128, 5_000, 200_000])
def test_a_value_nested_too_deep_raises(deep: int) -> None:
    """The bound is that of the Rust and TypeScript readers, and no depth raises
    ``RecursionError``."""

    def nested(n: int) -> str:
        return "[" * n + "]" * n

    good = lines(make_export())
    entry = '{"note":%s,' + good[1][1:]
    assert verify_export([good[0], entry % nested(126), *good[2:]], checkpoint_public_keys=JWKS).ok
    for n in (127, deep):
        bad = [good[0], entry % nested(n), *good[2:]]
        with pytest.raises(ExportError, match="line 2: nested too deeply"):
            verify_export(bad, checkpoint_public_keys=JWKS)
        # As one JSON document, and as lines whose first one is the deep one.
        for start in ('{"header":', '{"type":"header","note":'):
            with pytest.raises(ExportError, match="nested too deeply"):
                verify_export([start + nested(n) + "}"], checkpoint_public_keys=JWKS)
        with pytest.raises(ExportError, match="shipped checkpoints, line 1: nested too deeply"):
            parse_shipped(['{"checkpoint":' + nested(n) + "}"])
        with pytest.raises(ExportError, match="shipped anchors, line 1: nested too deeply"):
            parse_shipped_anchors(['{"anchor":' + nested(n) + "}"])
    # Brackets in a text are no levels, after an escaped quote either.
    assert verify_export(
        [good[0], entry % json.dumps('"\\' + "[" * 200), *good[2:]], checkpoint_public_keys=JWKS
    ).ok


def test_blank_lines_and_crlf_are_tolerated() -> None:
    crlf = [ln.replace("\n", "\r\n") for ln in lines(make_export())]
    assert verify_export([*crlf[:2], "\r\n", *crlf[2:]], checkpoint_public_keys=JWKS).ok


# ---- cross-check against shipped checkpoints (SR-21) -------------------------------------------


def checkpoints_of(objs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{k: v for k, v in o.items() if k != "type"} for o in objs if o["type"] == "checkpoint"]


def envelope(cp: dict[str, Any]) -> dict[str, Any]:
    """What the file sink writes for ``cp``."""
    return {
        "checkpoint": cp,
        "checkpoint_sha256": hashlib.sha256(rfc8785.dumps(cp)).hexdigest(),
        "format": SHIPPED_FORMAT,
        "kid": cp["kid"],
        "public_url": None,
        "signature": cp["signature"],
    }


def shipped_lines(cps: list[dict[str, Any]]) -> list[str]:
    return [rfc8785.dumps(envelope(c)).decode() + "\n" for c in cps]


def cross(
    objs: list[dict[str, Any]], shipped: list[str] | None = None, **kw: Any
) -> CrossCheckReport:
    if shipped is None:
        shipped = shipped_lines(checkpoints_of(make_export(**kw)))
    return cross_check(lines(objs), shipped, checkpoint_public_keys=JWKS)


def rewritten(start_at: int) -> list[dict[str, Any]]:
    """The attacker's export: records from ``start_at`` changed, hashes recomputed, checkpoints
    signed again with the (stolen) key."""
    objs = make_export()
    entries = [o for o in objs if o["type"] == "entry"]
    prev = GENESIS_HASH
    for e in entries:
        if e["seq"] >= start_at:
            e["record"] = {**e["record"], "reason": "rewritten"}
        e["prev_hash"] = prev
        e["entry_hash"] = prev = entry_hash(e["seq"], prev, e["record"])
    by_seq = {e["seq"]: e["entry_hash"] for e in entries}
    for o in objs:
        if o["type"] == "checkpoint" and o["head_hash"] != by_seq[o["seq"]]:
            o.update(head_hash=by_seq[o["seq"]], at="2026-10-24T00:00:00Z")
            o["signature"] = sign_at(o)
    return objs


def sign_at(cp: dict[str, Any]) -> str:
    payload = rfc8785.dumps([cp["seq"], cp["head_hash"], cp["at"], cp["kid"]])
    ctx = b"attenuo-checkpoint-v1"
    return b64(KEY.sign(struct.pack(">I", len(ctx)) + ctx + payload))


def test_a_genuine_export_matches_its_shipped_checkpoints(tmp_path: Path) -> None:
    objs = make_export()
    r = cross(objs)
    assert r.ok and r.mismatches == ()
    assert (r.shipped, r.in_range, r.matched, r.beyond_range) == (2, 2, 2, 0)
    assert r.last_shipped_seq == 6
    # A retried delivery (the same line twice) is not a conflict.
    twice = shipped_lines(checkpoints_of(objs)) * 2
    assert cross(objs, twice).ok
    # Paths and bare checkpoint lines (an export's own `checkpoint` lines) work too.
    sink = tmp_path / "shipped.jsonl"
    sink.write_text("".join(shipped_lines(checkpoints_of(objs))))
    assert (
        cross_check(lines(objs), sink, checkpoint_public_keys=JWKS).ok
        and cross_check(lines(objs), str(sink), checkpoint_public_keys=JWKS).ok
    )
    bare = [json.dumps(o) + "\n" for o in objs if o["type"] == "checkpoint"] + ["\n"]
    assert cross(objs, bare).ok


def test_a_rewritten_and_re_signed_log_is_caught_by_the_shipped_copies() -> None:
    attacker = rewritten(2)
    assert verify(attacker).ok  # alone it verifies: the attacker had the key
    r = cross(attacker)
    assert not r.ok
    assert [m.seq for m in r.mismatches] == [3, 6]
    for m in r.mismatches:
        assert "RE-SIGNED after shipping" in m.reason
        assert "head_hash" in m.reason and "history rewritten" in m.reason
    assert r.mismatches[0].line == 1 and r.mismatches[1].line == 2
    # Only what changed after the first checkpoint: the early one still matches.
    r = cross(rewritten(5))
    assert [m.seq for m in r.mismatches] == [6]
    assert r.matched == 1


def test_deleted_duplicate_and_forged_shipped_checkpoints_are_reported() -> None:
    objs = make_export(cps=(2, 4, 6))
    shipped = shipped_lines(checkpoints_of(objs))
    # A checkpoint deleted from the export.
    gone = [o for o in objs if not (o["type"] == "checkpoint" and o["seq"] == 4)]
    r = cross(gone, shipped)
    assert [(m.seq, m.line) for m in r.mismatches] == [(4, 2)]
    assert "deleted after shipping" in r.mismatches[0].reason
    # Two different shipped copies for one seq: the second is reported at its line.
    other = shipped_lines([sign(4, "ab" * 32)])
    r = cross(objs, [*shipped, *other])
    assert [(m.seq, m.line) for m in r.mismatches] == [(4, 4)]
    assert "two different checkpoints for this seq (lines 2 and 4)" in r.mismatches[0].reason
    # A shipped copy that does not verify (a forged one, signed by another key).
    forged = sign(4, objs[4]["entry_hash"], key=Ed25519PrivateKey.generate())
    r = cross(objs, [shipped[0], *shipped_lines([forged]), shipped[2]])
    assert [m.seq for m in r.mismatches] == [4]
    assert "shipped checkpoint does not verify: signature does not verify" in r.mismatches[0].reason
    unknown = sign(4, objs[4]["entry_hash"], kid="other")
    r = cross(objs, shipped_lines([unknown]))
    assert "unknown signing key `other`" in r.mismatches[0].reason


def test_an_envelope_that_disagrees_with_its_checkpoint_is_reported() -> None:
    objs = make_export()
    cps = checkpoints_of(objs)
    env = envelope(cps[0])
    env["checkpoint_sha256"] = "00" * 32
    r = cross(objs, [json.dumps(env) + "\n"])
    assert r.mismatches[0].seq == 3
    assert "checkpoint_sha256" in r.mismatches[0].reason
    env = envelope(cps[0])
    env["kid"] = "other"
    assert (
        "differs from the checkpoint's own" in cross(objs, [json.dumps(env)]).mismatches[0].reason
    )
    env = {**envelope(cps[0]), "format": "v0"}
    assert "unsupported format `v0`" in cross(objs, [json.dumps(env)]).mismatches[0].reason


ANCHOR_LINE = (
    '{"anchor":{"archive_sha256":null,"at":"2026-10-24T00:00:00Z","kid":"k",'
    '"previous_through_seq":null,"prune_entry_hash":"' + "ab" * 32 + '","prune_seq":7,'
    '"signature":"s","through_hash":"' + "cd" * 32 + '","through_seq":3},'
    '"anchor_sha256":"' + "ef" * 32 + '","format":"attenuo-shipped-anchor-v1","kid":"k",'
    '"public_url":null,"signature":"s"}\n'
)


def test_a_prune_anchor_line_in_the_shipped_file_is_checked_as_an_anchor() -> None:
    objs = make_export()
    shipped = shipped_lines(checkpoints_of(objs))
    with_anchor = [shipped[0], ANCHOR_LINE, shipped[1]]
    parsed = parse_shipped(with_anchor)
    # The anchor is not a checkpoint; the lines after it keep their own numbers.
    assert [p.line for p in parsed] == [1, 3]
    r = cross(objs, with_anchor)
    assert r.mismatches == () and r.shipped == 2 and r.matched == 2
    # The anchor itself is checked: this one is not signed by a key of the JWKS.
    assert not r.ok and not r.anchors.ok and r.anchors.shipped == 1
    assert r.anchors.mismatches == (
        ShippedMismatch(
            3, 2, "shipped envelope is inconsistent: `anchor_sha256` does not match the anchor"
        ),
    )


def test_shipped_checkpoints_past_the_export_are_counted_not_checked() -> None:
    objs = make_export()
    log = make_export(n=9, cps=(3, 6, 9))
    r = cross(objs, shipped_lines(checkpoints_of(log)))
    assert r.ok
    assert (r.in_range, r.matched, r.beyond_range, r.last_shipped_seq) == (2, 2, 1, 9)
    # Checkpoints before a windowed export's range are not checked either (seq 3 here; the
    # window's own hashes differ from the full log's, so seq 6 is reported).
    window = make_export(n=3, start=4, cps=(6,))
    r = cross(window, shipped_lines(checkpoints_of(make_export())))
    assert (r.in_range, [m.seq for m in r.mismatches]) == (1, [6])


def test_the_genesis_checkpoint_matches_and_an_empty_shipped_file_is_ok() -> None:
    objs = make_export(cps=(0, 3, 6))
    objs.append({"type": "checkpoint", **sign(0, GENESIS_HASH)})
    assert cross(objs, shipped_lines([sign(0, GENESIS_HASH)])).matched == 1
    r = cross(objs, [])
    assert r.ok and r.shipped == 0 and r.last_shipped_seq is None


@pytest.mark.parametrize(
    ("text", "match"),
    [
        ("not json\n", "shipped checkpoints, line 1"),
        ("[1]\n", "not a JSON object"),
        ('{"type":"entry","seq":1}\n', "not a checkpoint line"),
        ('{"seq":1}\n', "head_hash"),
        (
            '{"checkpoint":1,"format":"x","kid":"k","signature":"s","checkpoint_sha256":"h"}\n',
            "object",
        ),
    ],
)
def test_a_shipped_file_that_is_not_checkpoints_raises(text: str, match: str) -> None:
    with pytest.raises(ExportError, match=match):
        parse_shipped([text])
    with pytest.raises(ExportError, match=match):
        cross(make_export(), [text])


def test_cross_check_refuses_what_verify_export_refuses() -> None:
    objs = make_export()
    with pytest.raises(ExportError, match="no header"):
        cross(objs[1:], [])
    with pytest.raises(ExportError, match="32 bytes"):
        cross_check(lines(objs), [], checkpoint_public_keys={KID: "AAAA"})


# ---- a pruned log: the header anchor and several files ------------------------------------

ANCHOR_CONTEXT = b"attenuo-audit-anchor-v1"


def _opt(v: int | None) -> bytes:
    return b"null" if v is None else b"%d" % v


def sign_anchor(a: dict[str, Any], key: Ed25519PrivateKey = KEY) -> str:
    payload = b"[%d,%s,%d,%s,%s,%s,%s,%s]" % (
        a["through_seq"],
        rfc8785.dumps(a["through_hash"]),
        a["prune_seq"],
        rfc8785.dumps(a["prune_entry_hash"]),
        _opt(a["previous_through_seq"]),
        rfc8785.dumps(a["archive_sha256"]),
        rfc8785.dumps(a["at"]),
        rfc8785.dumps(a["kid"]),
    )
    ctx = ANCHOR_CONTEXT
    return b64(key.sign(struct.pack(">I", len(ctx)) + ctx + payload))


def prune_record(through_seq: int, through_hash: str, digest: str | None) -> dict[str, Any]:
    args: dict[str, Any] = {
        "through_seq": through_seq,
        "through_hash": through_hash,
        "previous_through_seq": None,
        "archive_sha256": digest,
    }
    return {
        **GOLDEN_RECORD,
        "kind": "admin",
        "server": "attenuo",
        "tool": PRUNE_TOOL,
        "decision": "allow",
        "reason": "admin_action",
        "arguments_digest": hashlib.sha256(rfc8785.dumps(args)).hexdigest(),
    }


def pruned_log(
    digest: str | None = "ab" * 32,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """A log of 13 entries pruned through 10 by the record at 11: the archive (1..=10, ending
    at a checkpoint), the retained export (11..=13, its header carrying the anchor), and the
    anchor."""
    entries: list[dict[str, Any]] = []
    prev = GENESIS_HASH
    for seq in range(1, 14):
        rec = record(seq) if seq != 11 else prune_record(10, entries[9]["entry_hash"], digest)
        h = entry_hash(seq, prev, rec)
        entries.append(
            {"type": "entry", "seq": seq, "prev_hash": prev, "record": rec, "entry_hash": h}
        )
        prev = h
    by_seq = {e["seq"]: e["entry_hash"] for e in entries}
    anchor: dict[str, Any] = {
        "through_seq": 10,
        "through_hash": by_seq[10],
        "prune_seq": 11,
        "prune_entry_hash": by_seq[11],
        "previous_through_seq": None,
        "archive_sha256": digest,
        "at": "2026-10-24T00:00:00Z",
        "kid": KID,
    }
    anchor["signature"] = sign_anchor(anchor)

    def header(lo: int, hi: int, **extra: Any) -> dict[str, Any]:
        return {
            "type": "header",
            "format": EXPORT_FORMAT,
            "from": lo,
            "to": hi,
            "exported_at": "2026-10-24T00:00:00Z",
            **extra,
        }

    def cps(*seqs: int) -> list[dict[str, Any]]:
        return [{"type": "checkpoint", **sign(s, by_seq[s])} for s in seqs]

    archive = [header(1, 10), *entries[:10], *cps(5, 10)]
    retained = [header(11, 13, anchor=anchor), *entries[10:], *cps(11, 13)]
    return archive, retained, anchor


def with_anchor(objs: list[dict[str, Any]], **changes: Any) -> list[dict[str, Any]]:
    """`objs` with the header's anchor changed (and signed again unless `signature` is given)."""
    out: list[dict[str, Any]] = json.loads(json.dumps(objs))
    a = out[0]["anchor"]
    a.update({k: v for k, v in changes.items() if k != "signature"})
    a["signature"] = changes.get("signature", sign_anchor(a))
    return out


def test_an_export_after_a_prune_starts_from_its_signed_anchor() -> None:
    archive, retained, _ = pruned_log()
    r = verify(retained)
    assert r.ok, r
    assert (r.from_anchor, r.from_genesis, r.pruned_through, r.anchors) == (True, False, 10, 1)
    assert r.bad_anchors == ()
    # Without an archive digest too.
    assert verify(pruned_log(None)[1]).ok
    # The archive is an ordinary export from genesis.
    a = verify(archive)
    assert a.ok and a.from_genesis and not a.from_anchor and a.anchors == 0


def test_without_its_anchor_the_retained_export_is_a_window() -> None:
    _, retained, _ = pruned_log()
    bare = json.loads(json.dumps(retained))
    del bare[0]["anchor"]
    r = verify(bare)
    assert r.ok and not r.from_anchor and r.pruned_through is None and r.anchors == 0


def test_a_header_anchor_that_does_not_verify_or_fit_is_reported() -> None:
    _, retained, _ = pruned_log()
    other = Ed25519PrivateKey.generate()
    forged = with_anchor(retained)
    forged[0]["anchor"]["signature"] = sign_anchor(forged[0]["anchor"], other)
    cases = [
        (forged, "signature does not verify"),
        (with_anchor(retained, kid="k9"), "unknown signing key `k9`"),
        (with_anchor(retained, through_seq=9), "the header's anchor is through seq 9"),
        (
            with_anchor(retained, prune_entry_hash="00" * 32),
            "does not hash to prune_entry_hash",
        ),
        (
            with_anchor(retained, archive_sha256="cd" * 32),
            "arguments digest does not match",
        ),
    ]
    for objs, reason in cases:
        r = verify(objs)
        assert not r.ok and not r.from_anchor, (reason, r)
        assert len(r.bad_anchors) == 1 and reason in r.bad_anchors[0].reason, (reason, r)


def test_an_anchor_for_another_hash_is_bad_and_the_file_is_a_window() -> None:
    _, retained, _ = pruned_log()
    # Signed again, so the signature verifies; the prune record in the file names the real
    # hash, so the anchor fails there and the walk falls back to a window, as in Rust.
    r = verify(with_anchor(retained, through_hash="00" * 32))
    assert not r.ok and not r.from_anchor and r.pruned_through is None
    assert r.first_bad_seq is None
    assert "arguments digest does not match" in r.bad_anchors[0].reason


def test_a_malformed_header_anchor_raises() -> None:
    _, retained, _ = pruned_log()
    bad = json.loads(json.dumps(retained))
    bad[0]["anchor"]["through_seq"] = "10"
    with pytest.raises(ExportError, match="through_seq"):
        verify(bad)
    bad[0]["anchor"] = "anchor"
    with pytest.raises(ExportError, match="anchor"):
        verify(bad)


def test_archives_and_the_retained_export_verify_as_one_log(tmp_path: Path) -> None:
    archive, retained, _ = pruned_log()
    a, b = tmp_path / "archive.jsonl", tmp_path / "retained.jsonl"
    a.write_text("".join(lines(archive)))
    b.write_text("".join(lines(retained)))
    r = verify_exports([a, b], checkpoint_public_keys=JWKS)
    assert isinstance(r, ExportsReport)
    assert r.ok and r.links == () and r.files[1].from_anchor, r

    # Out of order.
    r = verify_exports([b, a], checkpoint_public_keys=JWKS)
    assert not r.ok
    assert r.links[0] == LinkProblem(
        0,
        1,
        "the seqs are not contiguous: the earlier file ends at seq 13, "
        "the later one starts at seq 1",
    )
    # An archive that does not end at a checkpoint.
    short = [o for o in archive if not (o["type"] == "checkpoint" and o["seq"] == 10)]
    r = verify_exports([lines(short), lines(retained)], checkpoint_public_keys=JWKS)
    assert any("does not end at a checkpoint" in p.reason for p in r.links), r
    # One changed byte in either file is reported at its seq in that file.
    for which, seq in ((0, 4), (1, 12)):
        files = [json.loads(json.dumps(archive)), json.loads(json.dumps(retained))]
        e = next(o for o in files[which] if o.get("seq") == seq and o["type"] == "entry")
        e["record"]["reason"] = e["record"]["reason"] + "x"
        r = verify_exports([lines(f) for f in files], checkpoint_public_keys=JWKS)
        assert not r.ok and r.files[which].first_bad_seq == seq, r
    # The unsigned tail is accepted only in the last file.
    open_tail = [*retained[:-1]]
    r = verify_exports(
        [lines(archive), lines(open_tail)], checkpoint_public_keys=JWKS, allow_unsigned_tail=True
    )
    assert r.ok, r
    r = verify_exports(
        [lines(open_tail), lines(archive)], checkpoint_public_keys=JWKS, allow_unsigned_tail=True
    )
    assert not r.files[0].ok and r.files[0].unsigned_tail_rejected


def test_a_header_anchor_that_does_not_name_the_earlier_file_end_is_a_link_problem() -> None:
    archive, retained, _ = pruned_log()
    # A window export starting at 11 with an anchor for another boundary would fail on its
    # own; here the archive is cut at 9 so its end is not the anchor's boundary.
    cut = [o for o in archive if not (o["type"] in ("entry", "checkpoint") and o["seq"] == 10)]
    cut[0] = {**cut[0], "to": 9}
    r = verify_exports([lines(cut), lines(retained)], checkpoint_public_keys=JWKS)
    reasons = [p.reason for p in r.links]
    assert any(
        "header anchor is through seq 10, not the earlier file's end at seq 9" in x for x in reasons
    ), reasons


GOLDEN = Path(__file__).resolve().parents[3] / "testdata" / "audit-retention"


@pytest.mark.skipif(not GOLDEN.is_dir(), reason="the repository's testdata is not here")
def test_the_golden_files_written_by_the_rust_code_verify() -> None:
    # Written by `cargo test -p attenuo-audit --test retention write_golden_files -- --ignored`
    # with a fixed key: the anchors here are signed by the server code, not by this test.
    jwks = json.loads((GOLDEN / "jwks.json").read_text())
    names = ["archive-1.jsonl", "archive-2.jsonl", "retained.jsonl"]
    r = verify_exports([GOLDEN / n for n in names], checkpoint_public_keys=jwks)
    assert r.ok and r.links == (), r
    assert r.from_genesis and not r.from_anchor and r.pruned_through is None
    assert [f.pruned_through for f in r.files] == [None, 5, 10]
    assert not r.files[0].from_anchor and r.files[1].from_anchor and r.files[2].from_anchor
    # Each anchor signs the digest of the archive that holds the entries it pruned.
    for archive, later in (
        ("archive-1.jsonl", "archive-2.jsonl"),
        ("archive-2.jsonl", "retained.jsonl"),
    ):
        header = json.loads((GOLDEN / later).read_text().splitlines()[0])
        digest = hashlib.sha256((GOLDEN / archive).read_bytes()).hexdigest()
        assert header["anchor"]["archive_sha256"] == digest
    # The retained file alone starts at its anchor.
    r = verify_exports([GOLDEN / "retained.jsonl"], checkpoint_public_keys=jwks)
    assert r.ok and r.from_anchor and r.pruned_through == 10 and not r.from_genesis
    # The checkpoints shipped off the host agree with each file.
    for n in names:
        c = cross_check(GOLDEN / n, GOLDEN / "shipped.jsonl", checkpoint_public_keys=jwks)
        assert isinstance(c, CrossCheckReport) and c.ok, (n, c)
    # One changed byte of a signed anchor is caught.
    text = (GOLDEN / "retained.jsonl").read_text().splitlines(keepends=True)
    header = json.loads(text[0])
    header["anchor"]["through_hash"] = "0" * 64
    bad = [json.dumps(header) + "\n", *text[1:]]
    r = verify_exports([GOLDEN / "archive-2.jsonl", bad], checkpoint_public_keys=jwks)
    assert not r.ok and r.files[1].bad_anchors, r


def test_verify_exports_needs_a_list_of_files() -> None:
    with pytest.raises(ExportError, match="at least one file"):
        verify_exports([], checkpoint_public_keys=JWKS)
    for one in ("archive.jsonl", b"archive.jsonl", Path("archive.jsonl")):
        with pytest.raises(ExportError, match="not one path"):
            verify_exports(one, checkpoint_public_keys=JWKS)  # type: ignore[arg-type]


# ---- the shipped prune anchors, against the golden files the Rust code writes --------------


def golden(name: str) -> Path:
    return GOLDEN / name


def golden_jwks() -> dict[str, Any]:
    keys: dict[str, Any] = json.loads(golden("jwks.json").read_text())
    return keys


def golden_cross(
    export: str | list[str], shipped: str | list[str], *, expect_head: bool = False
) -> CrossCheckReport:
    e = golden(export) if isinstance(export, str) else export
    s = golden(shipped) if isinstance(shipped, str) else shipped
    return cross_check(e, s, checkpoint_public_keys=golden_jwks(), expect_head=expect_head)


def golden_checks() -> list[dict[str, Any]]:
    if not GOLDEN.is_dir():
        return []
    checks: list[dict[str, Any]] = json.loads(golden("cross-checks.json").read_text())["checks"]
    return checks


def mismatch_json(ms: tuple[ShippedMismatch, ...]) -> list[dict[str, Any]]:
    return [{"seq": m.seq, "line": m.line, "reason": m.reason} for m in ms]


needs_golden = pytest.mark.skipif(
    not GOLDEN.is_dir(), reason="the repository's testdata is not here"
)


@needs_golden
@pytest.mark.parametrize(
    "check",
    golden_checks(),
    ids=lambda c: f"{c['export']}+{c['shipped']}{'+head' * c['expect_head']}",
)
def test_the_golden_cross_checks_give_the_rust_verdicts(check: dict[str, Any]) -> None:
    # `cross-checks.json` is what the Rust `cross_check_with` and `cross_check_anchors_with`
    # answer for each pair, written with the other golden files.
    r = golden_cross(check["export"], check["shipped"], expect_head=check["expect_head"])
    cps, anchors = check["checkpoints"], check["anchors"]
    assert {
        "shipped": r.shipped,
        "in_range": r.in_range,
        "matched": r.matched,
        "beyond_range": r.beyond_range,
        "below_range": r.below_range,
        "last_shipped_seq": r.last_shipped_seq,
        "mismatches": mismatch_json(r.mismatches),
        "ok": not r.mismatches,
    } == cps
    assert {
        "shipped": r.anchors.shipped,
        "checked": r.anchors.checked,
        "matched": r.anchors.matched,
        "beyond_range": r.anchors.beyond_range,
        "mismatches": mismatch_json(r.anchors.mismatches),
        "ok": r.anchors.ok,
    } == anchors
    assert r.ok == (cps["ok"] and anchors["ok"])


@needs_golden
def test_the_golden_archives_and_retained_export_account_for_both_shipped_anchors() -> None:
    for n, counts in (
        ("archive-1.jsonl", (0, 0, 2)),
        ("archive-2.jsonl", (1, 1, 1)),
        ("retained.jsonl", (2, 2, 0)),
    ):
        r = golden_cross(n, "shipped.jsonl")
        assert r.ok and isinstance(r.anchors, AnchorCheckReport), (n, r)
        assert (r.anchors.checked, r.anchors.matched, r.anchors.beyond_range) == counts
    # The shipped checkpoint at the retained file's anchor boundary is checked against it.
    assert golden_cross("retained.jsonl", "shipped.jsonl").below_range == 1


@needs_golden
def test_an_export_that_is_to_run_to_the_head_fails_when_newer_items_were_shipped() -> None:
    assert len(golden_checks()) == 34
    assert golden_cross("archive-1.jsonl", "shipped.jsonl").ok
    r = golden_cross("archive-1.jsonl", "shipped.jsonl", expect_head=True)
    assert not r.ok
    assert [m.seq for m in r.mismatches] == [10, 12, 13, 14]
    assert [m.seq for m in r.anchors.mismatches] == [5, 10]
    assert golden_cross("retained.jsonl", "shipped.jsonl", expect_head=True).ok
    # With nothing shipped, nothing shows the head.
    assert golden_cross("archive-1.jsonl", []).ok
    [m] = golden_cross("archive-1.jsonl", [], expect_head=True).mismatches
    assert (m.seq, m.line) == (5, 0) and "holds no checkpoint" in m.reason


@needs_golden
def test_a_rewound_log_verifies_but_the_shipped_anchor_says_it_was_rewound() -> None:
    jwks = golden_jwks()
    assert verify_export(golden("rewound.jsonl"), checkpoint_public_keys=jwks).ok
    r = golden_cross("rewound.jsonl", "shipped.jsonl")
    assert not r.ok and r.mismatches == ()
    [m] = r.anchors.mismatches
    assert (m.seq, m.line) == (10, 6)
    assert m.reason.startswith("REWOUND: the shipped anchor says the log was pruned through seq 10")


@needs_golden
def test_an_export_holding_the_boundary_of_a_later_shipped_prune_is_reported() -> None:
    assert verify_export(golden("stale.jsonl"), checkpoint_public_keys=golden_jwks()).ok
    [m] = golden_cross("stale.jsonl", "shipped.jsonl").anchors.mismatches
    assert m.seq == 10 and "has its boundary inside this export" in m.reason


@needs_golden
def test_a_tampered_shipped_anchor_signature_is_reported() -> None:
    r = golden_cross("retained.jsonl", "shipped-bad-signature.jsonl")
    assert not r.ok and r.mismatches == ()
    assert [(m.seq, m.line, m.reason) for m in r.anchors.mismatches] == [
        (10, 6, "shipped anchor does not verify: signature does not verify"),
        (
            10,
            0,
            "the export's header anchor is not in the shipped file (it was not shipped, or the "
            "file is incomplete)",
        ),
    ]


@needs_golden
def test_another_shipped_anchor_for_the_header_boundary_is_reported() -> None:
    r = golden_cross("archive-2.jsonl", "shipped-other-anchor.jsonl")
    [m] = r.anchors.mismatches
    assert (m.seq, m.line) == (5, 5)
    assert m.reason == (
        "the export's header carries another anchor for this boundary than the one shipped"
    )


@needs_golden
def test_a_header_anchor_that_was_not_shipped_is_reported() -> None:
    text = golden("shipped.jsonl").read_text().splitlines(keepends=True)
    no_first = [t for t in text if '"through_seq":5}' not in t]
    assert len(no_first) == len(text) - 1
    [m] = golden_cross("archive-2.jsonl", no_first).anchors.mismatches
    assert (m.seq, m.line) == (5, 0) and "not in the shipped file" in m.reason
    # No anchor line at all, and no anchor in the header: nothing to check.
    only_cps = [t for t in text if '"anchor"' not in t]
    r = golden_cross("archive-1.jsonl", only_cps)
    assert r.ok and r.anchors == AnchorCheckReport()


@needs_golden
def test_s3_objects_joined_without_newlines_parse() -> None:
    text = golden("shipped.jsonl").read_text()
    joined = text.replace("\n", "")
    assert len(joined.splitlines()) == 1
    assert len(parse_shipped([joined])) == len(parse_shipped(golden("shipped.jsonl")))
    anchors = parse_shipped_anchors([joined])
    assert [(a.line, a.anchor["through_seq"]) for a in anchors] == [(1, 5), (1, 10)]
    for n in ("archive-1.jsonl", "archive-2.jsonl", "retained.jsonl"):
        assert golden_cross(n, [joined]).ok, n


@needs_golden
def test_parse_shipped_anchors_reads_the_envelopes() -> None:
    anchors = parse_shipped_anchors(golden("shipped.jsonl"))
    assert [type(a) for a in anchors] == [ShippedAnchor, ShippedAnchor]
    first = anchors[0]
    assert first.format == SHIPPED_ANCHOR_FORMAT and first.public_url is None
    assert (first.kid, first.signature) == (first.anchor["kid"], first.anchor["signature"])
    assert set(first.anchor) == {
        "through_seq",
        "through_hash",
        "prune_seq",
        "prune_entry_hash",
        "previous_through_seq",
        "archive_sha256",
        "at",
        "kid",
        "signature",
    }
    # Other lines are not anchors; one that cannot be read may hold one.
    assert parse_shipped_anchors(["\n", '{"seq":1}\n']) == []
    for bad in ("not json", '{"anchor":1,"anchor":1}'):
        with pytest.raises(ExportError, match="shipped anchors, line 2: "):
            parse_shipped_anchors(['{"seq":1}\n', bad])


@pytest.mark.parametrize(
    ("change", "match"),
    [
        ({"kid": 1}, "shipped anchors, line 1: `kid` must be a string"),
        ({"anchor_sha256": None}, "`anchor_sha256` must be a string"),
        ({"public_url": 3}, "`public_url` must be a string"),
        ({"anchor": 1}, "shipped anchors, line 1: anchor: must be an object"),
        ({"anchor": {"through_seq": -1}}, "`through_seq` must be a non-negative integer"),
    ],
)
def test_a_value_with_an_anchor_member_that_is_not_a_shipped_anchor_raises(
    change: dict[str, Any], match: str
) -> None:
    env = {**json.loads(ANCHOR_LINE), **change}
    with pytest.raises(ExportError, match=match):
        parse_shipped_anchors([json.dumps(env)])


@needs_golden
def test_inconsistent_anchor_envelopes_and_a_retried_delivery() -> None:
    text = golden("shipped.jsonl").read_text().splitlines(keepends=True)
    cps, first, second = text[:-2], json.loads(text[-2]), json.loads(text[-1])

    def anchors_of(*envs: dict[str, Any]) -> AnchorCheckReport:
        return golden_cross("retained.jsonl", [*cps, *(json.dumps(e) for e in envs)]).anchors

    # A retry: the same anchor twice is counted once and passes.
    r = anchors_of(first, first, second)
    assert r.ok and (r.shipped, r.checked, r.matched) == (3, 2, 2)
    for change, reason in (
        ({"anchor_sha256": "0" * 64}, "`anchor_sha256` does not match the anchor"),
        ({"kid": "other"}, "`kid` or `signature` differs from the anchor's own"),
    ):
        r = anchors_of({**first, **change}, second)
        assert r.mismatches[0] == ShippedMismatch(
            5, len(cps) + 1, f"shipped envelope is inconsistent: {reason}"
        ), r
    # Another format with an `anchor` member is neither an anchor nor a checkpoint, as for the
    # CLI: the file does not parse.
    other = json.dumps({**first, "format": "v0"})
    assert parse_shipped_anchors([other])[0].format == "v0"
    with pytest.raises(ExportError, match="shipped checkpoints, line 1"):
        golden_cross("retained.jsonl", [other])


def anchor_envelope(a: dict[str, Any]) -> str:
    """What the sink ships for the anchor ``a`` (signed by this test's key)."""
    return rfc8785.dumps(
        {
            "anchor": a,
            "anchor_sha256": hashlib.sha256(rfc8785.dumps(a)).hexdigest(),
            "format": SHIPPED_ANCHOR_FORMAT,
            "kid": a["kid"],
            "public_url": None,
            "signature": a["signature"],
        }
    ).decode()


def test_the_shipped_checkpoint_at_the_anchor_boundary_must_name_its_hash() -> None:
    _, retained, anchor = pruned_log()
    good = sign(10, anchor["through_hash"])
    other = sign(10, "ee" * 32)
    shipped = [anchor_envelope(anchor), rfc8785.dumps(envelope(good)).decode()]
    r = cross(retained, shipped)
    assert r.ok and r.below_range == 1 and r.anchors.matched == 1
    r = cross(retained, [anchor_envelope(anchor), rfc8785.dumps(envelope(other)).decode()])
    assert r.mismatches == (
        ShippedMismatch(
            10,
            2,
            "the shipped checkpoint at the anchor's through_seq names another hash than the "
            "anchor (history rewritten before the prune)",
        ),
    )
    # Two different valid anchors for one boundary.
    twin = {**anchor, "archive_sha256": "ff" * 32}
    twin["signature"] = sign_anchor(twin)
    r = cross(retained, [anchor_envelope(anchor), anchor_envelope(twin)])
    assert [m.reason for m in r.anchors.mismatches] == [
        "the sink holds two different anchors for this boundary (lines 1 and 2): the log was "
        "pruned through this seq twice"
    ]
    # An export that starts right after a shipped anchor's boundary but carries none.
    bare = [{k: v for k, v in retained[0].items() if k != "anchor"}, *retained[1:]]
    r = cross(bare, [anchor_envelope(anchor)])
    assert [m.reason for m in r.anchors.mismatches] == [
        "the export starts right after this shipped anchor's boundary, but its header carries "
        "no anchor"
    ]


# ---- what the readers skip, as the Rust readers do ----------------------------------------


@needs_golden
def test_a_checkpoint_envelope_relabelled_as_an_anchor_is_reported() -> None:
    # The golden file has the last checkpoint again, its head_hash zeroed and its format the
    # anchor format, with no `anchor` member. Rust reads it as a checkpoint envelope with an
    # unsupported format, so it is not skipped.
    r = golden_cross("retained.jsonl", "shipped-relabelled.jsonl")
    assert not r.ok and r.anchors.ok
    assert r.mismatches == (
        ShippedMismatch(
            14,
            5,
            "shipped envelope is inconsistent: unsupported format `attenuo-shipped-anchor-v1`",
        ),
    )
    lines = parse_shipped(golden("shipped-relabelled.jsonl"))
    assert [(p.line, p.checkpoint["seq"]) for p in lines][-1] == (5, 14)


@needs_golden
@pytest.mark.parametrize(
    "line",
    [
        '{"format":"attenuo-shipped-anchor-v1"}',
        '{"format":"attenuo-shipped-anchor-v1","kid":"k"}',
    ],
)
def test_a_line_with_the_anchor_format_and_no_anchor_is_not_skipped(line: str) -> None:
    text = golden("shipped.jsonl").read_text() + line + "\n"
    with pytest.raises(ExportError, match="shipped checkpoints, line 7"):
        parse_shipped([text])
    with pytest.raises(ExportError, match="shipped checkpoints, line 7"):
        golden_cross("retained.jsonl", [text])


@needs_golden
def test_only_what_rust_trims_makes_a_line_blank() -> None:
    text = golden("shipped.jsonl").read_text()
    # Unicode White_Space, which Rust's `trim` strips, is a blank line.
    assert len(parse_shipped([text + " \t\xa0\u3000\u2028\x85\n"])) == 4
    assert golden_cross("retained.jsonl", [text + "\xa0\n"]).ok
    # U+001C..U+001F are not White_Space, though `str.strip()` strips them: Rust reads the line
    # as JSON and fails, and so does the SDK.
    for bad in ("\x1c", "\x1d\x1e\x1f"):
        with pytest.raises(ExportError, match="line 7"):
            parse_shipped([text + bad + "\n"])
        with pytest.raises(ExportError, match="line 7"):
            golden_cross("retained.jsonl", [text + bad + "\n"])
    export = golden("retained.jsonl").read_text()
    jwks = golden_jwks()
    assert verify_export([export + "\u3000\n"], checkpoint_public_keys=jwks).ok
    with pytest.raises(ExportError, match="line"):
        verify_export([export + "\x1f\n"], checkpoint_public_keys=jwks)


@pytest.mark.parametrize("written", ["10.0", "1e1", "1.0e1"])
def test_an_unsigned_integer_written_with_a_fraction_or_exponent_is_refused(
    written: str,
) -> None:
    # Rust reads `seq` and the anchor's seqs as u64 and refuses these; so does the SDK.
    objs = make_export()
    cp = checkpoints_of(objs)[0]
    line = rfc8785.dumps(envelope(cp)).decode().replace(f'"seq":{cp["seq"]}', f'"seq":{written}')
    with pytest.raises(ExportError, match="`seq` must be a non-negative integer"):
        parse_shipped([line])
    anchor_line = ANCHOR_LINE.replace('"through_seq":3', f'"through_seq":{written}')
    with pytest.raises(ExportError, match="`through_seq` must be a non-negative integer"):
        parse_shipped_anchors([anchor_line])
    header = json.dumps(objs[0]).replace('"from": 1', f'"from": {written}')
    with pytest.raises(ExportError, match="`from` must be a non-negative integer"):
        verify_export([header + "\n", *lines(objs[1:])], checkpoint_public_keys=JWKS)


# The same vectors as the Rust test of `is_weak_ed25519_key`: the eight points of small
# order (with either sign bit, those that are canonically encoded) and y = p - 1, p, p + 1.
WEAK_KEYS = [
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
]


@pytest.mark.parametrize("hex_key", WEAK_KEYS)
def test_a_weak_key_is_refused_in_a_jwks_and_a_kid_map(hex_key: str) -> None:
    raw = bytes.fromhex(hex_key)
    assert _is_weak_ed25519_key(raw)
    jwks = {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": _key_id(raw), "x": b64(raw)}]}
    for keys in (jwks, {"k": raw}):
        with pytest.raises(ExportError, match="small order"):
            verify_export(lines(make_export()), checkpoint_public_keys=keys)


def test_a_jwks_kid_that_names_another_key_is_refused() -> None:
    assert not _is_weak_ed25519_key(KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    other = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    swapped = {"keys": [dict(JWKS["keys"][0], x=b64(other))]}
    with pytest.raises(ExportError, match="is not the one of its `x`"):
        verify_export(lines(make_export()), checkpoint_public_keys=swapped)
    # The golden JWKS, the server's own, still loads; its kid is the one of its key.
    golden_keys = json.loads((GOLDEN / "jwks.json").read_text())["keys"][0]
    assert _key_id(_b64(golden_keys["x"])) == golden_keys["kid"]
    assert verify_export(lines(make_export()), checkpoint_public_keys=JWKS).ok


def _b64(text: str) -> bytes:
    import base64

    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
