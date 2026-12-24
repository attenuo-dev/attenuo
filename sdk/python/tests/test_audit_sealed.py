"""Offline verification of sealed entries, without any key.

The files are in ``testdata/sealed-logs``. The Rust test ``sealed_logs`` of ``attenuo-audit``
writes them, with ``verdicts.json`` (what the Rust verifier answers for each file and edit) and
``clear-after-sealed.json`` (which clear records may follow a sealed entry). ``made-up-logs.json``
has logs of those records in an order drawn from a fixed seed, and what the Rust verifier answers.
``imported-verdicts.json`` has the same for chains brought in from an encrypted store.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest
import rfc8785

from attenuo.audit import (
    ENTRY_HASH_SEALED_VERSION,
    ENTRY_HASH_VERSION,
    GENESIS_HASH,
    ExportError,
    ExportReport,
    ExportsReport,
    entry_hash,
    verify_export,
    verify_exports,
)

GOLDEN = Path(__file__).resolve().parents[3] / "testdata" / "sealed-logs"
# Without the shared files this module fails to load: a skip would hide that nothing was checked.
VERDICTS: dict[str, Any] = json.loads((GOLDEN / "verdicts.json").read_text())
CASES: list[dict[str, Any]] = VERDICTS["cases"]
SETS: list[dict[str, Any]] = VERDICTS["sets"]
RULE: dict[str, Any] = json.loads((GOLDEN / "clear-after-sealed.json").read_text())
MADE_UP: dict[str, Any] = json.loads((GOLDEN / "made-up-logs.json").read_text())
JWKS: dict[str, Any] = json.loads((GOLDEN / "jwks.json").read_text())
IMPORTED: dict[str, Any] = json.loads((GOLDEN / "imported-verdicts.json").read_text())
IMPORTED_JWKS: dict[str, Any] = json.loads((GOLDEN / "imported-jwks.json").read_text())


def lines(file: str, *replace: tuple[str, str], drop: tuple[int, ...] = ()) -> list[str]:
    """The lines of a file after each replacement (of the first occurrence), without the lines
    ``drop`` names, from 1."""
    text = (GOLDEN / file).read_text()
    for old, new in replace:
        assert old in text, f"{old} is not in {file}"
        text = text.replace(old, new, 1)
    return [line for n, line in enumerate(text.splitlines(), start=1) if n not in drop]


def test_the_shared_files_hold_every_case() -> None:
    assert len(CASES) > 80
    assert len(SETS) > 14
    assert len(RULE["cases"]) > 120
    assert sum(c["starts_the_rule"] for c in RULE["cases"]) == 12
    assert len(MADE_UP["logs"]) == 400


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_each_shared_verdict_is_the_one_of_the_rust_verifier(case: dict[str, Any]) -> None:
    text = lines(case["file"], *map(tuple, case["replace"]), drop=tuple(case["drop_lines"]))

    def run() -> ExportReport:
        return verify_export(
            text,
            checkpoint_public_keys=JWKS,
            allow_unsigned_tail=case["allow_unsigned_tail"],
            tenant=case["chain"],
        )

    if case["or_break"]:
        with contextlib.suppress(ExportError):
            assert not run().ok
        return
    if case["error"] is not None:
        with pytest.raises(ExportError) as e:
            run()
        # A `null` member is refused by its type here, and by its spelling in Rust.
        for why in (
            "not a sealed envelope: ",
            "unknown sealed format",
            "is sealed, and a file of format",
            "without a `chain` member is of the default chain",
            "is an opened copy of an audit log",
        ):
            if why in case["error"]:
                assert str(e.value).endswith(case["error"].removeprefix("invalid audit export: "))
        return
    got = json.loads(json.dumps(asdict(run())))
    chain = got.pop("chain")
    want = {"sealed_entries": 0, **case["report"]}
    assert got == want
    assert (chain and chain["tenant"]) == case["chain"]


def test_an_opened_copy_is_refused_in_the_json_form_too() -> None:
    whole = json.dumps({"header": json.loads(lines("opened.jsonl")[0]), "entries": 3})
    with pytest.raises(ExportError, match="is an opened copy of an audit log"):
        verify_export([whole], checkpoint_public_keys=JWKS)
    with pytest.raises(ExportError, match="is an opened copy of an audit log"):
        verify_exports([lines("sealed.jsonl"), [whole]], checkpoint_public_keys=JWKS)


@pytest.mark.parametrize("files", SETS, ids=[s["name"] for s in SETS])
def test_each_shared_set_of_files_is_judged_as_in_rust(files: dict[str, Any]) -> None:
    texts = [
        lines(f["file"], *map(tuple, f["replace"]), drop=tuple(f["drop_lines"]))
        for f in files["files"]
    ]
    got = verify_exports(texts, checkpoint_public_keys=JWKS)
    reports = [{"ok": f.ok, "first_bad_seq": f.first_bad_seq} for f in got.files]
    assert reports == files["reports"]
    assert [asdict(p) for p in got.links] == files["links"]
    assert got.ok is (all(f["ok"] for f in files["reports"]) and not files["links"])


@pytest.mark.parametrize("case", IMPORTED["cases"], ids=[c["name"] for c in IMPORTED["cases"]])
def test_each_imported_chain_is_judged_as_in_rust(case: dict[str, Any]) -> None:
    texts = [
        lines(f["file"], *map(tuple, f["replace"]), drop=tuple(f["drop_lines"]))
        for f in case["files"]
    ]
    through = case["imported_through"]

    def run() -> ExportsReport:
        return verify_exports(
            texts,
            checkpoint_public_keys=IMPORTED_JWKS,
            tenant=IMPORTED["chain"],
            source_public_keys=None if through is None else JWKS,
            imported_through=through,
        )

    if case["error"] is not None:
        with pytest.raises(ExportError) as e:
            run()
        assert str(e.value) == case["error"].removeprefix("invalid audit export: ")
        return
    got = run()
    for file, report in zip(got.files, case["reports"], strict=True):
        found = json.loads(json.dumps(asdict(file)))
        assert found.pop("chain")["tenant"] == IMPORTED["chain"]
        assert found == {"sealed_entries": 0, **report}
    assert [asdict(p) for p in got.links] == case["links"]
    assert got.ok is (all(r["ok"] for r in case["reports"]) and not case["links"])


def test_the_shared_imported_cases_are_all_there() -> None:
    ok = [
        c["error"] is None and not c["links"] and all(r["ok"] for r in c["reports"])
        for c in IMPORTED["cases"]
    ]
    assert (ok.count(True), ok.count(False)) == (15, 21)


def follows_a_sealed_entry(record: dict[str, Any]) -> bool:
    """Whether a log with ``record`` right after its last sealed entry holds together. A record
    with a number that cannot be hashed here does not."""
    head = RULE["entries"]
    seq, prev = head[-1]["seq"] + 1, head[-1]["entry_hash"]
    try:
        digest = entry_hash(seq, prev, record)
    except rfc8785.IntegerDomainError:
        digest = "0" * 64
    entry = {"seq": seq, "prev_hash": prev, "record": record, "entry_hash": digest}
    header = json.loads(lines("sealed.jsonl")[0]) | {"to": seq}
    text = [json.dumps(header)]
    text += [json.dumps({"type": "entry", **e}) for e in [*head, entry]]
    report = verify_export(text, checkpoint_public_keys=JWKS, allow_unsigned_tail=True)
    assert report.first_bad_seq in (None, seq), report
    assert report.sealed_entries > 0
    return report.first_bad_seq is None


@pytest.mark.parametrize("case", RULE["cases"], ids=[c["name"] for c in RULE["cases"]])
def test_each_clear_record_after_a_sealed_one_is_judged_as_in_rust(case: dict[str, Any]) -> None:
    assert follows_a_sealed_entry(case["record"]) is case["may_follow"]


@pytest.mark.parametrize("case", RULE["cases"], ids=[c["name"] for c in RULE["cases"]])
def test_a_log_is_sealed_from_the_records_that_say_so_in_rust(case: dict[str, Any]) -> None:
    """A log of the record and an ordinary clear one: the second is a break after a record of
    encryption turned on or of a key taken into use, and after no other."""
    plain = json.loads(lines("clear-after-sealed.jsonl")[12])["record"]
    prev, entries = GENESIS_HASH, []
    hashed = True
    for seq, record in enumerate([case["record"], plain], start=1):
        try:
            digest = entry_hash(seq, prev, record)
        except rfc8785.IntegerDomainError:
            digest, hashed = "0" * 64, False
        entries.append({"seq": seq, "prev_hash": prev, "record": record, "entry_hash": digest})
        prev = digest
    header = json.loads(lines("clear-after-enable.jsonl")[0]) | {"to": 2}
    text = [json.dumps(header), *(json.dumps({"type": "entry", **e}) for e in entries)]
    report = verify_export(text, checkpoint_public_keys=JWKS, allow_unsigned_tail=True)
    assert report.first_bad_seq == ((2 if case["starts_the_rule"] else None) if hashed else 1)


@pytest.mark.parametrize("start", range(0, len(MADE_UP["logs"]), 50))
def test_each_made_up_log_is_judged_as_in_rust(start: int) -> None:
    """A log is one file or two. An entry is ``plain``, ``sealed``, or the number of a case of
    ``clear-after-sealed.json``. No file has a checkpoint, so each is verified for itself too:
    an unsigned end is taken of the last file of a log only."""
    own = {"plain": MADE_UP["plain"], "sealed": MADE_UP["sealed"]}
    header = json.loads(lines("sealed.jsonl")[0])
    for log in MADE_UP["logs"][start : start + 50]:
        seq, prev, texts = 0, GENESIS_HASH, []
        for file in log["files"]:
            entries, first = [], seq + 1
            for name in file.split(" "):
                record = own[name] if name in own else RULE["cases"][int(name)]["record"]
                seq += 1
                digest = entry_hash(seq, prev, record)
                entry = {"seq": seq, "prev_hash": prev, "record": record, "entry_hash": digest}
                entries.append(json.dumps({"type": "entry", **entry}))
                prev = digest
            texts.append([json.dumps(header | {"from": first, "to": seq}), *entries])
        files = [
            verify_export(text, checkpoint_public_keys=JWKS, allow_unsigned_tail=True)
            for text in texts
        ]
        reports = [
            {"ok": f.ok, "first_bad_seq": f.first_bad_seq, "sealed_entries": f.sealed_entries}
            for f in files
        ]
        assert reports == log["reports"], log["files"]
        whole = verify_exports(texts, checkpoint_public_keys=JWKS)
        assert [asdict(p) for p in whole.links] == log["links"], log["files"]


def test_the_entry_hash_of_a_sealed_record_is_of_version_3() -> None:
    entries = [json.loads(line) for line in lines("sealed.jsonl")[1:]]
    entries = [e for e in entries if e["type"] == "entry"]
    versions = set()
    for e in entries:
        version = ENTRY_HASH_SEALED_VERSION if "sealed" in e["record"] else ENTRY_HASH_VERSION
        versions.add(version)
        data = rfc8785.dumps([version, e["seq"], e["prev_hash"], e["record"]])
        assert hashlib.sha256(data).hexdigest() == e["entry_hash"]
        assert entry_hash(e["seq"], e["prev_hash"], e["record"]) == e["entry_hash"]
    assert versions == {"attenuo-audit-entry-v2", "attenuo-audit-entry-v3"}


def test_no_clear_entry_follows_a_sealed_one_of_an_earlier_file() -> None:
    archive = lines("sealed-archive.jsonl")
    whole = verify_exports([archive, lines("sealed-pruned.jsonl")], checkpoint_public_keys=JWKS)
    assert whole.ok, whole
    assert [f.sealed_entries for f in whole.files] == [1, 3]
    # A clear entry in a file of its own holds together there, and not after the archive.
    record = json.loads(lines("clear-after-sealed.jsonl")[12])["record"]
    assert "sealed" not in record
    last = json.loads(archive[5])
    seq, prev = last["seq"] + 1, last["entry_hash"]
    entry = {
        "type": "entry",
        "seq": seq,
        "prev_hash": prev,
        "record": record,
        "entry_hash": entry_hash(seq, prev, record),
    }
    header = json.loads(archive[0]) | {"from": seq, "to": seq}
    later = [json.dumps(header), json.dumps(entry)]
    report = verify_exports([archive, later], checkpoint_public_keys=JWKS, allow_unsigned_tail=True)
    assert all(f.ok for f in report.files) and not report.ok
    assert [p.reason for p in report.links] == [
        "the log is encrypted from an earlier file on, and the later file's entry at seq "
        f"{seq} is in the clear"
    ]
