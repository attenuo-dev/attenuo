"""Offline verification of the chains of tenants and of the platform chain.

The files are in ``testdata/tenant-chains``. The Rust test ``tenant_exports`` of ``attenuo-audit``
writes them, and ``verdicts.json`` with what the Rust verifier answers for each file and edit.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest

from attenuo.audit import (
    EXPORT_FORMAT,
    EXPORT_FORMAT_V3,
    GENESIS_HASH,
    TENANCY_ENABLE_TOOL,
    TENANT_IMPORT_TOOL,
    ExportChain,
    ExportError,
    ExportReport,
    cross_check,
    parse_shipped,
    parse_shipped_anchors,
    verify_export,
    verify_exports,
)

GOLDEN = Path(__file__).resolve().parents[3] / "testdata" / "tenant-chains"
# Without the shared files this module fails to load: a skip would hide that nothing was checked.
CASES: list[dict[str, Any]] = json.loads((GOLDEN / "verdicts.json").read_text())["cases"]
CHAIN = '"chain":{"base_seq":0,"genesis_version":2,"tenant":"acme","v2_from_seq":1},'


def jwks(*names: str) -> dict[str, Any]:
    return {
        "keys": [
            k for n in names for k in json.loads((GOLDEN / f"jwks-{n}.json").read_text())["keys"]
        ]
    }


def lines(file: str, *replace: tuple[str, str], drop: tuple[int, ...] = ()) -> list[str]:
    """The lines of a file after each replacement (of the first occurrence), without the lines
    ``drop`` names, from 1."""
    text = (GOLDEN / file).read_text()
    for old, new in replace:
        assert old in text, f"{old} is not in {file}"
        text = text.replace(old, new, 1)
    return [line for n, line in enumerate(text.splitlines(), start=1) if n not in drop]


def tenant(file: str = "tenant.jsonl", *replace: tuple[str, str], **kw: Any) -> ExportReport:
    return verify_export(
        lines(file, *replace), checkpoint_public_keys=jwks("tenant"), tenant="acme", **kw
    )


def imported(
    file: str = "imported.jsonl",
    *replace: tuple[str, str],
    through: int = 6,
    drop: tuple[int, ...] = (),
    **kw: Any,
) -> ExportReport:
    return verify_export(
        lines(file, *replace, drop=drop),
        checkpoint_public_keys=jwks("tenant"),
        tenant="acme",
        source_public_keys=jwks("source"),
        imported_through=through,
        **kw,
    )


def platform(*replace: tuple[str, str]) -> ExportReport:
    return verify_export(
        lines("platform.jsonl", *replace), checkpoint_public_keys=jwks("platform"), platform=True
    )


def reasons(r: ExportReport) -> list[tuple[int, str]]:
    return [(b.seq, b.reason) for b in r.bad_checkpoints]


def test_the_shared_verdicts_hold_every_case() -> None:
    assert len(CASES) > 50


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_each_shared_verdict_is_the_one_of_the_rust_verifier(case: dict[str, Any]) -> None:
    text = lines(case["file"], *map(tuple, case["replace"]), drop=tuple(case["drop_lines"]))
    options: dict[str, Any] = {
        "allow_unsigned_tail": case["allow_unsigned_tail"],
        "allow_empty": case["allow_empty"],
    }
    if case["chain"] == "platform":
        options["platform"] = True
    elif case["chain"] is not None:
        options["tenant"] = case["chain"]
    if case["source"] is not None:
        options["source_public_keys"] = jwks(case["source"])
        options["imported_through"] = case["imported_through"]

    def run() -> ExportReport:
        return verify_export(text, checkpoint_public_keys=jwks(*case["keys"]), **options)

    if case["error"] is not None:
        with pytest.raises(ExportError):
            run()
        return
    got = json.loads(json.dumps(asdict(run())))
    chain = got.pop("chain")
    # No entry of these files is sealed, and Rust leaves the count out then.
    assert got.pop("sealed_entries") == 0
    assert got == case["report"]
    assert (chain and chain["tenant"]) == case["chain"]


# ---- the chains that verify ----------------------------------------------------------------


def test_a_tenants_chain_verifies() -> None:
    r = tenant()
    assert r.ok and r.from_genesis and r.last_signed_seq == 6, r
    assert r.chain == ExportChain("acme", 2, 0, 1, form_signed=True)


def test_an_imported_chain_verifies() -> None:
    r = imported()
    assert r.ok and r.from_genesis and r.last_signed_seq == 8, r
    assert r.chain == ExportChain("acme", 1, 0, 7, form_signed=True)
    r = imported("imported-pruned.jsonl", through=7)
    assert r.ok and r.from_anchor and r.pruned_through == 4, r
    assert r.chain == ExportChain("acme", 1, 4, 8, form_signed=True)


def test_the_platform_chain_verifies() -> None:
    r = platform()
    assert r.ok and r.from_genesis, r
    assert r.chain == ExportChain("platform", 2, 0, 1, form_signed=True)
    records = [json.loads(line).get("record", {}) for line in lines("platform.jsonl")]
    assert records[1]["tool"] == TENANCY_ENABLE_TOOL and records[1]["tenancy"]["step"]
    assert records[2]["tool"] == TENANT_IMPORT_TOOL
    assert any("access" in r for r in records)


def test_the_default_chain_verifies_with_no_chain_in_its_report() -> None:
    choices: tuple[dict[str, Any], ...] = ({}, {"tenant": "default"})
    for options in choices:
        r = verify_export(lines("default.jsonl"), checkpoint_public_keys=jwks("default"), **options)
        assert r.ok and r.chain is None, r


def signed(r: ExportReport) -> bool:
    """`form_signed` of a file that verified."""
    assert r.ok and r.chain is not None, r
    return r.chain.form_signed


def test_the_form_is_signed_only_by_a_file_that_holds_its_proof() -> None:
    assert signed(tenant())
    assert not signed(tenant("tenant-pruned.jsonl"))
    assert signed(imported())
    assert signed(imported("imported-pruned.jsonl", through=7))
    # The source's section alone, and the tenant's rows alone.
    assert not signed(imported("imported-head.jsonl"))
    assert not signed(imported("imported-tail.jsonl"))
    # A file that fails proves nothing.
    altered = ('"session_id":"sess-1"', '"session_id":"sess-9"')
    for r in (
        tenant("tenant.jsonl", ('"kind":"decision"', '"kind":"other"')),
        imported("imported.jsonl", altered),
        # Its signed rows alone would prove the form, but the last row is not signed.
        imported("imported.jsonl", drop=(14,)),
    ):
        assert not r.ok and r.chain is not None and not r.chain.form_signed, r


def test_a_file_with_no_checkpoint_does_not_sign_its_form() -> None:
    r = verify_export(
        lines("tenant.jsonl", drop=(8, 9)),
        checkpoint_public_keys=jwks("tenant"),
        tenant="acme",
        allow_unsigned_tail=True,
    )
    assert r.from_genesis and r.last_signed_seq is None and not signed(r), r


def test_a_base_seq_the_file_does_not_prove_is_not_signed() -> None:
    window = (('"base_seq":0', '"base_seq":2'), ('"from":1', '"from":3'))
    r = imported("imported.jsonl", *window, drop=(2, 3, 10))
    assert r.chain is not None and r.chain.base_seq == 2 and not signed(r), r
    r = tenant("imported-tail.jsonl", ('"base_seq":0', '"base_seq":5'))
    assert r.chain is not None and r.chain.base_seq == 5 and not signed(r), r


def test_an_anchor_past_the_base_seq_does_not_prove_it() -> None:
    r = imported("imported-own-prune.jsonl", ('"base_seq":0', '"base_seq":5'))
    assert r.pruned_through == 8 and r.last_signed_seq == 10 and not signed(r), r


def test_a_checkpoint_at_the_import_record_signs_the_form() -> None:
    r = imported("imported.jsonl", ('"to":8', '"to":7'), drop=(9, 14))
    assert r.last_signed_seq == 7 and signed(r), r


def test_an_imported_tail_read_as_a_native_chain_is_not_signed() -> None:
    form = '"base_seq":0,"genesis_version":%d,"tenant":"acme","v2_from_seq":%d'
    r = tenant("imported-tail.jsonl", (form % (1, 7), form % (2, 1)))
    assert r.last_signed_seq == 8 and not signed(r), r


def test_rows_above_the_boundary_do_not_sign_the_form() -> None:
    r = imported(
        "imported-tail.jsonl", ('"from":7', '"from":8'), drop=(2, 4, 5), allow_unsigned_tail=True
    )
    assert r.first_seq == 8 and not signed(r), r
    r = imported("imported-tail.jsonl", ('"from":7', '"from":8'), drop=(2, 4))
    assert r.last_signed_seq == 8 and not signed(r), r


def test_an_imported_chain_verifies_after_the_tenants_own_prune() -> None:
    r = imported("imported-own-prune.jsonl")
    assert r.from_anchor and r.pruned_through == 8 and not signed(r), r
    both = verify_exports(
        [GOLDEN / "imported.jsonl", GOLDEN / "imported-own-prune.jsonl"],
        checkpoint_public_keys=jwks("tenant"),
        tenant="acme",
        source_public_keys=jwks("source"),
        imported_through=6,
    )
    assert both.ok and all(signed(f) for f in both.files), both


# ---- the header ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("old", "new", "why"),
    [
        ('"tenant":"acme"', '"tenant":"beta"', "is of the chain `beta`, not of the chain `acme`"),
        ('"genesis_version":2', '"genesis_version":1', "is not the form of a chain"),
        ('"base_seq":0', '"base_seq":1', "is not the form of a chain"),
        ('"v2_from_seq":1', '"v2_from_seq":2', "is not the form of a chain"),
    ],
)
def test_a_changed_member_of_a_tenants_header_is_refused(old: str, new: str, why: str) -> None:
    with pytest.raises(ExportError, match=why):
        tenant("tenant.jsonl", (old, new))


@pytest.mark.parametrize(
    ("old", "new", "why"),
    [
        ('"tenant":"acme"', '"tenant":"beta"', "is of the chain `beta`, not of the chain `acme`"),
        ('"genesis_version":1', '"genesis_version":2', "is not the form of a chain"),
        ('"base_seq":0', '"base_seq":2', "holds an entry at seq 1, .* start after seq 2"),
        ('"base_seq":0', '"base_seq":6', "is not the form of a chain"),
        ('"v2_from_seq":7', '"v2_from_seq":6', "ends at seq 5, and `imported_through` says 6"),
        ('"v2_from_seq":7', '"v2_from_seq":8', "ends at seq 7, and `imported_through` says 6"),
    ],
)
def test_a_changed_member_of_an_imported_header_is_refused(old: str, new: str, why: str) -> None:
    with pytest.raises(ExportError, match=why):
        imported("imported.jsonl", (old, new))


def test_a_base_seq_that_is_not_the_anchors_is_refused() -> None:
    for wrong in (0, 3):
        with pytest.raises(ExportError, match="anchor is through seq 4, in the imported section"):
            imported("imported-pruned.jsonl", ('"base_seq":4', f'"base_seq":{wrong}'), through=7)
    with pytest.raises(ExportError, match=r"holds an entry at seq 5, .* start after seq 5"):
        imported("imported-pruned.jsonl", ('"base_seq":4', '"base_seq":5'), through=7)


def test_a_header_that_moves_the_import_is_refused_at_the_import_record() -> None:
    for v2_from in (6, 8):
        with pytest.raises(ExportError, match=r"is not the tenant's `tenant\.import` record"):
            imported(
                "imported.jsonl",
                ('"v2_from_seq":7', f'"v2_from_seq":{v2_from}'),
                through=v2_from - 1,
            )


def test_the_chain_member_is_read_strictly() -> None:
    for old, new, why in (
        ('"base_seq":0,', "", "`base_seq` must be"),
        ('"genesis_version":2,', "", "`genesis_version` must be"),
        ('"tenant":"acme",', "", "`tenant` must be"),
        (',"v2_from_seq":1', "", "`v2_from_seq` must be"),
        ('"genesis_version":2', '"genesis_version":"2"', "`genesis_version` must be"),
        ('"genesis_version":2', '"genesis_version":true', "`genesis_version` must be"),
        ('"base_seq":0,', '"base_seq":0,"extra":1,', "unknown member `extra`"),
        (CHAIN, '"chain":[],', "`chain` must be an object"),
        ('"tenant":"acme"', '"tenant":"default"', "reserved"),
        ('"tenant":"acme"', '"tenant":"attenuo-x"', "reserved"),
        ('"tenant":"acme"', '"tenant":"Acme"', "1 to 40 characters"),
        ('"tenant":"acme"', f'"tenant":"{"a" * 41}"', "1 to 40 characters"),
    ):
        with pytest.raises(ExportError, match=why):
            tenant("tenant.jsonl", (old, new))


def test_the_platform_chain_is_never_an_imported_chain() -> None:
    with pytest.raises(ExportError, match="never an imported chain"):
        platform(('"genesis_version":2', '"genesis_version":1'), ('_seq":1}', '_seq":3}'))


def test_an_imported_section_ends_at_a_bounded_seq() -> None:
    last = 2**48
    # At the bound the form is one a store can hold; the file is far from it.
    r = imported(
        "imported-head.jsonl", ('"v2_from_seq":7', f'"v2_from_seq":{last + 1}'), through=last
    )
    assert r.chain is not None and r.chain.v2_from_seq == last + 1
    with pytest.raises(ExportError, match="is not the form of a chain"):
        imported(
            "imported-head.jsonl",
            ('"v2_from_seq":7', f'"v2_from_seq":{last + 2}'),
            through=last + 1,
        )


def test_an_unknown_format_is_refused() -> None:
    for unknown in ("attenuo-audit-export-v5", "attenuo-audit-export-v30", ""):
        with pytest.raises(ExportError, match="unsupported export format"):
            tenant("tenant.jsonl", (EXPORT_FORMAT_V3, unknown))


def test_a_tenants_export_without_a_header_is_refused() -> None:
    with pytest.raises(ExportError, match="no header"):
        verify_export(
            lines("tenant.jsonl", drop=(1,)), checkpoint_public_keys=jwks("tenant"), tenant="acme"
        )


def test_a_v3_header_without_a_chain_is_refused() -> None:
    for new in ("", '"chain":null,'):
        with pytest.raises(ExportError, match="and this one has none"):
            tenant("tenant.jsonl", (CHAIN, new))


def test_a_v2_header_with_a_chain_is_refused() -> None:
    with pytest.raises(ExportError, match="has no `chain` member"):
        tenant("tenant.jsonl", (EXPORT_FORMAT_V3, EXPORT_FORMAT))


def test_a_filtered_v3_export_is_refused() -> None:
    with pytest.raises(ExportError, match="the export is filtered"):
        tenant("tenant.jsonl", ('"from":1', '"filter":{"tool":"x"},"from":1'))


def test_a_minus_zero_is_not_an_unsigned_integer() -> None:
    for old, new, why in (
        ('"base_seq":0', '"base_seq":-0', "`base_seq` must be"),
        ('"from":1', '"from":-0', "`from` must be"),
        ('"seq":1', '"seq":-0', "`seq` must be"),
    ):
        with pytest.raises(ExportError, match=why):
            tenant("tenant.jsonl", (old, new))
    cp = lines("default.jsonl")[-1].replace('"seq":3', '"seq":-0')
    with pytest.raises(ExportError, match="`seq` must be"):
        parse_shipped([cp])


def test_a_v3_header_on_the_default_chain_is_refused() -> None:
    keys = jwks("default")
    v3 = (EXPORT_FORMAT, EXPORT_FORMAT_V3)
    with pytest.raises(ExportError, match="and this one has none"):
        verify_export(lines("default.jsonl", v3), checkpoint_public_keys=keys)
    named = lines("default.jsonl", v3, ('"exported_at"', CHAIN + '"exported_at"'))
    with pytest.raises(ExportError, match="not of the default chain"):
        verify_export(named, checkpoint_public_keys=keys)
    r = verify_export(named, checkpoint_public_keys=keys, tenant="acme")
    assert not r.ok and r.first_bad_seq == 1, r


def test_a_file_of_another_chain_than_the_one_asked_for_is_refused() -> None:
    for file, options in (
        ("tenant.jsonl", {}),
        ("tenant.jsonl", {"tenant": "beta"}),
        ("tenant.jsonl", {"platform": True}),
        ("platform.jsonl", {}),
        ("platform.jsonl", {"tenant": "acme"}),
    ):
        with pytest.raises(ExportError, match="is of the chain"):
            verify_export(lines(file), checkpoint_public_keys=jwks("tenant", "platform"), **options)


# ---- checkpoints, anchors and records ------------------------------------------------------


def test_a_checkpoint_signed_for_another_tenant_fails() -> None:
    why = "a signature of tenant `beta` is not one of the chain of tenant `acme`"
    assert reasons(tenant("tenant-checkpoint-of-another.jsonl")) == [(6, why)]
    # The tenant is in the signed payload, so the name cannot be changed.
    r = tenant("tenant-checkpoint-of-another.jsonl", ('"tenant":"beta"', '"tenant":"acme"'))
    assert reasons(r) == [(6, "signature does not verify")] and not r.ok


def test_a_checkpoint_of_the_wrong_version_for_its_seq_fails() -> None:
    v1 = "a version 1 signature is not one of the chain of tenant `acme`"
    r = tenant("tenant-checkpoint-version-1.jsonl")
    assert not r.ok and [why for _, why in reasons(r)] == [v1]
    r = imported("imported-version-1-after-section.jsonl")
    assert not r.ok and v1 in [why for _, why in reasons(r)]
    r = imported("imported-version-2-in-section.jsonl")
    assert not r.ok and "imported section" in reasons(r)[0][1]
    r = verify_export(
        lines("default.jsonl", ('"signature":', '"tenant":"acme","signature":')),
        checkpoint_public_keys=jwks("default"),
    )
    assert not r.ok and "is not one of the default chain" in reasons(r)[0][1]


def test_an_anchor_of_another_tenant_or_version_fails() -> None:
    for file, why in (
        ("tenant-anchor-of-another.jsonl", "a signature of tenant `beta`"),
        ("tenant-anchor-version-1.jsonl", "a version 1 signature"),
    ):
        r = tenant(file)
        assert not r.ok and why in r.bad_anchors[0].reason, r


def test_a_signed_text_with_a_lone_surrogate_fails() -> None:
    lone = "\\ud800"
    for member in ("head_hash", "at"):
        text = lines("tenant.jsonl")
        text[-1] = text[-1].replace(f'"{member}":"', f'"{member}":"{lone}', 1)
        r = verify_export(text, checkpoint_public_keys=jwks("tenant"), tenant="acme")
        assert not r.ok and reasons(r) == [(6, "signature does not verify")], r
    for member in ("through_hash", "at", "prune_entry_hash", "archive_sha256"):
        r = tenant("tenant-pruned.jsonl", (f'"{member}":"', f'"{member}":"{lone}'))
        assert not r.ok and r.bad_anchors[0].reason == "signature does not verify", r
    # A shipped copy: the envelope's digest cannot be the one of such a text.
    cp = json.loads(lines("default.jsonl")[-1])
    keys = jwks("default")
    bad_cp = shipped_checkpoint({**cp, "at": "x"}).replace('"at": "x"', f'"at": "{lone}"')
    c = cross_check(lines("default.jsonl"), [bad_cp], checkpoint_public_keys=keys)
    assert "`checkpoint_sha256` does not match" in c.mismatches[0].reason, c
    anchor = json.loads(lines("imported-pruned.jsonl")[0])["anchor"]
    bad_anchor = shipped_anchor({**anchor, "at": "x"}).replace('"at": "x"', f'"at": "{lone}"')
    c = cross_check(lines("default.jsonl"), [bad_anchor], checkpoint_public_keys=keys)
    assert "`anchor_sha256` does not match" in c.anchors.mismatches[0].reason, c


def test_an_altered_record_of_the_imported_section_fails() -> None:
    r = imported("imported.jsonl", ('"session_id":"sess-1"', '"session_id":"sess-9"'))
    assert not r.ok and r.first_bad_seq == 1, r


def test_a_record_that_does_not_name_its_chain_fails() -> None:
    named = '"tool":"create_issue"}'
    r = imported("imported.jsonl", (named, '"tool":"create_issue","tenant":"acme"}'))
    assert not r.ok and r.first_bad_seq is not None, r
    # The hash is made to fit, so only the check of the tenant is left to fail.
    for want, record_tenant in (("default.jsonl", "acme"), ("default.jsonl", None)):
        rows = [json.loads(line) for line in lines(want)]
        r = verify_export(
            _rehashed(rows, record_tenant),
            checkpoint_public_keys=jwks("default"),
            allow_unsigned_tail=True,
        )
        assert r.first_bad_seq == 1, r
    rows = [json.loads(line) for line in lines("tenant.jsonl")]
    r = verify_export(
        _rehashed(rows, "beta"),
        checkpoint_public_keys=jwks("tenant"),
        tenant="acme",
        allow_unsigned_tail=True,
    )
    assert r.first_bad_seq == 1, r


def _rehashed(rows: list[dict[str, Any]], record_tenant: str | None) -> list[str]:
    """The rows with ``record_tenant`` in each record and the hash chain made to fit it."""
    from attenuo.audit import entry_hash

    prev = next(r["prev_hash"] for r in rows if r["type"] == "entry")
    for row in rows:
        if row["type"] == "entry":
            row["record"]["tenant"] = record_tenant
            row["prev_hash"] = prev
            prev = row["entry_hash"] = entry_hash(row["seq"], prev, row["record"])
    return [json.dumps(r) for r in rows if r["type"] != "checkpoint"]


def test_a_missing_import_record_fails() -> None:
    r = imported("imported.jsonl", drop=(8,))
    assert not r.ok and r.first_bad_seq == 8, r


def test_an_altered_import_record_fails() -> None:
    rows = (
        '"kind":"admin"',
        '"server":"attenuo"',
        '"tool":"tenant.import"',
        '"reason":"admin_action"',
        '"tenant":"acme"',
    )
    text = lines("imported.jsonl")
    for member in rows:
        assert member in text[7]
        altered = [*text[:7], text[7].replace(member, member[:-1] + 'x"', 1), *text[8:]]
        with pytest.raises(ExportError, match=r"is not the tenant's `tenant\.import` record"):
            verify_export(
                altered,
                checkpoint_public_keys=jwks("tenant"),
                tenant="acme",
                source_public_keys=jwks("source"),
                imported_through=6,
            )
    r = imported("imported.jsonl", ("urn:attenuo:cli:ops", "urn:attenuo:cli:eve"))
    assert not r.ok and r.first_bad_seq == 7, r


# ---- keys ----------------------------------------------------------------------------------


def test_the_sources_keys_vouch_for_the_imported_section_only() -> None:
    r = imported("imported-signed-by-source.jsonl")
    assert not r.ok, r
    assert any("trusted for the imported section only" in why for _, why in reasons(r))
    # Given as an ordinary key, the source's key does not vouch for the section either.
    keys = jwks("tenant", "source")
    r = verify_export(lines("imported.jsonl"), checkpoint_public_keys=keys, tenant="acme")
    assert not r.ok and [seq for seq, _ in reasons(r)] == [2, 4, 6], r
    assert all("is not given as a key of the source store" in why for _, why in reasons(r))
    r = verify_export(lines("imported-pruned.jsonl"), checkpoint_public_keys=keys, tenant="acme")
    assert "is not given as a key of the source store" in r.bad_anchors[0].reason, r


def test_the_end_of_the_import_needs_a_checkpoint_of_the_tenants_own() -> None:
    r = imported("imported.jsonl", drop=(13, 14), allow_unsigned_tail=True)
    assert not r.ok and not r.unsigned_tail_rejected, r
    assert [seq for seq, _ in reasons(r)] == [7]
    assert "no checkpoint signed by a key of the tenant's own covers seq 7" in reasons(r)[0][1]


def test_options_that_do_not_fit_are_refused() -> None:
    own, source = jwks("tenant"), jwks("source")
    both: dict[str, Any] = {"source_public_keys": source, "imported_through": 6}
    for file, options, why in (
        ("tenant.jsonl", {"tenant": "acme", "platform": True}, "not both"),
        ("tenant.jsonl", {"platform": 1}, "`platform` must be"),
        ("tenant.jsonl", {"tenant": 1}, "`tenant` must be"),
        ("tenant.jsonl", {"tenant": ""}, "1 to 40 characters"),
        ("tenant.jsonl", {"tenant": "acme\n"}, "1 to 40 characters"),
        ("tenant.jsonl", {"tenant": "platform"}, "reserved"),
        ("tenant.jsonl", {"tenant": "attenuo"}, "reserved"),
        ("imported.jsonl", {"tenant": "acme", "source_public_keys": source}, "together"),
        ("imported.jsonl", {"tenant": "acme", "imported_through": 6}, "together"),
        ("imported.jsonl", {"tenant": "acme", **both, "source_public_keys": []}, "a mapping"),
        ("imported.jsonl", {"tenant": "acme", **both, "imported_through": "6"}, "an? .*integer"),
        ("imported.jsonl", {"tenant": "acme", **both, "imported_through": True}, "an? .*integer"),
        ("default.jsonl", both, "vouches for nothing in the default chain"),
        ("platform.jsonl", {"platform": True, **both}, "vouches for nothing in the platform"),
        ("tenant.jsonl", {"tenant": "acme", **both}, "a chain that is not imported"),
        ("imported.jsonl", {"tenant": "acme", **both, "source_public_keys": own}, "is in both"),
    ):
        with pytest.raises(ExportError, match=why):
            verify_export(lines(file), checkpoint_public_keys=own, **options)


# ---- several files, and shipped checkpoints --------------------------------------------------


def test_the_files_of_a_tenants_chain_verify_as_one_log() -> None:
    options: dict[str, Any] = {"checkpoint_public_keys": jwks("tenant"), "tenant": "acme"}
    source: dict[str, Any] = {"source_public_keys": jwks("source"), "imported_through": 6}
    r = verify_exports([GOLDEN / "tenant-archive.jsonl", GOLDEN / "tenant-pruned.jsonl"], **options)
    assert r.ok and r.from_genesis, r
    parts = [GOLDEN / "imported-head.jsonl", GOLDEN / "imported-tail.jsonl"]
    r = verify_exports(parts, **options, **source)
    assert r.ok and r.from_genesis, r
    # Each file proves a part of the form, and the log they form proves it all.
    assert all(signed(f) for f in r.files), r
    # Without the first file nothing proves where the chain starts.
    r = verify_exports(parts[1:], **options, **source)
    assert r.ok and not signed(r.files[0]), r


def test_files_that_do_not_link_prove_no_form_together() -> None:
    # The first shows where the chain starts and the second has the tenant's own checkpoints, but
    # rows 7 and 8 are in neither.
    r = verify_exports(
        [GOLDEN / "imported-head.jsonl", GOLDEN / "imported-own-prune.jsonl"],
        checkpoint_public_keys=jwks("tenant"),
        tenant="acme",
        source_public_keys=jwks("source"),
        imported_through=6,
    )
    assert not r.ok and r.links, r
    assert [signed(f) for f in r.files] == [False, False]


def test_each_of_several_files_is_of_the_chain_asked_for() -> None:
    files = [GOLDEN / "tenant-archive.jsonl", GOLDEN / "tenant-pruned.jsonl"]
    source: dict[str, Any] = {"tenant": "acme", "source_public_keys": jwks("source")}
    parts = [GOLDEN / "imported-head.jsonl", GOLDEN / "imported-tail.jsonl"]
    cases: list[tuple[list[Path], dict[str, Any], str]] = [
        (files, {"tenant": "beta"}, "is of the chain `acme`, not of the chain `beta`"),
        (files, {}, "is of the chain `acme`, not of the default chain"),
        (files, {"platform": True}, "is of the chain `acme`, not of the chain `platform`"),
        (parts, {**source, "imported_through": 5}, "ends at seq 6, and `imported_through` says 5"),
    ]
    for paths, options, why in cases:
        with pytest.raises(ExportError, match=why):
            verify_exports(paths, checkpoint_public_keys=jwks("tenant"), **options)


def test_files_of_different_forms_do_not_link() -> None:
    r = verify_exports(
        [
            lines("tenant-archive.jsonl"),
            lines("imported-tail.jsonl"),
            lines("tenant-pruned.jsonl", (EXPORT_FORMAT_V3, EXPORT_FORMAT), (CHAIN, "")),
        ],
        checkpoint_public_keys=jwks("tenant"),
        tenant="acme",
    )
    assert not r.ok
    assert [link.reason for link in r.links if "chains or forms" in link.reason] == [
        "the files are of different chains or forms: the earlier names the chain `acme` in the "
        "form genesis_version 2, base_seq 0, v2_from_seq 1, the later the chain `acme` in the "
        "form genesis_version 1, base_seq 0, v2_from_seq 7",
        "the files are of different chains or forms: the earlier names the chain `acme` in the "
        "form genesis_version 1, base_seq 0, v2_from_seq 7, the later the default chain",
    ]


def shipped_checkpoint(cp: dict[str, Any]) -> str:
    cp = {k: v for k, v in cp.items() if k != "type"}
    text = json.dumps(cp, sort_keys=True, separators=(",", ":"))
    return json.dumps(
        {
            "format": "attenuo-shipped-checkpoint-v1",
            "checkpoint": cp,
            "kid": cp["kid"],
            "signature": cp["signature"],
            "checkpoint_sha256": hashlib.sha256(text.encode()).hexdigest(),
        }
    )


def shipped_anchor(a: dict[str, Any]) -> str:
    text = json.dumps(a, sort_keys=True, separators=(",", ":"))
    return json.dumps(
        {
            "format": "attenuo-shipped-anchor-v1",
            "anchor": a,
            "kid": a["kid"],
            "signature": a["signature"],
            "anchor_sha256": hashlib.sha256(text.encode()).hexdigest(),
        }
    )


def test_the_cross_check_takes_the_default_chain_only() -> None:
    keys = jwks("tenant", "default")
    refused = "the cross-check takes the default chain only"
    cp = json.loads(lines("tenant.jsonl")[-1])
    header = json.loads(lines("tenant-pruned.jsonl")[0])
    shipped = [shipped_checkpoint(cp), shipped_anchor(header["anchor"])]
    with pytest.raises(ExportError, match=refused):
        cross_check(lines("tenant.jsonl"), shipped, checkpoint_public_keys=keys)
    # The shipped copies name the tenant.
    c = cross_check(lines("default.jsonl"), shipped, checkpoint_public_keys=keys)
    assert not c.ok and c.in_range == 0 and c.anchors.checked == 0, c
    assert "the shipped checkpoint names tenant `acme`: " + refused in c.mismatches[0].reason
    assert "the shipped anchor names tenant `acme`: " + refused in c.anchors.mismatches[0].reason
    # The export names it, under a header that does not.
    export = lines("tenant.jsonl", (EXPORT_FORMAT_V3, EXPORT_FORMAT), (CHAIN, ""))
    c = cross_check(export, [], checkpoint_public_keys=keys)
    for m in (c.mismatches[0], c.anchors.mismatches[0]):
        assert m.line == 0 and "the export names tenant `acme`: " + refused in m.reason
    assert not c.ok and not c.anchors.ok
    export = [*lines("tenant-pruned.jsonl", (EXPORT_FORMAT_V3, EXPORT_FORMAT), (CHAIN, ""))]
    export = [line for line in export if '"type":"checkpoint"' not in line]
    c = cross_check(export, [], checkpoint_public_keys=keys)
    assert "the export names tenant `acme`: " + refused in c.mismatches[0].reason


def test_shipped_checkpoints_and_anchors_keep_their_tenant() -> None:
    cp = json.loads(lines("tenant.jsonl")[-1])
    anchor = json.loads(lines("tenant-pruned.jsonl")[0])["anchor"]
    (line,) = parse_shipped([shipped_checkpoint(cp)])
    assert line.checkpoint["tenant"] == "acme" and line.inconsistency is None
    (shipped,) = parse_shipped_anchors([shipped_anchor(anchor)])
    assert shipped.anchor["tenant"] == "acme"
    for bad in ({**cp, "tenant": 1}, {**cp, "tenant": ["acme"]}):
        with pytest.raises(ExportError, match="`tenant` must be a string or null"):
            parse_shipped([json.dumps(bad)])
    # The default chain's keep the shape they had.
    (line,) = parse_shipped([lines("default.jsonl")[-1]])
    assert "tenant" not in line.checkpoint


def test_only_the_default_and_the_imported_chain_start_from_zeros() -> None:
    def first(file: str) -> str:
        return str(json.loads(lines(file)[1])["prev_hash"])

    assert first("default.jsonl") == first("imported.jsonl") == GENESIS_HASH
    names = {first("tenant.jsonl"), first("platform.jsonl")}
    assert len(names) == 2 and GENESIS_HASH not in names
