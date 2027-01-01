"""Offline verification of an audit export.

``verify_export`` re-checks a file written by ``attenuo audit export`` (or
``AdminClient.audit_export``) with nothing but the public keys of the audit log: the SHA-256
hash chain over RFC 8785 canonical JSON, the range the header declares, and the Ed25519
checkpoint signatures. It follows the Rust ``verify_export_with`` (``attenuo audit verify
--file``) rule for rule, so the same file gives the same verdict, and the same ``first_bad_seq``,
in both::

    from attenuo.audit import verify_export

    keys = client.audit_keys()  # GET /.well-known/attenuo-audit-keys.json
    report = verify_export("audit.jsonl", checkpoint_public_keys=keys)
    assert report.ok, report

``cross_check`` adds the SR-21 comparison with checkpoints the server shipped off the host
(``[audit.sink]``), the Rust ``cross_check`` (``attenuo audit verify --file --checkpoints``) rule
for rule: a checkpoint signed again after it was shipped, one deleted from the export, two
different shipped copies for one seq, and a shipped copy that does not verify are reported with
the same ``seq`` and reason in both::

    from attenuo.audit import cross_check

    cross = cross_check("audit.jsonl", "shipped.jsonl", checkpoint_public_keys=keys)
    assert cross.ok, (cross.mismatches, cross.anchors.mismatches)

The same file holds the signed anchors of the prunes (``attenuo-shipped-anchor-v1``), and
``cross_check`` checks them as ``cross_check_anchors`` does in Rust: each must verify, the anchor
of the boundary right before the export's start must be the one in its header, and an anchor that
says entries the export still holds were pruned means the log was rewound. The result is in
``cross.anchors``; ``cross.ok`` covers both checks.

An export taken after a prune starts at the first retained entry, and its header carries the
prune's signed ``anchor``. ``verify_export`` checks the anchor's signature, that the file starts
right after it, and the prune record when it is in the file, then reports ``from_anchor`` and
``pruned_through``, as the Rust check does. ``verify_exports`` verifies several files, oldest
first (the archives of the prunes, then the retained export), and checks that they link into
one log, as ``attenuo audit verify --file a --file b`` does::

    from attenuo.audit import verify_exports

    report = verify_exports(["archive-1.jsonl", "retained.jsonl"], checkpoint_public_keys=keys)
    assert report.ok, (report.files, report.links)

An export of the default chain has a header of format ``attenuo-audit-export-v2``. An export of
a tenant's chain or of the platform chain has one of format ``attenuo-audit-export-v3``, whose
``chain`` member names the chain and its form. An export of any chain whose range holds a sealed
entry has one of format ``attenuo-audit-export-v4``, with a ``chain`` member when the chain is not
the default one; no released server writes it yet. Say which chain you expect with ``tenant`` or
``platform``: a file of another chain raises :class:`ExportError`. So does an opened copy of a log
(``attenuo audit export --open``, format ``attenuo-audit-opened-v1``), which is a copy to read and
no evidence::

    report = verify_export("acme.jsonl", checkpoint_public_keys=keys, tenant="acme")
    assert report.ok, report

A chain imported from another store starts with a section that store signed, in the version 1
formats, and goes on with the tenant's own rows, in the version 2 formats. Nothing signs the
header, so give the source store's keys apart and say where the import ended::

    report = verify_export(
        "acme.jsonl",
        checkpoint_public_keys=keys,
        tenant="acme",
        source_public_keys=source_keys,
        imported_through=6120,
    )

An entry may be sealed: its ``record`` is an envelope that holds what the record says as
ciphertext. Its hash, its link, its clear header and the checkpoints over it are checked without
the key, and ``sealed_entries`` counts such entries. What is sealed in them is not checked. After
a sealed entry only the few clear records that say nothing of a call may follow; any other clear
entry there fails the chain walk. The same holds after the record that the log's encryption was
turned on, and after the record of a key taken into use, which come before the first sealed entry.
In an imported chain this starts again at the tenant's ``tenant.import`` record, where the header's
``v2_from_seq`` says that the tenant's own entries start: what is before it is the source's.
The second entry with the record id of a sealed one fails the walk too, in every chain: a sealed
record is in a log once. ``verify_exports`` looks for that in all its files together, since
a server cannot see that an entry is the copy of one it has pruned.

A file that fails verification gives a report with ``ok == False``; a file that cannot be read
as an export at all (no header, the wrong format, a filtered export, a line that is not JSON)
raises :class:`ExportError`. The Ed25519 check needs the ``cryptography`` package
(``pip install 'attenuo[verify]'``).

Differences from the Rust check. The record is hashed as it appears in the file, and the members
of a record in the clear are not checked for their names and types (Rust reports a member it does
not know as a break). Duplicate object keys, ``NaN`` and ``Infinity`` are refused, as there.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import struct
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

import rfc8785

from ._jws import _is_weak_ed25519_key as _is_weak_ed25519_key
from ._sealed import (
    ENTRY_HASH_SEALED_VERSION,
    b64url_decode,
    ends_clear_records,
    envelope_problem,
    is_sealed,
    may_follow_sealed,
)
from .errors import AttenuoError

__all__ = [
    "ENTRY_HASH_SEALED_VERSION",
    "ENTRY_HASH_VERSION",
    "EXPORT_FORMAT",
    "EXPORT_FORMAT_V3",
    "EXPORT_FORMAT_V4",
    "GENESIS_HASH",
    "PRUNE_TOOL",
    "SHIPPED_ANCHOR_FORMAT",
    "SHIPPED_FORMAT",
    "TENANCY_ENABLE_TOOL",
    "TENANT_IMPORT_TOOL",
    "AnchorCheckReport",
    "BadAnchor",
    "BadCheckpoint",
    "CrossCheckReport",
    "ExportChain",
    "ExportError",
    "ExportReport",
    "ExportsReport",
    "LinkProblem",
    "ShippedAnchor",
    "ShippedLine",
    "ShippedMismatch",
    "cross_check",
    "entry_hash",
    "parse_shipped",
    "parse_shipped_anchors",
    "verify_export",
    "verify_exports",
]

#: First element of the array the entry hash covers.
ENTRY_HASH_VERSION = "attenuo-audit-entry-v2"
#: ``prev_hash`` of the first entry of the default chain and of an imported chain. The chain of
#: a tenant started on the server, and the platform chain, start from a hash of their name.
GENESIS_HASH = "0" * 64
#: Value of the header's ``format`` member in an export of the default chain.
EXPORT_FORMAT = "attenuo-audit-export-v2"
#: Value of the header's ``format`` member in an export of a tenant's chain or of the platform
#: chain. Its ``chain`` member names the chain and its form.
EXPORT_FORMAT_V3 = "attenuo-audit-export-v3"
#: Value of the header's ``format`` member in an export of any chain whose range holds a sealed
#: entry. It has a ``chain`` member when the chain is not the default one. No released server
#: writes it yet.
EXPORT_FORMAT_V4 = "attenuo-audit-export-v4"
# The ``format`` of an opened copy (``attenuo audit export --open``), which is no export.
_OPENED_FORMAT = "attenuo-audit-opened-v1"
#: Value of a shipped checkpoint's ``format`` member.
SHIPPED_FORMAT = "attenuo-shipped-checkpoint-v1"
#: The tool of a prune's own audit record.
PRUNE_TOOL = "admin.audit.prune"
#: The tool of the record of an import: the first of an imported chain's own rows, and its twin
#: in the platform chain.
TENANT_IMPORT_TOOL = "tenant.import"
#: The tool of the records written when tenancy is turned on: one in the default chain, two in
#: the platform chain. Their ``tenancy`` member ties the two chains.
TENANCY_ENABLE_TOOL = "tenancy.enable"
#: Value of a shipped anchor's ``format`` member: the envelope of a prune's signed anchor, which
#: the sink ships with the checkpoints (ADR-0015). :func:`parse_shipped` skips these lines and
#: :func:`parse_shipped_anchors` reads them.
SHIPPED_ANCHOR_FORMAT = "attenuo-shipped-anchor-v1"
_CHECKPOINT_CONTEXT = "attenuo-checkpoint-v1"
_ANCHOR_CONTEXT = "attenuo-audit-anchor-v1"
_CHECKPOINT_CONTEXT_V2 = "attenuo-checkpoint-v2"
_ANCHOR_CONTEXT_V2 = "attenuo-audit-anchor-v2"
_GENESIS_V2 = "attenuo-genesis-v2"
_DEFAULT_TENANT = "default"
_PLATFORM = "platform"
#: The highest seq an imported section may end at.
_IMPORTED_HEAD_MAX = 2**48
_CHAIN_FIELDS = ("tenant", "genesis_version", "base_seq", "v2_from_seq")
_TENANT_REFUSED = (
    "the cross-check takes the default chain only; a tenant's chain is checked with its chain "
    "form and with the keys of its imported section marked as the source's"
)
_CP_FIELDS = ("seq", "head_hash", "at", "kid", "signature")
_ANCHOR_FIELDS = (
    "through_seq",
    "through_hash",
    "prune_seq",
    "prune_entry_hash",
    "previous_through_seq",
    "archive_sha256",
    "at",
    "kid",
    "signature",
)
_U64_MAX = 2**64 - 1
_TENANT_NAME = re.compile(r"[a-z][a-z0-9-]{0,39}")


class ExportError(AttenuoError):
    """The input is not an audit export this version can verify."""


@dataclass(frozen=True)
class BadCheckpoint:
    seq: int
    reason: str


@dataclass(frozen=True)
class BadAnchor:
    """A prune anchor that failed verification."""

    #: The ``through_seq`` the anchor claims.
    through_seq: int
    reason: str


@dataclass(frozen=True)
class ExportChain:
    """The chain a file was verified as: a tenant's, or the platform's."""

    #: The tenant's name, or ``platform``.
    tenant: str
    #: 2 for a chain started on the server, 1 for one imported from another store.
    genesis_version: int
    #: The seq right before the chain's first row: 0, or for an import of a pruned log the last
    #: seq that was pruned.
    base_seq: int
    #: The first of the tenant's own rows. The rows before it are the imported section.
    v2_from_seq: int
    #: The signatures of the file prove this form. The file verified, and for a chain started on
    #: the server it starts at the chain's genesis and holds a checkpoint. For an imported chain
    #: it holds a checkpoint of the tenant's own keys at or past ``v2_from_seq``, and it starts
    #: at seq 1 with ``base_seq`` 0 or right after an anchor of the source store through
    #: ``base_seq``. Files that link into one log in :func:`verify_exports` prove it together.
    #: When it is false, the form is only what the header says, and nothing signs the header.
    form_signed: bool = False


@dataclass(frozen=True)
class ExportReport:
    """The verdict on an export (the fields of the Rust ``ExportReport``)."""

    #: Every check passed (and, unless ``allow_unsigned_tail``, every entry is countersigned).
    ok: bool
    #: Entries examined, including the first bad one.
    entries: int
    #: Seq of the first entry that fails the chain walk (``None`` if the chain is intact).
    first_bad_seq: int | None
    #: Checkpoints in the file.
    checkpoints: int
    #: Highest seq with a valid checkpoint.
    last_signed_seq: int | None
    #: Entries after ``last_signed_seq``, covered by the hash chain only.
    unsigned_tail: int
    bad_checkpoints: tuple[BadCheckpoint, ...] = field(default_factory=tuple)
    #: Seq of the first and last entry in the file.
    first_seq: int | None = None
    last_seq: int | None = None
    #: The file starts at seq 1 with the genesis ``prev_hash`` of its chain.
    from_genesis: bool = False
    #: Entries of the header's range are missing from the start or end of the file.
    truncated: bool = False
    #: Entries whose seq is outside the header's ``from..=to``.
    outside_range: int = 0
    #: Failed only because of an unsigned tail that ``allow_unsigned_tail`` did not accept.
    unsigned_tail_rejected: bool = False
    #: The header carries a prune anchor whose signature verifies, and the file starts right
    #: after it (its first entry is ``through_seq + 1`` with ``prev_hash`` equal to
    #: ``through_hash``): the entries before were pruned through the server.
    from_anchor: bool = False
    #: The anchor's ``through_seq`` when the walk started from a valid header anchor.
    pruned_through: int | None = None
    #: Anchors in the header (0 or 1).
    anchors: int = 0
    #: The header's anchor, when it does not verify or does not fit the file.
    bad_anchors: tuple[BadAnchor, ...] = field(default_factory=tuple)
    #: The chain the file was verified as; ``None`` for the default chain.
    chain: ExportChain | None = None
    #: Of the entries that hold together, how many are sealed. What is sealed in them was not
    #: checked: that needs the key.
    sealed_entries: int = 0
    #: Failed because the file holds no entry and ``allow_empty`` did not accept that. A file
    #: whose header names entries it does not hold is ``truncated`` instead, with or without it.
    empty_rejected: bool = False


@dataclass(frozen=True)
class LinkProblem:
    """Why the files given to :func:`verify_exports` do not form one log."""

    #: Index of the earlier file, from 0, in the order given.
    earlier: int
    #: Index of the later file: the next one, but for a record id that is on two entries, which
    #: may be in any two files, or both in one (``later`` is ``earlier`` then).
    later: int
    reason: str


@dataclass(frozen=True)
class ExportsReport:
    """The verdict of :func:`verify_exports`."""

    #: Every file verifies and all of them link.
    ok: bool
    #: Each file's own report, in the order given.
    files: tuple[ExportReport, ...]
    #: Each pair of files that does not link.
    links: tuple[LinkProblem, ...]
    #: The first file starts at seq 1 with the genesis ``prev_hash``.
    from_genesis: bool = False
    #: The first file starts right after the valid prune anchor in its header: the archives of
    #: the earlier prunes are not among the files.
    from_anchor: bool = False
    #: The first file's anchor ``through_seq`` when ``from_anchor`` is set.
    pruned_through: int | None = None


@dataclass(frozen=True)
class ShippedLine:
    """One parsed line of a shipped-checkpoint file."""

    #: 1-based line number in the file.
    line: int
    #: The checkpoint members: ``seq``, ``head_hash``, ``at``, ``kid``, ``signature``, and
    #: ``tenant`` when the checkpoint names one.
    checkpoint: Mapping[str, Any]
    #: Set when the line was an envelope that does not match its own checkpoint.
    inconsistency: str | None = None


@dataclass(frozen=True)
class ShippedMismatch:
    """A shipped checkpoint the export disagrees with, or one that is unusable."""

    seq: int
    #: Line of the shipped file.
    line: int
    reason: str


@dataclass(frozen=True)
class ShippedAnchor:
    """One shipped prune anchor (``attenuo-shipped-anchor-v1``) of a shipped file."""

    #: 1-based line number in the file.
    line: int
    #: The nine members of the signed anchor: ``through_seq``, ``through_hash``, ``prune_seq``,
    #: ``prune_entry_hash``, ``previous_through_seq``, ``archive_sha256``, ``at``, ``kid``,
    #: ``signature`` (a missing optional member is ``None``), and ``tenant`` when the anchor
    #: names one.
    anchor: Mapping[str, Any]
    #: The envelope's ``format``, ``kid``, ``signature`` and ``anchor_sha256``, as shipped.
    format: str
    kid: str
    signature: str
    anchor_sha256: str
    #: ``[server] public_url`` of the server that signed it, when set.
    public_url: str | None = None


@dataclass(frozen=True)
class AnchorCheckReport:
    """The shipped-anchor part of :func:`cross_check` (the fields of the Rust
    ``AnchorCheckReport``)."""

    #: Anchor lines in the shipped file.
    shipped: int = 0
    #: Shipped anchors whose prune record lies at or before the export's end: the export was
    #: taken after that prune, so it must account for it (checked).
    checked: int = 0
    #: Of those, the ones the export accounts for.
    matched: int = 0
    #: Shipped anchors whose prune record is past the export's end (an archive, or an export
    #: taken before that prune): not checked. Each is a mismatch with ``expect_head``.
    beyond_range: int = 0
    #: Each shipped anchor the export does not account for, or that is unusable; ``seq`` is the
    #: anchor's ``through_seq``. Also the header's own anchor (``line`` 0) when the shipped file
    #: does not hold it.
    mismatches: tuple[ShippedMismatch, ...] = ()
    #: No mismatches.
    ok: bool = True


@dataclass(frozen=True)
class CrossCheckReport:
    """The verdict of :func:`cross_check` (the fields of the Rust ``CrossCheckReport``, and the
    shipped anchors in ``anchors``)."""

    #: Lines in the shipped file.
    shipped: int
    #: Shipped checkpoints whose seq lies in the export header's ``from..=to`` (checked).
    in_range: int
    #: Of those, the ones the export agrees with.
    matched: int
    #: Shipped checkpoints past the export's range: counted, and not checked unless
    #: ``expect_head`` says that the export is to run to the head of the log; each is a mismatch
    #: then.
    beyond_range: int
    #: Highest seq in the shipped file.
    last_shipped_seq: int | None
    #: In the order of the shipped file; the first is the first offending seq.
    mismatches: tuple[ShippedMismatch, ...]
    #: No mismatches here and none in ``anchors``.
    ok: bool
    #: Shipped checkpoints before the export's range: not checked against its entries. The one
    #: at the header anchor's ``through_seq`` is checked against the anchor.
    below_range: int = 0
    #: The shipped prune anchors of the same file, checked against the export.
    anchors: AnchorCheckReport = field(default_factory=AnchorCheckReport)


def entry_hash(seq: int, prev_hash: str, record: Mapping[str, Any]) -> str:
    """SHA-256 (hex) of the RFC 8785 canonical JSON of
    ``["attenuo-audit-entry-v2", seq, prev_hash, record]``, or of
    ``["attenuo-audit-entry-v3", seq, prev_hash, record]`` when ``record`` is sealed (it has a
    member ``sealed``)."""
    # `seq` is written by hand: `rfc8785` refuses integers beyond 2**53, the Rust side keeps
    # their digits (a u64 seq).
    data = b"[%s,%d,%s,%s]" % (
        rfc8785.dumps(ENTRY_HASH_SEALED_VERSION if is_sealed(record) else ENTRY_HASH_VERSION),
        seq,
        rfc8785.dumps(prev_hash),
        rfc8785.dumps(dict(record)),
    )
    return hashlib.sha256(data).hexdigest()


def verify_export(
    path_or_lines: str | os.PathLike[str] | Iterable[str | bytes],
    *,
    checkpoint_public_keys: Mapping[str, Any],
    allow_unsigned_tail: bool = False,
    allow_empty: bool = False,
    tenant: str | None = None,
    platform: bool = False,
    source_public_keys: Mapping[str, Any] | None = None,
    imported_through: int | None = None,
) -> ExportReport:
    """Verify an audit export offline.

    ``path_or_lines`` is a file path (``str`` or ``PathLike``) or an iterable of lines (an open
    file, a list; ``str`` or ``bytes``). The file is JSON Lines, or the single-object JSON form
    of ``attenuo audit export --format json``. A ``str`` is always a path: pass
    ``text.splitlines()`` for text in memory.

    ``checkpoint_public_keys`` is a JWK Set (``{"keys": [...]}``) or a mapping of ``kid`` to
    the raw 32-byte Ed25519 public key (``bytes``) or its base64url ``x``. The JWK Set to pass
    is the server's ``/.well-known/attenuo-audit-keys.json``, as
    :meth:`~attenuo.Client.audit_keys` returns it or saved to a file: the JWKS lacks the keys
    that are kept for the audit log only.

    Strict like ``attenuo audit verify --file``: the header is required, entries outside its
    ``from..=to`` fail, a file short of that range fails, and so do entries after the last valid
    checkpoint unless ``allow_unsigned_tail`` is set (an export taken while the log was ahead of
    its newest checkpoint). A file with no entry fails unless ``allow_empty`` is set (the export of
    a log that has none yet): it holds no entry, so it shows nothing of what the log holds.

    ``tenant`` names the tenant whose chain the file must be of, and ``platform=True`` says it
    must be of the platform chain. With neither, the file must be of the default chain. A file
    whose header names another chain raises :class:`ExportError`. The report's ``chain`` holds
    the chain and its form.

    For a chain imported from another store, ``source_public_keys`` holds that store's keys (in
    either form of ``checkpoint_public_keys``) and ``imported_through`` the last seq that was
    imported. Give both or neither. The source's keys vouch for the imported section only, and
    the tenant's own keys for the rows after it only. A header that ends the section at another
    seq raises :class:`ExportError`.
    """
    name = _expected_chain(tenant, platform)
    keys = _trust(checkpoint_public_keys, name, source_public_keys, imported_through)
    export = _parse(_read_text(path_or_lines))
    chain = _chain_of(export[0], name, keys)
    return _verify_parsed(
        export, chain, keys, allow_unsigned_tail=allow_unsigned_tail, allow_empty=allow_empty
    )


def verify_exports(
    paths_or_lines: Iterable[str | os.PathLike[str] | Iterable[str | bytes]],
    *,
    checkpoint_public_keys: Mapping[str, Any],
    allow_unsigned_tail: bool = False,
    allow_empty: bool = False,
    tenant: str | None = None,
    platform: bool = False,
    source_public_keys: Mapping[str, Any] | None = None,
    imported_through: int | None = None,
) -> ExportsReport:
    """Verify several exports, oldest first, as one log: ``attenuo audit verify --file a
    --file b``.

    Each item is what :func:`verify_export` takes. Each file is verified strictly on its own
    (``allow_unsigned_tail`` applies to the last file only, ``allow_empty`` to each), then each
    file and the next must link: both hold entries, the seqs are contiguous, the later file's first
    ``prev_hash`` is the earlier file's last entry hash, the earlier file has a checkpoint at its
    last seq naming that hash, and an anchor in the later file's header, if present, names the
    earlier file's end, and no entry is in the clear after ``encryption.enable``, the record of a
    key taken into use or a sealed entry of an earlier file, but the few records that may be (in an
    imported chain this starts again at its ``tenant.import`` record). Over all the files, the
    record id of a sealed entry is on no other entry; the first entry of each file that repeats one
    is reported.
    ``from_genesis`` and ``from_anchor`` say where the set starts: neither is set when the first
    file starts at a later seq without an anchor, so entries before it are not covered.

    ``tenant``, ``platform``, ``source_public_keys`` and ``imported_through`` are those of
    :func:`verify_export` and apply to every file. The files must name one chain in one form.

    Raises :class:`ExportError` for an empty list or a bare string or bytes (pass a list of
    paths).
    """
    if isinstance(paths_or_lines, (str, bytes, os.PathLike)):
        raise ExportError("verify_exports takes a list of files, not one path or string")
    sources = list(paths_or_lines)
    if not sources:
        raise ExportError("verify_exports needs at least one file")
    name = _expected_chain(tenant, platform)
    keys = _trust(checkpoint_public_keys, name, source_public_keys, imported_through)
    parsed = [_parse(_read_text(src)) for src in sources]
    chains = [_chain_of(p[0], name, keys) for p in parsed]
    files = tuple(
        _verify_parsed(
            p,
            chain,
            keys,
            allow_unsigned_tail=allow_unsigned_tail and i == len(parsed) - 1,
            allow_empty=allow_empty,
        )
        for i, (p, chain) in enumerate(zip(parsed, chains, strict=True))
    )
    links = tuple(_link(parsed, chains))
    # Files that link are one log of one form, so what one of them proves holds for all.
    if not links and _form_signed(chains[0], files):
        files = tuple(
            replace(f, chain=chain.report(True)) for f, chain in zip(files, chains, strict=True)
        )
    first = files[0]
    return ExportsReport(
        ok=all(f.ok for f in files) and not links,
        files=files,
        links=links,
        from_genesis=first.from_genesis,
        from_anchor=first.from_anchor,
        pruned_through=first.pruned_through,
    )


def _form_signed(chain: _Chain, files: tuple[ExportReport, ...]) -> bool:
    """Whether the signatures of ``files``, one file or several that link into one log, prove
    the form of ``chain`` (:attr:`ExportChain.form_signed`)."""
    first = files[0]
    signed = max((f.last_signed_seq for f in files if f.last_signed_seq is not None), default=None)
    if signed is None or not all(f.ok for f in files):
        return False
    if not chain.imported:
        # An imported chain's own rows could pass as a window of a native chain.
        return first.from_genesis
    # An anchor in the imported section counts only when a key of the source signed it.
    base = first.from_genesis if chain.base_seq == 0 else first.pruned_through == chain.base_seq
    return base and signed >= chain.v2_from_seq


def _link(
    parsed: list[tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]],
    chains: list[_Chain],
) -> list[LinkProblem]:
    out: list[LinkProblem] = []
    sealed = False
    for i in range(len(parsed) - 1):
        (a_header, a_entries, a_cps), (b_header, b_entries, _) = parsed[i], parsed[i + 1]

        def fail(reason: str, i: int = i) -> None:
            out.append(LinkProblem(i, i + 1, reason))

        a_name, b_name = _form_name(a_header), _form_name(b_header)
        if a_name != b_name:
            fail(
                f"the files are of different chains or forms: the earlier names {a_name}, the "
                f"later {b_name}"
            )
        for e in a_entries:
            sealed = _sealed_after(chains[i], sealed, e)
        clear = _clear_after(chains[i + 1], b_entries) if sealed else None
        if clear is not None:
            fail(
                "the log is encrypted from an earlier file on, and the later file's entry at seq "
                f"{clear['seq']} is in the clear"
            )
        if not a_entries or not b_entries:
            fail(
                "the earlier file holds no entries"
                if not a_entries
                else "the later file holds no entries"
            )
            continue
        last, first = a_entries[-1], b_entries[0]
        if last["seq"] + 1 != first["seq"]:
            fail(
                f"the seqs are not contiguous: the earlier file ends at seq {last['seq']}, the "
                f"later one starts at seq {first['seq']}"
            )
        elif first["prev_hash"] != last["entry_hash"]:
            fail(
                f"the later file's first entry (seq {first['seq']}) does not link to the earlier "
                f"file's last (its prev_hash is not the entry hash at seq {last['seq']})"
            )
        cp = next((c for c in a_cps if c["seq"] == last["seq"]), None)
        if cp is None:
            fail(
                f"the earlier file does not end at a checkpoint: none at its last seq {last['seq']}"
            )
        elif cp["head_hash"] != last["entry_hash"]:
            fail(
                f"the earlier file's checkpoint at its last seq {last['seq']} names another hash "
                "than its entry"
            )
        an = b_header.get("anchor")
        if an is not None and (
            an["through_seq"] != last["seq"] or an["through_hash"] != last["entry_hash"]
        ):
            fail(
                f"the later file's header anchor is through seq {an['through_seq']}, not the "
                f"earlier file's end at seq {last['seq']} and its hash"
            )
    out.extend(_repeated_ids([entries for _, entries, _ in parsed]))
    return out


def _canonical_id(record_id: Any) -> str | None:
    """The record id ``record_id`` in the spelling the server writes (lower case, with dashes),
    from any spelling of a UUID; ``None`` for what is none."""
    if not isinstance(record_id, str):
        return None
    digits = record_id.lower().removeprefix("urn:uuid:").strip("{}").replace("-", "")
    if re.fullmatch(r"[0-9a-f]{32}", digits) is None:
        return None
    return "-".join((digits[:8], digits[8:12], digits[12:16], digits[16:20], digits[20:]))


class _SealedIds:
    """The record ids that are on a sealed entry, each with whether an entry with it was passed.
    An id that is only on entries in the clear is not looked at."""

    def __init__(self, entries: Iterable[dict[str, Any]]) -> None:
        self._passed: dict[str, bool] = {
            e["record"]["id"]: False for e in entries if is_sealed(e["record"])
        }

    def other_spelling(self, e: dict[str, Any]) -> bool:
        """Whether a sealed entry is among the entries and the record id of ``e`` is not
        written as the server writes one: such an id could hide that it is the sealed one's."""
        record_id = e["record"].get("id")
        return bool(self._passed) and (record_id is None or _canonical_id(record_id) != record_id)

    def repeats(self, e: dict[str, Any]) -> bool:
        """Whether ``e`` has the record id of an entry passed before, one of all that have the
        id being sealed. Asked of every entry once, in order."""
        record_id = _canonical_id(e["record"].get("id"))
        if record_id is None or record_id not in self._passed:
            return False
        passed = self._passed[record_id]
        self._passed[record_id] = True
        return passed


def _repeated_ids(files: list[list[dict[str, Any]]]) -> list[LinkProblem]:
    """The first entry of each file whose record id an entry before it has too, one of all that
    have the id being sealed."""
    ids = _SealedIds(e for entries in files for e in entries)
    out: list[LinkProblem] = []
    for later, entries in enumerate(files):
        # Every entry is asked: the later files need to know which ids were passed.
        repeats = [e for e in entries if ids.repeats(e)]
        if not repeats:
            continue
        again = repeats[0]
        record_id = _canonical_id(again["record"]["id"])
        earlier, seq = next(
            (i, e["seq"])
            for i, entries in enumerate(files)
            for e in entries
            if _canonical_id(e["record"].get("id")) == record_id
        )
        places = (
            f"seq {seq} and seq {again['seq']} of the file"
            if earlier == later
            else f"seq {seq} of the earlier file and seq {again['seq']} of the later one"
        )
        out.append(
            LinkProblem(
                earlier,
                later,
                f"the record id {record_id} of a sealed entry is on two entries: {places}",
            )
        )
    return out


def _verify_parsed(
    export: tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]],
    chain: _Chain,
    keys: _Keys,
    *,
    allow_unsigned_tail: bool,
    allow_empty: bool,
) -> ExportReport:
    header, entries, cps = export
    _check_boundary(chain, entries)
    _check_base(chain, header, entries)

    first_seq = entries[0]["seq"] if entries else None
    last_seq = entries[-1]["seq"] if entries else None
    genesis_hash = chain.genesis_hash()
    from_genesis = first_seq == 1 and entries[0]["prev_hash"] == genesis_hash
    # An anchor in the header: checked here, and the walk starts where it says.
    anchor = header.get("anchor")
    bad_anchors: list[BadAnchor] = []
    if anchor is not None:
        reason = _version_problem(chain, anchor["through_seq"], anchor.get("tenant"))
        if reason is None:
            reason = _verify_anchor(anchor, keys)
        if reason is None:
            reason = _imported_by_own_key(chain, keys, anchor["through_seq"], anchor["kid"])
        if reason is None and anchor["through_seq"] + 1 != header["from"]:
            reason = (
                f"the header's anchor is through seq {anchor['through_seq']}, but the export "
                f"starts at {header['from']}"
            )
        if reason is None:
            record = next((e for e in entries if e["seq"] == anchor["prune_seq"]), None)
            if record is not None:
                reason = _check_prune_record(anchor, record)
        if reason is not None:
            bad_anchors.append(BadAnchor(anchor["through_seq"], reason))
    start_anchor = anchor if anchor is not None and not bad_anchors else None
    genesis = start_anchor is None and first_seq == 1
    from_anchor = (
        start_anchor is not None
        and bool(entries)
        and entries[0]["seq"] == start_anchor["through_seq"] + 1
        and entries[0]["prev_hash"] == start_anchor["through_hash"]
    )
    lo, hi = first_seq or 0, last_seq or 0
    inside = [c for c in cps if lo <= c["seq"] <= hi]

    # Hash chain.
    ok_hashes: dict[int, str] = {}
    wanted = {c["seq"] for c in inside}
    count = 0
    ok_count = 0
    last_ok: int | None = None
    first_bad: int | None = None
    sealed = 0
    clear_ended = False
    sealed_ids = _SealedIds(entries)
    expected_seq, expected_prev = 1, genesis_hash
    if start_anchor is not None:
        expected_seq = start_anchor["through_seq"] + 1
        expected_prev = start_anchor["through_hash"]
    for i, e in enumerate(entries):
        count += 1
        if i == 0 and not genesis and start_anchor is None:
            expected_seq, expected_prev = e["seq"], e["prev_hash"]
        good = (
            e["seq"] < _U64_MAX
            and e["seq"] == expected_seq
            and e["prev_hash"] == expected_prev
            and _names_its_chain(chain, e)
            and _hash_matches(e)
            and (not clear_ended or _may_follow(e) or _starts_own_section(chain, e))
            and not sealed_ids.other_spelling(e)
            and not sealed_ids.repeats(e)
        )
        if not good:
            first_bad = e["seq"]
            break
        last_ok = e["seq"]
        ok_count += 1
        sealed += is_sealed(e["record"])
        clear_ended = _sealed_after(chain, clear_ended, e)
        if e["seq"] in wanted:
            ok_hashes[e["seq"]] = e["entry_hash"]
        expected_seq, expected_prev = e["seq"] + 1, e["entry_hash"]
    chain_ok = first_bad is None

    # Checkpoints inside the entry window must match an entry hash.
    bad: list[BadCheckpoint] = []
    last_signed: int | None = None
    for cp in sorted(inside, key=lambda c: c["seq"]):
        reason = _verify_checkpoint_in(chain, cp, keys)
        if reason is not None:
            bad.append(BadCheckpoint(cp["seq"], reason))
            continue
        if cp["seq"] == 0:
            actual: str | None = genesis_hash if genesis else None
        else:
            actual = ok_hashes.get(cp["seq"])
        if actual is not None and actual == cp["head_hash"]:
            last_signed = cp["seq"] if last_signed is None else max(last_signed, cp["seq"])
        elif actual is not None:
            bad.append(BadCheckpoint(cp["seq"], "head hash differs from the log at that seq"))
        elif chain_ok and (last_ok is None or cp["seq"] > last_ok):
            bad.append(BadCheckpoint(cp["seq"], "log ends before this checkpoint (truncated)"))
    # Outside the window the signature is still checked.
    for cp in cps:
        if not lo <= cp["seq"] <= hi:
            reason = _verify_checkpoint_in(chain, cp, keys)
            if reason is not None:
                bad.append(BadCheckpoint(cp["seq"], reason))
    # Only a key of the source store vouches for the imported section of an imported chain.
    for cp in cps:
        reason = _imported_by_own_key(chain, keys, cp["seq"], cp["kid"])
        if reason is not None:
            bad = [b for b in bad if b.seq != cp["seq"]]
            bad.append(BadCheckpoint(cp["seq"], reason))
    # A source's key never signs past the imported section, so a valid checkpoint at or above
    # the first of the tenant's own rows is one of the tenant's.
    v2_from = chain.v2_from_seq
    holds_boundary = (
        first_seq is not None and last_seq is not None and first_seq <= v2_from <= last_seq
    )
    if chain.imported and holds_boundary and (last_signed is None or last_signed < v2_from):
        bad.append(
            BadCheckpoint(
                v2_from,
                f"no checkpoint signed by a key of the tenant's own covers seq {v2_from}, the "
                f"first of {chain.describe()}'s own rows (its `{TENANT_IMPORT_TOOL}` record): "
                "where the imported section ends must be vouched for by the tenant's own key, "
                "not by the export's header",
            )
        )

    if last_ok is not None and last_signed is not None:
        unsigned_tail = max(last_ok - last_signed, 0)
    elif last_ok is not None:
        unsigned_tail = ok_count
    else:
        unsigned_tail = 0

    if first_seq is not None and last_seq is not None:
        truncated = first_seq != header["from"] or last_seq < header["to"]
    else:
        truncated = header["to"] >= header["from"] and header["to"] > 0
    outside = sum(1 for e in entries if e["seq"] < header["from"] or e["seq"] > header["to"])
    tail_rejected = unsigned_tail > 0 and not allow_unsigned_tail
    # With no entry the file shows nothing of what the log holds.
    empty_rejected = not entries and not truncated and not allow_empty
    ok = (
        chain_ok
        and not bad
        and not bad_anchors
        and not truncated
        and outside == 0
        and not tail_rejected
        and not empty_rejected
    )
    report = ExportReport(
        ok=ok,
        entries=count,
        first_bad_seq=first_bad,
        checkpoints=len(cps),
        last_signed_seq=last_signed,
        unsigned_tail=unsigned_tail,
        bad_checkpoints=tuple(bad),
        first_seq=first_seq,
        last_seq=last_seq,
        from_genesis=from_genesis,
        truncated=truncated,
        outside_range=outside,
        unsigned_tail_rejected=tail_rejected,
        from_anchor=from_anchor,
        pruned_through=start_anchor["through_seq"] if start_anchor is not None else None,
        anchors=0 if anchor is None else 1,
        bad_anchors=tuple(bad_anchors),
        sealed_entries=sealed,
        empty_rejected=empty_rejected,
    )
    return replace(report, chain=chain.report(_form_signed(chain, (report,))))


def parse_shipped(
    path_or_lines: str | os.PathLike[str] | Iterable[str | bytes],
) -> list[ShippedLine]:
    """Parse a JSONL file of shipped checkpoints (``[audit.sink]`` file output).

    A line is the sink's envelope (``format``, ``checkpoint``, ``kid``, ``signature``,
    ``checkpoint_sha256``) or a bare checkpoint (an export's ``checkpoint`` line, or
    ``GET /admin/audit/checkpoint`` saved by an operator's own job). Blank lines are skipped,
    and so are values that have an ``anchor`` member and the format
    ``attenuo-shipped-anchor-v1`` (the signed anchor of a prune, which the sink ships with the
    checkpoints; :func:`parse_shipped_anchors` reads them). Anything else raises
    :class:`ExportError`. An envelope that disagrees with its own checkpoint is not an error
    here: the line carries ``inconsistency`` and :func:`cross_check` reports it. A checkpoint
    envelope relabelled with the anchor format is such a disagreement.
    """
    return _shipped_lines(_read_text(path_or_lines))


def _shipped_lines(text: str) -> list[ShippedLine]:
    out: list[ShippedLine] = []
    for n, raw in enumerate(text.split("\n"), start=1):
        line = raw.removesuffix("\r")
        if _is_blank(line):
            continue
        where = f"shipped checkpoints, line {n}"
        try:
            values = _line_values(line)
        except ValueError as e:
            raise ExportError(f"{where}: {e}") from e
        for obj in values:
            if not isinstance(obj, dict):
                raise ExportError(f"{where}: not a JSON object")
            # As Rust: only a value with an `anchor` member and the anchor format is an anchor.
            if "anchor" in obj and obj.get("format") == SHIPPED_ANCHOR_FORMAT:
                continue
            if "checkpoint" in obj:
                _need(obj, where, format="str", kid="str", signature="str", checkpoint_sha256="str")
                _public_url(obj, where)
                if not isinstance(obj["checkpoint"], dict):
                    raise ExportError(f"{where}: `checkpoint` must be an object")
                cp = _cp_members(_checkpoint(obj["checkpoint"], where))
                out.append(ShippedLine(n, cp, _inconsistency(obj, cp)))
            else:
                kind = obj.pop("type", "checkpoint")
                if kind != "checkpoint":
                    raise ExportError(f"{where}: not a checkpoint line (type {json.dumps(kind)})")
                out.append(ShippedLine(n, _cp_members(_checkpoint(obj, where))))
    return out


def parse_shipped_anchors(
    path_or_lines: str | os.PathLike[str] | Iterable[str | bytes],
) -> list[ShippedAnchor]:
    """Every shipped prune anchor of a shipped file: the values of a line that have an
    ``anchor`` member, with their 1-based line number. Other lines are skipped. Objects written
    back to back on one line (S3 objects joined with ``cat``) are each read.

    Raises :class:`ExportError` naming the line when a line cannot be read, since it may hold an
    anchor (it is not JSON, has an object with a member twice, or is nested too deeply), or when
    a value with an ``anchor`` member is not a shipped anchor (a member missing or of the wrong
    type). An envelope that disagrees with its
    anchor is not an error here: :func:`cross_check` reports it.
    """
    return _shipped_anchors(_read_text(path_or_lines))


def _shipped_anchors(text: str) -> list[ShippedAnchor]:
    out: list[ShippedAnchor] = []
    for n, raw in enumerate(text.split("\n"), start=1):
        line = raw.removesuffix("\r")
        if _is_blank(line):
            continue
        where = f"shipped anchors, line {n}"
        try:
            values = _line_values(line)
        except ValueError as e:
            raise ExportError(f"{where}: {e}") from e
        for obj in values:
            if not isinstance(obj, dict) or "anchor" not in obj:
                continue
            _need(obj, where, format="str", kid="str", signature="str", anchor_sha256="str")
            _public_url(obj, where)
            a = _anchor(obj["anchor"], f"{where}: anchor")
            out.append(
                ShippedAnchor(
                    line=n,
                    anchor=_anchor_members(a),
                    format=obj["format"],
                    kid=obj["kid"],
                    signature=obj["signature"],
                    anchor_sha256=obj["anchor_sha256"],
                    public_url=obj.get("public_url"),
                )
            )
    return out


def _public_url(obj: Mapping[str, Any], where: str) -> None:
    if obj.get("public_url") is not None and not isinstance(obj["public_url"], str):
        raise ExportError(f"{where}: `public_url` must be a string")


def _anchor_members(a: Mapping[str, Any]) -> dict[str, Any]:
    out = {k: a.get(k) for k in _ANCHOR_FIELDS}
    if a.get("tenant") is not None:
        out["tenant"] = a["tenant"]
    return out


def _tenant_member(v: Mapping[str, Any]) -> bytes:
    """The ``tenant`` member with its comma before it, or nothing when there is none."""
    tenant = v.get("tenant")
    return b"" if tenant is None else b',"tenant":' + rfc8785.dumps(tenant)


def _digest_or_none(digest: Callable[[Mapping[str, Any]], str], v: Mapping[str, Any]) -> str | None:
    """``digest(v)``, or ``None`` when ``v`` has no canonical JSON (text with a lone surrogate),
    so that no stated digest matches it."""
    try:
        return digest(v)
    except rfc8785.CanonicalizationError:
        return None


def _anchor_sha256(a: Mapping[str, Any]) -> str:
    """Hex SHA-256 of the RFC 8785 canonical JSON of the anchor's members."""
    # Members in code-unit order; the integers by hand, as in `_checkpoint_sha256`.
    data = (
        b'{"archive_sha256":%s,"at":%s,"kid":%s,"previous_through_seq":%s,'
        b'"prune_entry_hash":%s,"prune_seq":%d,"signature":%s%s,"through_hash":%s,'
        b'"through_seq":%d}'
        % (
            rfc8785.dumps(a.get("archive_sha256")),
            rfc8785.dumps(a["at"]),
            rfc8785.dumps(a["kid"]),
            _opt_uint(a.get("previous_through_seq")),
            rfc8785.dumps(a["prune_entry_hash"]),
            a["prune_seq"],
            rfc8785.dumps(a["signature"]),
            _tenant_member(a),
            rfc8785.dumps(a["through_hash"]),
            a["through_seq"],
        )
    )
    return hashlib.sha256(data).hexdigest()


def _cp_members(c: Mapping[str, Any]) -> dict[str, Any]:
    out = {k: c[k] for k in _CP_FIELDS}
    if c.get("tenant") is not None:
        out["tenant"] = c["tenant"]
    return out


def _checkpoint_sha256(cp: Mapping[str, Any]) -> str:
    """Hex SHA-256 of the RFC 8785 canonical JSON of the checkpoint's members."""
    # Members in code-unit order; `seq` by hand since `rfc8785` refuses integers beyond 2**53.
    data = b'{"at":%s,"head_hash":%s,"kid":%s,"seq":%d,"signature":%s%s}' % (
        rfc8785.dumps(cp["at"]),
        rfc8785.dumps(cp["head_hash"]),
        rfc8785.dumps(cp["kid"]),
        cp["seq"],
        rfc8785.dumps(cp["signature"]),
        _tenant_member(cp),
    )
    return hashlib.sha256(data).hexdigest()


def _inconsistency(env: Mapping[str, Any], cp: Mapping[str, Any]) -> str | None:
    if env["format"] != SHIPPED_FORMAT:
        return f"unsupported format `{env['format']}`"
    if env["kid"] != cp["kid"] or env["signature"] != cp["signature"]:
        return "`kid` or `signature` differs from the checkpoint's own"
    if env["checkpoint_sha256"] != _digest_or_none(_checkpoint_sha256, cp):
        return "`checkpoint_sha256` does not match the checkpoint"
    return None


def cross_check(
    export: str | os.PathLike[str] | Iterable[str | bytes],
    shipped: str | os.PathLike[str] | Iterable[str | bytes],
    *,
    checkpoint_public_keys: Mapping[str, Any],
    expect_head: bool = False,
) -> CrossCheckReport:
    """Compare an audit export with checkpoints shipped off the host (SR-21).

    A signed checkpoint proves the log prefix ``1..=seq`` hashed to ``head_hash``, but it is
    signed with the server's own key: someone who holds the host and that key can rewrite the
    log and sign fresh checkpoints, and the export then verifies. A copy of the original
    checkpoint that already left the host (the checkpoint sink) is what they cannot change.

    ``export`` and ``shipped`` are file paths or iterables of lines, as for
    :func:`verify_export`; ``checkpoint_public_keys`` is the same JWK Set or ``kid`` map. For each
    shipped checkpoint inside the export's declared range:

    - it must verify against the keys (a forged shipped copy would otherwise be trusted);
    - the export must hold a checkpoint at that seq, identical in every member: a different
      one was **signed again after shipping**, none at all means it was **deleted**;
    - the export's entry at that seq must hash to the shipped ``head_hash``.

    Two different shipped checkpoints for one seq are reported too, and so is an envelope whose
    ``kid``, ``signature`` or ``checkpoint_sha256`` disagrees with its checkpoint. A shipped
    checkpoint before the export's range is counted in ``below_range``; the one at the header
    anchor's ``through_seq`` must name the anchor's ``through_hash``.

    The shipped prune anchors of the same file are checked too, into ``anchors``
    (:class:`AnchorCheckReport`), as the Rust ``cross_check_anchors`` does. Each must verify
    and agree with its envelope. Then, for an anchor whose prune record (``prune_seq``) is at or
    before the export's last seq:

    - an anchor below the export's start is an older prune, accounted for;
    - the anchor of the boundary right before the export's start must be the header's anchor;
    - an anchor whose boundary is at or past the export's start says entries the export holds
      were pruned: the log was **rewound** (a restored backup, or the anchor row removed);
    - the export's entry at ``prune_seq``, when it holds one, must hash to the anchor's
      ``prune_entry_hash``.

    An anchor whose prune record is past the export's end is not checked, except when its
    boundary lies inside the export and is not its last entry: the export then holds entries a
    later prune removed. A header anchor that the file does not hold is a mismatch too.

    ``expect_head`` says that the export is to run to the head of the log. A shipped checkpoint
    past its end is then a mismatch (it must verify too), and so is an anchor whose prune record is
    past it. So is a shipped file with no checkpoint of an entry, since nothing in it shows how far
    the log ran. An export with no entry ends at seq 0, whatever range its header names, so every
    shipped checkpoint of an entry is past its end. An export that starts after the newest shipped
    checkpoint has to follow it: its header holds the anchor of the prune before it, or its first
    entry links to the one that checkpoint signs. Collect the shipped copies first and export after
    that: a checkpoint signed in between is past the export's end too.

    The check takes the default chain only. An export of a tenant's chain or of the platform
    chain raises :class:`ExportError`. A checkpoint or an anchor that names a tenant, in either
    file, is a mismatch.

    ``ok`` is true only when both checks pass. This does not replace :func:`verify_export`: run
    both.
    """
    keys = _Keys(_load_keys(checkpoint_public_keys))
    header, entries, cps = _parse(_read_text(export))
    if header.get("chain") is not None:
        raise ExportError(f"the export is of {_form_name(header)}: {_TENANT_REFUSED}")
    of_a_tenant = _export_of_a_tenant(header, cps)
    shipped_text = _read_text(shipped)
    lines = _shipped_lines(shipped_text)
    anchors = _check_anchors(
        header, entries, _shipped_anchors(shipped_text), keys, expect_head=expect_head
    )
    if of_a_tenant is not None:
        named = (of_a_tenant, *anchors.mismatches)
        anchors = replace(anchors, mismatches=named, ok=False)
    lo, hi = _range_of(header, entries, expect_head=expect_head)
    header_anchor = header.get("anchor")
    exported = {c["seq"]: _cp_members(c) for c in cps}
    entry_hashes = {e["seq"]: e["entry_hash"] for e in entries}
    first_by_seq: dict[int, ShippedLine] = {}
    mismatches: list[ShippedMismatch] = [] if of_a_tenant is None else [of_a_tenant]
    # One at seq 0 is of the empty log: it shows no entry.
    if expect_head and all(s.checkpoint["seq"] == 0 for s in lines):
        mismatches.append(
            ShippedMismatch(
                hi,
                0,
                "the shipped file holds no checkpoint of an entry, so nothing shows that the "
                "export runs to the head of the log",
            )
        )
    in_range = matched = beyond = below = 0
    for s in lines:
        cp = s.checkpoint
        seq = cp["seq"]

        def fail(reason: str, s: ShippedLine = s, seq: int = seq) -> None:
            mismatches.append(ShippedMismatch(seq, s.line, reason))

        if cp.get("tenant") is not None:
            fail(f"the shipped checkpoint names tenant `{cp['tenant']}`: {_TENANT_REFUSED}")
            continue
        if s.inconsistency is not None:
            fail(f"shipped envelope is inconsistent: {s.inconsistency}")
            continue
        prev = first_by_seq.get(seq)
        if prev is None:
            first_by_seq[seq] = s
        elif prev.checkpoint != cp:
            fail(
                "the sink holds two different checkpoints for this seq "
                f"(lines {prev.line} and {s.line}): "
                "the seq was signed again after the first was shipped"
            )
            continue
        # else: a retried delivery, same content
        if seq > hi:
            beyond += 1
            # Once for a checkpoint that was delivered twice.
            if expect_head and prev is None:
                why = _verify_checkpoint(cp, keys)
                if why is not None:
                    fail(f"shipped checkpoint does not verify: {why}")
                else:
                    fail(
                        f"it is past the export's end at seq {hi}, and the export is to run to "
                        "the head of the log: the export is cut short or older than this "
                        "checkpoint, or the log is shorter than what was shipped"
                    )
            continue
        if seq < lo and not (seq == 0 and lo <= 1):
            below += 1
            if header_anchor is not None and header_anchor["through_seq"] == seq:
                why = _verify_checkpoint(cp, keys)
                if why is not None:
                    fail(f"shipped checkpoint does not verify: {why}")
                elif cp["head_hash"] != header_anchor["through_hash"]:
                    fail(
                        "the shipped checkpoint at the anchor's through_seq names another hash "
                        "than the anchor (history rewritten before the prune)"
                    )
            continue
        in_range += 1
        why = _verify_checkpoint(cp, keys)
        if why is not None:
            fail(f"shipped checkpoint does not verify: {why}")
            continue
        problems: list[str] = []
        e = exported.get(seq)
        if e is None:
            problems.append("the export has no checkpoint at this seq (deleted after shipping)")
        elif e != cp:
            diff = [k for k in ("head_hash", "signature", "at", "kid") if e[k] != cp[k]]
            problems.append(
                "RE-SIGNED after shipping: the export's checkpoint at this seq differs in "
                + ", ".join(diff)
            )
        if seq > 0:
            h = entry_hashes.get(seq)
            if h is None:
                problems.append("the export has no entry at this seq")
            elif h != cp["head_hash"]:
                problems.append(
                    "the export's entry at this seq does not hash to the shipped head_hash "
                    "(history rewritten after shipping)"
                )
        if problems:
            fail("; ".join(problems))
        else:
            matched += 1
    if expect_head and entries and first_by_seq:
        newest = first_by_seq[max(first_by_seq)]
        why = _newest_before(header, entries[0], newest.checkpoint, keys)
        if why is not None:
            mismatches.append(ShippedMismatch(newest.checkpoint["seq"], newest.line, why))
    return CrossCheckReport(
        shipped=len(lines),
        in_range=in_range,
        matched=matched,
        beyond_range=beyond,
        last_shipped_seq=max((s.checkpoint["seq"] for s in lines), default=None),
        mismatches=tuple(mismatches),
        ok=not mismatches and anchors.ok,
        below_range=below,
        anchors=anchors,
    )


def _newest_before(
    header: Mapping[str, Any], first: Mapping[str, Any], cp: Mapping[str, Any], keys: _Keys
) -> str | None:
    """Why an export that starts with the entry ``first`` and is to run to the head of the log
    does not go on from ``cp``, the newest shipped checkpoint. ``None`` when that is not before the
    export's start (it is compared there) or is at seq 0 (it is of no entry), or when something ties
    the start to the log it is of: the header's own anchor, which has to be among the shipped ones,
    or a first entry that links to the one the checkpoint signs."""
    lo, seq = header["from"], cp["seq"]
    if seq >= lo or seq == 0:
        return None
    anchor = header.get("anchor")
    if anchor is not None and anchor["through_seq"] + 1 == lo:
        return None
    if seq + 1 == lo and first["prev_hash"] == cp["head_hash"]:
        why = _verify_checkpoint(cp, keys)
        return None if why is None else f"shipped checkpoint does not verify: {why}"
    return (
        f"it is the newest one shipped, the export starts after it, at seq {lo}, and nothing ties "
        "that start to it: an export that is to run to the head of the log holds the newest "
        "shipped checkpoint, or its first entry follows the one that checkpoint signs"
    )


def _range_of(
    header: Mapping[str, Any], entries: list[dict[str, Any]], *, expect_head: bool
) -> tuple[int, int]:
    """The first and the last seq of an export, as its header names them. One that is to run to the
    head of the log and holds no entry ends at seq 0: its header is not signed, and nothing in the
    file bears out the range it names."""
    return header["from"], 0 if expect_head and not entries else header["to"]


def _export_of_a_tenant(
    header: Mapping[str, Any], cps: list[dict[str, Any]]
) -> ShippedMismatch | None:
    """A mismatch at line 0 when a checkpoint or the header anchor of the export names a
    tenant."""
    signed = [(c["seq"], c.get("tenant")) for c in cps]
    anchor = header.get("anchor")
    if anchor is not None:
        signed.append((anchor["through_seq"], anchor.get("tenant")))
    for seq, tenant in signed:
        if tenant is not None:
            return ShippedMismatch(seq, 0, f"the export names tenant `{tenant}`: {_TENANT_REFUSED}")
    return None


def _check_anchors(
    header: Mapping[str, Any],
    entries: list[dict[str, Any]],
    shipped: list[ShippedAnchor],
    keys: _Keys,
    *,
    expect_head: bool,
) -> AnchorCheckReport:
    """The Rust ``cross_check_anchors_with``, rule for rule."""
    lo, hi = _range_of(header, entries, expect_head=expect_head)
    last = max(entries[-1]["seq"], hi) if entries else hi
    end = entries[-1]["seq"] if entries else None
    raw_header_anchor = header.get("anchor")
    header_anchor = None if raw_header_anchor is None else _anchor_members(raw_header_anchor)
    mismatches: list[ShippedMismatch] = []
    checked = matched = beyond = 0
    entry_hashes = {e["seq"]: e["entry_hash"] for e in entries}
    first_by_through: dict[int, ShippedAnchor] = {}
    header_seen = False
    for s in shipped:
        a = s.anchor
        through = a["through_seq"]

        def fail(reason: str, s: ShippedAnchor = s, through: int = through) -> None:
            mismatches.append(ShippedMismatch(through, s.line, reason))

        if a.get("tenant") is not None:
            fail(f"the shipped anchor names tenant `{a['tenant']}`: {_TENANT_REFUSED}")
            continue
        if s.format != SHIPPED_ANCHOR_FORMAT:
            fail(f"shipped envelope is inconsistent: unsupported format `{s.format}`")
            continue
        if s.kid != a["kid"] or s.signature != a["signature"]:
            fail(
                "shipped envelope is inconsistent: `kid` or `signature` differs from the "
                "anchor's own"
            )
            continue
        if s.anchor_sha256 != _digest_or_none(_anchor_sha256, a):
            fail("shipped envelope is inconsistent: `anchor_sha256` does not match the anchor")
            continue
        why = _verify_anchor(a, keys)
        if why is not None:
            fail(f"shipped anchor does not verify: {why}")
            continue
        prev = first_by_through.get(through)
        if prev is not None:
            if prev.anchor != a:
                fail(
                    "the sink holds two different anchors for this boundary "
                    f"(lines {prev.line} and {s.line}): the log was pruned through this seq twice"
                )
            continue  # else: a retried delivery, same content, counted once
        first_by_through[through] = s
        # The boundary right before the export's start: its header's anchor, wherever the
        # export ends.
        at_start = through + 1 == lo
        past_end = a["prune_seq"] > last
        past_the_head = (
            f"the record of this prune is at seq {a['prune_seq']}, past the export's end at seq "
            f"{last}, and the export is to run to the head of the log: the export is cut short or "
            "older than this prune, or the log is shorter than what was shipped"
        )
        if past_end and not at_start:
            # An archive ends at its prune's boundary; a boundary strictly inside the export
            # says the export holds entries that a later prune removed.
            if lo <= through <= last and through != end:
                checked += 1
                fail(
                    f"the shipped prune through seq {through} (its record at seq "
                    f"{a['prune_seq']} is past this export's end at seq {last}) has its "
                    "boundary inside this export: the export was taken before that prune, or "
                    "the log was rewound to before it; check an export taken now"
                )
                continue
            beyond += 1
            if expect_head:
                fail(past_the_head)
            continue
        checked += 1
        # The export holds the record of this prune: it is the one the anchor signs.
        held = entry_hashes.get(a["prune_seq"])
        another_record = held is not None and held != a["prune_entry_hash"]
        not_that_record = (
            f"the export's entry at seq {a['prune_seq']} is not the record of this prune that the "
            "shipped anchor signs (history rewritten after shipping)"
        )
        if through + 1 < lo:
            if another_record:
                fail(not_that_record)
            else:
                matched += 1
        elif at_start:
            header_seen = True
            if header_anchor is None:
                fail(
                    "the export starts right after this shipped anchor's boundary, but its "
                    "header carries no anchor"
                )
            elif header_anchor == a and past_end and expect_head:
                fail(past_the_head)
            elif header_anchor == a and another_record:
                fail(not_that_record)
            elif header_anchor == a:
                matched += 1
            else:
                fail(
                    "the export's header carries another anchor for this boundary than the "
                    "one shipped"
                )
        else:
            fail(
                f"REWOUND: the shipped anchor says the log was pruned through seq {through}, "
                f"but the export holds entries from seq {lo} (a restored backup, or the anchor "
                "row removed)"
            )
    if header_anchor is not None and not header_seen:
        mismatches.append(
            ShippedMismatch(
                header_anchor["through_seq"],
                0,
                "the export's header anchor is not in the shipped file (it was not shipped, or "
                "the file is incomplete)",
            )
        )
    return AnchorCheckReport(
        shipped=len(shipped),
        checked=checked,
        matched=matched,
        beyond_range=beyond,
        mismatches=tuple(mismatches),
        ok=not mismatches,
    )


# ---- chains ------------------------------------------------------------------------


@dataclass(frozen=True)
class _Chain:
    """The chain a file is verified as, in the form its header gives."""

    #: ``None`` for the default chain.
    tenant: str | None = None
    genesis_version: int = 2
    base_seq: int = 0
    v2_from_seq: int = 1

    @property
    def imported(self) -> bool:
        return self.tenant is not None and self.genesis_version == 1

    def describe(self) -> str:
        if self.tenant is None:
            return "the default chain"
        return f"the chain of tenant `{self.tenant}`"

    def genesis_hash(self) -> str:
        """The ``prev_hash`` of the entry at seq 1."""
        if self.tenant is None or self.imported:
            return GENESIS_HASH
        return hashlib.sha256(rfc8785.dumps([_GENESIS_V2, self.tenant])).hexdigest()

    def tenant_at(self, seq: int) -> str | None:
        """The tenant a record, a checkpoint or an anchor at ``seq`` names: none in the default
        chain and in an imported section."""
        if self.imported and seq < self.v2_from_seq:
            return None
        return self.tenant

    def report(self, form_signed: bool) -> ExportChain | None:
        if self.tenant is None:
            return None
        return ExportChain(
            tenant=self.tenant,
            genesis_version=self.genesis_version,
            base_seq=self.base_seq,
            v2_from_seq=self.v2_from_seq,
            form_signed=form_signed,
        )


def _name_problem(name: str) -> str | None:
    """Why ``name`` is not a tenant's name, or ``None``."""
    if name in (_DEFAULT_TENANT, _PLATFORM):
        return f"the tenant name `{name}` is reserved"
    if name.startswith("attenuo"):
        return "tenant names that start with `attenuo` are reserved"
    if _TENANT_NAME.fullmatch(name) is None:
        return "a tenant name is 1 to 40 characters of a-z, 0-9 and `-`, and starts with a letter"
    return None


def _expected_chain(tenant: Any, platform: Any) -> str | None:
    """The name of the chain the caller asks for; ``None`` for the default chain."""
    if not isinstance(platform, bool):
        raise ExportError("`platform` must be a bool")
    if tenant is not None and not isinstance(tenant, str):
        raise ExportError("`tenant` must be a string")
    if platform:
        if tenant is not None:
            raise ExportError("give `tenant` or `platform`, not both")
        return _PLATFORM
    if tenant is None or tenant == _DEFAULT_TENANT:
        return None
    problem = _name_problem(tenant)
    if problem is not None:
        raise ExportError(f"`tenant`: {problem}")
    return str(tenant)


def _header_chain(c: Any) -> _Chain:
    """The ``chain`` member of a header, checked: a name and a form a store can hold."""
    if not isinstance(c, dict):
        raise ExportError("header: `chain` must be an object")
    for member in c:
        if member not in _CHAIN_FIELDS:
            raise ExportError(f"header chain: unknown member `{member}`")
    _need(
        c, "header chain", tenant="str", genesis_version="uint", base_seq="uint", v2_from_seq="uint"
    )
    chain = _Chain(c["tenant"], c["genesis_version"], c["base_seq"], c["v2_from_seq"])
    problem = None if chain.tenant == _PLATFORM else _name_problem(c["tenant"])
    if problem is not None:
        raise ExportError(f"the header's chain `{chain.tenant}`: {problem}")
    native = (chain.genesis_version, chain.base_seq, chain.v2_from_seq) == (2, 0, 1)
    imported = (
        chain.genesis_version == 1
        and chain.base_seq < chain.v2_from_seq - 1
        and chain.v2_from_seq - 1 <= _IMPORTED_HEAD_MAX
    )
    if not native and not imported:
        raise ExportError(f"the header's {_form(c)} is not the form of a chain")
    if imported and chain.tenant == _PLATFORM:
        raise ExportError("the platform chain is never an imported chain")
    return chain


def _form(c: Mapping[str, Any]) -> str:
    return (
        f"genesis_version {c['genesis_version']}, base_seq {c['base_seq']}, "
        f"v2_from_seq {c['v2_from_seq']}"
    )


def _form_name(header: Mapping[str, Any]) -> str:
    """The chain a checked header names, with its form."""
    c = header.get("chain")
    if c is None:
        return "the default chain"
    return f"the chain `{c['tenant']}` in the form {_form(c)}"


def _chain_of(header: Mapping[str, Any], name: str | None, keys: _Keys) -> _Chain:
    """The chain ``name`` in the form the header gives. A header that names another chain is
    refused, and so is one that ends the imported section where the caller does not."""
    if header.get("chain") is None:
        chain = _Chain(name)
        if name is not None and header["format"] == EXPORT_FORMAT_V4:
            raise ExportError(
                f"a header of format `{EXPORT_FORMAT_V4}` without a `chain` member is of the "
                f"default chain, not of {chain.describe()} it is to be verified as"
            )
    else:
        chain = _header_chain(header["chain"])
        if chain.tenant != name:
            expected = "the default chain" if name is None else f"the chain `{name}`"
            how = "platform=True" if chain.tenant == _PLATFORM else f'tenant="{chain.tenant}"'
            raise ExportError(
                f"the export is of the chain `{chain.tenant}`, not of {expected} it was to be "
                f"verified as (verify it as that chain's: {how})"
            )
    if keys.imported_through is not None:
        if not chain.imported:
            raise ExportError(
                f"the header gives {chain.describe()} as a chain that is not imported, so "
                "`source_public_keys` vouches for nothing in it"
            )
        ends = chain.v2_from_seq - 1
        if ends != keys.imported_through:
            raise ExportError(
                f"the header says the imported section of {chain.describe()} ends at seq {ends}, "
                f"and `imported_through` says {keys.imported_through}: the header is not signed, "
                "so the source's keys vouch only for the section you state"
            )
    return chain


def _starts_own_section(chain: _Chain, e: dict[str, Any]) -> bool:
    """Whether ``e`` is the entry that the tenant's own section of an imported chain starts with: at
    the chain's ``v2_from_seq``, in the clear, and that tenant's ``tenant.import`` record. No entry
    of any other chain is. The entries before it are the source's."""
    r = e["record"]
    return (
        chain.imported
        and e["seq"] == chain.v2_from_seq
        and not is_sealed(r)
        and r.get("kind") == "admin"
        and r.get("server") == "attenuo"
        and r.get("tool") == TENANT_IMPORT_TOOL
        and r.get("reason") == "admin_action"
        and r.get("tenant") == chain.tenant
    )


def _sealed_after(chain: _Chain, sealed: bool, e: dict[str, Any]) -> bool:
    """Whether ``chain`` is sealed past its entry ``e``, when it is ``sealed`` before it: from the
    first entry that :func:`ends_clear_records`, in an imported chain since the tenant's own section
    started."""
    if _starts_own_section(chain, e):
        return False
    return sealed or ends_clear_records(e["record"])


def _clear_after(chain: _Chain, entries: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The first of ``entries``, a file of ``chain`` that follows a sealed one, that may not be in
    the clear. Not past where the tenant's own section starts: from there the walk of the file
    itself says what may be."""
    for e in entries:
        if _starts_own_section(chain, e):
            return None
        if not _may_follow(e):
            return e
    return None


def _check_boundary(chain: _Chain, entries: list[dict[str, Any]]) -> None:
    """The first of an imported chain's own rows is its ``tenant.import`` record. Another record
    there means the header gives a form that is not the chain's."""
    if not chain.imported:
        return
    e = next((e for e in entries if e["seq"] == chain.v2_from_seq), None)
    if e is None:
        return
    if not _starts_own_section(chain, e):
        raise ExportError(
            f"the entry at seq {e['seq']}, where the export's header says {chain.describe()}'s "
            f"own rows start, is not the tenant's `{TENANT_IMPORT_TOOL}` record: the header gives "
            "a form that is not the chain's"
        )


def _check_base(chain: _Chain, header: Mapping[str, Any], entries: list[dict[str, Any]]) -> None:
    """The rows of an imported chain start right after ``base_seq``, and an anchor of its
    imported section is through ``base_seq``. The store never prunes inside that section, so
    anything else means the header gives a form that is not the chain's."""
    if not chain.imported:
        return
    below = next((e["seq"] for e in entries if e["seq"] <= chain.base_seq), None)
    if below is not None:
        raise ExportError(
            f"the export holds an entry at seq {below}, and its header says the rows of "
            f"{chain.describe()} start after seq {chain.base_seq}: the header gives a form that "
            "is not the chain's"
        )
    anchor = header.get("anchor")
    through = None if anchor is None else anchor["through_seq"]
    if through is not None and through < chain.v2_from_seq and through != chain.base_seq:
        raise ExportError(
            f"the header's anchor is through seq {through}, in the imported section of "
            f"{chain.describe()}, and the header says its rows start after seq {chain.base_seq}: "
            "the header gives a form that is not the chain's"
        )


def _names_its_chain(chain: _Chain, e: Mapping[str, Any]) -> bool:
    """Whether the record names the tenant its chain has at that seq, or none where the chain
    has none."""
    want = chain.tenant_at(e["seq"])
    if want is None:
        return "tenant" not in e["record"]
    return bool(e["record"].get("tenant") == want)


def _version_problem(chain: _Chain, seq: int, tenant: str | None) -> str | None:
    """Why a checkpoint or an anchor at ``seq`` that names ``tenant`` (``None``: version 1) is
    not one of ``chain``, or ``None``."""
    want = chain.tenant_at(seq)
    if want == tenant:
        return None
    if want is None:
        if chain.tenant is None:
            return f"a version 2 signature of tenant `{tenant}` is not one of the default chain"
        return (
            f"a version 2 signature of tenant `{tenant}` at seq {seq} is not one of the imported "
            f"section of the chain of tenant `{chain.tenant}`, which is version 1"
        )
    if tenant is None:
        return f"a version 1 signature is not one of the chain of tenant `{want}`"
    return f"a signature of tenant `{tenant}` is not one of the chain of tenant `{want}`"


def _imported_by_own_key(chain: _Chain, keys: _Keys, seq: int, kid: str) -> str | None:
    """Why a checkpoint or an anchor in the imported section, signed by a key that is not given
    as the source's, does not count, or ``None``."""
    if not chain.imported or seq >= chain.v2_from_seq or kid not in keys.own:
        return None
    return (
        f"seq {seq} is in the imported section of {chain.describe()} (below seq "
        f"{chain.v2_from_seq}), and the key `{kid}` that signed it is not given as a key of the "
        "source store: only the source's keys vouch for what the source held"
    )


# ---- parsing ------------------------------------------------------------------------------


def _may_follow(e: dict[str, Any]) -> bool:
    """Whether ``e`` may stand in a sealed log: it is sealed, or one of the clear records that
    may."""
    return is_sealed(e["record"]) or may_follow_sealed(e["record"])


def _hash_matches(e: dict[str, Any]) -> bool:
    try:
        return bool(entry_hash(e["seq"], e["prev_hash"], e["record"]) == e["entry_hash"])
    except (ValueError, TypeError, OverflowError, rfc8785.CanonicalizationError):
        return False


def _read_text(src: str | os.PathLike[str] | Iterable[str | bytes]) -> str:
    if isinstance(src, (str, os.PathLike)):
        try:
            with open(src, encoding="utf-8", newline="") as f:
                return f.read()
        except (OSError, UnicodeDecodeError) as e:
            raise ExportError(f"cannot read {os.fspath(src)}: {e}") from e
    out: list[str] = []
    for line in src:
        if isinstance(line, bytes):
            try:
                line = line.decode("utf-8")
            except UnicodeDecodeError as e:
                raise ExportError(f"line is not UTF-8: {e}") from e
        out.append(line if line.endswith("\n") else line + "\n")
    return "".join(out)


def _no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate member `{k}`")
        out[k] = v
    return out


def _no_const(name: str) -> Any:
    raise ValueError(f"`{name}` is not JSON")


def _int(text: str) -> int | float:
    """An integer of the file. ``-0`` stays a float, as in Rust: it is not an unsigned integer,
    and its canonical form is ``0`` either way."""
    return -0.0 if text == "-0" else int(text)


#: Arrays and objects inside each other in one JSON value, as in the Rust and TypeScript readers.
_MAX_DEPTH = 127
_TOO_DEEP = f"nested too deeply (more than {_MAX_DEPTH} arrays and objects inside each other)"
#: A bracket, or what decides whether one is inside a string: a quote, or an escape there.
_LEVEL_TOKEN = re.compile(r'["\[\]{}]|\\.')


def _check_depth(text: str, start: int, end: int) -> None:
    """Refuse ``text[start:end]``, known to be valid JSON, when it is nested deeper than
    :data:`_MAX_DEPTH`."""
    if text.count("[", start, end) + text.count("{", start, end) <= _MAX_DEPTH:
        return
    depth, in_string = 0, False
    for m in _LEVEL_TOKEN.finditer(text, start, end):
        c = m[0]
        if c == '"':
            in_string = not in_string
        elif in_string:
            continue
        elif c in ("[", "{"):
            depth += 1
            if depth > _MAX_DEPTH:
                raise ValueError(_TOO_DEEP)
        else:
            depth -= 1


def _loads(text: str) -> Any:
    value, end = _decode(text, _skip_ws(text, 0))
    end = _skip_ws(text, end)
    if end != len(text):
        raise json.JSONDecodeError("Extra data", text, end)
    return value


# The characters Rust's `str::trim` strips (Unicode White_Space), which decide a blank line in
# the Rust readers. `str.strip()` with no argument also strips U+001C..U+001F.
_RUST_WS = (
    "\t\n\x0b\x0c\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007"
    "\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"
)


def _is_blank(line: str) -> bool:
    """A blank line, as Rust's ``line.trim().is_empty()`` decides it."""
    return not line.strip(_RUST_WS)


_DECODER = json.JSONDecoder(object_pairs_hook=_no_dupes, parse_constant=_no_const, parse_int=_int)
_JSON_WS = re.compile(r"[ \t\n\r]*")


def _skip_ws(text: str, i: int) -> int:
    m = _JSON_WS.match(text, i)
    return m.end() if m else i


def _decode(text: str, start: int) -> tuple[Any, int]:
    """The JSON value of ``text`` at ``start``, and where it ends."""
    try:
        value, end = _DECODER.raw_decode(text, start)
    except RecursionError:
        raise ValueError("nested too deeply to read") from None
    _check_depth(text, start, end)
    return value, end


def _line_values(line: str) -> list[Any]:
    """The JSON values of one line: usually one, or several objects written back to back (S3
    objects joined with ``cat``, which adds no newline between them)."""
    out: list[Any] = []
    i, n = 0, len(line)
    while True:
        i = _skip_ws(line, i)
        if i >= n:
            return out
        value, i = _decode(line, i)
        out.append(value)


def _is_uint(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= _U64_MAX


def _need(obj: dict[str, Any], where: str, **types: str) -> None:
    for name, kind in types.items():
        v = obj.get(name)
        good = _is_uint(v) if kind == "uint" else isinstance(v, str)
        if not good:
            want = "a non-negative integer" if kind == "uint" else "a string"
            raise ExportError(f"{where}: `{name}` must be {want}")


def _refuse_opened(header: Any) -> None:
    """Refuse the header of an opened copy, before anything else is read of the file."""
    if isinstance(header, dict) and header.get("format") == _OPENED_FORMAT:
        raise ExportError(
            f"this file is an opened copy of an audit log (`{_OPENED_FORMAT}`, written by "
            "`attenuo audit export --open`): a copy to read, with its sealed records in the "
            "clear. It is no evidence, so it cannot be verified, linked or imported. Take an "
            "export without `--open`"
        )


def _parse(text: str) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    header: dict[str, Any] | None = None
    entries: list[dict[str, Any]] = []
    cps: list[dict[str, Any]] = []
    whole: Any = None
    if text.lstrip(_RUST_WS).startswith("{"):
        try:
            whole = _loads(text)
        except ValueError:
            whole = None
    if isinstance(whole, dict) and "type" not in whole:
        header = whole.get("header")
        _refuse_opened(header)
        raw_entries = whole.get("entries", [])
        raw_cps = whole.get("checkpoints", [])
        if not isinstance(raw_entries, list) or not isinstance(raw_cps, list):
            raise ExportError("`entries` and `checkpoints` must be arrays")
        entries = [_entry(e, f"entries[{i}]") for i, e in enumerate(raw_entries)]
        cps = [_checkpoint(c, f"checkpoints[{i}]") for i, c in enumerate(raw_cps)]
    else:
        for n, line in enumerate(text.split("\n"), start=1):
            line = line.removesuffix("\r")
            if _is_blank(line):
                continue
            where = f"line {n}"
            try:
                obj = _loads(line)
            except ValueError as e:
                raise ExportError(f"{where}: {e}") from e
            if not isinstance(obj, dict):
                raise ExportError(f"{where}: not a JSON object")
            kind = obj.get("type")
            if kind == "header":
                if header is not None:
                    raise ExportError(f"{where}: second header")
                _refuse_opened(obj)
                header = obj
            elif kind == "entry":
                entries.append(_entry(obj, where))
            elif kind == "checkpoint":
                cps.append(_checkpoint(obj, where))
            else:
                raise ExportError(f"{where}: unknown line type {kind!r}")
    if header is None:
        raise ExportError(
            "the export has no header line; the header declares the range of entries the file holds"
        )
    return _check_header(header, entries), entries, cps


def _check_header(h: Any, entries: list[dict[str, Any]]) -> dict[str, Any]:
    if not isinstance(h, dict):
        raise ExportError("the header must be an object")
    _need(h, "header", format="str", exported_at="str", **{"from": "uint", "to": "uint"})
    chain = h.get("chain")
    if h["format"] == "attenuo-audit-export-v1":
        raise ExportError(
            "export format `attenuo-audit-export-v1` was written by an earlier attenuo whose "
            "entry hashes were not RFC 8785 canonical; this version verifies only "
            f"`{EXPORT_FORMAT}`, `{EXPORT_FORMAT_V3}` and `{EXPORT_FORMAT_V4}` (export the log "
            "again with this version)"
        )
    if h["format"] == EXPORT_FORMAT:
        if chain is not None:
            raise ExportError(
                f"a header of format `{EXPORT_FORMAT}` (the default chain's) has no `chain` "
                f"member; an export of another chain is of format `{EXPORT_FORMAT_V3}`"
            )
    elif h["format"] == EXPORT_FORMAT_V3:
        if chain is None:
            raise ExportError(
                f"a header of format `{EXPORT_FORMAT_V3}` names its chain in a `chain` member, "
                "and this one has none"
            )
        _header_chain(chain)
    elif h["format"] == EXPORT_FORMAT_V4:
        # Without one it is the default chain's.
        if chain is not None:
            _header_chain(chain)
    else:
        raise ExportError(
            f"unsupported export format `{h['format']}` (expected `{EXPORT_FORMAT}`, "
            f"`{EXPORT_FORMAT_V3}` or `{EXPORT_FORMAT_V4}`)"
        )
    sealed = next((e for e in entries if is_sealed(e["record"])), None)
    if sealed is not None and h["format"] != EXPORT_FORMAT_V4:
        raise ExportError(
            f"the entry at seq {sealed['seq']} is sealed, and a file of format `{h['format']}` "
            "holds no sealed entry: an export of a range with one is of format "
            f"`{EXPORT_FORMAT_V4}`"
        )
    if h.get("filter") is not None:
        raise ExportError(
            "the export is filtered (its header has a `filter`), so its hash chain has gaps and "
            "nothing proves it is complete; verify an export taken without kind, chain_id, tool or "
            "decision filters, then filter that"
        )
    if h.get("anchor") is not None:
        _anchor(h["anchor"])
    return h


def _anchor(a: Any, where: str = "header anchor") -> dict[str, Any]:
    if not isinstance(a, dict):
        raise ExportError(
            "header: `anchor` must be an object"
            if where == "header anchor"
            else f"{where}: must be an object"
        )
    _need(
        a,
        where,
        through_seq="uint",
        through_hash="str",
        prune_seq="uint",
        prune_entry_hash="str",
        at="str",
        kid="str",
        signature="str",
    )
    if a.get("previous_through_seq") is not None and not _is_uint(a["previous_through_seq"]):
        raise ExportError(f"{where}: `previous_through_seq` must be a non-negative integer or null")
    if a.get("archive_sha256") is not None and not isinstance(a["archive_sha256"], str):
        raise ExportError(f"{where}: `archive_sha256` must be a string or null")
    _tenant_type(a, where)
    return a


def _tenant_type(obj: Mapping[str, Any], where: str) -> None:
    if obj.get("tenant") is not None and not isinstance(obj["tenant"], str):
        raise ExportError(f"{where}: `tenant` must be a string or null")


def _entry(e: Any, where: str) -> dict[str, Any]:
    if not isinstance(e, dict):
        raise ExportError(f"{where}: not a JSON object")
    _need(e, where, seq="uint", prev_hash="str", entry_hash="str")
    if not isinstance(e.get("record"), dict):
        raise ExportError(f"{where}: `record` must be an object")
    if is_sealed(e["record"]):
        problem = envelope_problem(
            e["record"], lambda name: name == _PLATFORM or _name_problem(name) is None
        )
        if problem is not None:
            raise ExportError(f"{where}: {problem}")
    return e


def _checkpoint(c: Any, where: str) -> dict[str, Any]:
    if not isinstance(c, dict):
        raise ExportError(f"{where}: not a JSON object")
    _need(c, where, seq="uint", head_hash="str", at="str", kid="str", signature="str")
    _tenant_type(c, where)
    return c


# ---- checkpoints --------------------------------------------------------------------------


@dataclass(frozen=True)
class _Keys:
    """The keys a file is checked with."""

    #: The chain's own keys.
    own: dict[str, bytes]
    #: The keys of the store an imported chain came from: they vouch for its imported section.
    source: dict[str, bytes] = field(default_factory=dict)
    #: The last imported seq, as the caller states it; set when source keys are given.
    imported_through: int | None = None


def _trust(own_src: Mapping[str, Any], name: str | None, source: Any, through: Any) -> _Keys:
    """The keys the caller gives, with the source store's keys apart."""
    own = _load_keys(own_src)
    if source is None and through is None:
        return _Keys(own)
    if source is None or through is None:
        raise ExportError(
            "give `source_public_keys` and `imported_through` together: the source's keys vouch "
            "only for the section you state"
        )
    if not isinstance(source, Mapping):
        raise ExportError("`source_public_keys` must be a mapping")
    if not _is_uint(through):
        raise ExportError("`imported_through` must be a non-negative integer")
    if name is None or name == _PLATFORM:
        which = "the default chain" if name is None else "the platform chain"
        raise ExportError(
            f"`source_public_keys` vouches for nothing in {which}: it is never imported"
        )
    keys = _Keys(own, _load_keys(source), through)
    both = next((kid for kid in keys.source if kid in own), None)
    if both is not None:
        raise ExportError(
            f"the key `{both}` is in both `checkpoint_public_keys` and `source_public_keys`: a "
            "source store's key vouches for the imported section only, so give it in "
            "`source_public_keys` alone"
        )
    return keys


def _load_keys(src: Mapping[str, Any]) -> dict[str, bytes]:
    keys: dict[str, bytes] = {}
    if "keys" in src and isinstance(src["keys"], list):
        for k in src["keys"]:
            if not isinstance(k, dict) or k.get("kty") != "OKP" or k.get("crv") != "Ed25519":
                continue
            kid, x = k.get("kid"), k.get("x")
            if isinstance(kid, str) and isinstance(x, str):
                raw = _raw_key(kid, x)
                # The server's kid is a digest of the key, so a kid that names another key is
                # a JWKS that was edited, or is not the server's.
                own = _key_id(raw)
                if kid != own:
                    raise ExportError(f"key `{kid}`: the kid is not the one of its `x` (`{own}`)")
                keys[kid] = raw
        return keys
    for kid, v in src.items():
        keys[str(kid)] = _raw_key(str(kid), v)
    return keys


def _raw_key(kid: str, v: Any) -> bytes:
    raw = b64url_decode(v) if isinstance(v, str) else bytes(v) if isinstance(v, bytes) else None
    if raw is None or len(raw) != 32:
        raise ExportError(f"key `{kid}`: an Ed25519 public key is 32 bytes (raw, or base64url)")
    # Under a key of small order some signatures verify for every message.
    if _is_weak_ed25519_key(raw):
        raise ExportError(
            f"key `{kid}`: a point of small order or not canonically encoded, refused"
        )
    return raw


#: The DER prefix of an Ed25519 SubjectPublicKeyInfo; the raw 32-byte key follows it.
_SPKI_ED25519 = bytes.fromhex("302a300506032b6570032100")


def _key_id(raw: bytes) -> str:
    """The server's ``kid`` of a raw 32-byte Ed25519 public key: the base64url (no padding)
    of the first 16 bytes of the SHA-256 of its SubjectPublicKeyInfo DER."""
    digest = hashlib.sha256(_SPKI_ED25519 + raw).digest()[:16]
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def _verify_checkpoint_in(chain: _Chain, cp: Mapping[str, Any], keys: _Keys) -> str | None:
    """``None`` when ``cp`` is of the version and tenant ``chain`` has at its seq and its
    signature verifies, else why not."""
    problem = _version_problem(chain, cp["seq"], cp.get("tenant"))
    return problem if problem is not None else _verify_checkpoint(cp, keys)


def _verify_checkpoint(cp: Mapping[str, Any], keys: _Keys) -> str | None:
    """``None`` when the signature verifies, else why not. The payload is the RFC 8785 JSON of
    ``[seq, head_hash, at, kid]``, framed with the checkpoint context. A checkpoint that names a
    tenant is of version 2: its payload starts with the context and the tenant."""
    members = [cp["seq"], cp["head_hash"], cp["at"], cp["kid"]]
    return _verify_signed(cp, (_CHECKPOINT_CONTEXT, _CHECKPOINT_CONTEXT_V2), members, keys)


def _opt_uint(v: Any) -> bytes:
    return b"null" if v is None else b"%d" % v


def _verify_anchor(a: Mapping[str, Any], keys: _Keys) -> str | None:
    """``None`` when the anchor's signature verifies, else why not. The payload is the RFC 8785
    JSON of ``[through_seq, through_hash, prune_seq, prune_entry_hash, previous_through_seq,
    archive_sha256, at, kid]``, framed with the anchor context, with the context and the tenant
    first when the anchor names one, as in :func:`_verify_checkpoint`."""
    members = [
        a["through_seq"],
        a["through_hash"],
        a["prune_seq"],
        a["prune_entry_hash"],
        a.get("previous_through_seq"),
        a.get("archive_sha256"),
        a["at"],
        a["kid"],
    ]
    return _verify_signed(a, (_ANCHOR_CONTEXT, _ANCHOR_CONTEXT_V2), members, keys)


def _check_prune_record(a: Mapping[str, Any], e: Mapping[str, Any]) -> str | None:
    """``None`` when ``e`` is the anchor's prune record: at ``prune_seq``, hashing to
    ``prune_entry_hash`` (the file's hash, which the chain walk checks), an allowed admin record
    of :data:`PRUNE_TOOL` by the server, whose ``arguments_digest`` is that of the anchor's
    values. Of a sealed entry, only that it is an allowed admin record is checked besides the
    hash, which the anchor's signature covers."""
    r = e["record"]
    if e["seq"] != a["prune_seq"] or e["entry_hash"] != a["prune_entry_hash"]:
        return "the entry at prune_seq does not hash to prune_entry_hash"
    if is_sealed(r):
        if r["kind"] == "admin" and r["decision"] == "allow":
            return None
        return "the sealed entry at prune_seq is not an allowed admin record"
    if (
        r.get("kind") != "admin"
        or r.get("tool") != PRUNE_TOOL
        or r.get("server") != "attenuo"
        or r.get("decision") != "allow"
    ):
        return f"the entry at prune_seq is not an allowed `{PRUNE_TOOL}` admin record"
    # `sha256_json` of {through_seq, through_hash, previous_through_seq, archive_sha256}, keys
    # in RFC 8785 order; the integers written by hand as in `entry_hash`.
    args = b'{"archive_sha256":%s,"previous_through_seq":%s,"through_hash":%s,"through_seq":%d}' % (
        rfc8785.dumps(a.get("archive_sha256")),
        _opt_uint(a.get("previous_through_seq")),
        rfc8785.dumps(a["through_hash"]),
        a["through_seq"],
    )
    if r.get("arguments_digest") != hashlib.sha256(args).hexdigest():
        return "the prune record's arguments digest does not match the anchor"
    return None


def _verify_signed(
    signed: Mapping[str, Any], contexts: tuple[str, str], members: list[Any], keys: _Keys
) -> str | None:
    """``None`` when the signature of ``signed`` (a checkpoint or an anchor) verifies, else why
    not. ``contexts`` are those of versions 1 and 2, and ``members`` the rest of the signed
    array."""
    kid, tenant = signed["kid"], signed.get("tenant")
    if tenant is None:
        context = contexts[0]
    else:
        if kid in keys.source:
            return (
                f"the key `{kid}` is trusted for the imported section only, not for a version 2 "
                "payload"
            )
        context = contexts[1]
        members = [context, tenant, *members]
    key = keys.source.get(kid) or keys.own.get(kid)
    if key is None:
        return f"unknown signing key `{kid}`"
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as e:  # pragma: no cover - depends on the environment
        raise ExportError(
            "checking checkpoint signatures needs the `cryptography` package "
            "(pip install 'attenuo[verify]')"
        ) from e
    try:
        # The integers by hand, as in `entry_hash`.
        payload = b"[%s]" % b",".join(
            b"%d" % m if isinstance(m, int) else rfc8785.dumps(m) for m in members
        )
    except rfc8785.CanonicalizationError:
        # Text with a lone surrogate has no canonical JSON, so nothing can have signed it.
        return "signature does not verify"
    sig = b64url_decode(signed["signature"])
    ctx = context.encode()
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(
            sig or b"", struct.pack(">I", len(ctx)) + ctx + payload
        )
    except (InvalidSignature, ValueError):
        return "signature does not verify"
    return None
