"""Sealed entries of an audit export, as they are read without the key (ADR-0040 section 2). It
follows the Rust ``seal::RecordEnvelope::parse`` and ``sealed_log``: which ``record`` is an
envelope, which clear records may stand in a sealed log, and from which record on a log is
sealed."""

from __future__ import annotations

import base64
import binascii
import calendar
import hashlib
import re
from collections.abc import Callable, Mapping
from typing import Any

import rfc8785

ENTRY_HASH_SEALED_VERSION = "attenuo-audit-entry-v3"

_SEALED_RECORD = "attenuo-sealed-record-v1"
_ENABLE_TOOL = "encryption.enable"
#: The tools of the record of a key taken into use, and those of the records about an outage of the
#: keys, which have the same form.
_KEY_RECORD_TOOLS = ("encryption.dek_created", "encryption.index_key_created")
_KEY_STATE_TOOLS = (
    "encryption.key_unreachable",
    "encryption.key_withdrawn",
    "encryption.key_restored",
)
#: The tool of the record that every key was wrapped again, which has that form too.
_REWRAP_TOOL = "encryption.rewrap"
_KEY_UNAVAILABLE_REASON = "encryption_key_unavailable"
_REVOKE_TOOL = "admin.lease.revoke"
_KINDS = (
    "decision",
    "exchange",
    "root_token",
    "lease_renew",
    "lease_revoke",
    "admin",
    "tool_result",
    "approval_request",
    "approval_grant",
    "search",
)
_STRINGS = frozenset(
    {"at", "ct", "decision", "dek", "id", "ix", "kind", "nonce"}
    | {"reason", "sealed", "server", "subject", "tool"}
)
_LISTS = frozenset({"agents", "leases"})
_OPTIONAL = frozenset({"chain_id", "tenant"})
_KEY_INFO = frozenset(
    {"key_id", "commitment", "kek_backend", "kek_ref", "kek_version", "node", "epoch", "made_at"}
)
_KEY_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_TAG = re.compile(r"t1:[0-9a-f]{32}")
_HEX_64 = re.compile(r"[0-9a-f]{64}")
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_BACKEND = re.compile(r"[a-z0-9-]{1,32}")
_NODE = re.compile(r"[!-~]{1,64}/[0-9a-f]{32}")
_ADMIN = re.compile(r"urn:attenuo:admin(?::[A-Za-z0-9._:-]{1,256})?")
_OPERATOR = re.compile(r"urn:attenuo:admin:[a-z0-9._-]{1,64}")
_B64URL = re.compile(r"[A-Za-z0-9_-]*")
_TIME = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
    r"(?:\.[0-9]{0,8}[1-9])?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)
_SURROGATE = re.compile("[\ud800-\udfff]")
_MAX_SAFE = 2**53 - 1


def b64url_decode(text: str) -> bytes | None:
    """Strict unpadded base64url: no padding, no stray characters, no non-zero trailing bits."""
    if not _B64URL.fullmatch(text) or len(text) % 4 == 1:
        return None
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        return None
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode() != text:
        return None
    return raw


def _is_time(text: str) -> bool:
    """A time as a record writes it: RFC 3339, ``Z`` for UTC, no zero at the end of its
    fraction."""
    m = _TIME.fullmatch(text)
    if m is None or text.endswith(("+00:00", "-00:00")):
        return False
    year, month, day = (int(g) for g in m.groups())
    if not 1 <= month <= 12:
        return False
    days = (31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[month - 1]
    return 1 <= day <= days + (month == 2 and calendar.isleap(year))


def _strings(v: Any) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def is_sealed(record: Mapping[str, Any]) -> bool:
    """The ``record`` of an entry is sealed: it has a member ``sealed``, whatever that holds."""
    return "sealed" in record


def envelope_problem(record: Mapping[str, Any], is_tenant: Callable[[str], bool]) -> str | None:
    """Why a ``record`` with a member ``sealed`` is not an envelope, or ``None``. ``is_tenant``
    says whether a text is the name of a tenant or of the platform chain."""
    if record["sealed"] != _SEALED_RECORD:
        return "unknown sealed format"

    def bad(what: str) -> str:
        return f"not a sealed envelope: {what}"

    r = record
    formed = (
        _STRINGS | _LISTS <= r.keys() <= _STRINGS | _LISTS | _OPTIONAL
        and all(isinstance(r[k], str) for k in r.keys() - _LISTS)
        and all(_strings(r[k]) for k in _LISTS)
    )
    if not formed:
        return bad("members")
    if not (_KEY_ID.fullmatch(r["dek"]) and _KEY_ID.fullmatch(r["ix"])):
        return bad("key id")
    if "tenant" in r and not is_tenant(r["tenant"]):
        return bad("tenant")
    if not all(_TAG.fullmatch(t) for t in (r["subject"], r["server"], r["tool"], *r["agents"])):
        return bad("tag")
    if len(b64url_decode(r["nonce"]) or b"") != 12:
        return bad("nonce")
    if len(b64url_decode(r["ct"]) or b"") < 16:
        return bad("ciphertext")
    if not _UUID.fullmatch(r["id"]):
        return bad("id")
    if not _is_time(r["at"]):
        return bad("at")
    if r["kind"] not in _KINDS:
        return bad("kind")
    if r["decision"] not in ("allow", "deny"):
        return bad("decision")
    return None


def _uint(v: Any, low: int, high: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and low <= v <= high


def _is_key_info(v: Any) -> bool:
    """A key record's ``encryption`` member has every member a key's record has, each of its
    form."""
    if not isinstance(v, dict) or v.keys() != _KEY_INFO:
        return False
    texts = (
        (_KEY_ID, "key_id"),
        (_HEX_64, "commitment"),
        (_BACKEND, "kek_backend"),
        (_NODE, "node"),
    )
    ref = v["kek_ref"]
    return (
        all(isinstance(v[k], str) and form.fullmatch(v[k]) for form, k in texts)
        and isinstance(ref, str)
        and 1 <= len(ref) <= 512
        and "\0" not in ref
        and not _SURROGATE.search(ref)
        and _uint(v["kek_version"], 1, 2**32 - 1)
        and _uint(v["epoch"], 0, _MAX_SAFE)
        and isinstance(v["made_at"], str)
        and _is_time(v["made_at"])
    )


def _is_key_record_tool(tool: Any) -> bool:
    return tool in _KEY_RECORD_TOOLS or tool in _KEY_STATE_TOOLS or tool == _REWRAP_TOOL


def _plain_start(record: Mapping[str, Any]) -> dict[str, Any] | None:
    """The members every clear record has that this module makes again, with the id and the time of
    ``record`` and the rest empty; ``None`` when no such record can be ``record``."""
    rid, at = record.get("id"), record.get("at")
    if not (isinstance(rid, str) and _UUID.fullmatch(rid)):
        return None
    if not (isinstance(at, str) and _is_time(at)):
        return None
    if not _uint(record.get("chain_depth"), 0, 0):
        return None
    return {
        "id": rid,
        "at": at,
        "agents": [],
        "chain_depth": 0,
        "chain_digest": "",
        "leases": [],
        "server": "",
        "tool": "",
        "arguments_digest": "",
        "originating_subject": "",
    }


def _admin_action(tool: str, subject: str, arguments_digest: str) -> dict[str, Any]:
    """The members of an allowed admin record of the server with ``tool``."""
    return {
        "kind": "admin",
        "decision": "allow",
        "reason": "admin_action",
        "originating_subject": subject,
        "server": "attenuo",
        "tool": tool,
        "chain_digest": hashlib.sha256(b"null").hexdigest(),
        "arguments_digest": arguments_digest,
    }


def _same(record: Mapping[str, Any], want: dict[str, Any]) -> bool:
    try:
        return bool(rfc8785.dumps(dict(record)) == rfc8785.dumps(want))
    except (ValueError, TypeError, OverflowError, rfc8785.CanonicalizationError):
        return False


def may_follow_sealed(record: Mapping[str, Any]) -> bool:
    """Whether the clear ``record`` may stand in a sealed log: the record of a data key or an index
    key taken into use, one of the three about an outage of the keys, the one that they were
    wrapped again, or a denial or an operator's lease revocation recorded while the key was
    unavailable, each member for member. Its ``tenant`` is not looked at here."""
    want = _plain_start(record)
    if want is None:
        return False
    subject = record.get("originating_subject")
    by_admin = isinstance(subject, str) and _ADMIN.fullmatch(subject) is not None
    if "encryption" in record:
        info, tool = record["encryption"], record.get("tool")
        if not (_is_key_info(info) and by_admin and _is_key_record_tool(tool)):
            return False
        digest = hashlib.sha256(rfc8785.dumps(info)).hexdigest()
        want |= _admin_action(str(tool), str(subject), digest) | {"encryption": info}
    else:
        if not _strings(record.get("leases")):
            return False
        want["leases"] = record["leases"]
        if record.get("decision") == "deny":
            if record.get("kind") not in _KINDS:
                return False
            want |= {
                "kind": record["kind"],
                "decision": "deny",
                "reason": _KEY_UNAVAILABLE_REASON,
            }
            if "chain_id" in record:
                if not isinstance(record["chain_id"], str):
                    return False
                want["chain_id"] = record["chain_id"]
        elif by_admin:
            want |= {
                "kind": "lease_revoke",
                "decision": "allow",
                "reason": "admin_action",
                "originating_subject": subject,
                "server": "attenuo",
                "tool": _REVOKE_TOOL,
            }
        else:
            return False
    if "tenant" in record:
        want["tenant"] = record["tenant"]
    return _same(record, want)


def _is_enable_record(record: Mapping[str, Any]) -> bool:
    """Whether ``record`` says that the encryption of its log was turned on, member for member but
    for the digest of its arguments. Only the default chain has such a record."""
    want = _plain_start(record)
    subject, digest = record.get("originating_subject"), record.get("arguments_digest")
    if want is None or not (isinstance(subject, str) and _OPERATOR.fullmatch(subject)):
        return False
    if not isinstance(digest, str):
        return False
    return _same(record, want | _admin_action(_ENABLE_TOOL, subject, digest))


def ends_clear_records(record: Mapping[str, Any]) -> bool:
    """Whether a log is sealed from ``record`` on, so that no clear record may come after it but
    the ones :func:`may_follow_sealed` takes: it is sealed, or a clear record that a log has only
    since its encryption was turned on: the record of that, or of a key taken into use."""
    if is_sealed(record):
        return True
    tool = record.get("tool")
    if tool == _ENABLE_TOOL:
        return _is_enable_record(record)
    return tool in _KEY_RECORD_TOOLS and may_follow_sealed(record)
