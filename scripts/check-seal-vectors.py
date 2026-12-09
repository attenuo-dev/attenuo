#!/usr/bin/env python3
"""Check crates/attenuo-audit/tests/vectors/sealed-v1.json with a second implementation.

The vector file is made by the Rust test crates/attenuo-audit/tests/seal_vectors.rs. This
script checks it again with code that shares nothing with the Rust side: AES-256-GCM and HKDF
from the `cryptography` package (OpenSSL), HMAC and SHA-256 from the standard library, its
own RFC 8785 encoder and its own strict envelope parser. It recomputes every key, tag,
commitment, associated data, envelope and hash from the seeds; it checks that every
`must_not_parse` text is refused and every `must_not_open` envelope fails, each with the
error the file names; and it checks the number of entries, so an empty or cut file fails.

Usage: python3 scripts/check-seal-vectors.py [path]
Needs `cryptography` (CI installs the version pinned in
scripts/seal-vectors-requirements.txt). Exit status 0 when everything matches, 1 otherwise.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

DEFAULT = Path(__file__).resolve().parent.parent / "crates/attenuo-audit/tests/vectors/sealed-v1.json"

# The file's size. A change to the Rust generator that adds or removes entries changes these
# on purpose; a file that is cut or emptied fails here.
EXPECTED_COUNTS = {
    "deks": 5,
    "indexes": 5,
    "records": 2,
    "values": 5,
    "must_not_parse": 39,
    "must_not_open": 58,
}
EXPECTED_CHECKS = 216

RECORD_VERSION = "attenuo-sealed-record-v1"
VALUE_VERSION = "attenuo-sealed-value-v1"
MAX_ROW_KEY_INT = 2**53


class SealError(Exception):
    """A refusal, named as the Rust `SealError` variant."""

    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.name = name


# --- Canonical JSON (RFC 8785) for the values the vectors hold: no floats. ------------------


def canonical(value) -> str:
    if value is None or isinstance(value, bool):
        return json.dumps(value)
    if isinstance(value, int):
        if abs(value) > 2**53:
            raise ValueError("integer outside the exact range")
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(canonical(v) for v in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(canonical(k) + ":" + canonical(value[k]) for k in keys) + "}"
    raise TypeError(f"not canonicalizable: {type(value).__name__}")


# --- Primitives. ---------------------------------------------------------------------------


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hkdf(ikm: bytes, info: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info.encode()).derive(ikm)


def mac(k: bytes, msg: str) -> bytes:
    return hmac.new(k, msg.encode(), hashlib.sha256).digest()


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def strict_b64(text: str) -> bytes | None:
    """base64url without padding, and only the one text that encodes these bytes."""
    if not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        return None
    try:
        data = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        return None
    return data if b64(data) == text else None


def tag(tag_key: bytes, field: str, value: str) -> str:
    return "t1:" + mac(tag_key, canonical(["attenuo-tag-v1", field, value]))[:16].hex()


# --- Keys. -----------------------------------------------------------------------------------


class Dek:
    def __init__(self, entry: dict) -> None:
        self.name = entry["name"]
        self.tenant = entry["tenant"]
        self.dek_id = entry["dek_id"]
        self.material = sha256(entry["seed"].encode())
        self.info_aead = canonical(["attenuo-dek-aead-v1", self.tenant, self.dek_id])
        self.info_commit = canonical(["attenuo-dek-commit-v1", self.tenant, self.dek_id])
        self.okm_aead = hkdf(self.material, self.info_aead)
        self.okm_commit = hkdf(self.material, self.info_commit)
        self.commitment = mac(self.okm_commit, self.info_commit).hex()

    def check_commitment(self, expected: str) -> None:
        if not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise SealError("Invalid")
        if not hmac.compare_digest(self.commitment, expected):
            raise SealError("CommitmentMismatch")


class Index:
    def __init__(self, entry: dict) -> None:
        self.name = entry["name"]
        self.tenant = entry["tenant"]
        self.ix = entry["ix"]
        material = sha256(entry["seed"].encode())
        self.info_tag = canonical(["attenuo-index-tag-v1", self.tenant, self.ix])
        self.info_commit = canonical(["attenuo-index-commit-v1", self.tenant, self.ix])
        self.okm_tag = hkdf(material, self.info_tag)
        self.okm_commit = hkdf(material, self.info_commit)
        self.commitment = mac(self.okm_commit, self.info_commit).hex()

    def tag(self, field: str, value: str) -> str:
        return tag(self.okm_tag, field, value)


# --- The strict parser: the rules of RecordEnvelope::parse and ValueEnvelope::parse. --------


def is_id(text) -> bool:
    return isinstance(text, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", text) is not None


def is_tenant(text: str) -> bool:
    """A key's tenant: a tenant name, `default` or `platform`."""
    if text in ("default", "platform"):
        return True
    return re.fullmatch(r"[a-z][a-z0-9-]{0,39}", text) is not None and not text.startswith("attenuo")


def is_tag(text: str) -> bool:
    return re.fullmatch(r"t1:[0-9a-f]{32}", text) is not None


def has_lone_surrogate(value) -> bool:
    """A string, or a member name, holding an escaped half of a surrogate pair alone."""
    if isinstance(value, str):
        return any(0xD800 <= ord(ch) <= 0xDFFF for ch in value)
    if isinstance(value, list):
        return any(has_lone_surrogate(v) for v in value)
    if isinstance(value, dict):
        return any(has_lone_surrogate(k) or has_lone_surrogate(v) for k, v in value.items())
    return False


def load_json(text: str):
    """JSON as serde_json reads it, noting repeated members (the later one wins there too).

    serde_json refuses an escaped lone surrogate (`\\ud800`) where Python's reader keeps it,
    so it is refused here too.
    """
    duplicate = False

    def pairs(items):
        nonlocal duplicate
        out = {}
        for k, v in items:
            if k in out:
                duplicate = True
            out[k] = v
        return out

    def refuse(_):
        raise ValueError("not JSON")

    try:
        value = json.loads(text, object_pairs_hook=pairs, parse_constant=refuse)
    except ValueError:
        raise SealError("Malformed")
    if has_lone_surrogate(value):
        raise SealError("Malformed")
    return value, duplicate


RECORD_MEMBERS = {
    "agents": list, "at": str, "chain_id": (str, type(None)), "decision": str, "dek": str, "id": str,
    "ix": str, "kind": str, "leases": list, "reason": str, "sealed": str, "server": str,
    "subject": str, "tenant": (str, type(None)), "tool": str, "nonce": str, "ct": str,
}
RECORD_OPTIONAL = {"chain_id", "tenant"}
VALUE_MEMBERS = {"ct": str, "dek": str, "nonce": str, "sealed": str}


def check_members(obj: dict, members: dict, optional: set) -> None:
    if set(obj) - set(members) or (set(members) - optional) - set(obj):
        raise SealError("Malformed")
    for k, v in obj.items():
        if not isinstance(v, members[k]):
            raise SealError("Malformed")
    for k in ("agents", "leases"):
        if k in obj and not all(isinstance(x, str) for x in obj[k]):
            raise SealError("Malformed")


def nonce_and_ct(obj: dict) -> tuple[bytes, bytes]:
    nonce = strict_b64(obj["nonce"])
    if nonce is None or len(nonce) != 12:
        raise SealError("Malformed")
    ct = strict_b64(obj["ct"])
    if ct is None or len(ct) < 16:
        raise SealError("Malformed")
    return nonce, ct


def parse(kind: str, text: str) -> dict:
    value, duplicate = load_json(text)
    version = RECORD_VERSION if kind == "record" else VALUE_VERSION
    if not isinstance(value, dict) or "sealed" not in value:
        raise SealError("Malformed")
    if value["sealed"] != version:
        raise SealError("UnknownFormat")
    if kind == "record":
        check_members(value, RECORD_MEMBERS, RECORD_OPTIONAL)
        if not is_id(value["dek"]) or not is_id(value["ix"]):
            raise SealError("Malformed")
        tenant = value.get("tenant")
        if tenant is not None and (tenant == "default" or not is_tenant(tenant)):
            raise SealError("Malformed")
        if not all(is_tag(t) for t in [value["subject"], value["server"], value["tool"], *value["agents"]]):
            raise SealError("Malformed")
    else:
        check_members(value, VALUE_MEMBERS, set())
        if not is_id(value["dek"]):
            raise SealError("Malformed")
    nonce, ct = nonce_and_ct(value)
    stored = {k: v for k, v in value.items() if v is not None}
    if duplicate or canonical(stored) != text:
        raise SealError("NotCanonical")
    stored["_nonce"], stored["_ct"] = nonce, ct
    return stored


# --- Opening: the rules of OpenOnlyDek::open_record and open_value. ------------------------

# The members of attenuo_core::DecisionRecord: those every record has, with their JSON types,
# and the optional ones. A plaintext with another member, or without a required one, is not a
# record (serde drops an unknown member, so the record no longer encodes to the same bytes).
RECORD_REQUIRED = {
    "id": str, "at": str, "kind": str, "decision": str, "reason": str,
    "originating_subject": str, "agents": list, "chain_depth": int, "chain_digest": str,
    "leases": list, "server": str, "tool": str, "arguments_digest": str,
}
RECORD_OPTIONAL_MEMBERS = {
    "chain_id": str, "session_id": str, "policy_ids": list, "policy_source": str,
    "dpop_bound": bool, "cert_bound": bool, "decision_id": str, "result": dict, "labels": dict,
    "approval": dict, "budget": dict, "usage": dict, "search": dict, "id_jag_ceiling": dict,
    "upstream_credential": str, "single_writer": dict, "tenant": str,
}


def record_of(plaintext: bytes) -> dict:
    """The record in an opened plaintext: UTF-8, canonical JSON, a record's members."""
    try:
        text = plaintext.decode("utf-8")
        record, duplicate = load_json(text)
    except (UnicodeDecodeError, SealError):
        raise SealError("BadPlaintext")
    if duplicate or not isinstance(record, dict) or canonical(record) != text:
        raise SealError("BadPlaintext")
    known = RECORD_REQUIRED | RECORD_OPTIONAL_MEMBERS
    if set(record) - set(known) or set(RECORD_REQUIRED) - set(record):
        raise SealError("BadPlaintext")
    for k, v in record.items():
        if isinstance(v, bool) != (known[k] is bool) or not isinstance(v, known[k]):
            raise SealError("BadPlaintext")
    if record["chain_depth"] < 0:
        raise SealError("BadPlaintext")
    for k in ("agents", "leases", "policy_ids"):
        if not all(isinstance(x, str) for x in record.get(k, [])):
            raise SealError("BadPlaintext")
    return record



def header_of(env: dict) -> dict:
    return {k: v for k, v in env.items() if k not in ("nonce", "ct", "_nonce", "_ct")}


def open_record(env: dict, dek: Dek, index: Index) -> dict:
    if env["dek"] != dek.dek_id:
        raise SealError("WrongDek")
    if env["ix"] != index.ix:
        raise SealError("WrongIndexKey")
    if index.tenant != dek.tenant:
        raise SealError("WrongTenant")
    tenant = env.get("tenant")
    if (tenant is None and dek.tenant != "default") or (
        tenant is not None and (tenant == "default" or tenant != dek.tenant)
    ):
        raise SealError("WrongTenant")
    header = header_of(env)
    aad = canonical(["attenuo-seal-record-v1", header])
    try:
        plaintext = AESGCM(dek.okm_aead).decrypt(env["_nonce"], env["_ct"], aad.encode())
    except InvalidTag:
        raise SealError("OpenFailed")
    record = record_of(plaintext)
    expected = {k: record[k] for k in ("id", "at", "kind", "decision", "reason", "chain_id", "leases", "tenant") if k in record}
    expected.update(
        dek=dek.dek_id,
        ix=index.ix,
        sealed=RECORD_VERSION,
        subject=index.tag("subject", record["originating_subject"]),
        agents=[index.tag("agents", a) for a in record["agents"]],
        server=index.tag("server", record["server"]),
        tool=index.tag("tool", record["tool"]),
    )
    if not hmac.compare_digest(canonical(expected).encode(), canonical(header).encode()):
        raise SealError("HeaderMismatch")
    return record


def check_cell(cell: dict) -> None:
    name = re.compile(r"[a-z0-9_]{1,64}")
    if not is_tenant(cell["tenant"]):
        raise SealError("Invalid")
    if not name.fullmatch(cell["table"]) or not name.fullmatch(cell["column"]):
        raise SealError("Invalid")
    row = cell["row_key"]
    if not row:
        raise SealError("Invalid")
    for part in row:
        if isinstance(part, bool) or not isinstance(part, (int, str)):
            raise SealError("Invalid")
        if isinstance(part, int) and abs(part) > MAX_ROW_KEY_INT:
            raise SealError("Invalid")


def value_aad(cell: dict, dek_id: str) -> str:
    return canonical(["attenuo-seal-value-v1", cell["tenant"], cell["table"], cell["column"], *cell["row_key"], dek_id])


def open_value(env: dict, dek: Dek, cell: dict) -> bytes:
    if env["dek"] != dek.dek_id:
        raise SealError("WrongDek")
    check_cell(cell)
    if cell["tenant"] != dek.tenant:
        raise SealError("WrongTenant")
    try:
        return AESGCM(dek.okm_aead).decrypt(env["_nonce"], env["_ct"], value_aad(cell, dek.dek_id).encode())
    except InvalidTag:
        raise SealError("OpenFailed")


# --- The checks. -----------------------------------------------------------------------------


class Checker:
    def __init__(self) -> None:
        self.failures = 0
        self.checked = 0

    def eq(self, what: str, got, want) -> None:
        self.checked += 1
        if got != want:
            self.failures += 1
            print(f"MISMATCH {what}:\n  computed {got!r}\n  in file  {want!r}")

    def refused(self, what: str, attempt, want: str) -> None:
        try:
            attempt()
        except SealError as e:
            self.eq(what, e.name, want)
        except Exception as e:  # anything but a named refusal is a failure of the check
            self.eq(what, f"crashed: {type(e).__name__}", want)
        else:
            self.eq(what, "accepted", want)


def main() -> int:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT
    data = json.loads(path.read_text(encoding="utf-8"))
    c = Checker()
    for name, count in EXPECTED_COUNTS.items():
        c.eq(f"number of {name}", len(data.get(name, [])), count)

    deks = {}
    for d in data["deks"]:
        dek = Dek(d)
        c.eq(f"{dek.name} hkdf_info_aead", dek.info_aead, d["hkdf_info_aead"])
        c.eq(f"{dek.name} hkdf_info_commit", dek.info_commit, d["hkdf_info_commit"])
        c.eq(f"{dek.name} okm_aead", dek.okm_aead.hex(), d["okm_aead"])
        c.eq(f"{dek.name} okm_commit", dek.okm_commit.hex(), d["okm_commit"])
        c.eq(f"{dek.name} commitment", dek.commitment, d["commitment"])
        deks[dek.name] = dek

    indexes = {}
    for i in data["indexes"]:
        index = Index(i)
        c.eq(f"{index.name} hkdf_info_tag", index.info_tag, i["hkdf_info_tag"])
        c.eq(f"{index.name} okm_tag", index.okm_tag.hex(), i["okm_tag"])
        c.eq(f"{index.name} hkdf_info_commit", index.info_commit, i["hkdf_info_commit"])
        c.eq(f"{index.name} okm_commit", index.okm_commit.hex(), i["okm_commit"])
        c.eq(f"{index.name} commitment", index.commitment, i["commitment"])
        for t in i["tags"]:
            c.eq(f"{index.name} tag {t['field']}={t['value']!r}", index.tag(t["field"], t["value"]), t["tag"])
        indexes[index.name] = index

    for n, r in enumerate(data["records"]):
        dek, index = deks[r["dek"]], indexes[r["index"]]
        nonce = sha256(r["nonce_seed"].encode())[:12]
        c.eq(f"record {n} nonce", nonce.hex(), r["nonce"])
        record = r["record"]
        plaintext = canonical(record)
        c.eq(f"record {n} plaintext", plaintext, r["plaintext"])
        header = {k: record[k] for k in ("id", "at", "kind", "decision", "reason", "chain_id", "leases", "tenant") if k in record}
        header.update(
            dek=dek.dek_id,
            ix=index.ix,
            sealed=RECORD_VERSION,
            subject=index.tag("subject", record["originating_subject"]),
            agents=[index.tag("agents", a) for a in record["agents"]],
            server=index.tag("server", record["server"]),
            tool=index.tag("tool", record["tool"]),
        )
        aad = canonical(["attenuo-seal-record-v1", header])
        c.eq(f"record {n} aad", aad, r["aad"])
        ct = AESGCM(dek.okm_aead).encrypt(nonce, plaintext.encode(), aad.encode())
        c.eq(f"record {n} envelope", canonical(dict(header, nonce=b64(nonce), ct=b64(ct))), r["envelope"])
        try:
            opened = open_record(parse("record", r["envelope"]), dek, index)
        except SealError as e:
            opened = f"<refused: {e.name}>"
        c.eq(f"record {n} opened", opened, record)
        framed = "[" + ",".join([canonical("attenuo-audit-entry-v3"), str(r["seq"]), canonical(r["prev_hash"]), r["envelope"]]) + "]"
        c.eq(f"record {n} entry_hash", sha256(framed.encode()).hex(), r["entry_hash"])

    for n, v in enumerate(data["values"]):
        dek = deks[v["dek"]]
        nonce = sha256(v["nonce_seed"].encode())[:12]
        c.eq(f"value {n} nonce", nonce.hex(), v["nonce"])
        c.eq(f"value {n} tenant", dek.tenant, v["tenant"])
        cell = {k: v[k] for k in ("tenant", "table", "column", "row_key")}
        aad = value_aad(cell, dek.dek_id)
        c.eq(f"value {n} aad", aad, v["aad"])
        ct = AESGCM(dek.okm_aead).encrypt(nonce, v["plaintext"].encode(), aad.encode())
        envelope = {"ct": b64(ct), "dek": dek.dek_id, "nonce": b64(nonce), "sealed": VALUE_VERSION}
        c.eq(f"value {n} envelope", canonical(envelope), v["envelope"])
        try:
            opened = open_value(parse("value", v["envelope"]), dek, cell).decode()
        except SealError as e:
            opened = f"<refused: {e.name}>"
        c.eq(f"value {n} opened", opened, v["plaintext"])

    for case in data["must_not_parse"]:
        c.refused(f"must_not_parse {case['name']!r}", lambda: parse(case["kind"], case["text"]), case["error"])

    for case in data["must_not_open"]:
        dek = deks[case["dek"]]

        def attempt(case=case, dek=dek):
            if "commitment" in case:
                dek.check_commitment(case["commitment"])
            env = parse(case["kind"], case["envelope"])
            if case["kind"] == "record":
                open_record(env, dek, indexes[case["index"]])
            else:
                open_value(env, dek, case["cell"])

        c.refused(f"must_not_open {case['name']!r}", attempt, case["error"])

    c.eq("number of checks", c.checked + 1, EXPECTED_CHECKS)
    print(f"{c.checked} values checked, {c.failures} mismatches")
    return 1 if c.failures else 0


if __name__ == "__main__":
    sys.exit(main())
