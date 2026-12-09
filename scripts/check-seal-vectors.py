#!/usr/bin/env python3
"""Recompute crates/attenuo-audit/tests/vectors/sealed-v1.json from its seeds and inputs.

The vector file is made by the Rust test crates/attenuo-audit/tests/seal_vectors.rs. This
script checks every value in it again with another implementation: AES-256-GCM and HKDF from
the `cryptography` package (OpenSSL), HMAC and SHA-256 from the standard library, and its own
RFC 8785 encoder. It needs `cryptography` (pip install cryptography).

Usage: python3 scripts/check-seal-vectors.py [path]
Exit status 0 when every value matches, 1 otherwise.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

DEFAULT = Path(__file__).resolve().parent.parent / "crates/attenuo-audit/tests/vectors/sealed-v1.json"


def canonical(value) -> str:
    """RFC 8785 for the values the vectors hold: no floats."""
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


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hkdf(ikm: bytes, info: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info.encode()).derive(ikm)


def mac(k: bytes, msg: str) -> bytes:
    return hmac.new(k, msg.encode(), hashlib.sha256).digest()


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def tag(index: bytes, field: str, value: str) -> str:
    return "t1:" + mac(index, canonical(["attenuo-tag-v1", field, value]))[:16].hex()


class Checker:
    def __init__(self) -> None:
        self.failures = 0
        self.checked = 0

    def eq(self, what: str, got, want) -> None:
        self.checked += 1
        if got != want:
            self.failures += 1
            print(f"MISMATCH {what}:\n  computed {got!r}\n  in file  {want!r}")


def main() -> int:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT
    data = json.loads(path.read_text(encoding="utf-8"))
    c = Checker()

    deks = {}
    for d in data["deks"]:
        material = sha256(d["seed"].encode())
        info_aead = canonical(["attenuo-dek-aead-v1", d["tenant"], d["dek_id"]])
        info_commit = canonical(["attenuo-dek-commit-v1", d["tenant"], d["dek_id"]])
        okm_aead = hkdf(material, info_aead)
        okm_commit = hkdf(material, info_commit)
        name = d["name"]
        c.eq(f"{name} hkdf_info_aead", info_aead, d["hkdf_info_aead"])
        c.eq(f"{name} hkdf_info_commit", info_commit, d["hkdf_info_commit"])
        c.eq(f"{name} okm_aead", okm_aead.hex(), d["okm_aead"])
        c.eq(f"{name} okm_commit", okm_commit.hex(), d["okm_commit"])
        c.eq(f"{name} commitment", mac(okm_commit, info_commit).hex(), d["commitment"])
        deks[name] = (d, okm_aead)

    indexes = {}
    for i in data["indexes"]:
        material = sha256(i["seed"].encode())
        info_commit = canonical(["attenuo-index-commit-v1", i["tenant"], i["ix"]])
        okm_commit = hkdf(material, info_commit)
        name = i["name"]
        c.eq(f"{name} hkdf_info_commit", info_commit, i["hkdf_info_commit"])
        c.eq(f"{name} okm_commit", okm_commit.hex(), i["okm_commit"])
        c.eq(f"{name} commitment", mac(okm_commit, info_commit).hex(), i["commitment"])
        for t in i["tags"]:
            c.eq(f"{name} tag {t['field']}={t['value']!r}", tag(material, t["field"], t["value"]), t["tag"])
        indexes[name] = (i, material)

    for n, r in enumerate(data["records"]):
        d, okm_aead = deks[r["dek"]]
        i, index = indexes[r["index"]]
        nonce = sha256(r["nonce_seed"].encode())[:12]
        c.eq(f"record {n} nonce", nonce.hex(), r["nonce"])
        record = r["record"]
        plaintext = canonical(record)
        c.eq(f"record {n} plaintext", plaintext, r["plaintext"])
        header = {k: record[k] for k in ("id", "at", "kind", "decision", "reason", "chain_id", "leases", "tenant") if k in record}
        header.update(
            dek=d["dek_id"],
            ix=i["ix"],
            sealed="attenuo-sealed-record-v1",
            subject=tag(index, "subject", record["originating_subject"]),
            agents=[tag(index, "agents", a) for a in record["agents"]],
            server=tag(index, "server", record["server"]),
            tool=tag(index, "tool", record["tool"]),
        )
        aad = canonical(["attenuo-seal-record-v1", header])
        c.eq(f"record {n} aad", aad, r["aad"])
        ct = AESGCM(okm_aead).encrypt(nonce, plaintext.encode(), aad.encode())
        envelope = dict(header, nonce=b64(nonce), ct=b64(ct))
        c.eq(f"record {n} envelope", canonical(envelope), r["envelope"])
        # Open the stored envelope too.
        stored = json.loads(r["envelope"])
        try:
            opened = AESGCM(okm_aead).decrypt(
                base64.urlsafe_b64decode(stored["nonce"] + "=="),
                base64.urlsafe_b64decode(stored["ct"] + "=="),
                aad.encode(),
            ).decode()
        except InvalidTag:
            opened = "<does not open>"
        c.eq(f"record {n} opened", opened, plaintext)
        framed = "[" + ",".join([canonical("attenuo-audit-entry-v3"), str(r["seq"]), canonical(r["prev_hash"]), r["envelope"]]) + "]"
        c.eq(f"record {n} entry_hash", sha256(framed.encode()).hex(), r["entry_hash"])

    for n, v in enumerate(data["values"]):
        d, okm_aead = deks[v["dek"]]
        nonce = sha256(v["nonce_seed"].encode())[:12]
        c.eq(f"value {n} nonce", nonce.hex(), v["nonce"])
        c.eq(f"value {n} tenant", d["tenant"], v["tenant"])
        aad = canonical(["attenuo-seal-value-v1", d["tenant"], v["table"], v["column"], *v["row_key"], d["dek_id"]])
        c.eq(f"value {n} aad", aad, v["aad"])
        ct = AESGCM(okm_aead).encrypt(nonce, v["plaintext"].encode(), aad.encode())
        envelope = {"ct": b64(ct), "dek": d["dek_id"], "nonce": b64(nonce), "sealed": "attenuo-sealed-value-v1"}
        c.eq(f"value {n} envelope", canonical(envelope), v["envelope"])

    print(f"{c.checked} values checked, {c.failures} mismatches")
    return 1 if c.failures else 0


if __name__ == "__main__":
    sys.exit(main())
