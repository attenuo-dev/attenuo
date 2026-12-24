"""The tokens in ``testdata/es256-tokens`` that the Rust verifier and both SDKs read (ADR-0047)."""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.exceptions import InvalidSignature

from attenuo import (
    AsyncClient,
    Client,
    VerificationError,
    verify_approval_token,
    verify_token,
)
from attenuo._jws import _P256_HALF_ORDER, ES256, _read_key

from .helpers import Signer, b64

DIR = Path(__file__).resolve().parents[3] / "testdata" / "es256-tokens"
P256_ORDER = 2 * _P256_HALF_ORDER + 1

# The files are in the repository and not in the package.
pytestmark = pytest.mark.skipif(not DIR.is_dir(), reason="needs the repository's testdata")

VECTORS: dict[str, Any] = (
    json.loads((DIR / "tokens.json").read_text("utf-8")) if DIR.is_dir() else {"cases": []}
)


def refusal(message: str) -> str:
    """What is wrong with a token, in the words of the file."""
    if "three dot-separated parts" in message:
        return "form"
    if "base64url" in message and not message.startswith("JWKS"):
        return "form"
    if message.startswith("JWKS has no "):
        return "key"
    if message.startswith(("unsupported alg ", "alg is ")):
        return "alg"
    if message.startswith(("signature does not match", "the signature is ")):
        return "signature"
    raise AssertionError(message)


def verify(case: dict[str, Any], kind: str | None = None, **options: Any) -> None:
    check = verify_approval_token if (kind or case["kind"]) == "approval" else verify_token
    check(
        ".".join(case["token"]),
        VECTORS["jwks"][case["jwks"]],
        issuer=VECTORS["issuer"],
        audience=VECTORS["audience"],
        now=VECTORS["now"],
        **options,
    )


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_a_shared_token_gets_its_verdict(case: dict[str, Any]) -> None:
    if case["refused"] is None:
        verify(case)
        return
    with pytest.raises(VerificationError) as error:
        verify(case)
    assert refusal(str(error.value)) == case["refused"], str(error.value)


ACCEPTED: list[dict[str, Any]] = [c for c in VECTORS["cases"] if c["refused"] is None]


def algorithm(case: dict[str, Any]) -> str:
    part = case["token"][0]
    return str(json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))["alg"])


def good(alg: str) -> dict[str, Any]:
    """A good delegation token of ``alg`` under a JWKS with a key of each kind."""
    cases = (c for c in ACCEPTED if c["kind"] == "delegation" and algorithm(c) == alg)
    return next(c for c in cases if c["jwks"] == "ed25519, p256")


def test_algorithms_narrows_what_is_accepted() -> None:
    assert {algorithm(c) for c in ACCEPTED} == {"EdDSA", "ES256"}
    for case in ACCEPTED:
        alg = algorithm(case)
        other = "ES256" if alg == "EdDSA" else "EdDSA"
        verify(case, algorithms=[alg])
        verify(case, algorithms={alg, other})
        with pytest.raises(VerificationError, match=f"unsupported alg '{alg}', expected {other}$"):
            verify(case, algorithms=[other])


def test_algorithms_must_name_one_of_the_two() -> None:
    for kind in ("delegation", "approval"):
        case = next(c for c in ACCEPTED if c["kind"] == kind)
        for algorithms in ([], (), "EdDSA", "", ["none"], ["EdDSA", "HS256"], ["es256"], [None]):
            with pytest.raises(ValueError, match="algorithms must be one or more of"):
                verify(case, algorithms=algorithms)


def test_neither_token_is_taken_for_the_other() -> None:
    for case in ACCEPTED:
        other = "delegation" if case["kind"] == "approval" else "approval"
        with pytest.raises(VerificationError):
            verify(case, other)


def test_inspect_passes_algorithms_on() -> None:
    case = good("ES256")
    jwt, jwks = ".".join(case["token"]), VECTORS["jwks"][case["jwks"]]
    transport = httpx.MockTransport(lambda _: httpx.Response(200, json=jwks))
    client = Client("http://ob.test", transport=transport)
    with client, pytest.raises(VerificationError, match="unsupported alg"):
        client.inspect(jwt, True, algorithms=["EdDSA"])

    async def go() -> None:
        async with AsyncClient("http://ob.test", transport=transport) as client:
            with pytest.raises(VerificationError, match="unsupported alg"):
                await client.inspect(jwt, True, algorithms=["EdDSA"])

    asyncio.run(go())


def test_a_header_member_of_another_type_is_refused() -> None:
    s = Signer()
    verify_token(s.mint(header={"kid": None}), s.jwks)
    for alg in (None, 7, ["EdDSA"], {"EdDSA": 1}):
        with pytest.raises(VerificationError, match="unsupported alg"):
            verify_token(s.mint(header={"alg": alg}), s.jwks)
    kids: list[Any] = [7, ["k1"], {}, False]
    for kid in kids:
        with pytest.raises(VerificationError, match="not a string"):
            verify_token(s.mint(header={"kid": kid}), s.jwks)


def test_a_jwks_of_another_shape_has_no_key() -> None:
    s = Signer()
    shapes: list[dict[str, Any]] = [{}, *({"keys": k} for k in (None, "k1", {"k1": 1}, [None, 1]))]
    for jwks in shapes:
        with pytest.raises(VerificationError, match="JWKS has no Ed25519 key"):
            verify_token(s.mint(), jwks)
    odd = [{**s.jwks["keys"][0], "kty": ["OKP"]}, {**s.jwks["keys"][0], "crv": {}}]
    verify_token(s.mint(), {"keys": odd + s.jwks["keys"]})


def test_the_error_says_why_a_key_cannot_be_used() -> None:
    s = Signer()
    for member, value, says in (
        ("alg", "ES256", "JWK alg is 'ES256', expected 'EdDSA'"),
        ("use", "enc", "JWK use is 'enc', expected 'sig'"),
        ("x", None, "JWK x is not base64url"),
        ("x", b64(bytes(31)), "JWK x is 31 bytes, expected 32"),
        ("x", b64(bytes(32)), "JWK x is a point of small order"),
    ):
        jwks = {"keys": [{**s.jwks["keys"][0], member: value}]}
        with pytest.raises(VerificationError) as error:
            verify_token(s.mint(header={"kid": "k1"}), jwks)
        assert f"no Ed25519 key with kid 'k1' to use: {says}" in str(error.value)


def test_the_wycheproof_signatures_get_their_verdicts() -> None:
    """Valid ones pass but for those with the higher ``S``; every other one fails."""
    file = DIR / "wycheproof" / "ecdsa_secp256r1_sha256_p1363_test.json"
    valid = high = 0
    for group in json.loads(file.read_text("utf-8"))["testGroups"]:
        point = bytes.fromhex(group["publicKey"]["uncompressed"])
        jwk = {"x": b64(point[1:33]), "y": b64(point[33:])}
        check = _read_key(jwk, ES256)
        for test in group["tests"]:
            signature, message = bytes.fromhex(test["sig"]), bytes.fromhex(test["msg"])
            if len(signature) != 64:
                # Refused before the key sees it: `check_signature` compares the length.
                assert test["result"] == "invalid"
                continue
            s = int.from_bytes(signature[32:], "big")
            if test["result"] == "valid":
                valid += 1
                if s <= _P256_HALF_ORDER:
                    check(signature, message)
                    continue
                high += 1
                check(signature[:32] + (P256_ORDER - s).to_bytes(32, "big"), message)
            with pytest.raises(InvalidSignature):
                check(signature, message)
    assert valid == 173
    assert high > 50
