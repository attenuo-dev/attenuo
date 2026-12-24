"""The signature of a delegation or approval token, checked against a JWKS (ADR-0047).

The kind of a key fixes its algorithm: an Ed25519 key checks ``EdDSA``, a P-256 key ``ES256``.
The ``alg`` of a token can make it fail and never chooses how a key is used, and no key is ever
read from the token. The Rust verifier has the same rules for keys, algorithms and signatures.
"""

from __future__ import annotations

from collections.abc import Callable, Collection
from typing import Any

from ._sealed import b64url_decode
from .errors import AttenuoError, VerificationError

EDDSA = "EdDSA"
ES256 = "ES256"
ALGORITHMS = (EDDSA, ES256)
"""The signature algorithms of the tokens, all accepted unless a caller names fewer."""

_KEY_NAMES = {EDDSA: "Ed25519", ES256: "P-256"}
_KINDS = {("OKP", "Ed25519"): EDDSA, ("EC", "P-256"): ES256}

_P256_HALF_ORDER = 0x7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8
"""``(n - 1) / 2`` for the order ``n`` of P-256: the highest ``S`` of an accepted signature."""

_P256_PRIME = 2**256 - 2**224 + 2**192 + 2**96 - 1

_Check = Callable[[bytes, bytes], None]
"""Raises ``InvalidSignature`` unless the signature (first) is one of the message."""

#: The y coordinates (sign bit cleared) of the Ed25519 points of small order that are
#: canonically encoded.
_SMALL_ORDER_Y = (
    bytes(32),
    b"\x01" + bytes(31),
    b"\xec" + b"\xff" * 30 + b"\x7f",
    bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
    bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
)


def _is_weak_ed25519_key(raw: bytes) -> bool:
    """Whether ``raw`` is an Ed25519 public key no honest signer has: a point of small order
    (either sign bit), or a y coordinate that is not reduced (y at least 2^255 - 19). Under
    such a key some signatures verify for every message, so a verifier refuses it."""
    y = bytearray(raw)
    y[31] &= 0x7F
    not_reduced = y[31] == 0x7F and all(b == 0xFF for b in y[1:31]) and y[0] >= 0xED
    return not_reduced or bytes(y) in _SMALL_ORDER_Y


def check_algorithms(algorithms: Collection[str]) -> frozenset[str]:
    """``algorithms`` as a set. Raises :class:`ValueError` unless it is a collection of one or
    more names out of :data:`ALGORITHMS`."""
    names = [] if isinstance(algorithms, str) else list(algorithms)
    if not names or not all(isinstance(n, str) and n in ALGORITHMS for n in names):
        raise ValueError(f"algorithms must be one or more of {ALGORITHMS}, got {algorithms!r}")
    return frozenset(names)


def _coordinate(jwk: dict[str, Any], name: str) -> bytes:
    text = jwk.get(name)
    raw = b64url_decode(text) if isinstance(text, str) else None
    if raw is None:
        raise ValueError(f"JWK {name} is not base64url without padding")
    if len(raw) != 32:
        raise ValueError(f"JWK {name} is {len(raw)} bytes, expected 32")
    return raw


def _read_key(jwk: dict[str, Any], algorithm: str) -> _Check:
    """The check for signatures by ``jwk``, a key of the kind of ``algorithm``. Raises
    :class:`ValueError` with the reason when the key cannot be used."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    from cryptography.hazmat.primitives.hashes import SHA256

    for name, expected in (("alg", algorithm), ("use", "sig")):
        if name in jwk and jwk[name] != expected:
            raise ValueError(f"JWK {name} is {jwk[name]!r}, expected {expected!r}")
    x = _coordinate(jwk, "x")
    if algorithm == EDDSA:
        if _is_weak_ed25519_key(x):
            raise ValueError("JWK x is a point of small order or not canonically encoded")
        return Ed25519PublicKey.from_public_bytes(x).verify

    y = _coordinate(jwk, "y")
    numbers = ec.EllipticCurvePublicNumbers(
        int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()
    )
    # The library takes the remainder of a larger one, which is a second spelling of the key.
    if max(numbers.x, numbers.y) >= _P256_PRIME:
        raise ValueError("JWK x or y is not below the prime of P-256")
    try:
        public = numbers.public_key()
    except ValueError as e:
        raise ValueError("JWK x and y are not a point on P-256") from e

    def check(signature: bytes, message: bytes) -> None:
        r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
        # Whoever sees a signature can compute the one with the other S, and both would verify.
        if s > _P256_HALF_ORDER:
            raise InvalidSignature
        public.verify(encode_dss_signature(r, s), message, ec.ECDSA(SHA256()))

    return check


def check_signature(
    jwt: str,
    header: dict[str, Any],
    jwks: dict[str, Any],
    algorithms: Collection[str] = ALGORITHMS,
) -> None:
    """Check the signature of ``jwt``, whose decoded header is ``header``, against ``jwks``.

    With a ``kid``, the key is the first usable one of that ``kid``, and the token's ``alg`` must
    be that key's algorithm. Without one, each usable key of the token's ``alg`` is tried. Raises
    :class:`VerificationError`. Needs the ``verify`` extra (``cryptography``)."""
    allowed = check_algorithms(algorithms)
    try:
        from cryptography.exceptions import InvalidSignature
    except ImportError as e:  # pragma: no cover - exercised only without the extra
        raise AttenuoError(
            "verifying a token needs the 'cryptography' package: pip install 'attenuo[verify]'"
        ) from e

    parts = [b64url_decode(part) for part in jwt.split(".")]
    if len(parts) != 3 or any(part is None for part in parts):
        raise VerificationError("a part of the JWT is not base64url without padding")
    signature = parts[2] or b""
    alg, kid = header.get("alg"), header.get("kid")
    if not isinstance(alg, str) or alg not in allowed:
        expected = " or ".join(a for a in ALGORITHMS if a in allowed)
        raise VerificationError(f"unsupported alg {alg!r}, expected {expected}")
    if kid is not None and not isinstance(kid, str):
        raise VerificationError(f"kid is {kid!r}, not a string")

    listed = jwks.get("keys")
    checks: list[_Check] = []
    problem = ""
    for jwk in listed if isinstance(listed, list) else []:
        if not isinstance(jwk, dict) or (kid is not None and jwk.get("kid") != kid):
            continue
        kty, crv = jwk.get("kty"), jwk.get("crv")
        if not isinstance(kty, str) or not isinstance(crv, str):
            continue
        algorithm = _KINDS.get((kty, crv))
        if algorithm is None or (kid is None and algorithm != alg):
            continue
        try:
            check = _read_key(jwk, algorithm)
        except ValueError as e:
            problem = problem or f": {e}"
            continue
        if algorithm != alg:
            raise VerificationError(
                f"alg is {alg!r}, but the key with kid {kid!r} is for {algorithm!r}"
            )
        checks.append(check)
        if kid is not None:
            break
    if not checks:
        named = "" if kid is None else f" with kid {kid!r}"
        raise VerificationError(f"JWKS has no {_KEY_NAMES[alg]} key{named} to use{problem}")
    if len(signature) != 64:
        raise VerificationError(f"the signature is {len(signature)} bytes, expected 64")
    message = jwt[: jwt.rindex(".")].encode("ascii")
    for check in checks:
        try:
            check(signature, message)
        except InvalidSignature:
            continue
        return
    raise VerificationError("signature does not match the server's key")
