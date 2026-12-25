"""``verify_token`` and ``verify_approval_token`` answer every token they refuse with
``VerificationError``, and ``decode_token`` every text it cannot read with ``AttenuoError``."""

from __future__ import annotations

import base64
import contextlib
import json
import random
import time
from collections.abc import Callable
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any

import httpx
import pytest

from attenuo import AttenuoError, VerificationError, decode_token, verify_token
from attenuo import _untrusted as untrusted
from attenuo._wire import is_delegation_token, json_body
from attenuo.approval import APPROVAL_TOKEN_TYPE, verify_approval_token

from .helpers import Signer, b64

SIGNER = Signer()


def unb64(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def signed(header: str | bytes, payload: str | bytes) -> str:
    """A token with these two texts as they are, by the trusted key."""
    texts = [
        t.encode("utf-8", "surrogatepass") if isinstance(t, str) else t for t in (header, payload)
    ]
    message = ".".join(b64(t) for t in texts)
    return f"{message}.{b64(SIGNER.key.sign(message.encode()))}"


def delegation() -> tuple[dict[str, Any], dict[str, Any]]:
    limits = {"calls": 3, "sum": {"arg": "amount", "max": 10}}
    constraints = {
        "repo": {"op": "prefix", "value": "a/"},
        "n": {"op": "range", "value": {"min": 1}},
    }
    cap = {"server": "github", "tool": "read", "constraints": constraints, "limits": limits}
    claims: dict[str, Any] = {"aud": ["attenuo", "https://a.test/mcp/x"], "cnf": {"jkt": "k"}}
    head, payload, _ = SIGNER.mint(("planner", "coder"), caps=[cap], claims=claims).split(".")
    return json.loads(unb64(head)), json.loads(unb64(payload))


def approval() -> tuple[dict[str, Any], dict[str, Any]]:
    now = int(time.time())
    names = ("iss", "aud", "sub", "by", "chain_id", "lease", "ch", "jti")
    claims = {**{name: f"the {name}" for name in names}, "iat": now, "exp": now + 900}
    header = {"alg": "EdDSA", "kid": "k1", "typ": APPROVAL_TOKEN_TYPE}
    return header, {**claims, "cnf": {"jkt": "k"}}


Verify = Callable[[str], object]
Parts = Callable[[], tuple[dict[str, Any], dict[str, Any]]]


def verify_delegation(jwt: str) -> object:
    return verify_token(jwt, SIGNER.jwks, ignore_resources=True)


def verify_approval(jwt: str) -> object:
    return verify_approval_token(jwt, SIGNER.jwks)


KINDS = pytest.mark.parametrize(
    ("parts", "verify"),
    [(delegation, verify_delegation), (approval, verify_approval)],
    ids=["delegation", "approval"],
)


def accepted(verify: Verify, jwt: str) -> bool:
    """Whether ``jwt`` verifies. Any error but a ``VerificationError`` fails the test."""
    try:
        verify(jwt)
    except VerificationError:
        return False
    return True


def with_text(claims: dict[str, Any], name: str, value: str) -> str:
    """``claims`` as JSON, with ``value`` as the text of the member ``name``."""
    return json.dumps({**claims, name: "@"}).replace('"@"', value)


@KINDS
def test_the_good_token_verifies(parts: Parts, verify: Verify) -> None:
    header, claims = parts()
    assert accepted(verify, signed(json.dumps(header), json.dumps(claims)))


# Values of a wrong type or size for any member: each is JSON, or what Python reads as JSON.
ODD = [
    "null", "true", "0", "-1", "1.5", "1e400", "-1e400", "NaN", "1" + "0" * 30, "-1" + "0" * 18,
    "253402300800", '""', '"x"', '"\\ud800"', '"\\u0000"', "[]", "[1]", "[[]]", '["x"]', "{}",
    '{"x":1}', '{"sub":[]}', "[" * 100 + "]" * 100,
]  # fmt: skip


@KINDS
@pytest.mark.parametrize("value", ODD, ids=lambda v: v[:20])
def test_a_member_with_an_odd_value(parts: Parts, verify: Verify, value: str) -> None:
    header, claims = parts()
    head, payload = json.dumps(header), json.dumps(claims)
    for name in header:
        accepted(verify, signed(with_text(header, name, value), payload))
    for name in claims:
        accepted(verify, signed(head, with_text(claims, name, value)))
    assert not accepted(verify, signed(value, payload))
    assert not accepted(verify, signed(head, value))


@pytest.mark.parametrize("value", ODD, ids=lambda v: v[:20])
def test_a_value_inside_the_chain_that_is_odd(value: str) -> None:
    header, claims = delegation()
    head = json.dumps(header)

    def places(node: Any) -> list[tuple[Any, Any]]:
        inner = list(node.items()) if isinstance(node, dict) else list(enumerate(node))
        here = [(node, key) for key, _ in inner]
        return here + [p for _, v in inner if isinstance(v, dict | list) for p in places(v)]

    for node, key in places(claims["chain"]):
        old, node[key] = node[key], "@"
        jwt = signed(head, json.dumps(claims).replace('"@"', value))
        node[key] = old
        accepted(verify_delegation, jwt)
        with contextlib.suppress(AttenuoError):
            decode_token(jwt)


@pytest.mark.parametrize("exp", ["1e400", "1" + "0" * 30, "-1" + "0" * 18, "253402300800"])
def test_a_time_without_a_date_is_refused(exp: str) -> None:
    for parts, verify in ((approval, verify_approval), (delegation, verify_delegation)):
        header, claims = parts()
        jwt = signed(json.dumps(header), with_text(claims, "exp", exp))
        with pytest.raises(VerificationError):
            verify(jwt)
    with pytest.raises(AttenuoError):
        decode_token(jwt)


def test_a_time_of_the_chain_that_is_a_number_is_refused() -> None:
    header, claims = delegation()
    claims["chain"]["originating_user"]["authenticated_at"] = 1
    with pytest.raises(VerificationError, match="malformed"):
        verify_delegation(signed(json.dumps(header), json.dumps(claims)))


@KINDS
def test_the_depth_of_a_part_is_bounded(parts: Parts, verify: Verify) -> None:
    def nested(levels: int) -> str:
        # The object of the claims or the header is a level too.
        return "[" * (levels - 1) + "]" * (levels - 1)

    assert untrusted.MAX_DEPTH == 127
    header, claims = parts()
    head, payload = json.dumps(header), json.dumps(claims)
    for levels, good in ((untrusted.MAX_DEPTH, True), (untrusted.MAX_DEPTH + 1, False)):
        assert accepted(verify, signed(head, with_text(claims, "x", nested(levels)))) is good
        assert accepted(verify, signed(with_text(header, "x", nested(levels)), payload)) is good
    for part in ("[" * 700_000, '{"a":' * 100_000, nested(300_000)):
        for jwt in (signed(part, payload), signed(head, part)):
            with pytest.raises(VerificationError, match="arrays and objects inside each other"):
                verify(jwt)
            with pytest.raises(AttenuoError, match="arrays and objects inside each other"):
                decode_token(jwt)


def test_only_brackets_outside_a_text_are_levels() -> None:
    many = "[{" * 200
    for text in (many, f'"{many}', f"\\{many}", f'\\"{many}\\', f"é\u2028{many}"):
        assert untrusted.json_part(b64(json.dumps([text]).encode())) == [text]
        assert untrusted.json_part(b64(json.dumps([text], ensure_ascii=False).encode())) == [text]
    assert untrusted.json_part(b64(b'["\xed\xa0\x80"]')) == ["\ud800"]
    side_by_side: list[Any] = [[{}]] * 500
    assert untrusted.json_part(b64(json.dumps(side_by_side).encode())) == side_by_side
    for text in ("\\", "é", '"', "["):
        # Bytes of another encoding that JSON allows hide no bracket.
        deep = json.dumps(text) + "," + "[" * 200
        with pytest.raises(ValueError, match="arrays and objects inside each other"):
            untrusted.json_part(b64(f"[{deep}".encode("utf-16-le")))


def test_the_depth_check_takes_time_in_step_with_the_text() -> None:
    # Unfinished texts and escapes, each as long as a token may be. A check that starts again at
    # each quote takes minutes.
    for part in ('"' * 700_000, '"' + '\\"' * 350_000, '"' + "\\" * 700_001, '"a' * 350_000):
        with pytest.raises(ValueError):
            untrusted.json_part(b64(part.encode()))


@KINDS
def test_the_length_of_a_token_is_bounded(
    parts: Parts, verify: Verify, monkeypatch: pytest.MonkeyPatch
) -> None:
    header, claims = parts()
    jwt = signed(json.dumps(header), json.dumps(claims))
    monkeypatch.setattr(untrusted, "MAX_TOKEN_CHARS", len(jwt))
    assert accepted(verify, jwt)
    monkeypatch.setattr(untrusted, "MAX_TOKEN_CHARS", len(jwt) - 1)
    with pytest.raises(VerificationError, match="longer than"):
        verify(jwt)
    with pytest.raises(AttenuoError, match="longer than"):
        decode_token(jwt)


@KINDS
def test_a_token_cut_anywhere_is_refused(parts: Parts, verify: Verify) -> None:
    header, claims = parts()
    jwt = signed(json.dumps(header), json.dumps(claims))
    for end in range(len(jwt)):
        assert not accepted(verify, jwt[:end])
        assert not accepted(verify, jwt[end + 1 :])


@KINDS
def test_a_token_with_changed_characters(parts: Parts, verify: Verify) -> None:
    header, claims = parts()
    jwt = signed(json.dumps(header), json.dumps(claims))
    rng = random.Random(1)
    for at in range(len(jwt)):
        for new in (rng.choice("AZaz09-_"), rng.choice(".=+/ \n\x00é\ud800")):
            accepted(verify, jwt[:at] + new + jwt[at + 1 :])


@KINDS
def test_a_signed_text_with_changed_bytes(parts: Parts, verify: Verify) -> None:
    """The same past the signature: the trusted key signs the changed header and claims."""
    texts = [json.dumps(part).encode() for part in parts()]
    rng = random.Random(2)
    verified = 0
    for _ in range(6000):
        changed = [bytearray(t) for t in texts]
        part = changed[rng.randrange(4) != 0]
        for _ in range(rng.randint(1, 3)):
            at = rng.randrange(len(part))
            if rng.random() < 0.5:
                part[at] = rng.choice(b'0123456789[]{}",:-.eE\\ntf ')
            elif rng.random() < 0.5:
                part[at] ^= 1 << rng.randrange(8)
            else:
                del part[at : at + rng.randint(1, 8)]
        verified += accepted(verify, signed(*(bytes(c) for c in changed)))
    # Some changes hit what is not read or not checked, so the loop did get past the signature.
    assert verified > 50


@pytest.mark.parametrize(
    "jwks",
    [None, [], {}, {"keys": None}, {"keys": {}}, {"keys": [None]}, {"keys": [1, "x", []]},
     {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": 1}]},
     {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": "é"}]},
     {"keys": [{"kty": [], "crv": {}, "kid": "k1"}]},
     {"keys": [{"kty": "EC", "crv": "P-256", "kid": "k1", "x": [], "y": None}]},
     {"keys": [{"kty": "EC", "crv": "P-256", "kid": "k1", "x": "A" * 43, "y": "A" * 43}]}],
)  # fmt: skip
def test_a_malformed_jwks_verifies_nothing(jwks: Any) -> None:
    for parts, check in ((delegation, verify_token), (approval, verify_approval_token)):
        header, claims = parts()
        with pytest.raises(VerificationError):
            check(signed(json.dumps(header), json.dumps(claims)), jwks)


@pytest.mark.parametrize("token", [None, 1, b"a.b.c", ["a.b.c"]])
def test_what_is_not_a_text_is_refused(token: Any) -> None:
    for verify in (verify_delegation, verify_approval):
        with pytest.raises(VerificationError):
            verify(token)
    with pytest.raises(AttenuoError):
        decode_token(token)


def test_a_malformed_token_is_no_delegation_token() -> None:
    header, claims = delegation()
    assert is_delegation_token(signed(json.dumps(header), json.dumps(claims)))
    for exp in ("1e400", "-1" + "0" * 18):
        assert not is_delegation_token(signed(json.dumps(header), with_text(claims, "exp", exp)))
    assert not is_delegation_token(signed(json.dumps(header), "[" * 100_000))


def test_other_errors_are_not_taken_for_a_bad_token() -> None:
    def fails(error: type[Exception]) -> None:
        with untrusted.refuses_with(VerificationError):
            raise error("x")

    for unreadable in (RecursionError, OSError, OverflowError, AttributeError, KeyError):
        with pytest.raises(VerificationError, match=unreadable.__name__):
            fails(unreadable)
    for mistake in (AssertionError, NameError, ZeroDivisionError, IndexError, MemoryError):
        with pytest.raises(mistake):
            fails(mistake)


def test_wrong_options_of_a_call_are_not_a_bad_token() -> None:
    with pytest.raises(ValueError, match="at most one of"):
        verify_approval_token("a.b.c", SIGNER.jwks, jkt="k", x5t_s256="t")
    now: Any
    for now in (
        "1",
        datetime.now(timezone.utc),
        [],
        1j,
        *map(float, ("nan", "inf", "-inf")),
        Decimal("nan"),
        Decimal("snan"),
        10**400,
    ):
        with pytest.raises(TypeError):
            verify_token("a.b.c", SIGNER.jwks, now=now)
        with pytest.raises(TypeError):
            verify_approval_token("a.b.c", SIGNER.jwks, now=now)
    algorithms: Any
    for algorithms in ([], "EdDSA", ["none"], [["EdDSA"]]):
        with pytest.raises(ValueError, match="algorithms must be"):
            verify_token("a.b.c", SIGNER.jwks, algorithms=algorithms)
        with pytest.raises(ValueError, match="algorithms must be"):
            verify_approval_token("a.b.c", SIGNER.jwks, algorithms=algorithms)


def test_a_jwks_answer_nested_deeply_is_an_attenuo_error() -> None:
    answer = httpx.Response(200, text="[" * 200_000)
    with pytest.raises(AttenuoError, match="non-JSON"):
        json_body(answer)
