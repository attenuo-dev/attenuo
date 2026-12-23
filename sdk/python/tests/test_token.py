from __future__ import annotations

import json
import time
from typing import Any

import pytest

from attenuo import AttenuoError, VerificationError, decode_token, verify_token
from attenuo.capability import Prefix
from attenuo.token import parse_time

from .helpers import Signer, b64


def test_decode_chain() -> None:
    s = Signer()
    jwt = s.mint(
        ("planner", "coder"),
        caps=[
            {
                "server": "github",
                "tool": "read_file",
                "constraints": {"repo": {"op": "prefix", "value": "a/"}},
            }
        ],
    )
    t = decode_token(jwt)
    assert t.subject == "alice"
    assert t.agent == "coder"
    assert t.chain.agents == ("planner", "coder")
    assert t.chain.depth == 2
    assert t.lease == "lease-1"
    assert t.capabilities[0].constraints["repo"] == Prefix("a/")
    assert t.chain.user.authenticated_at.microsecond == 500000
    assert t.chain.hops[0].issued_at.tzinfo is not None
    assert not t.verified
    assert 800 < t.expires_in <= 900
    assert str(t) == jwt
    assert jwt not in repr(t)


def test_decode_rejects_garbage() -> None:
    for bad in ("nope", "a.b", "a.b.c.d", "a.b.c", f"{b64(b'{}')}.{b64(b'{}')}.sig"):
        with pytest.raises(AttenuoError):
            decode_token(bad)


def test_parse_time_nanoseconds() -> None:
    assert parse_time("2026-10-22T22:22:40.733780689Z").microsecond == 733780
    assert parse_time("2026-10-22T22:22:40Z").second == 40
    assert parse_time("2026-10-22T22:22:40.5+00:00").microsecond == 500000


def test_verify_ok() -> None:
    s = Signer()
    t = verify_token(s.mint(("a", "b")), s.jwks, issuer="http://ob.test", audience="attenuo")
    assert t.verified
    assert t.agent == "b"


def test_verify_wrong_key_and_tamper() -> None:
    s, other = Signer(), Signer()
    jwt = s.mint()
    with pytest.raises(VerificationError, match="signature"):
        verify_token(jwt, other.jwks)
    head, payload, sig = jwt.split(".")
    forged = b64(__import__("base64").urlsafe_b64decode(payload + "==").replace(b"alice", b"mallo"))
    with pytest.raises(VerificationError, match="signature"):
        verify_token(f"{head}.{forged}.{sig}", s.jwks)


def test_verify_claims() -> None:
    s = Signer()
    with pytest.raises(VerificationError, match="expired"):
        verify_token(s.mint(exp_delta=-5), s.jwks)
    with pytest.raises(VerificationError, match="aud"):
        verify_token(s.mint(), s.jwks, audience="other")
    with pytest.raises(VerificationError, match="iss"):
        verify_token(s.mint(), s.jwks, issuer="other")
    with pytest.raises(VerificationError, match="token type"):
        verify_token(s.mint(claims={"typ": "JWT"}), s.jwks)
    with pytest.raises(VerificationError, match="sub"):
        verify_token(s.mint(claims={"sub": "bob"}), s.jwks)
    with pytest.raises(VerificationError, match="act"):
        verify_token(s.mint(("a", "b"), claims={"act": {"sub": "b"}}), s.jwks)
    with pytest.raises(VerificationError, match="alg"):
        verify_token(s.mint(header={"alg": "HS256"}), s.jwks)


def with_header(s: Signer, **header: Any) -> str:
    """A delegation token good in every way, signed under exactly these header members."""
    payload = s.mint().split(".")[1]
    signing = f"{b64(json.dumps({'alg': 'EdDSA', **header}).encode())}.{payload}"
    return f"{signing}.{b64(s.key.sign(signing.encode()))}"


def test_verify_accepts_only_the_header_typ_of_a_delegation_token() -> None:
    """RFC-0001 section 4, step 2: the header ``typ`` is exactly ``attenuo+jwt``."""
    s = Signer()
    assert verify_token(with_header(s, typ="attenuo+jwt"), s.jwks).verified
    with pytest.raises(VerificationError, match="header typ"):
        verify_token(with_header(s), s.jwks)
    for typ in (
        "JWT",
        None,
        3,
        "",
        ["attenuo+jwt"],
        "ATTENUO+JWT",
        "Attenuo+JWT",
        "application/attenuo+jwt",
        "attenuo+jwt ",
        " attenuo+jwt",
        "attenuo-approval+jwt",
        "at+jwt",
        "dpop+jwt",
    ):
        with pytest.raises(VerificationError, match="header typ"):
            verify_token(with_header(s, typ=typ), s.jwks)


def test_verify_checks_the_signature_before_the_header_typ() -> None:
    s, other = Signer(), Signer()
    with pytest.raises(VerificationError, match="signature"):
        verify_token(with_header(s, typ="JWT"), other.jwks)


def test_verify_raises_one_error_for_what_is_no_delegation_token() -> None:
    s = Signer()
    for jwt in ("", "a.b", "a.b.c", "e30.e30.e30", s.mint(claims={"chain": None})):
        with pytest.raises(VerificationError):
            verify_token(jwt, s.jwks)


def test_verify_checks_the_typ_claim_under_the_right_header() -> None:
    s = Signer()
    for typ in ("JWT", None, 3, "ATTENUO+JWT", "attenuo-approval+jwt"):
        jwt = s.mint(header={"typ": "attenuo+jwt"}, claims={"typ": typ})
        with pytest.raises(VerificationError, match="unexpected token type"):
            verify_token(jwt, s.jwks)


def test_verify_refuses_the_statement_for_a_token_broker_adr0046() -> None:
    """The server signs it with the same key and issuer. It is refused with a fitting ``aud``."""
    s = Signer()
    now = int(time.time())
    parts = [
        {"alg": "EdDSA", "typ": "attenuo-user+jwt", "kid": "k1"},
        {
            "iss": "http://ob.test",
            "sub": "alice",
            "aud": "attenuo",
            "iat": now,
            "exp": now + 60,
            "jti": "jti-1",
            "sub_id": {"format": "iss_sub", "iss": "https://idp.example", "sub": "alice"},
            "act": {"sub": "planner"},
        },
    ]
    signing = ".".join(b64(json.dumps(p).encode()) for p in parts)
    statement = f"{signing}.{b64(s.key.sign(signing.encode()))}"
    with pytest.raises(VerificationError):
        verify_token(statement, s.jwks, issuer="http://ob.test", audience="attenuo")
    # The type alone is enough: everything else here is a good token's.
    typed = s.mint(header={"typ": "attenuo-user+jwt"}, claims={"typ": "attenuo-user+jwt"})
    with pytest.raises(VerificationError, match="header typ is 'attenuo-user\\+jwt'"):
        verify_token(typed, s.jwks, issuer="http://ob.test", audience="attenuo")


def test_verify_key_selection() -> None:
    s = Signer()
    jwt = s.mint(header={"kid": "k1"})
    assert verify_token(jwt, s.jwks).verified
    with pytest.raises(VerificationError, match="kid"):
        verify_token(s.mint(header={"kid": "zzz"}), s.jwks)
    with pytest.raises(VerificationError, match="no Ed25519"):
        verify_token(jwt, {"keys": []})


def test_verify_a_token_bound_to_resources_adr0032() -> None:
    """A bound token's ``aud`` is a list: the audience, then its resources, sorted and once
    each. ``audience`` pins the first member; any other list is refused, a one-member list
    and lists over the server's bounds included."""
    s = Signer()
    files, gh = "https://a.example/mcp/files", "https://a.example/mcp/github"
    t = verify_token(
        s.mint(claims={"aud": ["attenuo", files, gh]}), s.jwks, audience="attenuo", resource=gh
    )
    assert t.verified and t.resources == (files, gh)
    assert verify_token(s.mint(), s.jwks).resources == ()
    assert decode_token(s.mint(claims={"aud": ["attenuo", gh]})).resources == (gh,)
    with pytest.raises(VerificationError, match="aud"):
        verify_token(s.mint(claims={"aud": [gh, "attenuo"]}), s.jwks, audience="attenuo")
    many = sorted(f"https://r.example/{i:03}" for i in range(65))
    for bad in ([], ["attenuo"], ["attenuo", gh, files], ["attenuo", gh, gh],
                ["attenuo", "attenuo"], ["attenuo", ""], ["attenuo", 3], 3,
                ["attenuo", *many], ["attenuo", "https://r.example/" + "a" * 2048]):  # fmt: skip
        with pytest.raises(VerificationError, match="aud"):
            verify_token(s.mint(claims={"aud": bad}), s.jwks, ignore_resources=True)
    # Exactly at the bounds: accepted.
    at = ["attenuo", *many[:64]]
    assert (
        len(verify_token(s.mint(claims={"aud": at}), s.jwks, ignore_resources=True).resources) == 64
    )


def test_verify_enforces_the_resources_of_a_bound_token_adr0032() -> None:
    """A bound token is refused without ``resource`` or with one it does not name (exactly);
    ``ignore_resources=True`` is the explicit opt-out. An unbound token passes either way."""
    s = Signer()
    gh = "https://a.example/mcp/github"
    bound = s.mint(claims={"aud": ["attenuo", gh]})
    with pytest.raises(VerificationError, match="bound to resources"):
        verify_token(bound, s.jwks)
    for other in ("https://a.example/mcp/files", gh + "/", gh.upper()):
        with pytest.raises(VerificationError, match="not bound to resource"):
            verify_token(bound, s.jwks, resource=other)
    assert verify_token(bound, s.jwks, resource=gh).resources == (gh,)
    assert verify_token(bound, s.jwks, ignore_resources=True).verified
    unbound = s.mint()
    assert verify_token(unbound, s.jwks, resource=gh).verified
    assert verify_token(unbound, s.jwks).verified
