"""Delegation tokens: decoding without verification, and local Ed25519 verification.

A delegation token is a compact JWS (``typ`` ``attenuo+jwt``, ``alg`` ``EdDSA``) whose claims
carry the delegation ``chain``: the originating user and one hop per agent, each with its
capabilities, expiry and lease id. :func:`decode_token` reads those claims **without checking
anything**. Use :func:`verify_token` (or ``Client.inspect(jwt, verify=True)``) to check the
signature against the server's JWKS.
"""

from __future__ import annotations

import base64
import binascii
import itertools
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .capability import Capability
from .errors import AttenuoError, VerificationError

TOKEN_TYPE = "attenuo+jwt"
"""Header and claim ``typ`` of a delegation token."""

_FRACTION = re.compile(r"\.(\d+)")


def parse_time(text: str) -> datetime:
    """Parse an RFC 3339 timestamp, including the 9-digit fractions the server writes."""
    t = text.strip()
    if t.endswith(("Z", "z")):
        t = t[:-1] + "+00:00"
    t = _FRACTION.sub(lambda m: "." + m.group(1)[:6].ljust(6, "0"), t, count=1)
    dt = datetime.fromisoformat(t)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _b64url_decode(part: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    except (binascii.Error, ValueError) as e:
        raise AttenuoError(f"not base64url: {e}") from e


@dataclass(frozen=True)
class User:
    """The originating user: who the whole chain acts for."""

    subject: str
    issuer: str
    authenticated_at: datetime
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Hop:
    """One delegation step."""

    agent: str
    capabilities: tuple[Capability, ...]
    issued_at: datetime
    expires_at: datetime
    lease: str


@dataclass(frozen=True)
class Chain:
    """Who the chain is for, and each agent that acted for them (root first)."""

    user: User
    hops: tuple[Hop, ...]

    @property
    def depth(self) -> int:
        return len(self.hops)

    @property
    def current_agent(self) -> str:
        return self.hops[-1].agent

    @property
    def leases(self) -> tuple[str, ...]:
        return tuple(h.lease for h in self.hops)

    @property
    def agents(self) -> tuple[str, ...]:
        return tuple(h.agent for h in self.hops)


def chain_from_json(obj: dict[str, Any]) -> Chain:
    u = obj["originating_user"]
    user = User(
        subject=u["subject"],
        issuer=u["issuer"],
        authenticated_at=parse_time(u["authenticated_at"]),
        attributes=dict(u.get("attributes") or {}),
    )
    hops = tuple(
        Hop(
            agent=h["agent"],
            capabilities=tuple(Capability.from_json(c) for c in h["capabilities"]),
            issued_at=parse_time(h["issued_at"]),
            expires_at=parse_time(h["expires_at"]),
            lease=h["lease"],
        )
        for h in obj["hops"]
    )
    return Chain(user=user, hops=hops)


@dataclass(frozen=True)
class Token:
    """A delegation token plus what it says.

    ``chain`` and ``claims`` are decoded from the JWT and are **not trusted** unless
    ``verified`` is true (set by ``inspect(..., verify=True)``). ``lease`` is the lease of the
    last hop; revoke it to stop this agent and everything delegated from it.

    ``str(token)`` is the JWT; ``repr`` does not print it.
    """

    jwt: str = field(repr=False)
    lease: str
    expires_at: datetime
    chain: Chain
    claims: dict[str, Any] = field(repr=False, compare=False, default_factory=dict)
    header: dict[str, Any] = field(repr=False, compare=False, default_factory=dict)
    verified: bool = field(default=False, compare=False)

    def __str__(self) -> str:
        return self.jwt

    @property
    def subject(self) -> str:
        """The originating user's subject."""
        return self.chain.user.subject

    @property
    def agent(self) -> str:
        """The agent this token was issued to (the last hop)."""
        return self.chain.current_agent

    @property
    def capabilities(self) -> tuple[Capability, ...]:
        return self.chain.hops[-1].capabilities

    @property
    def expires_in(self) -> float:
        """Seconds until the token expires (negative once it has)."""
        return (self.expires_at - datetime.now(timezone.utc)).total_seconds()

    @property
    def dpop_jkt(self) -> str | None:
        """``cnf.jkt``: thumbprint of the key the token is bound to (DPoP), or ``None`` for a
        bearer token. A bound token is accepted only with proofs by that key."""
        cnf = self.claims.get("cnf")
        jkt = cnf.get("jkt") if isinstance(cnf, dict) else None
        return jkt if isinstance(jkt, str) else None

    @property
    def resources(self) -> tuple[str, ...]:
        """The MCP endpoints (RFC 8707 resources) the token is bound to: the members of ``aud``
        after the audience. Empty for a token bound to none, whose ``aud`` is a string; it is
        accepted at every endpoint."""
        aud = self.claims.get("aud")
        if not isinstance(aud, list):
            return ()
        return tuple(r for r in aud[1:] if isinstance(r, str))


def decode_token(jwt: str, lease: str | None = None) -> Token:
    """Decode a delegation token. **Nothing is verified**: this is whatever the sender wrote."""
    jwt = jwt.strip()
    parts = jwt.split(".")
    if len(parts) != 3:
        raise AttenuoError("not a JWT: expected three dot-separated parts")
    try:
        header = json.loads(_b64url_decode(parts[0]))
        claims = json.loads(_b64url_decode(parts[1]))
    except ValueError as e:
        raise AttenuoError(f"JWT is not JSON: {e}") from e
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise AttenuoError("JWT header and payload must be JSON objects")
    try:
        chain = chain_from_json(claims["chain"])
        exp = datetime.fromtimestamp(int(claims["exp"]), tz=timezone.utc)
    except (KeyError, TypeError, ValueError) as e:
        raise AttenuoError(
            f"payload is not an attenuo delegation token (bad or missing {e})"
        ) from e
    if not chain.hops:
        raise AttenuoError("token chain has no hops")
    return Token(
        jwt=jwt,
        lease=lease or chain.hops[-1].lease,
        expires_at=exp,
        chain=chain,
        claims=claims,
        header=header,
    )


def _act_agents(act: Any) -> list[str]:
    """``act`` nests the current agent outermost; return root first."""
    out: list[str] = []
    while isinstance(act, dict):
        out.append(str(act.get("sub")))
        act = act.get("act")
    return out[::-1]


def _check_ed25519_signature(jwt: str, header: dict[str, Any], jwks: dict[str, Any]) -> None:
    """Check that ``alg`` is ``EdDSA`` and the Ed25519 signature of ``jwt`` verifies under the
    JWKS key its ``kid`` names (the first Ed25519 key without a ``kid``). Raises
    :class:`VerificationError`. Needs the ``verify`` extra (``cryptography``)."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as e:  # pragma: no cover - exercised only without the extra
        raise AttenuoError(
            "verifying a token needs the 'cryptography' package: pip install 'attenuo[verify]'"
        ) from e

    if header.get("alg") != "EdDSA":
        raise VerificationError(f"unsupported alg {header.get('alg')!r}, expected EdDSA")
    kid = header.get("kid")
    keys = [
        k
        for k in jwks.get("keys", [])
        if k.get("kty") == "OKP"
        and k.get("crv") == "Ed25519"
        and (kid is None or k.get("kid") == kid)
    ]
    if not keys:
        raise VerificationError(f"JWKS has no Ed25519 key{f' with kid {kid!r}' if kid else ''}")
    try:
        raw = _b64url_decode(keys[0]["x"])
        if len(raw) != 32:
            raise VerificationError(f"JWK x is {len(raw)} bytes, expected 32")
        public = Ed25519PublicKey.from_public_bytes(raw)
        head_b64, payload_b64, sig_b64 = jwt.split(".")
        public.verify(_b64url_decode(sig_b64), f"{head_b64}.{payload_b64}".encode("ascii"))
    except InvalidSignature as e:
        raise VerificationError("signature does not match the server's key") from e
    except (KeyError, AttenuoError, ValueError) as e:
        raise VerificationError(f"bad JWKS key: {e}") from e


MAX_RESOURCES = 64
"""Most RFC 8707 resources one token may be bound to, as the server allows."""
MAX_RESOURCE_BYTES = 2048
"""Longest resource, in UTF-8 bytes, as the server allows."""


def check_resources(resources: list[str]) -> None:
    """Raise ``ValueError`` unless ``resources`` is within the server's bounds: at most
    :data:`MAX_RESOURCES`, each a non-empty string of at most :data:`MAX_RESOURCE_BYTES`."""
    if len(resources) > MAX_RESOURCES:
        raise ValueError(f"at most {MAX_RESOURCES} resources, got {len(resources)}")
    for r in resources:
        if not isinstance(r, str) or not r:
            raise ValueError(f"resource must be a non-empty string, got {r!r}")
        if len(r.encode("utf-8")) > MAX_RESOURCE_BYTES:
            raise ValueError(f"resource is over {MAX_RESOURCE_BYTES} bytes")


def _audience(aud: Any) -> tuple[str, list[str]]:
    """The audience and resources of ``aud``: the string itself and none, or the first member of
    a list of at least two whose other members are the token's resources (RFC 8707, sorted and
    once each, within the bounds, as the server writes them). Raises
    :class:`VerificationError` for anything else, a one-member list included."""
    if isinstance(aud, str):
        return aud, []
    if not isinstance(aud, list) or not aud or not all(isinstance(a, str) and a for a in aud):
        raise VerificationError("missing aud claim")
    if len(aud) == 1:
        raise VerificationError("aud is a list of one member; an unbound token's aud is a string")
    resources = [str(a) for a in aud[1:]]
    if aud[0] in resources or any(a >= b for a, b in itertools.pairwise(resources)):
        raise VerificationError("aud resources are not sorted and unique")
    try:
        check_resources(resources)
    except ValueError as e:
        raise VerificationError(f"aud resources: {e}") from e
    return str(aud[0]), resources


def verify_token(
    jwt: str,
    jwks: dict[str, Any],
    *,
    issuer: str | None = None,
    audience: str | None = None,
    now: float | None = None,
    resource: str | None = None,
    ignore_resources: bool = False,
) -> Token:
    """Verify ``jwt`` against a JWKS document and return the decoded, verified token.

    **Resources (RFC 8707).** A token bound to MCP endpoints is refused unless ``resource``
    names one of them exactly (the endpoint's canonical URL, ``<public_url>/mcp/<server>``):
    a verifier that does not say where it is must not accept a bound token as if it were
    unbound. A token bound to none passes with or without ``resource``. Pass
    ``ignore_resources=True`` only if you check :attr:`Token.resources` yourself.

    Checks: ``alg`` is ``EdDSA``, the Ed25519 signature (key chosen by ``kid`` when the header
    has one, else the first Ed25519 key), ``typ``, ``exp``, ``iss``/``aud`` (see below), and
    that ``sub`` and ``act`` agree with ``chain``. ``typ`` must be exactly ``attenuo+jwt`` both in
    the header and in the claims, so another kind of JWT signed with the same key is refused.
    Raises :class:`VerificationError` for a token that fails a check or cannot be read as a
    delegation token.
    A token bound to MCP endpoints has a list ``aud``: the audience first, then its
    :attr:`Token.resources`; ``audience`` pins the first member.

    **Issuer and audience are checked only when you pass them.** With ``issuer=`` the ``iss``
    claim must equal it, and with ``audience=`` the audience must equal it. Without them the
    claims only have to be present, so any token signed by a key in ``jwks`` passes, whatever
    server or audience it was issued for. Pass both in production.

    **Not checked:** ``nbf`` and ``iat`` (only ``exp`` is compared with the clock, ``now``), the
    detached ``ou_sig`` over the user block, the chain's own rules (each hop's expiry, and that
    each hop narrows the one before it), and the header's ``crit``. The server checks all of them
    on every request. Needs the ``verify`` extra (``cryptography``).
    """
    try:
        tok = decode_token(jwt)
    except AttenuoError as e:
        raise VerificationError(str(e)) from e
    _check_ed25519_signature(jwt.strip(), tok.header, jwks)

    if tok.header.get("typ") != TOKEN_TYPE:
        raise VerificationError(f"header typ is {tok.header.get('typ')!r}, expected {TOKEN_TYPE!r}")
    c = tok.claims
    if c.get("typ") != TOKEN_TYPE:
        raise VerificationError(f"unexpected token type {c.get('typ')!r}")
    if int(c["exp"]) <= (time.time() if now is None else now):
        raise VerificationError("token expired")
    if not isinstance(c.get("iss"), str):
        raise VerificationError("missing iss claim")
    if issuer is not None and c["iss"] != issuer:
        raise VerificationError(f"iss is {c['iss']!r}, expected {issuer!r}")
    aud, resources = _audience(c.get("aud"))
    if audience is not None and aud != audience:
        raise VerificationError(f"aud is {aud!r}, expected {audience!r}")
    if resources and not ignore_resources:
        if resource is None:
            raise VerificationError(
                "token is bound to resources; pass resource= (the endpoint's URL), or "
                "ignore_resources=True to check Token.resources yourself"
            )
        if resource not in resources:
            raise VerificationError(f"token is not bound to resource {resource!r}")
    if c.get("sub") != tok.chain.user.subject:
        raise VerificationError("sub does not match the chain's originating user")
    if _act_agents(c.get("act")) != list(tok.chain.agents):
        raise VerificationError("act does not match the chain's agents")
    return Token(
        jwt=tok.jwt,
        lease=tok.lease,
        expires_at=tok.expires_at,
        chain=tok.chain,
        claims=tok.claims,
        header=tok.header,
        verified=True,
    )
