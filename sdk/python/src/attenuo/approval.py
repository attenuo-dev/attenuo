"""Signed approval tokens: offline verification for an external PEP (output labelling, ADR-0009).

When an approval is granted, the server's answer carries ``approval_token``: a compact JWS with
header ``typ`` ``attenuo-approval+jwt``, signed with the issuer key that signs delegation tokens
(same ``kid``, same JWKS). Its claims bind it to one call of one hop of one run:

``iss``, ``aud``
    the issuer, as in a delegation token
``sub``, ``by``
    the approver's subject, and ``user`` or ``operator``
``chain_id``, ``lease``
    the delegation run and the lease of the hop that made the call
``ch``
    the call hash, :func:`call_hash`
``iat``, ``exp``, ``jti``
    when it was granted, the approval's expiry, the approval id
``cnf.jkt``
    the calling hop's key thumbprint, when the request that asked for the approval proved its
    DPoP key
``cnf.x5t#S256``
    the calling hop's TLS client certificate thumbprint, when the request that asked for the
    approval showed the certificate its token is bound to (ADR-0027); never with ``cnf.jkt``

An agent retries the call with the token in ``params._meta["dev.attenuo/approval"]``
(:data:`META_APPROVAL_KEY`); :meth:`attenuo.Client.call_tool_with_approval` does this. The
server's approval record is what makes it single use: :func:`verify_approval_token` proves the
grant was made, not that it has not been used.
"""

from __future__ import annotations

import hashlib
from collections.abc import Collection
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import EllipsisType
from typing import Any

import rfc8785

from ._jws import ALGORITHMS, check_algorithms, check_signature
from ._untrusted import clock, json_part, refuses_with, split
from .errors import AttenuoError, VerificationError

APPROVAL_TOKEN_TYPE = "attenuo-approval+jwt"
"""Header ``typ`` of an approval token."""

META_APPROVAL_KEY = "dev.attenuo/approval"
"""The ``params._meta`` key that carries an approval token on a retried call."""


@dataclass(frozen=True)
class ApprovalClaims:
    """The verified claims of an approval token."""

    approval_id: str
    """``jti``."""
    approver: str
    """``sub``: the user's subject, or ``urn:attenuo:admin`` for an operator."""
    by: str
    """``user`` or ``operator``."""
    chain_id: str
    lease: str
    call_hash: str
    """``ch``."""
    issued_at: datetime
    expires_at: datetime
    jkt: str | None
    """``cnf.jkt``, or ``None`` for a bearer hop."""
    issuer: str
    audience: str
    raw: dict[str, Any] = field(repr=False)
    x5t_s256: str | None = None
    """``cnf.x5t#S256``, or ``None`` unless the hop's token is certificate-bound."""


def call_hash(server: str, tool: str, arguments: dict[str, Any] | None = None) -> str:
    """The hash an approval is bound to: SHA-256, hex, of the RFC 8785 canonical JSON of
    ``{"server", "tool", "arguments"}``, as the server computes it (``ToolCall::call_hash``).
    ``_meta`` is not an argument and is never part of it."""
    canonical = rfc8785.dumps({"server": server, "tool": tool, "arguments": arguments or {}})
    return hashlib.sha256(canonical).hexdigest()


def _decode(part: str, what: str) -> dict[str, Any]:
    try:
        value = json_part(part)
    except ValueError as e:
        raise VerificationError(f"approval token {what} is not JSON: {e}") from e
    if not isinstance(value, dict):
        raise VerificationError(f"approval token {what} is not an object")
    return value


def _time(value: Any, claim: str) -> datetime:
    if not isinstance(value, int) or isinstance(value, bool):
        raise VerificationError(f"missing or non-integer {claim} claim")
    return datetime.fromtimestamp(value, tz=timezone.utc)


def verify_approval_token(
    token: str,
    jwks: dict[str, Any],
    *,
    chain_id: str | None = None,
    lease: str | None = None,
    call_hash: str | None = None,
    jkt: str | EllipsisType | None = ...,
    x5t_s256: str | EllipsisType | None = ...,
    issuer: str | None = None,
    audience: str | None = None,
    now: float | None = None,
    algorithms: Collection[str] = ALGORITHMS,
) -> ApprovalClaims:
    """Verify an approval token offline against the issuer's JWKS and return its claims.

    Checks the signature (the key and ``algorithms`` are as in :func:`~attenuo.verify_token`),
    header ``typ``, ``exp`` against ``now`` (default: the clock), ``iss``/``aud`` when given,
    and each binding that is given:
    ``chain_id`` (the call's run), ``lease`` (the calling hop's lease), ``call_hash`` (see
    :func:`call_hash`) and ``jkt`` (the calling hop's key thumbprint; pass ``None`` for a bearer
    hop, whose token must then carry no ``cnf``; leave it out to skip the check), or instead
    ``x5t_s256`` (the certificate thumbprint of a certificate-bound hop, with the same rules).
    ``cnf`` must hold exactly one of ``jkt`` and ``x5t#S256``. Raises
    :class:`~attenuo.VerificationError` for every token it refuses, :class:`ValueError` when both
    ``jkt`` and ``x5t_s256`` are given or ``algorithms`` names none or an unknown one, and
    :class:`TypeError` for a ``now`` that is not a finite number.
    Needs the ``verify`` extra.
    """
    if not isinstance(jkt, EllipsisType) and not isinstance(x5t_s256, EllipsisType):
        raise ValueError("pass at most one of jkt and x5t_s256")
    current = clock(now)
    accepted = check_algorithms(algorithms)
    with refuses_with(VerificationError):
        return _verify(
            token,
            jwks,
            chain_id,
            lease,
            call_hash,
            jkt,
            x5t_s256,
            issuer,
            audience,
            current,
            accepted,
        )


def _verify(
    token: str,
    jwks: dict[str, Any],
    chain_id: str | None,
    lease: str | None,
    call_hash: str | None,
    jkt: str | EllipsisType | None,
    x5t_s256: str | EllipsisType | None,
    issuer: str | None,
    audience: str | None,
    now: float,
    algorithms: Collection[str],
) -> ApprovalClaims:
    try:
        parts = split(token.strip())
        header = _decode(parts[0], "header")
        claims = _decode(parts[1], "payload")
    except AttenuoError as e:
        raise VerificationError(str(e)) from e
    check_signature(token.strip(), header, jwks, algorithms)
    if header.get("typ") != APPROVAL_TOKEN_TYPE:
        raise VerificationError(f"typ is {header.get('typ')!r}, expected {APPROVAL_TOKEN_TYPE!r}")
    expires_at = _time(claims.get("exp"), "exp")
    if expires_at.timestamp() <= now:
        raise VerificationError("approval token expired")
    strings = {}
    for claim in ("iss", "aud", "sub", "by", "chain_id", "lease", "ch", "jti"):
        value = claims.get(claim)
        if not isinstance(value, str):
            raise VerificationError(f"missing {claim} claim")
        strings[claim] = value
    cnf = claims.get("cnf")
    token_jkt: str | None = None
    token_x5t: str | None = None
    if cnf is not None:
        members = list(cnf) if isinstance(cnf, dict) else []
        if members == ["jkt"] and isinstance(cnf["jkt"], str):
            token_jkt = cnf["jkt"]
        elif members == ["x5t#S256"] and isinstance(cnf["x5t#S256"], str):
            token_x5t = cnf["x5t#S256"]
        else:
            raise VerificationError("cnf must hold exactly one of jkt and x5t#S256")
    checks: list[tuple[str, str | None, str | None]] = [
        ("iss", issuer, strings["iss"]),
        ("aud", audience, strings["aud"]),
        ("chain_id", chain_id, strings["chain_id"]),
        ("lease", lease, strings["lease"]),
        ("ch", call_hash, strings["ch"]),
    ]
    for claim, want, got in checks:
        if want is not None and got != want:
            raise VerificationError(f"{claim} is {got!r}, expected {want!r}")
    # Exact kind and value: a None expects no cnf at all.
    for name, wanted in (("jkt", jkt), ("x5t#S256", x5t_s256)):
        if isinstance(wanted, EllipsisType):
            continue
        if wanted is None and cnf is not None:
            raise VerificationError(f"cnf is {cnf!r}, expected none")
        token_value = token_jkt if name == "jkt" else token_x5t
        if wanted is not None and token_value != wanted:
            raise VerificationError(f"cnf.{name} is {token_value!r}, expected {wanted!r}")
    return ApprovalClaims(
        approval_id=strings["jti"],
        approver=strings["sub"],
        by=strings["by"],
        chain_id=strings["chain_id"],
        lease=strings["lease"],
        call_hash=strings["ch"],
        issued_at=_time(claims.get("iat"), "iat"),
        expires_at=expires_at,
        jkt=token_jkt,
        issuer=strings["iss"],
        audience=strings["aud"],
        raw=claims,
        x5t_s256=token_x5t,
    )
