"""Request building and response parsing shared by the sync and async clients (no I/O here)."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, TypeAlias
from urllib.parse import quote

import httpx

from ._untrusted import b64url_decode
from .capability import capabilities_to_json
from .errors import (
    ApiError,
    ApprovalDeclined,
    ApprovalNotGranted,
    ApprovalRequired,
    AttenuoError,
    Denied,
    RateLimited,
    RpcError,
    Unauthorized,
    Unavailable,
)
from .token import Token, check_resources, decode_token, parse_time

TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
TYPE_JWT = "urn:ietf:params:oauth:token-type:jwt"
TYPE_ID_TOKEN = "urn:ietf:params:oauth:token-type:id_token"
#: RFC 7523 §2.2 ``client_assertion_type`` of a ``private_key_jwt`` client assertion.
CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
AUTHORIZATION_DETAILS_TYPE = "attenuo_capabilities"

CODE_UNAUTHORIZED = -32001
CODE_DENIED = -32003
CODE_APPROVAL_REQUIRED = -32008
CODE_UNAVAILABLE = -32006
CODE_TOO_MANY = -32007
RETRY_AFTER_HEADER = "retry-after"
DECISION_ID_HEADER = "x-attenuo-decision-id"
SESSION_HEADER = "mcp-session-id"
MCP_ACCEPT = "application/json, text/event-stream"


def is_event_stream(content_type: str | None) -> bool:
    """Is a ``Content-Type`` that of an SSE body? Only when its media type (before any ``;``,
    stripped, in any case) is exactly ``text/event-stream``, as the proxy reads it: the proxy
    screens a body as SSE only then, so a body under any other type
    (``application/x; a=text/event-stream``, say) was not screened as SSE, and a message in
    the shape of the proxy's stream-end event in it may be an upstream's.
    """
    media_type = (content_type or "").split(";", 1)[0].strip()
    return media_type.isascii() and media_type.lower() == "text/event-stream"


def is_json(content_type: str | None) -> bool:
    """Is a ``Content-Type`` that of a JSON body? Only when its media type (before any ``;``,
    stripped, in any case) is exactly ``application/json``, as the proxy reads it: the proxy
    screens no other body, so a message in a body of any other type was never labelled or
    filtered and is not an answer."""
    media_type = (content_type or "").split(";", 1)[0].strip()
    return media_type.isascii() and media_type.lower() == "application/json"


def normalize_base(url: str) -> str:
    base = url.rstrip("/")
    if not base.startswith(("http://", "https://")):
        raise ValueError(
            f"server_url must be the attenuo server's base URL (http://host:port), got {url!r}. "
            "To name an MCP upstream, pass it as the `server` argument of call_tool/list_tools."
        )
    return base


def path_segment(value: str, what: str) -> str:
    """``value`` as one percent-encoded URL path segment.

    Server names and lease ids can come from untrusted input (a lease id is read from a token
    an agent handed over). Left as they are, ``../`` or ``?`` in them would send the request,
    with this client's bearer, to another endpoint (SR-31). ``.`` and ``..`` are refused
    because URL normalization removes them even inside an encoded path.
    """
    if value in ("", ".", ".."):
        raise ValueError(f"{what} must be a non-empty name other than '.' and '..', got {value!r}")
    return quote(value, safe="")


def bearer(token: Token | str | None, default: Token | str | None = None) -> str:
    chosen = token if token is not None else default
    if chosen is None:
        raise ValueError("no token: pass one, or give the client a default `token=`")
    return chosen.jwt if isinstance(chosen, Token) else str(chosen).strip()


# --- results ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class Lease:
    """Result of ``renew``."""

    lease: str
    expires_at: datetime
    expires_in: int


@dataclass(frozen=True)
class ToolResult:
    """An allowed ``tools/call``. ``is_error`` means the *tool* reported an error."""

    content: list[dict[str, Any]]
    is_error: bool
    decision_id: str | None
    raw: dict[str, Any] = field(repr=False)

    @property
    def text(self) -> str:
        """All text content items joined with newlines."""
        return "\n".join(str(c.get("text", "")) for c in self.content if c.get("type") == "text")

    @property
    def structured_content(self) -> Any:
        return self.raw.get("structuredContent")


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    input_schema: dict[str, Any] = field(repr=False)
    raw: dict[str, Any] = field(repr=False)


@dataclass(frozen=True)
class AuthzenDecision:
    """Answer to an AuthZEN evaluation. A ``False`` decision is returned, never raised.

    On ``reason == "approval_required"`` the fields the proxy's ``-32008`` carries are set too:
    ``call_hash`` (what an approval is bound to), and ``approval_id`` and ``expires_at`` of the
    pending approval. ``approval_id`` is ``None`` when the server opened none: the run already
    has as many pending approvals as it keeps (32), and a PEP that gets diagnostics sees
    ``"too many pending approvals for this run"`` in ``diagnostics``. The call is then simply
    denied until an approval of the run is decided or lapses.

    On ``reason == "approval_declined"`` (the server sets ``[approvals]
    decline_blocks_retry_seconds``), ``approval_id`` is the declined approval and
    ``blocked_until`` is when asking again for the call makes sense.
    """

    decision: bool
    reason: str
    decision_id: str | None
    policy_ids: list[str]
    diagnostics: list[Any]
    approval_id: str | None = None
    call_hash: str | None = None
    expires_at: datetime | None = None
    error: AuthzenEntryError | None = None
    blocked_until: datetime | None = None

    def __bool__(self) -> bool:
        return self.decision


@dataclass(frozen=True)
class AuthzenEntryError:
    """Why one entry of an AuthZEN batch failed (``context.error``): the HTTP ``status`` and
    error ``code`` a single evaluation of it would have answered (``invalid_request``,
    ``unknown_tool``, ...) and the server's ``message``. The entry counts as a deny; the rest
    of the batch is decided as usual."""

    status: int
    code: str
    message: str


@dataclass(frozen=True)
class AuthzenEvaluation:
    """One call to decide in :meth:`~attenuo.Client.authzen_evaluate_batch`: the tool
    ``server/tool`` with ``arguments``. A ``(server, tool)`` or ``(server, tool, arguments)``
    tuple is taken too."""

    server: str
    tool: str
    arguments: dict[str, Any] | None = None


AuthzenEvaluationLike: TypeAlias = (
    AuthzenEvaluation | tuple[str, str] | tuple[str, str, dict[str, Any] | None]
)

EVALUATIONS_SEMANTICS = ("execute_all", "deny_on_first_deny", "permit_on_first_permit")


@dataclass(frozen=True)
class AuthzenConfiguration:
    """The AuthZEN discovery document (``GET /.well-known/authzen-configuration``, AuthZEN 1.0
    section 9): the decision point's base URL and its two evaluation endpoints, as the server
    publishes them (from ``[server] public_url``)."""

    policy_decision_point: str
    access_evaluation_endpoint: str
    access_evaluations_endpoint: str
    raw: dict[str, Any] = field(repr=False)
    #: ``""`` when the server does not publish action search.
    search_action_endpoint: str = ""


@dataclass(frozen=True)
class AuthzenAction:
    """One result of an AuthZEN action search: the tool ``server/name`` that an evaluation
    with the same token and arguments would allow now."""

    name: str
    server: str


@dataclass(frozen=True)
class AuthzenActionPage:
    """One page of ``POST /access/v1/search/action``. ``next_token`` is the token of the next
    page, ``None`` after the last (the server's ``""``). A page can hold fewer results than its
    ``limit``, even none, while ``next_token`` is set: ``limit`` bounds how many catalogued
    tools one page evaluates, not how many it returns."""

    actions: list[AuthzenAction]
    next_token: str | None
    raw: dict[str, Any] = field(repr=False)


@dataclass(frozen=True)
class Approval:
    """An approval as ``GET /approvals/{id}`` and the ``/admin/approvals`` routes show it.
    Fields the dataclass does not name (``labels``, ``decision_id``, ``created_at``, ...) are
    in ``raw``, among them ``untrusted_args`` (``[{arg, seq, kind}]``, present when an argument
    of the call matched an untrusted result of the run), ``untrusted_args_left_out`` (how many
    more did, present when there are any) and ``index_incomplete`` (``True`` when the run has read
    more than the server indexed, else absent).

    ``state`` is ``pending``, ``granted``, ``declined`` or ``consumed``; ``expired`` is the
    server's view of whether ``expires_at`` has passed. ``usable`` is true for a grant that a
    retry of the identical call can still use. ``approval_token`` is the signed approval token
    (``attenuo-approval+jwt``) the server returns while the approval is granted and unexpired,
    else ``None``; see :mod:`attenuo.approval`.
    """

    approval_id: str
    state: str
    expired: bool
    chain_id: str
    call_hash: str
    server: str
    tool: str
    arguments: dict[str, Any]
    expires_at: datetime | None
    approver: dict[str, Any] | None
    consumed_by: str | None
    raw: dict[str, Any] = field(repr=False)
    approval_token: str | None = field(default=None, repr=False)

    @property
    def usable(self) -> bool:
        return self.state == "granted" and not self.expired


# --- plain HTTP ------------------------------------------------------------------------------


def error_from_response(resp: httpx.Response) -> ApiError:
    """The :class:`ApiError` (:class:`Unauthorized` for a 401) for a non-success answer.

    ``decision_id`` is the body's ``decision_id`` when ``X-Attenuo-Decision-Id`` vouches for
    it (see :func:`_proven_decision_id`). A JSON-RPC error body (the proxy's 401) gives its
    ``data.reason`` and ``data``. The server's load refusals are :class:`Unavailable` (503
    ``temporarily_unavailable``, or the proxy's ``-32006``) and :class:`RateLimited` (429
    ``rate_limited``, or the proxy's ``-32007``); see :func:`_rpc_refusal` for the proxy's.
    """
    text = resp.text
    error, detail, description = "http_error", text.strip(), None
    code: str | None = None
    claimed: Any = None
    reason: str | None = None
    data: dict[str, Any] | None = None
    try:
        body = json.loads(text)
    except ValueError:
        body = None
    if isinstance(body, dict) and isinstance(body.get("error"), str):
        error = body["error"]
        detail = str(body.get("detail", ""))
        description = body.get("error_description")
        code = _opt_str(body.get("code"))
        claimed = body.get("decision_id")
    elif isinstance(body, dict) and isinstance(body.get("error"), dict):
        # A JSON-RPC error body (the proxy's 401).
        error = str(body["error"].get("code", "rpc_error"))
        detail = str(body["error"].get("message", ""))
        raw_data = body["error"].get("data")
        data = raw_data if isinstance(raw_data, dict) else {}
        claimed = data.get("decision_id")
        reason = _opt_str(data.get("reason")) or "unauthorized"
        code = _opt_str(data.get("code")) or reason
    decision_id = _proven_decision_id(resp, claimed)
    refusal: ApiError | None = None
    if data is not None:
        refusal = _rpc_refusal(resp, body["error"].get("code"), detail, data)
    elif isinstance(body, dict) and isinstance(body.get("error"), str):
        refusal = _rest_refusal(resp, error, detail, description)
    if refusal is not None:
        return refusal
    if resp.status_code == 401:
        return Unauthorized(
            resp.status_code,
            error,
            detail,
            description,
            decision_id,
            reason=reason,
            data=data,
            code=code,
        )
    return ApiError(resp.status_code, error, detail, description, decision_id, code)


def retry_after(resp: httpx.Response) -> int | None:
    """``Retry-After`` in whole seconds, ``None`` when it is missing or not a plain
    non-negative number (an HTTP-date is not read: the server sends seconds only)."""
    value = resp.headers.get(RETRY_AFTER_HEADER)
    if value is None:
        return None
    value = value.strip()
    if not (value.isascii() and value.isdigit()):
        return None
    return int(value)


def _rest_refusal(
    resp: httpx.Response, error: str, detail: str, description: Any
) -> ApiError | None:
    """The server's own 503 ``temporarily_unavailable`` or 429 ``rate_limited`` answer of a REST
    route as :class:`Unavailable` or :class:`RateLimited`, else ``None``."""
    reason = description if isinstance(description, str) and description else error
    if resp.status_code == 503 and error == "temporarily_unavailable":
        return Unavailable(reason, retry_after(resp), detail)
    if resp.status_code == 429 and error == "rate_limited":
        return RateLimited(reason, retry_after(resp), detail)
    return None


def _rpc_refusal(
    resp: httpx.Response, code: Any, message: str, data: dict[str, Any]
) -> ApiError | None:
    """The proxy's own 503 ``-32006`` or 429 ``-32007`` as :class:`Unavailable` or
    :class:`RateLimited`, else ``None``. The proxy sets ``Retry-After`` on these and never
    relays one from an upstream, so an answer without it is an upstream's own error."""
    if RETRY_AFTER_HEADER not in resp.headers:
        return None
    reason = _opt_str(data.get("reason"))
    if resp.status_code == 503 and code == CODE_UNAVAILABLE:
        return Unavailable(reason or "temporarily_unavailable", retry_after(resp), message, data)
    if resp.status_code == 429 and code == CODE_TOO_MANY:
        return RateLimited(reason or "rate_limited", retry_after(resp), message, data)
    return None


RETRIED_REASONS = {503: "overloaded", 429: "rate_limited"}


def retryable_refusal(resp: httpx.Response) -> Unavailable | RateLimited | None:
    """The error of a refusal that the client's ``max_retries`` may retry: 503 ``overloaded``
    or 429 ``rate_limited`` from the server's ``[limits]``, refused before any work. ``None``
    for any other answer, ``request_timeout`` and every denial included. Reads the body."""
    wanted = RETRIED_REASONS.get(resp.status_code)
    if wanted is None:
        return None
    err = error_from_response(resp)
    if isinstance(err, (Unavailable, RateLimited)) and err.reason == wanted:
        return err
    return None


def json_body(resp: httpx.Response) -> Any:
    """The JSON body of a success response; raises ``ApiError`` otherwise."""
    if not resp.is_success:
        raise error_from_response(resp)
    try:
        return resp.json()
    except (ValueError, RecursionError) as e:
        raise AttenuoError(f"server sent non-JSON ({resp.status_code}): {resp.text[:200]}") from e


#: The ``format`` of ``/.well-known/attenuo-audit-keys.json``.
AUDIT_KEYS_FORMAT = "attenuo-audit-keys-v1"


def _each_member_once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("an object has a member twice")
    return out


def audit_keys_from_response(resp: httpx.Response, *, jwks: bool = False) -> dict[str, Any]:
    """The audit keys document of ``resp``, or with ``jwks`` the JWK Set that a server from
    before the document has in its place. Anything else raises: a status other than 200 too, and
    an object with a member twice, of which another reader may take the other one."""
    what = "JWKS" if jwks else "audit keys document"
    if not resp.is_success:
        raise error_from_response(resp)
    if resp.status_code != 200:
        raise AttenuoError(f"server sent no {what}: it answered {resp.status_code}, not 200")
    try:
        body = resp.json(object_pairs_hook=_each_member_once)
    except (ValueError, RecursionError) as e:
        raise AttenuoError(f"server sent no {what}: its answer cannot be read ({e})") from e
    if not isinstance(body, dict) or not isinstance(body.get("keys"), list):
        raise AttenuoError(f"server sent no {what}: it has no `keys` list")
    if not jwks and body.get("format") != AUDIT_KEYS_FORMAT:
        raise AttenuoError(f"server sent no {what}: its `format` is not `{AUDIT_KEYS_FORMAT}`")
    return body


def resources_json(resource: str | Iterable[str] | None) -> list[str]:
    """RFC 8707 ``resource`` as the list ``POST /token`` takes: ``None`` or an empty iterable is
    none, a string is one. Each must be a non-empty string; the server checks that it is the
    ``resource`` of an MCP endpoint's protected resource metadata (``<public_url>/mcp/<name>``,
    exactly). The server's bounds hold here too: at most 64, each at most 2,048 bytes."""
    if resource is None:
        return []
    values = [resource] if isinstance(resource, str) else list(resource)
    check_resources(values)
    return values


def exchange_body(
    subject_token: Token | str,
    actor: str,
    capabilities: Any,
    ttl_seconds: int | None,
    client_id: str | None,
    client_secret: str | None,
    subject_token_type: str | None,
    actor_token: str | None = None,
    may_act: Iterable[str] | None = None,
    client_assertion: str | None = None,
    client_cert: bool = False,
    resource: str | Iterable[str] | None = None,
) -> dict[str, Any]:
    """The ``POST /token`` body. ``client_cert`` is whether the client presents a TLS client
    certificate: then, with no secret, client assertion or actor token, ``client_id`` (the
    actor by default) is sent alone and the certificate authenticates it (RFC 8705
    ``self_signed_tls_client_auth``). Next to an actor token no ``client_id`` is sent, since
    with a certificate on the connection it would make the certificate count too."""
    if actor_token is not None and not actor_token.strip():
        raise ValueError("actor_token is empty")
    resources = resources_json(resource)
    if client_assertion is not None and not client_assertion.strip():
        raise ValueError("client_assertion is empty")
    if client_assertion is not None and client_secret:
        # RFC 6749 §2.3: one client authentication method per request.
        raise ValueError("use client_secret or client_assertion, not both")
    by_cert = client_cert and not client_secret and client_assertion is None and actor_token is None
    if client_id is not None and not client_secret and client_assertion is None and not by_cert:
        raise ValueError(
            "client_id goes with client_secret, client_assertion or a TLS client certificate "
            "(without an actor_token)"
        )
    if client_secret and client_id is None:
        # A hop n+1 exchange authenticates as its actor.
        client_id = actor
    subject = bearer(subject_token)
    if subject_token_type is None:
        # Agent credentials (a client secret or an actor token) alone do not make this hop 0:
        # the server also requires them, as the actor's, on a hop n+1 exchange. Hop 0 is an
        # IdP credential, which is not an attenuo delegation token.
        authenticated = (
            client_secret is not None
            or actor_token is not None
            or client_assertion is not None
            or by_cert
        )
        intake = authenticated and not is_delegation_token(subject_token)
        subject_token_type = TYPE_ID_TOKEN if intake else TYPE_JWT
    body: dict[str, Any] = {
        "grant_type": TOKEN_EXCHANGE_GRANT,
        "subject_token": subject,
        "subject_token_type": subject_token_type,
        "actor": actor,
        "authorization_details": [
            {
                "type": AUTHORIZATION_DETAILS_TYPE,
                "capabilities": capabilities_to_json(capabilities),
            }
        ],
    }
    if ttl_seconds is not None:
        body["requested_ttl_seconds"] = int(ttl_seconds)
    if client_secret:
        body["client_id"] = client_id
        body["client_secret"] = client_secret
    if client_assertion is not None:
        # RFC 7523 §2.2 private_key_jwt; the server reads the client id from its `sub`.
        if client_id is not None:
            body["client_id"] = client_id
        body["client_assertion_type"] = CLIENT_ASSERTION_TYPE
        body["client_assertion"] = client_assertion.strip()
    if by_cert:
        # RFC 8705 §2.2: the certificate on the connection authenticates this client id.
        body["client_id"] = client_id if client_id is not None else actor
    if actor_token is not None:
        # RFC 8693 §2.1: a workload-identity JWT (e.g. a SPIFFE JWT-SVID) for the actor.
        body["actor_token"] = actor_token.strip()
        body["actor_token_type"] = TYPE_JWT
    if may_act is not None:
        body["may_act"] = may_act_json(may_act)
    if resources:
        # RFC 8707: the MCP endpoints the new token is for (ADR-0032).
        body["resource"] = resources
    return body


# The largest ``exp`` magnitude :func:`assertion_expiry` reads: the server's ``i64`` seconds.
_EXP_LIMIT = 2**63 - 1


def assertion_expiry(body: dict[str, Any]) -> int | None:
    """The ``exp`` of the ``client_assertion`` in a ``POST /token`` ``body``, read without
    verifying anything; ``None`` when the body has none or its ``exp`` cannot be read.

    A load refusal (429 ``rate_limited``, 503 ``overloaded``) leaves the assertion unspent, so
    the retry may send it again, but only before it expires: the client's retry does not wait
    past this time (:func:`attenuo._retry.left_until`)."""
    assertion = body.get("client_assertion")
    if not isinstance(assertion, str):
        return None
    parts = assertion.split(".")
    if len(parts) != 3:
        return None
    try:
        claims = json.loads(b64url_decode(parts[1]))
    except (AttenuoError, ValueError, RecursionError):
        # RecursionError: nesting deeper than the decoder recurses (SR-113).
        return None
    exp = claims.get("exp") if isinstance(claims, dict) else None
    if isinstance(exp, bool):
        return None
    if isinstance(exp, int):
        # One no float holds would make the retry's deadline raise OverflowError (SR-113);
        # the server's `numeric_date` refuses it anyway.
        return exp if -_EXP_LIMIT <= exp <= _EXP_LIMIT else None
    if isinstance(exp, float) and math.isfinite(exp) and -_EXP_LIMIT <= exp <= _EXP_LIMIT:
        return int(exp)
    return None


def may_act_json(may_act: Iterable[str]) -> dict[str, list[str]]:
    """The RFC 8693 §4.4 ``may_act`` claim for a list of agent ids."""
    if isinstance(may_act, str):
        raise TypeError("may_act is a list of agent ids, not a string")
    agents = list(may_act)
    if not all(isinstance(a, str) and a for a in agents):
        raise ValueError("may_act agent ids must be non-empty strings")
    return {"sub": agents}


def is_delegation_token(token: Token | str) -> bool:
    """Does ``token`` decode as an attenuo delegation token? Nothing is verified."""
    if isinstance(token, Token):
        return True
    try:
        decode_token(str(token))
    except AttenuoError:
        return False
    return True


def token_from_response(body: Any) -> Token:
    if not isinstance(body, dict) or "access_token" not in body:
        raise AttenuoError(f"unexpected token response: {str(body)[:200]}")
    return decode_token(body["access_token"], lease=body.get("lease"))


def lease_from_response(body: Any) -> Lease:
    return Lease(
        lease=str(body["lease"]),
        expires_at=parse_time(body["expires_at"]),
        expires_in=int(body["expires_in"]),
    )


def authzen_body(server: str, tool: str, arguments: dict[str, Any] | None) -> dict[str, Any]:
    # The server fills an empty subject id from the verified chain.
    return {
        "subject": {"type": "agent", "id": ""},
        "action": {"name": tool, "properties": {"server": server}},
        "resource": {"type": "tool", "id": f"{server}/{tool}"},
        "context": {"input": arguments or {}},
    }


def authzen_batch_body(
    evaluations: Iterable[AuthzenEvaluationLike], semantic: str | None
) -> dict[str, Any]:
    """The ``POST /access/v1/evaluations`` body: the subject as the top-level default (the
    server fills it from the verified chain) and one ``action``/``resource``/``context`` entry
    per call. ``ValueError`` for no call, since the server answers an empty batch as a single
    evaluation, or for an unknown ``semantic``."""
    entries = []
    for ev in evaluations:
        if isinstance(ev, tuple):
            ev = AuthzenEvaluation(*ev)
        if not isinstance(ev, AuthzenEvaluation):
            raise TypeError(f"an evaluation is an AuthzenEvaluation or a tuple, got {ev!r}")
        one = authzen_body(ev.server, ev.tool, ev.arguments)
        del one["subject"]
        entries.append(one)
    if not entries:
        raise ValueError("an AuthZEN batch needs at least one evaluation")
    body: dict[str, Any] = {"subject": {"type": "agent", "id": ""}, "evaluations": entries}
    if semantic is not None:
        if semantic not in EVALUATIONS_SEMANTICS:
            raise ValueError(
                f"semantic must be one of {', '.join(EVALUATIONS_SEMANTICS)}, got {semantic!r}"
            )
        body["options"] = {"evaluations_semantic": semantic}
    return body


def authzen_batch_from_response(body: Any) -> list[AuthzenDecision]:
    """The decisions of a batch answer, in request order. A batch stopped by its semantic
    answers fewer entries than it asked."""
    items = body.get("evaluations") if isinstance(body, dict) else None
    if not isinstance(items, list):
        raise AttenuoError(f"unexpected AuthZEN batch response: {str(body)[:200]}")
    return [authzen_from_response(item if isinstance(item, dict) else {}) for item in items]


def authzen_configuration_from_json(body: Any) -> AuthzenConfiguration:
    if not isinstance(body, dict):
        raise AttenuoError(f"unexpected AuthZEN configuration: {str(body)[:200]}")
    return AuthzenConfiguration(
        policy_decision_point=str(body.get("policy_decision_point", "")),
        access_evaluation_endpoint=str(body.get("access_evaluation_endpoint", "")),
        access_evaluations_endpoint=str(body.get("access_evaluations_endpoint", "")),
        raw=body,
        search_action_endpoint=str(body.get("search_action_endpoint", "")),
    )


def advance_cursor(cur: str | None, last: str | None) -> str | None:
    """``cur`` to follow next, refusing a cursor that repeats the one just sent (which would
    page forever)."""
    if cur is not None and cur == last:
        raise AttenuoError("paging did not advance (the server sent the same cursor again)")
    return cur


def authzen_search_action_body(
    server: str,
    arguments: dict[str, Any] | None,
    page_token: str | None = None,
    limit: int | None = None,
) -> dict[str, Any]:
    """The ``POST /access/v1/search/action`` body: the subject (filled in by the server from
    the verified chain), the MCP ``server`` as the resource, the arguments every candidate is
    decided with, and ``page`` when a token or limit is given."""
    body: dict[str, Any] = {
        "subject": {"type": "agent", "id": ""},
        "resource": {"type": "mcp_server", "id": server},
        "context": {"input": arguments or {}},
    }
    page: dict[str, Any] = {}
    if page_token:
        page["token"] = page_token
    if limit is not None:
        page["limit"] = limit
    if page:
        body["page"] = page
    return body


def authzen_search_action_from_response(body: Any) -> AuthzenActionPage:
    items = body.get("results") if isinstance(body, dict) else None
    if not isinstance(items, list):
        raise AttenuoError(f"unexpected AuthZEN action search response: {str(body)[:200]}")
    actions = []
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise AttenuoError(f"unexpected AuthZEN action search result: {str(item)[:200]}")
        props = item.get("properties")
        server = props.get("server") if isinstance(props, dict) else None
        actions.append(AuthzenAction(name=item["name"], server=str(server or "")))
    page = body.get("page")
    token = page.get("next_token") if isinstance(page, dict) else None
    return AuthzenActionPage(
        actions=actions,
        next_token=token if isinstance(token, str) and token else None,
        raw=body,
    )


def _entry_error(value: Any) -> AuthzenEntryError | None:
    if not isinstance(value, dict):
        return None
    status = value.get("status")
    return AuthzenEntryError(
        status=status if isinstance(status, int) and not isinstance(status, bool) else 0,
        code=str(value.get("code", "")),
        message=str(value.get("message", "")),
    )


def authzen_from_response(body: Any) -> AuthzenDecision:
    ctx = body.get("context") or {}
    return AuthzenDecision(
        decision=body.get("decision") is True,
        reason=str(ctx.get("reason", "")),
        decision_id=ctx.get("decision_id"),
        policy_ids=list(ctx.get("policy_ids") or []),
        diagnostics=list(ctx.get("diagnostics") or []),
        approval_id=_opt_str(ctx.get("approval_id")),
        call_hash=_opt_str(ctx.get("call_hash")),
        expires_at=_opt_time(ctx.get("expires_at")),
        error=_entry_error(ctx.get("error")),
        blocked_until=_opt_time(ctx.get("blocked_until")),
    )


def _opt_str(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


# --- MCP / JSON-RPC --------------------------------------------------------------------------


def mcp_headers(token: str, session_id: str | None = None) -> dict[str, str]:
    h = {
        "authorization": f"Bearer {token}",
        "accept": MCP_ACCEPT,
        "content-type": "application/json",
    }
    if session_id:
        h["mcp-session-id"] = session_id
    return h


def call_params(
    tool: str, arguments: dict[str, Any] | None, approval_token: str | None = None
) -> dict[str, Any]:
    """``tools/call`` params; an approval token goes in ``_meta["dev.attenuo/approval"]``."""
    params: dict[str, Any] = {"name": tool, "arguments": arguments or {}}
    if approval_token:
        params["_meta"] = {"dev.attenuo/approval": approval_token}
    return params


def rpc_request(method: str, params: dict[str, Any], request_id: int) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}


def answers(msg: dict[str, Any], request_id: int | None, null_error: bool = True) -> bool:
    """Is ``msg`` a response to request ``request_id``? With ``null_error``, an error may also
    carry a null id, or none: a refusal of the proxy's, or an error of the upstream's, which the
    proxy records before it relays it, as any other text of the upstream's. A stream passes
    ``False``, as a null-id error there does not end the call.

    An upstream can answer under another id; the proxy records no tool result for such a
    message, so taking it as the call's answer would hand over text that was never labelled.
    The id matches as the proxy matches it: as a number, so ``1.0`` answers request ``1``; a
    boolean or a string never does (``True == 1`` in Python).
    """
    if request_id is None:
        return True
    msg_id = msg.get("id")
    if msg_id is None:
        return null_error and "result" not in msg
    if isinstance(msg_id, bool) or not isinstance(msg_id, (int, float)):
        return False
    return msg_id == request_id


_SSE_LINE_END = re.compile(r"\r\n|\r")


def parse_rpc_answer(
    text: str, content_type: str | None, request_id: int | None = None
) -> dict[str, Any] | None:
    """:func:`parse_rpc_body` for a body of this ``Content-Type``: read only when its media type
    is exactly ``application/json`` or ``text/event-stream``, the two the proxy screens; any
    other body holds no answer, whatever it looks like."""
    if is_event_stream(content_type):
        return parse_rpc_body(text, True, request_id)
    if is_json(content_type):
        return parse_rpc_body(text, False, request_id)
    return None


def parse_rpc_body(text: str, sse: bool, request_id: int | None = None) -> dict[str, Any] | None:
    """The JSON-RPC response in a plain JSON or ``text/event-stream`` body: with
    ``request_id``, only a response to that request."""
    if not sse:
        try:
            v = json.loads(text)
        except ValueError:
            return None
        return v if isinstance(v, dict) and answers(v, request_id) else None
    # An SSE event's data may span several `data:` lines; events are separated by blank lines.
    # A line ends in CRLF, CR or LF, as the proxy reads it, so a bare CR cannot join two of
    # the events it screened into one. One byte order mark may open the stream, and only one
    # is dropped, as the proxy drops it (``httpx`` keeps it in ``.text``).
    text = text.removeprefix("\ufeff")
    for block in _SSE_LINE_END.sub("\n", text).split("\n\n"):
        data = "\n".join(
            line[5:].removeprefix(" ") if line != "data" else ""
            for line in block.split("\n")
            if line == "data" or line.startswith("data:")
        )
        if not data.strip():
            continue
        try:
            v = json.loads(data)
        except ValueError:
            continue
        if isinstance(v, dict) and ("result" in v or "error" in v) and answers(v, request_id):
            return v
    return None


def _proven_decision_id(resp: httpx.Response, claimed: Any) -> str | None:
    """``claimed`` when it is one of the ids in ``resp``'s ``X-Attenuo-Decision-Id``, else
    ``None`` (SR-32).

    The server and the proxy set that header (a comma separated list, request order) on every
    response that carries their decisions, and the proxy forwards no such header from an
    upstream. An upstream is untrusted and can put any error, and any ``decision_id``, in its
    own body, so an id counts only when the header names it too.
    """
    header = resp.headers.get(DECISION_ID_HEADER)
    if not isinstance(claimed, str) or not claimed or not header:
        return None
    ids = [part.strip() for part in header.split(",")]
    return claimed if claimed in ids else None


def _proxy_decision_id(resp: httpx.Response, data: dict[str, Any]) -> str | None:
    """The decision id of a denial the proxy produced, else ``None``: a ``-32003`` or
    ``-32008`` counts as the proxy's only when ``data.decision_id`` is proven by the header
    (:func:`_proven_decision_id`)."""
    return _proven_decision_id(resp, data.get("decision_id"))


def _opt_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return parse_time(value)
    except ValueError:
        return None


def approval_from_json(body: Any) -> Approval:
    if not isinstance(body, dict) or not isinstance(body.get("approval_id"), str):
        raise AttenuoError("not an approval: missing approval_id")
    raw_call = body.get("call")
    call: dict[str, Any] = raw_call if isinstance(raw_call, dict) else {}
    args = call.get("arguments")
    approver = body.get("approver")
    consumed = body.get("consumed_by")
    approval_token = body.get("approval_token")
    return Approval(
        approval_id=body["approval_id"],
        state=str(body.get("state", "")),
        expired=body.get("expired") is True,
        chain_id=str(body.get("chain_id", "")),
        call_hash=str(body.get("call_hash", "")),
        server=str(call.get("server", "")),
        tool=str(call.get("tool", "")),
        arguments=args if isinstance(args, dict) else {},
        expires_at=_opt_time(body.get("expires_at")),
        approver=approver if isinstance(approver, dict) else None,
        consumed_by=consumed if isinstance(consumed, str) else None,
        raw=body,
        approval_token=approval_token
        if isinstance(approval_token, str) and approval_token
        else None,
    )


APPROVAL_DECISIONS = ("grant", "decline")


def approval_decision_body(decision: str) -> dict[str, str]:
    if decision not in APPROVAL_DECISIONS:
        raise ValueError(f"decision must be 'grant' or 'decline', got {decision!r}")
    return {"decision": decision}


def id_token_headers(id_token: str) -> dict[str, str]:
    """``Authorization: Bearer`` for the user's OIDC ID token. Never DPoP: the server verifies
    the ID token as at hop 0, and a delegation token is refused there
    (``agent_token_refused``)."""
    token = id_token.strip() if isinstance(id_token, str) else ""
    if not token:
        raise ValueError("id_token must be the user's OIDC ID token")
    return {"authorization": f"Bearer {token}"}


def session_closed(resp: httpx.Response) -> bool:
    """The answer to ``DELETE /mcp/{server}``: ``True`` when the upstream closed the session,
    ``False`` when it does not let clients close sessions (405, as MCP allows). The proxy's own
    refusals raise what a call would (:func:`rpc_result`)."""
    if resp.is_success:
        return True
    if resp.status_code == 405:
        return False
    rpc_result(resp)
    raise error_from_response(resp)


def approval_ready(approval: Approval) -> bool:
    """True when the grant is usable, False while it is still pending; raises
    :class:`~attenuo.ApprovalNotGranted` when waiting longer cannot help."""
    if approval.usable:
        return True
    if approval.expired:
        raise ApprovalNotGranted(approval.approval_id, "expired")
    if approval.state == "pending":
        return False
    raise ApprovalNotGranted(approval.approval_id, approval.state or "unknown")


_UNPARSED: Any = object()


def rpc_result(
    resp: httpx.Response,
    msg: dict[str, Any] | None = _UNPARSED,
    request_id: int | None = None,
) -> tuple[dict[str, Any], str | None]:
    """The ``result`` of a JSON-RPC response, or the right exception.

    Returns ``(result, decision_id)``. ``msg`` is the response message when the caller already
    parsed it (an event of a stream); otherwise it is read from ``resp``'s body. Denials
    (``-32003`` that the proxy vouches for with ``X-Attenuo-Decision-Id``, see
    :func:`_proxy_decision_id`) raise
    :class:`Denied`; a ``-32003`` without that proof is an upstream's own error and raises
    :class:`RpcError`; one with reason ``approval_declined`` raises :class:`ApprovalDeclined`.
    A ``-32008`` with the same proof raises :class:`ApprovalRequired`.
    ``-32001`` or HTTP 401 raises :class:`Unauthorized` with the error's ``data.reason`` as
    ``reason`` and, when the header vouches for it, its ``data.decision_id``. HTTP 503 with
    ``-32006`` raises :class:`Unavailable` and HTTP 429 with ``-32007`` :class:`RateLimited`,
    when the answer carries ``Retry-After`` (:func:`_rpc_refusal`); any other JSON-RPC error
    raises :class:`RpcError`.
    """
    decision_id = resp.headers.get(DECISION_ID_HEADER)
    if msg is _UNPARSED:
        msg = parse_rpc_answer(resp.text, resp.headers.get("content-type"), request_id)
    if msg is None:
        if resp.is_success:
            raise AttenuoError(f"no JSON-RPC response in body: {resp.text[:200]}")
        raise error_from_response(resp)
    err = msg.get("error")
    if isinstance(err, dict):
        code = err.get("code")
        raw_data = err.get("data")
        data: dict[str, Any] = raw_data if isinstance(raw_data, dict) else {}
        message = str(err.get("message", ""))
        if code == CODE_DENIED:
            proven = _proxy_decision_id(resp, data)
            if proven is not None:
                if data.get("reason") == "approval_declined":
                    raise ApprovalDeclined(
                        proven,
                        _opt_str(data.get("approval_id")),
                        _opt_time(data.get("blocked_until")),
                        message,
                        data,
                    )
                raise Denied(str(data.get("reason", "unknown")), proven, message, data)
        if code == CODE_APPROVAL_REQUIRED:
            proven = _proxy_decision_id(resp, data)
            if proven is not None:
                approval_id = data.get("approval_id")
                call_hash = data.get("call_hash")
                raise ApprovalRequired(
                    proven,
                    approval_id if isinstance(approval_id, str) and approval_id else None,
                    _opt_time(data.get("expires_at")),
                    call_hash if isinstance(call_hash, str) else None,
                    message,
                    data,
                )
        if code == CODE_UNAUTHORIZED or resp.status_code == 401:
            raise Unauthorized(
                401,
                "unauthorized",
                message,
                decision_id=_proxy_decision_id(resp, data),
                # Only the proxy answers with HTTP 401. A `-32001` inside a 200 answer can be an
                # upstream's own error, so its `data.reason` is not taken as the server's word.
                reason=(_opt_str(data.get("reason")) if resp.status_code == 401 else None)
                or "unauthorized",
                data=data,
            )
        refusal = _rpc_refusal(resp, code, message, data)
        if refusal is not None:
            raise refusal
        raise RpcError(int(code) if isinstance(code, int) else 0, message, raw_data)
    if not resp.is_success:
        raise error_from_response(resp)
    result = msg.get("result")
    return (result if isinstance(result, dict) else {}), decision_id


def tool_result(result: dict[str, Any], decision_id: str | None) -> ToolResult:
    return ToolResult(
        content=[c for c in result.get("content", []) if isinstance(c, dict)],
        is_error=result.get("isError") is True,
        decision_id=decision_id,
        raw=result,
    )


def tools_from_result(result: dict[str, Any]) -> list[Tool]:
    return [
        Tool(
            name=str(t.get("name", "")),
            description=str(t.get("description", "")),
            input_schema=dict(t.get("inputSchema") or {}),
            raw=t,
        )
        for t in result.get("tools", [])
        if isinstance(t, dict)
    ]
