"""Calls held for an approval (JSON-RPC -32008): parsing, polling and the single retry."""

from __future__ import annotations

import base64
import hashlib
import inspect
import json
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from attenuo import (
    ApiError,
    Approval,
    ApprovalNotGranted,
    ApprovalRequired,
    AsyncClient,
    Client,
    Denied,
    DpopKey,
    RpcError,
    Unauthorized,
    VerificationError,
    call_hash,
    verify_approval_token,
    verify_token,
)

from .helpers import Signer, answering, b64

BASE = "http://ob.test"
APPROVAL_ID = "0f8e6c1a-4b7d-4f61-9a39-2f4f5b0e8d11"
Handler = Callable[[httpx.Request], httpx.Response]


@pytest.fixture(params=["sync", "async"])
def make(request: pytest.FixtureRequest) -> Callable[..., tuple[Any, list[httpx.Request]]]:
    def build(handler: Handler, **kw: Any) -> tuple[Any, list[httpx.Request]]:
        seen: list[httpx.Request] = []

        def record(r: httpx.Request) -> httpx.Response:
            seen.append(r)
            return answering(r, handler(r))

        cls = Client if request.param == "sync" else AsyncClient
        return cls(BASE, transport=httpx.MockTransport(record), **kw), seen

    return build


async def call(client: Any, name: str, *args: Any, **kwargs: Any) -> Any:
    result = getattr(client, name)(*args, **kwargs)
    return await result if inspect.isawaitable(result) else result


def gated(approval_id: str | None = APPROVAL_ID, header: str = "dec-1") -> httpx.Response:
    data: dict[str, Any] = {
        "reason": "approval_required",
        "decision_id": "dec-1",
        "call_hash": "ab" * 32,
    }
    if approval_id is not None:
        data["approval_id"] = approval_id
        data["expires_at"] = "2026-10-24T10:02:00.123456789Z"
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "error": {"code": -32008, "message": "attenuo: approval required", "data": data},
    }
    return httpx.Response(200, json=body, headers={"x-attenuo-decision-id": header})


def allowed() -> httpx.Response:
    body = {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "done"}]}}
    return httpx.Response(200, json=body, headers={"x-attenuo-decision-id": "dec-2"})


def approval(state: str, expired: bool = False, **extra: Any) -> httpx.Response:
    body = {
        "approval_id": APPROVAL_ID,
        "state": state,
        "expired": expired,
        "chain_id": "lease-0",
        "lease": "lease-0",
        "call_hash": "ab" * 32,
        "call": {"server": "github", "tool": "delete_repo", "arguments": {"repo": "alice/site"}},
        "labels": [{"source": "github/read_web", "seq": 3}],
        "decision_id": "dec-1",
        "subject": "alice",
        "issuer": "https://idp.example",
        "agents": ["planner"],
        "created_at": "2026-10-24T10:00:00Z",
        "expires_at": "2026-10-24T10:02:00Z",
        **extra,
    }
    return httpx.Response(200, json=body)


async def test_gated_call_raises_approval_required(make: Any) -> None:
    client, _ = make(lambda r: gated())
    with pytest.raises(ApprovalRequired) as e:
        await call(client, "call_tool", "TOK", "github", "delete_repo", {"repo": "alice/site"})
    err = e.value
    assert isinstance(err, Denied)
    assert err.reason == "approval_required"
    assert err.decision_id == "dec-1"
    assert err.approval_id == APPROVAL_ID
    assert err.call_hash == "ab" * 32
    assert err.expires_at is not None and err.expires_at.minute == 2

    # The server could not open an approval: still a denial, with no id to wait for.
    client, _ = make(lambda r: gated(approval_id=None))
    with pytest.raises(ApprovalRequired) as e2:
        await call(client, "call_tool", "TOK", "github", "delete_repo")
    assert e2.value.approval_id is None


async def test_upstream_forged_32008_is_an_rpc_error(make: Any) -> None:
    client, _ = make(lambda r: gated(header="another-decision"))
    with pytest.raises(RpcError) as e:
        await call(client, "call_tool", "TOK", "github", "delete_repo")
    assert not isinstance(e.value, Denied)
    assert e.value.code == -32008


async def test_get_approval(make: Any) -> None:
    client, seen = make(lambda r: approval("granted", approver={"subject": "alice", "by": "user"}))
    a = await call(client, "get_approval", APPROVAL_ID, "TOK")
    assert isinstance(a, Approval)
    assert (a.state, a.usable, a.server, a.tool) == ("granted", True, "github", "delete_repo")
    assert a.arguments == {"repo": "alice/site"}
    assert a.approver == {"subject": "alice", "by": "user"}
    req = seen[-1]
    assert req.method == "GET"
    assert req.url.path == f"/approvals/{APPROVAL_ID}"
    assert req.headers["authorization"] == "Bearer TOK"

    # Ids are one path segment.
    with pytest.raises(ValueError):
        await call(client, "get_approval", "..", "TOK")

    client, _ = make(lambda r: httpx.Response(404, json={"error": "not_found", "detail": "x"}))
    with pytest.raises(ApiError) as e:
        await call(client, "get_approval", APPROVAL_ID, "TOK")
    assert e.value.status == 404


async def test_get_approval_with_dpop_signs_a_get(make: Any) -> None:
    key = DpopKey.generate()
    client, seen = make(lambda r: approval("pending"), dpop_key=key)
    await call(client, "get_approval", APPROVAL_ID, "TOK")
    req = seen[-1]
    assert req.headers["authorization"] == "DPoP TOK"
    proof = req.headers["dpop"].split(".")[1]
    claims = json.loads(_b64(proof))
    assert claims["htm"] == "GET"
    assert claims["htu"] == f"{BASE}/approvals/{APPROVAL_ID}"


def _b64(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


async def test_wait_for_approval_polls_until_granted(make: Any) -> None:
    answers = [approval("pending"), approval("pending"), approval("granted")]
    client, seen = make(lambda r: answers.pop(0))
    a = await call(client, "wait_for_approval", APPROVAL_ID, "TOK", interval=0)
    assert a.state == "granted"
    assert len(seen) == 3


@pytest.mark.parametrize(
    ("answer", "expired", "state"),
    [
        ("declined", False, "declined"),
        ("consumed", False, "consumed"),
        ("pending", True, "expired"),
        ("granted", True, "expired"),
    ],
)
async def test_wait_for_approval_stops_when_waiting_cannot_help(
    make: Any, answer: str, expired: bool, state: str
) -> None:
    client, _ = make(lambda r: approval(answer, expired=expired))
    with pytest.raises(ApprovalNotGranted) as e:
        await call(client, "wait_for_approval", APPROVAL_ID, "TOK", interval=0)
    assert (e.value.approval_id, e.value.state) == (APPROVAL_ID, state)


async def test_wait_for_approval_timeout(make: Any) -> None:
    client, _ = make(lambda r: approval("pending"))
    with pytest.raises(ApprovalNotGranted) as e:
        await call(client, "wait_for_approval", APPROVAL_ID, "TOK", timeout=0.05, interval=0.01)
    assert e.value.state == "timeout"


async def test_call_tool_with_approval_retries_the_identical_call_once(make: Any) -> None:
    answers = [gated(), approval("pending"), approval("granted"), allowed()]
    client, seen = make(lambda r: answers.pop(0))
    shown: list[str | None] = []
    result = await call(
        client,
        "call_tool_with_approval",
        "TOK",
        "github",
        "delete_repo",
        {"repo": "alice/site"},
        on_approval=lambda e: shown.append(e.approval_id),
        interval=0,
    )
    assert result.text == "done"
    assert shown == [APPROVAL_ID]
    posts = [r for r in seen if r.method == "POST"]
    assert len(posts) == 2
    first, retry = (json.loads(r.content) for r in posts)
    assert first["params"] == retry["params"]


async def test_call_tool_with_approval_gives_up_after_one_retry(make: Any) -> None:
    answers = [gated(), approval("granted"), gated()]
    client, _ = make(lambda r: answers.pop(0))
    with pytest.raises(ApprovalRequired):
        await call(client, "call_tool_with_approval", "TOK", "github", "delete_repo", interval=0)

    answers2 = [gated(), approval("declined")]
    client, seen = make(lambda r: answers2.pop(0))
    with pytest.raises(ApprovalNotGranted) as e:
        await call(client, "call_tool_with_approval", "TOK", "github", "delete_repo", interval=0)
    assert e.value.state == "declined"
    assert [r.method for r in seen] == ["POST", "GET"]

    # No approval id to wait for: the denial is raised as is.
    client, seen = make(lambda r: gated(approval_id=None))
    with pytest.raises(ApprovalRequired):
        await call(client, "call_tool_with_approval", "TOK", "github", "delete_repo")
    assert len(seen) == 1


async def test_too_many_pending_approvals_is_an_api_error(make: Any) -> None:
    """The server's 429 for a run that already holds as many pending approvals as it keeps."""
    body = {
        "error": "too_many_pending_approvals",
        "detail": "the run already has 32 pending approvals",
    }
    client, _ = make(lambda r: httpx.Response(429, json=body))
    with pytest.raises(ApiError) as e:
        await call(client, "get_approval", APPROVAL_ID, "TOK")
    assert (e.value.status, e.value.error) == (429, "too_many_pending_approvals")
    assert "32 pending approvals" in e.value.detail


# --- signed approval tokens --------------------------------------------------------------------

JKT = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"


def approval_token(
    signer: Any, *, typ: str = "attenuo-approval+jwt", exp_delta: int = 120, **claims: Any
) -> str:
    now = int(time.time())
    payload: dict[str, Any] = {
        "iss": "http://ob.test",
        "aud": "attenuo",
        "sub": "alice",
        "by": "user",
        "chain_id": "lease-0",
        "lease": "lease-1",
        "ch": "ab" * 32,
        "iat": now,
        "exp": now + exp_delta,
        "jti": APPROVAL_ID,
        **claims,
    }
    head = {"alg": "EdDSA", "typ": typ, "kid": "k1"}
    signing = f"{b64(json.dumps(head).encode())}.{b64(json.dumps(payload).encode())}"
    return f"{signing}.{b64(signer.key.sign(signing.encode()))}"


def test_call_hash_matches_the_server() -> None:
    # The vector of `ToolCall::call_hash` in attenuo-core: keys sorted, no whitespace.
    expected = hashlib.sha256(
        b'{"arguments":{"n":1,"to":"bob"},"server":"mail","tool":"send"}'
    ).hexdigest()
    assert call_hash("mail", "send", {"to": "bob", "n": 1}) == expected
    assert call_hash("mail", "send", {"n": 1.0, "to": "bob"}) == expected
    assert call_hash("mail", "send", {"to": "eve", "n": 1}) != expected
    assert call_hash("mail", "send") == call_hash("mail", "send", {})


def test_verify_approval_token_checks_a_certificate_binding() -> None:
    """ADR-0027: a certificate-bound hop's token carries ``cnf.x5t#S256``; ``x5t_s256`` checks
    its exact kind and value with the rules of ``jkt``, and the two cannot be combined."""
    signer = Signer()
    x5t = "BimEMugGayniIjvMI6qVBLVq5Qj6vzQ1UIhpucMZDiI"
    token = approval_token(signer, cnf={"x5t#S256": x5t})
    claims = verify_approval_token(token, signer.jwks, x5t_s256=x5t)
    assert claims.x5t_s256 == x5t
    assert claims.jkt is None
    assert verify_approval_token(token, signer.jwks).x5t_s256 == x5t
    for kw in ({"x5t_s256": "other"}, {"x5t_s256": None}, {"jkt": x5t}, {"jkt": None}):
        with pytest.raises(VerificationError):
            verify_approval_token(token, signer.jwks, **kw)
    # A key-bound token is not a certificate-bound one, and a bearer token is neither.
    keyed = approval_token(signer, cnf={"jkt": JKT})
    with pytest.raises(VerificationError):
        verify_approval_token(keyed, signer.jwks, x5t_s256=JKT)
    bearer = approval_token(signer)
    assert verify_approval_token(bearer, signer.jwks, x5t_s256=None).x5t_s256 is None
    with pytest.raises(VerificationError):
        verify_approval_token(bearer, signer.jwks, x5t_s256=x5t)
    # One member exactly.
    several: tuple[dict[str, object], ...] = (
        {"jkt": JKT, "x5t#S256": x5t},
        {},
        {"jwk": {}},
        {"x5t#S256": 1},
    )
    for cnf in several:
        with pytest.raises(VerificationError, match="exactly one"):
            verify_approval_token(approval_token(signer, cnf=cnf), signer.jwks)
    with pytest.raises(ValueError):
        verify_approval_token(token, signer.jwks, jkt=None, x5t_s256=x5t)


def test_verify_approval_token_checks_signature_type_expiry_and_binding() -> None:
    signer = Signer()
    token = approval_token(signer, cnf={"jkt": JKT})
    claims = verify_approval_token(
        token,
        signer.jwks,
        chain_id="lease-0",
        lease="lease-1",
        call_hash="ab" * 32,
        jkt=JKT,
        issuer="http://ob.test",
        audience="attenuo",
    )
    assert claims.approval_id == APPROVAL_ID
    assert claims.approver == "alice"
    assert claims.by == "user"
    assert claims.jkt == JKT
    assert claims.expires_at > claims.issued_at
    # Each binding, the issuer and the audience are checked when given.
    for kw in (
        {"chain_id": "other"},
        {"lease": "lease-2"},
        {"call_hash": "cd" * 32},
        {"jkt": None},
        {"jkt": "other"},
        {"issuer": "http://evil"},
        {"audience": "x"},
    ):
        with pytest.raises(VerificationError):
            verify_approval_token(token, signer.jwks, **kw)
    # A bearer hop's token has no cnf, and must have none when jkt=None is asked for.
    bearer = approval_token(signer)
    assert verify_approval_token(bearer, signer.jwks, jkt=None).jkt is None
    with pytest.raises(VerificationError):
        verify_approval_token(bearer, signer.jwks, jkt=JKT)
    # Expired, wrong typ, another key, a tampered payload.
    with pytest.raises(VerificationError, match="expired"):
        verify_approval_token(approval_token(signer, exp_delta=-1), signer.jwks)
    with pytest.raises(VerificationError, match="typ"):
        verify_approval_token(approval_token(signer, typ="attenuo+jwt"), signer.jwks)
    with pytest.raises(VerificationError, match="typ"):
        verify_approval_token(approval_token(signer, typ="attenuo-user+jwt"), signer.jwks)
    with pytest.raises(VerificationError):
        verify_approval_token(token, Signer().jwks)
    head, _, sig = token.split(".")
    other = approval_token(signer, ch="cd" * 32).split(".")[1]
    with pytest.raises(VerificationError):
        verify_approval_token(f"{head}.{other}.{sig}", signer.jwks)
    with pytest.raises(VerificationError):
        verify_approval_token("not-a-token", signer.jwks)


def test_each_verifier_refuses_the_other_token() -> None:
    """An approval token is no delegation token and the reverse, signed by the same key. The
    header ``typ`` alone decides: each is refused with the claims the other verifier takes."""
    signer = Signer()
    delegation = signer.mint()
    assert verify_token(delegation, signer.jwks).verified
    with pytest.raises(VerificationError, match="typ"):
        verify_approval_token(delegation, signer.jwks)
    approval = approval_token(signer)
    assert verify_approval_token(approval, signer.jwks).approver == "alice"
    with pytest.raises(VerificationError, match="not an attenuo delegation token"):
        verify_token(approval, signer.jwks)
    # The claims of a delegation token under the header of an approval token, and the reverse.
    with pytest.raises(VerificationError, match="header typ is 'attenuo-approval"):
        verify_token(signer.mint(header={"typ": "attenuo-approval+jwt"}), signer.jwks)
    with pytest.raises(VerificationError, match="typ is 'attenuo"):
        verify_approval_token(approval_token(signer, typ="attenuo+jwt"), signer.jwks)


async def test_approval_carries_its_token(make: Any) -> None:
    client, _ = make(lambda r: approval("granted", approval_token="APPROVAL.TOKEN.X"))
    got = await call(client, "get_approval", APPROVAL_ID, "TOK")
    assert isinstance(got, Approval)
    assert got.approval_token == "APPROVAL.TOKEN.X"
    client, _ = make(lambda r: approval("pending"))
    assert (await call(client, "get_approval", APPROVAL_ID, "TOK")).approval_token is None


async def test_call_tool_with_approval_retries_with_the_token(make: Any) -> None:
    answers = [gated(), approval("granted", approval_token="APPROVAL.TOKEN.X"), allowed()]
    client, seen = make(lambda r: answers.pop(0))
    result = await call(
        client,
        "call_tool_with_approval",
        "TOK",
        "github",
        "delete_repo",
        {"repo": "alice/site"},
        interval=0,
    )
    assert result.text == "done"
    first, retry = (json.loads(r.content) for r in seen if r.method == "POST")
    assert "_meta" not in first["params"]
    assert retry["params"] == {
        "name": "delete_repo",
        "arguments": {"repo": "alice/site"},
        "_meta": {"dev.attenuo/approval": "APPROVAL.TOKEN.X"},
    }


async def test_call_tool_sends_an_approval_token_in_meta(make: Any) -> None:
    client, seen = make(lambda r: allowed())
    await call(
        client, "call_tool", "TOK", "github", "delete_repo", {"repo": "a"}, approval_token="T"
    )
    body = json.loads(seen[0].content)
    assert body["params"]["_meta"] == {"dev.attenuo/approval": "T"}


# Signed by the Rust issuer (`wire_format_is_pinned_for_the_sdks` in attenuo-token), so the SDK
# and the server agree on the format.
RUST_TOKEN = (
    "eyJ0eXAiOiJhdHRlbnVvLWFwcHJvdmFsK2p3dCIsImFsZyI6IkVkRFNBIiwia2lkIjoiMU9pU0E5bUd3Um54azdwZl"
    "AyQ0NHdyJ9.eyJpc3MiOiJodHRwczovL2F0dGVudW8udGVzdCIsImF1ZCI6ImF0dGVudW8iLCJzdWIiOiJhbGljZSI"
    "sImJ5IjoidXNlciIsImNoYWluX2lkIjoibGVhc2Utcm9vdCIsImxlYXNlIjoibGVhc2UtaG9wIiwiY2giOiJhYmFiY"
    "WJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiIiwiaWF0Ijo"
    "xNzkyODQzMjAwLCJleHAiOjE3OTI4NDMzMjAsImp0aSI6IjBmOGU2YzFhLTRiN2QtNGY2MS05YTM5LTJmNGY1YjBlO"
    "GQxMSIsImNuZiI6eyJqa3QiOiIwWmNPQ09SWk5ZeS1EV3BxcTMwalp5SkdIVE4wZDJIZ2xCVjN1aWd1QTRJIn19.YM"
    "QGXdHjU1Mzr1i15LY7f74Zl6XliQFvHVBs1FzW0mahmH_ngo3PHkfsZWltnvBvsLrv5GQuSXmCxg-IP45kAw"
)
RUST_JWKS = {
    "keys": [
        {
            "kty": "OKP",
            "crv": "Ed25519",
            "alg": "EdDSA",
            "use": "sig",
            "kid": "1OiSA9mGwRnxk7pfP2CCGw",
            "x": "psIk2NjWmiuoUxoim49SIawYPoOBE8gaMWWVX9fpjVU",
        }
    ]
}
RUST_IAT = 1792843200


def test_verify_approval_token_signed_by_the_server() -> None:
    claims = verify_approval_token(
        RUST_TOKEN,
        RUST_JWKS,
        chain_id="lease-root",
        lease="lease-hop",
        call_hash="ab" * 32,
        jkt=JKT,
        issuer="https://attenuo.test",
        audience="attenuo",
        now=RUST_IAT,
    )
    assert claims.approval_id == APPROVAL_ID
    assert claims.approver == "alice"
    assert int(claims.expires_at.timestamp()) == RUST_IAT + 120
    with pytest.raises(VerificationError, match="expired"):
        verify_approval_token(RUST_TOKEN, RUST_JWKS, now=RUST_IAT + 120)


# --- K-5: the user's own decision (POST /approvals/{id}) -------------------------------------


async def test_user_grant_and_decline_send_the_id_token(make: Any) -> None:
    def handler(r: httpx.Request) -> httpx.Response:
        decision = json.loads(r.content)["decision"]
        approver = {"subject": "alice", "method": "id_token", "by": "user"}
        if decision == "grant":
            return approval("granted", approver=approver, approval_token="a.b.c")
        return approval("declined", approver=approver)

    key = DpopKey.generate()
    client, seen = make(handler, token="DELEGATION", dpop_key=key)
    a = await call(client, "grant_approval", APPROVAL_ID, " ID-TOKEN ")
    assert (seen[-1].method, seen[-1].url.path) == ("POST", f"/approvals/{APPROVAL_ID}")
    # The ID token as a plain bearer, never the client's token, never DPoP.
    assert seen[-1].headers["authorization"] == "Bearer ID-TOKEN"
    assert "dpop" not in seen[-1].headers
    assert json.loads(seen[-1].content) == {"decision": "grant"}
    assert isinstance(a, Approval) and a.usable and a.approval_token == "a.b.c"
    assert a.approver is not None and a.approver["by"] == "user"

    a = await call(client, "decline_approval", APPROVAL_ID, "ID-TOKEN")
    assert json.loads(seen[-1].content) == {"decision": "decline"}
    assert a.state == "declined" and not a.usable


@pytest.mark.parametrize(
    ("status", "error", "description"),
    [
        (403, "agent_token_refused", None),
        (403, "wrong_user", None),
        (409, "approval_not_pending", None),
        (400, "invalid_grant", "replayed"),
        (404, "not_found", None),
    ],
)
async def test_user_decision_refusals_are_api_errors(
    make: Any, status: int, error: str, description: str | None
) -> None:
    body: dict[str, Any] = {"error": error, "detail": "refused"}
    if description is not None:
        body["error_description"] = description
    client, _ = make(lambda r: httpx.Response(status, json=body))
    with pytest.raises(ApiError) as e:
        await call(client, "grant_approval", APPROVAL_ID, "ID-TOKEN")
    assert (e.value.status, e.value.error, e.value.description) == (status, error, description)


async def test_user_decision_401_and_bad_input(make: Any) -> None:
    body = {"error": "invalid_token", "detail": "expired", "error_description": "expired"}
    client, seen = make(lambda r: httpx.Response(401, json=body))
    with pytest.raises(Unauthorized) as e:
        await call(client, "decline_approval", APPROVAL_ID, "ID-TOKEN")
    assert (e.value.error, e.value.description) == ("invalid_token", "expired")
    n = len(seen)
    for bad in ("", "  "):
        with pytest.raises(ValueError, match="id_token"):
            await call(client, "grant_approval", APPROVAL_ID, bad)
    with pytest.raises(ValueError):
        await call(client, "grant_approval", "..", "ID-TOKEN")
    assert len(seen) == n
