from __future__ import annotations

import inspect
import json
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

import httpx
import pytest

from attenuo import (
    AdminClient,
    AgentsReload,
    AnchorPage,
    ApiError,
    AsyncAdminClient,
    AttenuoError,
    AuditAnchor,
    AuditEntry,
    AuditFilter,
    AutoPrune,
    AutoPruneRun,
    BudgetLimit,
    BudgetRefund,
    Capability,
    ClientListChanges,
    EvaluationBudget,
    EvaluationLabels,
    EvaluationUsage,
    KeysReload,
    KeysReloadRefusal,
    KeysWithdrawal,
    LeaseUserWindow,
    LeaseUserWindows,
    Prefix,
    PruneGuards,
    PrunePlan,
    PruneResult,
    PruneShipped,
    RevokeResult,
    SpanCountMismatch,
    StatedApproval,
    StatedBudget,
    StatedSession,
    StatedUsage,
    Unauthorized,
    UnopenedAgent,
)

from .helpers import Signer, token_response

BASE = "http://ob.test"


@pytest.fixture(params=["sync", "async"])
def make(
    request: pytest.FixtureRequest,
) -> Callable[[Callable[[httpx.Request], httpx.Response]], tuple[Any, list[httpx.Request]]]:
    def build(
        handler: Callable[[httpx.Request], httpx.Response],
    ) -> tuple[Any, list[httpx.Request]]:
        seen: list[httpx.Request] = []

        def record(r: httpx.Request) -> httpx.Response:
            seen.append(r)
            return handler(r)

        cls = AdminClient if request.param == "sync" else AsyncAdminClient
        return cls(BASE, "adm", transport=httpx.MockTransport(record)), seen

    return build


async def call(client: Any, name: str, *args: Any, **kwargs: Any) -> Any:
    result = getattr(client, name)(*args, **kwargs)
    return await result if inspect.isawaitable(result) else result


async def test_revoke_lease(make: Any) -> None:
    client, seen = make(
        lambda r: httpx.Response(200, json={"lease_id": "L1", "revoked": 2, "reason": "demo"})
    )
    res = await call(client, "revoke_lease", "L1", "demo")
    assert (seen[-1].method, seen[-1].url.path) == ("POST", "/admin/leases/L1/revoke")
    assert seen[-1].headers["authorization"] == "Bearer adm"
    assert json.loads(seen[-1].content) == {"reason": "demo"}
    assert (res.lease_id, res.revoked, res.reason) == ("L1", 2, "demo")
    assert res.audit_id is None  # an answer without the member
    await call(client, "revoke_lease", "L1")
    assert json.loads(seen[-1].content) == {}


async def test_revoke_lease_returns_the_audit_id(make: Any) -> None:
    answers = iter(
        [
            {"lease_id": "L1", "revoked": 1, "reason": "r", "audit_id": "a-1"},
            {"lease_id": "L1", "revoked": 0, "reason": "r", "audit_id": None},
        ]
    )
    client, _ = make(lambda r: httpx.Response(200, json=next(answers)))
    res = await call(client, "revoke_lease", "L1", "r")
    assert res == RevokeResult("L1", 1, "r", "a-1")
    # The record could not be written: the revocation stands, the id is None.
    assert (await call(client, "revoke_lease", "L1", "r")).audit_id is None


async def test_lease_status(make: Any) -> None:
    body = {
        "lease_id": "L1", "active": False, "parent": None, "expires_at": "2026-10-23T10:00:00Z",
        "revoked_at": "2026-10-23T09:00:00Z", "revoke_reason": "demo",
    }  # fmt: skip
    client, seen = make(lambda r: httpx.Response(200, json=body))
    st = await call(client, "lease_status", "L1")
    assert seen[-1].url.path == "/admin/leases/L1"
    assert not st.active and st.revoke_reason == "demo"

    client, _ = make(
        lambda r: httpx.Response(404, json={"error": "not_found", "detail": "unknown lease"})
    )
    with pytest.raises(ApiError) as e:
        await call(client, "lease_status", "nope")
    assert e.value.status == 404


def _entry(seq: int, decision: str = "allow") -> dict[str, Any]:
    return {
        "seq": seq,
        "hash": "h",
        "record": {
            "id": f"id{seq}",
            "decision": decision,
            "reason": "r",
            "tool": "t",
            "server": "s",
        },
    }


async def test_audit_page_and_tail(make: Any) -> None:
    def handler(r: httpx.Request) -> httpx.Response:
        if r.url.path == "/admin/audit/checkpoint":
            return httpx.Response(200, json={"seq": 7, "hash": "abc"})
        q = dict(r.url.params)
        start = int(q["from"])
        entries = [_entry(s) for s in range(start, 8)][: int(q["limit"])]
        return httpx.Response(200, json={"entries": entries, "next_cursor": None, "head": 7})

    client, seen = make(handler)
    entries = await call(client, "audit_tail", 3)
    # the head comes from GET /admin/audit; the checkpoint endpoint (which signs) is not used
    assert all(r.url.path == "/admin/audit" for r in seen)
    assert [e.seq for e in entries] == [5, 6, 7]
    assert entries[0].id == "id5" and entries[0].decision == "allow" and entries[0].tool == "t"
    assert dict(seen[-1].url.params) == {"from": "5", "limit": "1000"}
    assert await call(client, "audit_head") == 7
    entries = await call(client, "audit_tail", 100)
    assert entries[0].seq == 1 and len(entries) == 7
    page, nxt = await call(client, "audit", 2, 2)
    assert nxt is None and page[0].seq == 2
    assert (await call(client, "audit_checkpoint")) == {"seq": 7, "hash": "abc"}
    assert seen[-1].url.path == "/admin/audit/checkpoint"


async def test_audit_page_with_sealed_entries(make: Any) -> None:
    contents = [None, "opened", "key_unavailable", "key_withdrawn", "not_opened", "not_asked"]

    def handler(r: httpx.Request) -> httpx.Response:
        entries = [_entry(s) for s in range(1, 7)]
        for e, content in zip(entries, contents, strict=True):
            if content is not None:
                e["content"] = content
            if content not in (None, "opened"):
                e["record"] = _HEADER
        page = {"entries": entries, "next_cursor": None, "head": 6, "not_asked_cursor": "c6"}
        return httpx.Response(200, json=page)

    client, _ = make(handler)
    page = await call(client, "audit_query")
    assert (page.next_cursor, page.not_asked_cursor) == (None, "c6")
    assert [e.content for e in page.entries] == contents
    assert "content" not in page.entries[0].raw
    assert [e.holds_record for e in page.entries] == [True, True, False, False, False, False]
    assert [e.record for e in page.entries[:2]] == [_entry(s)["record"] for s in (1, 2)]
    assert all(e.record == _HEADER and e.tool is None for e in page.entries[2:])


async def test_audit_tail_follows_next_cursor(make: Any) -> None:
    def handler(r: httpx.Request) -> httpx.Response:
        assert not r.url.path.endswith("checkpoint")
        q = r.url.params
        assert q["from"] == "1"
        if q["limit"] == "1":
            return httpx.Response(200, json={"entries": [_entry(1)], "next_cursor": "c", "head": 3})
        if "cursor" not in q:
            return httpx.Response(
                200, json={"entries": [_entry(1), _entry(2)], "next_cursor": "c3", "head": 3}
            )
        assert q["cursor"] == "c3"
        return httpx.Response(200, json={"entries": [_entry(3)], "next_cursor": None, "head": 3})

    client, seen = make(handler)
    assert [e.seq for e in await call(client, "audit_tail", 10)] == [1, 2, 3]
    page, nxt = await call(client, "audit", 1, 5)
    assert nxt == "c3" and [e.seq for e in page] == [1, 2]
    page, nxt = await call(client, "audit", 1, 5, cursor="c3")
    assert nxt is None and dict(seen[-1].url.params)["cursor"] == "c3"


async def test_audit_head_empty_log_and_missing_field(make: Any) -> None:
    client, _ = make(
        lambda r: httpx.Response(200, json={"entries": [], "next_cursor": None, "head": 0})
    )
    assert await call(client, "audit_head") == 0
    assert await call(client, "audit_tail", 5) == []
    client, _ = make(lambda r: httpx.Response(200, json={"entries": []}))
    assert await call(client, "audit_head") == 0


async def _collect(client: Any, *args: Any, **kwargs: Any) -> list[dict[str, Any]]:
    it = client.audit_export(*args, **kwargs)
    if hasattr(it, "__aiter__"):
        return [x async for x in it]
    return list(it)


async def test_audit_export_streams_jsonl(make: Any) -> None:
    body = (
        '{"type":"header","format":"attenuo-audit-export/1","from":1,"to":2}\n'
        '{"type":"entry","seq":1}\n\n'
        '{"type":"checkpoint","seq":2}\n'
    )
    client, seen = make(lambda r: httpx.Response(200, text=body))
    lines = await _collect(client, 1, 2)
    assert [x["type"] for x in lines] == ["header", "entry", "checkpoint"]
    assert seen[-1].url.path == "/admin/audit/export"
    assert dict(seen[-1].url.params) == {"from": "1", "to": "2"}
    await _collect(client)
    assert dict(seen[-1].url.params) == {"from": "1"}
    await _collect(client, 3, kind="lease_renew", chain_id="l 1")
    assert dict(seen[-1].url.params) == {
        "from": "3",
        "kind": "lease_renew",
        "chain_id": "l 1",
    }


async def test_audit_export_tool_and_decision_filters(make: Any) -> None:
    client, seen = make(lambda r: httpx.Response(200, text='{"type":"header"}\n'))
    await _collect(client, tool="token.exchange", decision="deny")
    assert dict(seen[-1].url.params) == {"from": "1", "tool": "token.exchange", "decision": "deny"}
    assert seen[-1].url.query == b"from=1&tool=token.exchange&decision=deny"
    await _collect(client, 2, 9, kind="decision", chain_id="c1", tool="read_file", decision="allow")
    assert dict(seen[-1].url.params) == {
        "from": "2",
        "to": "9",
        "kind": "decision",
        "chain_id": "c1",
        "tool": "read_file",
        "decision": "allow",
    }
    # The server rejects a bad decision with a 400; the SDK passes it on as ApiError.
    client, _ = make(lambda r: httpx.Response(400, json={"error": "invalid_request"}))
    with pytest.raises(ApiError) as e:
        await _collect(client, decision="maybe")
    assert e.value.status == 400


_SELECTED = {
    "selector": {"chain_id": "c1"}, "preview": False, "matched": ["c1"],
    "revoked": ["c1", "c2"], "matched_count": 1, "revoked_count": 2, "truncated": False,
    "reason": "run went wrong", "audit_id": "3f2a",
}  # fmt: skip


async def test_revoke_by_selector_request(make: Any) -> None:
    client, seen = make(lambda r: httpx.Response(200, json=_SELECTED))
    res = await call(client, "revoke_by_selector", chain_id="c1", reason="run went wrong")
    assert (seen[-1].method, seen[-1].url.path) == ("POST", "/admin/leases/revoke")
    assert seen[-1].url.query == b""
    assert json.loads(seen[-1].content) == {"chain_id": "c1", "reason": "run went wrong"}
    assert res.selector == {"chain_id": "c1"} and not res.preview
    assert (res.matched, res.revoked) == (["c1"], ["c1", "c2"])
    assert (res.matched_count, res.revoked_count, res.truncated) == (1, 2, False)
    assert (res.reason, res.audit_id) == ("run went wrong", "3f2a")

    await call(client, "revoke_by_selector", user="alice@example.com", preview=True)
    assert dict(seen[-1].url.params) == {"preview": "true"}
    assert json.loads(seen[-1].content) == {"user": "alice@example.com"}


async def test_revoke_by_selector_preview_answer(make: Any) -> None:
    body = {
        "selector": {"session_tag": "a1b2c3d4e5f6", "chain_ids": []}, "preview": True,
        "matched": [], "revoked": [], "matched_count": 0, "revoked_count": 0,
        "truncated": False, "reason": None, "audit_id": None,
    }  # fmt: skip
    client, seen = make(lambda r: httpx.Response(200, json=body))
    res = await call(client, "revoke_by_selector", session="sid-secret", preview=True)
    assert json.loads(seen[-1].content) == {"session": "sid-secret"}
    assert res.preview and res.matched == [] and res.revoked == []
    assert res.reason is None and res.audit_id is None
    assert res.selector == {"session_tag": "a1b2c3d4e5f6", "chain_ids": []}


@pytest.mark.parametrize(
    "kwargs",
    [
        {},
        {"user": "a", "chain_id": "c"},
        {"chain_id": "c", "session": "s"},
        {"user": "a", "chain_id": "c", "session": "s"},
        {"user": ""},
        {"session": ""},
        {"reason": "no selector"},
    ],
)
async def test_revoke_by_selector_needs_exactly_one(make: Any, kwargs: dict[str, Any]) -> None:
    client, seen = make(lambda r: httpx.Response(200, json=_SELECTED))
    with pytest.raises(ValueError, match=r"exactly one|must not be empty"):
        await call(client, "revoke_by_selector", **kwargs)
    assert seen == []


async def test_revoke_by_selector_never_logs_the_session(
    make: Any, caplog: pytest.LogCaptureFixture
) -> None:
    secret = "mcp-session-9f8e7d6c5b4a"
    client, _ = make(lambda r: httpx.Response(400, json={"error": "invalid_request"}))
    with caplog.at_level("DEBUG"), pytest.raises(ApiError) as e:
        await call(client, "revoke_by_selector", session=secret, preview=True)
    assert secret not in caplog.text and secret not in str(e.value)
    client, _ = make(lambda r: httpx.Response(200, json=_SELECTED))
    with caplog.at_level("DEBUG"):
        res = await call(client, "revoke_by_selector", session=secret)
    assert secret not in caplog.text and secret not in repr(res)
    with pytest.raises(ValueError) as bad:
        await call(client, "revoke_by_selector", session=secret, user="alice")
    assert secret not in str(bad.value)


def test_audit_entry_exposes_kind_and_chain_id() -> None:
    e = AuditEntry(seq=1, record={"kind": "exchange", "chain_id": "l1"}, raw={})
    assert (e.kind, e.chain_id) == ("exchange", "l1")
    assert AuditEntry(seq=2, record={}, raw={}).chain_id is None


async def test_audit_export_errors(make: Any) -> None:
    client, _ = make(lambda r: httpx.Response(401, json={"error": "unauthorized"}))
    with pytest.raises(ApiError):
        await _collect(client)
    client, _ = make(lambda r: httpx.Response(200, text="not json\n"))
    with pytest.raises(AttenuoError):
        await _collect(client)


async def test_audit_verify(make: Any) -> None:
    client, seen = make(
        lambda r: httpx.Response(200, json={"entries": 5, "ok": True, "first_bad_seq": None})
    )
    rep = await call(client, "audit_verify")
    assert seen[-1].url.path == "/admin/audit/verify"
    assert rep.ok and rep.entries == 5 and rep.first_bad_seq is None
    client, _ = make(
        lambda r: httpx.Response(200, json={"entries": 5, "ok": False, "first_bad_seq": 3})
    )
    rep = await call(client, "audit_verify")
    assert not rep.ok and rep.first_bad_seq == 3
    # A server from before span counts sends neither member: they read as true and empty.
    assert rep.span_counts_ok and rep.span_count_mismatches == []


async def test_audit_verify_span_counts(make: Any) -> None:
    body = {
        "entries": 5,
        "ok": True,
        "first_bad_seq": None,
        "span_counts_ok": False,
        "span_count_mismatches": [
            {"chain_id": "run-a", "counted": 7, "recorded": 9},
            {"chain_id": "run-b", "counted": 2, "recorded": 0, "recorded_unreadable": True},
            "not an object",
            {"chain_id": "run-c", "counted": "x", "recorded": None, "later": 1},
        ],
    }
    client, _ = make(lambda r: httpx.Response(200, json=body))
    rep = await call(client, "audit_verify")
    # Two verdicts: the chain verifies, the span counts do not.
    assert rep.ok and not rep.span_counts_ok
    assert rep.span_count_mismatches == [
        SpanCountMismatch("run-a", 7, 9),
        SpanCountMismatch("run-b", 2, 0, recorded_unreadable=True),
        SpanCountMismatch("run-c", 0, 0),
    ]
    client, _ = make(
        lambda r: httpx.Response(
            200,
            json={
                "entries": 5,
                "ok": True,
                "first_bad_seq": None,
                "span_counts_ok": True,
                "span_count_mismatches": [],
            },
        )
    )
    rep = await call(client, "audit_verify")
    assert rep.ok and rep.span_counts_ok and rep.span_count_mismatches == []
    # A list of runs with no flag still fails the span counts.
    client, _ = make(
        lambda r: httpx.Response(
            200,
            json={
                "entries": 5,
                "ok": True,
                "first_bad_seq": None,
                "span_count_mismatches": [{"chain_id": "r", "counted": 1, "recorded": 2}],
            },
        )
    )
    rep = await call(client, "audit_verify")
    assert rep.ok and not rep.span_counts_ok


async def test_policy_reload(make: Any) -> None:
    client, seen = make(
        lambda r: httpx.Response(200, json={"policy_ids": ["a", "b"], "warnings": ["w"]})
    )
    rep = await call(client, "policy_reload")
    assert (seen[-1].method, seen[-1].url.path) == ("POST", "/admin/policies/reload")
    assert rep.policy_ids == ["a", "b"] and rep.warnings == ["w"]
    client, _ = make(
        lambda r: httpx.Response(422, json={"error": "policy_invalid", "detail": "parse error"})
    )
    with pytest.raises(ApiError) as e:
        await call(client, "policy_reload")
    assert e.value.error == "policy_invalid"


async def test_operators_reload(make: Any) -> None:
    client, seen = make(
        lambda r: httpx.Response(
            200,
            json={"added": ["frank"], "removed": ["vera"], "changed": ["bob"], "audit_id": "x"},
        )
    )
    rep = await call(client, "operators_reload")
    assert (seen[-1].method, seen[-1].url.path) == ("POST", "/admin/operators/reload")
    assert (rep.added, rep.removed, rep.changed) == (["frank"], ["vera"], ["bob"])
    client, _ = make(
        lambda r: httpx.Response(
            422, json={"error": "operators_no_admin", "code": "operators_no_admin", "detail": "x"}
        )
    )
    with pytest.raises(ApiError) as e:
        await call(client, "operators_reload")
    assert e.value.error == "operators_no_admin"


AGENTS_RELOAD = {
    "agents": {
        "count": 3,
        "sha256": "aa" * 32,
        "added": ["tester"],
        "removed": ["coder"],
        "changed": ["reviewer"],
    },
    "peps": {"count": 1, "sha256": "bb" * 32, "added": [], "removed": [], "changed": []},
    "restart_needed": ["[[root_grants]]"],
    "warnings": ["w"],
    "restart_warnings": [],
    "audit_id": "a1",
    "later_member": {"ignored": True},
}


async def test_agents_reload(make: Any) -> None:
    client, seen = make(lambda r: httpx.Response(200, json=AGENTS_RELOAD))
    rep = await call(client, "agents_reload")
    assert (seen[-1].method, seen[-1].url.path) == ("POST", "/admin/agents/reload")
    assert json.loads(seen[-1].content) == {}
    assert isinstance(rep, AgentsReload)
    assert rep.agents == ClientListChanges(3, "aa" * 32, ["tester"], ["coder"], ["reviewer"])
    assert rep.peps == ClientListChanges(1, "bb" * 32, [], [], [])
    assert (rep.restart_needed, rep.warnings, rep.restart_warnings, rep.audit_id) == (
        ["[[root_grants]]"],
        ["w"],
        [],
        "a1",
    )
    # Only the overrides that are set are sent.
    await call(client, "agents_reload", allow_empty=True)
    assert json.loads(seen[-1].content) == {"allow_empty": True}
    await call(client, "agents_reload", allow_empty=True, allow_mismatch=True)
    assert json.loads(seen[-1].content) == {"allow_empty": True, "allow_mismatch": True}
    # An answer without the audit id (the record failed) still parses.
    client, _ = make(lambda r: httpx.Response(200, json={**AGENTS_RELOAD, "audit_id": None}))
    assert (await call(client, "agents_reload")).audit_id is None


@pytest.mark.parametrize(
    "code", ["agents_reload_empties", "config_file_mismatch", "agents_invalid"]
)
async def test_agents_reload_refusals_carry_the_code(make: Any, code: str) -> None:
    client, _ = make(
        lambda r: httpx.Response(422, json={"error": code, "code": code, "detail": "unchanged"})
    )
    with pytest.raises(ApiError) as e:
        await call(client, "agents_reload")
    assert (e.value.status, e.value.code) == (422, code)


KEYS_RELOAD = {
    "signing_kid": "new",
    "previous_signing_kid": "old",
    "changed": True,
    "verifying_kids": ["new", "old"],
    "added": ["new"],
    "removed": [],
    "audit_signing_kid": "new",
    "kept_until_restart": ["[token] dpop_nonce"],
    "restart_needed": [],
    "warnings": [],
    "audit_id": "a2",
    "later_member": 1,
}


async def test_keys_reload(make: Any) -> None:
    client, seen = make(lambda r: httpx.Response(200, json=KEYS_RELOAD))
    rep = await call(client, "keys_reload")
    assert (seen[-1].method, seen[-1].url.path) == ("POST", "/admin/keys/reload")
    assert json.loads(seen[-1].content) == {}
    assert rep == KeysReload(
        signing_kid="new",
        previous_signing_kid="old",
        changed=True,
        verifying_kids=["new", "old"],
        added=["new"],
        removed=[],
        audit_signing_kid="new",
        kept_until_restart=["[token] dpop_nonce"],
        restart_needed=[],
        warnings=[],
        audit_id="a2",
    )
    await call(client, "keys_reload", allow_drop_current=True, allow_drop_audit_key=True)
    assert json.loads(seen[-1].content) == {
        "allow_drop_current": True,
        "allow_drop_audit_key": True,
    }
    await call(client, "keys_reload", allow_mismatch=True)
    assert json.loads(seen[-1].content) == {"allow_mismatch": True}
    client, _ = make(lambda r: httpx.Response(200, json={**KEYS_RELOAD, "changed": False}))
    assert (await call(client, "keys_reload")).changed is False
    assert rep.audit_only_kids is None
    for kids in (["old"], []):
        client, _ = make(
            lambda r, kids=kids: httpx.Response(200, json={**KEYS_RELOAD, "audit_only_kids": kids})
        )
        assert (await call(client, "keys_reload")).audit_only_kids == kids


@pytest.mark.parametrize(
    ("answered", "limits"),
    [
        ({}, (None, None)),
        ({"now": 50, "before": 20}, (50, 20)),
        ({"now": None, "before": 20}, (None, 20)),
        ({"now": 50, "before": None}, (50, None)),
    ],
)
async def test_keys_reload_names_the_limits_it_changed(
    make: Any, answered: dict[str, int | None], limits: tuple[int | None, int | None]
) -> None:
    """A server sends both limits when the reload changed them, ``null`` for no limit, and
    neither when it did not or is an older one."""
    names = {
        "now": "max_signatures_per_second",
        "before": "previous_max_signatures_per_second",
    }
    answer = {**KEYS_RELOAD, **{names[k]: v for k, v in answered.items()}}
    client, _ = make(lambda r: httpx.Response(200, json=answer))
    rep = await call(client, "keys_reload")
    assert (rep.max_signatures_per_second, rep.previous_max_signatures_per_second) == limits


async def test_keys_reload_tells_a_withdrawal_from_the_reload_after_it(make: Any) -> None:
    """The flag is sent only when it is set, since an older server refuses it; the answer says
    what was withdrawn, which key signs now, and why the reload was refused if it was."""
    withdrawal = {"withdrawn": ["d1"], "in_force": ["d1", "d2"], "read_failed": True}
    answer = {
        **KEYS_RELOAD,
        "token_signing_kid": "d3",
        "withdrawal": {**withdrawal, "audit_id": "w1"},
    }
    client, seen = make(lambda r: httpx.Response(200, json=answer))
    rep = await call(client, "keys_reload", withdraw_delegated_keys=True)
    assert json.loads(seen[-1].content) == {"withdraw_delegated_keys": True}
    assert rep.withdrawal == KeysWithdrawal(["d1"], ["d1", "d2"], True, "w1")
    assert (rep.token_signing_kid, rep.refused) == ("d3", None)

    refused = {"error": "keys_signer_failed", "detail": "away"}
    answer = {
        **KEYS_RELOAD,
        "audit_id": None,
        "token_signing_kid": None,
        "withdrawal": {**withdrawal, "audit_id": None},
        "refused": refused,
    }
    client, _ = make(lambda r: httpx.Response(200, json=answer))
    rep = await call(client, "keys_reload", withdraw_delegated_keys=True)
    assert rep.refused == KeysReloadRefusal("keys_signer_failed", "away")
    assert rep.withdrawal is not None and rep.withdrawal.audit_id is None
    assert rep.token_signing_kid is None
    client, _ = make(lambda r: httpx.Response(200, json=KEYS_RELOAD))
    rep = await call(client, "keys_reload")
    assert (rep.withdrawal, rep.refused, rep.token_signing_kid) == (None, None, None)


@pytest.mark.parametrize(
    "code", ["keys_reload_drops_current", "keys_reload_drops_audit_key", "key_file_invalid"]
)
async def test_keys_reload_refusals_carry_the_code(make: Any, code: str) -> None:
    client, _ = make(
        lambda r: httpx.Response(422, json={"error": code, "code": code, "detail": "unchanged"})
    )
    with pytest.raises(ApiError) as e:
        await call(client, "keys_reload")
    assert (e.value.status, e.value.code) == (422, code)


ANCHOR: dict[str, Any] = {
    "through_seq": 1000,
    "through_hash": "cd" * 32,
    "prune_seq": 1041,
    "prune_entry_hash": "ef" * 32,
    "previous_through_seq": None,
    "archive_sha256": "ab" * 32,
    "at": "2026-11-01T00:00:00Z",
    "kid": "k1",
    "signature": "sig",
}
CHECKPOINT = {"seq": 1000, "head_hash": "cd" * 32, "at": "t", "kid": "k1", "signature": "s"}
PLAN = {
    "from": 1,
    "through": 1000,
    "entries": 1000,
    "checkpoint": CHECKPOINT,
    "at": "2026-07-30T23:59:58Z",
    "guards": {
        "requested": 1150,
        "before": None,
        "min_age_cutoff": "2026-08-24T12:00:00Z",
        "live_run_seq": 1123,
        "sink_delivered_through": 1100,
        "sink_degraded": False,
        "in_progress": False,
        "anchor_undelivered": False,
        "limited_by": "prune_not_at_checkpoint",
        "later_guard": 3,
    },
    "anchor": {**ANCHOR, "state": "done", "shipped_at": "2026-11-01T00:00:01Z"},
}


async def test_audit_prune_plan(make: Any) -> None:
    client, seen = make(lambda r: httpx.Response(200, json=PLAN))
    plan = await call(client, "audit_prune_plan", through=1150)
    assert (seen[-1].method, seen[-1].url.path) == ("GET", "/admin/audit/prune/plan")
    assert dict(seen[-1].url.params) == {"through": "1150"}
    assert isinstance(plan, PrunePlan)
    assert (plan.from_, plan.through, plan.entries, plan.at) == (
        1,
        1000,
        1000,
        "2026-07-30T23:59:58Z",
    )
    assert plan.checkpoint == CHECKPOINT
    assert plan.guards == PruneGuards(
        requested=1150,
        before=None,
        min_age_cutoff="2026-08-24T12:00:00Z",
        live_run_seq=1123,
        sink_delivered_through=1100,
        sink_degraded=False,
        in_progress=False,
        anchor_undelivered=False,
        limited_by="prune_not_at_checkpoint",
    )
    assert plan.anchor is not None
    assert (plan.anchor.through_seq, plan.anchor.state) == (1000, "done")
    assert plan.anchor.shipped_at == "2026-11-01T00:00:01Z"
    await call(client, "audit_prune_plan", before=datetime(2026, 8, 1, tzinfo=timezone.utc))
    assert dict(seen[-1].url.params) == {"before": "2026-08-01T00:00:00+00:00"}
    await call(client, "audit_prune_plan", before="2026-08-01T00:00:00Z")
    assert dict(seen[-1].url.params) == {"before": "2026-08-01T00:00:00Z"}
    await call(client, "audit_prune_plan")
    assert dict(seen[-1].url.params) == {}
    with pytest.raises(ValueError, match="not both"):
        await call(client, "audit_prune_plan", through=1, before="2026-08-01T00:00:00Z")
    # Nothing to prune, a log never pruned.
    empty = {**PLAN, "through": None, "entries": 0, "checkpoint": None, "at": None, "anchor": None}
    client, _ = make(lambda r: httpx.Response(200, json=empty))
    plan = await call(client, "audit_prune_plan")
    assert (plan.through, plan.checkpoint, plan.anchor) == (None, None, None)
    assert plan.auto is None
    # With prune = "auto": the settings and the last run.
    run = {
        "at": "2026-11-22T10:00:00Z",
        "outcome": "skipped",
        "reason": "sink_behind",
        "through": None,
        "prune_seq": None,
        "detail": None,
    }
    auto = {**PLAN, "auto": {"keep_seconds": 7776000, "interval_seconds": 3600, "last_run": run}}
    client, _ = make(lambda r: httpx.Response(200, json=auto))
    plan = await call(client, "audit_prune_plan")
    assert plan.auto == AutoPrune(
        keep_seconds=7776000,
        interval_seconds=3600,
        last_run=AutoPruneRun(
            at="2026-11-22T10:00:00Z",
            outcome="skipped",
            reason="sink_behind",
            through=None,
            prune_seq=None,
            detail=None,
        ),
    )
    never = {**PLAN, "auto": {"keep_seconds": 7776000, "interval_seconds": 3600, "last_run": None}}
    client, _ = make(lambda r: httpx.Response(200, json=never))
    plan = await call(client, "audit_prune_plan")
    assert plan.auto is not None and plan.auto.last_run is None
    assert (plan.auto.max_entries_per_run, plan.auto.archive_dir) == (None, None)
    # With archive_dir: the directory, the cap and the last run's archive file.
    pruned = {
        **run,
        "outcome": "pruned",
        "reason": "ok",
        "through": 20,
        "prune_seq": 26,
        "archive": "audit-00000000000000000001-00000000000000000020.jsonl",
    }
    kept = {
        **PLAN,
        "auto": {
            "keep_seconds": 7776000,
            "interval_seconds": 3600,
            "max_entries_per_run": 1000000,
            "archive_dir": "/var/lib/attenuo/audit-archive",
            "last_run": pruned,
        },
    }
    client, _ = make(lambda r: httpx.Response(200, json=kept))
    plan = await call(client, "audit_prune_plan")
    assert plan.auto is not None and plan.auto.last_run is not None
    assert plan.auto.max_entries_per_run == 1000000
    assert plan.auto.archive_dir == "/var/lib/attenuo/audit-archive"
    assert plan.auto.last_run.archive == "audit-00000000000000000001-00000000000000000020.jsonl"
    # Explicit nulls are read as absent, as the TypeScript SDK reads them.
    nulls = {
        **PLAN,
        "auto": {
            "keep_seconds": None,
            "interval_seconds": None,
            "max_entries_per_run": None,
            "archive_dir": None,
            "last_run": {k: None for k in pruned},
        },
    }
    client, _ = make(lambda r: httpx.Response(200, json=nulls))
    plan = await call(client, "audit_prune_plan")
    assert plan.auto == AutoPrune(
        keep_seconds=0,
        interval_seconds=0,
        last_run=AutoPruneRun(
            at="",
            outcome="",
            reason="",
            through=None,
            prune_seq=None,
            detail=None,
            archive=None,
        ),
    )


async def test_audit_prune(make: Any) -> None:
    answer = {
        "prune_seq": 1041,
        "pruned_through": 1000,
        "anchor": ANCHOR,
        "checkpoint_before": {**CHECKPOINT, "seq": 1040},
        "checkpoint_after": {**CHECKPOINT, "seq": 1041},
        "deleting": True,
        "shipped": {
            "queued": True,
            "delivered_through": 1000,
            "anchor_shipped_at": None,
            "anchor_pending": True,
        },
        "already": False,
    }
    client, seen = make(lambda r: httpx.Response(200, json=answer))
    res = await call(
        client, "audit_prune", 1000, archive_sha256="ab" * 32, from_=1, through_hash="cd" * 32
    )
    assert (seen[-1].method, seen[-1].url.path) == ("POST", "/admin/audit/prune")
    assert json.loads(seen[-1].content) == {
        "through": 1000,
        "archive_sha256": "ab" * 32,
        "from": 1,
        "through_hash": "cd" * 32,
    }
    assert isinstance(res, PruneResult)
    assert (res.prune_seq, res.pruned_through, res.deleting, res.already) == (
        1041,
        1000,
        True,
        False,
    )
    assert res.anchor == AuditAnchor(**ANCHOR)
    assert res.anchor.raw == ANCHOR and res.anchor.state is None
    assert res.checkpoint_before is not None and res.checkpoint_before["seq"] == 1040
    assert res.shipped == PruneShipped(True, 1000, None, True)
    # Only `through` is required; the members not given are not sent.
    await call(client, "audit_prune", 1000)
    assert json.loads(seen[-1].content) == {"through": 1000}
    client, _ = make(
        lambda r: httpx.Response(200, json={**answer, "shipped": None, "already": True})
    )
    res = await call(client, "audit_prune", 1000)
    assert res.shipped is None and res.already


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (409, {"error": "prune_archive_mismatch", "code": "prune_archive_mismatch"}),
        (409, {"error": "prune_disabled", "code": "prune_disabled"}),
        (410, {"error": "audit_pruned", "pruned_through": 1000, "prune_seq": 1041, "first": 1001}),
    ],
)
async def test_audit_prune_refusals_carry_the_code(
    make: Any, status: int, body: dict[str, Any]
) -> None:
    client, _ = make(lambda r: httpx.Response(status, json={**body, "detail": "x"}))
    with pytest.raises(ApiError) as e:
        await call(client, "audit_prune", 5, from_=1, through_hash="cd" * 32)
    assert (e.value.status, e.value.code) == (status, body["error"])
    with pytest.raises(ApiError) as e:
        await call(client, "audit_prune_plan")
    assert e.value.code == body["error"]


async def test_audit_anchors(make: Any) -> None:
    stored = {**ANCHOR, "state": "deleting", "shipped_at": None}
    client, seen = make(
        lambda r: httpx.Response(200, json={"anchors": [stored], "next_cursor": "c2"})
    )
    page = await call(client, "audit_anchors")
    assert (seen[-1].method, seen[-1].url.path) == ("GET", "/admin/audit/anchors")
    assert dict(seen[-1].url.params) == {}
    assert isinstance(page, AnchorPage) and page.next_cursor == "c2"
    [a] = page.anchors
    assert (a.through_seq, a.prune_seq, a.state, a.shipped_at) == (1000, 1041, "deleting", None)
    assert a.archive_sha256 == "ab" * 32 and a.previous_through_seq is None
    await call(client, "audit_anchors", cursor="c2", limit=10)
    assert dict(seen[-1].url.params) == {"cursor": "c2", "limit": "10"}
    client, _ = make(lambda r: httpx.Response(200, json={"anchors": [], "next_cursor": None}))
    page = await call(client, "audit_anchors")
    assert page.anchors == [] and page.next_cursor is None


async def test_mint_root_dev(make: Any) -> None:
    jwt = Signer().mint()
    client, seen = make(lambda r: httpx.Response(200, json=token_response(jwt, "root-lease")))
    tok = await call(
        client,
        "mint_root_dev",
        "alice",
        "https://idp.example",
        "planner",
        [Capability("github", "*", repo=Prefix("alice/"))],
        ttl_seconds=60,
        attributes={"mfa": True},
    )
    assert seen[-1].url.path == "/admin/root-token"
    assert json.loads(seen[-1].content) == {
        "subject": "alice",
        "issuer": "https://idp.example",
        "agent": "planner",
        "capabilities": [
            {
                "server": "github",
                "tool": "*",
                "constraints": {"repo": {"op": "prefix", "value": "alice/"}},
            }
        ],
        "ttl_seconds": 60,
        "attributes": {"mfa": True},
    }
    assert tok.lease == "root-lease" and tok.jwt == jwt

    await call(client, "mint_root_dev", "alice", "https://idp.example", "planner")
    assert set(json.loads(seen[-1].content)) == {"subject", "issuer", "agent"}

    await call(
        client, "mint_root_dev", "alice", "https://idp.example", "planner", may_act=["coder"]
    )
    assert json.loads(seen[-1].content)["may_act"] == {"sub": ["coder"]}
    await call(client, "mint_root_dev", "a", "i", "p", may_act=iter(["x", "y"]))
    assert json.loads(seen[-1].content)["may_act"] == {"sub": ["x", "y"]}
    # An empty list is sent: nobody may exchange the token.
    await call(client, "mint_root_dev", "a", "i", "p", may_act=[])
    assert json.loads(seen[-1].content)["may_act"] == {"sub": []}
    with pytest.raises(TypeError):
        await call(client, "mint_root_dev", "a", "i", "p", may_act="coder")
    with pytest.raises(ValueError):
        await call(client, "mint_root_dev", "a", "i", "p", may_act=[""])


async def test_admin_errors(make: Any) -> None:
    client, _ = make(
        lambda r: httpx.Response(
            401, json={"error": "unauthorized", "detail": "admin bearer token required"}
        )
    )
    with pytest.raises(Unauthorized):
        await call(client, "audit_verify")
    client, _ = make(lambda r: httpx.Response(404, text=""))
    with pytest.raises(ApiError) as e:
        await call(client, "mint_root_dev", "a", "i", "p")
    assert e.value.status == 404


def test_context_managers() -> None:
    with AdminClient(BASE, "t", transport=httpx.MockTransport(lambda r: httpx.Response(200))) as a:
        assert a.server_url == BASE
    with pytest.raises(ValueError):
        AdminClient("nope", "t")


async def test_async_context_manager() -> None:
    async with AsyncAdminClient(
        BASE, "t", transport=httpx.MockTransport(lambda r: httpx.Response(200))
    ) as a:
        assert a.server_url == BASE


async def _iter(client: Any, *args: Any, **kwargs: Any) -> list[AuditEntry]:
    it = client.audit_iter(*args, **kwargs)
    if hasattr(it, "__aiter__"):
        return [x async for x in it]
    return list(it)


async def test_audit_query_filter_and_desc_paging(make: Any) -> None:
    # Newest first, filtered: the first page comes back short but `next_cursor` says read on.
    def handler(r: httpx.Request) -> httpx.Response:
        q = dict(r.url.params)
        if "cursor" not in q:
            return httpx.Response(
                200, json={"entries": [_entry(9, "deny")], "next_cursor": "d9", "head": 12}
            )
        assert q["cursor"] == "d9"
        return httpx.Response(
            200,
            json={"entries": [_entry(4, "deny"), _entry(2, "deny")], "next_cursor": None,
                  "head": 12},
        )  # fmt: skip

    client, seen = make(handler)
    flt = AuditFilter(decision="deny", kind=["decision", "exchange"], lease="l 1")
    page = await call(client, "audit_query", flt, order="desc", to_seq=11, limit=3)
    assert (page.next_cursor, page.head) == ("d9", 12)
    assert dict(seen[-1].url.params) == {
        "order": "desc",
        "limit": "3",
        "to": "11",
        "decision": "deny",
        "kind": "decision,exchange",
        "lease": "l 1",
    }
    entries = await _iter(client, flt, order="desc", to_seq=11, limit=3)
    assert [e.seq for e in entries] == [9, 4, 2]
    assert all(e.decision == "deny" for e in entries)
    # The cursor is sent with the same filter and range.
    assert dict(seen[-1].url.params)["cursor"] == "d9"
    assert dict(seen[-1].url.params)["to"] == "11"
    assert dict(seen[-1].url.params)["decision"] == "deny"


async def test_audit_iter_asc_follows_next_cursor_and_formats_times(make: Any) -> None:
    def handler(r: httpx.Request) -> httpx.Response:
        cursor = r.url.params.get("cursor")
        if cursor is None:
            return httpx.Response(
                200, json={"entries": [_entry(1)], "next_cursor": "a5", "head": 5}
            )
        return httpx.Response(200, json={"entries": [_entry(5)], "next_cursor": None, "head": 5})

    client, seen = make(handler)
    since = datetime(2026, 10, 23, 9, 0, tzinfo=timezone.utc)
    entries = await _iter(client, AuditFilter(since=since, until="2026-10-24T00:00:00Z"))
    assert [e.seq for e in entries] == [1, 5]
    assert dict(seen[0].url.params) == {
        "order": "asc",
        "limit": "1000",
        "since": "2026-10-23T09:00:00+00:00",
        "until": "2026-10-24T00:00:00Z",
    }
    assert dict(seen[1].url.params)["cursor"] == "a5"
    with pytest.raises(ValueError):
        await _iter(client, AuditFilter(since=datetime(2026, 10, 23)))


async def test_audit_iter_refuses_a_cursor_that_does_not_move(make: Any) -> None:
    client, _ = make(
        lambda r: httpx.Response(200, json={"entries": [], "next_cursor": "same", "head": 9})
    )
    with pytest.raises(AttenuoError):
        await _iter(client, order="desc")


def _detail(seq: int) -> dict[str, Any]:
    return {
        "entry": {"seq": seq, "hash": "h", "record": {"id": "0b7c", "kind": "decision",
                  "chain_id": "root"}},
        "lease_states": [
            {"lease_id": "root", "known": True, "active": True, "parent": None,
             "expires_at": "2026-10-23T10:00:00Z", "revoked_at": None, "revoke_reason": None},
            {"lease_id": "gone", "known": False},
        ],
        "covered_by_checkpoint": {"seq": 10, "head_hash": "hh"},
        "policy_reloaded_after": None,
    }  # fmt: skip


async def test_audit_entry_by_seq_and_by_record_id(make: Any) -> None:
    client, seen = make(lambda r: httpx.Response(200, json=_detail(7)))
    d = await call(client, "audit_entry", 7)
    assert seen[-1].url.path == "/admin/audit/entries/7"
    assert d.entry.seq == 7 and d.entry.chain_id == "root"
    assert [(s.lease_id, s.known, s.active) for s in d.lease_states] == [
        ("root", True, True),
        ("gone", False, False),
    ]
    assert d.covered_by_checkpoint == {"seq": 10, "head_hash": "hh"}
    assert d.policy_reloaded_after is None
    d = await call(client, "audit_record", "0b7c-uuid")
    assert seen[-1].url.path == "/admin/audit/records/0b7c-uuid"
    assert d.entry.id == "0b7c"
    with pytest.raises(ValueError):
        await call(client, "audit_record", "..")


# What the server sends of a sealed record it did not open: the clear header, with tags for names.
_HEADER = {
    "sealed": "attenuo-sealed-v1", "id": "0b7c", "kind": "decision", "decision": "allow",
    "reason": "policy", "chain_id": "root", "agents": ["t1:aa"], "subject": "t1:bb",
    "server": "t1:cc", "tool": "t1:dd",
}  # fmt: skip


@pytest.mark.parametrize("content", ["key_unavailable", "key_withdrawn", "not_opened", "a_new_one"])
async def test_an_audit_entry_that_was_not_opened(make: Any, content: str) -> None:
    body = _detail(7)
    body["entry"] = {"seq": 7, "hash": "h", "content": content, "record": _HEADER}
    del body["policy_reloaded_after"]
    client, _ = make(lambda r: httpx.Response(200, json=body))
    d = await call(client, "audit_entry", 7)
    e = d.entry
    assert e.content == content and not e.holds_record
    # A tag is not a name, and what the header leaves out is not known: it is not "no".
    assert e.tool is None and e.server is None and e.dpop_bound is None
    # The header has these in the clear.
    assert (e.id, e.kind, e.decision, e.reason, e.chain_id) == (
        "0b7c", "decision", "allow", "policy", "root",
    )  # fmt: skip
    assert e.record == _HEADER
    assert d.policy_reloaded_after is None and not d.policy_reload_known


async def test_an_audit_entry_that_holds_its_record(make: Any) -> None:
    record = {"id": "0b7c", "kind": "decision", "server": "gh", "tool": "read", "dpop_bound": True}
    for content in (None, "opened"):
        body = _detail(7)
        body["entry"] = {"seq": 7, "hash": "h", "record": record}
        if content is not None:
            body["entry"]["content"] = content
        client, _ = make(lambda r, body=body: httpx.Response(200, json=body))
        d = await call(client, "audit_entry", 7)
        assert d.entry.content == content and d.entry.holds_record
        assert (d.entry.server, d.entry.tool, d.entry.dpop_bound) == ("gh", "read", True)
        # Null is the server's word that there was no reload.
        assert d.policy_reloaded_after is None and d.policy_reload_known


async def test_a_sealed_entry_without_a_word_on_it_is_not_held(make: Any) -> None:
    page = {"entries": [{"seq": 7, "record": _HEADER}, {"seq": 8, "record": {"kind": "admin"}}],
            "next_cursor": None, "head": 8}  # fmt: skip
    client, _ = make(lambda r: httpx.Response(200, json=page))
    sealed, clear = (await call(client, "audit_query")).entries
    assert sealed.content is None and not sealed.holds_record
    assert sealed.tool is None and sealed.dpop_bound is None
    assert clear.holds_record and clear.dpop_bound is False


async def test_audit_entry_not_found(make: Any) -> None:
    client, _ = make(
        lambda r: httpx.Response(404, json={"error": "not_found", "detail": "no entry at seq 99"})
    )
    with pytest.raises(ApiError) as e:
        await call(client, "audit_entry", 99)
    assert e.value.status == 404 and e.value.error == "not_found"


async def test_audit_checkpoints(make: Any) -> None:
    cps = [{"seq": 20, "head_hash": "a"}, {"seq": 10, "head_hash": "b"}]

    def handler(r: httpx.Request) -> httpx.Response:
        if r.url.params.get("cursor") == "k10":
            return httpx.Response(200, json={"checkpoints": [{"seq": 5}], "next_cursor": None})
        return httpx.Response(200, json={"checkpoints": cps, "next_cursor": "k10"})

    client, seen = make(handler)
    page = await call(client, "audit_checkpoints", "k30", 2)
    assert seen[-1].url.path == "/admin/audit/checkpoints"
    assert dict(seen[-1].url.params) == {"cursor": "k30", "limit": "2"}
    assert page.checkpoints == cps and page.next_cursor == "k10"
    await call(client, "audit_checkpoints")
    assert dict(seen[-1].url.params) == {}
    it = client.audit_checkpoints_iter(2)
    got = [c async for c in it] if hasattr(it, "__aiter__") else list(it)
    assert [c["seq"] for c in got] == [20, 10, 5]


def _node(lease: str, parent: str | None, active: bool = True) -> dict[str, Any]:
    return {
        "lease_id": lease, "parent": parent, "agent": "coder", "active": active,
        "expires_at": "2026-10-23T19:20:00Z", "revoked_at": None, "revoke_reason": None,
        "issued_at": None if parent is None else "2026-10-23T19:05:00Z",
        "issued_seq": None if parent is None else 42,
        "budget": None if parent is None else {"recorded": True, "limits": [], "usage": []},
    }  # fmt: skip


async def test_lease_tree(make: Any) -> None:
    body = {
        "root": "r", "ancestors": [_node("r", None)],
        "nodes": [_node("l1", "r"), _node("l2", "l1", active=False)],
        "would_revoke": 1, "truncated": False,
    }  # fmt: skip
    client, seen = make(lambda r: httpx.Response(200, json=body))
    tree = await call(client, "lease_tree", "l1", max_nodes=50)
    assert seen[-1].url.path == "/admin/leases/l1/tree"
    assert dict(seen[-1].url.params) == {"max_nodes": "50"}
    assert tree.root == "r" and tree.would_revoke == 1 and not tree.truncated
    assert [n.lease_id for n in tree.nodes] == ["l1", "l2"]
    assert tree.nodes[0].issued_seq == 42 and not tree.nodes[1].active
    assert tree.ancestors[0].issued_at is None and tree.ancestors[0].budget is None
    assert tree.nodes[0].budget == {"recorded": True, "limits": [], "usage": []}
    await call(client, "lease_tree", "l1")
    assert dict(seen[-1].url.params) == {}
    # An older server sends no `user_windows`, and a run from before issuers were kept null.
    assert tree.user_windows is None
    # Sent only of a tree whose values are sealed.
    assert tree.keys_unavailable is False and tree.agents_unopened == []


async def test_lease_tree_that_could_not_be_opened(make: Any) -> None:
    node = {**_node("r", None), "agent": None}
    body = {"root": "r", "ancestors": [], "nodes": [node], "would_revoke": 1, "truncated": False,
            "user_windows": None, "keys_unavailable": True,
            "agents_unopened": [{"lease_id": "r", "unopened": "key_withdrawn"}]}  # fmt: skip
    client, _ = make(lambda r: httpx.Response(200, json=body))
    tree = await call(client, "lease_tree", "r")
    assert tree.keys_unavailable is True
    assert tree.nodes[0].agent is None
    assert tree.agents_unopened == [UnopenedAgent("r", "key_withdrawn")]


async def test_lease_tree_user_windows(make: Any) -> None:
    windows = {"truncated": True, "windows": [
        {"tool": "bank/pay", "kind": "hour", "start": "2026-11-14T09:00:00Z",
         "calls": 2, "amount": 40},
        {"tool": "bank/pay", "kind": "day", "start": "2026-11-14T00:00:00Z",
         "calls": 5, "amount": 130},
    ]}  # fmt: skip
    body = {"root": "r", "ancestors": [], "nodes": [_node("r", None)], "would_revoke": 1,
            "truncated": False, "user_windows": windows}  # fmt: skip
    client, _ = make(lambda r: httpx.Response(200, json=body))
    tree = await call(client, "lease_tree", "r")
    assert tree.user_windows == LeaseUserWindows(
        windows=[
            LeaseUserWindow("bank/pay", "hour", "2026-11-14T09:00:00Z", 2, 40),
            LeaseUserWindow("bank/pay", "day", "2026-11-14T00:00:00Z", 5, 130),
        ],
        truncated=True,
    )
    body["user_windows"] = None
    client, _ = make(lambda r: httpx.Response(200, json=body))
    assert (await call(client, "lease_tree", "r")).user_windows is None


async def test_policies_and_check(make: Any) -> None:
    listing = {
        "path": "/etc/p.cedar", "sha256": "9f", "loaded_at": "2026-10-23T19:02:11Z",
        "policy_ids": ["a"], "warnings": [], "policies": [{"id": "a", "text": "permit(...);"}],
    }  # fmt: skip
    check = {
        "path": "/etc/p.cedar", "sha256": "41", "loaded_sha256": "9f",
        "differs_from_loaded": True, "ok": False, "error_count": 1, "warning_count": 0,
        "issues": [{"severity": "error", "stage": "validate", "message": "m", "line": 3}],
        "policy_ids": ["a"],
    }  # fmt: skip

    def handler(r: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=check if r.url.path.endswith("/check") else listing)

    client, seen = make(handler)
    ps = await call(client, "policies")
    assert seen[-1].url.path == "/admin/policies"
    assert ps.policies == {"a": "permit(...);"} and ps.sha256 == "9f"
    pc = await call(client, "policy_check")
    assert seen[-1].url.path == "/admin/policies/check"
    assert pc.differs_from_loaded and not pc.ok and pc.issues[0]["line"] == 3


async def test_whoami(make: Any) -> None:
    def handler(r: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"name": "alice", "role": "operator"})

    client, seen = make(handler)
    who = await call(client, "whoami")
    assert seen[-1].url.path == "/admin/whoami" and seen[-1].method == "GET"
    assert (who.name, who.role, who.expires_at) == ("alice", "operator", None)

    client, _ = make(
        lambda r: httpx.Response(
            200, json={"name": "temp", "role": "viewer", "expires_at": "2026-12-31T23:59:59Z"}
        )
    )
    who = await call(client, "whoami")
    assert who.expires_at == "2026-12-31T23:59:59Z"


async def test_policy_evaluate(make: Any) -> None:
    answer = {
        "decision": "allow", "reason": "policy_allow", "policy_ids": ["a"], "diagnostics": [],
        "lease_check": "skipped", "chain_source": "token", "token_expired": True,
    }  # fmt: skip
    client, seen = make(lambda r: httpx.Response(200, json=answer))
    ev = await call(
        client, "policy_evaluate", "github", "read_file", {"repo": "alice/x"}, token=" tok "
    )
    assert (seen[-1].method, seen[-1].url.path) == ("POST", "/admin/policies/evaluate")
    sent = json.loads(seen[-1].content)
    assert sent["token"] == "tok"
    assert sent["resource"] == {"type": "tool", "id": "github/read_file"}
    assert sent["context"] == {"input": {"repo": "alice/x"}}
    assert ev.allowed and ev.token_expired and ev.policy_ids == ["a"]
    assert ev.chain_source == "token" and ev.lease_check == "skipped"

    await call(client, "policy_evaluate", "github", "read_file", chain={"hops": []})
    sent = json.loads(seen[-1].content)
    assert "token" not in sent and sent["subject"]["properties"] == {"chain": {"hops": []}}
    with pytest.raises(ValueError):
        await call(client, "policy_evaluate", "github", "read_file")
    # An answer without the newer members leaves them None, and no `budget` is sent.
    assert "budget" not in json.loads(seen[0].content)
    assert (ev.budget, ev.limit, ev.labels, ev.usage, ev.approval_by) == (None,) * 5


_EXHAUSTED: dict[str, Any] = {
    "decision": "deny", "reason": "budget_exhausted", "policy_ids": [],
    "diagnostics": ["limit `distinct` on `repo` of hop 1 would be exceeded: max 1, used 1"],
    "lease_check": "skipped", "chain_source": "token", "token_expired": False,
    "session": {"tainted": True, "tainted_by": ["github/read_file"],
                "args_contain_untrusted": False, "untrusted_args": [], "source": "store"},
    "approval": {"present": False, "by": ""},
    "budget": {"limited": True, "calls_remaining": 9223372036854775807,
               "amount_remaining": 9223372036854775807, "destination_new": True,
               "source": "request"},
    "usage": {"calls": 0, "amount": 0, "destination_seen": False, "source": "request"},
    "limit": {"hop": 1, "kind": "distinct", "arg": "repo", "max": 1, "used": 1},
}  # fmt: skip


async def test_policy_evaluate_with_a_stated_budget(make: Any) -> None:
    client, seen = make(lambda r: httpx.Response(200, json=_EXHAUSTED))
    stated = StatedBudget(
        calls_remaining=0,
        destination_new=False,
        limits=[BudgetLimit(hop=1, kind="distinct", arg="repo", used=1, max=1)],
    )
    ev = await call(
        client, "policy_evaluate", "github", "read_file", {"repo": "b"}, token="t", budget=stated
    )
    sent = json.loads(seen[-1].content)
    # Members left None are not sent; the entry has the server's spelling.
    assert sent["budget"] == {
        "calls_remaining": 0,
        "destination_new": False,
        "limits": [{"hop": 1, "kind": "distinct", "arg": "repo", "used": 1, "max": 1}],
    }
    assert not ev.allowed and ev.reason == "budget_exhausted"
    assert ev.budget == EvaluationBudget(True, 2**63 - 1, 2**63 - 1, True, "request")
    assert ev.limit == BudgetLimit(hop=1, kind="distinct", arg="repo", used=1, max=1)
    assert ev.labels == EvaluationLabels(True, ["github/read_file"], False, [], "store")
    assert ev.usage == EvaluationUsage(0, 0, False, "request")
    assert ev.approval_by is None

    # A refusal's `limit` can be stated back as it came, as a raw dict.
    raw = {"limits": [_EXHAUSTED["limit"]]}
    await call(client, "policy_evaluate", "github", "read_file", token="t", budget=raw)
    assert json.loads(seen[-1].content)["budget"] == raw
    # An empty block is sent as `{}`; a `calls` entry carries no `arg`.
    await call(client, "policy_evaluate", "github", "read_file", token="t", budget=StatedBudget())
    assert json.loads(seen[-1].content)["budget"] == {}
    assert BudgetLimit(hop=0, kind="calls", used=3).to_json() == {
        "hop": 0,
        "kind": "calls",
        "used": 3,
    }


async def test_policy_evaluate_reads_an_approval_and_a_hit_without_arg(make: Any) -> None:
    answer = dict(
        _EXHAUSTED,
        approval={"present": True, "by": "operator"},
        limit={"hop": 0, "kind": "calls", "max": 2, "used": 2},
    )
    client, _ = make(lambda r: httpx.Response(200, json=answer))
    ev = await call(client, "policy_evaluate", "github", "read_file", token="t")
    assert ev.approval_by == "operator"
    assert ev.limit == BudgetLimit(hop=0, kind="calls", used=2, arg=None, max=2)


async def test_policy_evaluate_passes_a_budget_refusal_on(make: Any) -> None:
    # The server checks the block; a malformed one is its 400, raised as ApiError.
    client, _ = make(lambda r: httpx.Response(400, json={"error": "invalid_request"}))
    with pytest.raises(ApiError) as e:
        await call(
            client,
            "policy_evaluate",
            "github",
            "read_file",
            token="t",
            budget=StatedBudget(calls_remaining=-1),
        )
    assert (e.value.status, e.value.error) == (400, "invalid_request")


async def test_policy_evaluate_with_stated_session_approval_and_usage(make: Any) -> None:
    answer = dict(
        _EXHAUSTED,
        decision="allow",
        reason="policy_allow",
        session={
            "tainted": True, "tainted_by": ["web/fetch"], "args_contain_untrusted": True,
            "untrusted_args": ["title"], "index_incomplete": True, "source": "request",
        },
        approval={"present": True, "by": "user"},
        usage={"calls": 2, "amount": 15, "destination_seen": True, "source": "request"},
    )  # fmt: skip
    answer.pop("limit")
    client, seen = make(lambda r: httpx.Response(200, json=answer))
    ev = await call(
        client,
        "policy_evaluate",
        "github",
        "create_issue",
        {"title": "x"},
        token="t",
        session=StatedSession(
            tainted_by=["web/fetch"], untrusted_args=["title"], index_incomplete=True
        ),
        approval=StatedApproval(by="user"),
        usage=StatedUsage(calls=2, amount=15, destination_seen=True),
    )
    sent = json.loads(seen[-1].content)
    # Members left unset are not sent; no budget block appears.
    assert sent["session"] == {
        "tainted_by": ["web/fetch"],
        "untrusted_args": ["title"],
        "index_incomplete": True,
    }
    assert sent["approval"] == {"by": "user"}
    assert sent["usage"] == {"calls": 2, "amount": 15, "destination_seen": True}
    assert "budget" not in sent
    assert ev.allowed and ev.limit is None
    assert ev.labels == EvaluationLabels(True, ["web/fetch"], True, ["title"], "request", True)
    assert ev.usage == EvaluationUsage(2, 15, True, "request")
    assert ev.approval_by == "user"

    # Flags alone, an empty usage block, and raw dicts as given.
    await call(
        client,
        "policy_evaluate",
        "github",
        "create_issue",
        token="t",
        session=StatedSession(tainted=True, args_contain_untrusted=False),
        usage=StatedUsage(),
    )
    sent = json.loads(seen[-1].content)
    assert sent["session"] == {"tainted": True, "args_contain_untrusted": False}
    assert sent["usage"] == {} and "approval" not in sent
    await call(
        client,
        "policy_evaluate",
        "github",
        "create_issue",
        token="t",
        session={"tainted_by": ["a/b"]},
        approval={"by": "operator"},
        usage={"calls": 1},
    )
    sent = json.loads(seen[-1].content)
    assert (sent["session"], sent["approval"], sent["usage"]) == (
        {"tainted_by": ["a/b"]},
        {"by": "operator"},
        {"calls": 1},
    )


async def test_policy_evaluate_passes_an_override_refusal_on(make: Any) -> None:
    # Nothing is checked client side: a negative figure or an unknown approver reaches the
    # server, whose 400 is raised as ApiError.
    client, seen = make(
        lambda r: httpx.Response(
            400, json={"error": "invalid_request", "detail": "`usage`: bad figure"}
        )
    )
    with pytest.raises(ApiError) as e:
        await call(
            client,
            "policy_evaluate",
            "github",
            "read_file",
            token="t",
            usage=StatedUsage(calls=-1),
            approval=StatedApproval(by="nobody"),  # type: ignore[arg-type]
        )
    assert (e.value.status, e.value.error) == (400, "invalid_request")
    sent = json.loads(seen[-1].content)
    assert sent["usage"] == {"calls": -1} and sent["approval"] == {"by": "nobody"}


def _approval_body(state: str = "pending", **extra: Any) -> dict[str, Any]:
    body = {
        "approval_id": "a1", "state": state, "expired": False, "chain_id": "c1",
        "lease": "l1", "call_hash": "h", "decision_id": "d1",
        "call": {"server": "github", "tool": "delete_repo", "arguments": {"repo": "x"}},
        "labels": [{"seq": 4}], "subject": "alice", "issuer": "https://idp",
        "agents": ["planner"], "created_at": "2026-10-24T10:00:00Z",
        "expires_at": "2026-10-24T10:02:00Z",
    }  # fmt: skip
    body.update(extra)
    return body


async def test_approvals_list_and_get(make: Any) -> None:
    def handler(r: httpx.Request) -> httpx.Response:
        if r.url.path == "/admin/approvals":
            if r.url.params.get("cursor") == "p2":
                body = _approval_body()
                body["approval_id"] = "a0"
                return httpx.Response(200, json={"approvals": [body], "next_cursor": None})
            return httpx.Response(200, json={"approvals": [_approval_body()], "next_cursor": "p2"})
        return httpx.Response(200, json=_approval_body())

    client, seen = make(handler)
    page = await call(client, "approvals", "c1", state="pending", limit=10)
    assert (seen[-1].method, seen[-1].url.path) == ("GET", "/admin/approvals")
    assert dict(seen[-1].url.params) == {"chain_id": "c1", "state": "pending", "limit": "10"}
    assert seen[-1].headers["authorization"] == "Bearer adm"
    assert page.next_cursor == "p2"
    items = page.approvals
    assert [a.approval_id for a in items] == ["a1"]
    assert items[0].tool == "delete_repo" and items[0].arguments == {"repo": "x"}
    assert items[0].raw["decision_id"] == "d1" and not items[0].usable
    await call(client, "approvals")
    assert dict(seen[-1].url.params) == {}
    # Every page, with the same filters on each.
    it = client.approvals_iter("c1", state="pending", limit=1)
    got = [a async for a in it] if hasattr(it, "__aiter__") else list(it)
    assert [a.approval_id for a in got] == ["a1", "a0"]
    assert dict(seen[-1].url.params) == {
        "chain_id": "c1",
        "state": "pending",
        "limit": "1",
        "cursor": "p2",
    }

    a = await call(client, "approval", "a1")
    assert (seen[-1].method, seen[-1].url.path) == ("GET", "/admin/approvals/a1")
    assert a.state == "pending" and a.chain_id == "c1"
    await call(client, "approval", "../a1")
    assert seen[-1].url.raw_path == b"/admin/approvals/..%2Fa1"


async def test_approval_grant_and_decline(make: Any) -> None:
    def handler(r: httpx.Request) -> httpx.Response:
        decision = json.loads(r.content)["decision"]
        state = "granted" if decision == "grant" else "declined"
        approver = {"subject": "urn:attenuo:admin", "method": "admin_token", "by": "operator"}
        return httpx.Response(200, json=_approval_body(state, approver=approver))

    client, seen = make(handler)
    a = await call(client, "grant_approval", "a1")
    assert (seen[-1].method, seen[-1].url.path) == ("POST", "/admin/approvals/a1")
    assert json.loads(seen[-1].content) == {"decision": "grant"}
    assert a.usable and a.approver is not None and a.approver["by"] == "operator"
    a = await call(client, "decline_approval", "a1")
    assert json.loads(seen[-1].content) == {"decision": "decline"}
    assert a.state == "declined" and not a.usable


async def test_approval_errors(make: Any) -> None:
    def handler(r: httpx.Request) -> httpx.Response:
        if r.method == "POST":
            return httpx.Response(
                409, json={"error": "approval_not_pending", "detail": "already granted"}
            )
        return httpx.Response(404, json={"error": "not_found", "detail": "unknown approval"})

    client, _ = make(handler)
    with pytest.raises(ApiError) as e:
        await call(client, "grant_approval", "a1")
    assert e.value.status == 409 and e.value.error == "approval_not_pending"
    with pytest.raises(ApiError) as e:
        await call(client, "approval", "nope")
    assert e.value.status == 404


# --- K-5: budget refund ----------------------------------------------------------------------


async def test_refund_budget(make: Any) -> None:
    answer = {"decision_id": "d-1", "refunded": 2, "reason": "upstream failed", "audit_id": "r-9"}
    client, seen = make(lambda r: httpx.Response(200, json=answer))
    res = await call(client, "refund_budget", "d-1", "upstream failed")
    assert (seen[-1].method, seen[-1].url.path) == ("POST", "/admin/budgets/refund")
    assert seen[-1].headers["authorization"] == "Bearer adm"
    assert json.loads(seen[-1].content) == {"decision_id": "d-1", "reason": "upstream failed"}
    assert res == BudgetRefund("d-1", 2, "upstream failed", "r-9")

    answer = {"decision_id": "d-1", "refunded": 0, "reason": "refunded by admin", "audit_id": None}
    client, seen = make(lambda r: httpx.Response(200, json=answer))
    res = await call(client, "refund_budget", "d-1")
    assert json.loads(seen[-1].content) == {"decision_id": "d-1"}
    assert (res.refunded, res.reason, res.audit_id) == (0, "refunded by admin", None)

    with pytest.raises(ValueError, match="decision_id"):
        await call(client, "refund_budget", " ")
    assert len(seen) == 1


@pytest.mark.parametrize(
    ("status", "error"),
    [(409, "already_refunded"), (410, "charge_pruned"), (404, "not_found"), (401, "unauthorized")],
)
async def test_refund_budget_refusals(make: Any, status: int, error: str) -> None:
    body = {"error": error, "detail": "the charge of decision `d-1` was already refunded"}
    client, _ = make(lambda r: httpx.Response(status, json=body))
    with pytest.raises(ApiError) as e:
        await call(client, "refund_budget", "d-1")
    assert (e.value.status, e.value.error) == (status, error)
    assert e.value.decision_id is None  # a refused refund writes no record
    assert isinstance(e.value, Unauthorized) == (status == 401)
