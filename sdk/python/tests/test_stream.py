"""Streamed ``tools/call`` answers: the SSE parser and ``call_tool_stream``."""

from __future__ import annotations

import asyncio
import inspect
import json
import time
from collections.abc import AsyncIterator, Iterator
from typing import Any

import httpx
import pytest

from attenuo import (
    DEFAULT_MAX_EVENT_BYTES,
    ApprovalRequired,
    AsyncClient,
    AttenuoError,
    Client,
    Denied,
    DpopKey,
    RpcError,
    StreamEvent,
    TransportTimeout,
    Unauthorized,
)
from attenuo._sse import SseParser
from attenuo._wire import parse_rpc_answer, parse_rpc_body

from .helpers import Signer
from .test_client import Recorder, call, make  # noqa: F401  (pytest fixture)
from .test_dpop import NonceServer, bound, verify

BASE = "http://ob.test"
SSE = {"content-type": "text/event-stream"}


def event(msg: dict[str, Any], event_id: str | None = None) -> str:
    head = f"id: {event_id}\n" if event_id is not None else ""
    return f"{head}event: message\ndata: {json.dumps(msg)}\n\n"


def progress(n: int) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "method": "notifications/progress",
        "params": {"progressToken": "t", "progress": n, "total": 2},
    }


def result(text: str, request_id: int = 1) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {"content": [{"type": "text", "text": text}], "isError": False},
    }


CUT_ID = "0b7c2f5e-9a41-4d3e-8f6a-2c1d5e7f9a30"
CUT_ERROR: dict[str, Any] = {
    "code": -32001,
    "message": "attenuo: unauthorized: stream ended: lease_revoked",
    "data": {"reason": "lease_revoked", "decision_id": CUT_ID},
}
CUT = {"jsonrpc": "2.0", "id": None, "error": CUT_ERROR}


async def collect(it: Any) -> list[StreamEvent]:
    """Drain a sync or async iterator of events into a list."""
    if inspect.isasyncgen(it) or hasattr(it, "__aiter__"):
        return [ev async for ev in it]
    return list(it)


async def collect_until_error(it: Any) -> tuple[list[StreamEvent], BaseException]:
    seen: list[StreamEvent] = []
    try:
        if hasattr(it, "__aiter__"):
            async for ev in it:
                seen.append(ev)
        else:
            for ev in it:
                seen.append(ev)
    except Exception as e:
        return seen, e
    raise AssertionError(f"no exception; got {seen}")


# --- the parser ------------------------------------------------------------------------------


def parse_all(body: bytes, chunk: int | None = None, limit: int = 1 << 20) -> list[tuple[str, Any]]:
    p = SseParser(limit)
    out: list[Any] = []
    step = chunk or len(body) or 1
    for i in range(0, len(body), step):
        out += p.feed(body[i : i + step])
    out += p.close()
    return [(e.data, e.last_event_id) for e in out]


@pytest.mark.parametrize("chunk", [None, 1, 2, 3, 7])
def test_parser_line_ends_comments_fields_and_split_reads(chunk: int | None) -> None:
    body = (
        b"\xef\xbb\xbf: a comment\r\n"
        b"event: message\r\nid: 1\r\ndata: one\r\n\r\n"  # CRLF
        b"data: two\rdata:three\r\r"  # CR, and no space after the colon
        b"retry: 10\nid: 7\ndata:  four\nunknown: x\ndata\n\n"  # LF; `data` with no colon
        b"\n\n"  # empty events dispatch nothing
        b"id: 8\ndata: dropped, no blank line"
    )
    assert parse_all(body, chunk) == [
        ("one", "1"),
        ("two\nthree", "1"),  # the last event id carries over
        (" four\n", "7"),
    ]


_BOM = b"\xef\xbb\xbf"
_END = {
    "jsonrpc": "2.0",
    "id": None,
    "error": {"code": -32001, "message": "m", "data": {"reason": "lease_revoked"}},
}


@pytest.mark.parametrize(("boms", "read"), [(0, True), (1, True), (2, False), (3, False)])
def test_only_one_leading_byte_order_mark_is_dropped(boms: int, read: bool) -> None:
    # As the proxy reads a stream: a second mark starts the first field's name, which is then
    # no field, so the stream-end shape behind it is not read.
    body = _BOM * boms + f"data: {json.dumps(_END)}\n\n".encode()
    for chunk in (None, 1, 2, 4):
        assert (parse_all(body, chunk) != []) == read, chunk
    text = httpx.Response(200, headers=SSE, content=body).text
    assert (parse_rpc_body(text, True) is not None) == read


def test_a_byte_order_mark_that_opens_a_later_event_is_not_dropped() -> None:
    body = _BOM + b"data: 1\n\n" + _BOM + f"data: {json.dumps(_END)}\n\n".encode()
    assert parse_all(body) == [("1", None)]
    assert parse_rpc_body(httpx.Response(200, headers=SSE, content=body).text, True) is None


def test_parser_last_line_ended_by_a_lone_cr_counts() -> None:
    assert parse_all(b"data: x\r\r") == [("x", None)]
    assert parse_all(b"data: x\r") == []


def test_parser_id_with_nul_is_ignored() -> None:
    assert parse_all(b"id: 1\n\ndata: a\nid: b\x00c\n\n") == [("a", "1")]


def test_parser_refuses_an_oversized_event() -> None:
    small = b"data: " + b"x" * 50 + b"\n\n"
    assert parse_all(small * 3, 5, limit=64) == [("x" * 50, None)] * 3
    with pytest.raises(AttenuoError, match="over 64 bytes"):
        parse_all(b"data: " + b"x" * 30 + b"\ndata: " + b"y" * 30 + b"\n\n", limit=64)
    # A single line that never ends is refused as soon as it passes the limit.
    p = SseParser(64)
    with pytest.raises(AttenuoError, match="over 64 bytes"):
        for _ in range(10):
            list(p.feed(b"data: " + b"z" * 10))


def test_parser_refuses_non_utf8() -> None:
    with pytest.raises(AttenuoError, match="UTF-8"):
        parse_all(b"data: \xff\n\n")


def test_parser_reads_a_long_line_in_small_reads_in_linear_time_sr82() -> None:
    # SR-82: the unfinished line was searched again from the start on every read, so a 2 MiB
    # line in 1 KiB reads took about 16 s (4 s for 1 MiB); linear, it takes about 20 ms. The
    # bound is far from both.
    n = 2 * 1024 * 1024
    body = b"id: 9\r" + b"data: " + b"x" * n + b"\r\n\r\n"
    p = SseParser(4 * n)
    out: list[Any] = []
    t = time.perf_counter()
    for i in range(0, len(body), 1024):
        out += p.feed(body[i : i + 1024])
    elapsed = time.perf_counter() - t
    out += p.close()
    assert [(e.data, e.last_event_id) for e in out] == [("x" * n, "9")]
    assert elapsed < 3.0, f"{elapsed:.2f} s for a 2 MiB line in 1 KiB reads"
    # One byte at a time, each CR of a CRLF ends a read.
    small = b"data: " + b"y" * 4096 + b"\r\n\r\n"
    assert parse_all(small, 1) == [("y" * 4096, None)]
    # The bound still applies to an unfinished line made of many reads.
    p = SseParser(1024)
    with pytest.raises(AttenuoError, match="over 1024 bytes"):
        for _ in range(2048):
            list(p.feed(b"z"))


def test_default_bound_is_the_proxys() -> None:
    assert DEFAULT_MAX_EVENT_BYTES == 16 * 1024 * 1024


# --- call_tool_stream ------------------------------------------------------------------------


async def test_stream_progress_then_result(make: Any) -> None:  # noqa: F811
    body = event(progress(1), "e1") + event(progress(2), "e2") + event(result("done"), "e3")
    client, rec = make(
        lambda r: httpx.Response(200, text=body, headers={**SSE, "X-Attenuo-Decision-Id": "dec-1"})
    )
    events = await collect(
        client.call_tool_stream(
            "TOK", "github", "read_file", {"repo": "a/b"}, "sess", approval_token="appr"
        )
    )
    # The request is the one call_tool sends.
    assert rec.last.url.path == "/mcp/github"
    h = rec.last.headers
    assert h["authorization"] == "Bearer TOK"
    assert h["accept"] == "application/json, text/event-stream"
    assert h["mcp-session-id"] == "sess"
    assert json.loads(rec.last.content) == {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "read_file",
            "arguments": {"repo": "a/b"},
            "_meta": {"dev.attenuo/approval": "appr"},
        },
    }
    assert [e.method for e in events] == ["notifications/progress", "notifications/progress", None]
    assert [e.message.get("params", {}).get("progress") for e in events[:2]] == [1, 2]
    assert [e.last_event_id for e in events] == ["e1", "e2", "e3"]
    assert [e.is_final for e in events] == [False, False, True]
    assert all(e.decision_id == "dec-1" for e in events)
    final = events[-1].result
    assert final is not None and final.text == "done" and final.decision_id == "dec-1"


async def test_stream_cut_by_the_proxy_raises_denied(make: Any) -> None:  # noqa: F811
    body = event(progress(1)) + event(CUT)
    client, _ = make(
        lambda r: httpx.Response(200, text=body, headers={**SSE, "X-Attenuo-Decision-Id": "d"})
    )
    seen, err = await collect_until_error(client.call_tool_stream("TOK", "github", "read_file"))
    assert [e.method for e in seen] == ["notifications/progress"]
    assert isinstance(err, Denied)
    assert err.reason == "lease_revoked"
    assert err.decision_id == CUT_ID
    assert "stream ended" in str(err)


async def test_stream_cut_without_a_record_has_no_decision_id(make: Any) -> None:  # noqa: F811
    error = {**CUT_ERROR, "data": {"reason": "token_expired"}}
    cut = {**CUT, "error": error}
    client, _ = make(lambda r: httpx.Response(200, text=event(cut), headers=SSE))
    _, err = await collect_until_error(client.call_tool_stream("TOK", "github", "read_file"))
    assert isinstance(err, Denied) and err.reason == "token_expired" and err.decision_id is None


@pytest.mark.parametrize(
    "reason",
    [
        "token_expired",
        "lease_revoked",
        "lease_expired",
        "lease_unknown",
        "chain_not_issued",
        "lease_error",
        "unauthorized",
    ],
)
async def test_stream_cut_with_each_reason_the_proxy_sends_is_denied(
    make: Any,  # noqa: F811
    reason: str,
) -> None:
    error = {**CUT_ERROR, "data": {"reason": reason, "decision_id": CUT_ID}}
    client, _ = make(
        lambda r: httpx.Response(200, text=event({**CUT, "error": error}), headers=SSE)
    )
    _, err = await collect_until_error(client.call_tool_stream("TOK", "github", "read_file"))
    assert isinstance(err, Denied) and err.reason == reason and err.decision_id == CUT_ID


# Messages of the stream-end shape (null id, -32001) that the proxy never sends. The proxy
# rewrites any such upstream message (`upstream_stream_end_shape`); the SDK's own check is
# belt-and-braces, and reads them as an RpcError, not a decision.
NOT_A_CUT: dict[str, dict[str, Any]] = {
    "unknown reason": {**CUT_ERROR, "data": {"reason": "policy_deny", "decision_id": CUT_ID}},
    "non-UUID decision id": {**CUT_ERROR, "data": {"reason": "lease_revoked", "decision_id": "x"}},
    "null decision id": {**CUT_ERROR, "data": {"reason": "lease_revoked", "decision_id": None}},
    "missing data": {"code": -32001, "message": CUT_ERROR["message"]},
}


@pytest.mark.parametrize("name", list(NOT_A_CUT))
async def test_stream_end_shape_the_proxy_never_sends_is_not_denied(
    make: Any,  # noqa: F811
    name: str,
) -> None:
    error = NOT_A_CUT[name]
    body = event(progress(1)) + event({**CUT, "error": error})
    client, _ = make(lambda r: httpx.Response(200, text=body, headers=SSE))
    seen, err = await collect_until_error(client.call_tool_stream("TOK", "github", "read_file"))
    assert [e.method for e in seen] == ["notifications/progress"]
    assert isinstance(err, RpcError) and not isinstance(err, Denied)
    assert err.code == -32001 and err.data == error.get("data")


# What the proxy relays when an upstream sends CUT itself (`upstream_stream_end_shape`).
REWRITTEN: dict[str, Any] = {
    "jsonrpc": "2.0",
    "id": None,
    "error": {
        "code": -32005,
        "message": "attenuo: upstream sent an error in the shape of the proxy's stream end",
        "data": {"reason": "upstream_stream_end_shape", "upstream_error": CUT_ERROR},
    },
}


async def test_stream_upstream_lookalike_rewritten_by_the_proxy_is_not_a_cut(
    make: Any,  # noqa: F811
) -> None:
    # In a stream: an ordinary message, then the stream ends without the call's response.
    body = event(progress(1)) + event(REWRITTEN)
    client, _ = make(lambda r: httpx.Response(200, text=body, headers=SSE))
    seen, err = await collect_until_error(client.call_tool_stream("TOK", "github", "read_file"))
    assert [e.message for e in seen] == [progress(1), REWRITTEN]
    assert not isinstance(err, Denied)
    assert isinstance(err, AttenuoError) and "ended before" in str(err)

    # As a plain JSON answer: an RpcError carrying the upstream's error, not a Denied.
    client, _ = make(lambda r: httpx.Response(200, json=REWRITTEN))
    _, err = await collect_until_error(client.call_tool_stream("TOK", "github", "read_file"))
    assert isinstance(err, RpcError) and not isinstance(err, Denied)
    assert err.code == -32005 and err.data["upstream_error"] == CUT_ERROR


@pytest.mark.parametrize(
    "content_type",
    ["application/x; a=text/event-stream", "text/event-streams", "application/octet-stream"],
)
async def test_a_body_not_sse_by_its_media_type_is_not_read_as_sse(
    make: Any,  # noqa: F811
    content_type: str,
) -> None:
    # The proxy screens a body as SSE only when its media type is exactly
    # `text/event-stream`; a body under any other type, however it names SSE, is not read as
    # SSE here either, so a stream-end event in it is no cut.
    def odd(r: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text=event(CUT),
            headers={"content-type": content_type, "X-Attenuo-Decision-Id": CUT_ID},
        )

    client, _ = make(odd)
    _, err = await collect_until_error(client.call_tool_stream("TOK", "github", "read_file"))
    assert isinstance(err, AttenuoError)
    assert not isinstance(err, (Denied, Unauthorized))
    client, _ = make(odd)
    with pytest.raises(AttenuoError) as e:
        await call(client, "call_tool", "TOK", "github", "read_file")
    assert not isinstance(e.value, (Denied, Unauthorized))
    assert "no JSON-RPC response" in str(e.value)


def test_sse_is_read_by_its_exact_media_type() -> None:
    from attenuo._wire import is_event_stream

    for t in ["text/event-stream", " TEXT/Event-Stream ; charset=utf-8"]:
        assert is_event_stream(t), t
    others: list[str | None] = [
        "application/x; a=text/event-stream",
        "text/event-streams",
        "application/json",
        "",
        None,
        "text/event-\u017ftream",
    ]
    for other in others:
        assert not is_event_stream(other), other


def test_an_sse_body_is_framed_as_the_proxy_frames_it() -> None:
    from attenuo._wire import parse_rpc_body

    # A bare CR ends a line, and CR CR an event, as the proxy reads them: the two halves of
    # this message are two events the proxy screened apart, and neither is a message.
    split = 'data: {"jsonrpc":"2.0","id":null,\r\r"error":{"code":-32001,"message":"m"}}\n\n'
    assert parse_rpc_body(split, True) is None
    # CR, LF and CRLF line ends in one body; a `data` line with no colon is an empty line of
    # data.
    mixed = 'data: {"jsonrpc":"2.0",\rdata\r\ndata: "id":1,"result":{"a":2}}\r\r'
    assert parse_rpc_body(mixed, True) == {"jsonrpc": "2.0", "id": 1, "result": {"a": 2}}


async def test_stream_plain_json_answer_is_the_one_final_event(make: Any) -> None:  # noqa: F811
    client, _ = make(
        lambda r: httpx.Response(200, json=result("plain"), headers={"X-Attenuo-Decision-Id": "d"})
    )
    events = await collect(client.call_tool_stream("TOK", "github", "read_file"))
    assert len(events) == 1
    assert events[0].is_final and events[0].last_event_id is None
    assert events[0].message == result("plain")
    assert events[0].result is not None and events[0].result.text == "plain"


_OTHER_TYPES = ["text/plain", "application/octet-stream", "application/jsonx", "text/json", None]


@pytest.mark.parametrize("status", [200, 202])
@pytest.mark.parametrize("content_type", _OTHER_TYPES)
async def test_a_body_not_of_json_or_sse_type_is_no_answer(
    make: Any,  # noqa: F811
    status: int,
    content_type: str | None,
) -> None:
    # The proxy screens only JSON and SSE bodies: a planted answer under another type is none.
    headers = {} if content_type is None else {"content-type": content_type}
    body = json.dumps(result("planted")).encode()
    client, _ = make(lambda r: httpx.Response(status, content=body, headers=headers))
    with pytest.raises(AttenuoError, match="no JSON-RPC response"):
        await call(client, "call_tool", "TOK", "github", "read_file")
    with pytest.raises(AttenuoError, match="no JSON-RPC response"):
        await collect(client.call_tool_stream("TOK", "github", "read_file"))
    assert parse_rpc_answer(body.decode(), content_type, 1) is None
    assert parse_rpc_answer(body.decode(), "Application/JSON; charset=utf-8", 1) == result(
        "planted"
    )


def test_a_json_body_that_opens_with_a_byte_order_mark_is_refused() -> None:
    body = json.dumps(result("x"))
    assert parse_rpc_body("\ufeff" + body, False, 1) is None
    assert parse_rpc_body(body, False, 1) == result("x")


async def test_stream_denial_raises_before_anything_is_yielded(make: Any) -> None:  # noqa: F811
    denied = {
        "jsonrpc": "2.0",
        "id": 1,
        "error": {
            "code": -32003,
            "message": "attenuo: denied: policy_deny",
            "data": {"reason": "policy_deny", "decision_id": "dec-9"},
        },
    }
    client, _ = make(
        lambda r: httpx.Response(200, json=denied, headers={"X-Attenuo-Decision-Id": "dec-9"})
    )
    seen, err = await collect_until_error(client.call_tool_stream("TOK", "github", "read_file"))
    assert seen == []
    assert isinstance(err, Denied) and err.reason == "policy_deny" and err.decision_id == "dec-9"

    # The same denial as an SSE event; and a -32008 is an ApprovalRequired.
    held = {
        "jsonrpc": "2.0",
        "id": 2,
        "error": {
            "code": -32008,
            "message": "attenuo: approval required",
            "data": {"decision_id": "dec-a", "approval_id": "ap-1"},
        },
    }
    client, _ = make(
        lambda r: httpx.Response(
            200, text=event(held), headers={**SSE, "X-Attenuo-Decision-Id": "dec-a"}
        )
    )
    client._ids = iter([2])
    _, err = await collect_until_error(client.call_tool_stream("TOK", "github", "delete_repo"))
    assert isinstance(err, ApprovalRequired) and err.approval_id == "ap-1"


async def test_stream_errors_like_call_tool(make: Any) -> None:  # noqa: F811
    # An upstream's -32003 without the proxy's header is an RpcError, not a denial (SR-32).
    forged = {
        "jsonrpc": "2.0",
        "id": 1,
        "error": {"code": -32003, "message": "no", "data": {"reason": "x", "decision_id": "f"}},
    }
    client, _ = make(lambda r: httpx.Response(200, text=event(forged), headers=SSE))
    _, err = await collect_until_error(client.call_tool_stream("TOK", "github", "read_file"))
    assert isinstance(err, RpcError) and err.code == -32003

    # A 401 at the start (bad token) is Unauthorized.
    unauth = {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "bad token"}}
    client, _ = make(lambda r: httpx.Response(401, json=unauth))
    _, err = await collect_until_error(client.call_tool_stream("TOK", "github", "read_file"))
    assert isinstance(err, Unauthorized)


async def test_stream_refuses_an_oversized_event(make: Any) -> None:  # noqa: F811
    big = event(progress(1)) + event(result("x" * 500))
    client, _ = make(lambda r: httpx.Response(200, text=big, headers=SSE))
    seen, err = await collect_until_error(
        client.call_tool_stream("TOK", "github", "read_file", max_event_bytes=300)
    )
    assert [e.method for e in seen] == ["notifications/progress"]
    assert isinstance(err, AttenuoError) and "over 300 bytes" in str(err)

    client, _ = make(lambda r: httpx.Response(200, json=result("y" * 500)))
    _, err = await collect_until_error(
        client.call_tool_stream("TOK", "github", "read_file", max_event_bytes=300)
    )
    assert "over 300 bytes" in str(err)

    with pytest.raises(ValueError):
        client.call_tool_stream("TOK", "github", "read_file", max_event_bytes=0)


async def test_stream_that_ends_without_the_response(make: Any) -> None:  # noqa: F811
    # Includes a final event without its blank line, which is dropped.
    body = event(progress(1)) + "data: " + json.dumps(result("cut short"))
    client, _ = make(lambda r: httpx.Response(200, text=body, headers=SSE))
    seen, err = await collect_until_error(client.call_tool_stream("TOK", "github", "read_file"))
    assert len(seen) == 1
    assert isinstance(err, AttenuoError) and "ended before" in str(err)


async def test_stream_passes_other_messages_and_stops_at_the_response(
    make: Any,  # noqa: F811
) -> None:
    request = {"jsonrpc": "2.0", "id": "srv-1", "method": "sampling/createMessage", "params": {}}
    other = result("for another request", request_id=99)
    body = event(request) + event(other) + event(result("mine")) + event(progress(9))
    client, _ = make(lambda r: httpx.Response(200, text=body, headers=SSE))
    events = await collect(client.call_tool_stream("TOK", "github", "read_file"))
    assert [e.message.get("id") for e in events] == ["srv-1", 99, 1]
    assert events[-1].result is not None and events[-1].result.text == "mine"


def test_missing_token_raises_at_the_call() -> None:
    with Client(BASE) as ob, pytest.raises(ValueError, match="no token"):
        ob.call_tool_stream(None, "github", "read_file")


def chunks(body: bytes, size: int) -> list[bytes]:
    return [body[i : i + size] for i in range(0, len(body), size)]


@pytest.mark.parametrize("kind", ["sync", "async"])
async def test_stream_yields_each_event_as_it_arrives(kind: str) -> None:
    body = (event(progress(1)) + event(progress(2)) + event(result("ok"))).encode()
    parts = chunks(body, 5)
    sent: list[int] = []  # how many chunks the server had sent when each event came out

    def sync_body() -> Iterator[bytes]:
        for i, c in enumerate(parts):
            sent.append(i)
            yield c

    async def async_body() -> AsyncIterator[bytes]:
        for i, c in enumerate(parts):
            sent.append(i)
            yield c

    def handler(r: httpx.Request) -> httpx.Response:
        content: Any = sync_body() if kind == "sync" else async_body()
        return httpx.Response(200, content=content, headers=SSE)

    seen_at: list[int] = []
    if kind == "sync":
        with Client(BASE, transport=httpx.MockTransport(handler)) as ob:
            for _ in ob.call_tool_stream("TOK", "github", "read_file"):
                seen_at.append(len(sent))
    else:
        async with AsyncClient(BASE, transport=httpx.MockTransport(handler)) as aob:
            async for _ in aob.call_tool_stream("TOK", "github", "read_file"):
                seen_at.append(len(sent))
    assert len(seen_at) == 3
    assert seen_at[0] < seen_at[1] < seen_at[2]  # not read to the end first


async def test_stream_with_dpop_retries_once_on_use_dpop_nonce(make: Any) -> None:  # noqa: F811
    s, key = Signer(), DpopKey.generate()
    child = bound(s, key.thumbprint, ("planner", "coder"))
    server = NonceServer(
        lambda r: httpx.Response(200, text=event(progress(1)) + event(result("bound")), headers=SSE)
    )
    client, rec = make(server, dpop_key=key)
    events = await collect(client.call_tool_stream(child, "github", "read_file", {}))
    assert events[-1].result is not None and events[-1].result.text == "bound"
    assert server.seen == [None, "n-1"]
    first, retry = rec.requests
    assert retry.headers["authorization"] == f"DPoP {child}"
    claims = verify(retry.headers["dpop"])[1]
    assert claims["htm"] == "POST" and claims["htu"] == f"{BASE}/mcp/github"
    assert retry.content == first.content
    assert isinstance(rec, Recorder)


# --- the total deadline (SR-82 part 2) -------------------------------------------------------


class KeepAlives(httpx.SyncByteStream, httpx.AsyncByteStream):
    """A body that sends `tail` and then a keep-alive comment every 20 ms, forever; `closed`
    records that the client closed the response."""

    def __init__(self, closed: list[bool], tail: bytes) -> None:
        self.closed, self.tail = closed, tail

    def __iter__(self) -> Iterator[bytes]:
        if self.tail:
            yield self.tail
        while True:
            yield b":\n\n"
            time.sleep(0.02)

    async def __aiter__(self) -> AsyncIterator[bytes]:
        if self.tail:
            yield self.tail
        while True:
            yield b":\n\n"
            await asyncio.sleep(0.02)

    def close(self) -> None:
        self.closed.append(True)

    async def aclose(self) -> None:
        self.closed.append(True)


def keep_alive_handler(closed: list[bool], tail: bytes = b"") -> Any:
    def handler(r: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=KeepAlives(closed, tail), headers=SSE)

    return handler


async def run_stream(kind: str, handler: Any, **kw: Any) -> tuple[list[StreamEvent], Any]:
    if kind == "sync":
        with Client(BASE, transport=httpx.MockTransport(handler)) as ob:
            return await collect_until_error(ob.call_tool_stream("TOK", "srv", "t", **kw))
    async with AsyncClient(BASE, transport=httpx.MockTransport(handler)) as aob:
        return await collect_until_error(aob.call_tool_stream("TOK", "srv", "t", **kw))


@pytest.mark.parametrize("kind", ["sync", "async"])
async def test_stream_of_keep_alives_ends_at_the_deadline_sr82(kind: str) -> None:
    closed: list[bool] = []
    handler = keep_alive_handler(closed, event(progress(1)).encode())
    start = time.monotonic()
    seen, err = await run_stream(kind, handler, deadline=0.2)
    elapsed = time.monotonic() - start
    assert isinstance(err, AttenuoError)
    # A timeout, distinguishable from an answer of the server (K-12).
    assert isinstance(err, TransportTimeout) and err.__cause__ is None
    assert "stream deadline of 0.2s elapsed" in str(err)
    assert [ev.method for ev in seen] == ["notifications/progress"]
    assert 0.2 <= elapsed < 0.8
    assert closed == [True]  # the response was closed


@pytest.mark.parametrize("kind", ["sync", "async"])
async def test_stream_done_before_the_deadline_is_unaffected_sr82(kind: str) -> None:
    body = event(progress(1)) + event(result("ok"))

    def handler(r: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=body, headers=SSE)

    if kind == "sync":
        with Client(BASE, transport=httpx.MockTransport(handler)) as ob:
            events = list(ob.call_tool_stream("TOK", "srv", "t", deadline=5))
    else:
        async with AsyncClient(BASE, transport=httpx.MockTransport(handler)) as aob:
            events = [ev async for ev in aob.call_tool_stream("TOK", "srv", "t", deadline=5)]
    assert len(events) == 2
    assert events[-1].result is not None and events[-1].result.text == "ok"


@pytest.mark.parametrize("deadline", [0, -1, 0.0, float("nan"), float("inf")])
async def test_stream_refuses_an_invalid_deadline_at_the_call_sr82(deadline: float) -> None:
    with Client(BASE) as ob, pytest.raises(ValueError, match="deadline"):
        ob.call_tool_stream("TOK", "srv", "t", deadline=deadline)
    async with AsyncClient(BASE) as aob:
        with pytest.raises(ValueError, match="deadline"):
            aob.call_tool_stream("TOK", "srv", "t", deadline=deadline)


async def test_stream_takes_only_its_own_id_as_the_answer(make: Any) -> None:  # noqa: F811
    # ``True == 1`` in Python: an answer under ``true`` is another request's, which the proxy
    # does not label as this call's result; so is one under ``"1"``. ``1.0`` is the same
    # number as the call's id, and the proxy labels it as the call's answer.
    foreign = [
        {**result("as a boolean"), "id": True},
        {**result("as a string"), "id": "1"},
        {**result("as null"), "id": None},
    ]
    body = "".join(event(m) for m in foreign) + event({**result("mine"), "id": 1.0})
    client, _ = make(lambda r: httpx.Response(200, text=body, headers=SSE))
    events = await collect(client.call_tool_stream("TOK", "github", "read_file"))
    assert [e.is_final for e in events] == [False, False, False, True]
    assert events[-1].result is not None and events[-1].result.text == "mine"
    # Without its own answer the stream has none, whatever the others say.
    body = "".join(event(m) for m in foreign)
    client, _ = make(lambda r: httpx.Response(200, text=body, headers=SSE))
    seen, err = await collect_until_error(client.call_tool_stream("TOK", "github", "read_file"))
    assert len(seen) == 3 and not any(e.is_final for e in seen)
    assert isinstance(err, AttenuoError) and "ended before" in str(err)


async def test_plain_answer_under_a_boolean_id_is_refused(make: Any) -> None:  # noqa: F811
    for wrong in (True, "1"):
        client, _ = make(lambda r, w=wrong: httpx.Response(200, json={**result("x"), "id": w}))
        _, err = await collect_until_error(client.call_tool_stream("TOK", "github", "read_file"))
        assert isinstance(err, AttenuoError) and "no JSON-RPC response" in str(err), err
    client, _ = make(lambda r: httpx.Response(200, json={**result("same number"), "id": 1.0}))
    events = await collect(client.call_tool_stream("TOK", "github", "read_file"))
    assert events[-1].result is not None and events[-1].result.text == "same number"


# An error that names no request. The proxy records it as text of the upstream before it relays
# it, or sends a ``label_error`` in its place (JSON) or nothing (an event).
_NO_ID: dict[str, Any] = {"jsonrpc": "2.0", "error": {"code": -32000, "message": "stray"}}
_NULL_ID = {**_NO_ID, "id": None}


@pytest.mark.parametrize("stray", [_NULL_ID, _NO_ID], ids=["null id", "no id"])
async def test_an_error_without_an_id_is_raised_as_the_upstreams(
    make: Any,  # noqa: F811
    stray: dict[str, Any],
) -> None:
    answers = {
        "json": httpx.Response(200, json=stray),
        "sse": httpx.Response(200, text=event(stray), headers=SSE),
        "sse with the result": httpx.Response(
            200, text=event(stray) + event(result("mine")), headers=SSE
        ),
    }
    for name, answer in answers.items():
        client, _ = make(lambda r, a=answer: a)
        with pytest.raises(RpcError, match="stray") as caught:
            await call(client, "call_tool", "TOK", "github", "read_file")
        assert caught.value.code == -32000, name


@pytest.mark.parametrize("stray", [_NULL_ID, _NO_ID], ids=["null id", "no id"])
async def test_an_error_without_an_id_does_not_end_a_stream(
    make: Any,  # noqa: F811
    stray: dict[str, Any],
) -> None:
    body = event(stray) + event(result("mine"))
    client, _ = make(lambda r: httpx.Response(200, text=body, headers=SSE))
    events = await collect(client.call_tool_stream("TOK", "github", "read_file"))
    assert [e.is_final for e in events] == [False, True]
    assert events[0].message["error"]["message"] == "stray"
    assert events[1].result is not None and events[1].result.text == "mine"


async def test_what_stands_in_for_a_withheld_error_without_an_id_is_an_error(
    make: Any,  # noqa: F811
) -> None:
    denial = {
        "jsonrpc": "2.0",
        "id": 1,
        "error": {
            "code": -32003,
            "message": "attenuo: denied: label_error",
            "data": {"reason": "label_error", "decision_id": CUT_ID},
        },
    }
    headers = {"x-attenuo-decision-id": CUT_ID}
    client, _ = make(lambda r: httpx.Response(200, json=denial, headers=headers))
    with pytest.raises(Denied) as caught:
        await call(client, "call_tool", "TOK", "github", "read_file")
    assert caught.value.reason == "label_error"
    client, _ = make(lambda r: httpx.Response(200, text="", headers=SSE))
    with pytest.raises(AttenuoError, match="no JSON-RPC response"):
        await call(client, "call_tool", "TOK", "github", "read_file")
