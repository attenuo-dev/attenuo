"""``discover_resource``: the challenge, the RFC 9728 metadata, and everything from the network
treated as untrusted (ADR-0031, ADR-0032). HTTP is mocked with ``httpx.MockTransport``."""

from __future__ import annotations

import asyncio
import gzip
import inspect
import json
import time
from collections.abc import AsyncIterator, Callable, Iterator
from typing import Any

import httpx
import pytest

from attenuo import (
    AsyncClient,
    Challenge,
    Client,
    ResourceDiscoveryError,
    discover_resource,
    discover_resource_async,
    metadata_url,
    parse_challenges,
)

from .helpers import Signer, token_response

BASE = "https://attenuo.example"
ENDPOINT = f"{BASE}/mcp/github"
META = f"{BASE}/.well-known/oauth-protected-resource/mcp/github"
Handler = Callable[[httpx.Request], httpx.Response]


def challenge_401(*fields: str) -> httpx.Response:
    """A ``401`` of the endpoint with these ``WWW-Authenticate`` fields."""
    return httpx.Response(
        401,
        headers=[("www-authenticate", f) for f in fields],
        request=httpx.Request("POST", ENDPOINT),
    )


ATTENUO_401 = challenge_401(
    f'Bearer realm="attenuo", resource_metadata="{META}"',
    f'DPoP algs="EdDSA ES256", resource_metadata="{META}"',
)


class Recorder:
    def __init__(self, handler: Handler) -> None:
        self.handler = handler
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.handler(request)


def doc(resource: Any = ENDPOINT, **more: Any) -> httpx.Response:
    return httpx.Response(200, json={"resource": resource, **more})


@pytest.fixture(params=["sync", "async"])
def discover(request: pytest.FixtureRequest) -> Callable[..., Any]:
    """``discover(handler, endpoint, response, **kw)`` -> (result or error, recorder), through
    the sync or the async function with a client on a mock transport."""

    async def run(handler: Handler, *args: Any, **kw: Any) -> tuple[Any, Recorder]:
        rec = Recorder(handler)
        try:
            if request.param == "sync":
                with httpx.Client(transport=httpx.MockTransport(rec)) as c:
                    return discover_resource(*args, client=c, **kw), rec
            async with httpx.AsyncClient(transport=httpx.MockTransport(rec)) as ac:
                return await discover_resource_async(*args, client=ac, **kw), rec
        except ResourceDiscoveryError as e:
            return e, rec

    return run


# -- the challenge ------------------------------------------------------------------------------


def test_attenuos_two_challenges_are_read() -> None:
    got = parse_challenges(ATTENUO_401.headers.get_list("www-authenticate"))
    assert got == [
        Challenge("Bearer", {"realm": "attenuo", "resource_metadata": META}),
        Challenge("DPoP", {"algs": "EdDSA ES256", "resource_metadata": META}),
    ]


def test_several_challenges_in_one_field_quoted_strings_and_case() -> None:
    field = (
        'Basic realm="a, b", BEARER Realm=attenuo, Error="invalid_token", '
        'error_description="say \\"no\\", twice", RESOURCE_METADATA="https://h/m" , '
        "Negotiate dG9rZW4=, , dpop algs=ES256"
    )
    got = parse_challenges(field)
    assert [c.scheme for c in got] == ["Basic", "BEARER", "Negotiate", "dpop"]
    assert got[0].params == {"realm": "a, b"}
    assert got[1].params == {
        "realm": "attenuo",
        "error": "invalid_token",
        "error_description": 'say "no", twice',
        "resource_metadata": "https://h/m",
    }
    assert got[2].token68 == "dG9rZW4=" and got[2].params == {}
    assert got[3].params == {"algs": "ES256"}
    # A bare scheme, a token68, and a token68 that ends in "=" before another challenge.
    assert parse_challenges("Bearer realm") == [Challenge("Bearer", token68="realm")]
    assert parse_challenges("Bearer") == [Challenge("Bearer")]
    assert parse_challenges("Basic YQ==, Bearer realm=x") == [
        Challenge("Basic", token68="YQ=="),
        Challenge("Bearer", {"realm": "x"}),
    ]


@pytest.mark.parametrize(
    "field",
    [
        'Bearer realm="attenuo',  # unterminated
        'Bearer realm="a", realm="b"',  # a parameter twice
        'Bearer realm="a", =x',  # a parameter with no name
        'Bearer realm="a" resource_metadata="b"',  # no comma
        'Bearer realm="a\x01"',  # a control character
        '="x"',  # no scheme
        "Bearer realm=a b=c d",
    ],
)
def test_a_malformed_challenge_is_refused(field: str) -> None:
    with pytest.raises(ResourceDiscoveryError) as e:
        parse_challenges(field)
    assert e.value.reason == "malformed_challenge"


def test_an_oversized_challenge_is_refused() -> None:
    with pytest.raises(ResourceDiscoveryError) as e:
        parse_challenges([f'Bearer realm="{"x" * 9000}"'] * 2)
    assert e.value.reason == "malformed_challenge"


# -- the metadata URL ---------------------------------------------------------------------------


def test_the_url_comes_from_the_challenge_or_the_well_known_path() -> None:
    assert metadata_url(ENDPOINT, ATTENUO_401.headers.get_list("www-authenticate")) == META
    # A DPoP challenge alone names it too.
    assert metadata_url(ENDPOINT, f'DPoP algs="ES256", resource_metadata="{META}"') == META
    # None named, no header, or only another scheme names one: the RFC 9728 well-known URL.
    for header in [None, 'Bearer realm="attenuo"', f'Basic resource_metadata="{BASE}/x"']:
        assert metadata_url(ENDPOINT, header) == META
    assert metadata_url(BASE) == f"{BASE}/.well-known/oauth-protected-resource"
    assert metadata_url(f"{BASE}/") == f"{BASE}/.well-known/oauth-protected-resource"


@pytest.mark.parametrize(
    ("header", "reason"),
    [
        (
            f'Bearer resource_metadata="{META}", DPoP resource_metadata="{BASE}/other"',
            "conflicting_metadata",
        ),
        ('Bearer resource_metadata="https://evil.example/m"', "cross_origin_metadata"),
        ('Bearer resource_metadata="https://attenuo.example:8443/m"', "cross_origin_metadata"),
        ('Bearer resource_metadata="http://attenuo.example/m"', "insecure_metadata_url"),
        ('Bearer resource_metadata="https://user@attenuo.example/m"', "invalid_metadata_url"),
        ('Bearer resource_metadata="/relative"', "invalid_metadata_url"),
        ('Bearer resource_metadata="javascript:alert(1)"', "invalid_metadata_url"),
        ('Bearer resource_metadata="https://attenuo.example/m#x"', "invalid_metadata_url"),
        ('Bearer resource_metadata="https://attenuo.example/é"', "invalid_metadata_url"),
    ],
)
def test_a_metadata_url_that_is_not_safe_is_refused(header: str, reason: str) -> None:
    with pytest.raises(ResourceDiscoveryError) as e:
        metadata_url(ENDPOINT, header)
    assert e.value.reason == reason


def test_the_opt_outs_lift_only_what_they_name() -> None:
    other = 'Bearer resource_metadata="https://meta.example/m"'
    assert metadata_url(ENDPOINT, other, allow_other_origin=True) == "https://meta.example/m"
    plain = "http://attenuo.internal:8080"
    with pytest.raises(ResourceDiscoveryError) as e:
        metadata_url(f"{plain}/mcp/github")
    assert e.value.reason == "insecure_metadata_url"
    got = metadata_url(f"{plain}/mcp/github", allow_http=True)
    assert got == f"{plain}/.well-known/oauth-protected-resource/mcp/github"
    # allow_http does not allow another origin.
    with pytest.raises(ResourceDiscoveryError) as e:
        metadata_url(
            f"{plain}/mcp/github", 'Bearer resource_metadata="http://x.internal/m"', allow_http=True
        )
    assert e.value.reason == "cross_origin_metadata"


@pytest.mark.parametrize("host", ["127.0.0.1:8080", "[::1]:8080", "localhost:8080"])
def test_http_on_loopback_is_accepted(host: str) -> None:
    endpoint = f"http://{host}/mcp/github"
    assert metadata_url(endpoint) == (
        f"http://{host}/.well-known/oauth-protected-resource/mcp/github"
    )


def test_http_to_loopback_is_only_for_the_endpoints_own_loopback_origin() -> None:
    # A remote endpoint may not send the client to a local service, even across origins.
    for local in ("http://localhost:8080/admin", "http://127.0.0.1/x", "http://[::1]:9/x"):
        header = f'Bearer resource_metadata="{local}"'
        with pytest.raises(ResourceDiscoveryError) as e:
            metadata_url(ENDPOINT, header, allow_other_origin=True)
        assert e.value.reason == "insecure_metadata_url", local
        assert metadata_url(ENDPOINT, header, allow_other_origin=True, allow_http=True) == local
    # Another loopback port is another origin, and not the endpoint's own.
    header = 'Bearer resource_metadata="http://127.0.0.1:9090/m"'
    with pytest.raises(ResourceDiscoveryError) as e:
        metadata_url("http://127.0.0.1:8080/mcp/github", header, allow_other_origin=True)
    assert e.value.reason == "insecure_metadata_url"
    # The endpoint's own loopback origin is fine.
    own = 'Bearer resource_metadata="http://127.0.0.1:8080/m"'
    assert metadata_url("http://127.0.0.1:8080/mcp/github", own) == "http://127.0.0.1:8080/m"


@pytest.mark.parametrize(
    "host",
    [
        "127.1",
        "0x7f000001",
        "2130706433",
        "0177.0.0.1",
        "127.0.0.01",
        "[0:0:0:0:0:0:0:1]",
        "[::ffff:127.0.0.1]",
        "[::ffff:7f00:1%25eth0]",
        "[fe80::1%25eth0]",
        "%61ttenuo.example",
        "256.0.0.1",
    ],
)
def test_a_host_written_another_way_is_refused(host: str) -> None:
    with pytest.raises(ResourceDiscoveryError) as e:
        metadata_url(f"http://{host}/mcp/github")
    assert e.value.reason == "invalid_endpoint"
    with pytest.raises(ResourceDiscoveryError) as e:
        metadata_url(
            ENDPOINT,
            f'Bearer resource_metadata="http://{host}/m"',
            allow_http=True,
            allow_other_origin=True,
        )
    assert e.value.reason == "invalid_metadata_url"


def test_an_ipv6_host_with_an_ipv4_part_is_refused_on_every_python() -> None:
    # Python 3.13 writes ::ffff:7f00:1 as ::ffff:127.0.0.1; older ones do not. Refused by
    # its own rule, so every version answers the same.
    with pytest.raises(ResourceDiscoveryError) as e:
        metadata_url("http://[::ffff:127.0.0.1]/mcp/github")
    assert e.value.reason == "invalid_endpoint"
    assert "IPv4 part or a zone id" in str(e.value)


def test_port_zero_is_not_the_default_port() -> None:
    header = 'Bearer resource_metadata="https://attenuo.example/m"'
    with pytest.raises(ResourceDiscoveryError) as e:
        metadata_url("https://attenuo.example:0/mcp/github", header)
    assert e.value.reason == "cross_origin_metadata"
    assert metadata_url("https://attenuo.example:443/mcp/github", header) == (
        "https://attenuo.example/m"
    )


@pytest.mark.parametrize(
    "endpoint",
    [
        "attenuo.example/mcp/github",
        "ftp://attenuo.example/mcp/github",
        f"{ENDPOINT}?x=1",
        f"{ENDPOINT}#frag",
        "https://user:pw@attenuo.example/mcp/github",
        "https://attenuo.example:99999/mcp/github",
        "https://attenuo.example/mcp/git hub",
        "",
    ],
)
def test_an_endpoint_that_is_not_a_url_is_refused(endpoint: str) -> None:
    with pytest.raises(ResourceDiscoveryError) as e:
        metadata_url(endpoint)
    assert e.value.reason == "invalid_endpoint"


# -- the document -------------------------------------------------------------------------------


async def test_the_resource_of_attenuos_document_is_returned(discover: Any) -> None:
    got, rec = await discover(lambda r: doc(authorization_servers=[BASE]), ENDPOINT, ATTENUO_401)
    assert got == ENDPOINT
    (req,) = rec.requests
    assert str(req.url) == META
    assert req.method == "GET"
    assert req.headers["accept"] == "application/json"
    assert "authorization" not in req.headers
    # Without a response, from the well-known URL; and from header values.
    got, rec = await discover(lambda r: doc(), ENDPOINT)
    assert got == ENDPOINT and str(rec.requests[0].url) == META
    got, _ = await discover(
        lambda r: doc(), ENDPOINT, www_authenticate=f'Bearer resource_metadata="{META}"'
    )
    assert got == ENDPOINT


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (lambda r: doc("https://evil.example/mcp/github"), "metadata_resource_mismatch"),
        (lambda r: doc(f"{BASE}/mcp/files"), "metadata_resource_mismatch"),
        (lambda r: doc(f"{ENDPOINT}/"), "metadata_resource_mismatch"),
        (lambda r: doc(ENDPOINT.upper()), "metadata_resource_mismatch"),
        (lambda r: doc(5), "metadata_invalid"),
        (lambda r: doc(None), "metadata_invalid"),
        (lambda r: httpx.Response(200, json=[ENDPOINT]), "metadata_invalid"),
        (
            lambda r: httpx.Response(
                200,
                content=f'{{"resource":"https://evil.example/x","resource":"{ENDPOINT}"}}',
                headers={"content-type": "application/json"},
            ),
            "metadata_invalid",
        ),
        (lambda r: httpx.Response(200, text="<html>hello</html>"), "metadata_not_json"),
        (lambda r: httpx.Response(200, content=b"\xff\xfe{}"), "metadata_not_json"),
        (lambda r: httpx.Response(200, content=b"[" * 60000), "metadata_not_json"),
        (
            lambda r: httpx.Response(200, json={"resource": ENDPOINT, "pad": "x" * (70 * 1024)}),
            "metadata_too_large",
        ),
        (
            lambda r: httpx.Response(302, headers={"location": "https://evil.example/doc"}),
            "metadata_redirect",
        ),
        (lambda r: httpx.Response(404), "metadata_status"),
        (lambda r: httpx.Response(202, json={"resource": ENDPOINT}), "metadata_status"),
        (lambda r: httpx.Response(204), "metadata_status"),
        (lambda r: httpx.Response(500, json={"resource": ENDPOINT}), "metadata_status"),
    ],
)
async def test_a_document_that_is_not_for_the_endpoint_is_not_used(
    discover: Any, answer: Handler, reason: str
) -> None:
    got, rec = await discover(answer, ENDPOINT, ATTENUO_401)
    assert isinstance(got, ResourceDiscoveryError), got
    assert got.reason == reason
    assert len(rec.requests) == 1, "nothing is followed or retried"
    # The message never quotes the document body.
    assert "pad" not in str(got) and "<html>" not in str(got)


async def test_a_challenge_to_another_origin_is_refused_before_any_request(
    discover: Any,
) -> None:
    evil = challenge_401('Bearer resource_metadata="https://evil.example/m"')
    got, rec = await discover(lambda r: doc(), ENDPOINT, evil)
    assert isinstance(got, ResourceDiscoveryError) and got.reason == "cross_origin_metadata"
    assert rec.requests == []
    # Opted out: fetched, and the document must still name the endpoint.
    got, rec = await discover(lambda r: doc(), ENDPOINT, evil, allow_other_origin=True)
    assert got == ENDPOINT and str(rec.requests[0].url) == "https://evil.example/m"
    got, _ = await discover(
        lambda r: doc("https://evil.example/mcp/github"), ENDPOINT, evil, allow_other_origin=True
    )
    assert isinstance(got, ResourceDiscoveryError)
    assert got.reason == "metadata_resource_mismatch"


async def test_transport_failures_and_timeouts(discover: Any) -> None:
    def refuse(r: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=r)

    def slow(r: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=r)

    for handler in (refuse, slow):
        got, _ = await discover(handler, ENDPOINT, ATTENUO_401)
        assert isinstance(got, ResourceDiscoveryError)
        assert got.reason == "metadata_unreachable"


async def test_a_smaller_limit_and_a_timeout_are_passed_on(discover: Any) -> None:
    seen: list[Any] = []

    def answer(r: httpx.Request) -> httpx.Response:
        seen.append(r.extensions.get("timeout"))
        return doc()

    got, _ = await discover(answer, ENDPOINT, timeout=2.5)
    assert got == ENDPOINT
    assert seen[0]["read"] == 2.5
    got, _ = await discover(lambda r: doc(), ENDPOINT, max_bytes=10)
    assert isinstance(got, ResourceDiscoveryError) and got.reason == "metadata_too_large"
    for bad in ({"timeout": 0}, {"timeout": 301}, {"max_bytes": 0}):
        with pytest.raises(ValueError):
            discover_resource(ENDPOINT, **bad)  # type: ignore[arg-type]


class Body(httpx.SyncByteStream, httpx.AsyncByteStream):
    """A response body that is streamed (not read when the response is built), sync or
    async: ``chunks`` in turn, ``pause`` seconds before each, and a count of those read."""

    def __init__(self, chunks: list[bytes], pause: float = 0.0, fail: Exception | None = None):
        self.chunks = chunks
        self.pause = pause
        self.fail = fail
        self.read = 0
        self.closed = False

    def close(self) -> None:
        self.closed = True

    async def aclose(self) -> None:
        self.closed = True

    def __iter__(self) -> Iterator[bytes]:
        for c in self.chunks:
            if self.pause:
                time.sleep(self.pause)
            self.read += 1
            yield c
        if self.fail is not None:
            raise self.fail

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for c in self.chunks:
            if self.pause:
                await asyncio.sleep(self.pause)
            self.read += 1
            yield c
        if self.fail is not None:
            raise self.fail


def streamed(body: Body, headers: dict[str, str] | None = None) -> Handler:
    return lambda r: httpx.Response(200, headers=headers or {}, stream=body)


# 4 MiB at most, so a regression fails here instead of running out of memory.
def long_body() -> Body:
    head = b'{"resource":"' + ENDPOINT.encode() + b'","pad":"'
    return Body([head] + [b"x" * 4096] * 1024)


async def test_a_streamed_body_without_a_length_is_cut_at_the_limit(discover: Any) -> None:
    body = long_body()
    got, _ = await discover(streamed(body), ENDPOINT, max_bytes=16 * 1024)
    assert isinstance(got, ResourceDiscoveryError) and got.reason == "metadata_too_large"
    assert body.read < 10, "the body was read past the limit"


async def test_a_large_content_length_is_refused_before_the_body_is_read(discover: Any) -> None:
    body = Body([b"{}"])
    got, _ = await discover(streamed(body, {"content-length": "70000"}), ENDPOINT)
    assert isinstance(got, ResourceDiscoveryError) and got.reason == "metadata_too_large"
    assert body.read == 0, "the length was not checked before the body was read"


async def test_a_compressed_body_is_refused_and_none_is_asked_for(discover: Any) -> None:
    # 16 MiB of a JSON string, 16 KiB on the wire: the limit is on what arrives.
    bomb = gzip.compress(b'{"resource":"' + ENDPOINT.encode() + b'","pad":"' + b"x" * (16 << 20))
    assert len(bomb) < 64 * 1024
    for encoding in ("gzip", "GZIP", "br", "deflate, gzip"):
        body = Body([bomb])
        got, rec = await discover(streamed(body, {"content-encoding": encoding}), ENDPOINT)
        assert isinstance(got, ResourceDiscoveryError), encoding
        assert got.reason == "metadata_encoded", encoding
        assert body.read == 0
        assert rec.requests[0].headers["accept-encoding"] == "identity"
    # Garbage that says it is gzip is the same refusal, not a decoding error.
    got, _ = await discover(streamed(Body([b"not gzip"]), {"content-encoding": "gzip"}), ENDPOINT)
    assert isinstance(got, ResourceDiscoveryError) and got.reason == "metadata_encoded"
    # "identity" is no encoding.
    plain = json.dumps({"resource": ENDPOINT}).encode()
    got, _ = await discover(streamed(Body([plain]), {"content-encoding": "identity"}), ENDPOINT)
    assert got == ENDPOINT


async def test_a_broken_body_is_unreachable(discover: Any) -> None:
    body = Body([b'{"resource":'], fail=httpx.RemoteProtocolError("peer closed"))
    got, _ = await discover(streamed(body), ENDPOINT)
    assert isinstance(got, ResourceDiscoveryError) and got.reason == "metadata_unreachable"


async def test_the_timeout_is_for_the_whole_request(discover: Any) -> None:
    # One byte every 50 ms for 10 s: each read is quick, the whole is not.
    body = Body([b" "] * 200, pause=0.05)
    started = time.monotonic()
    got, _ = await discover(streamed(body), ENDPOINT, timeout=0.3)
    assert isinstance(got, ResourceDiscoveryError) and got.reason == "metadata_unreachable"
    assert time.monotonic() - started < 2
    assert body.read < 100


def test_a_slow_answer_is_cut_at_the_timeout_sync() -> None:
    def slow(r: httpx.Request) -> httpx.Response:
        time.sleep(1.5)
        return doc()

    started = time.monotonic()
    with (
        httpx.Client(transport=httpx.MockTransport(slow)) as c,
        pytest.raises(ResourceDiscoveryError) as e,
    ):
        discover_resource(ENDPOINT, client=c, timeout=0.2)
    assert e.value.reason == "metadata_unreachable"
    assert time.monotonic() - started < 1


async def test_a_slow_answer_is_cut_at_the_timeout_async() -> None:
    async def slow(r: httpx.Request) -> httpx.Response:
        await asyncio.sleep(1.5)
        return doc()

    started = time.monotonic()
    async with httpx.AsyncClient(transport=httpx.MockTransport(slow)) as c:
        with pytest.raises(ResourceDiscoveryError) as e:
            await discover_resource_async(ENDPOINT, client=c, timeout=0.2)
    assert e.value.reason == "metadata_unreachable"
    assert time.monotonic() - started < 1


SECRET_HEADERS = {"x-api-key": "k-" + "3" * 20, "user-agent": "caller-agent"}
SENT = {"host", "accept", "accept-encoding"}


@pytest.mark.parametrize("cross", [False, True], ids=["same-origin", "cross-origin"])
async def test_no_header_cookie_or_param_of_the_callers_client_is_sent(cross: bool) -> None:
    endpoint = "https://third.example/mcp/x" if cross else ENDPOINT
    other = 'Bearer resource_metadata="https://meta.example/m"'
    kw: dict[str, Any] = {"allow_other_origin": True} if cross else {}
    answer = lambda r: httpx.Response(  # noqa: E731
        200, json={"resource": endpoint}, headers={"set-cookie": "planted=1; Path=/"}
    )
    common: dict[str, Any] = {
        "headers": SECRET_HEADERS,
        "cookies": {"sid": "c-" + "4" * 20},
        "params": {"p": "v"},
        "auth": ("u", "p"),
    }
    for mode in ("sync", "async"):
        rec = Recorder(answer)
        header = challenge_401(other) if cross else None
        if mode == "sync":
            with httpx.Client(transport=httpx.MockTransport(rec), **common) as c:
                assert discover_resource(endpoint, header, client=c, **kw) == endpoint
                jar = dict(c.cookies)
        else:
            async with httpx.AsyncClient(transport=httpx.MockTransport(rec), **common) as ac:
                got = await discover_resource_async(endpoint, header, client=ac, **kw)
                assert got == endpoint
                jar = dict(ac.cookies)
        (req,) = rec.requests
        assert set(req.headers.keys()) == SENT, mode
        assert req.headers["accept-encoding"] == "identity"
        assert req.url.query == b"", mode
        assert jar == {"sid": "c-" + "4" * 20}, "the answer's cookie reached the jar"


@pytest.mark.parametrize("cross", [False, True], ids=["same-origin", "cross-origin"])
async def test_the_client_methods_send_none_of_the_clients_headers(make: Any, cross: bool) -> None:
    endpoint = "https://third.example/mcp/x" if cross else ENDPOINT
    rec = Recorder(lambda r: httpx.Response(200, json={"resource": endpoint}))
    cls = make.cls
    client = cls(BASE, transport=httpx.MockTransport(rec), headers=SECRET_HEADERS)
    kw = {"allow_other_server": True} if cross else {}
    assert await call(client, "discover_resource", endpoint, **kw) == endpoint
    (req,) = rec.requests
    assert set(req.headers.keys()) == SENT


async def test_the_client_methods_refuse_another_server_by_default(make: Any) -> None:
    client, rec = make(lambda r: doc("https://third.example/mcp/x"))
    for endpoint in (
        "https://third.example/mcp/x",
        "http://attenuo.example/mcp/github",
        "https://attenuo.example:8443/mcp/github",
    ):
        with pytest.raises(ResourceDiscoveryError) as e:
            await call(client, "discover_resource", endpoint)
        assert e.value.reason == "cross_origin_endpoint"
    assert rec.requests == []
    # Its own origin, written with the default port, is its own.
    client, _ = make(lambda r: doc("https://attenuo.example:443/mcp/github"))
    got = await call(client, "discover_resource", "https://attenuo.example:443/mcp/github")
    assert got == "https://attenuo.example:443/mcp/github"


async def test_the_response_is_closed_whatever_the_answer(discover: Any) -> None:
    good = json.dumps({"resource": ENDPOINT}).encode()
    for headers, chunks, ok in [
        (None, [good], True),
        (None, [good, b"x" * 70000], False),  # too large
        ({"content-encoding": "gzip"}, [good], False),
        ({"content-length": "70000"}, [good], False),
    ]:
        body = Body(chunks)
        got, _ = await discover(streamed(body, headers), ENDPOINT)
        assert (got == ENDPOINT) is ok, got
        assert body.closed, (headers, ok)
    body = Body([good])
    got, _ = await discover(lambda r: httpx.Response(202, stream=body), ENDPOINT)
    assert isinstance(got, ResourceDiscoveryError) and got.reason == "metadata_status"
    assert body.closed


class OneAnswer(httpx.BaseTransport, httpx.AsyncBaseTransport):
    """A transport that answers every request with these raw headers and body."""

    def __init__(self, headers: list[tuple[bytes, bytes]], body: bytes) -> None:
        self.headers = headers
        self.body = body

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers=self.headers, stream=Body([self.body]))

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return self.handle_request(request)


def test_a_content_length_of_other_digits_is_not_read_as_a_number() -> None:
    good = json.dumps({"resource": ENDPOINT}).encode()
    # Superscript two and full-width digits are str.isdigit() but not a length.
    for length in ("\u00b2", "\uff17\uff10\uff10\uff10\uff10"):
        transport = OneAnswer([(b"content-length", length.encode())], good)
        with httpx.Client(transport=transport) as c:
            assert discover_resource(ENDPOINT, client=c) == ENDPOINT, length


def test_httpx_has_the_method_the_request_is_sent_through() -> None:
    assert "_transport_for_url" in vars(httpx.Client)
    assert "_transport_for_url" in vars(httpx.AsyncClient)


async def test_the_wrong_kind_of_client_or_a_closed_one_is_a_clear_error() -> None:
    with (
        httpx.Client() as sync_client,
        pytest.raises(TypeError, match=r"httpx\.AsyncClient, not Client"),
    ):
        await discover_resource_async(ENDPOINT, client=sync_client)  # type: ignore[arg-type]
    async with httpx.AsyncClient() as async_client:
        with pytest.raises(TypeError, match=r"httpx\.Client, not AsyncClient"):
            discover_resource(ENDPOINT, client=async_client)  # type: ignore[arg-type]
    closed = httpx.Client()
    closed.close()
    with pytest.raises(RuntimeError, match="client is closed"):
        discover_resource(ENDPOINT, client=closed)
    aclosed = httpx.AsyncClient()
    await aclosed.aclose()
    with pytest.raises(RuntimeError, match="client is closed"):
        await discover_resource_async(ENDPOINT, client=aclosed)


def test_response_and_header_values_are_not_both_given() -> None:
    with pytest.raises(TypeError):
        discover_resource(ENDPOINT, ATTENUO_401, www_authenticate="Bearer")


# -- Client.discover_resource ---------------------------------------------------------------------


@pytest.fixture(params=["sync", "async"])
def make(request: pytest.FixtureRequest) -> Callable[[Handler], tuple[Any, Recorder]]:
    cls = Client if request.param == "sync" else AsyncClient

    def build(handler: Handler) -> tuple[Any, Recorder]:
        rec = Recorder(handler)
        return cls(BASE, transport=httpx.MockTransport(rec)), rec

    build.cls = cls  # type: ignore[attr-defined]
    return build


async def call(client: Any, name: str, *args: Any, **kwargs: Any) -> Any:
    result = getattr(client, name)(*args, **kwargs)
    return await result if inspect.isawaitable(result) else result


async def test_the_client_finds_the_resource_and_the_caller_exchanges_with_it(make: Any) -> None:
    s = Signer()
    child = s.mint(("planner", "coder"))

    def answer(r: httpx.Request) -> httpx.Response:
        if r.url.path.startswith("/.well-known/"):
            return doc()
        return httpx.Response(200, json=token_response(child, "lease-1"))

    client, rec = make(answer)
    resource = await call(client, "discover_resource", "github")
    assert resource == ENDPOINT
    assert str(rec.requests[-1].url) == META
    # Nothing was exchanged by the lookup.
    assert [r.url.path for r in rec.requests] == [
        "/.well-known/oauth-protected-resource/mcp/github"
    ]
    await call(client, "exchange", s.mint(("planner",)), "coder", ["github:*"], resource=resource)
    assert json.loads(rec.requests[-1].content)["resource"] == [ENDPOINT]
    # An endpoint URL, and the 401 it answered.
    assert await call(client, "discover_resource", ENDPOINT, ATTENUO_401) == ENDPOINT


async def test_the_clients_refused_redirect_is_a_discovery_error(make: Any) -> None:
    client, _ = make(lambda r: httpx.Response(307, headers={"location": "https://evil.example"}))
    with pytest.raises(ResourceDiscoveryError) as e:
        await call(client, "discover_resource", "github")
    assert e.value.reason == "metadata_redirect"


async def test_a_server_name_is_one_path_segment(make: Any) -> None:
    client, rec = make(lambda r: doc())
    with pytest.raises(ValueError):
        await call(client, "discover_resource", "..")
    assert rec.requests == []
