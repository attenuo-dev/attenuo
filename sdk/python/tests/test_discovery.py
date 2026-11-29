"""``discover_resource``: the challenge, the RFC 9728 metadata, and everything from the network
treated as untrusted (ADR-0031, ADR-0032). HTTP is mocked with ``httpx.MockTransport``."""

from __future__ import annotations

import inspect
import json
from collections.abc import Callable, Iterator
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


def test_a_streamed_body_without_a_length_is_cut_at_the_limit() -> None:
    sent = 0

    def chunks() -> Iterator[bytes]:
        nonlocal sent
        yield b'{"resource":"' + ENDPOINT.encode() + b'","pad":"'
        while True:
            sent += 1
            yield b"x" * 4096

    with (
        httpx.Client(
            transport=httpx.MockTransport(lambda r: httpx.Response(200, content=chunks()))
        ) as c,
        pytest.raises(ResourceDiscoveryError) as e,
    ):
        discover_resource(ENDPOINT, client=c, max_bytes=16 * 1024)
    assert e.value.reason == "metadata_too_large"
    assert sent < 10, "the body was read past the limit"


def test_the_clients_auth_is_not_sent() -> None:
    rec = Recorder(lambda r: doc())
    with httpx.Client(transport=httpx.MockTransport(rec), auth=("u", "p")) as c:
        assert discover_resource(ENDPOINT, client=c) == ENDPOINT
    assert "authorization" not in rec.requests[0].headers


def test_response_and_header_values_are_not_both_given() -> None:
    with pytest.raises(TypeError):
        discover_resource(ENDPOINT, ATTENUO_401, www_authenticate="Bearer")


# -- Client.discover_resource ---------------------------------------------------------------------


@pytest.fixture(params=["sync", "async"])
def make(request: pytest.FixtureRequest) -> Callable[[Handler], tuple[Any, Recorder]]:
    def build(handler: Handler) -> tuple[Any, Recorder]:
        rec = Recorder(handler)
        cls = Client if request.param == "sync" else AsyncClient
        return cls(BASE, transport=httpx.MockTransport(rec)), rec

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
