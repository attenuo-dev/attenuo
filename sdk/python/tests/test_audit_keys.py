"""``audit_keys()``: the document of the audit keys, and the JWKS of a server from before it."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx
import pytest

from attenuo import (
    ApiError,
    AsyncClient,
    AttenuoError,
    Client,
    TransportError,
    TransportTimeout,
    verify_export,
)

from .test_audit import JWKS, lines, make_export

DOCUMENT = "/.well-known/attenuo-audit-keys.json"
JWKS_PATH = "/.well-known/jwks.json"
FORMAT = "attenuo-audit-keys-v1"

Handler = Callable[[httpx.Request], httpx.Response]


def document(keys: list[Any], authorities: list[Any] | None = None) -> dict[str, Any]:
    return {"format": FORMAT, "keys": keys, "authorities": authorities or []}


class Server:
    """Answers each path as given (404 for the rest) and keeps the paths asked."""

    def __init__(self, answers: dict[str, Handler]) -> None:
        self.answers = answers
        self.asked: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.asked.append(request.url.path)
        answer = self.answers.get(request.url.path)
        return httpx.Response(404) if answer is None else answer(request)


def says(status: int, **kwargs: Any) -> Handler:
    return lambda _: httpx.Response(status, **kwargs)


def raises(error: type[httpx.TransportError]) -> Handler:
    def answer(request: httpx.Request) -> httpx.Response:
        raise error("no answer", request=request)

    return answer


@pytest.fixture(params=["sync", "async"])
def mode(request: pytest.FixtureRequest) -> str:
    return str(request.param)


async def audit_keys(mode: str, server: Server, base: str = "http://ob.test") -> dict[str, Any]:
    transport = httpx.MockTransport(server)
    if mode == "sync":
        with Client(base, transport=transport) as ob:
            return ob.audit_keys()
    async with AsyncClient(base, transport=transport) as aob:
        return await aob.audit_keys()


async def test_the_document_is_returned_whole_and_verifies(mode: str) -> None:
    body = document(JWKS["keys"])
    server = Server({DOCUMENT: says(200, json=body)})
    keys = await audit_keys(mode, server)
    assert keys == body and server.asked == [DOCUMENT]
    assert verify_export(lines(make_export()), checkpoint_public_keys=keys).ok


async def test_authorities_verify_no_checkpoint(mode: str) -> None:
    server = Server({DOCUMENT: says(200, json=document([], JWKS["keys"]))})
    keys = await audit_keys(mode, server)
    report = verify_export(lines(make_export()), checkpoint_public_keys=keys)
    assert not report.ok and report.bad_checkpoints


async def test_a_server_from_before_the_document_gives_its_jwks(mode: str) -> None:
    server = Server({JWKS_PATH: says(200, json=JWKS)})
    assert await audit_keys(mode, server) == JWKS
    assert server.asked == [DOCUMENT, JWKS_PATH]


async def test_a_tenants_client_asks_below_the_tenants_path(mode: str) -> None:
    server = Server({"/t/acme" + JWKS_PATH: says(200, json=JWKS)})
    await audit_keys(mode, server, "http://ob.test/t/acme")
    assert server.asked == ["/t/acme" + DOCUMENT, "/t/acme" + JWKS_PATH]


@pytest.mark.parametrize(
    ("answer", "error"),
    [
        (says(503, json={"error": "not_leader", "code": "not_leader"}), ApiError),
        (says(500), ApiError),
        (says(401), ApiError),
        (says(200, content=b'{"format": "attenuo-audit'), AttenuoError),
        (says(200, content=b"<html></html>"), AttenuoError),
        (says(200, json=[]), AttenuoError),
        (says(200, json={"format": FORMAT}), AttenuoError),
        (says(200, json={"format": "attenuo-audit-keys-v2", "keys": []}), AttenuoError),
        (says(200, json=JWKS), AttenuoError),
        (says(302, headers={"location": "https://elsewhere.test" + DOCUMENT}), ApiError),
        (raises(httpx.ConnectError), TransportError),
        (raises(httpx.ReadTimeout), TransportTimeout),
    ],
)
async def test_anything_else_raises_and_the_jwks_is_not_asked(
    mode: str, answer: Handler, error: type[Exception]
) -> None:
    server = Server({DOCUMENT: answer, JWKS_PATH: says(200, json=JWKS)})
    with pytest.raises(error):
        await audit_keys(mode, server)
    assert server.asked == [DOCUMENT]


async def test_an_old_servers_jwks_must_be_one(mode: str) -> None:
    server = Server({JWKS_PATH: says(200, json={"error": "no"})})
    with pytest.raises(AttenuoError, match="no JWKS"):
        await audit_keys(mode, server)
