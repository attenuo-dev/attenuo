"""The proxy variables of the environment, which ``httpx`` reads: a request to a loopback host
never goes through a proxy, whatever they say, and a request to any other host goes where they
say. The server and the proxy are plain sockets that note the first line each connection sends."""

from __future__ import annotations

import asyncio
import contextlib
import socket
import threading
from collections.abc import Callable, Iterator

import httpx
import pytest

from attenuo import (
    AdminClient,
    AsyncAdminClient,
    AsyncClient,
    AttenuoError,
    Client,
    discover_resource,
    discover_resource_async,
)
from attenuo._http import is_loopback

NAMES = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"]
VARIABLES = [n for name in NAMES for n in (name, name.lower())]
#: Only a proxy can be asked for this host: no resolver knows it (RFC 6761).
REMOTE = "http://attenuo.invalid"


class Asked:
    """A listener on a loopback address and the first line of each connection it took."""

    def __init__(self, host: str) -> None:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self._sock = socket.create_server((host, 0), family=family)
        self.port = self._sock.getsockname()[1]
        self._lines: list[bytes] = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:  # closed
                return
            with conn, contextlib.suppress(OSError):
                self._lines.append(conn.recv(65536).split(b"\r\n", 1)[0])
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n"
                    b"content-length: 2\r\nconnection: close\r\n\r\n{}"
                )

    def take(self) -> list[bytes]:
        lines, self._lines = self._lines, []
        return lines

    def close(self) -> None:
        self._sock.close()


@pytest.fixture
def proxy(monkeypatch: pytest.MonkeyPatch) -> Iterator[Asked]:
    for name in VARIABLES:
        monkeypatch.delenv(name, raising=False)
    listener = Asked("127.0.0.1")
    yield listener
    listener.close()


def _client(url: str) -> None:
    with Client(url) as c:
        c.jwks()


def _admin(url: str) -> None:
    with AdminClient(url, "adm") as c:
        c.lease_status("L")


def _async_client(url: str) -> None:
    async def go() -> None:
        async with AsyncClient(url) as c:
            await c.jwks()

    asyncio.run(go())


def _async_admin(url: str) -> None:
    async def go() -> None:
        async with AsyncAdminClient(url, "adm") as c:
            await c.lease_status("L")

    asyncio.run(go())


def _discover(url: str) -> None:
    discover_resource(f"{url}/mcp/files", allow_http=True)


def _discover_async(url: str) -> None:
    asyncio.run(discover_resource_async(f"{url}/mcp/files", allow_http=True))


def _discover_elsewhere(url: str) -> None:
    """A request of a client to another server than its own."""
    with Client("http://10.0.0.1") as c:
        c.discover_resource(f"{url}/mcp/files", allow_http=True, allow_other_server=True)


def _discover_elsewhere_async(url: str) -> None:
    async def go() -> None:
        async with AsyncClient("http://10.0.0.1") as c:
            await c.discover_resource(f"{url}/mcp/files", allow_http=True, allow_other_server=True)

    asyncio.run(go())


SENDERS = [
    _client,
    _admin,
    _async_client,
    _async_admin,
    _discover,
    _discover_async,
    _discover_elsewhere,
    _discover_elsewhere_async,
]

#: Loopback hosts, and the address each stands for.
LOOPBACK = {
    "127.0.0.1": "127.0.0.1",
    "127.0.0.2": "127.0.0.2",
    "localhost": "127.0.0.1",
    "LOCALHOST": "127.0.0.1",
    "[::1]": "::1",
}
#: Other spellings of 127.0.0.1. Whether one of them connects is up to the system, and
#: ``discover_resource`` refuses them, so for these only the proxy is watched.
SPELLINGS = ["127.1", "0x7f.1", "127.0.0.1."]


def _send(sender: Callable[[str], None], url: str) -> None:
    # Who is asked counts here, not what is made of the answer, which is no lease and no TLS.
    with contextlib.suppress(AttenuoError, KeyError, OSError):
        sender(url)


@pytest.mark.parametrize("sender", SENDERS)
@pytest.mark.parametrize("host", LOOPBACK)
def test_a_loopback_server_is_never_reached_through_a_proxy(
    sender: Callable[[str], None], host: str, proxy: Asked, monkeypatch: pytest.MonkeyPatch
) -> None:
    try:
        server = Asked(LOOPBACK[host])
    except OSError:
        pytest.skip(f"this machine has no {LOOPBACK[host]}")
    for name in VARIABLES[:6]:
        with monkeypatch.context() as m:
            m.setenv(name, f"http://127.0.0.1:{proxy.port}")
            for scheme in ("http", "https"):
                _send(sender, f"{scheme}://{host}:{server.port}")
                assert proxy.take() == [], (name, scheme)
                assert len(server.take()) == 1, (name, scheme)
    server.close()


@pytest.mark.parametrize("sender", SENDERS)
@pytest.mark.parametrize("host", SPELLINGS)
def test_no_spelling_of_a_loopback_address_reaches_a_proxy(
    sender: Callable[[str], None], host: str, proxy: Asked, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ALL_PROXY", f"http://127.0.0.1:{proxy.port}")
    for scheme in ("http", "https"):
        # Port 9 (discard): nothing answers there.
        _send(sender, f"{scheme}://{host}:9")
        assert proxy.take() == [], scheme


def test_what_counts_as_a_loopback_host() -> None:
    for host in [
        *LOOPBACK,
        *SPELLINGS,
        "127.255.0.9",
        "[0:0:0:0:0:0:0:1]",
        "user:password@localhost",
    ]:
        assert is_loopback(httpx.URL(f"http://{host}:8080")), host
    for host in [
        *("attenuo.example", "10.0.0.1", "0.0.0.0", "128.1", "1.127", "[::]", "[2001:db8::1]"),
        # Names a resolver may send anywhere, and an IPv6 address of another kind.
        *("localhost.", "a.localhost", "127.0.0.1.test", "[::ffff:127.0.0.1]"),
    ]:
        assert not is_loopback(httpx.URL(f"http://{host}:8080")), host


@pytest.mark.parametrize("sender", SENDERS)
def test_another_host_is_reached_as_the_variables_say(
    sender: Callable[[str], None], proxy: Asked, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        with monkeypatch.context() as m:
            m.setenv(name, f"http://127.0.0.1:{proxy.port}")
            _send(sender, REMOTE)
            (line,) = proxy.take()
            assert line.startswith(b"GET http://attenuo.invalid/"), name
            m.setenv("NO_PROXY", "attenuo.invalid")
            _send(sender, REMOTE)
            assert proxy.take() == [], name
