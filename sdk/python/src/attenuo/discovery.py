"""Find the RFC 8707 ``resource`` to ask for, from an MCP endpoint's challenge and its RFC 9728
metadata (ADR-0031, ADR-0032).

attenuo's ``401`` on ``/mcp/<server>`` names the endpoint's Protected Resource Metadata in a
``resource_metadata`` parameter of its ``WWW-Authenticate`` challenge (RFC 9728 §5.1). The
document's ``resource`` member is the exact value to pass as ``resource=`` to
:meth:`~attenuo.Client.exchange`, so that the new token is bound to that endpoint.

:func:`discover_resource` (and :func:`discover_resource_async`) read the challenge, fetch the
document and check it, and return that value. Everything they read from the network is treated
as untrusted:

- the challenge is parsed as RFC 9110 §11.6.1 says: several challenges in one field or in
  several fields, quoted strings with escapes, ``Bearer`` and ``DPoP`` schemes in any letter
  case. A malformed field, or two challenges that name different documents, is an error;
- the metadata URL must be on the same origin (scheme, host and port) as the endpoint, and
  ``https://`` or ``http://`` to the endpoint's own loopback origin, unless the caller allows
  otherwise;
- only ``Accept`` and ``Accept-Encoding: identity`` are sent, no redirect is followed, a
  compressed body is refused, the body is read up to a size limit, and the whole request has
  one deadline;
- the body must be a JSON object whose ``resource`` is the endpoint the caller named, byte for
  byte (RFC 9728 §3.3). Nothing else in it is used.

They are helpers the caller invokes. No client of the SDK calls them on its own, and nothing
here mints, exchanges or replaces a token.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from ._http import AsyncHttpClient, HttpClient
from .errors import AttenuoError

#: Most bytes read from a metadata document by default.
DEFAULT_MAX_METADATA_BYTES = 64 * 1024
#: Seconds the metadata request may take by default, its answer included.
DEFAULT_DISCOVERY_TIMEOUT = 10.0
#: Longest ``WWW-Authenticate`` value read, all fields together, in bytes.
MAX_CHALLENGE_BYTES = 16 * 1024
#: The well-known path of RFC 9728 §3.1.
WELL_KNOWN = "/.well-known/oauth-protected-resource"
#: Schemes whose challenges may name the metadata.
_SCHEMES = ("bearer", "dpop")
_TCHAR = frozenset("!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
_TOKEN68 = frozenset("-._~+/0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")


class ResourceDiscoveryError(AttenuoError):
    """The resource could not be found, or what the network said was not used.

    ``reason`` is a stable code: ``invalid_endpoint``, ``cross_origin_endpoint`` (from a
    client method only), ``malformed_challenge``,
    ``conflicting_metadata``, ``invalid_metadata_url``, ``insecure_metadata_url``,
    ``cross_origin_metadata``, ``metadata_unreachable``, ``metadata_redirect``,
    ``metadata_status``, ``metadata_encoded``, ``metadata_too_large``, ``metadata_not_json``,
    ``metadata_invalid`` or ``metadata_resource_mismatch``. The message never quotes the
    document, and quotes from a challenge or a ``resource`` only a short, escaped part.
    """

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(f"{reason}: {message}")
        self.reason = reason


@dataclass(frozen=True)
class Challenge:
    """One challenge of a ``WWW-Authenticate`` field: its ``scheme`` as sent, its parameters
    with names in lower case and values unquoted, or its ``token68``."""

    scheme: str
    params: dict[str, str] = field(default_factory=dict)
    token68: str | None = None


def _shown(value: str, limit: int = 120) -> str:
    """``value`` cut short and escaped, for a message."""
    cut = value[:limit]
    return repr(cut) + ("..." if len(value) > limit else "")


class _Parser:
    """RFC 9110 §11.6.1 ``#challenge``, on one field value."""

    def __init__(self, text: str) -> None:
        self.s = text
        self.i = 0

    def fail(self, why: str) -> ResourceDiscoveryError:
        return ResourceDiscoveryError(
            "malformed_challenge", f"WWW-Authenticate {why} at {self.i}: {_shown(self.s)}"
        )

    def ws(self) -> None:
        while self.i < len(self.s) and self.s[self.i] in " \t":
            self.i += 1

    def peek(self) -> str:
        return self.s[self.i] if self.i < len(self.s) else ""

    def token(self) -> str:
        start = self.i
        while self.i < len(self.s) and self.s[self.i] in _TCHAR:
            self.i += 1
        return self.s[start : self.i]

    def quoted(self) -> str:
        # At the opening quote.
        self.i += 1
        out: list[str] = []
        while self.i < len(self.s):
            c = self.s[self.i]
            if c == '"':
                self.i += 1
                return "".join(out)
            if c == "\\":
                self.i += 1
                if self.i >= len(self.s):
                    break
                c = self.s[self.i]
            if c != "\t" and (ord(c) < 0x20 or ord(c) == 0x7F):
                raise self.fail("has a control character in a quoted string")
            out.append(c)
            self.i += 1
        raise self.fail("has an unterminated quoted string")

    def is_param_ahead(self) -> bool:
        """Is a ``name = value`` parameter next (and not a new challenge's scheme)?"""
        j = self.i
        while j < len(self.s) and self.s[j] in _TCHAR:
            j += 1
        if j == self.i:
            return False
        while j < len(self.s) and self.s[j] in " \t":
            j += 1
        if j >= len(self.s) or self.s[j] != "=":
            return False
        # A value must follow: ``abc=`` or ``abc==`` before a comma or the end is a token68.
        j += 1
        while j < len(self.s) and self.s[j] in " \t":
            j += 1
        return j < len(self.s) and (self.s[j] == '"' or self.s[j] in _TCHAR)

    def comma(self) -> bool:
        """Skip one or more list separators; ``True`` when at least one was there."""
        seen = False
        while True:
            self.ws()
            if self.peek() != ",":
                return seen
            self.i += 1
            seen = True

    def challenges(self) -> list[Challenge]:
        out: list[Challenge] = []
        self.comma()
        while self.i < len(self.s):
            scheme = self.token()
            if not scheme:
                raise self.fail("has no auth-scheme")
            params: dict[str, str] = {}
            token68: str | None = None
            had_space = self.peek() in (" ", "\t")
            self.ws()
            if had_space and self.peek() not in ("", ","):
                if self.is_param_ahead():
                    while True:
                        name = self.token().lower()
                        self.ws()
                        if self.peek() != "=":
                            raise self.fail("has a parameter without '='")
                        self.i += 1
                        self.ws()
                        value = self.quoted() if self.peek() == '"' else self.token()
                        if name in params:
                            raise self.fail(f"repeats the parameter {name!r}")
                        params[name] = value
                        save = self.i
                        if not self.comma():
                            if self.i < len(self.s):
                                raise self.fail("has text after a parameter")
                            break
                        if not self.is_param_ahead():
                            # A new challenge, or the end.
                            self.i = save
                            self.comma()
                            break
                else:
                    start = self.i
                    while self.i < len(self.s) and self.s[self.i] in _TOKEN68:
                        self.i += 1
                    while self.i < len(self.s) and self.s[self.i] == "=":
                        self.i += 1
                    token68 = self.s[start : self.i]
                    if not token68:
                        raise self.fail("has neither a token68 nor a parameter")
                    if not self.comma() and self.i < len(self.s):
                        raise self.fail("has text after a token68")
            elif not self.comma() and self.i < len(self.s):
                raise self.fail("has text after an auth-scheme")
            out.append(Challenge(scheme, params, token68))
        return out


def parse_challenges(values: str | Iterable[str]) -> list[Challenge]:
    """The challenges in ``WWW-Authenticate`` field values (one string, or one per field), in
    order. Raises :class:`ResourceDiscoveryError` ``malformed_challenge`` for a value that is
    not RFC 9110 ``#challenge``, or when the fields hold more than
    :data:`MAX_CHALLENGE_BYTES` together."""
    fields = [values] if isinstance(values, str) else list(values)
    if sum(len(f) for f in fields) > MAX_CHALLENGE_BYTES:
        raise ResourceDiscoveryError(
            "malformed_challenge", f"WWW-Authenticate is longer than {MAX_CHALLENGE_BYTES} bytes"
        )
    out: list[Challenge] = []
    for f in fields:
        if not isinstance(f, str):
            raise TypeError("WWW-Authenticate values must be strings")
        out.extend(_Parser(f).challenges())
    return out


def _metadata_url_in(challenges: list[Challenge]) -> str | None:
    """The one ``resource_metadata`` named by the ``Bearer`` and ``DPoP`` challenges, or
    ``None`` when none names one."""
    urls = {
        c.params["resource_metadata"]
        for c in challenges
        if c.scheme.lower() in _SCHEMES and "resource_metadata" in c.params
    }
    if len(urls) > 1:
        raise ResourceDiscoveryError(
            "conflicting_metadata",
            f"the challenges name {len(urls)} different resource_metadata URLs",
        )
    return next(iter(urls), None)


@dataclass(frozen=True)
class _Origin:
    scheme: str
    host: str
    port: int


_HOST = re.compile(r"[a-z0-9._-]+")
_QUAD = re.compile(
    r"(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}"
)


def _host_problem(host: str) -> str | None:
    """Why ``host`` (lower case, without brackets) is not written the one plain way, or
    ``None``. A name is letters, digits, ``.``, ``-`` and ``_``; a host whose last label is a
    number must be a dotted quad (``127.1``, ``0x7f000001`` and ``2130706433`` are refused, as
    a browser would read them as other addresses); an IPv6 address must be in its compressed
    form (``::1``, not ``0:0:0:0:0:0:0:1``), with no ``.`` (an IPv4-mapped form) and no ``%``
    (a zone id), which Python versions and URL parsers read differently."""
    if ":" in host:
        if "." in host or "%" in host:
            return "is an IPv6 address with an IPv4 part or a zone id"
        try:
            canonical = ipaddress.IPv6Address(host).compressed
        except ValueError:
            return "is not an IPv6 address"
        return None if canonical == host else "is not an IPv6 address in its compressed form"
    if not _HOST.fullmatch(host):
        return "holds a character that is not a letter, a digit, '.', '-' or '_'"
    last = host.rstrip(".").rsplit(".", 1)[-1]
    if last.isdigit() or last.startswith("0x"):
        return None if _QUAD.fullmatch(host) else "is a number that is not a dotted quad"
    return None


def _split(url: str, what: str, reason: str) -> tuple[_Origin, str]:
    """``url``'s origin and path, refused with ``reason`` when it is not an absolute
    ``http(s)`` URL of visible ASCII with a plain host and no userinfo or fragment."""
    if not url or not all(0x21 <= ord(c) <= 0x7E for c in url):
        raise ResourceDiscoveryError(
            reason, f"{what} {_shown(url)} is empty or holds a space, a control or non-ASCII"
        )
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as e:
        raise ResourceDiscoveryError(reason, f"{what} {_shown(url)} is not a URL: {e}") from None
    scheme = parts.scheme.lower()
    if (
        scheme not in ("http", "https")
        or not parts.hostname
        or not url[len(scheme) :].startswith("://")
    ):
        raise ResourceDiscoveryError(reason, f"{what} {_shown(url)} is not an http(s) URL")
    if "@" in parts.netloc:
        raise ResourceDiscoveryError(reason, f"{what} {_shown(url)} holds userinfo")
    if "#" in url:
        raise ResourceDiscoveryError(reason, f"{what} {_shown(url)} has a fragment")
    host = parts.hostname.lower()
    problem = _host_problem(host)
    if problem is not None:
        raise ResourceDiscoveryError(reason, f"the host of {what} {_shown(url)} {problem}")
    default = 443 if scheme == "https" else 80
    return _Origin(scheme, host, default if port is None else port), parts.path


def _is_loopback(host: str) -> bool:
    """The loopback hosts, as written: ``localhost``, ``127.x.y.z`` and ``::1``."""
    return host in ("localhost", "::1") or (
        host.startswith("127.") and _QUAD.fullmatch(host) is not None
    )


def _origin(url: str) -> _Origin:
    return _split(url, "the URL", "invalid_endpoint")[0]


def metadata_url(
    endpoint: str,
    www_authenticate: str | Iterable[str] | None = None,
    *,
    allow_other_origin: bool = False,
    allow_http: bool = False,
) -> str:
    """The URL of ``endpoint``'s Protected Resource Metadata: the ``resource_metadata`` of its
    ``Bearer`` or ``DPoP`` challenge when ``www_authenticate`` names one, else the RFC 9728
    §3.1 well-known URL built from the endpoint
    (``https://host/.well-known/oauth-protected-resource/mcp/github``).

    The URL must be on the endpoint's origin; ``allow_other_origin=True`` lifts that, and then
    the endpoint's challenge may name any ``https://`` host, internal names included. It must
    be ``https://``, or ``http://`` to a loopback host on the endpoint's own origin;
    ``allow_http=True`` accepts any ``http://``. Raises :class:`ResourceDiscoveryError`
    otherwise.
    """
    origin, path = _split(endpoint, "the endpoint", "invalid_endpoint")
    if urlsplit(endpoint).query:
        raise ResourceDiscoveryError(
            "invalid_endpoint", f"the endpoint {_shown(endpoint)} has a query"
        )
    named = (
        _metadata_url_in(parse_challenges(www_authenticate))
        if www_authenticate is not None
        else None
    )
    if named is None:
        base = endpoint[: len(endpoint) - len(path)] if path else endpoint
        named = f"{base}{WELL_KNOWN}{path if path != '/' else ''}"
    meta, _ = _split(named, "the metadata URL", "invalid_metadata_url")
    if (
        meta.scheme != "https"
        and not allow_http
        and not (_is_loopback(meta.host) and meta == origin)
    ):
        raise ResourceDiscoveryError(
            "insecure_metadata_url",
            f"the metadata URL {_shown(named)} is not https://, and not http:// to the "
            "endpoint's own loopback origin",
        )
    if meta != origin and not allow_other_origin:
        raise ResourceDiscoveryError(
            "cross_origin_metadata",
            f"the metadata URL {_shown(named)} is not on the endpoint's origin",
        )
    return named


def _www_authenticate_of(
    response: httpx.Response | None, www_authenticate: str | Iterable[str] | None
) -> str | Iterable[str] | None:
    if response is not None and www_authenticate is not None:
        raise TypeError("pass response or www_authenticate, not both")
    if response is not None:
        return response.headers.get_list("www-authenticate")
    return www_authenticate


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate member {k!r}")
        out[k] = v
    return out


def _check_document(body: bytes, url: str, endpoint: str) -> str:
    try:
        doc = json.loads(body.decode("utf-8"), object_pairs_hook=_no_duplicates)
    except (UnicodeDecodeError, RecursionError):
        raise ResourceDiscoveryError(
            "metadata_not_json", f"{url} did not answer a JSON document"
        ) from None
    except ValueError as e:
        reason = "metadata_invalid" if "duplicate member" in str(e) else "metadata_not_json"
        raise ResourceDiscoveryError(
            reason, f"{url} did not answer a JSON document with each member once"
        ) from None
    if not isinstance(doc, dict):
        raise ResourceDiscoveryError("metadata_invalid", f"{url} answered JSON that is no object")
    resource = doc.get("resource")
    if not isinstance(resource, str):
        raise ResourceDiscoveryError("metadata_invalid", f"the document at {url} has no resource")
    if resource != endpoint:
        raise ResourceDiscoveryError(
            "metadata_resource_mismatch",
            f"the document at {url} names the resource {_shown(resource)}, not the endpoint "
            f"{_shown(endpoint)} (RFC 9728 §3.3)",
        )
    return resource


#: The only headers of the metadata request: no auth, cookie or header of a client is sent,
#: and the body must come as it is (a compressed body is refused, so the limit is on the bytes
#: that arrive).
_HEADERS = {"Accept": "application/json", "Accept-Encoding": "identity"}


def _check_limits(timeout: float, max_bytes: int) -> None:
    if not 0 < timeout <= 300:
        raise ValueError("timeout must be more than 0 and at most 300 seconds")
    if not 0 < max_bytes <= 16 * 1024 * 1024:
        raise ValueError("max_bytes must be more than 0 and at most 16 MiB")


def _request(url: str, timeout: float) -> httpx.Request:
    """The metadata request, built on its own: none of a client's headers, cookies, params or
    auth are in it."""
    return httpx.Request(
        "GET",
        url,
        headers=_HEADERS,
        extensions={
            "timeout": {"connect": timeout, "read": timeout, "write": timeout, "pool": timeout}
        },
    )


def _transport_of(client: httpx.Client | httpx.AsyncClient, url: httpx.URL) -> Any:
    """The transport ``client`` uses for ``url`` (its TLS settings, proxies and mounts). The
    request is sent on it directly, so the client's headers, cookies, params, auth and event
    hooks are not used, and a ``Set-Cookie`` of the answer does not reach its cookie jar."""
    pick = getattr(client, "_transport_for_url", None)
    if pick is None:
        # Sending on the transport hooks this httpx method; without it, fail closed.
        raise RuntimeError(
            "this httpx version has no Client._transport_for_url, so the metadata request "
            "cannot be sent without the client's headers and cookies"
        )
    return pick(url)


def _check_client(client: object, want: type[httpx.Client] | type[httpx.AsyncClient]) -> None:
    """``client`` is a ``want`` that is not closed: a clear error before anything is sent."""
    if client is None:
        return
    if not isinstance(client, want):
        other = "discover_resource" if want is httpx.AsyncClient else "discover_resource_async"
        raise TypeError(
            f"client must be an httpx.{want.__name__}, not {type(client).__name__}; use "
            f"{other} for the other kind"
        )
    if client.is_closed:
        raise RuntimeError("client is closed; pass an open one, or none")


def _check_head(resp: httpx.Response, url: str, max_bytes: int) -> None:
    if 300 <= resp.status_code < 400:
        raise ResourceDiscoveryError(
            "metadata_redirect", f"{url} answered {resp.status_code}; no redirect is followed"
        )
    if resp.status_code != 200:
        raise ResourceDiscoveryError("metadata_status", f"{url} answered {resp.status_code}")
    encoding = resp.headers.get("content-encoding", "identity").strip().lower()
    if encoding not in ("", "identity"):
        raise ResourceDiscoveryError(
            "metadata_encoded",
            f"{url} answered a body with Content-Encoding {_shown(encoding, 40)}; it was asked "
            "for none",
        )
    length = resp.headers.get("content-length")
    length = None if length is None else length.strip()
    if length is not None and length.isascii() and length.isdigit() and int(length) > max_bytes:
        raise _too_large(url, max_bytes)


def _too_large(url: str, max_bytes: int) -> ResourceDiscoveryError:
    return ResourceDiscoveryError(
        "metadata_too_large", f"the document at {url} is larger than {max_bytes} bytes"
    )


def _too_slow(url: str, timeout: float) -> ResourceDiscoveryError:
    return ResourceDiscoveryError(
        "metadata_unreachable", f"GET {url} took more than {timeout:g} seconds"
    )


def _unreachable(url: str, e: Exception) -> ResourceDiscoveryError:
    return ResourceDiscoveryError("metadata_unreachable", f"GET {url} failed: {type(e).__name__}")


def _raw(resp: httpx.Response) -> Iterator[bytes]:
    """The bytes of ``resp`` as they arrive, not decoded. An answer built in memory (a mock
    transport's) is already read."""
    if resp.is_stream_consumed:
        yield resp.content
    else:
        yield from resp.iter_raw()


async def _araw(resp: httpx.Response) -> AsyncIterator[bytes]:
    if resp.is_stream_consumed:
        yield resp.content
    else:
        async for chunk in resp.aiter_raw():
            yield chunk


def _fetch(client: httpx.Client, url: str, timeout: float, max_bytes: int) -> bytes:
    """GET ``url`` within ``timeout`` seconds in all, reading at most ``max_bytes``."""
    deadline = time.monotonic() + timeout
    request = _request(url, timeout)
    transport = _transport_of(client, request.url)
    try:
        resp = transport.handle_request(request)
    except httpx.HTTPError as e:
        raise _unreachable(url, e) from e
    try:
        _check_head(resp, url, max_bytes)
        body = bytearray()
        try:
            for chunk in _raw(resp):
                body.extend(chunk)
                if len(body) > max_bytes:
                    raise _too_large(url, max_bytes)
                if time.monotonic() > deadline:
                    raise _too_slow(url, timeout)
        except httpx.HTTPError as e:
            raise _unreachable(url, e) from e
        return bytes(body)
    finally:
        resp.close()


def _within(timeout: float, url: str, work: Callable[[], bytes]) -> bytes:
    """``work()`` within ``timeout`` seconds in all. It runs on a thread of its own, so a
    server that sends one byte at a time just under the read timeout cannot hold the caller
    longer; the thread stops at its next chunk or read timeout."""
    box: dict[str, Any] = {}

    def run() -> None:
        try:
            box["body"] = work()
        except BaseException as e:  # handed to the caller below
            box["error"] = e

    worker = threading.Thread(target=run, name="attenuo-discover-resource", daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        raise _too_slow(url, timeout)
    if "error" in box:
        raise box["error"]
    body: bytes = box["body"]
    return body


def discover_resource(
    endpoint: str,
    response: httpx.Response | None = None,
    *,
    www_authenticate: str | Iterable[str] | None = None,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_DISCOVERY_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_METADATA_BYTES,
    allow_other_origin: bool = False,
    allow_http: bool = False,
) -> str:
    """The ``resource`` to pass to :meth:`~attenuo.Client.exchange` for ``endpoint``, the MCP
    endpoint URL the client calls (``https://attenuo.example.com/mcp/github``).

    ``response`` is the ``401`` the endpoint answered, whose ``WWW-Authenticate`` fields name
    the metadata; ``www_authenticate`` gives the field values instead, for a client that uses
    another HTTP library. With neither, or when no ``Bearer`` or ``DPoP`` challenge names
    ``resource_metadata``, the RFC 9728 well-known URL of the endpoint is used. See
    :func:`metadata_url` for what the URL must be.

    The document is fetched on the transport of ``client`` (its TLS settings, proxies and
    mounts; default: a new client), with only ``Accept`` and ``Accept-Encoding:
    identity`` sent: none of the client's headers, cookies, params or auth, and its cookie jar
    is not changed. No redirect is followed, a compressed body is refused, at most
    ``max_bytes`` are read, and the whole request, answer included, takes at most ``timeout``
    seconds. Its ``resource`` must be ``endpoint`` byte for byte. Raises
    :class:`ResourceDiscoveryError` with a ``reason`` for each failure.
    """
    _check_limits(timeout, max_bytes)
    _check_client(client, httpx.Client)
    url = metadata_url(
        endpoint,
        _www_authenticate_of(response, www_authenticate),
        allow_other_origin=allow_other_origin,
        allow_http=allow_http,
    )
    own = client is None
    http = HttpClient() if client is None else client
    try:
        body = _within(timeout, url, lambda: _fetch(http, url, timeout, max_bytes))
    finally:
        if own:
            http.close()
    return _check_document(body, url, endpoint)


async def _fetch_async(
    client: httpx.AsyncClient, url: str, timeout: float, max_bytes: int
) -> bytes:
    request = _request(url, timeout)
    transport = _transport_of(client, request.url)
    try:
        resp = await transport.handle_async_request(request)
    except httpx.HTTPError as e:
        raise _unreachable(url, e) from e
    try:
        _check_head(resp, url, max_bytes)
        body = bytearray()
        try:
            async for chunk in _araw(resp):
                body.extend(chunk)
                if len(body) > max_bytes:
                    raise _too_large(url, max_bytes)
        except httpx.HTTPError as e:
            raise _unreachable(url, e) from e
        return bytes(body)
    finally:
        await resp.aclose()


async def discover_resource_async(
    endpoint: str,
    response: httpx.Response | None = None,
    *,
    www_authenticate: str | Iterable[str] | None = None,
    client: httpx.AsyncClient | None = None,
    timeout: float = DEFAULT_DISCOVERY_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_METADATA_BYTES,
    allow_other_origin: bool = False,
    allow_http: bool = False,
) -> str:
    """The ``asyncio`` :func:`discover_resource`, with an ``httpx.AsyncClient``. The whole
    request is cancelled at ``timeout``."""
    _check_limits(timeout, max_bytes)
    _check_client(client, httpx.AsyncClient)
    url = metadata_url(
        endpoint,
        _www_authenticate_of(response, www_authenticate),
        allow_other_origin=allow_other_origin,
        allow_http=allow_http,
    )
    own = client is None
    http = AsyncHttpClient() if client is None else client
    try:
        body = await asyncio.wait_for(_fetch_async(http, url, timeout, max_bytes), timeout)
    except asyncio.TimeoutError:
        raise _too_slow(url, timeout) from None
    finally:
        if own:
            await http.aclose()
    return _check_document(body, url, endpoint)
