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
- the metadata URL must be ``https://``, or ``http://`` to a loopback address, and on the same
  origin (scheme, host and port) as the endpoint, unless the caller allows otherwise;
- no redirect is followed, the body is read up to a size limit, and the request has a timeout;
- the body must be a JSON object whose ``resource`` is the endpoint the caller named, byte for
  byte (RFC 9728 §3.3). Nothing else in it is used.

They are helpers the caller invokes. No client of the SDK calls them on its own, and nothing
here mints, exchanges or replaces a token.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from .errors import ApiError, AttenuoError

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

    ``reason`` is a stable code: ``invalid_endpoint``, ``malformed_challenge``,
    ``conflicting_metadata``, ``invalid_metadata_url``, ``insecure_metadata_url``,
    ``cross_origin_metadata``, ``metadata_unreachable``, ``metadata_redirect``,
    ``metadata_status``, ``metadata_too_large``, ``metadata_not_json``, ``metadata_invalid``
    or ``metadata_resource_mismatch``. The message never quotes the document, and quotes from
    a challenge or a ``resource`` only a short, escaped part.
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


def _split(url: str, what: str, reason: str) -> tuple[_Origin, str]:
    """``url``'s origin and path, refused with ``reason`` when it is not an absolute
    ``http(s)`` URL of visible ASCII with a host and no userinfo or fragment."""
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
    if scheme not in ("http", "https") or not parts.hostname:
        raise ResourceDiscoveryError(reason, f"{what} {_shown(url)} is not an http(s) URL")
    if "@" in parts.netloc:
        raise ResourceDiscoveryError(reason, f"{what} {_shown(url)} holds userinfo")
    if "#" in url:
        raise ResourceDiscoveryError(reason, f"{what} {_shown(url)} has a fragment")
    default = 443 if scheme == "https" else 80
    return _Origin(scheme, parts.hostname.lower(), port or default), parts.path


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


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

    The URL must be ``https://``, or ``http://`` to a loopback host (``allow_http=True``
    accepts any ``http://``), and on the endpoint's origin (``allow_other_origin=True`` lifts
    that). Raises :class:`ResourceDiscoveryError` otherwise.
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
    if meta.scheme != "https" and not allow_http and not _is_loopback(meta.host):
        raise ResourceDiscoveryError(
            "insecure_metadata_url",
            f"the metadata URL {_shown(named)} is not https:// and not on a loopback address",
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


@contextmanager
def _translated(url: str) -> Iterator[None]:
    """A transport failure or the SDK's refused redirect as a :class:`ResourceDiscoveryError`."""
    try:
        yield
    except ApiError as e:
        if e.code == "redirect_not_followed":
            raise ResourceDiscoveryError(
                "metadata_redirect", f"{url} answered a redirect, which is not followed"
            ) from None
        raise
    except httpx.TransportError as e:
        raise ResourceDiscoveryError(
            "metadata_unreachable", f"GET {url} failed: {type(e).__name__}"
        ) from e


def _request_kwargs(timeout: float) -> dict[str, Any]:
    # No auth of the client's (``auth=None``): the metadata needs no token.
    return {
        "headers": {"Accept": "application/json"},
        "timeout": timeout,
        "follow_redirects": False,
        "auth": None,
    }


def _check_limits(timeout: float, max_bytes: int) -> None:
    if not 0 < timeout <= 300:
        raise ValueError("timeout must be more than 0 and at most 300 seconds")
    if not 0 < max_bytes <= 16 * 1024 * 1024:
        raise ValueError("max_bytes must be more than 0 and at most 16 MiB")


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

    The document is fetched with ``client`` (default: a new ``httpx.Client``), with no
    redirect followed, no auth of the client's, at most ``max_bytes`` read, within ``timeout``
    seconds. Its ``resource`` must be ``endpoint`` byte for byte. Raises
    :class:`ResourceDiscoveryError` with a ``reason`` for each failure.
    """
    _check_limits(timeout, max_bytes)
    url = metadata_url(
        endpoint,
        _www_authenticate_of(response, www_authenticate),
        allow_other_origin=allow_other_origin,
        allow_http=allow_http,
    )
    own = client is None
    http = httpx.Client(follow_redirects=False) if client is None else client
    try:
        with _translated(url), http.stream("GET", url, **_request_kwargs(timeout)) as resp:
            body = _read(resp, url, max_bytes)
    finally:
        if own:
            http.close()
    return _check_document(body, url, endpoint)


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
    """The ``asyncio`` :func:`discover_resource`, with an ``httpx.AsyncClient``."""
    _check_limits(timeout, max_bytes)
    url = metadata_url(
        endpoint,
        _www_authenticate_of(response, www_authenticate),
        allow_other_origin=allow_other_origin,
        allow_http=allow_http,
    )
    own = client is None
    http = httpx.AsyncClient(follow_redirects=False) if client is None else client
    try:
        with _translated(url):
            async with http.stream("GET", url, **_request_kwargs(timeout)) as resp:
                _check_status_limited(resp, url, max_bytes)
                body = bytearray()
                async for chunk in resp.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > max_bytes:
                        raise _too_large_n(url, max_bytes)
    finally:
        if own:
            await http.aclose()
    return _check_document(bytes(body), url, endpoint)


def _check_status_limited(resp: httpx.Response, url: str, max_bytes: int) -> None:
    if 300 <= resp.status_code < 400:
        raise ResourceDiscoveryError(
            "metadata_redirect", f"{url} answered {resp.status_code}; no redirect is followed"
        )
    if resp.status_code != 200:
        raise ResourceDiscoveryError("metadata_status", f"{url} answered {resp.status_code}")
    length = resp.headers.get("content-length")
    if length is not None and length.isdigit() and int(length) > max_bytes:
        raise _too_large_n(url, max_bytes)


def _too_large_n(url: str, max_bytes: int) -> ResourceDiscoveryError:
    return ResourceDiscoveryError(
        "metadata_too_large", f"the document at {url} is larger than {max_bytes} bytes"
    )


def _read(resp: httpx.Response, url: str, max_bytes: int) -> bytes:
    _check_status_limited(resp, url, max_bytes)
    body = bytearray()
    for chunk in resp.iter_bytes():
        body.extend(chunk)
        if len(body) > max_bytes:
            raise _too_large_n(url, max_bytes)
    return bytes(body)
