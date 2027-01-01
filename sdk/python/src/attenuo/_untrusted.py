"""Reading a token that anyone may have written.

The text of a token is not trusted before its signature is checked, and most of it is read
before that. :func:`json_part` bounds what the JSON decoder is given, and :func:`refuses_with`
makes one kind of error of whatever a value of the wrong shape sets off.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import re
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from .errors import AttenuoError

MAX_TOKEN_CHARS = 1024 * 1024
"""Longest token that is read. One that is sent in an HTTP header is far shorter."""

MAX_DEPTH = 127
"""Most arrays and objects inside each other in a part of a token. The server has the same limit
for what it reads."""

# A string, up to its end or the end of the text, or a bracket outside one. No two alternatives
# start alike and none goes back, so the time is linear in the text.
_STRING_OR_BRACKET = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"?|[\[\]{}]', re.DOTALL)

# What a value of the wrong type or size sets off in the code that reads a token:
#   AttributeError, TypeError, KeyError   a claim or a key that is not of the type it should be
#   ValueError                            not base64url, not UTF-8, not JSON, not a time
#   OverflowError, OSError                a time that the platform has no date for
#   RecursionError                        a caller that has used up its stack already
# Not `Exception`: anything else is a mistake in this package and must be seen as one.
_UNREADABLE = (
    AttributeError,
    TypeError,
    KeyError,
    ValueError,
    OverflowError,
    OSError,
    RecursionError,
)


@contextmanager
def refuses_with(error: type[AttenuoError]) -> Iterator[None]:
    """Raise ``error`` for a token (or a JWKS) that the code inside cannot read."""
    try:
        yield
    except _UNREADABLE as e:
        raise error(f"the token or the JWKS is malformed ({type(e).__name__}: {e})") from e


def clock(now: float | None) -> float:
    """The time to compare with, ``now`` or the clock's. Raises :class:`TypeError` for a ``now``
    that is not a finite number: that is a mistake of the caller, so it is found before a token is
    read."""
    if now is None:
        return time.time()
    try:
        current = float(now + 0)
    except ArithmeticError:  # an integer too large for a float, or a signaling NaN
        current = math.nan
    if not math.isfinite(current):  # no time is before or after NaN
        raise TypeError("now is not a finite number")
    return current


def b64url_decode(part: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    except (binascii.Error, ValueError) as e:
        raise AttenuoError(f"not base64url: {e}") from e


def split(jwt: str) -> list[str]:
    """The three parts of a compact JWS that is not too long."""
    if len(jwt) > MAX_TOKEN_CHARS:
        raise AttenuoError(f"the token is longer than {MAX_TOKEN_CHARS} characters")
    parts = jwt.split(".")
    if len(parts) != 3:
        raise AttenuoError("not a JWT: expected three dot-separated parts")
    return parts


def json_part(part: str) -> Any:
    """The JSON value in a part of a token. Its depth is checked before it is decoded, because
    the decoder calls itself once for each level. Raises :class:`ValueError` when it is not
    JSON or is nested too deeply."""
    raw = b64url_decode(part)
    # As `json.loads` reads bytes.
    text = raw.decode(json.detect_encoding(raw), "surrogatepass")
    depth = 0
    for m in _STRING_OR_BRACKET.finditer(text):
        if m[0] in ("[", "{"):
            depth += 1
            if depth > MAX_DEPTH:
                raise ValueError(f"more than {MAX_DEPTH} arrays and objects inside each other")
        elif m[0] in ("]", "}"):
            depth -= 1
    return json.loads(text)
