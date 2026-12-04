"""Strict JSON reading for ZTIP 2.0.

Every JSON document a ZTIP 2.0 verifier reads (a receipt line, a statement
payload, a contract) goes through :func:`loads`. It refuses what two parsers
could read differently, so that what the verifier judged is what every other
reader sees:

* duplicate member names in any object (RFC 8259 leaves their meaning to the
  parser; one reads the first value, another the last);
* bytes that are not UTF-8, and a byte order mark;
* ``NaN``, ``Infinity`` and ``-Infinity``, which are not JSON;
* strings holding a lone surrogate, which is not a Unicode character;
* nesting deeper than :data:`MAX_DEPTH`.

Numbers keep their written form: ``1`` is an ``int`` and ``1.0`` a ``float``,
so a rule that needs an integer can refuse ``1.0``.
"""

from __future__ import annotations

import json
from typing import Any

#: Deepest nesting of arrays and objects accepted. ZTIP statements nest about six
#: levels; the limit only keeps a hostile document from exhausting the stack.
MAX_DEPTH = 64


class JSONFormatError(ValueError):
    """The bytes are not one strict JSON document."""


def _pairs(pairs: list) -> dict:
    seen: dict = {}
    for key, value in pairs:
        if key in seen:
            raise JSONFormatError(f"duplicate member name {json.dumps(key)}")
        seen[key] = value
    return seen


def _constant(name: str) -> Any:
    raise JSONFormatError(f"{name} is not JSON")


def loads(data: bytes | str) -> Any:
    """Parse one strict JSON document; raise :class:`JSONFormatError` otherwise."""
    if isinstance(data, (bytes, bytearray)):
        if bytes(data[:3]) == b"\xef\xbb\xbf":
            raise JSONFormatError("a byte order mark is not allowed")
        try:
            text = bytes(data).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise JSONFormatError("not UTF-8") from exc
    elif isinstance(data, str):
        text = data
    else:
        raise JSONFormatError("not bytes or text")
    if text.startswith("\ufeff"):
        raise JSONFormatError("a byte order mark is not allowed")
    try:
        value = json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant)
    except JSONFormatError:
        raise
    except RecursionError as exc:
        raise JSONFormatError("nested too deeply") from exc
    except ValueError as exc:
        raise JSONFormatError(f"not JSON: {exc.args[0] if exc.args else exc}") from exc
    _check(value, 0)
    return value


def _check(value: Any, depth: int) -> None:
    if depth > MAX_DEPTH:
        raise JSONFormatError(f"nested deeper than {MAX_DEPTH} levels")
    if isinstance(value, str):
        _check_text(value)
    elif isinstance(value, list):
        for item in value:
            _check(item, depth + 1)
    elif isinstance(value, dict):
        for key, item in value.items():
            _check_text(key)
            _check(item, depth + 1)


def _check_text(text: str) -> None:
    try:
        text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise JSONFormatError("a string holds a lone surrogate") from exc
