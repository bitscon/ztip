"""Strict JSON reading for ZTIP 2.0.

Every JSON document a ZTIP 2.0 verifier reads (a receipt line, a statement
payload, a contract) goes through :func:`loads`. It refuses what two parsers
could read differently, so that what the verifier judged is what every other
reader sees:

* duplicate member names in any object (RFC 8259 leaves their meaning to the
  parser; one reads the first value, another the last);
* bytes that are not UTF-8, and a byte order mark;
* two member names in one object that are equal when ASCII letter case is
  ignored (``"result"`` and ``"Result"``): a reader that compares names without
  case would see a duplicate. Only ``A`` to ``Z`` and ``a`` to ``z`` are folded:
  any other name outside printable ASCII is refused by RF-9 anyway;
* ``NaN``, ``Infinity`` and ``-Infinity``, which are not JSON;
* a number that does not round-trip to a finite value: ``1e400`` (which Python
  and JavaScript read as infinity), a non-zero number that underflows to zero
  (``1e-400``), and an integer outside +-(2**53 - 1), which a reader that holds
  numbers as IEEE 754 doubles cannot hold exactly (RFC 7493, I-JSON);
* strings holding a lone surrogate, which is not a Unicode character;
* nesting deeper than :data:`MAX_DEPTH` arrays and objects.

Numbers keep their written form: ``1`` is an ``int`` and ``1.0`` a ``float``,
so a rule that needs an integer can refuse ``1.0``.
"""

from __future__ import annotations

import json
import math
from typing import Any

#: Deepest nesting accepted, counted in arrays and objects: ``[]`` is 1, ``[[1]]``
#: is 2, and a document of exactly ``MAX_DEPTH`` nested arrays or objects is
#: read while one more is refused. ZTIP statements nest about six levels; the
#: limit only keeps a hostile document from exhausting the stack.
#: The largest integer magnitude every JSON reader holds exactly (2**53 - 1) is
#: ``MAX_EXACT_INTEGER``. Both come from the constants table.
from .limits import MAX_DEPTH, MAX_EXACT_INTEGER  # noqa: E402


class JSONFormatError(ValueError):
    """The bytes are not one strict JSON document."""


def ascii_fold(text: str) -> str:
    """``text`` with the ASCII capital letters ``A`` to ``Z`` written as ``a`` to ``z``,
    and every other character as it is: no Unicode case folding anywhere (RF-4)."""
    return text.translate(_ASCII_LOWER)


_ASCII_LOWER = {code: code + 32 for code in range(ord("A"), ord("Z") + 1)}


def _pairs(pairs: list) -> dict:
    seen: dict = {}
    folded: set = set()
    for key, value in pairs:
        if key in seen:
            raise JSONFormatError(f"duplicate member name {json.dumps(key)}")
        if ascii_fold(key) in folded:
            raise JSONFormatError(f"member name {json.dumps(key)} is equal to another in the "
                                  "same object when ASCII letter case is ignored")
        seen[key] = value
        folded.add(ascii_fold(key))
    return seen


def _negative_zero(text: str, value) -> None:
    if value == 0 and text.startswith("-"):
        raise JSONFormatError(f"the number {text[:40]} is a zero written with a minus sign, "
                              "which a reader holding doubles keeps apart from 0")


def _float(text: str) -> float:
    value = float(text)
    _negative_zero(text, value)
    mantissa = ascii_fold(text).partition("e")[0]
    if not math.isfinite(value) or (value == 0.0 and mantissa.strip("-+0.") != ""):
        raise JSONFormatError(f"the number {text[:40]} does not round-trip to a finite value")
    return value


def _int(text: str) -> int:
    value = int(text)
    _negative_zero(text, value)
    if abs(value) > MAX_EXACT_INTEGER:
        raise JSONFormatError(f"the number {text[:40]} does not round-trip: it is outside "
                              "+-(2**53 - 1), which not every reader holds exactly")
    return value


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
        value = json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant,
                           parse_float=_float, parse_int=_int)
    except JSONFormatError:
        raise
    except RecursionError as exc:
        raise JSONFormatError("nested too deeply") from exc
    except ValueError as exc:
        raise JSONFormatError(f"not JSON: {exc.args[0] if exc.args else exc}") from exc
    _check(value, 0)
    return value


def _check(value: Any, depth: int) -> None:
    """``depth`` counts the arrays and objects around ``value``."""
    if isinstance(value, str):
        _check_text(value)
        return
    if not isinstance(value, (list, dict)):
        return
    depth += 1
    if depth > MAX_DEPTH:
        raise JSONFormatError(f"nested deeper than {MAX_DEPTH} levels")
    if isinstance(value, list):
        for item in value:
            _check(item, depth)
    else:
        for key, item in value.items():
            _check_text(key)
            _check(item, depth)


def nesting(value: Any) -> int:
    """How many arrays and objects deep ``value`` is (a scalar is 0, ``[]`` 1)."""
    deepest = 0
    stack = [(value, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, (list, dict)):
            depth += 1
            deepest = max(deepest, depth)
            stack.extend((child, depth) for child in (
                node.values() if isinstance(node, dict) else node))
    return deepest


def deeper_than(value: Any, limit: int = MAX_DEPTH) -> bool:
    """True when ``value`` nests more than ``limit`` arrays and objects. Stops at
    the first container past the limit, so a hostile value is never walked."""
    stack = [(value, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, (list, dict)):
            depth += 1
            if depth > limit:
                return True
            stack.extend((child, depth) for child in (
                node.values() if isinstance(node, dict) else node))
    return False


def _check_text(text: str) -> None:
    try:
        text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise JSONFormatError("a string holds a lone surrogate") from exc
