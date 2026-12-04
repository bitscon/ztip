"""The one output function of ``ztip verify-receipt``.

Everything the verifier prints that a receipt, a contract, a revocation list, a
certificate or a file name controls goes through :func:`show` first, on standard
output and on standard error. It returns printable ASCII only: every other
character is written as a visible escape, so no value can end a line, move the
cursor, erase what was printed, reverse the direction of the text, or hide
characters. A long value is cut and the cut is marked.

* ``\\`` is written ``\\\\``, so an escape in the output is never ambiguous;
* LF, CR and TAB are ``\\n``, ``\\r`` and ``\\t``;
* any other character outside space to ``~`` (C0 controls, ESC, DEL, C1
  controls, and every non-ASCII character: invisible, direction-changing,
  combining or look-alike) is ``\\xNN``, ``\\uNNNN`` or ``\\UNNNNNNNN``;
* a value longer than ``limit`` characters is cut there and ends
  ``...[cut: N more characters]``.

A reader must still never take the verdict from the text by searching it: the
verdict is the exit code, or ``verdict`` in the ``--json`` output. The text
prints it last, alone on its line, in a fixed form.
"""

from __future__ import annotations

from typing import Any

#: The longest value printed whole, in characters before escaping.
MAX_SHOWN = 240

_NAMED = {"\n": "\\n", "\r": "\\r", "\t": "\\t", "\\": "\\\\"}


def _escape(ch: str) -> str:
    if ch in _NAMED:
        return _NAMED[ch]
    if " " <= ch <= "~":
        return ch
    code = ord(ch)
    if code < 0x100:
        return f"\\x{code:02x}"
    if code < 0x10000:
        return f"\\u{code:04x}"
    return f"\\U{code:08x}"


def show(value: Any, limit: int = MAX_SHOWN) -> str:
    """``value`` as one line of printable ASCII, cut at ``limit`` characters."""
    text = value if isinstance(value, str) else str(value)
    cut = len(text) - limit if len(text) > limit else 0
    shown = "".join(_escape(ch) for ch in (text[:limit] if cut else text))
    return shown + (f"...[cut: {cut} more characters]" if cut else "")


__all__ = ["show", "MAX_SHOWN"]
