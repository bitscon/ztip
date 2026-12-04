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
* in a run of two or more spaces every space is ``\\x20``, so padding is
  visible and cannot push text to where a terminal wraps a row;
* a value is cut so that what is printed, the mark included, is at most
  ``limit`` characters (:data:`MAX_SHOWN`, 64, well under a terminal row of
  80), and a cut value ends ``...[cut]``; an escape is never split. The JSON
  output carries every value whole.

:func:`fold` then keeps every line of the text report within
:data:`REPORT_WIDTH` (79) columns: a longer line goes on in lines that begin
``  ... ``. A terminal at least 80 columns wide never wraps a row, so no value
can place a word at the start of a row, and no line but the last, the verdict,
begins with a verdict word.

A reader must still never take the verdict from the text by searching it: the
verdict is the exit code, or ``verdict`` in the ``--json`` output. The text
prints it last, alone on its line, in a fixed form.
"""

from __future__ import annotations

import textwrap
from typing import Any

#: The most characters one printed value takes, after escaping, the cut mark
#: included (``MAX_SHOWN``), and the widest line of the text report, in columns
#: (``REPORT_WIDTH``): from the constants table.
from .limits import MAX_SHOWN, REPORT_WIDTH  # noqa: E402
#: The mark that ends a value that was cut.
CUT_MARK = "...[cut]"
#: How a line longer than :data:`REPORT_WIDTH` goes on.
CONTINUATION = "  ... "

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


def _escaped(text: str):
    """The escaped pieces of ``text``, one per character."""
    length = len(text)
    for i, ch in enumerate(text):
        if ch == " " and ((i > 0 and text[i - 1] == " ") or (i + 1 < length
                                                             and text[i + 1] == " ")):
            yield "\\x20"
        else:
            yield _escape(ch)


def show(value: Any, limit: int = MAX_SHOWN) -> str:
    """``value`` as one line of printable ASCII, at most ``limit`` characters long."""
    text = value if isinstance(value, str) else str(value)
    pieces: list[str] = []
    used = 0
    for piece in _escaped(text):
        if used + len(piece) > limit:
            break
        pieces.append(piece)
        used += len(piece)
    else:
        return "".join(pieces)
    room = limit - len(CUT_MARK)
    while pieces and used > room:
        used -= len(pieces.pop())
    return "".join(pieces) + CUT_MARK


def fold(line: str, width: int = REPORT_WIDTH) -> list[str]:
    """``line`` as lines of at most ``width`` columns; every line after the first
    starts with :data:`CONTINUATION`."""
    if len(line) <= width:
        return [line]
    return textwrap.wrap(line, width=width, subsequent_indent=CONTINUATION,
                         break_long_words=True, break_on_hyphens=False,
                         drop_whitespace=True, expand_tabs=False,
                         replace_whitespace=False) or [line[:width]]


__all__ = ["show", "fold", "MAX_SHOWN", "REPORT_WIDTH", "CUT_MARK"]
