"""Reading a ZTIP 2.0 receipt file: lines, line digests, envelopes, statements.

A receipt file (``receipt-<tree>.intoto.jsonl``) is in-toto JSON Lines: one DSSE
envelope per line.

* Every line ends with a single LF (``0x0A``), the last one included. A CR
  (``0x0D``) anywhere in the file is refused, as is an empty line.
* A line's digest is the SHA-256 of its exact bytes, without the LF. This is the
  digest ``repository.binding.digest`` and ``inputAttestations`` use.
* Each line, and each envelope's decoded payload, is read with the strict JSON
  reader (``ztip.v2.jsonio``): duplicate member names are refused.
* Lines are found by predicate type, never by position. A line whose statement
  has a predicate type ZTIP does not know is ignored (it must still be a valid
  envelope with a JSON statement). Two lines with the same known predicate type
  are refused: a receipt carries one enrollment, one completion and one
  acceptance at most, and a verifier must never choose between two.

Nothing here verifies a signature. :func:`parse` never raises on the content of
the file; every problem is recorded for rules R0 and R1 to report.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass
from typing import Any

from . import jsonio
from .statements import ACCEPTANCE_PREDICATE, COMPLETION_PREDICATE, GATE_KEY_PREDICATE

#: The line kinds a ZTIP receipt can carry, by predicate type.
KIND_OF = {
    GATE_KEY_PREDICATE: "enrollment",
    COMPLETION_PREDICATE: "completion",
    ACCEPTANCE_PREDICATE: "acceptance",
}


@dataclass(frozen=True)
class Line:
    """One line of a receipt file.

    ``raw`` is the exact line without its LF and ``digest`` its SHA-256. ``kind``
    is ``enrollment``, ``completion``, ``acceptance`` or ``None`` (a predicate
    type ZTIP does not know, or no statement could be read). ``envelope_problems``
    are for R1, ``statement_problems`` for R0.
    """

    number: int
    raw: bytes
    digest: str
    envelope: Any
    statement: Any
    kind: str | None
    envelope_problems: tuple[str, ...]
    statement_problems: tuple[str, ...]


@dataclass(frozen=True)
class Receipt:
    lines: tuple[Line, ...]
    framing_problems: tuple[str, ...]
    kind_problems: tuple[str, ...]

    def line(self, kind: str) -> Line | None:
        """The one line of ``kind``, or None when there is none or more than one."""
        found = [line for line in self.lines if line.kind == kind]
        return found[0] if len(found) == 1 else None

    def statement(self, kind: str) -> Any:
        line = self.line(kind)
        return line.statement if line is not None else None

    def digest(self, kind: str) -> str | None:
        line = self.line(kind)
        return line.digest if line is not None else None


def line_digest(raw: bytes) -> str:
    """SHA-256 of a line's exact bytes, without the LF."""
    return hashlib.sha256(raw).hexdigest()


def parse(data: Any) -> Receipt:
    """Split and read a receipt file. Never raises on its content."""
    if not isinstance(data, (bytes, bytearray)):
        return Receipt((), ("the receipt is not bytes",), ("no completion line",))
    data = bytes(data)
    framing = []
    if not data:
        return Receipt((), ("the receipt file is empty",), ("no completion line",))
    if b"\r" in data:
        framing.append("a CR byte is in the file: lines end with a single LF")
    if not data.endswith(b"\n"):
        framing.append("the last line does not end with LF")
        body = data
    else:
        body = data[:-1]
    lines = []
    for number, raw in enumerate(body.split(b"\n"), start=1):
        if not raw:
            framing.append(f"line {number} is empty")
            continue
        lines.append(_read_line(number, raw))
    kinds: dict[str, int] = {}
    for line in lines:
        if line.kind is not None:
            kinds[line.kind] = kinds.get(line.kind, 0) + 1
    kind_problems = [f"{count} {kind} lines: at most one is allowed"
                     for kind, count in sorted(kinds.items()) if count > 1]
    if "completion" not in kinds:
        kind_problems.append("no completion line")
    return Receipt(tuple(lines), tuple(framing), tuple(kind_problems))


def _read_line(number: int, raw: bytes) -> Line:
    digest = line_digest(raw)
    try:
        envelope = jsonio.loads(raw)
    except jsonio.JSONFormatError as exc:
        return Line(number, raw, digest, None, None, None,
                    (f"line {number} is not one strict JSON object: {exc}",), ())
    if not isinstance(envelope, dict):
        return Line(number, raw, digest, envelope, None, None,
                    (f"line {number} is not a JSON object",), ())
    payload = decode_base64(envelope.get("payload"))
    if payload is None:
        return Line(number, raw, digest, envelope, None, None, (), (
            f"line {number}: the payload is not base64",))
    try:
        statement = jsonio.loads(payload)
    except jsonio.JSONFormatError as exc:
        return Line(number, raw, digest, envelope, None, None, (), (
            f"line {number}: the payload is not one strict JSON statement: {exc}",))
    predicate_type = statement.get("predicateType") if isinstance(statement, dict) else None
    if not isinstance(predicate_type, str):
        return Line(number, raw, digest, envelope, statement, None, (), (
            f"line {number}: the payload is not a statement with a predicate type",))
    return Line(number, raw, digest, envelope, statement, KIND_OF.get(predicate_type), (), ())


_B64 = re.compile(r"[A-Za-z0-9+/]*={0,2}|[A-Za-z0-9_-]*={0,2}")


def decode_base64(value: Any) -> bytes | None:
    """Decode DSSE base64: standard or URL-safe, as the DSSE protocol allows.

    Returns None, never raises, for anything that is not non-empty base64.
    """
    if not isinstance(value, str) or not value or not _B64.fullmatch(value):
        return None
    padded = value + "=" * (-len(value) % 4)
    try:
        if "-" in value or "_" in value:
            data = base64.urlsafe_b64decode(padded)
        else:
            data = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    return data or None
