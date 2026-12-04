"""Reading a ZTIP 2.0 receipt file: lines, line digests, envelopes, statements.

A receipt file (``receipt-<tree>.intoto.jsonl``) is in-toto JSON Lines: one DSSE
envelope per line.

* Every line ends with a single LF (``0x0A``), the last one included. A CR
  (``0x0D``) anywhere in the file is refused, as is an empty line.
* A line's digest is the SHA-256 of its exact bytes, without the LF. This is the
  digest ``repository.binding.digest`` and ``inputAttestations`` use.
* Each line, and each envelope's decoded payload, is read with the strict JSON
  reader (``ztip.v2.jsonio``): duplicate member names are refused.
* Size caps (``ztip.v2.limits``) come first, before any JSON is parsed: the file
  is at most ``MAX_RECEIPT_BYTES``, holds at most ``MAX_LINES`` lines, and no
  line is longer than ``MAX_LINE_BYTES``. A line over the cap is never parsed.
  Rule R1 refuses an oversized receipt with ``RECEIPT_TOO_LARGE``.
* Lines are found by predicate type, never by position. A line whose statement
  has a predicate type ZTIP does not know is ignored (it must still be a valid
  envelope with a JSON statement). Two lines with the same known predicate type
  are refused: a receipt carries one enrollment, one completion and one
  acceptance at most, and a verifier must never choose between two.
* At level 2 on a certificate route (``github``, ``public-good``) the completion
  line is a Sigstore bundle (media type
  ``application/vnd.dev.sigstore.bundle.v0.3+json``) whose ``dsseEnvelope`` is the
  completion's envelope: the certificate and its log entry or signed timestamp
  must travel with the signature, and that is the form every Sigstore client
  writes. The envelope inside is read like any other line; the line digest is
  still the SHA-256 of the whole line. A bundle of another media type, or one
  without a ``dsseEnvelope``, is ignored. (The in-toto bundle format says each
  line SHOULD be an envelope; a plain in-toto reader ignores such a line.)
* A line whose envelope has a payload type other than in-toto's is ignored, as
  the in-toto bundle rule says of lines a consumer does not recognise: its
  payload is never read, so it can never count as an enrollment, a completion
  or an acceptance. A payload type that is in-toto's in another spelling (other
  case, surrounding space, a parameter) is refused instead: a reader that
  compares media types loosely would count that line, and two readers must
  never see different statements in one file.

Nothing here verifies a signature. :func:`parse` never raises on the content of
the file; every problem is recorded for rules R0 and R1 to report.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

from . import jsonio
from .limits import MAX_LINE_BYTES, MAX_LINES, MAX_RECEIPT_BYTES
from .statements import (
    ACCEPTANCE_PREDICATE,
    COMPLETION_PREDICATE,
    GATE_KEY_PREDICATE,
    PAYLOAD_TYPE,
    SIGSTORE_BUNDLE_MEDIA_TYPE,
    WITNESS_PREDICATE,
)

#: The line kinds a ZTIP receipt can carry, by predicate type.
KIND_OF = {
    GATE_KEY_PREDICATE: "enrollment",
    COMPLETION_PREDICATE: "completion",
    ACCEPTANCE_PREDICATE: "acceptance",
    WITNESS_PREDICATE: "witness",
}


@dataclass(frozen=True)
class Line:
    """One line of a receipt file.

    ``raw`` is the exact line without its LF and ``digest`` its SHA-256. ``kind``
    is ``enrollment``, ``completion``, ``acceptance``, ``witness`` or ``None`` (a
    predicate type ZTIP does not know, or no statement could be read).
    ``foreign`` is true for a line ZTIP ignores without reading its payload: an
    envelope whose payload type is not in-toto's, or a bundle of another media
    type. ``bundle`` is the whole Sigstore bundle when the line is one (its
    ``dsseEnvelope`` is ``envelope``), for the signature verifier.
    ``envelope_problems`` are for R1, ``statement_problems`` for R0.
    """

    number: int
    raw: bytes
    digest: str
    envelope: Any
    statement: Any
    kind: str | None
    envelope_problems: tuple[str, ...]
    statement_problems: tuple[str, ...]
    foreign: bool = False
    bundle: Any = None


@dataclass(frozen=True)
class Receipt:
    """A read receipt file. ``size_problems`` are the caps it broke (R1,
    ``RECEIPT_TOO_LARGE``), ``framing_problems`` its line framing (R1),
    ``kind_problems`` its known line kinds (R0)."""

    lines: tuple[Line, ...]
    framing_problems: tuple[str, ...]
    kind_problems: tuple[str, ...]
    size_problems: tuple[str, ...] = ()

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
    if len(data) > MAX_RECEIPT_BYTES:
        return Receipt((), (), ("no completion line",), (
            f"the file is {len(data)} bytes, over the cap of {MAX_RECEIPT_BYTES} bytes",))
    count = data.count(b"\n") + (0 if data.endswith(b"\n") else 1)
    if count > MAX_LINES:
        return Receipt((), (), ("no completion line",), (
            f"the file has {count} lines, over the cap of {MAX_LINES}",))
    if b"\r" in data:
        framing.append("a CR byte is in the file: lines end with a single LF")
    if not data.endswith(b"\n"):
        framing.append("the last line does not end with LF")
        body = data
    else:
        body = data[:-1]
    lines = []
    sizes = []
    for number, raw in enumerate(body.split(b"\n"), start=1):
        if not raw:
            framing.append(f"line {number} is empty")
            continue
        if len(raw) > MAX_LINE_BYTES:
            sizes.append(f"line {number} is {len(raw)} bytes, over the cap of "
                         f"{MAX_LINE_BYTES} bytes; it was not read")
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
    return Receipt(tuple(lines), tuple(framing), tuple(kind_problems), tuple(sizes))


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
    bundle = None
    if "mediaType" in envelope and "payloadType" not in envelope:
        if envelope.get("mediaType") != SIGSTORE_BUNDLE_MEDIA_TYPE \
                or not isinstance(envelope.get("dsseEnvelope"), dict):
            return Line(number, raw, digest, envelope, None, None, (), (), foreign=True)
        bundle, envelope = envelope, envelope["dsseEnvelope"]
    payload_type = envelope.get("payloadType")

    def line(statement: Any, kind: str | None, envelope_problems: tuple = (),
             statement_problems: tuple = (), foreign: bool = False) -> Line:
        return Line(number, raw, digest, envelope, statement, kind, envelope_problems,
                    statement_problems, foreign, bundle)

    if not isinstance(payload_type, str):
        return line(None, None, (f"line {number} has no payloadType string: not a DSSE "
                                 "envelope",))
    if payload_type != PAYLOAD_TYPE:
        if is_variant_of_in_toto(payload_type):
            return line(None, None, (
                f"line {number}: payloadType {json.dumps(payload_type[:80])} is the in-toto "
                f"type spelled another way; only {PAYLOAD_TYPE} exactly is read",))
        return line(None, None, foreign=True)
    payload = decode_base64(envelope.get("payload"))
    if payload is None:
        return line(None, None, (), (f"line {number}: the payload is not base64",))
    try:
        statement = jsonio.loads(payload)
    except jsonio.JSONFormatError as exc:
        return line(None, None, (), (
            f"line {number}: the payload is not one strict JSON statement: {exc}",))
    predicate_type = statement.get("predicateType") if isinstance(statement, dict) else None
    if not isinstance(predicate_type, str):
        return line(statement, None, (), (
            f"line {number}: the payload is not a statement with a predicate type",))
    return line(statement, KIND_OF.get(predicate_type))


def is_variant_of_in_toto(payload_type: str) -> bool:
    """True for a payload type that is not exactly in-toto's but that a reader
    comparing media types loosely (case, spaces, parameters) would take for it."""
    return (payload_type != PAYLOAD_TYPE
            and payload_type.split(";", 1)[0].strip().lower() == PAYLOAD_TYPE)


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
