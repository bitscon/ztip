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
  still the SHA-256 of the whole line.
* Every carrier a standard in-toto or Sigstore reader recognises is read, and the
  statements inside are counted whatever their wrapper (``docs/v2/receipt-file.md``,
  "Carriers a verifier recognises"): a DSSE envelope with any payload type, the
  in-toto type in another spelling or the predicate-specific in-toto type
  included; a Sigstore bundle of any media type; a bare statement; a payload in
  unpadded or non-canonical base64, or with white space in it (padded canonical
  base64 in either the standard or the URL-safe alphabet is the exact carrier,
  as DSSE v1.0.2 says); a predicate type in
  another letter case. A statement whose predicate type is a known ZTIP kind
  counts toward "two of one kind" (R0), and a statement found in anything but
  the one exact carrier is refused (R1). Only a line that cannot be decoded into
  any in-toto statement is ignored (``foreign``).
* A member name that equals ``dsseEnvelope``, ``payload``, ``payloadType``,
  ``signatures`` or ``predicateType`` once letter case and underscores are set
  aside, but is not spelled exactly so (``PayloadType``, ``dsse_envelope``,
  ``predicate_type``), is a look-alike: readers that ignore letter case or accept
  snake_case names read it as the carrier member it looks like. A line that holds
  one, in the line, in a bundle's envelope or in a decoded statement, is refused
  (R1, ``ENVELOPE_INVALID``), whatever else it holds, and every statement such a
  reader would find in it counts toward "two of one kind" (R0). So no statement
  can hide under another spelling (``docs/v2/receipt-file.md``, RF-9).

Nothing here verifies a signature. :func:`parse` never raises on the content of
the file; every problem is recorded for rules R0 and R1 to report.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass
from typing import Any

from . import jsonio
from .guard import lookup, member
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
    ``dsseEnvelope`` is ``envelope``), for the signature verifier. ``kinds`` lists
    the known kind of every statement found in the line, whatever carried it, so
    that a statement hidden in a look-alike carrier still counts.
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
    kinds: tuple[str, ...] = ()


@dataclass(frozen=True)
class Receipt:
    """A read receipt file. ``size_problems`` are the caps it broke (R1,
    ``RECEIPT_TOO_LARGE``), ``framing_problems`` its line framing (R1),
    ``kind_problems`` its known line kinds (R0)."""

    lines: tuple[Line, ...]
    framing_problems: tuple[str, ...]
    kind_problems: tuple[str, ...]
    size_problems: tuple[str, ...] = ()

    def count(self, kind: str) -> int:
        """How many statements of ``kind`` the file holds, in any carrier."""
        return sum(line.kinds.count(kind) for line in self.lines)

    def line(self, kind: str) -> Line | None:
        """The one line of ``kind``, or None when there is none or more than one
        statement of that kind anywhere in the file."""
        found = [line for line in self.lines if line.kind == kind]
        return found[0] if len(found) == 1 and self.count(kind) == 1 else None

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
        for kind in line.kinds:
            kinds[kind] = kinds.get(kind, 0) + 1
    kind_problems = [f"{count} {kind} lines: at most one is allowed"
                     for kind, count in sorted(kinds.items()) if count > 1]
    if "completion" not in kinds:
        kind_problems.append("no completion line")
    return Receipt(tuple(lines), tuple(framing), tuple(kind_problems), tuple(sizes))


def _read_line(number: int, raw: bytes) -> Line:
    digest = line_digest(raw)
    try:
        obj = jsonio.loads(raw)
    except jsonio.JSONFormatError as exc:
        kinds = _loose_kinds(raw)
        return Line(number, raw, digest, None, None, None,
                    (f"line {number} is not one strict JSON object: {exc}",), (),
                    kinds=kinds)
    if not isinstance(obj, dict):
        return Line(number, raw, digest, obj, None, None,
                    (f"line {number} is not a JSON object",), ())
    carriers = _carriers(obj)
    lookalikes = _lookalike_names(obj, carriers)
    if lookalikes:
        # Refused whatever else the line holds; every statement a loose reader
        # would find in it still counts toward "two of one kind".
        kinds = tuple(k for k in (_kind_of(s) for s in _distinct(carriers))
                      if k is not None)
        return Line(number, raw, digest, obj, None, None,
                    (f"line {number}: member name {', '.join(_show(n) for n in lookalikes)} "
                     "looks like a carrier member in another letter case or snake_case; a "
                     "statement under it counts, and the line is refused",), (), kinds=kinds)
    if not carriers:
        return Line(number, raw, digest, obj, None, None,
                    (f"line {number} has no payloadType string: not a DSSE envelope",), ())
    found = [c for c in carriers if c.statement is not None]
    kinds = tuple(k for k in (_kind_of(c.statement) for c in found) if k is not None)
    if not found:
        # Nothing in the line decodes to an in-toto statement.
        only = carriers[0]
        if len(carriers) == 1 and only.label == "envelope" and only.payload_type == PAYLOAD_TYPE:
            return Line(number, raw, digest, only.envelope, None, None, (),
                        (f"line {number}: {only.problem}",))
        if len(carriers) == 1 and only.label == "envelope" \
                and not isinstance(only.payload_type, str):
            return Line(number, raw, digest, only.envelope, None, None,
                        (f"line {number} has no payloadType string: not a DSSE envelope",), ())
        bundle = obj if any(c.label == "bundle" for c in carriers) else None
        envelope = carriers[0].envelope
        return Line(number, raw, digest, envelope, None, None, (), (), foreign=True,
                    bundle=bundle)
    envelope_problems = []
    statement_problems = []
    if len(carriers) > 1 or len(found) > 1:
        envelope_problems.append(
            f"line {number} carries more than one envelope, bundle or statement: "
            + ", ".join(c.label for c in carriers))
    first = found[0]
    kind = _kind_of(first.statement) if len(found) == 1 else None
    if len(found) == 1:
        if first.label == "statement":
            envelope_problems.append(f"line {number} is a bare statement, not a DSSE envelope")
        elif first.label == "bundle" and first.media_type != SIGSTORE_BUNDLE_MEDIA_TYPE:
            envelope_problems.append(
                f"line {number}: a Sigstore bundle of media type "
                f"{_show(first.media_type)}; only {SIGSTORE_BUNDLE_MEDIA_TYPE} is read")
        elif first.label == "bundle" and kind != "completion":
            envelope_problems.append(
                f"line {number}: a Sigstore bundle carries only a completion")
        if first.label in ("envelope", "bundle"):
            if first.payload_type != PAYLOAD_TYPE:
                envelope_problems.append(
                    f"line {number}: payloadType {_show(first.payload_type)} carries an "
                    f"in-toto statement; only {PAYLOAD_TYPE} exactly is read, and a statement "
                    "in any other is refused, never ignored")
            elif not first.strict_base64:
                envelope_problems.append(
                    f"line {number}: the payload is not padded, canonical standard or URL-safe "
                    "base64 (DSSE v1.0.2, RFC 4648)")
            elif not first.strict_json:
                statement_problems.append(
                    f"line {number}: the payload is not one strict JSON statement: "
                    f"{first.problem}")
        if kind is None and (envelope_problems or statement_problems):
            envelope_problems.append(
                f"line {number}: an in-toto statement in a carrier other than the exact one "
                "is refused, whatever its predicate type")
    statement = first.statement if len(found) == 1 else None
    if kind is None and not envelope_problems and not statement_problems:
        # An in-toto statement of a kind ZTIP does not know, in the exact carrier:
        # ignored, so that later profiles can add lines.
        pass
    bundle = obj if first.label == "bundle" else None
    envelope = first.envelope if first.label != "statement" else obj
    return Line(number, raw, digest, envelope, statement, kind, tuple(envelope_problems),
                tuple(statement_problems), False, bundle, kinds)


@dataclass(frozen=True)
class _Carrier:
    """One way a line can carry a statement, and what came out of it."""

    label: str                      # "envelope", "bundle" or "statement"
    envelope: Any = None
    payload_type: Any = None
    media_type: Any = None
    statement: Any = None           # a dict with a predicateType string, or None
    strict_base64: bool = False
    strict_json: bool = False
    problem: str = ""
    #: Look-alike member names inside: in the envelope or in the decoded statement.
    lookalikes: tuple[str, ...] = ()
    #: The statement as a reader that ignores letter case and underscores in member
    #: names reads it, when that differs from ``statement``.
    loose_statement: Any = None
    #: The JSON object the payload decodes to, a statement or not: its member names
    #: are checked for look-alikes even when it has no exact ``predicateType``.
    decoded: Any = None

    def statements(self) -> tuple:
        """Every statement a reader could find in this carrier."""
        return tuple(s for s in (self.statement, self.loose_statement) if s is not None)


#: The member names that make a carrier or a statement. A name that equals one of
#: them once compatibility normalisation, Unicode case folding and underscores are set
#: aside, but is not spelled exactly so, is a look-alike (RF-9).
CARRIER_MEMBERS = ("dsseEnvelope", "payload", "payloadType", "signatures", "predicateType")


def _member_key(name: str) -> str:
    """``name`` as a reader of look-alike names compares it: compatibility normalised
    (NFKC), Unicode case folded, normalised again, and without underscores. So the long
    s and the sharp s fold to s and ss, and full-width letters and low lines count as
    the ASCII ones."""
    folded = unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", name).casefold())
    return folded.replace("_", "")


_FOLDED_MEMBERS = {_member_key(name): name for name in CARRIER_MEMBERS}
_ENVELOPE_MEMBERS = ("payloadType", "payload", "signatures")


def _looks_like(name: Any) -> str | None:
    """The carrier member ``name`` looks like when it is a look-alike, else None."""
    if not isinstance(name, str):
        return None
    exact = lookup(_FOLDED_MEMBERS, _member_key(name))
    return exact if exact is not None and exact != name else None


def _loose(obj: Any) -> Any:
    """``obj`` as a reader that ignores letter case and underscores in member names
    reads it: each look-alike under the name it looks like, the exact name winning."""
    if not isinstance(obj, dict):
        return obj
    out = {}
    for key, value in obj.items():
        name = _looks_like(key) or key
        if not member(name, out) or name == key:
            out[name] = value
    return out


def _lookalike_names(obj: dict, carriers: list) -> list[str]:
    names = [key for key in obj if _looks_like(key) is not None]
    for carrier in carriers:
        names.extend(n for n in carrier.lookalikes if not member(n, names))
    return names


def _carriers(obj: dict) -> list[_Carrier]:
    """Every carrier a standard in-toto or Sigstore reader would find in a line,
    including the ones a reader that ignores letter case and underscores in member
    names would find under look-alike names (label ``look-alike``)."""
    found = []
    if "dsseEnvelope" in obj:
        inner = obj["dsseEnvelope"]
        if isinstance(inner, dict):
            carrier = _read_envelope(inner, "bundle")
            found.append(_Carrier("bundle", inner, carrier.payload_type, obj.get("mediaType"),
                                  carrier.statement, carrier.strict_base64,
                                  carrier.strict_json, carrier.problem, carrier.lookalikes,
                                  carrier.loose_statement, carrier.decoded))
    if any(k in obj for k in _ENVELOPE_MEMBERS):
        found.append(_read_envelope(obj, "envelope"))
    if isinstance(obj.get("predicateType"), str):
        found.append(_Carrier("statement", obj, statement=obj, strict_base64=True,
                              strict_json=True, lookalikes=tuple(
                                  k for k in obj if _looks_like(k) is not None),
                              loose_statement=_loose_statement(obj)))
    if any(_looks_like(k) is not None for k in obj):
        loose = _loose(obj)
        inner = loose.get("dsseEnvelope")
        if isinstance(inner, dict) and inner is not obj.get("dsseEnvelope"):
            found.append(_read_envelope(_loose(inner), "look-alike"))
        if any(member(_looks_like(k), _ENVELOPE_MEMBERS) for k in obj):
            found.append(_read_envelope(
                {k: loose[k] for k in _ENVELOPE_MEMBERS if k in loose}, "look-alike"))
        if any(_looks_like(k) == "predicateType" for k in obj) \
                and isinstance(loose.get("predicateType"), str):
            found.append(_Carrier("look-alike", obj, statement=loose, strict_base64=True,
                                  strict_json=True))
    return found


def _loose_statement(statement: Any) -> Any:
    """The statement as a loose reader takes it, when look-alike names change it."""
    if not isinstance(statement, dict) or not any(_looks_like(k) for k in statement):
        return None
    loose = _loose(statement)
    return loose if isinstance(loose.get("predicateType"), str) else None


def _read_envelope(envelope: dict, label: str) -> _Carrier:
    inside = tuple(k for k in envelope if _looks_like(k) is not None)
    if inside:
        envelope = _loose(envelope)
    carrier = _read_envelope_as_is(envelope, label)
    # The decoded object is checked whether or not it has an exact predicateType: a
    # statement that spells it only as a look-alike is still a statement (RF-9).
    decoded = carrier.decoded if isinstance(carrier.decoded, dict) else {}
    found = inside + tuple(k for k in decoded if _looks_like(k) is not None)
    if not found:
        return carrier
    return _Carrier(carrier.label, carrier.envelope, carrier.payload_type, carrier.media_type,
                    carrier.statement, carrier.strict_base64, carrier.strict_json,
                    carrier.problem, found, _loose_statement(decoded), decoded)


def _read_envelope_as_is(envelope: dict, label: str) -> _Carrier:
    payload_type = envelope.get("payloadType")
    payload = envelope.get("payload")
    data = decode_base64(payload)
    strict_base64 = data is not None
    if data is None:
        data = _loose_base64(payload)
    if data is None:
        return _Carrier(label, envelope, payload_type, problem="the payload is not base64")
    try:
        statement = jsonio.loads(data)
        strict_json, problem = True, ""
    except jsonio.JSONFormatError as exc:
        statement, strict_json, problem = _loose_json(data), False, str(exc)
    decoded = statement if isinstance(statement, dict) else None
    if not (decoded is not None and isinstance(decoded.get("predicateType"), str)):
        return _Carrier(label, envelope, payload_type, strict_base64=strict_base64,
                        strict_json=strict_json,
                        problem=problem or "the payload is not a statement with a predicate "
                                           "type", decoded=decoded)
    return _Carrier(label, envelope, payload_type, statement=statement,
                    strict_base64=strict_base64, strict_json=strict_json, problem=problem,
                    decoded=decoded)


#: The known predicate types, compared as a loose reader would: case folded and
#: without surrounding white space.
_LOOSE_KIND = {name.casefold(): kind for name, kind in KIND_OF.items()}


def _kind_of(statement: Any) -> str | None:
    """The ZTIP kind of a statement, by its predicate type. A predicate type that
    a loose reader would take for a known one (other letter case, surrounding
    white space) counts as that kind; R0 and R4 refuse the spelling."""
    predicate_type = statement.get("predicateType") if isinstance(statement, dict) else None
    if not isinstance(predicate_type, str):
        return None
    return KIND_OF.get(predicate_type) or _LOOSE_KIND.get(predicate_type.strip().casefold())


def _loose_base64(value: Any) -> bytes | None:
    """Base64 as a lenient reader takes it: either alphabet, with or without
    padding, white space ignored."""
    if not isinstance(value, str):
        return None
    text = "".join(value.split())
    if not text or not re.fullmatch(r"[A-Za-z0-9+/_-]*={0,2}", text):
        return None
    text = text.rstrip("=").replace("-", "+").replace("_", "/")
    if len(text) % 4 == 1:
        return None
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), validate=True) or None
    except (binascii.Error, ValueError):
        return None


def _loose_json(data: bytes) -> Any:
    """JSON as a lenient reader takes it (a byte order mark skipped, duplicate
    names last-wins). Only used to find statements that must be counted."""
    try:
        return json.loads(data.decode("utf-8-sig"))
    except (ValueError, RecursionError):
        return None


def _loose_kinds(raw: bytes) -> tuple[str, ...]:
    """The known kinds a lenient reader would find in a line that is not strict JSON."""
    obj = _loose_json(raw)
    if not isinstance(obj, dict):
        return ()
    kinds = []
    for statement in _distinct(_carriers(obj)):
        kind = _kind_of(statement)
        if kind is not None:
            kinds.append(kind)
    return tuple(kinds)


def _distinct(carriers: list) -> list:
    """Every statement the carriers hold, each once: two readings of one line that
    find the same statement find one statement."""
    found: list = []
    for carrier in carriers:
        for statement in carrier.statements():
            if statement not in found:
                found.append(statement)
    return found


def _show(value: Any) -> str:
    text = value if isinstance(value, str) else repr(value)
    return json.dumps(text[:80])


_B64 = re.compile(r"[A-Za-z0-9+/]*={0,2}|[A-Za-z0-9_-]*={0,2}")


def decode_base64(value: Any) -> bytes | None:
    """Decode DSSE base64 exactly as DSSE v1.0.2 says.

    DSSE: "Either standard or URL-safe base64 encodings are allowed. Signers may
    use either, and verifiers MUST accept either." Its Base64 is RFC 4648, whose
    section 3.2 requires padding unless the referring specification says
    otherwise, and DSSE does not. So a value is accepted when it is in one
    alphabet (standard ``+/`` or URL-safe ``-_``, never both), padded with ``=``
    to a multiple of four characters, and canonical: exactly what encoding its
    bytes in that alphabet gives (pad bits zero, RFC 4648 section 3.5). No white
    space. Returns None, never raises, for anything else and for an empty value.
    """
    if not isinstance(value, str) or not value or len(value) % 4 or not _B64.fullmatch(value):
        return None
    url_safe = "-" in value or "_" in value
    try:
        data = base64.urlsafe_b64decode(value) if url_safe \
            else base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None
    again = base64.urlsafe_b64encode(data) if url_safe else base64.b64encode(data)
    if again.decode("ascii") != value:
        return None
    return data or None
