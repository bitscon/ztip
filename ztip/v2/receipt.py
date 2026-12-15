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
* Lines are found by predicate type, never by position. A predicate type is
  compared byte for byte with the four line types a receipt holds (enrollment,
  completion, acceptance, witness): no letter-case folding, no trimming. A line
  whose statement has any other predicate type, or one holding a character
  outside ``0x21`` to ``0x7E``, is refused (``ENVELOPE_INVALID``, RF-12) and
  nothing in it is counted. Two lines with the same known predicate type are
  refused: a receipt carries one enrollment, one completion
  and one acceptance at most, and a verifier must never choose between two.
* At level 2 on a certificate route (``github``, ``public-good``) the completion
  line is a Sigstore bundle (media type
  ``application/vnd.dev.sigstore.bundle.v0.3+json``) whose ``dsseEnvelope`` is the
  completion's envelope: the certificate and its log entry or signed timestamp
  must travel with the signature, and that is the form every Sigstore client
  writes. The envelope inside is read like any other line; the line digest is
  still the SHA-256 of the whole line.
* Only the two exact carriers are read (``docs/v2/receipt-file.md``, RF-9 and
  RF-10), in a fixed order whose first fault decides: the line's bytes are UTF-8
  with no byte order mark and no NUL byte; it is one strict JSON object; every
  member name at every depth is printable ASCII, compared exactly (no folding or
  normalisation anywhere); it is the exact envelope (``payloadType``,
  ``payload``, ``signatures`` and no other member, each signature entry ``sig``
  and ``keyid`` only, the in-toto payload type exactly) or the exact v0.3 bundle
  holding one; its payload's bytes, strict JSON and member names are held to the
  same rules; and its statement has no top-level member but ``_type``,
  ``subject``, ``predicateType`` and ``predicate``. Every other line is refused
  (``ENVELOPE_INVALID``, R1) and nothing in it is read or counted, a payload
  that is not padded, canonical base64 (RF-2) included. Each line's one fault has
  a stage (bytes and encoding, the carrier's shape, type values); the verdict
  reports only the codes of the first stage with a fault (the stage order of
  ``docs/v2/acceptance-rules.md``).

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

from . import codes as C
from . import jsonio
from .guard import lookup, member
from .limits import (MAX_LINE_BYTES, MAX_LINES, MAX_RECEIPT_BYTES, MAX_SIGNATURES,
                     PEM_LINE_CHARACTERS, SHA256_HEX_LENGTH)
from .statements import (
    ACCEPTANCE_PREDICATE,
    BINDING_CERTIFICATE,
    COMPLETION_PREDICATE,
    GATE_KEY_PREDICATE,
    PAYLOAD_TYPE,
    SIGSTORE_BUNDLE_MEDIA_TYPE,
    WITNESS_PREDICATE,
)

#: The order in which :func:`_read_line` reads a line (receipt-file.md, Reading order): each
#: step's name, the check as the document's table writes it, its code and its stage. A test
#: holds the document's table to this, and the reader to each step's code and stage.
READING_ORDER = (
    ("line-bytes", "the line's bytes (RF-9)", C.ENVELOPE_INVALID, 1),
    ("line-json", "the line is strict JSON (RF-3 to RF-6)", C.ENVELOPE_INVALID, 1),
    ("line-object", "the line is a JSON object", C.ENVELOPE_INVALID, 2),
    ("line-names", "the line's member names (RF-9)", C.ENVELOPE_INVALID, 1),
    ("bundle-members", "the bundle's members, and its `dsseEnvelope` is an object (RF-10)",
     C.ENVELOPE_INVALID, 2),
    ("envelope-members", "the envelope's members and each signature entry's (RF-10)",
     C.ENVELOPE_INVALID, 2),
    ("envelope-shape", "the envelope's shape: a canonical base64 `payload` (RF-2), at least "
     "one signature, no more than `MAX_SIGNATURES` (`RECEIPT_TOO_LARGE`), each `sig` "
     "canonical base64, a `keyid` that is a string", C.ENVELOPE_INVALID, 2),
    ("bundle-material", "the bundle profile: its members at every depth, one signature, one log "
     "entry or one timestamp, its base64 values, whole numbers and hex, the log entry's body "
     "and the checkpoint (RF-2, RF-13 to RF-15)", C.ENVELOPE_INVALID, 2),
    ("type-values", "the bundle's `mediaType`, then the envelope's `payloadType`, exactly "
     "(RF-12)", C.ENVELOPE_INVALID, 3),
    ("payload-bytes", "the payload's bytes (RF-9)", C.ENVELOPE_INVALID, 1),
    ("payload-json", "the payload is strict JSON (RF-3 to RF-6)", C.STATEMENT_INVALID, 1),
    ("payload-names", "the payload's member names (RF-9)", C.ENVELOPE_INVALID, 1),
    ("payload-object", "the payload is a JSON object", C.STATEMENT_INVALID, 2),
    ("statement-members", "the statement's members (RF-10)", C.ENVELOPE_INVALID, 2),
    ("predicate-type-string", "the `predicateType` is a string", C.STATEMENT_INVALID, 2),
    ("predicate-type-value", "the `predicateType` value, exactly (RF-12)",
     C.ENVELOPE_INVALID, 3),
    ("bundle-binding", "a bundle holds a completion bound by `oidc-certificate` (RF-10)",
     C.ENVELOPE_INVALID, 3),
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
    is ``enrollment``, ``completion``, ``acceptance``, ``witness`` or ``None`` (no
    statement was read: a line of any other predicate type is refused, RF-12). ``foreign`` is
    kept for callers and is always false: no line is ignored unread. ``bundle``
    is the whole Sigstore bundle when the line is one (its ``dsseEnvelope`` is
    ``envelope``), for the signature verifier. ``kinds`` lists the known kind of
    the statement read from the line, if any. ``envelope_problems`` are for R1,
    ``statement_problems`` for R0. A line has at most one fault, the first one the
    fixed reading order finds: ``stage`` is its stage (1 bytes and encoding, 2 the
    carrier's shape, 3 type values: ``docs/v2/acceptance-rules.md``, The stages) and
    ``code`` its reason code; both are empty for a line read whole.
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
    stage: int = 0
    code: str | None = None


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


def over_caps(data: bytes) -> str | None:
    """Why the whole file is over a receipt's caps (its bytes or its lines), or None.

    A file over them is refused ``RECEIPT_TOO_LARGE`` and none of its lines is read; so
    is another receipt the verifier is handed (R23)."""
    if len(data) > MAX_RECEIPT_BYTES:
        return f"the file is {len(data)} bytes, over the cap of {MAX_RECEIPT_BYTES} bytes"
    count = data.count(b"\n") + (0 if data.endswith(b"\n") else 1)
    if count > MAX_LINES:
        return f"the file has {count} lines, over the cap of {MAX_LINES}"
    return None


def parse(data: Any) -> Receipt:
    """Split and read a receipt file. Never raises on its content."""
    if not isinstance(data, (bytes, bytearray)):
        return Receipt((), ("the receipt is not bytes",), ("no completion line",))
    data = bytes(data)
    framing = []
    if not data:
        # No line, so no line is refused: only "no completion" (RF-11).
        return Receipt((), (), ("no completion line",))
    if len(data) > MAX_RECEIPT_BYTES:
        return Receipt((), (), ("no completion line",), (
            f"the file is {len(data)} bytes, over the cap of {MAX_RECEIPT_BYTES} bytes",))
    whole = over_caps(data)
    if whole:
        return Receipt((), (), ("no completion line",), (whole,))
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
    """Read one line in the fixed order of ``docs/v2/receipt-file.md`` (RF-9, RF-10, RF-12):
    the first fault decides the line's stage and code, and nothing after it is read."""
    digest = line_digest(raw)

    def refused(stage: int, problem: str, obj: Any = None,
                code: str = C.ENVELOPE_INVALID) -> Line:
        if code == C.STATEMENT_INVALID:
            return Line(number, raw, digest, obj, None, None, (),
                        (f"line {number}: {problem}",), stage=stage, code=code)
        return Line(number, raw, digest, obj, None, None, (f"line {number} {problem}",), (),
                    stage=stage, code=code)

    # Stage 1: the line's bytes, strict JSON and member names.
    problem = encoding_problem(raw)
    if problem:
        return refused(1, f"{problem}: a line is UTF-8 JSON (RF-9)")
    try:
        obj = jsonio.loads(raw)
    except jsonio.JSONFormatError as exc:
        return refused(1, f"is not one strict JSON object: {exc}")
    if not isinstance(obj, dict):
        return refused(2, "is not a JSON object")
    name = non_ascii_name(obj)
    if name is not None:
        return refused(1, f"has the member name {_show(name)}, which is not printable ASCII "
                          "(RF-9)", obj)
    # Stage 2: the carrier's shape.
    envelope, bundle = obj, None
    if "dsseEnvelope" in obj:
        problem = _members_problem(obj, BUNDLE_MEMBERS, ("mediaType", "dsseEnvelope"),
                                   "a Sigstore bundle")
        if problem is None and not isinstance(obj["dsseEnvelope"], dict):
            problem = "is a Sigstore bundle whose dsseEnvelope is not an object"
        if problem is not None:
            return refused(2, f"{problem} (RF-10)", obj)
        envelope, bundle = obj["dsseEnvelope"], obj
    problem = _members_problem(envelope, ENVELOPE_MEMBERS, ENVELOPE_MEMBERS, "a DSSE envelope") \
        or _signature_members_problem(envelope.get("signatures"))
    if problem is not None:
        return refused(2, f"{problem} (RF-10)", obj)
    shape = envelope_shape_problem(envelope)
    if shape is not None:
        return refused(2, f"{shape[1]} (RF-2, RF-10)", obj, shape[0])
    if bundle is not None:
        problem = bundle_problem(obj)
        if problem is not None:
            return refused(2, f"is a Sigstore bundle whose {problem}", obj)
    # Stage 3: the type values.
    if bundle is not None and obj.get("mediaType") != SIGSTORE_BUNDLE_MEDIA_TYPE:
        media_type = obj.get("mediaType")
        why = type_value_problem(media_type) if isinstance(media_type, str) else None
        return refused(3, f"is a Sigstore bundle of media type {why or _show(media_type)}; "
                          f"only {SIGSTORE_BUNDLE_MEDIA_TYPE} exactly is read (RF-12)", obj)
    if envelope.get("payloadType") != PAYLOAD_TYPE:
        payload_type = envelope.get("payloadType")
        why = type_value_problem(payload_type) if isinstance(payload_type, str) else None
        return refused(3, f"has payloadType {why or _show(payload_type)}; only {PAYLOAD_TYPE} "
                          "exactly is read, and any other line is refused (RF-12)", obj)
    # The payload: its bytes, strict JSON and names (1), a statement (2), its type (3).
    statement, stage, code, problem = read_payload(decode_base64(envelope.get("payload")))
    if problem:
        return refused(stage, f"has a payload that {problem}", envelope, code)
    predicate_type = statement["predicateType"]
    kind = _kind_of(predicate_type)
    if kind is None:
        why = type_value_problem(predicate_type) or (
            f"{_show(predicate_type)} is not exactly one of the line types a receipt holds")
        return refused(3, f"has a statement whose predicate type {why}; it is refused and "
                          "nothing in it is counted (RF-12)", envelope)
    if bundle is not None and (kind != "completion" or _binding_type(statement)
                               != BINDING_CERTIFICATE):
        return refused(3, f"is a Sigstore bundle holding a {kind} that is not a completion "
                          f"bound by {BINDING_CERTIFICATE}: a bundle carries only such a "
                          "completion, so it is refused and nothing in it is counted (RF-10)",
                       envelope)
    return Line(number, raw, digest, envelope, statement, kind, (), (), False, bundle, (kind,))


def _binding_type(statement: dict) -> Any:
    node: Any = statement
    for key in ("predicate", "repository", "binding", "type"):
        if not isinstance(node, dict):
            return None
        node = node.get(key)
    return node


def envelope_shape_problem(envelope: dict) -> tuple[str, str] | None:
    """``(code, why)`` when a DSSE envelope's values are not as DSSE and RF-2 require, or
    None (stage 2, the carrier's shape): a non-empty ``payload`` in padded, canonical
    base64; a non-empty ``signatures`` list within the cap (``RECEIPT_TOO_LARGE`` over
    it); each entry an object whose ``sig`` is non-empty canonical base64 and whose
    ``keyid``, when present, is a string. Not the payload type: that is a type value."""
    if decode_base64(envelope.get("payload")) is None:
        return C.ENVELOPE_INVALID, ("has a payload that is not non-empty, padded, canonical "
                                    "standard base64 (RF-2)")
    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        return C.ENVELOPE_INVALID, "has no signatures"
    if len(signatures) > MAX_SIGNATURES:
        return C.RECEIPT_TOO_LARGE, (f"has {len(signatures)} signature entries, over the cap "
                                     f"of {MAX_SIGNATURES}")
    for sig in signatures:
        if not isinstance(sig, dict) or decode_base64(sig.get("sig")) is None:
            return C.ENVELOPE_INVALID, "has a signature entry with no non-empty base64 sig"
        if "keyid" in sig and not isinstance(sig["keyid"], str):
            return C.ENVELOPE_INVALID, "has a keyid that is not a string"
    return None


#: The members of the two exact carriers, of a signature entry and of an in-toto statement:
#: no others are allowed (RF-10).
ENVELOPE_MEMBERS = ("payloadType", "payload", "signatures")
BUNDLE_MEMBERS = ("mediaType", "dsseEnvelope", "verificationMaterial")
SIGNATURE_MEMBERS = ("keyid", "sig")
STATEMENT_MEMBERS = ("_type", "subject", "predicateType", "predicate")


def _members_problem(obj: dict, allowed: tuple, required: tuple, what: str) -> str | None:
    """Why ``obj`` is not ``what`` by its member names (compared exactly), or None."""
    other = [name for name in obj if not member(name, allowed)]
    if other:
        return (f"is not {what}: member {_show(other[0])} is not one of "
                + ", ".join(allowed))
    missing = [name for name in required if not member(name, obj)]
    if missing:
        return f"is not {what}: it has no {missing[0]} member"
    return None


def _signature_members_problem(signatures: Any) -> str | None:
    """Why a signature entry has a member that is not its own, or None. Whether the entries
    are well formed is R1's (rules._envelope_problem)."""
    for entry in signatures if isinstance(signatures, list) else ():
        if isinstance(entry, dict):
            other = [name for name in entry if not member(name, SIGNATURE_MEMBERS)]
            if other:
                return (f"has a signature entry with the member {_show(other[0])}; an entry "
                        "holds only sig and keyid")
    return None


def encoding_problem(data: bytes) -> str | None:
    """Why ``data`` is not UTF-8 JSON text as RF-9 requires, or None: a byte order mark, a
    NUL byte (every UTF-16 and UTF-32 form of a JSON text holds one), or bytes that are not
    valid UTF-8."""
    if data.startswith(b"\xef\xbb\xbf"):
        return "begins with a byte order mark"
    if b"\x00" in data:
        return "holds a NUL byte (UTF-16 or UTF-32, not UTF-8)"
    try:
        data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return "is not UTF-8"
    return None


def _printable_ascii(name: str) -> bool:
    return all(" " <= character <= "~" for character in name)


def non_ascii_name(value: Any) -> str | None:
    """The first member name, at any depth of ``value``, that is not printable ASCII
    (RF-9), or None. Walks without recursion: the strict reader already bounds the depth."""
    stack = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for key, item in node.items():
                if not _printable_ascii(key):
                    return key
                stack.append(item)
        elif isinstance(node, list):
            stack.extend(node)
    return None


def read_payload(data: bytes) -> tuple[Any, int, str | None, str]:
    """Read a payload as one in-toto statement, in RF-9's fixed order. Returns
    ``(statement, stage, code, problem)``: the statement when nothing is wrong, else the
    first fault's stage, code and why. ``data`` is the payload's bytes: the envelope's shape
    check (stage 2) has already refused a payload that is not base64. The order: the bytes (1, ``ENVELOPE_INVALID``),
    strict JSON (1, ``STATEMENT_INVALID``), the member names (1, ``ENVELOPE_INVALID``), a
    JSON object (2, ``STATEMENT_INVALID``), the statement's members (2,
    ``ENVELOPE_INVALID``) and a ``predicateType`` string (2, ``STATEMENT_INVALID``)."""
    problem = encoding_problem(data)
    if problem:
        return None, 1, C.ENVELOPE_INVALID, f"{problem}: a payload is UTF-8 JSON (RF-9)"
    try:
        statement = jsonio.loads(data)
    except jsonio.JSONFormatError as exc:
        return None, 1, C.STATEMENT_INVALID, f"is not one strict JSON statement: {exc}"
    name = non_ascii_name(statement)
    if name is not None:
        return None, 1, C.ENVELOPE_INVALID, (f"has the member name {_show(name)}, which is "
                                             "not printable ASCII (RF-9)")
    if not isinstance(statement, dict):
        return None, 2, C.STATEMENT_INVALID, "is not one strict JSON statement: not a JSON object"
    other = [name for name in statement if not member(name, STATEMENT_MEMBERS)]
    if other:
        return None, 2, C.ENVELOPE_INVALID, (
            f"holds a statement with the member {_show(other[0])}; a statement has no "
            "top-level member but " + ", ".join(STATEMENT_MEMBERS) + " (RF-10)")
    if not isinstance(statement.get("predicateType"), str):
        return None, 2, C.STATEMENT_INVALID, ("is not one strict JSON statement: it has no "
                                              "predicateType string")
    return statement, 0, None, ""


def type_value_problem(value: str) -> str | None:
    """Why a type value (a ``payloadType`` or a ``predicateType``) cannot be one of the
    types the documents name, by its characters alone (RF-12), or None: every character
    is ``0x21`` to ``0x7E``."""
    if all("!" <= character <= "~" for character in value):
        return None
    return f"{_show(value)} holds a character outside 0x21 to 0x7E"


def _kind_of(predicate_type: str) -> str | None:
    """The line kind of a predicate type, compared byte for byte with the four known types
    (RF-12): no letter-case folding, no trimming, no normalisation. None for any other."""
    return lookup(KIND_OF, predicate_type)


def _show(value: Any) -> str:
    text = value if isinstance(value, str) else repr(value)
    return json.dumps(text[:80])


_B64 = re.compile(r"[A-Za-z0-9+/]*={0,2}")


def decode_base64(value: Any) -> bytes | None:
    """Decode a base64 value of a receipt line in its one accepted form (RF-2).

    The form: the standard alphabet of RFC 4648 (``+/``, never the URL-safe ``-_``),
    padded with ``=`` to a multiple of four characters, and canonical: exactly what
    encoding its bytes gives (pad bits zero, RFC 4648 section 3.5), so no white space.
    DSSE v1.0.2 lets a verifier accept either alphabet; ZTIP does not, because the two
    Sigstore libraries read the other forms differently. Returns None, never raises,
    for anything else and for an empty value.
    """
    if not isinstance(value, str) or not value or len(value) % 4 or not _B64.fullmatch(value):
        return None
    try:
        data = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None
    if base64.b64encode(data).decode("ascii") != value:
        return None
    return data or None


#: The bundle profile (receipt-file.md, The bundle profile, RF-13): object by object, each
#: member and what it holds. Every member is required and no other is allowed. What a member
#: holds: another object of the profile (its name), ``("one", kind)`` a list of exactly one
#: such object, ``BASE64`` a value in RF-2's form, ``(BASE64, n)`` one that decodes to n bytes,
#: ``("hashes", n)`` a list (possibly empty) of those, ``NUMBER`` a whole number written as a
#: string of digits, ``("exact", text)`` exactly that string, ``BODY`` the log entry's body
#: (RF-14) and ``NOTE`` the checkpoint (RF-15).
BASE64, NUMBER, BODY, NOTE = "base64", "number", "body", "note"
PROFILE = {
    "log form": {"certificate": "certificate", "tlogEntries": ("one", "entry")},
    "timestamp form": {"certificate": "certificate", "timestampVerificationData": "timestamps"},
    "certificate": {"rawBytes": BASE64},
    "entry": {"logIndex": NUMBER, "logId": "logId", "kindVersion": "kindVersion",
              "integratedTime": NUMBER, "inclusionPromise": "promise",
              "inclusionProof": "proof", "canonicalizedBody": BODY},
    "logId": {"keyId": (BASE64, 32)},
    "kindVersion": {"kind": ("exact", "dsse"), "version": ("exact", "0.0.1")},
    "promise": {"signedEntryTimestamp": BASE64},
    "proof": {"logIndex": NUMBER, "rootHash": (BASE64, 32), "treeSize": NUMBER,
              "hashes": ("hashes", 32), "checkpoint": "checkpoint"},
    "checkpoint": {"envelope": NOTE},
    "timestamps": {"rfc3161Timestamps": ("one", "timestamp")},
    "timestamp": {"signedTimestamp": BASE64},
}
#: The log entry's body (RF-14), in the same terms; ``PEM`` is base64 of one certificate in PEM.
PEM = "pem"
BODY_PROFILE = {
    "body": {"apiVersion": ("exact", "0.0.1"), "kind": ("exact", "dsse"), "spec": "spec"},
    "spec": {"envelopeHash": "hash", "payloadHash": "hash", "signatures": ("one", "signature")},
    "hash": {"algorithm": ("exact", "sha256"), "value": "hex"},
    "signature": {"signature": BASE64, "verifier": PEM},
}
_WHOLE_NUMBER = re.compile(r"0|[1-9][0-9]*")
_HEX_64 = re.compile(r"[0-9a-f]{%d}" % SHA256_HEX_LENGTH)
_PEM_BEGIN = b"-----BEGIN CERTIFICATE-----\n"
_PEM_END = b"-----END CERTIFICATE-----\n"
_PEM_LINE = re.compile(rb"[A-Za-z0-9+/=]{1,%d}" % PEM_LINE_CHARACTERS)
#: The em dash that opens a signed note's signature line (U+2014).
NOTE_DASH = "\u2014 "
#: A Rekor v1 checkpoint's origin: any printable ASCII, a space, -, a space, the tree id.
_NOTE_ORIGIN = re.compile(r"[ -~]* - [0-9]+")


def pem_certificate(data: Any) -> bytes | None:
    """The DER bytes of one certificate in the PEM form RF-14 allows, or None: the BEGIN
    line, base64 (RF-2's form) in lines of 64 characters (the last one 64 or fewer), the END
    line, every line ending in one LF, and nothing else."""
    if not isinstance(data, bytes) or not data.startswith(_PEM_BEGIN) \
            or not data.endswith(_PEM_END):
        return None
    middle = data[len(_PEM_BEGIN):len(data) - len(_PEM_END)]
    lines = middle.split(b"\n")
    if len(lines) < 2 or lines[-1] != b"":
        return None
    lines = lines[:-1]
    if any(len(line) != 64 for line in lines[:-1]) \
            or not all(_PEM_LINE.fullmatch(line) for line in lines):
        return None
    return decode_base64(b"".join(lines).decode("ascii"))


def canonical_body(body: dict) -> bytes:
    """The canonical form of a log entry body that is in its profile (RFC 8785: members
    sorted by name, no white space; its values hold no character JSON would escape)."""
    return json.dumps(body, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def body_problem(data: bytes | None, where: str) -> str | None:
    """Why the decoded ``canonicalizedBody`` is not as RF-14 requires, or None."""
    try:
        body = jsonio.loads(data)
    except jsonio.JSONFormatError as exc:
        return f"{where} is not one strict JSON object: {exc} (RF-14)"
    problem = _profile_problem(body, "body", where, BODY_PROFILE)
    if problem:
        return problem
    if canonical_body(body) != data:
        return f"{where} is not exactly its canonical form (RF-14)"
    return None


def note_problem(note: Any, where: str) -> str | None:
    """Why a checkpoint's signed note is not as RF-15 requires, or None: the origin, the tree
    size, the root hash, an empty line and one signature line, each ending in one LF."""
    if not isinstance(note, str) or not note.endswith("\n"):
        return f"{where} is not a signed note ending in a line end (RF-15)"
    lines = note[:-1].split("\n")
    if len(lines) != 5:
        return (f"{where} has {len(lines)} lines; a checkpoint has three lines of note, an "
                "empty line and one signature line (RF-15)")
    origin, size, root, empty, signature = lines
    if not _NOTE_ORIGIN.fullmatch(origin):
        return (f"{where} has an origin that is not printable ASCII ending in a space, -, a "
                "space and the log's tree id (RF-15)")
    if not _WHOLE_NUMBER.fullmatch(size) or not size.isascii():
        return f"{where} has a tree size that is not a whole number (RF-15)"
    found = decode_base64(root)
    if found is None or len(found) != 32:
        return f"{where} has a root hash that is not base64 of 32 bytes (RF-15)"
    if empty != "":
        return f"{where} has no empty line before its signature line (RF-15)"
    if not signature.startswith(NOTE_DASH):
        return f"{where} has a signature line that does not open with the em dash (RF-15)"
    name, space, value = signature[len(NOTE_DASH):].partition(" ")
    if not name or not space or not all("!" <= c <= "~" and c != "+" for c in name):
        return f"{where} has a signature line without a key name (RF-15)"
    found = decode_base64(value)
    if found is None or len(found) <= 4:
        return (f"{where} has a signature line whose signature is not base64 of a key hint "
                "and a signature (RF-15)")
    return None


def _value_problem(value: Any, holds: Any, where: str, profile: dict) -> str | None:
    """Why ``value`` is not what ``holds`` says (see :data:`PROFILE`), or None."""
    if isinstance(holds, str) and holds in profile:
        return _profile_problem(value, holds, where, profile)
    if holds == BASE64 or (isinstance(holds, tuple) and holds[0] == BASE64):
        data = decode_base64(value)
        if data is None:
            return f"{where} is not non-empty, padded, canonical standard base64 (RF-2)"
        if isinstance(holds, tuple) and len(data) != holds[1]:
            return f"{where} is not base64 of {holds[1]} bytes (RF-13)"
        return None
    if holds == NUMBER:
        if isinstance(value, str) and _WHOLE_NUMBER.fullmatch(value) and value.isascii():
            return None
        return f"{where} is not a whole number written as a string of digits (RF-13)"
    if holds == "hex":
        if isinstance(value, str) and _HEX_64.fullmatch(value) and value.isascii():
            return None
        return f"{where} is not 64 lower-case hex characters (RF-14)"
    if holds == BODY:
        problem = _value_problem(value, BASE64, where, profile)
        return problem or body_problem(decode_base64(value), where)
    if holds == PEM:
        problem = _value_problem(value, BASE64, where, profile)
        if problem:
            return problem
        if pem_certificate(decode_base64(value)) is None:
            return f"{where} is not one certificate in PEM with LF line ends (RF-14)"
        return None
    if holds == NOTE:
        return note_problem(value, where)
    kind, detail = holds
    if kind == "exact":
        return None if value == detail else f"{where} is not exactly {detail} (RF-13, RF-14)"
    if not isinstance(value, list):
        return f"{where} is not a list (RF-13)"
    if kind == "one" and len(value) != 1:
        return f"{where} holds {len(value)} items, not exactly one (RF-13)"
    for index, item in enumerate(value):
        problem = _value_problem(item, (BASE64, detail) if kind == "hashes" else detail,
                                 f"{where}[{index}]", profile)
        if problem:
            return problem
    return None


def _profile_problem(value: Any, kind: str, where: str, profile: dict) -> str | None:
    """Why ``value`` is not an object of the profile's ``kind``, or None: exactly its
    members, each present, each holding what the profile says."""
    if not isinstance(value, dict):
        return f"{where} is not an object (RF-13)"
    allowed = profile[kind]
    for name in value:
        if not member(name, allowed):
            return (f"{where} has the member {_show(name)}, which is not one of "
                    + ", ".join(allowed) + " (RF-13)")
    for name, holds in allowed.items():
        if not member(name, value):
            return f"{where} has no {name} member (RF-13)"
        problem = _value_problem(value[name], holds, f"{where}.{name}", profile)
        if problem:
            return problem
    return None


def bundle_problem(bundle: dict) -> str | None:
    """Why a Sigstore bundle is not in the bundle profile (RF-13 to RF-15), or None: its
    envelope has exactly one signature entry, and its verification material is the log
    form or the timestamp form exactly, every value in its form. Checked at stage 2, before
    any library reads the bundle."""
    if not isinstance(bundle.get("mediaType"), str):
        return "mediaType is not a string (RF-13)"
    signatures = bundle["dsseEnvelope"].get("signatures")
    if isinstance(signatures, list) and len(signatures) != 1:
        return (f"has {len(signatures)} signature entries on its envelope; a bundle's "
                "envelope has exactly one (RF-13)")
    material = bundle.get("verificationMaterial")
    form = "log form" if isinstance(material, dict) and "tlogEntries" in material \
        else "timestamp form"
    problem = _profile_problem(material, form, "verificationMaterial", PROFILE)
    if problem or form != "log form":
        return problem
    proof = material["tlogEntries"][0]["inclusionProof"]
    size = proof["checkpoint"]["envelope"].split("\n")[1]
    if int(size) != int(proof["treeSize"]):
        return ("verificationMaterial.tlogEntries[0].inclusionProof.checkpoint has a tree size "
                "other than its proof's treeSize (RF-15)")
    return None
