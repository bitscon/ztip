"""The leaf certificate profile, read by this package's own DER reader (verifier.md, VF-8,
VF-10 to VF-12).

On the ``github`` and ``public-good`` routes the completion's Sigstore bundle carries one leaf
certificate. Before any certificate or Sigstore library reads it, :func:`bundle_problem` holds
it to the one profile the documents name: its form byte by byte (VF-10), its identity URI
(VF-8), its one signed certificate timestamp in the log form (VF-11), the signed RFC 3161
time-stamp token in the timestamp form (VF-12), and every time the bundle carries against the
leaf's validity window. Anything else is refused ``ENVELOPE_INVALID`` at stage 2. Nothing here
imports a certificate library: the reader below is the whole of it.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import re
from dataclasses import dataclass
from typing import Any, Iterable

from .limits import (ECDSA_INTEGER_MAX_BYTES, GEN_TIME_FRACTION_MAX_DIGITS, IDENTIFIERS as ID,
                     LEAF_ISSUER_MAX_NAMES, LEAF_KEY_ID_MAX_BYTES, LEAF_NAME_MAX_CHARACTERS,
                     LEAF_SERIAL_MAX_BYTES)
from .receipt import decode_base64


class DerError(ValueError):
    """Bytes that are not in the one form the profile names."""


@dataclass(frozen=True)
class Element:
    tag: int
    value: bytes
    whole: bytes


def _read(data: bytes, at: int) -> tuple[int, int, int]:
    """(tag, start of value, end of value) of the DER element at ``at``: a one-byte tag, a
    definite length in its shortest form, the value within ``data``."""
    if at + 2 > len(data):
        raise DerError("an element is cut short")
    tag = data[at]
    if tag & 0x1F == 0x1F:
        raise DerError("a tag of more than one byte")
    first = data[at + 1]
    if first < 0x80:
        length, start = first, at + 2
    else:
        size = first & 0x7F
        if size == 0 or size > 4 or at + 2 + size > len(data):
            raise DerError("a length not in its definite form")
        length = int.from_bytes(data[at + 2:at + 2 + size], "big")
        if length < 0x80 or data[at + 2] == 0:
            raise DerError("a length not in its shortest form")
        start = at + 2 + size
    if start + length > len(data):
        raise DerError("an element is cut short")
    return tag, start, start + length


def elements(data: bytes) -> list[Element]:
    """The elements ``data`` holds one after the other, nothing between or after them."""
    out, at = [], 0
    while at < len(data):
        tag, start, end = _read(data, at)
        out.append(Element(tag, data[start:end], data[at:end]))
        at = end
    return out


def one(data: bytes, tag: int) -> Element:
    """The one element ``data`` holds, of ``tag``."""
    found = elements(data)
    if len(found) != 1 or found[0].tag != tag:
        raise DerError(f"not exactly one element of tag 0x{tag:02X}")
    return found[0]


def items(element: Element, tag: int | None = None) -> list[Element]:
    if tag is not None and element.tag != tag:
        raise DerError(f"an element of tag 0x{element.tag:02X} where 0x{tag:02X} belongs")
    return elements(element.value)


def oid(dotted: str) -> bytes:
    """The DER encoding of an object identifier (the whole element)."""
    parts = [int(p) for p in dotted.split(".")]
    body = bytearray([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        chunk = [part & 0x7F]
        part >>= 7
        while part:
            chunk.append(0x80 | (part & 0x7F))
            part >>= 7
        body += bytes(reversed(chunk))
    return bytes([0x06, len(body)]) + bytes(body)


def _oid_well_formed(element: Element) -> None:
    value = element.value
    if element.tag != 0x06 or not value or value[-1] & 0x80:
        raise DerError("an object identifier not in its form")
    if any(value[i] == 0x80 and (i == 0 or not value[i - 1] & 0x80) for i in range(len(value))):
        raise DerError("an object identifier not in its shortest form")


def integer(element: Element, *, most: int, positive: bool = False) -> int:
    """An INTEGER in its shortest form, zero or positive (``positive``: above zero), of at
    most ``most`` bytes."""
    value = element.value
    if element.tag != 0x02 or not value or len(value) > most:
        raise DerError("an integer not in its form")
    if len(value) > 1 and ((value[0] == 0 and value[1] < 0x80)
                           or (value[0] == 0xFF and value[1] >= 0x80)):
        raise DerError("an integer not in its shortest form")
    if value[0] >= 0x80:
        raise DerError("a negative integer")
    number = int.from_bytes(value, "big")
    if positive and number == 0:
        raise DerError("an integer of zero where a positive one belongs")
    return number


def ecdsa_value(data: bytes) -> None:
    """An ECDSA signature value: a SEQUENCE of two positive INTEGERs of at most
    :data:`ECDSA_INTEGER_MAX_BYTES` bytes."""
    pair = items(one(data, 0x30))
    if len(pair) != 2:
        raise DerError("an ECDSA signature value of other than two integers")
    for part in pair:
        integer(part, most=ECDSA_INTEGER_MAX_BYTES, positive=True)


# -- the leaf (VF-10) --------------------------------------------------------------------------

ALGORITHMS = {oid(ID["ECDSA_SHA256"]), oid(ID["ECDSA_SHA384"])}
_ALGORITHM_IDS = {bytes([0x30, len(a)]) + a for a in ALGORITHMS}
_KEY_ALGORITHM = oid(ID["EC_PUBLIC_KEY"]) + oid(ID["P256_CURVE"])
#: A P-256 SubjectPublicKeyInfo up to its point: the algorithm, the curve, the bit string's
#: header for 65 bytes of no unused bits.
_SPKI_PREFIX = bytes([0x30, 0x59, 0x30, len(_KEY_ALGORITHM)]) + _KEY_ALGORITHM \
    + bytes([0x03, 0x42, 0x00])
_VERSION = bytes([0x02, 0x01, int(ID["X509_VERSION"]) - 1])
_P = 2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_NAME_TEXT = re.compile(rb"[\x20-\x7e]{1,%d}" % LEAF_NAME_MAX_CHARACTERS)
_UTC_TIME = re.compile(rb"([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})Z")

def _critical(name: str) -> bool:
    """Whether the profile's table marks an extension critical: constants.json's
    ``<name>_CRITICAL``, ``yes`` or ``no`` (VF-10)."""
    return {"yes": True, "no": False}[ID[name + "_CRITICAL"]]


KEY_USAGE = oid(ID["KEY_USAGE"])
EXTENDED_KEY_USAGE = oid(ID["EXTENDED_KEY_USAGE"])
SUBJECT_ALT_NAME = oid(ID["SUBJECT_ALT_NAME"])
SUBJECT_KEY_ID = oid(ID["SUBJECT_KEY_ID"])
AUTHORITY_KEY_ID = oid(ID["AUTHORITY_KEY_ID"])
SCT_LIST = oid(ID["SCT_LIST"])
#: The last of Fulcio's older extensions (raw text) and the range of its newer ones (one
#: UTF8String each): from the table.
FULCIO_OLDER = range(1, int(ID["FULCIO_OLDER_LAST"]) + 1)
FULCIO_NEWER = range(int(ID["FULCIO_FIRST"]), int(ID["FULCIO_LAST"]) + 1)
#: Fulcio's extensions a leaf may carry, each with its number.
FULCIO = {oid(f"{ID['FULCIO_ARC']}.{n}"): n for n in (*FULCIO_OLDER, *FULCIO_NEWER)}
#: The older issuer (raw text) and the issuer (a UTF8String), which must agree.
OLDER_ISSUER, ISSUER = 1, 8
KEY_USAGE_VALUE = bytes.fromhex("03020780")
CODE_SIGNING_VALUE = bytes.fromhex(ID["CODE_SIGNING_VALUE"])
#: Printable ASCII text, one character or more: a Fulcio extension's text (VF-10).
_TEXT = re.compile(rb"[\x20-\x7e]+")
#: The one form of the certificate's identity URI (VF-8).
IDENTITY_URI = re.compile(r"https://[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*/[A-Za-z0-9\-._~/@:+=]+")


@dataclass(frozen=True)
class Leaf:
    """What the profile reads of a leaf in its form."""
    not_before: int
    not_after: int
    identity: str
    scts: bytes | None
    #: Fulcio's extensions in their form: the number of each to its text.
    fulcio: dict


def _on_curve(point: bytes) -> bool:
    x, y = int.from_bytes(point[1:33], "big"), int.from_bytes(point[33:], "big")
    return x < _P and y < _P and (y * y - (x * x * x - 3 * x + _B)) % _P == 0


def _utc_time(element: Element) -> int:
    found = _UTC_TIME.fullmatch(element.value) if element.tag == 0x17 else None
    if not found:
        raise DerError("a validity time that is not a UTCTime of YYMMDDHHMMSSZ")
    year, month, day, hour, minute, second = (int(g) for g in found.groups())
    try:
        when = dt.datetime(year + (1900 if year >= 50 else 2000), month, day, hour, minute,
                           second, tzinfo=dt.timezone.utc)
    except ValueError:
        raise DerError("a validity time that names no instant") from None
    return int(when.timestamp())


def _name(element: Element) -> None:
    names = items(element, 0x30)
    if not 1 <= len(names) <= LEAF_ISSUER_MAX_NAMES:
        raise DerError("an issuer of no name or too many names")
    for name in names:
        attributes = items(name, 0x31)
        if len(attributes) != 1:
            raise DerError("an issuer name of other than one attribute")
        parts = items(attributes[0], 0x30)
        if len(parts) != 2:
            raise DerError("an issuer attribute not in its form")
        _oid_well_formed(parts[0])
        text = parts[1]
        if text.tag not in (0x13, 0x0C) or not _NAME_TEXT.fullmatch(text.value):
            raise DerError("an issuer attribute's value not in its form")


def name_of(der: bytes, which: str) -> bytes:
    """The exact DER bytes of a certificate's ``issuer`` or ``subject`` name, read by this
    reader (the version is optional, as in any X.509 certificate). Raises
    :class:`DerError` when the certificate does not read so far."""
    tbs = items(one(der, 0x30))
    if not tbs or tbs[0].tag != 0x30:
        raise DerError("the certificate has no to-be-signed part")
    parts = items(tbs[0])
    at = 1 if parts and parts[0].tag == 0xA0 else 0
    names = parts[at + 2:at + 5]
    if len(names) != 3 or any(p.tag != 0x30 for p in (names[0], names[2])):
        raise DerError("the to-be-signed part has no issuer and subject")
    return names[0].whole if which == "issuer" else names[2].whole


def read_leaf(der: bytes, *, log_form: bool) -> Leaf:
    """The leaf in its profile (VF-8, VF-10), or :class:`DerError` saying why not."""
    whole = items(one(der, 0x30))
    if len(whole) != 3:
        raise DerError("the certificate is not three elements")
    tbs, algorithm, signature = whole
    if algorithm.whole not in _ALGORITHM_IDS:
        raise DerError("the certificate's signature algorithm is not ecdsa-with-SHA256 or "
                       "-SHA384 without parameters")
    if signature.tag != 0x03 or not signature.value or signature.value[0] != 0:
        raise DerError("the certificate's signature is not a bit string of no unused bits")
    ecdsa_value(signature.value[1:])
    parts = items(tbs, 0x30)
    if [p.tag for p in parts] != [0xA0, 0x02, 0x30, 0x30, 0x30, 0x30, 0x30, _EXTENSIONS_TAG]:
        raise DerError("the to-be-signed part is not version, serial, algorithm, issuer, "
                       "validity, subject, key and extensions")
    version, serial, inner, issuer, validity, subject, key, extensions = parts
    if version.value != _VERSION:
        raise DerError("the version is not 3")
    integer(serial, most=LEAF_SERIAL_MAX_BYTES)
    if inner.whole != algorithm.whole:
        raise DerError("the two signature algorithms differ")
    _name(issuer)
    times = items(validity, 0x30)
    if len(times) != 2:
        raise DerError("the validity is not two times")
    not_before, not_after = _utc_time(times[0]), _utc_time(times[1])
    if not_before > not_after:
        raise DerError("the validity's notBefore is after its notAfter")
    if subject.whole != b"\x30\x00":
        raise DerError("the subject is not the empty name")
    if len(key.whole) != 91 or not key.whole.startswith(_SPKI_PREFIX) \
            or key.whole[26] != 0x04 or not _on_curve(key.whole[26:]):
        raise DerError("the key is not an uncompressed P-256 point on the curve")
    identity, scts, fulcio = _extensions(one(extensions.value, 0x30), log_form=log_form)
    return Leaf(not_before, not_after, identity, scts, fulcio)


def _fulcio_text(number: int, value: bytes) -> str:
    """The text of Fulcio's extension ``number`` in its one form (VF-10): raw printable
    ASCII for the older ones, one DER UTF8String of printable ASCII for the others."""
    if number not in FULCIO_OLDER:
        value = one(value, 0x0C).value
    if not _TEXT.fullmatch(value):
        raise DerError(f"Fulcio's extension .1.{number} is not one or more characters of "
                       "printable ASCII in its one form")
    return value.decode("ascii")


def _extensions(block: Element, *, log_form: bool) -> tuple[str, bytes | None, dict]:
    found: dict[bytes, tuple[bool, bytes]] = {}
    listed = items(block, 0x30)
    if not listed:
        raise DerError("no extension")
    for extension in listed:
        parts = items(extension, 0x30)
        if len(parts) == 3 and parts[1].tag == 0x01 and parts[1].value == b"\xff":
            critical = True
        elif len(parts) == 2:
            critical = False
        else:
            raise DerError("an extension not in its form (a critical flag other than TRUE)")
        name, value = parts[0], parts[-1]
        if name.tag != 0x06 or value.tag != 0x04:
            raise DerError("an extension not in its form")
        if name.whole in found:
            raise DerError("an extension twice")
        found[name.whole] = (critical, value.value)
    wanted = {KEY_USAGE: _critical("KEY_USAGE"), EXTENDED_KEY_USAGE: _critical("EXTENDED_KEY_USAGE"),
              SUBJECT_ALT_NAME: _critical("SUBJECT_ALT_NAME"), SUBJECT_KEY_ID: _critical("SUBJECT_KEY_ID"),
              AUTHORITY_KEY_ID: _critical("AUTHORITY_KEY_ID"), SCT_LIST: _critical("SCT_LIST")}
    fulcio: dict[int, str] = {}
    for name, (critical, value) in found.items():
        if name in FULCIO:
            older = FULCIO[name] in FULCIO_OLDER
            if critical != _critical("FULCIO_OLDER" if older else "FULCIO"):
                raise DerError("a Fulcio extension marked critical")
            fulcio[FULCIO[name]] = _fulcio_text(FULCIO[name], value)
            continue
        if name not in wanted:
            raise DerError("an extension the leaf profile does not name")
        if critical != wanted[name]:
            raise DerError("an extension whose critical flag is not the profile's")
    for name in (KEY_USAGE, EXTENDED_KEY_USAGE, SUBJECT_ALT_NAME, AUTHORITY_KEY_ID):
        if name not in found:
            raise DerError("no key usage, extended key usage, subject alternative name or "
                           "authority key identifier")
    if found[KEY_USAGE][1] != KEY_USAGE_VALUE:
        raise DerError("the key usage is not digital signature alone")
    if found[EXTENDED_KEY_USAGE][1] != CODE_SIGNING_VALUE:
        raise DerError("the extended key usage is not code signing alone")
    if SUBJECT_KEY_ID in found:
        value = one(found[SUBJECT_KEY_ID][1], 0x04).value
        if not 1 <= len(value) <= LEAF_KEY_ID_MAX_BYTES:
            raise DerError("a subject key identifier empty or too long")
    inner = items(one(found[AUTHORITY_KEY_ID][1], 0x30))
    if len(inner) != 1 or inner[0].tag != 0x80 \
            or not 1 <= len(inner[0].value) <= LEAF_KEY_ID_MAX_BYTES:
        raise DerError("an authority key identifier other than one key identifier")
    names = items(one(found[SUBJECT_ALT_NAME][1], 0x30))
    if len(names) != 1 or names[0].tag != _URI_NAME_TAG:
        raise DerError("the subject alternative name is not exactly one URI (VF-8)")
    try:
        identity = names[0].value.decode("ascii")
    except UnicodeDecodeError:
        raise DerError("the identity URI is not in its form (VF-8)") from None
    if not IDENTITY_URI.fullmatch(identity):
        raise DerError("the identity URI is not in its form (VF-8)")
    if log_form != (SCT_LIST in found):
        raise DerError("a signed certificate timestamp list in the timestamp form, or none in "
                       "the log form (VF-11)")
    if OLDER_ISSUER in fulcio and fulcio.get(ISSUER) != fulcio[OLDER_ISSUER]:
        raise DerError("the older issuer extension .1.1 is not beside an equal .1.8")
    return identity, (found[SCT_LIST][1] if SCT_LIST in found else None), fulcio


# -- the signed certificate timestamp (VF-11) --------------------------------------------------

def read_sct(value: bytes, log_ids: Iterable[bytes]) -> int:
    """The time, in milliseconds, of the one signed certificate timestamp the extension's
    ``value`` holds, from a log of ``log_ids``; :class:`DerError` otherwise."""
    listed = one(value, 0x04).value
    if len(listed) < 4 or int.from_bytes(listed[:2], "big") != len(listed) - 2:
        raise DerError("the timestamp list's length is not its own (VF-11)")
    size = int.from_bytes(listed[2:4], "big")
    sct = listed[4:]
    if size != len(sct):
        raise DerError("the timestamp list does not hold exactly one timestamp (VF-11)")
    if len(sct) < 47 or sct[0] != 0:
        raise DerError("the timestamp is not of version 0 (VF-11)")
    if sct[1:33] not in set(log_ids):
        raise DerError("the timestamp is from a log that is not pinned (VF-11)")
    if sct[41:43] != b"\x00\x00":
        raise DerError("the timestamp carries extensions (VF-11)")
    if sct[43:45] != b"\x04\x03":
        raise DerError("the timestamp is not signed with ECDSA and SHA-256 (VF-11)")
    if 47 + int.from_bytes(sct[45:47], "big") != len(sct):
        raise DerError("the timestamp's signature length is not its own (VF-11)")
    ecdsa_value(sct[47:])
    return int.from_bytes(sct[33:41], "big")


# -- the signed timestamp (VF-12) --------------------------------------------------------------

SIGNED_DATA = oid(ID["SIGNED_DATA"])
TST_INFO = oid(ID["TST_INFO"])
DIGESTS = {oid(ID["SHA256_ALGORITHM"]): hashlib.sha256,
           oid(ID["SHA384_ALGORITHM"]): hashlib.sha384,
           oid(ID["SHA512_ALGORITHM"]): hashlib.sha512}
_CMS_VERSION = bytes([int(ID["CMS_VERSION"])])
_TST_INFO_VERSION = bytes([0x02, 0x01, int(ID["TST_INFO_VERSION"])])
#: The leaf's extensions, ``[3]`` (constructed, context-specific), and a URI general name,
#: ``[6]`` (primitive, context-specific): their tag numbers are in the table (VF-10).
_EXTENSIONS_TAG = 0xA0 | int(ID["LEAF_EXTENSIONS_TAG"])
_URI_NAME_TAG = 0x80 | int(ID["URI_NAME_TAG"])
_GEN_TIME = re.compile(rb"([0-9]{4})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})"
                       rb"(?:\.[0-9]{0,%d}[1-9])?Z" % (GEN_TIME_FRACTION_MAX_DIGITS - 1))


def _digest_algorithm(element: Element):
    parts = items(element, 0x30)
    if not parts or parts[0].whole not in DIGESTS \
            or not (len(parts) == 1 or (len(parts) == 2 and parts[1].whole == b"\x05\x00")):
        raise DerError("a digest algorithm other than SHA-256, SHA-384 or SHA-512 (VF-12)")
    return DIGESTS[parts[0].whole]


def read_timestamp(token: bytes, signature: bytes) -> int:
    """The ``genTime``, in whole seconds, of the time-stamp token over the envelope's
    ``signature`` (VF-12); :class:`DerError` otherwise."""
    outer = items(one(token, 0x30))
    if len(outer) != 2 or outer[0].whole != SIGNED_DATA or outer[1].tag != 0xA0:
        raise DerError("the token is not signed data (VF-12)")
    parts = items(one(outer[1].value, 0x30))
    tags = [p.tag for p in parts]
    if tags not in ([0x02, 0x31, 0x30, 0x31], [0x02, 0x31, 0x30, 0xA0, 0x31]):
        raise DerError("the signed data is not in its form (VF-12)")
    if parts[0].value != _CMS_VERSION:
        raise DerError("the signed data is not of version 3 (VF-12)")
    algorithms = items(parts[1])
    if len(algorithms) != 1:
        raise DerError("the signed data has other than one digest algorithm (VF-12)")
    _digest_algorithm(algorithms[0])
    if len(items(parts[-1])) != 1 or items(parts[-1])[0].tag != 0x30:
        raise DerError("the signed data has other than one signer (VF-12)")
    content = items(parts[2])
    if len(content) != 2 or content[0].whole != TST_INFO or content[1].tag != 0xA0:
        raise DerError("the signed data's content is not time-stamp information (VF-12)")
    info = items(one(one(content[1].value, 0x04).value, 0x30))
    if len(info) < 5 or info[0].whole != _TST_INFO_VERSION:
        raise DerError("the time-stamp information is not of version 1 (VF-12)")
    _oid_well_formed(info[1])
    imprint = items(info[2], 0x30)
    if len(imprint) != 2 or imprint[1].tag != 0x04:
        raise DerError("the message imprint is not in its form (VF-12)")
    digest = _digest_algorithm(imprint[0])
    if imprint[1].value != digest(signature).digest():
        raise DerError("the message imprint is not the digest of the envelope's signature "
                       "(VF-12)")
    integer(info[3], most=LEAF_SERIAL_MAX_BYTES)
    found = _GEN_TIME.fullmatch(info[4].value) if info[4].tag == 0x18 else None
    if not found:
        raise DerError("genTime is not in its form (VF-12)")
    order = {0x30: 0, 0x01: 1, 0x02: 2, 0xA0: 3}
    last = -1
    for element in info[5:]:
        rank = order.get(element.tag)
        if rank is None or rank <= last:
            raise DerError("the time-stamp information holds an element out of its form "
                           "(VF-12)")
        last = rank
        if element.tag == 0x01 and element.value != b"\xff":
            raise DerError("ordering is not written TRUE (VF-12)")
        if element.tag == 0x02:
            value = element.value
            if not value or (len(value) > 1 and ((value[0] == 0 and value[1] < 0x80)
                                                 or (value[0] == 0xFF and value[1] >= 0x80))):
                raise DerError("the nonce is not in its form (VF-12)")
    year, month, day, hour, minute, second = (int(g) for g in found.groups())
    if year < 1970:
        raise DerError("genTime is before 1970 (VF-12)")
    try:
        when = dt.datetime(year, month, day, hour, minute, second, tzinfo=dt.timezone.utc)
    except ValueError:
        raise DerError("genTime names no instant (VF-12)") from None
    return int(when.timestamp())


# -- the bundle ---------------------------------------------------------------------------------

def leaf_claims(der: bytes, *, log_form: bool) -> tuple[str, dict] | None:
    """The identity URI and Fulcio's extensions (number to text) of a leaf in its profile,
    read by this module's own reader; None when the leaf is not in its profile. Never
    raises."""
    try:
        leaf = read_leaf(der, log_form=log_form)
    except (DerError, IndexError, ValueError):
        return None
    return leaf.identity, dict(leaf.fulcio)


def bundle_problem(bundle: Any, *, ct_log_ids: Iterable[bytes]) -> str | None:
    """Why the leaf of a bundle in its profile (RF-13) departs from the leaf profile, or a
    time it carries lies outside the leaf's validity (VF-8, VF-10 to VF-12), or None. The
    bundle's form (log or timestamp) decides which timestamps it carries. Never raises."""
    try:
        material = bundle["verificationMaterial"]
        log_form = "tlogEntries" in material
        der = decode_base64(material["certificate"]["rawBytes"])
        leaf = read_leaf(der, log_form=log_form)
        if log_form:
            times = [int(material["tlogEntries"][0]["integratedTime"]),
                     read_sct(leaf.scts, ct_log_ids) // 1000]
        else:
            token = decode_base64(material["timestampVerificationData"]["rfc3161Timestamps"][0]
                                  ["signedTimestamp"])
            signature = decode_base64(bundle["dsseEnvelope"]["signatures"][0]["sig"])
            times = [read_timestamp(token, signature)]
        for when in times:
            if not leaf.not_before <= when <= leaf.not_after:
                return ("a time the bundle carries lies outside the leaf certificate's validity "
                        "(VF-10)")
    except DerError as exc:
        return f"the leaf certificate is not in its profile: {exc} (VF-10)"
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        return f"the leaf certificate cannot be read ({type(exc).__name__}) (VF-10)"
    return None


__all__ = ["bundle_problem", "leaf_claims", "read_leaf", "read_sct", "read_timestamp",
           "DerError", "IDENTITY_URI"]
