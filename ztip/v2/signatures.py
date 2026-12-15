"""Ed25519 signatures over the DSSE pre-authentication encoding.

Every signature ZTIP itself defines is Ed25519 (RFC 8032) over DSSE's
pre-authentication encoding (PAE) of the envelope's payload type and the
payload's exact bytes: the gate key's at early warning and level 1, and the
plane's acceptance and level-2 witness keys' everywhere. Verification uses the
``cryptography`` package (OpenSSL's Ed25519), the package's one runtime
dependency for signatures; nothing here signs.

A public key is the raw 32 bytes RFC 8032 defines. A small-order or
non-canonical key (:mod:`ztip.v2.keys`) is never loaded and never verifies
anything: with one, a trivial signature would verify for any message. A key's id is
``SHA256:<hex of the SHA-256 of those bytes>``, the form the gate-key enrollment
and the witness statement use. A ``keyid`` in an envelope is never used to pick
or skip a key (DSSE says it must not be used for security decisions): every
signature entry is tried against every key trusted for the line's role, at most
``MAX_SIGNATURES`` entries per line.

Nothing here raises on the content of an envelope or a key file: what cannot be
read does not verify.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from typing import Any, Iterable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .keys import (
    NON_CANONICAL_ENCODINGS,
    SMALL_ORDER_ENCODINGS,
    UNSAFE_KEY_IDS,
    UNSAFE_KEY_REASON,
    UNSAFE_KEYS,
    is_unsafe_key,
)
from .limits import (IDENTIFIERS, MAX_KEY_FILE_BYTES, MAX_SIGNATURES, PUBLIC_KEY_BYTES,
                     SHA256_HEX_LENGTH, SIGNATURE_BYTES)
from .receipt import decode_base64

_FINGERPRINT = re.compile(r"SHA256:[0-9a-f]{%d}" % SHA256_HEX_LENGTH)


class KeyFormatError(ValueError):
    """A key file is not one Ed25519 public key."""


def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE v1 pre-authentication encoding: ``DSSEv1 SP LEN(type) SP type SP
    LEN(body) SP body``, lengths in ASCII decimal, the type as UTF-8."""
    kind = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)


def key_id(raw: bytes) -> str:
    """``SHA256:<hex>`` of a raw public key."""
    return "SHA256:" + hashlib.sha256(raw).hexdigest()


def is_key_id(value: Any) -> bool:
    return isinstance(value, str) and _FINGERPRINT.fullmatch(value) is not None


#: The one form of a key file's PEM block (VF-7): the first line, base64 lines, the last line,
#: each line before the last ending in LF or CR LF.
_PEM_BLOCK = re.compile(rb"-----BEGIN PUBLIC KEY-----\r?\n((?:[A-Za-z0-9+/=]+\r?\n)+)"
                        rb"-----END PUBLIC KEY-----")
#: The DER an Ed25519 SubjectPublicKeyInfo begins with, before its 32-byte key.
ED25519_SPKI_PREFIX = bytes.fromhex(IDENTIFIERS["ED25519_SPKI_PREFIX"])


def _pem_block_key(text: bytes) -> bytes:
    """The raw key of a PEM ``PUBLIC KEY`` block in the one form VF-7 gives, read by this
    module itself: base64 lines of 64 characters, the last one 64 or fewer, no empty line,
    header or white space inside, decoding to the 44 bytes of an Ed25519
    SubjectPublicKeyInfo. Raises :class:`KeyFormatError` for anything else."""
    found = _PEM_BLOCK.fullmatch(text)
    if found is None:
        raise KeyFormatError("a key file holds exactly one PEM PUBLIC KEY block in its one form "
                             "and nothing else but white space (VF-7)")
    lines = found.group(1).replace(b"\r\n", b"\n").split(b"\n")[:-1]
    if any(len(line) != 64 for line in lines[:-1]) or len(lines[-1]) > 64:
        raise KeyFormatError("the PEM block's base64 is not in lines of 64 characters (VF-7)")
    joined = b"".join(lines)
    try:
        der = base64.b64decode(joined, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise KeyFormatError("the PEM block's base64 is not in its one form (VF-7)") from exc
    if base64.b64encode(der) != joined:
        raise KeyFormatError("the PEM block's base64 is not in its one form (VF-7)")
    if len(der) != len(ED25519_SPKI_PREFIX) + PUBLIC_KEY_BYTES \
            or not der.startswith(ED25519_SPKI_PREFIX):
        raise KeyFormatError("the PEM public key is not an Ed25519 key (VF-7)")
    return der[len(ED25519_SPKI_PREFIX):]


def load_public_key(data: bytes) -> bytes:
    """The raw 32-byte Ed25519 public key in a key file.

    Two forms are read: a PEM ``PUBLIC KEY`` block (SubjectPublicKeyInfo, as
    ``openssl pkey -pubout`` writes it) holding an Ed25519 key, or one line of
    standard base64 of the raw 32 bytes (the form the enrollment's
    ``key.publicKey`` uses). Raises :class:`KeyFormatError` for anything else,
    and for a small-order or non-canonical key.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise KeyFormatError("a key file is bytes")
    data = bytes(data)
    if len(data) > MAX_KEY_FILE_BYTES:
        raise KeyFormatError(f"a key file is at most {MAX_KEY_FILE_BYTES} bytes")
    # White space is space, tab, CR and LF only, and a line ends in LF or CR LF (VF-7).
    if re.search(rb"\r(?!\n)", data):
        raise KeyFormatError("a key file's lines end in LF or CR LF, never CR alone (VF-7)")
    text = data.strip(b" \t\r\n")
    if text.startswith(b"-----BEGIN PUBLIC KEY-----"):
        raw = _pem_block_key(text)
    else:
        try:
            raw = base64.b64decode(text, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise KeyFormatError("neither a PEM public key nor base64 of 32 bytes") from exc
        if len(raw) != PUBLIC_KEY_BYTES:
            raise KeyFormatError(f"base64 of {len(raw)} bytes, not {PUBLIC_KEY_BYTES}")
        if base64.b64encode(raw) != text:
            raise KeyFormatError("the raw key's base64 is not in its one form (VF-7)")
    if is_unsafe_key(raw):
        raise KeyFormatError(f"{UNSAFE_KEY_REASON}: refused")
    return raw


def verify(raw_key: Any, signature: Any, message: bytes) -> bool:
    """True when ``signature`` is a valid Ed25519 signature of ``message`` under the
    raw public key. False for anything that is not, including keys and
    signatures of the wrong length or type."""
    if not (isinstance(raw_key, bytes) and len(raw_key) == PUBLIC_KEY_BYTES
            and isinstance(signature, bytes) and len(signature) == SIGNATURE_BYTES):
        return False
    if is_unsafe_key(raw_key):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(raw_key).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


def envelope_message(envelope: Any) -> bytes | None:
    """The PAE bytes an envelope's signatures sign, or None when the envelope has
    no payload type string or no strict base64 payload."""
    if not isinstance(envelope, Mapping):
        return None
    payload_type = envelope.get("payloadType")
    payload = decode_base64(envelope.get("payload"))
    if not isinstance(payload_type, str) or payload is None:
        return None
    return pae(payload_type, payload)


def signatures_of(envelope: Any) -> list[bytes]:
    """The decoded ``sig`` values of an envelope's signature entries, at most
    ``MAX_SIGNATURES``; entries that cannot be decoded are left out. The
    ``keyid`` is not read."""
    entries = envelope.get("signatures") if isinstance(envelope, Mapping) else None
    if not isinstance(entries, list):
        return []
    found = []
    for entry in entries[:MAX_SIGNATURES]:
        sig = decode_base64(entry.get("sig")) if isinstance(entry, Mapping) else None
        if sig is not None:
            found.append(sig)
    return found


def signed_by(envelope: Any, keys: Mapping[str, Any]) -> list[str]:
    """The names of the keys in ``keys`` (name to raw key) under which at least one
    of the envelope's signatures verifies, in the order given. A line is valid for
    a role when the role's key is among them; other signatures are ignored."""
    message = envelope_message(envelope)
    if message is None:
        return []
    sigs = signatures_of(envelope)
    return [name for name, raw in keys.items()
            if raw is not None and any(verify(raw, sig, message) for sig in sigs)]


def distinct(keys: Iterable[Any]) -> bool:
    """True when no two of the given raw keys are the same key."""
    seen = [k for k in keys if k is not None]
    return len(seen) == len(set(seen))


__all__ = ["pae", "key_id", "is_key_id", "load_public_key", "verify", "envelope_message",
           "signatures_of", "signed_by", "distinct", "KeyFormatError", "is_unsafe_key",
           "SMALL_ORDER_ENCODINGS", "NON_CANONICAL_ENCODINGS", "UNSAFE_KEYS", "UNSAFE_KEY_IDS",
           "UNSAFE_KEY_REASON", "PUBLIC_KEY_BYTES", "SIGNATURE_BYTES"]
