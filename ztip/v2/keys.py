"""The keys ZTIP reads (Ed25519 and ECDSA P-256) and the ones a verifier must refuse.

Ed25519: small-order and non-canonical encodings are refused.

A public key whose point has small order (1, 2, 4 or 8) makes signature
verification meaningless: with the identity enrolled, the signature made of the
identity's encoding and 32 zero bytes verifies for any message under RFC 8032's
check, and OpenSSL (the ``cryptography`` package) accepts such a key. A
non-canonical encoding (a y coordinate at or above p = 2^255 - 19, or x = 0 with
the sign bit set) names a point that has another, canonical encoding, so two
key ids would stand for one key.

This is a fixed table of encodings, not curve arithmetic:

* :data:`SMALL_ORDER_ENCODINGS` are the eight canonical encodings of the points
  of order dividing 8 on the Ed25519 curve. Source: the small-order points listed by
  Chalkias, Garillot and Nikolaenko, "Taming the many EdDSAs" (SSR 2020, IACR
  ePrint 2020/1244), and the blocklist of libsodium's ``ge25519_has_small_order``
  (``crypto_core/ed25519/ref10/ed25519_ref10.c``; that list also carries some of
  the non-canonical encodings below). ``tests/test_v2_report_and_input_safety.py`` checks every
  entry against the test-only RFC 8032 arithmetic in the scripts folder (never
  part of this package): each decodes, re-encodes to itself, and has order 1,
  2, 4 or 8.
* :data:`NON_CANONICAL_ENCODINGS` are every encoding RFC 8032 section 5.1.3
  refuses to decode or decodes to a point that has another encoding: the 19 y
  values p to 2^255 - 1, each with either sign bit (38), and x = 0 with the sign
  bit set for y = 1 and y = p - 1 (2). Built by enumerating those integers,
  which is listing encodings, not computing on the curve.

An issuer MUST NOT enroll such a key, and a verifier MUST refuse one wherever a
key is loaded or named: trust-anchor files (bad input), the enrollment's gate key
and a revocation list naming one (``KEY_INVALID``).

ECDSA P-256 (VF-17 to VF-19): a key is the one SubjectPublicKeyInfo DER form, the
uncompressed point with both coordinates below the field prime and on the curve
(:func:`p256_point`; the cofactor is 1 and the uncompressed form cannot write the
point at infinity, so no other check is needed); a signature is canonical DER with
a low S (:func:`p256_signature`), both checked here before any library reads them.
"""

from __future__ import annotations

import hashlib
from typing import Any

#: p, the field prime of Ed25519 (RFC 8032 section 5.1), written as a shift.
_P = (1 << 255) - 19

SMALL_ORDER_ENCODINGS: tuple[bytes, ...] = tuple(bytes.fromhex(h) for h in (
    # order 1: the identity (0, 1)
    "0100000000000000000000000000000000000000000000000000000000000000",
    # order 2: (0, -1)
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    # order 4: (sqrt(-1), 0) and (-sqrt(-1), 0)
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0000000000000000000000000000000000000000000000000000000000000000",
    # order 8: the four points of exact order 8
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
))

NON_CANONICAL_ENCODINGS: tuple[bytes, ...] = tuple(
    (y | (sign << 255)).to_bytes(32, "little")
    for y in range(_P, 1 << 255) for sign in (0, 1)
) + tuple((y | (1 << 255)).to_bytes(32, "little") for y in (1, _P - 1))

#: Every encoding a verifier refuses, and their key ids (``ed25519:SHA256:<hex>``), so that
#: a list naming keys by id can be checked too.
UNSAFE_KEYS = frozenset(SMALL_ORDER_ENCODINGS + NON_CANONICAL_ENCODINGS)
UNSAFE_KEY_IDS = frozenset("ed25519:SHA256:" + hashlib.sha256(k).hexdigest()
                           for k in UNSAFE_KEYS)

#: The reason given wherever such a key is refused.
UNSAFE_KEY_REASON = "a small-order or non-canonical Ed25519 public key"


def is_unsafe_key(raw: Any) -> bool:
    """True when ``raw`` is one of the refused encodings."""
    return isinstance(raw, (bytes, bytearray)) and bytes(raw) in UNSAFE_KEYS


def is_unsafe_key_id(value: Any) -> bool:
    """True when ``value`` is the key id of one of the refused encodings."""
    return isinstance(value, str) and value in UNSAFE_KEY_IDS


# -- the two key algorithms (docs/v2/verifier.md, "Key algorithms") ------------------------

#: The algorithms a key may have, by the name the enrollment's ``key.algorithm`` and every
#: key id carry (VF-17, VF-20).
ED25519 = "ed25519"
P256 = "ecdsa-p256"
ALGORITHMS = (ED25519, P256)

#: The curve P-256 (FIPS 186-5, SP 800-186 section 3.2.1.3): the field's prime p, the
#: curve's b (its a is -3) and the order n of its group, which is prime (cofactor 1).
P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551


def _p256_prefix() -> bytes:
    from .limits import IDENTIFIERS
    return bytes.fromhex(IDENTIFIERS["P256_SPKI_PREFIX"])


def _p256_sizes() -> tuple[int, int, int]:
    from .limits import P256_COORDINATE_BYTES, P256_PUBLIC_KEY_BYTES, P256_SIGNATURE_MAX_BYTES
    return P256_PUBLIC_KEY_BYTES, P256_COORDINATE_BYTES, P256_SIGNATURE_MAX_BYTES


def p256_point(raw: Any) -> tuple[int, int] | None:
    """The point of a P-256 key in its one form (VF-17, VF-18): the 91-byte DER
    SubjectPublicKeyInfo with the fixed prefix, then x and y big-endian; both
    coordinates below p and the point on the curve. None for anything else. The
    uncompressed form has no encoding for the point at infinity."""
    size, coordinate, _ = _p256_sizes()
    prefix = _p256_prefix()
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != size \
            or bytes(raw[:len(prefix)]) != prefix or len(prefix) + 2 * coordinate != size:
        return None
    x = int.from_bytes(raw[len(prefix):len(prefix) + coordinate], "big")
    y = int.from_bytes(raw[len(prefix) + coordinate:], "big")
    if x >= P256_P or y >= P256_P:
        return None
    if (y * y - (x * x * x - 3 * x + P256_B)) % P256_P != 0:
        return None
    return x, y


def p256_signature(sig: Any) -> tuple[int, int] | None:
    """``(r, s)`` of a P-256 signature in its one form (VF-19): the DER SEQUENCE of two
    INTEGERs, every length in its short form, each integer positive and shortest, nothing
    after the sequence, r and s below n and s the smaller of s and n - s (low S). None
    for anything else."""
    _, _, longest = _p256_sizes()
    if not isinstance(sig, (bytes, bytearray)) or len(sig) > longest or len(sig) < 2:
        return None
    sig = bytes(sig)
    if sig[0] != 0x30 or sig[1] >= 0x80 or sig[1] != len(sig) - 2:
        return None
    rest, values = sig[2:], []
    for _ in range(2):
        if len(rest) < 2 or rest[0] != 0x02 or rest[1] >= 0x80 or rest[1] == 0 \
                or len(rest) < 2 + rest[1]:
            return None
        body = rest[2:2 + rest[1]]
        if body[0] & 0x80:      # negative
            return None
        if body[0] == 0 and (len(body) == 1 or not body[1] & 0x80):  # zero, or padded
            return None
        values.append(int.from_bytes(body, "big"))
        rest = rest[2 + len(body):]
    if rest:
        return None
    r, s = values
    if not (0 < r < P256_N and 0 < s < P256_N) or s > P256_N - s:
        return None
    return r, s


def algorithm_of(raw: Any) -> str | None:
    """The algorithm whose one form ``raw`` is a key in (an Ed25519 key's raw bytes, not
    one of the refused encodings; a P-256 key's SubjectPublicKeyInfo of a point on the
    curve), or None."""
    from .limits import PUBLIC_KEY_BYTES
    if isinstance(raw, (bytes, bytearray)) and len(raw) == PUBLIC_KEY_BYTES:
        return None if is_unsafe_key(raw) else ED25519
    return P256 if p256_point(raw) is not None else None


def is_key_of(algorithm: Any, raw: Any) -> bool:
    """True when ``raw`` is a key of ``algorithm`` in its one form (VF-17, VF-20)."""
    return isinstance(algorithm, str) and algorithm in ALGORITHMS \
        and algorithm_of(raw) == algorithm


#: The reason given wherever a key that is in no accepted form is refused.
INVALID_KEY_REASON = "a key that is no Ed25519 or P-256 key in its one form"
