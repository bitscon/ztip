"""Ed25519 public keys a verifier must refuse: small-order and non-canonical encodings.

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

#: Every encoding a verifier refuses, and their key ids (``SHA256:<hex>``), so that a
#: list naming keys by id can be checked too.
UNSAFE_KEYS = frozenset(SMALL_ORDER_ENCODINGS + NON_CANONICAL_ENCODINGS)
UNSAFE_KEY_IDS = frozenset("SHA256:" + hashlib.sha256(k).hexdigest() for k in UNSAFE_KEYS)

#: The reason given wherever such a key is refused.
UNSAFE_KEY_REASON = "a small-order or non-canonical Ed25519 public key"


def is_unsafe_key(raw: Any) -> bool:
    """True when ``raw`` is one of the refused encodings."""
    return isinstance(raw, (bytes, bytearray)) and bytes(raw) in UNSAFE_KEYS


def is_unsafe_key_id(value: Any) -> bool:
    """True when ``value`` is the key id of one of the refused encodings."""
    return isinstance(value, str) and value in UNSAFE_KEY_IDS
