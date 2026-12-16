"""TEST DOUBLE helpers: the P-256 checks a conforming plane makes before it enrolls a key.

A key is read only in its one form: the 91-byte SubjectPublicKeyInfo whose 27-byte prefix
is compared whole (algorithm, curve, bit string and the uncompressed point's form byte),
both coordinates below the field prime and the point on the curve. A proof of possession is
a signature in its one form: canonical DER, every length short, each integer positive and
shortest, nothing after the sequence, r and s below n and a low S. Only then does the
library check the signature, given the key as its coordinates. Written apart from the
reference package, from the key algorithms table of docs/v2/verifier.md.
"""
from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551


def coordinates(raw: bytes) -> tuple[int, int] | None:
    """x and y of the key, read without its form checked (for a faulty double)."""
    if len(raw) != len(PREFIX) + 64:
        return None
    return (int.from_bytes(raw[len(PREFIX):len(PREFIX) + 32], "big"),
            int.from_bytes(raw[len(PREFIX) + 32:], "big"))


def is_valid_key(raw: bytes) -> bool:
    """The key in its one form, its point on the curve."""
    xy = coordinates(raw)
    if xy is None or raw[:len(PREFIX)] != PREFIX:
        return False
    x, y = xy
    return x < P and y < P and (y * y - (x ** 3 - 3 * x + B)) % P == 0


def _integers(sig: bytes) -> tuple[int, int] | None:
    if len(sig) < 2 or sig[0] != 0x30 or sig[1] >= 0x80 or sig[1] != len(sig) - 2:
        return None
    rest, values = sig[2:], []
    for _ in range(2):
        if len(rest) < 2 or rest[0] != 0x02 or not 0 < rest[1] < 0x80 or len(rest) < 2 + rest[1]:
            return None
        body = rest[2:2 + rest[1]]
        if body[0] & 0x80 or (body[0] == 0 and (len(body) == 1 or not body[1] & 0x80)):
            return None
        values.append(int.from_bytes(body, "big"))
        rest = rest[2 + rest[1]:]
    if rest:
        return None
    return values[0], values[1]


def verify(raw: bytes, sig: bytes, message: bytes, *, any_s: bool = False) -> bool:
    """The signature in its one form, and the library verifying it under the key's point.
    With ``any_s`` (a faulty double) a high S is taken too."""
    values = _integers(sig)
    xy = coordinates(raw)
    if values is None or xy is None:
        return False
    r, s = values
    if not (0 < r < N and 0 < s < N) or (s > N - s and not any_s):
        return False
    try:
        key = ec.EllipticCurvePublicNumbers(xy[0], xy[1], ec.SECP256R1()).public_key()
        key.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return False
    return True
