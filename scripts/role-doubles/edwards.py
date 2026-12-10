"""TEST ONLY: Ed25519 point arithmetic in plain Python, for the plane and issuer
test doubles and the role cases that need a key no table can catch.

Slow and not constant-time: it handles only public keys and test keys. It reads
an encoding leniently (y is taken modulo p), so that a non-canonical key can be
tested for what it is; :func:`is_canonical` says whether it was canonical.
"""
from __future__ import annotations

import hashlib

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)
IDENTITY = (0, 1, 1, 0)


def _recover_x(y: int, sign: int) -> int | None:
    xx = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P:
        x = x * SQRT_M1 % P
    if (x * x - xx) % P:
        return None
    if x == 0 and sign:
        return 0
    return P - x if x & 1 != sign else x


def decode(data: bytes):
    """The point an encoding names (y modulo p), or None when it is off the curve."""
    if len(data) != 32:
        return None
    value = int.from_bytes(data, "little")
    y, sign = (value & ((1 << 255) - 1)) % P, value >> 255
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % P)


def is_canonical(data: bytes) -> bool:
    value = int.from_bytes(data, "little")
    y, sign = value & ((1 << 255) - 1), value >> 255
    return len(data) == 32 and y < P and not (sign and _recover_x(y, sign) == 0)


def add(a, b):
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    aa = (y1 - x1) * (y2 - x2) % P
    bb = (y1 + x1) * (y2 + x2) % P
    cc = 2 * t1 * t2 * D % P
    dd = 2 * z1 * z2 % P
    e, f, g, h = bb - aa, dd - cc, dd + cc, bb + aa
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def mul(k: int, point):
    out = IDENTITY
    while k:
        if k & 1:
            out = add(out, point)
        point = add(point, point)
        k >>= 1
    return out


def encode(point) -> bytes:
    x, y, z, _ = point
    zi = pow(z, P - 2, P)
    x, y = x * zi % P, y * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def is_identity(point) -> bool:
    return encode(point) == encode(IDENTITY)


BASE = decode((4 * pow(5, P - 2, P) % P).to_bytes(32, "little"))
#: The point of order two: (0, -1).
ORDER_TWO = (0, P - 1, 1, 0)


def is_small_order(data: bytes) -> bool:
    point = decode(data)
    return point is not None and is_identity(mul(8, point))


def in_prime_subgroup(data: bytes) -> bool:
    point = decode(data)
    return point is not None and is_identity(mul(L, point))


def _secret(seed: bytes) -> tuple[int, bytes]:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def _k(r_enc: bytes, a_enc: bytes, message: bytes) -> int:
    return int.from_bytes(hashlib.sha512(r_enc + a_enc + message).digest(), "little") % L


def verify(public: bytes, signature: bytes, message: bytes) -> bool:
    """Cofactorless Ed25519 verification, reading the key leniently."""
    point, r = decode(public), decode(signature[:32]) if len(signature) == 64 else None
    if point is None or r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False
    k = _k(signature[:32], public, message)
    return encode(mul(s, BASE)) == encode(add(r, mul(k, point)))


def mixed_order_key(seed: bytes, message: bytes) -> tuple[bytes, bytes]:
    """TEST ONLY: a canonical public key that is the honest key of ``seed`` plus the
    point of order two, and a signature over ``message`` that verifies under it
    (the nonce is chosen so that the challenge is even)."""
    a, prefix = _secret(seed)
    mixed = encode(add(mul(a, BASE), ORDER_TWO))
    for counter in range(256):
        r = int.from_bytes(hashlib.sha512(prefix + bytes([counter]) + message).digest(),
                           "little") % L
        r_enc = encode(mul(r, BASE))
        k = _k(r_enc, mixed, message)
        if k % 2 == 0:
            s = (r + k * a) % L
            return mixed, r_enc + s.to_bytes(32, "little")
    raise ValueError("no even challenge found")
