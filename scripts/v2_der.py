"""TEST ONLY: small DER helpers for building and editing the vectors' certificates and
signed timestamps byte by byte (scripts/v2_mock_sigstore.py, scripts/build-v2-vectors.py).

``tlv`` writes one tag, length and value; ``children`` splits a constructed value into its
elements as raw bytes, so a vector can change one element and write the rest back exactly.
Nothing here checks a profile: that is the verifier's own reader (``ztip.v2.leaf``).
"""

from __future__ import annotations


def length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    size = (n.bit_length() + 7) // 8
    return bytes([0x80 | size]) + n.to_bytes(size, "big")


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + length(len(value)) + value


def seq(*items: bytes) -> bytes:
    return tlv(0x30, b"".join(items))


def set_of(*items: bytes) -> bytes:
    return tlv(0x31, b"".join(items))


def integer(n: int) -> bytes:
    size = max(1, (n.bit_length() + 8) // 8) if n >= 0 else (n.bit_length() + 8) // 8 + 1
    return tlv(0x02, n.to_bytes(size, "big", signed=True))


def oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    body = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        body += bytes(reversed(chunk))
    return tlv(0x06, bytes(body))


def octet(value: bytes) -> bytes:
    return tlv(0x04, value)


def explicit(number: int, value: bytes) -> bytes:
    return tlv(0xA0 | number, value)


def generalized_time(text: str) -> bytes:
    return tlv(0x18, text.encode("ascii"))


def read(data: bytes, at: int = 0) -> tuple[int, int, int]:
    """(tag, start of value, end of value) of the element at ``at``; DER lengths only."""
    tag = data[at]
    first = data[at + 1]
    if first < 0x80:
        return tag, at + 2, at + 2 + first
    size = first & 0x7F
    n = int.from_bytes(data[at + 2:at + 2 + size], "big")
    return tag, at + 2 + size, at + 2 + size + n


def children(value: bytes) -> list[bytes]:
    """The elements of a constructed value's content, each as raw bytes."""
    out, at = [], 0
    while at < len(value):
        _, start, end = read(value, at)
        out.append(value[at:end])
        at = end
    return out


def content(element: bytes) -> bytes:
    _, start, end = read(element)
    return element[start:end]


def rewrap(element: bytes, items: list[bytes]) -> bytes:
    """``element`` (one constructed element) with its content replaced by ``items``."""
    return tlv(element[0], b"".join(items))
