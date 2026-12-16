"""ECDSA P-256 keys beside Ed25519 (VF-17 to VF-20): the one form of each key and
signature, read and checked by the verifier itself before any library sees them."""

from __future__ import annotations

import base64
import hashlib
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (decode_dss_signature,
                                                             encode_dss_signature)

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _v2_signed import S  # noqa: E402
from ztip.v2 import keys, signatures  # noqa: E402
from ztip.v2.limits import (IDENTIFIERS, P256_COORDINATE_BYTES,  # noqa: E402
                            P256_PUBLIC_KEY_BYTES, P256_SIGNATURE_MAX_BYTES)
from ztip.v2.model import TrustAnchors  # noqa: E402

PREFIX = bytes.fromhex(IDENTIFIERS["P256_SPKI_PREFIX"])
MESSAGE = b"a message"


def _spki(x: int, y: int, prefix: bytes = PREFIX) -> bytes:
    return prefix + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def _xy(raw: bytes) -> tuple[int, int]:
    return int.from_bytes(raw[-64:-32], "big"), int.from_bytes(raw[-32:], "big")


def _int(value: int, pad: bool = False) -> bytes:
    body = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    body = (b"\x00" if body[0] & 0x80 else b"") + body
    body = (b"\x00" if pad else b"") + body
    return b"\x02" + bytes([len(body)]) + body


def _seq(*parts: bytes) -> bytes:
    body = b"".join(parts)
    return b"\x30" + bytes([len(body)]) + body


@pytest.fixture(scope="module")
def key():
    return S.public(S.GATE_P256)


@pytest.fixture(scope="module")
def good(key):
    return S.sign(S.GATE_P256, MESSAGE)


@pytest.mark.requirement("VF-17")
def test_the_constants_name_the_one_form():
    assert len(PREFIX) + 2 * P256_COORDINATE_BYTES == P256_PUBLIC_KEY_BYTES == 91
    assert P256_SIGNATURE_MAX_BYTES == 71
    assert keys.ALGORITHMS == ("ed25519", "ecdsa-p256")
    # The prefix is the DER the library writes for any P-256 key.
    der = ec.derive_private_key(5, ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert der[:len(PREFIX)] == PREFIX and len(der) == P256_PUBLIC_KEY_BYTES


@pytest.mark.requirement("VF-18")
def test_a_point_on_the_curve_is_read_and_every_other_refused(key):
    x, y = _xy(key)
    assert keys.p256_point(key) == (x, y)
    assert keys.algorithm_of(key) == keys.P256
    assert keys.p256_point(_spki(x, y + 1)) is None              # off the curve
    assert keys.p256_point(_spki(x, keys.P256_P - y)) is not None  # the other root is a point
    assert keys.p256_point(_spki(x + keys.P256_P, y)) is None if x + keys.P256_P < 1 << 256 \
        else True
    assert keys.p256_point(_spki(0, 0)) is None
    assert keys.p256_point(key + b"\x00") is None
    assert keys.p256_point(key[:-1]) is None
    assert keys.p256_point(PREFIX[:-1] + b"\x03" + key[len(PREFIX):]) is None
    assert keys.p256_point("text") is None


@pytest.mark.requirement("VF-18")
def test_a_coordinate_at_or_above_the_prime_is_refused():
    # The smallest x with a point: x + p still fits in 32 bytes.
    for x in range(1, 100):
        rhs = (x ** 3 - 3 * x + keys.P256_B) % keys.P256_P
        y = pow(rhs, (keys.P256_P + 1) // 4, keys.P256_P)
        if y * y % keys.P256_P == rhs:
            break
    assert keys.p256_point(_spki(x, y)) == (x, y)
    assert keys.p256_point(_spki(x + keys.P256_P, y)) is None
    assert keys.p256_point(_spki(x, y + keys.P256_P)) is None if y + keys.P256_P < 1 << 256 \
        else True


@pytest.mark.requirement("VF-17")
def test_a_key_of_another_curve_or_form_is_no_key(key):
    other_oid = PREFIX.replace(bytes.fromhex("2a8648ce3d030107"), bytes.fromhex("2a8648ce3d030106"))
    assert keys.algorithm_of(other_oid + key[len(PREFIX):]) is None
    for curve in (ec.SECP384R1(), ec.SECP256K1()):
        der = ec.derive_private_key(5, curve).public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        assert keys.algorithm_of(der) is None
    compressed = ec.derive_private_key(5, ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
    assert keys.algorithm_of(compressed) is None
    assert keys.algorithm_of(key[len(PREFIX) - 1:]) is None   # the point alone
    assert keys.algorithm_of(S.public(S.GATE)) == keys.ED25519
    assert keys.is_key_of("ecdsa-p256", key) and not keys.is_key_of("ed25519", key)
    assert keys.is_key_of("ed25519", S.public(S.GATE))
    assert not keys.is_key_of("ecdsa-p256", S.public(S.GATE))
    assert not keys.is_key_of("ecdsa-p384", key)


@pytest.mark.requirement("VF-19")
def test_the_one_signature_form_verifies(key, good):
    assert keys.p256_signature(good) is not None
    assert signatures.verify(key, good, MESSAGE)
    assert not signatures.verify(key, good, MESSAGE + b"!")
    # A signature the library makes, its S made low, verifies too: no form of our own.
    priv = ec.derive_private_key(int.from_bytes(S.GATE_P256, "big"), ec.SECP256R1())
    r, s = decode_dss_signature(priv.sign(MESSAGE, ec.ECDSA(hashes.SHA256())))
    s = min(s, keys.P256_N - s)
    assert signatures.verify(key, encode_dss_signature(r, s), MESSAGE)


@pytest.mark.requirement("VF-19")
def test_every_other_signature_form_is_refused(key, good):
    r, s = keys.p256_signature(good)
    bad = {
        "high S": encode_dss_signature(r, keys.P256_N - s),
        "long-form length": b"\x30\x81" + good[1:],
        "padded r": _seq(_int(r, pad=True), _int(s)),
        "padded s": _seq(_int(r), _int(s, pad=True)),
        "trailing byte": good + b"\x00",
        "raw r and s": r.to_bytes(32, "big") + s.to_bytes(32, "big"),
        "r of zero": _seq(_int(0), _int(s)),
        "s of zero": _seq(_int(r), _int(0)),
        "r plus n": _seq(_int(r + keys.P256_N), _int(s)),
        "other tag": good[:2] + b"\x03" + good[3:],
        "short sequence": good[:-1],
        "empty": b"",
    }
    if r >> 255:
        bad["negative r"] = _seq(b"\x02\x20" + r.to_bytes(32, "big"), _int(s))
    for what, sig in bad.items():
        assert keys.p256_signature(sig) is None, what
        assert not signatures.verify(key, sig, MESSAGE), what
    # The library itself verifies the high-S twin: the check is ours.
    ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), key[len(PREFIX) - 1:]).verify(
        bad["high S"], MESSAGE, ec.ECDSA(hashes.SHA256()))


@pytest.mark.requirement("VF-19")
def test_a_signature_of_one_algorithm_never_verifies_under_the_other(key):
    ed = S.sign(S.GATE, MESSAGE)
    assert not signatures.verify(key, ed, MESSAGE)
    assert not signatures.verify(S.public(S.GATE), S.sign(S.GATE_P256, MESSAGE), MESSAGE)


@pytest.mark.requirement("VF-20")
def test_key_ids_name_their_algorithm(key):
    digest = hashlib.sha256(key).hexdigest()
    assert signatures.key_id(key) == "ecdsa-p256:SHA256:" + digest
    assert signatures.key_id(S.public(S.GATE)).startswith("ed25519:SHA256:")
    assert signatures.key_id_algorithm("ecdsa-p256:SHA256:" + digest) == "ecdsa-p256"
    for bad in ("SHA256:" + digest, "ecdsa-p384:SHA256:" + digest, "ECDSA-P256:SHA256:" + digest,
                "ecdsa-p256:SHA256:" + digest + "\n", "ecdsa-p256:sha256:" + digest):
        assert signatures.key_id_algorithm(bad) is None, bad


@pytest.mark.requirement("VF-7")
@pytest.mark.requirement("VF-17")
def test_a_p256_key_file_is_read_in_both_forms_and_nothing_else(key):
    assert signatures.load_public_key(S.public_pem(S.GATE_P256)) == key
    assert signatures.load_public_key(base64.b64encode(key) + b"\n") == key
    x, y = _xy(key)
    for raw in (_spki(x, y + 1), key + b"\x00", key[len(PREFIX) - 1:]):
        with pytest.raises(ValueError):
            signatures.load_public_key(base64.b64encode(raw) + b"\n")


@pytest.mark.requirement("VF-17")
def test_trust_anchors_take_either_algorithm_and_refuse_a_bad_key(key):
    assert TrustAnchors(plane_key=key).plane_key == key
    assert TrustAnchors(plane_key=S.public(S.PLANE), witness_key=key).witness_key == key
    x, y = _xy(key)
    with pytest.raises(ValueError):
        TrustAnchors(plane_key=_spki(x, y + 1))


# -- a plane signs each acceptance and key-change entry once (AC-9) ------------------------

@pytest.mark.requirement("AC-9")
def test_the_documents_ask_a_plane_to_sign_once_and_a_copy_signed_again_fails_a_link():
    """The duty is a plane's storage, which no run of a verifier shows; what a copy signed
    again gets is held by two vectors: no fork, but not the line a link names."""
    from ztip.v2 import conformance

    root = Path(__file__).resolve().parents[1]
    text = " ".join((root / "docs" / "v2" / "acceptance-v1.md").read_text("utf-8").split())
    assert "A plane MUST sign every line it signs once (each enrollment, witness line, " \
        "acceptance, key-change entry and revocation list)" in text
    assert "same seq it is a fork (`CONFLICTING_RECEIPTS`)" in text
    algorithms = " ".join((root / "docs" / "v2" / "verifier.md").read_text("utf-8").split())
    assert "changes no verdict" not in algorithms
    vectors = {v["id"]: v for v in conformance.load_manifest(root / "vectors" / "v2")}
    for fmt in ("sha1", "sha256"):
        resigned = vectors[f"settled-p256-chain-previous-resigned-{fmt}"]["expect"]
        assert (resigned["verdict"], resigned["codes"]) == ("REFUSED", ["CHAIN_LINK_MISMATCH"])
        other = vectors[f"settled-p256-history-same-statement-resigned-{fmt}"]["expect"]
        assert (other["verdict"], other["codes"]) == ("ACCEPTED", [])
        # An enrollment or witness line signed again: the acceptance over it is a fork.
        for kind in ("enrollment", "witness"):
            fork = vectors[f"settled-p256-history-same-statement-{kind}-resigned-{fmt}"]["expect"]
            assert (fork["verdict"], fork["codes"]) == ("REFUSED", ["CONFLICTING_RECEIPTS"])
    # The test keys sign deterministically (RFC 6979, then low S): signed again, the same bytes.
    message = b"ztip test only: signed twice"
    assert S.sign(S.PLANE_P256, message) == S.sign(S.PLANE_P256, message)
    assert S.p256_resign(S.PLANE_P256, message, "another nonce") != S.sign(S.PLANE_P256, message)
