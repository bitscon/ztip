"""TEST ONLY: an in-process stand-in for a Sigstore signing instance.

It makes, inside this Python process, what a certificate authority, a
certificate-transparency log and a transparency log would return for one
keyless signature, so that the test vectors for ZTIP's certificate routes can be
built and checked offline. It opens no socket, starts no listener and contacts
no service, public or local: every "service" is a function call here. Its keys
are derived from fixed labels and published in this file, so nothing it signs
is ever to be trusted anywhere; its trust roots name the address
``http://127.0.0.1:1`` only because the format needs one.

What it makes, and what a real instance makes, are the same shapes:

* a self-signed P-256 certificate authority, and a short-lived leaf certificate
  for the signing job with the subject alternative name and the Fulcio
  extensions (.1.8 to .1.21) a GitHub Actions token would put there, and, on the
  public-good stand-in, one embedded signed certificate timestamp;
* a DSSE envelope signed by the leaf key (ECDSA P-256, SHA-256, deterministic);
* on the public-good stand-in, a ``dsse`` 0.0.1 log entry with a canonicalized
  body, an inclusion promise and an inclusion proof whose signed checkpoint the
  log key signed; on the GitHub stand-in, no log entry and a test-only
  placeholder where a signed RFC 3161 timestamp would be (this package does not
  verify that route, so nothing reads it);
* a trusted root (``application/vnd.dev.sigstore.trustedroot+json;version=0.1``)
  naming those keys.

Signatures are deterministic (RFC 6979), so the vectors built from this file are
byte for byte reproducible.

This module lives in ``scripts/`` and is never part of the ``ztip`` package.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import struct

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
TRUSTED_ROOT_MEDIA_TYPE = "application/vnd.dev.sigstore.trustedroot+json;version=0.1"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
LOCAL_ADDRESS = "http://127.0.0.1:1"
_P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_SCT_OID = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.4.2")
_FULCIO = "1.3.6.1.4.1.57264.1."

#: The Fulcio extensions the leaf carries, by claim name (the names the ZTIP
#: witness statement and certificate-identity documents use).
CLAIM_OIDS = (
    ("issuer", "8"),
    ("buildSignerUri", "9"),
    ("buildSignerDigest", "10"),
    ("runnerEnvironment", "11"),
    ("sourceRepositoryUri", "12"),
    ("sourceRepositoryDigest", "13"),
    ("sourceRepositoryRef", "14"),
    ("sourceRepositoryIdentifier", "15"),
    ("sourceRepositoryOwnerUri", "16"),
    ("sourceRepositoryOwnerIdentifier", "17"),
    ("buildConfigUri", "18"),
    ("buildTrigger", "20"),
    ("runInvocationUri", "21"),
)


def test_only_key(label: str) -> ec.EllipticCurvePrivateKey:
    """A P-256 key derived from a published label: TEST ONLY."""
    seed = hashlib.sha256(b"ztip test-only mock sigstore key: " + label.encode()).digest()
    return ec.derive_private_key(int.from_bytes(seed, "big") % (_P256_ORDER - 1) + 1,
                                 ec.SECP256R1())


def _der(public_key) -> bytes:
    return public_key.public_bytes(serialization.Encoding.DER,
                                   serialization.PublicFormat.SubjectPublicKeyInfo)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _sign(key: ec.EllipticCurvePrivateKey, data: bytes) -> bytes:
    return key.sign(data, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))


def sign_with(key, data: bytes) -> bytes:
    """A signature by a leaf key of any kind the vectors use: ECDSA (SHA-256 on P-256,
    SHA-384 on P-384), RSA PKCS #1 v1.5 with SHA-256, or Ed25519."""
    from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
    if isinstance(key, ec.EllipticCurvePrivateKey):
        digest = hashes.SHA256() if key.curve.key_size <= 256 else hashes.SHA384()
        return key.sign(data, ec.ECDSA(digest, deterministic_signing=True))
    if isinstance(key, rsa.RSAPrivateKey):
        return key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return key.sign(data)
    raise TypeError("an unknown kind of leaf key")


def test_only_p384_key(label: str) -> ec.EllipticCurvePrivateKey:
    """A P-384 key derived from a published label: TEST ONLY."""
    seed = hashlib.sha384(b"ztip test-only mock sigstore key: " + label.encode()).digest()
    order = int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
                "581a0db248b0a77aecec196accc52973", 16)
    return ec.derive_private_key(int.from_bytes(seed, "big") % (order - 1) + 1, ec.SECP384R1())


def test_only_ed25519_key(label: str):
    """An Ed25519 key derived from a published label: TEST ONLY."""
    from cryptography.hazmat.primitives.asymmetric import ed25519
    return ed25519.Ed25519PrivateKey.from_private_bytes(
        hashlib.sha256(b"ztip test-only mock sigstore key: " + label.encode()).digest())


def test_only_rsa_key(label: str, bits: int = 2048):
    """An RSA key whose primes are found from a published label: TEST ONLY."""
    import random
    from cryptography.hazmat.primitives.asymmetric import rsa
    draw = random.Random(hashlib.sha256(b"ztip test-only rsa: " + label.encode()).digest())

    def probable_prime(n: int) -> bool:
        if n % 2 == 0:
            return False
        for p in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
            if n % p == 0:
                return n == p
        d, r = n - 1, 0
        while d % 2 == 0:
            d, r = d // 2, r + 1
        for _ in range(40):
            x = pow(draw.randrange(2, n - 1), d, n)
            if x in (1, n - 1):
                continue
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True

    def prime() -> int:
        while True:
            n = draw.getrandbits(bits // 2) | (3 << (bits // 2 - 2)) | 1
            if probable_prime(n) and (n - 1) % 65537:
                return n
    p, q = prime(), prime()
    e = 65537
    d = pow(e, -1, (p - 1) * (q - 1))
    numbers = rsa.RSAPrivateNumbers(p, q, d, d % (p - 1), d % (q - 1), pow(q, -1, p),
                                    rsa.RSAPublicNumbers(e, p * q))
    return numbers.private_key()


def _utf8string(text: str) -> bytes:
    value = text.encode("utf-8")
    if len(value) < 0x80:
        length = bytes([len(value)])
    else:
        size = (len(value).bit_length() + 7) // 8
        length = bytes([0x80 | size]) + len(value).to_bytes(size, "big")
    return b"\x0c" + length + value


def _octet_string(value: bytes) -> bytes:
    if len(value) < 0x80:
        return b"\x04" + bytes([len(value)]) + value
    size = (len(value).bit_length() + 7) // 8
    return b"\x04" + bytes([0x80 | size]) + len(value).to_bytes(size, "big") + value


def pae(payload_type: str, payload: bytes) -> bytes:
    kind = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)


def _canonical(value) -> bytes:
    """Canonical JSON for the values used here (strings, integers, nested objects):
    sorted keys, no white space, which is RFC 8785 for these values."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def _leaf_hash(body: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + body).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


class MockInstance:
    """One stand-in signing instance: ``public-good`` (log entry, certificate
    timestamp) or ``github`` (timestamp only, no log)."""

    START = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)

    def __init__(self, name: str, label: str | None = None):
        """``label`` (default ``name``) seeds the keys: another label is another instance
        of the same kind, whose authority and keys no pinned list names."""
        if name not in ("public-good", "github"):
            raise ValueError(name)
        self.name = name
        label = label or name
        self.label = label
        self.ca_key = test_only_key(label + " certificate authority")
        self.log_key = test_only_key(label + " transparency log")
        self.ct_key = test_only_key(label + " certificate transparency log")
        subject = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ztip test-only mock " + label),
            x509.NameAttribute(NameOID.COMMON_NAME, "ztip test-only mock " + label),
        ])
        self.ca_cert = (
            x509.CertificateBuilder()
            .subject_name(subject).issuer_name(subject)
            .public_key(self.ca_key.public_key())
            .serial_number(int.from_bytes(hashlib.sha256(label.encode()).digest()[:8], "big"))
            .not_valid_before(self.START)
            .not_valid_after(self.START + dt.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True,
                                         False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.ca_key.public_key()),
                           critical=False)
            .sign(self.ca_key, hashes.SHA256(), ecdsa_deterministic=True))
        self.log_id = hashlib.sha256(_der(self.log_key.public_key())).digest()
        self.ct_id = hashlib.sha256(_der(self.ct_key.public_key())).digest()

    # -- the trust root ---------------------------------------------------------------

    def trusted_root(self) -> dict:
        start = self.START.strftime("%Y-%m-%dT%H:%M:%SZ")
        root = {
            "mediaType": TRUSTED_ROOT_MEDIA_TYPE,
            "tlogs": [],
            "certificateAuthorities": [{
                "subject": {"organization": "ztip test-only mock " + self.label,
                            "commonName": "ztip test-only mock " + self.label},
                "uri": LOCAL_ADDRESS,
                "certChain": {"certificates": [
                    {"rawBytes": _b64(self.ca_cert.public_bytes(serialization.Encoding.DER))}]},
                "validFor": {"start": start},
            }],
            "ctlogs": [],
            "timestampAuthorities": [],
        }
        if self.name == "public-good":
            root["tlogs"].append(self._log_instance(self.log_key, self.log_id, start))
            root["ctlogs"].append(self._log_instance(self.ct_key, self.ct_id, start))
        return root

    def note_line(self, note: str, key_name: str = "ztip-test-only-other-key") -> str:
        """A checkpoint signature line over ``note`` by this instance's certificate
        transparency key (a key the trusted root names, but not as the log's)."""
        signature = _sign(self.ct_key, note.encode())
        return "\u2014 " + key_name + " " + _b64(self.ct_id[:4] + signature)

    @staticmethod
    def _log_instance(key, log_id: bytes, start: str) -> dict:
        return {"baseUrl": LOCAL_ADDRESS, "hashAlgorithm": "SHA2_256",
                "publicKey": {"rawBytes": _b64(_der(key.public_key())),
                              "keyDetails": "PKIX_ECDSA_P256_SHA_256",
                              "validFor": {"start": start}},
                "logId": {"keyId": _b64(log_id)}}

    # -- one keyless signature --------------------------------------------------------

    def sign(self, payload: bytes, *, identity: str, claims: dict, signed_at: dt.datetime,
             serial: int, payload_type: str = PAYLOAD_TYPE, leaf: dict | None = None) -> dict:
        """A Sigstore bundle (v0.3) for one DSSE envelope over ``payload``, signed
        by a fresh leaf certificate for ``identity`` with ``claims`` as Fulcio
        extensions. ``serial`` also seeds the leaf key. ``leaf`` changes the leaf's profile
        (see :meth:`_leaf`), its key included."""
        leaf = leaf or {}
        leaf_key = leaf.get("key") or test_only_key(f"{self.name} leaf {serial}")
        certificate = self._leaf(leaf_key, identity, claims, signed_at, serial, leaf)
        signature = sign_with(leaf_key, pae(payload_type, payload))
        envelope = {"payload": _b64(payload), "payloadType": payload_type,
                    "signatures": [{"sig": _b64(signature)}]}
        material = {"certificate": {"rawBytes": _b64(
            certificate.public_bytes(serialization.Encoding.DER))}}
        if self.name == "public-good":
            material["tlogEntries"] = [self._log_entry(payload, signature, certificate,
                                                       signed_at, serial)]
        else:
            material["timestampVerificationData"] = {"rfc3161Timestamps": [
                {"signedTimestamp": _b64(b"TEST ONLY: placeholder, not a signed timestamp")}]}
        return {"mediaType": BUNDLE_MEDIA_TYPE, "verificationMaterial": material,
                "dsseEnvelope": envelope}

    def _leaf(self, key, identity: str, claims: dict, signed_at: dt.datetime,
              serial: int, leaf: dict | None = None) -> x509.Certificate:
        """The leaf certificate. ``leaf`` changes its profile: ``key_usage`` (an
        ``x509.KeyUsage``, or None for none) and ``key_usage_critical``, ``purposes`` (the
        extended key usage's purposes, or None for none), ``san_critical``,
        ``basic_constraints`` (an ``x509.BasicConstraints``), ``name_constraints``
        (true for one), ``extra`` (more ``(extension, critical)`` pairs), ``hash`` (the
        authority's signature hash), ``not_after`` (seconds after ``signed_at``)."""
        leaf = leaf or {}
        usage = leaf.get("key_usage", x509.KeyUsage(True, False, False, False, False, False,
                                                     False, False, False))
        purposes = leaf.get("purposes", [ExtendedKeyUsageOID.CODE_SIGNING])
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([]))
            .issuer_name(self.ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(serial)
            .not_valid_before(signed_at - dt.timedelta(seconds=30))
            .not_valid_after(signed_at + dt.timedelta(seconds=leaf.get("not_after", 600))))
        if usage is not None:
            builder = builder.add_extension(usage, critical=leaf.get("key_usage_critical", True))
        if purposes is not None:
            builder = builder.add_extension(x509.ExtendedKeyUsage(purposes), critical=False)
        builder = (
            builder
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                           critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                self.ca_key.public_key()), critical=False)
            .add_extension(x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier(name) for name in
                 (identity if isinstance(identity, (list, tuple)) else [identity])]),
                critical=leaf.get("san_critical", True)))
        if leaf.get("basic_constraints") is not None:
            builder = builder.add_extension(leaf["basic_constraints"], critical=True)
        if leaf.get("name_constraints"):
            builder = builder.add_extension(x509.NameConstraints(
                permitted_subtrees=[x509.DNSName("example.org")], excluded_subtrees=None),
                critical=True)
        for extension, critical in leaf.get("extra", ()):
            builder = builder.add_extension(extension, critical=critical)
        digest = leaf.get("hash") or hashes.SHA256()
        for name, number in CLAIM_OIDS:
            if claims.get(name) is not None:
                builder = builder.add_extension(x509.UnrecognizedExtension(
                    x509.ObjectIdentifier(_FULCIO + number), _utf8string(claims[name])),
                    critical=False)
        if self.name != "public-good":
            return builder.sign(self.ca_key, digest, ecdsa_deterministic=True)
        precertificate = builder.sign(self.ca_key, digest, ecdsa_deterministic=True)
        sct = self._sct(precertificate.tbs_certificate_bytes, signed_at)
        listed = struct.pack("!H", len(sct)) + sct
        extension = _octet_string(struct.pack("!H", len(listed)) + listed)
        final = builder.add_extension(x509.UnrecognizedExtension(_SCT_OID, extension),
                                      critical=False).sign(self.ca_key, digest,
                                                           ecdsa_deterministic=True)
        if final.tbs_precertificate_bytes != precertificate.tbs_certificate_bytes:
            raise AssertionError("the precertificate does not match the certificate")
        return final

    def _sct(self, tbs: bytes, signed_at: dt.datetime) -> bytes:
        issuer_key_hash = hashlib.sha256(_der(self.ca_key.public_key())).digest()
        millis = int(signed_at.timestamp() * 1000)
        signed = struct.pack("!BBQH", 0, 0, millis, 1) + issuer_key_hash + \
            len(tbs).to_bytes(3, "big") + tbs + struct.pack("!H", 0)
        signature = _sign(self.ct_key, signed)
        return (struct.pack("!B", 0) + self.ct_id + struct.pack("!QH", millis, 0)
                + struct.pack("!BBH", 4, 3, len(signature)) + signature)

    def _log_entry(self, payload: bytes, signature: bytes, certificate: x509.Certificate,
                   signed_at: dt.datetime, serial: int) -> dict:
        pem = certificate.public_bytes(serialization.Encoding.PEM)
        envelope_text = json.dumps({"payload": _b64(payload), "payloadType": PAYLOAD_TYPE,
                                    "signatures": [{"sig": _b64(signature)}]})
        body = _canonical({
            "apiVersion": "0.0.1", "kind": "dsse",
            "spec": {
                "envelopeHash": {"algorithm": "sha256",
                                 "value": hashlib.sha256(envelope_text.encode()).hexdigest()},
                "payloadHash": {"algorithm": "sha256",
                                "value": hashlib.sha256(payload).hexdigest()},
                "signatures": [{"signature": _b64(signature), "verifier": _b64(pem)}],
            },
        })
        return self.entry_for_body(body, int(signed_at.timestamp()), serial)

    def entry_for_body(self, body: bytes, integrated: int, serial: int,
                       extra_note_lines: tuple = (), note_edit=None) -> dict:
        """A log entry around the exact ``body`` bytes, signed by this instance's log key: a
        new signed entry timestamp, a new root over the same sibling and a new signed
        checkpoint, so a body changed on purpose differs from a passing one only there.
        ``extra_note_lines`` are signature lines appended to the checkpoint. ``note_edit``
        changes, before the log key signs the note, a dict of its parts: ``origin``,
        ``size``, ``root`` (the texts of the note's three lines), ``key_name``, ``empty``
        (the text of the line before the signature line) and ``signature`` (a function of
        the key hint and signature bytes, or None)."""
        # A two-leaf log: a fixed first entry, then this one at index 1.
        index, size = 1, 2
        sibling = _leaf_hash(b"ztip test-only mock log: first entry " + str(serial).encode())
        root = _node_hash(sibling, _leaf_hash(body))
        origin = f"ztip test-only mock {self.name} log - {int.from_bytes(self.log_id[:8], 'big')}"
        parts = {"origin": origin, "size": str(size), "root": _b64(root),
                 "key_name": origin.split(" - ")[0].replace(" ", "-"), "empty": "",
                 "signature": None}
        if note_edit is not None:
            note_edit(parts)
        note = f"{parts['origin']}\n{parts['size']}\n{parts['root']}\n"
        signed = self.log_id[:4] + _sign(self.log_key, note.encode("utf-8"))
        if parts["signature"] is not None:
            signed = parts["signature"](signed)
        checkpoint = (note + parts["empty"] + "\n\u2014 " + parts["key_name"] + " "
                      + _b64(signed) + "\n"
                      + "".join(line + "\n" for line in extra_note_lines))
        promise = _sign(self.log_key, _canonical({
            "body": _b64(body), "integratedTime": integrated,
            "logID": self.log_id.hex(), "logIndex": index}))
        return {
            "logIndex": str(index),
            "logId": {"keyId": _b64(self.log_id)},
            "kindVersion": {"kind": "dsse", "version": "0.0.1"},
            "integratedTime": str(integrated),
            "inclusionPromise": {"signedEntryTimestamp": _b64(promise)},
            "inclusionProof": {"logIndex": str(index), "rootHash": _b64(root),
                               "treeSize": str(size), "hashes": [_b64(sibling)],
                               "checkpoint": {"envelope": checkpoint}},
            "canonicalizedBody": _b64(body),
        }
