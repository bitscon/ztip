"""Level 2 on a certificate route: the Sigstore bundle, its certificate and its claims.

On the ``github`` and ``public-good`` routes the completion line is a Sigstore
bundle. Two separate things happen to it here:

* :func:`claims_of` reads the leaf certificate the bundle carries and returns its
  claims as a :class:`~ztip.v2.model.CertificateIdentity` (the subject
  alternative name and the Fulcio extensions .1.8 to .1.21). Reading is not
  trusting: the claims count only when :func:`verify_bundle` verified the same
  bundle, which the verdict requires through rule R2.
* :func:`verify_bundle` verifies the bundle: the certificate chain to the
  route's trust root at a verified time, the signed certificate timestamp, the
  transparency-log entry with its inclusion proof and promise, and the envelope
  signature under the certificate's key. That is done by an existing Sigstore
  library (``sigstore``, the optional extra ``ztip[sigstore]``), never by code
  of this package. The library does not check the payload type, the statement
  or the subject; the ZTIP rules do (R1, R4 to R6), and the payload the library
  verified must be byte for byte the one the rules read. Before the library sees the
  bundle, the reader has held every base64 value and whole number of it to its one form
  (RF-2, RF-13); here each log entry's ``kindVersion`` is checked against its body
  (VF-4) and the signature entries' ``keyid`` is removed (RF-7), so that no library
  decides any of these first.

Route by route:

``public-good``
    Verified by the Sigstore library against the trusted root the verifier was
    given (``--sigstore-root``). Without the library (or with a version outside
    ``SIGSTORE_REQUIREMENT``, named in the report), or without a root, the
    signature is not checked and the verdict is ``INCOMPLETE``.
``github``
    GitHub's own instance writes timestamp-only bundles (a signed RFC 3161
    timestamp and no log entry), which the Python Sigstore library cannot
    verify. This package does not verify certificates or timestamps itself, so
    the route is reported "not checked: needs the timestamp-capable helper" and
    the verdict is ``INCOMPLETE`` (fail closed) until that helper exists.

Nothing here touches the network: the trust root is an input, and the library's
verifier is given it directly.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Mapping

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID

from . import jsonio
from .model import CertificateIdentity
from .receipt import decode_base64, pem_certificate
from .statements import GITHUB_TOKEN_ISSUER, ROUTE_GITHUB, ROUTE_PUBLIC_GOOD

#: Why a certificate-route signature was not checked; each makes the verdict
#: INCOMPLETE whatever else was asked.
NEEDS_TIMESTAMP_HELPER = "timestamp-helper"
NEEDS_SIGSTORE_LIBRARY = "sigstore-library"
NEEDS_TRUST_ROOT = "sigstore-trust-root"

_FULCIO = "1.3.6.1.4.1.57264.1."
#: Fulcio extension number to the claim name ZTIP uses (``model.CLAIM_FIELDS``).
_EXTENSIONS = {
    "8": "issuer",
    "9": "buildSignerUri",
    "10": "buildSignerDigest",
    "11": "runnerEnvironment",
    "12": "sourceRepositoryUri",
    "13": "sourceRepositoryDigest",
    "14": "sourceRepositoryRef",
    "15": "sourceRepositoryIdentifier",
    "17": "sourceRepositoryOwnerIdentifier",
    "20": "buildTrigger",
    "21": "runInvocationUri",
}


@dataclass(frozen=True)
class BundleCheck:
    """The outcome of verifying a certificate-route bundle.

    ``status`` is ``verified``, ``refused`` or ``not_checked``; ``needs`` says what
    was missing when not checked; ``detail`` says why, in plain words.
    """

    status: str
    detail: str
    needs: str | None = None
    #: The stage of a refusal (``ztip.v2.rules.STAGES``): 5, or 2 for a trusted root that is
    #: not the pinned one (VF-9).
    stage: int = 5


def certificate_der(bundle: Any) -> bytes | None:
    """The leaf certificate's DER bytes from a Sigstore bundle: ``certificate`` in a
    v0.3 bundle, the first of ``x509CertificateChain`` in older ones."""
    material = bundle.get("verificationMaterial") if isinstance(bundle, Mapping) else None
    if not isinstance(material, Mapping):
        return None
    raw = None
    if isinstance(material.get("certificate"), Mapping):
        raw = material["certificate"].get("rawBytes")
    elif isinstance(material.get("x509CertificateChain"), Mapping):
        chain = material["x509CertificateChain"].get("certificates")
        if isinstance(chain, list) and chain and isinstance(chain[0], Mapping):
            raw = chain[0].get("rawBytes")
    return decode_base64(raw)


def _utf8string(value: bytes) -> str | None:
    """The text of a DER UTF8String (tag 0x0C, the definite length in its
    shortest form, nothing after it), or None."""
    if len(value) < 2 or value[0] != 0x0C:
        return None
    length, offset = value[1], 2
    if length & 0x80:
        size = length & 0x7F
        if size == 0 or size > 4 or len(value) < 2 + size or value[2] == 0:
            return None
        length, offset = int.from_bytes(value[2:2 + size], "big"), 2 + size
        if length < 0x80:
            return None   # DER: a length under 128 has the short form
    if len(value) != offset + length:
        return None
    try:
        return value[offset:].decode("utf-8")
    except UnicodeDecodeError:
        return None


def claims_of(bundle: Any, route: Any) -> CertificateIdentity | None:
    """The claims of the certificate a bundle carries, unverified, with ``route``
    the route whose trust root the verifier uses for it. None when there is no
    readable certificate. Never raises: any exception from the certificate
    library on a hostile certificate (a duplicate extension, a general name type
    it does not support, malformed DER, anything) means "no readable
    certificate", which the level-2 rules refuse with their codes."""
    try:
        return _claims_of(bundle, route)
    except Exception:   # the library's errors on hostile input are many; each refuses
        return None


def _claims_of(bundle: Any, route: Any) -> CertificateIdentity | None:
    der = certificate_der(bundle)
    if der is None:
        return None
    certificate = x509.load_der_x509_certificate(der)
    claims: dict[str, str] = {}
    signer = None
    for extension in list(certificate.extensions):
        oid = extension.oid.dotted_string
        if isinstance(extension.value, x509.SubjectAlternativeName):
            # Exactly one name, and it is a URI: anything else is no identity.
            names = list(extension.value)
            only = names[0] if len(names) == 1 else None
            signer = only.value if isinstance(only, x509.UniformResourceIdentifier) else None
        elif oid.startswith(_FULCIO) and oid[len(_FULCIO):] in _EXTENSIONS \
                and isinstance(extension.value, x509.UnrecognizedExtension):
            text = _utf8string(extension.value.value)
            if text is not None:
                claims[_EXTENSIONS[oid[len(_FULCIO):]]] = text
    return CertificateIdentity.from_claims(claims, issuer=claims.get("issuer"),
                                           signer=signer, route=route)


#: The versions of the optional Sigstore library this verifier works with.
SIGSTORE_REQUIREMENT = ">=4.6,<5"
_SIGSTORE_RANGE = ((4, 6), (5, 0))


def _installed_sigstore() -> str | None:
    """The installed version of the ``sigstore`` distribution, or None."""
    try:
        from importlib.metadata import PackageNotFoundError, version
        try:
            return version("sigstore")
        except PackageNotFoundError:
            return None
    except Exception:   # a broken installation reads as not installed
        return None


def _supported(installed: str) -> bool:
    numbers = []
    for part in installed.split(".")[:2]:
        digits = "".join(ch for ch in part if ch in "0123456789")
        if not digits or not part.startswith(digits):
            return False
        numbers.append(int(digits))
    if len(numbers) != 2:
        return False
    low, high = _SIGSTORE_RANGE
    return low <= tuple(numbers) < high


def verify_bundle(bundle: Any, *, route: Any, trusted_root: bytes | None,
                  payload_type: Any, payload: bytes | None,
                  test_instance: bool = False) -> BundleCheck:
    """Verify a certificate-route bundle with the Sigstore library, under the route its
    completion names (RF-13).

    ``payload_type`` and ``payload`` are what the ZTIP rules read from the
    bundle's envelope; the library's verified payload must be exactly these.
    ``test_instance`` adds the test-only pinned entries (VF-9). Never raises: anything
    the library raises is a refusal.
    """
    if route == ROUTE_PUBLIC_GOOD and trusted_root is not None:
        problem = pin_problem(trusted_root, test_instance=test_instance)
        if problem is not None:
            return BundleCheck("refused", problem, stage=2)
    problem = certificate_problem(bundle)
    if problem is not None:
        return BundleCheck("refused", problem)
    log_form = isinstance(bundle.get("verificationMaterial"), Mapping) \
        and "tlogEntries" in bundle["verificationMaterial"]
    if route == ROUTE_GITHUB and log_form:
        return BundleCheck("refused", "the github route takes the timestamp form, and this "
                                      "bundle is of the log form: not verified (RF-13)")
    if route == ROUTE_PUBLIC_GOOD and not log_form:
        return BundleCheck("refused", "the public-good route takes the log form, and this "
                                      "bundle is of the timestamp form: not verified (RF-13)")
    if route == ROUTE_GITHUB:
        return BundleCheck("not_checked",
                           "not checked: needs the timestamp-capable helper (GitHub's own "
                           "signing instance writes a signed timestamp and no log entry, "
                           "which the Python Sigstore library cannot verify)",
                           NEEDS_TIMESTAMP_HELPER)
    if route != ROUTE_PUBLIC_GOOD:
        return BundleCheck("refused", "the completion names no certificate signing route, so "
                                      "its bundle is not verified (RF-13)")
    problem = integrated_time_problem(bundle)
    if problem is not None:
        return BundleCheck("refused", problem)
    if trusted_root is None:
        return BundleCheck("not_checked", "not checked: no Sigstore trusted root was given "
                                          "for the public-good route", NEEDS_TRUST_ROOT)
    installed = _installed_sigstore()
    if installed is None:
        return BundleCheck("not_checked", "not checked: the optional Sigstore library is not "
                                          f"installed; this verifier needs sigstore"
                                          f"{SIGSTORE_REQUIREMENT} (pip install 'ztip[sigstore]')",
                           NEEDS_SIGSTORE_LIBRARY)
    if not _supported(installed):
        return BundleCheck("not_checked", f"not checked: the Sigstore library {installed} is "
                                          f"installed; this verifier needs sigstore"
                                          f"{SIGSTORE_REQUIREMENT}", NEEDS_SIGSTORE_LIBRARY)
    try:
        from sigstore.models import Bundle, TrustedRoot
        from sigstore.verify import Verifier
        from sigstore.verify.policy import OIDCIssuerV2
        from sigstore_models.trustroot import v1 as trustroot_v1
    except Exception as exc:   # installed but unusable: say what was found
        return BundleCheck("not_checked", f"not checked: the Sigstore library {installed} is "
                                          f"installed but cannot be used ({_short(exc)}); "
                                          f"this verifier needs sigstore{SIGSTORE_REQUIREMENT}",
                           NEEDS_SIGSTORE_LIBRARY)
    problem = about_problem(bundle, payload)
    if problem is not None:
        return BundleCheck("refused", problem)
    windowed, why = windowed_root(bundle, trusted_root)
    if windowed is None:
        return BundleCheck("refused", why)
    try:
        root = TrustedRoot(trustroot_v1.TrustedRoot.from_json(windowed))
        verifier = Verifier(trusted_root=root)
        parsed = Bundle.from_json(_json_text(library_bundle(bundle)))
        # The library checks the token issuer as well; every other identity claim
        # is judged by rules R7 and R26 to R30 on the same certificate.
        verified_type, verified_payload = verifier.verify_dsse(
            parsed, OIDCIssuerV2(GITHUB_TOKEN_ISSUER))
    except Exception as exc:  # the library's errors are many; each is a refusal
        return BundleCheck("refused", "the Sigstore library refused the bundle: "
                           + _short(exc))
    if verified_type != payload_type or verified_payload != payload:
        return BundleCheck("refused", "the payload the Sigstore library verified is not the "
                                      "one the rules read")
    return BundleCheck("verified", "certificate chain, certificate timestamp, log entry and "
                                   "signature verified against the public-good trust root")


def library_bundle(bundle: Any) -> Any:
    """The bundle as the Sigstore library is handed it: a copy without the ``keyid`` of
    any signature entry of its envelope, which is never read (RF-7)."""
    copied = json.loads(json.dumps(bundle))
    envelope = copied.get("dsseEnvelope") if isinstance(copied, dict) else None
    signatures = envelope.get("signatures") if isinstance(envelope, dict) else None
    for entry in signatures if isinstance(signatures, list) else ():
        if isinstance(entry, dict):
            entry.pop("keyid", None)
    return copied


#: The form of a certificate's identity URI (VF-8): https, a host of ASCII labels joined by
#: single dots, then a path of the characters listed.
IDENTITY_URI = re.compile(r"https://[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*/[A-Za-z0-9\-._~/@:+=]+")


def certificate_problem(bundle: Any) -> str | None:
    """Why a certificate-route bundle's leaf certificate is not readable or its identity is
    not in its form (VF-8), or None: one DER X.509 certificate the certificate library reads,
    whose subject alternative name holds exactly one general name, a URI of
    :data:`IDENTITY_URI`. Never raises."""
    try:
        der = certificate_der(bundle)
        if der is None:
            return "the bundle holds no certificate"
        certificate = x509.load_der_x509_certificate(der)
        names = list(certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value)
        list(certificate.extensions)   # every extension must read
        certificate.not_valid_before_utc
    except Exception as exc:   # the library's errors on hostile input are many
        return f"no readable certificate ({_short(exc)}) (VF-8)"
    if len(names) != 1 or not isinstance(names[0], x509.UniformResourceIdentifier) \
            or not IDENTITY_URI.fullmatch(names[0].value):
        return ("the certificate's subject alternative name is not exactly one URI in the "
                "form VF-8 gives (VF-8)")
    return leaf_problem(certificate)


#: The extensions a leaf may mark critical (VF-10).
_LEAF_CRITICAL = frozenset({ExtensionOID.KEY_USAGE, ExtensionOID.EXTENDED_KEY_USAGE,
                            ExtensionOID.BASIC_CONSTRAINTS,
                            ExtensionOID.SUBJECT_ALTERNATIVE_NAME})


def leaf_problem(certificate: x509.Certificate) -> str | None:
    """Why a leaf certificate departs from the code-signing profile of VF-10, or None: an
    ECDSA P-256 key; key usage digital signature alone; extended key usage code signing
    alone; the subject alternative name marked critical; not a certificate authority; no
    name constraints; no other critical extension. Never raises."""
    try:
        key = certificate.public_key()
        if not isinstance(key, ec.EllipticCurvePublicKey) \
                or not isinstance(key.curve, ec.SECP256R1):
            return "the leaf certificate's key is not an ECDSA P-256 key (VF-10)"
        extensions = certificate.extensions
        found = {extension.oid: extension for extension in extensions}
        usage = found.get(ExtensionOID.KEY_USAGE)
        if usage is None or not usage.value.digital_signature or usage.value.key_agreement \
                or any(getattr(usage.value, bit) for bit in (
                    "content_commitment", "key_encipherment", "data_encipherment",
                    "key_cert_sign", "crl_sign")):
            return "the leaf certificate's key usage is not digital signature alone (VF-10)"
        purposes = found.get(ExtensionOID.EXTENDED_KEY_USAGE)
        if purposes is None or list(purposes.value) != [ExtendedKeyUsageOID.CODE_SIGNING]:
            return ("the leaf certificate's extended key usage is not code signing alone "
                    "(VF-10)")
        if not found[ExtensionOID.SUBJECT_ALTERNATIVE_NAME].critical:
            return ("the leaf certificate's subject alternative name is not marked critical "
                    "(VF-10)")
        constraints = found.get(ExtensionOID.BASIC_CONSTRAINTS)
        if constraints is not None and constraints.value.ca:
            return "the leaf certificate is a certificate authority (VF-10)"
        if ExtensionOID.NAME_CONSTRAINTS in found:
            return "the leaf certificate carries name constraints (VF-10)"
        if any(extension.critical and extension.oid not in _LEAF_CRITICAL
               for extension in extensions):
            return "the leaf certificate marks another extension critical (VF-10)"
    except Exception as exc:   # the library's errors on hostile input are many
        return f"no readable certificate ({_short(exc)}) (VF-10)"
    return None


def integrated_time_problem(bundle: Any) -> str | None:
    """Why the log entry's ``integratedTime`` is not within the leaf's validity (VF-10),
    ``notBefore`` and ``notAfter`` included, or None. The bundle is in its profile."""
    try:
        certificate = x509.load_der_x509_certificate(certificate_der(bundle))
        when = int(bundle["verificationMaterial"]["tlogEntries"][0]["integratedTime"])
        if certificate.not_valid_before_utc.timestamp() <= when \
                <= certificate.not_valid_after_utc.timestamp():
            return None
    except Exception as exc:   # a bundle in its profile reads
        return f"the log entry's integratedTime cannot be read ({_short(exc)}) (VF-10)"
    return ("the log entry's integratedTime is outside the leaf certificate's validity "
            "(VF-10)")


def about_problem(bundle: Any, payload: bytes | None) -> str | None:
    """Why the log entry is not about this envelope (VF-4), or None: its body's payload hash
    is the payload's SHA-256, its signature is the envelope's ``sig`` and its verifier is the
    bundle's own certificate in PEM. The bundle is already in its profile (RF-13, RF-14)."""
    try:
        entry = bundle["verificationMaterial"]["tlogEntries"][0]
        body = json.loads(decode_base64(entry["canonicalizedBody"]))
        signature = body["spec"]["signatures"][0]
        if payload is None or body["spec"]["payloadHash"]["value"] \
                != hashlib.sha256(payload).hexdigest():
            return "the log entry's payload hash is not the payload's (VF-4)"
        if signature["signature"] != bundle["dsseEnvelope"]["signatures"][0]["sig"]:
            return "the log entry's signature is not the envelope's (VF-4)"
        if pem_certificate(decode_base64(signature["verifier"])) != certificate_der(bundle):
            return "the log entry's certificate is not the bundle's (VF-4)"
    except (KeyError, IndexError, TypeError, ValueError):
        return "the log entry is not readable (VF-4)"
    return None


_ROOT_TIME = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})"
                        r"(?:\.([0-9]{1,9}))?Z")


def root_time(text: Any) -> tuple[int, int] | None:
    """A trusted root's time (VF-5) as (seconds since 1970, nanoseconds), or None."""
    if not isinstance(text, str) or not text.isascii():
        return None
    found = _ROOT_TIME.fullmatch(text)
    if not found:
        return None
    if int(found.group(1)) < 1970:
        return None
    try:
        when = dt.datetime(*(int(part) for part in found.groups()[:6]),
                           tzinfo=dt.timezone.utc)
    except ValueError:
        return None
    fraction = (found.group(7) or "").ljust(9, "0")
    return int(when.timestamp()), int(fraction)


def _within(valid_for: Any, *times: int) -> bool:
    start = root_time(valid_for.get("start")) if isinstance(valid_for, Mapping) else None
    if start is None:
        return False
    end = root_time(valid_for["end"]) if "end" in valid_for else None
    return all(start <= (when, 0) and (end is None or (when, 0) <= end) for when in times)


def windowed_root(bundle: Any, trusted_root: bytes) -> tuple[bytes | None, str]:
    """The trusted root as the library is handed it (VF-6): only the certificate
    authorities, certificate transparency logs and transparency logs whose ``validFor``
    holds both the leaf certificate's ``notBefore`` and the log entry's ``integratedTime``.
    ``(None, why)`` when no authority or log of a kind is left."""
    try:
        root = jsonio.loads(trusted_root)
        not_before = int(x509.load_der_x509_certificate(
            certificate_der(bundle)).not_valid_before_utc.timestamp())
        integrated = int(bundle["verificationMaterial"]["tlogEntries"][0]["integratedTime"])
    except Exception as exc:   # a bundle in its profile and a root in its form read
        return None, f"the trusted root or the bundle cannot be read ({_short(exc)})"
    for kind in ("certificateAuthorities", "ctlogs", "tlogs"):
        root[kind] = [item for item in root[kind]
                      if _within(item.get("validFor") if kind == "certificateAuthorities"
                                 else item["publicKey"].get("validFor"),
                                 not_before, integrated)]
        if not root[kind]:
            return None, (f"no {kind} entry of the trusted root is valid at the "
                          "certificate's notBefore and the log entry's integratedTime: a "
                          "retired authority or key is never trusted (VF-6)")
    return json.dumps(root).encode(), ""


_TRUSTED_ROOT_MEDIA_TYPE = "application/vnd.dev.sigstore.trustedroot+json;version=0.1"
#: The trusted root profile (verifier.md, The Sigstore trusted root, VF-5): object by object,
#: each member and what it holds; ``?`` marks an optional member.
TRUSTED_ROOT = {
    "root": {"mediaType": ("exact", _TRUSTED_ROOT_MEDIA_TYPE), "tlogs": ("some", "log"),
             "certificateAuthorities": ("some", "authority"), "ctlogs": ("some", "log"),
             "timestampAuthorities?": ("any", "authority")},
    "log": {"baseUrl": "text", "hashAlgorithm": ("exact", "SHA2_256"),
            "publicKey": "publicKey", "logId": "logId"},
    "publicKey": {"rawBytes": "p256", "keyDetails": ("exact", "PKIX_ECDSA_P256_SHA_256"),
                  "validFor": "validFor"},
    "logId": {"keyId": "keyId"},
    "authority": {"subject": "subject", "uri": "text", "certChain": "certChain",
                  "validFor": "validFor"},
    "subject": {"organization": "text", "commonName": "text"},
    "certChain": {"certificates": ("some", "certificate")},
    "certificate": {"rawBytes": "der"},
    "validFor": {"start": "time", "end?": "time"},
}


def _root_value_problem(value: Any, holds: Any, where: str) -> str | None:
    if isinstance(holds, str) and holds in TRUSTED_ROOT:
        return _root_object_problem(value, holds, where)
    if isinstance(holds, tuple):
        kind, detail = holds
        if kind == "exact":
            return None if value == detail else f"{where} is not exactly {detail}"
        if not isinstance(value, list) or (kind == "some" and not value):
            return f"{where} is not a list" + (" of at least one item" if kind == "some" else "")
        for index, item in enumerate(value):
            problem = _root_value_problem(item, detail, f"{where}[{index}]")
            if problem:
                return problem
        return None
    if holds == "text":
        return None if isinstance(value, str) and all(" " <= c <= "~" for c in value) \
            else f"{where} is not a string of printable ASCII"
    if holds == "time":
        return None if root_time(value) is not None else f"{where} is not an RFC 3339 UTC time"
    data = decode_base64(value)
    if data is None:
        return f"{where} is not non-empty, padded, canonical standard base64 (RF-2)"
    try:
        if holds == "p256":
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import ec
            key = serialization.load_der_public_key(data)
            if not isinstance(key, ec.EllipticCurvePublicKey) \
                    or not isinstance(key.curve, ec.SECP256R1) \
                    or key.public_bytes(serialization.Encoding.DER,
                                        serialization.PublicFormat.SubjectPublicKeyInfo) != data:
                return f"{where} is not the DER of an ECDSA P-256 public key"
        elif holds == "der":
            x509.load_der_x509_certificate(data)
    except Exception:   # the library's errors on hostile input are many
        return f"{where} does not read as its kind"
    return None


def _root_object_problem(value: Any, kind: str, where: str) -> str | None:
    if not isinstance(value, Mapping):
        return f"{where} is not an object"
    members = TRUSTED_ROOT[kind]
    allowed = {name.rstrip("?") for name in members}
    for name in value:
        if not isinstance(name, str) or name not in allowed:
            return f"{where} has the member {json.dumps(str(name))[:80]}, not one of its own"
    for name, holds in members.items():
        bare = name.rstrip("?")
        if bare not in value:
            if name.endswith("?"):
                continue
            return f"{where} has no {bare} member"
        problem = _root_value_problem(value[bare], holds, f"{where}.{bare}")
        if problem:
            return problem
    if kind == "log":
        key = decode_base64(value["publicKey"]["rawBytes"])
        if decode_base64(value["logId"]["keyId"]) != hashlib.sha256(key).digest():
            return f"{where}.logId.keyId is not the SHA-256 of its public key"
    if kind == "validFor" and "end" in value \
            and root_time(value["end"]) < root_time(value["start"]):
        return f"{where}.end is before its start"
    return None


def trusted_root_problem(data: bytes) -> str | None:
    """Why a Sigstore trusted root file is not in the form verifier.md gives (VF-5), or None.
    Checked by the verifier itself before any library reads the file; anything else is bad
    input."""
    from .receipt import encoding_problem, non_ascii_name
    problem = encoding_problem(data)
    if problem:
        return problem
    try:
        root = jsonio.loads(data)
    except jsonio.JSONFormatError as exc:
        return f"not one strict JSON object: {exc}"
    if non_ascii_name(root) is not None:
        return "a member name is not printable ASCII"
    problem = _root_object_problem(root, "root", "the root")
    if problem:
        return problem
    for kind in ("tlogs", "ctlogs"):
        ids = [item["logId"]["keyId"] for item in root[kind]]
        if len(set(ids)) != len(ids):
            return f"two {kind} entries have the same keyId"
    return None


#: The pinned trusted root (VF-9): the authorities and log keys verifier.md lists, by the
#: SHA-256 of their DER, each with its window; ``testOnly`` is the vectors' stand-in.
PINNED_FILE = "pinned-trust-roots.json"
_ROOT_KINDS = ("certificateAuthorities", "timestampAuthorities", "tlogs", "ctlogs")


def pinned_roots() -> dict:
    """The pinned lists, as shipped beside this module."""
    from pathlib import Path
    return json.loads(Path(__file__).with_name(PINNED_FILE).read_text(encoding="utf-8"))


def _inside(window: Any, pinned: Any) -> bool:
    """True when ``window`` (a file's ``validFor``) lies inside the pinned one."""
    start, low = root_time(window.get("start")), root_time(pinned["start"])
    if start is None or start < low:
        return False
    if "end" not in pinned:
        return True
    end = root_time(window["end"]) if "end" in window else None
    return end is not None and end <= root_time(pinned["end"])


def _pinned_entry(kind: str, entry: Any, pinned: Any) -> bool:
    if kind in ("certificateAuthorities", "timestampAuthorities"):
        found = [hashlib.sha256(decode_base64(c["rawBytes"])).hexdigest()
                 for c in entry["certChain"]["certificates"]]
        return found == pinned["certificates"] and _inside(entry["validFor"],
                                                           pinned["validFor"])
    key = entry["publicKey"]
    return hashlib.sha256(decode_base64(key["rawBytes"])).hexdigest() == pinned["publicKey"] \
        and _inside(key["validFor"], pinned["validFor"])


def pin_problem(trusted_root: bytes, *, test_instance: bool = False) -> str | None:
    """Why a trusted root (in its form, VF-5) holds an entry that is not pinned (VF-9), or
    None: every entry of its four lists is a pinned entry of the same list, its window
    inside the pinned one. ``test_instance`` adds the test-only list. Never raises."""
    pinned = pinned_roots()
    lists = [pinned["publicGood"]] + ([pinned["testOnly"]] if test_instance else [])
    try:
        root = jsonio.loads(trusted_root)
        for kind in _ROOT_KINDS:
            for index, entry in enumerate(root.get(kind, [])):
                if not any(_pinned_entry(kind, entry, item)
                           for listed in lists for item in listed[kind]):
                    return (f"the trusted root's {kind}[{index}] is not a pinned entry, or "
                            "widens its window: a trusted root is only compared with the "
                            "pinned one, never trusted on its own (VF-9)")
    except Exception as exc:   # a root outside its form is bad input before this
        return f"the trusted root cannot be compared with the pinned one ({_short(exc)}) (VF-9)"
    return None


def _json_text(bundle: Any) -> str:
    return json.dumps(bundle)


def _short(exc: BaseException) -> str:
    text = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
    text = text[:160]
    return text if text.isprintable() else repr(text)
