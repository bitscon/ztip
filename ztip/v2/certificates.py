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

import json
from dataclasses import dataclass
from typing import Any, Mapping

from cryptography import x509

from . import jsonio
from .model import CertificateIdentity
from .receipt import decode_base64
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
                  payload_type: Any, payload: bytes | None) -> BundleCheck:
    """Verify a certificate-route bundle with the Sigstore library.

    ``payload_type`` and ``payload`` are what the ZTIP rules read from the
    bundle's envelope; the library's verified payload must be exactly these.
    Never raises: anything the library raises is a refusal.
    """
    if route == ROUTE_GITHUB:
        return BundleCheck("not_checked",
                           "not checked: needs the timestamp-capable helper (GitHub's own "
                           "signing instance writes a signed timestamp and no log entry, "
                           "which the Python Sigstore library cannot verify)",
                           NEEDS_TIMESTAMP_HELPER)
    if route != ROUTE_PUBLIC_GOOD:
        return BundleCheck("refused", "the completion names no certificate signing route")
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
    problem = kind_version_problem(bundle)
    if problem is not None:
        return BundleCheck("refused", problem)
    try:
        root = TrustedRoot(trustroot_v1.TrustedRoot.from_json(trusted_root))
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


def kind_version_problem(bundle: Any) -> str | None:
    """Why a log entry's ``kindVersion`` does not hold (VF-4), or None: it must be an
    object whose ``kind`` and ``version`` are strings equal to the ``kind`` and
    ``apiVersion`` of the entry's ``canonicalizedBody``, read as one strict JSON object.
    A bundle without a list of log entries, or an entry that is not an object, is the
    library's to refuse."""
    material = bundle.get("verificationMaterial") if isinstance(bundle, Mapping) else None
    entries = material.get("tlogEntries") if isinstance(material, Mapping) else None
    for index, entry in enumerate(entries if isinstance(entries, list) else ()):
        if not isinstance(entry, Mapping):
            continue
        kind_version = entry.get("kindVersion")
        if not isinstance(kind_version, Mapping) or not isinstance(
                kind_version.get("kind"), str) or not isinstance(kind_version.get("version"),
                                                                 str):
            return (f"log entry {index} has no kindVersion holding a kind and a version "
                    "(VF-4)")
        data = decode_base64(entry.get("canonicalizedBody"))
        try:
            body = jsonio.loads(data) if data is not None else None
        except jsonio.JSONFormatError:
            body = None
        if not isinstance(body, dict) or body.get("kind") != kind_version["kind"] \
                or body.get("apiVersion") != kind_version["version"]:
            return (f"log entry {index}'s kindVersion is not the kind and apiVersion of its "
                    "body (VF-4)")
    return None


def _json_text(bundle: Any) -> str:
    return json.dumps(bundle)


def _short(exc: BaseException) -> str:
    text = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
    text = text[:160]
    return text if text.isprintable() else repr(text)
