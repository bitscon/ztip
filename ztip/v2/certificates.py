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

from . import jsonio, leaf
from .limits import IDENTIFIERS as ID
from .limits import ROOT_YEAR_FIRST, ROOT_YEAR_LAST, TIME_FRACTION_MAX_DIGITS
from .guard import lookup, member
from .model import CertificateIdentity
from .receipt import decode_base64, pem_certificate
from .statements import ROUTE_GITHUB, ROUTE_PUBLIC_GOOD

#: Why a certificate-route signature was not checked; each makes the verdict
#: INCOMPLETE whatever else was asked.
NEEDS_TIMESTAMP_HELPER = "timestamp-helper"
NEEDS_SIGSTORE_LIBRARY = "sigstore-library"
NEEDS_TRUST_ROOT = "sigstore-trust-root"

_FULCIO = "1.3.6.1.4.1.57264.1."
#: Fulcio extension number to the claim name ZTIP uses (``model.CLAIM_FIELDS``).
#: The numbers are constants.json's ``identifiers`` (VF-10's claims table).
_EXTENSIONS = {ID[name]: field for name, field in (
    ("CLAIM_ISSUER", "issuer"),
    ("CLAIM_BUILD_SIGNER_URI", "buildSignerUri"),
    ("CLAIM_BUILD_SIGNER_DIGEST", "buildSignerDigest"),
    ("CLAIM_RUNNER_ENVIRONMENT", "runnerEnvironment"),
    ("CLAIM_SOURCE_REPOSITORY_URI", "sourceRepositoryUri"),
    ("CLAIM_SOURCE_REPOSITORY_DIGEST", "sourceRepositoryDigest"),
    ("CLAIM_SOURCE_REPOSITORY_REF", "sourceRepositoryRef"),
    ("CLAIM_SOURCE_REPOSITORY_IDENTIFIER", "sourceRepositoryIdentifier"),
    ("CLAIM_SOURCE_REPOSITORY_OWNER_IDENTIFIER", "sourceRepositoryOwnerIdentifier"),
    ("CLAIM_BUILD_TRIGGER", "buildTrigger"),
    ("CLAIM_RUN_INVOCATION_URI", "runInvocationUri"))}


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
    #: not the pinned one (VF-9) or a leaf outside its profile (VF-8, VF-10 to VF-12).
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


def claims_of(bundle: Any, route: Any) -> CertificateIdentity | None:
    """The claims of the certificate a bundle carries, unverified, with ``route``
    the route whose trust root the verifier uses for it, read by this package's own
    reader (:mod:`ztip.v2.leaf`), never by a certificate library (VF-14). None when there
    is no certificate in its profile, which the level-2 rules refuse with their codes.
    Never raises."""
    try:
        der = certificate_der(bundle)
        material = bundle.get("verificationMaterial")
        log_form = isinstance(material, Mapping) and "tlogEntries" in material
    except Exception:   # a hostile bundle: no readable certificate
        return None
    read = leaf.leaf_claims(der, log_form=log_form) if der is not None else None
    if read is None:
        return None
    signer, fulcio = read
    claims = {lookup(_EXTENSIONS, str(n)): text for n, text in fulcio.items()
              if member(str(n), _EXTENSIONS)}
    return CertificateIdentity.from_claims(claims, issuer=claims.get("issuer"),
                                           signer=signer, route=route)


class _NoIdentityPolicy:
    """The identity policy handed to the Sigstore library: it asks nothing of the
    certificate, since every claim is judged by the rules (VF-3, VF-14). The library's own
    no-op policy would say "no verification performed" on every bundle, which is not so:
    the library still confirms every signature, the chain and the log or time-stamp proof."""

    def verify(self, cert: Any) -> None:
        return None


_NO_IDENTITY_POLICY = _NoIdentityPolicy()


#: The versions of the optional Sigstore library this verifier works with.
SIGSTORE_REQUIREMENT = ID["SIGSTORE_REQUIREMENT"]


def _range(requirement: str) -> tuple[tuple[int, int], tuple[int, int]]:
    """``>=A.B,<C`` as ``((A, B), (C, 0))``: the table's one form of the requirement."""
    low, high = requirement.split(",")
    major, minor = low.removeprefix(">=").split(".")
    return (int(major), int(minor)), (int(high.removeprefix("<")), 0)


_SIGSTORE_RANGE = _range(SIGSTORE_REQUIREMENT)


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


def stage_two_check(bundle: Any, *, route: Any, trusted_root: bytes | None,
                    test_instance: bool = False) -> BundleCheck | None:
    """The stage 2 refusal of a completion's bundle, whatever its binding, or None: a trusted
    root given for the public-good route holding an entry that is not pinned (VF-9), or, on
    the github and public-good routes, a leaf outside its profile or a time outside its
    validity (VF-8, VF-10 to VF-12). Nothing here calls a certificate or Sigstore library.
    Never raises."""
    if route == ROUTE_PUBLIC_GOOD and trusted_root is not None:
        problem = pin_problem(trusted_root, test_instance=test_instance)
        if problem is not None:
            return BundleCheck("refused", problem, stage=2)
    if route in (ROUTE_GITHUB, ROUTE_PUBLIC_GOOD):
        problem = leaf.bundle_problem(bundle, ct_log_ids=ct_log_ids(test_instance=test_instance))
        if problem is not None:
            return BundleCheck("refused", problem, stage=2)
    return None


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
    refused = stage_two_check(bundle, route=route, trusted_root=trusted_root,
                              test_instance=test_instance)
    if refused is not None:
        return refused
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
    # A supported version is installed: a failure to load it (a module that does not import,
    # memory exhausted while a shared object is mapped) is the runtime's own failure, never
    # "not installed". It reaches the command's one guard: no verdict, the internal-error
    # exit (verifier.md, known limits; VF-16).
    from sigstore.models import Bundle, TrustedRoot
    from sigstore.verify import Verifier
    from sigstore_models.trustroot import v1 as trustroot_v1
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
        # The library is handed no identity policy: it only confirms signatures. Every
        # claim, the issuer included, is judged by rules R7 and R26 to R30 on the same
        # certificate (VF-3, VF-14).
        verified_type, verified_payload = verifier.verify_dsse(parsed, _NO_IDENTITY_POLICY)
    except (MemoryError, RecursionError):
        raise   # the runtime failed, not the bundle: no verdict (VF-16)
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


def ct_log_ids(*, test_instance: bool = False) -> list[bytes]:
    """The ids of the pinned certificate transparency logs (the SHA-256 of each key, VF-11);
    ``test_instance`` adds the test-only list's."""
    return [bytes.fromhex(item["publicKey"]) for listed in pinned_lists(test_instance)
            for item in listed["ctlogs"]]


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
                        r"(?:\.([0-9]{1,%d}))?Z" % TIME_FRACTION_MAX_DIGITS)


def root_time(text: Any) -> tuple[int, int] | None:
    """A trusted root's time (VF-5) as (seconds since 1970, nanoseconds), or None."""
    if not isinstance(text, str) or not text.isascii():
        return None
    found = _ROOT_TIME.fullmatch(text)
    if not found:
        return None
    if not ROOT_YEAR_FIRST <= int(found.group(1)) <= ROOT_YEAR_LAST:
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
    # The leaf's issuer name is, byte for byte, the subject of the certificate that issues
    # leaves (the first of the chain) of an authority left: judged here, before the library,
    # which might compare names by RFC 5280's rules instead (VF-6).
    try:
        issuer = leaf.name_of(certificate_der(bundle), "issuer")
        root["certificateAuthorities"] = [
            item for item in root["certificateAuthorities"]
            if leaf.name_of(decode_base64(item["certChain"]["certificates"][0]["rawBytes"]) or b"",
                            "subject") == issuer]
    except (leaf.DerError, KeyError, IndexError, TypeError, ValueError) as exc:
        return None, f"the leaf's issuer or an authority's subject does not read ({_short(exc)})"
    if not root["certificateAuthorities"]:
        return None, ("the leaf's issuer name is not, byte for byte, the subject of the "
                      "issuing certificate of an authority valid at its notBefore and the log "
                      "entry's integratedTime (VF-6)")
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


def pinned_lists(test_instance: bool = False) -> list:
    """The pinned lists in force: the public-good one, and the test-only one only with
    ``test_instance`` (VF-9). The trusted root and the certificate transparency logs a
    signed certificate timestamp may come from (VF-11) are both judged against these."""
    pinned = pinned_roots()
    return [pinned["publicGood"]] + ([pinned["testOnly"]] if test_instance else [])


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
    lists = pinned_lists(test_instance)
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
