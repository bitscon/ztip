"""ZTIP 2.0 acceptance rules R0 to R31 as pure functions.

Each rule reads parsed statements (``dict`` values, as JSON decodes them) and
explicit inputs, and returns a :class:`RuleResult`. No rule reads a clock, a
file, the network or any other ambient state, and no rule modifies its inputs.
The rule table with its reason codes is ``docs/v2/acceptance-rules.md``; a test
holds this module and that table to the same rules and codes.

Three outcomes:

``ok``
    The rule held.
``refused``
    The rule did not hold. ``codes`` says why; every condition that was true is
    recorded.
``not_checked``
    The caller did not supply an input the rule needs (the tree in hand, the
    contract text, ...). Nothing is claimed either way.

The rules here are building blocks. Only :func:`ztip.v2.verdict.evaluate`, which
runs every rule in :data:`RULES` against one input bundle, says whether a receipt
is accepted; there is no other public way to turn results into "accepted".

Rules R26 to R31 judge a level-2 completion's signing identity (the certificate
claims, or the plane's witness record) and hold trivially at the lower levels.

The signature rules (R2, R3 and the signature half of R22) verify Ed25519
signatures under explicit trust anchors (:class:`~ztip.v2.model.TrustAnchors`),
and at level 2 on a certificate route rely on the bundle check the verdict made
with the optional Sigstore library (:mod:`ztip.v2.certificates`). A signature
nobody could check is never a valid one. The other rules assume their
statements came out of envelopes whose signatures were verified; on their own
they establish consistency, not authenticity.

No rule raises on any JSON value: an attacker chooses the shape of what reaches
a verifier. Malformed statements are refused (R0 first of all), never raised on.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, Mapping

from . import certificates, keyhistory, signatures
from . import codes as C
from . import revocations as revocation_list
from . import schema
from .guard import lookup, member
from .identifiers import IDENTIFIER_FIELDS, gate_id_of, is_valid, is_valid_issuer_id
from .limits import (
    ALLOWED_LIVENESS_GAPS,
    CLOCK_SKEW_SECONDS,
    DEFAULT_REVOCATION_MAX_AGE_DAYS,
    MAX_NONCE_LIFETIME_MINUTES,
    MAX_FRACTION_DIGITS,
    MAX_OUTPUT_BYTES,
    MAX_SHOWN,
    NUMERIC_ID_MAX_DIGITS,
    RUN_ATTEMPT_MAX,
    SHA256_HEX_LENGTH,
    GENESIS_SEQ,
)
from .model import (
    CertificateIdentity,
    ContractHistory,
    JudgedRepository,
    NonceRecord,
    SessionRecord,
    TrustAnchors,
)
from .receipt import Receipt, envelope_shape_problem
from .statements import (
    ACCEPTANCE_PREDICATE,
    CHAIN_EXTENSION,
    GENESIS_DIGEST,
    BINDING_CERTIFICATE,
    BINDING_ENROLLMENT,
    BINDING_OF_ROUTE,
    BINDING_WITNESSED,
    COMPLETION_PREDICATE,
    CURRENT_CONTRACT_EXTENSION,
    DEFAULT_REQUIRED_LEVEL,
    DEFAULT_SIGNING_ROUTES,
    LEVEL2_TRIGGERS,
    EARLY_WARNING,
    GATE_KEY_PREDICATE,
    GITHUB_TOKEN_ISSUER,
    HOSTED_RUNNER,
    INPUT_COMPLETION,
    INPUT_ENROLLMENT,
    INPUT_WITNESS,
    LEVEL_1,
    LEVEL_2,
    LEVEL_RANK,

    NONCE_EXTENSION,
    NONCE_ISSUED_EXTENSION,
    PAYLOAD_TYPE,
    REASON_CODES_EXTENSION,
    RUN_EXTENSION,
    SESSION_EXTENSION,
    STATEMENT_TYPE,
    TRUSTED_CHECK_SOURCES,
    VERIFIED_LEVEL,
    WITNESS_PREDICATE,
)

OK = "ok"
REFUSED = "refused"
NOT_CHECKED = "not_checked"

#: Marks a level-2 refusal for want of the signing identity's claims.
NEEDS_SIGNATURE_VERIFIER = "signature-verifier"

_SKEW = timedelta(seconds=CLOCK_SKEW_SECONDS)
#: The longest input value quoted in a rule's detail, in characters: well under a
#: terminal row, as every value the text report prints (``ztip.v2.display``).
SHOWN_IN_DETAIL = MAX_SHOWN


@dataclass(frozen=True)
class RuleResult:
    rule: str
    status: str
    codes: tuple[str, ...] = ()
    detail: str = ""
    needs: str | None = None
    facts: Mapping[str, Any] | None = None

    @property
    def ok(self) -> bool:
        return self.status == OK


def _ok(rule: str, detail: str = "", facts: Mapping[str, Any] | None = None) -> RuleResult:
    return RuleResult(rule, OK, (), detail, None, facts)


def _refuse(rule: str, codes: Iterable[str], detail: str,
            needs: str | None = None) -> RuleResult:
    ordered = tuple(sorted(set(codes)))
    return RuleResult(rule, REFUSED, ordered, detail, needs)


def _not_checked(rule: str, detail: str) -> RuleResult:
    return RuleResult(rule, NOT_CHECKED, (), detail)


# -- R0: structure -------------------------------------------------------------

def r0_statements(*, receipt: Receipt | None = None, completion: Any = None,
                  enrollment: Any = None, acceptance: Any = None, witness: Any = None,
                  contracts: ContractHistory | None = None) -> RuleResult:
    """R0. Every statement and every contract text in hand matches its JSON Schema.

    With ``receipt``, the statements are its lines (found by predicate type) and
    its line problems count too: a payload that is not one strict JSON statement,
    two lines of one kind, no completion line. Without it, the statements given
    are judged and the completion is required. Implemented with no dependency by
    ``ztip.v2.schema``, proven equal to the schemas by a test.
    """
    rule = "R0"
    problems: list[str] = []
    stages: set[tuple[int, str]] = set()
    if receipt is not None:
        problems.extend(receipt.kind_problems)
        if receipt.kind_problems:
            stages.add((4, C.STATEMENT_INVALID))
        for line in receipt.lines:
            problems.extend(line.statement_problems)
            if line.statement_problems:
                stages.add((line.stage or 4, C.STATEMENT_INVALID))
        completion = receipt.statement("completion")
        enrollment = receipt.statement("enrollment")
        acceptance = receipt.statement("acceptance")
        witness = receipt.statement("witness")
        stray = _stray_lines(receipt, completion)
        problems.extend(stray)
        if stray:
            stages.add((4, C.STATEMENT_INVALID))
    elif completion is None:
        problems.append("no completion")
    for kind, statement in (("completion", completion), ("enrollment", enrollment),
                            ("acceptance", acceptance), ("witness", witness)):
        if statement is not None:
            found = schema.validate(kind, statement)
            problems.extend(f"{kind} {p}" for p in found)
            if found:
                stages.add((4, C.STATEMENT_INVALID))
    for version in (contracts.versions if isinstance(contracts, ContractHistory) else ()):
        problems.extend(f"contract {_safe(version.digest)}: {p}" for p in version.problems)
        if version.problems:
            stages.add((4, C.CONTRACT_INVALID))
    if problems:
        shown = "; ".join(problems[:5]) + ("; ..." if len(problems) > 5 else "")
        stages = stages or {(4, C.STATEMENT_INVALID)}
        return RuleResult(rule, REFUSED, tuple(sorted({code for _, code in stages})), shown,
                          None, {"stages": tuple(sorted(stages))})
    return _ok(rule)


def _stray_lines(receipt: Receipt, completion: Any) -> list[str]:
    """Known-kind lines the completion's binding does not use: an enrollment line
    only with a ``plane-enrollment`` binding, a witness line only with a
    ``plane-witnessed`` one. Counted in every carrier."""
    btype = _get(completion, "predicate", "repository", "binding", "type")
    problems = []
    if receipt.count("enrollment") and btype != BINDING_ENROLLMENT:
        problems.append(f"an enrollment line on a receipt whose binding ({_safe(btype)}) "
                        "does not use one")
    if receipt.count("witness") and btype != BINDING_WITNESSED:
        problems.append(f"a witness line on a receipt whose binding ({_safe(btype)}) "
                        "does not use one")
    return problems


# -- R1 to R3: the envelope and its signatures ---------------------------------

def r1_envelope(envelope: Any) -> RuleResult:
    """R1, one line. A DSSE envelope with payload type ``application/vnd.in-toto+json``.

    Shape only: a non-empty base64 payload and between one and ``MAX_SIGNATURES``
    signature entries, each with a non-empty base64 ``sig``. Whether a signature
    verifies is R2. More signature entries than the cap is ``RECEIPT_TOO_LARGE``.
    """
    rule = "R1"
    problem = _envelope_problem(envelope)
    if problem:
        return _refuse(rule, [problem[0]], problem[1])
    return _ok(rule)


def r1_receipt(receipt: Receipt, *, bundle_check: Any = None) -> RuleResult:
    """R1. The file is within the size caps and is lines ending in a single LF,
    and every line is an envelope.

    A receipt over a cap of ``ztip.v2.limits`` (file bytes, line count, line
    bytes, signatures on a line) is ``RECEIPT_TOO_LARGE``; the reader refused it
    before parsing. Every line that is not one of the two exact carriers was refused
    by the reader (RF-9, RF-10, RF-12); an empty file holds no line, so nothing here
    refuses it (R0 does: no completion, RF-11). A completion's bundle that would be
    verified under a trusted root holding an entry that is not pinned (``bundle_check``
    refused at stage 2, VF-9) is ``ENVELOPE_INVALID`` at stage 2 too. ``facts`` carries
    ``stages``: each fault's stage and code, for the stage order of the verdict.
    """
    rule = "R1"
    if not isinstance(receipt, Receipt):
        return _refuse(rule, [C.ENVELOPE_INVALID], "no receipt file")
    stages: set[tuple[int, str]] = set()
    if receipt.size_problems:
        stages.add((1, C.RECEIPT_TOO_LARGE))
    problems = list(receipt.size_problems) + list(receipt.framing_problems)
    if receipt.framing_problems:
        stages.add((1, C.ENVELOPE_INVALID))
    for line in receipt.lines:
        if line.envelope_problems:
            stages.add((line.stage or 2, line.code or C.ENVELOPE_INVALID))
            problems.extend(line.envelope_problems)
    if isinstance(bundle_check, certificates.BundleCheck) and bundle_check.status == "refused" \
            and bundle_check.stage == 2:
        stages.add((2, C.ENVELOPE_INVALID))
        problems.append("completion: " + bundle_check.detail)
    if problems:
        return RuleResult(rule, REFUSED, tuple(sorted({code for _, code in stages})),
                          "; ".join(problems[:5]), None, {"stages": tuple(sorted(stages))})
    return _ok(rule)


def _envelope_problem(envelope: Any) -> tuple[str, str] | None:
    """``(code, why)`` when ``envelope`` is not the exact in-toto DSSE envelope's values (the
    reader's stage 2 and 3 checks, ``ztip.v2.receipt``), or None."""
    if not isinstance(envelope, Mapping):
        return C.ENVELOPE_INVALID, "the line is not a JSON object"
    shape = envelope_shape_problem(dict(envelope))
    if shape is not None:
        return shape
    if envelope.get("payloadType") != PAYLOAD_TYPE:
        return C.ENVELOPE_INVALID, (f"payloadType is {_safe(envelope.get('payloadType'))}, "
                                    f"not {PAYLOAD_TYPE}")
    return None


#: Why a signature or key-status check was not made. The first three come from
#: the certificate routes (:mod:`ztip.v2.certificates`) and make the verdict
#: INCOMPLETE whatever was asked; a missing revocation list makes it PARTIAL.
NEEDS_TIMESTAMP_HELPER = certificates.NEEDS_TIMESTAMP_HELPER
NEEDS_SIGSTORE_LIBRARY = certificates.NEEDS_SIGSTORE_LIBRARY
NEEDS_TRUST_ROOT = certificates.NEEDS_TRUST_ROOT
NEEDS_REVOCATION_LIST = "revocation-list"
#: A chain link above seq 0 without the previous receipt (R32): like a missing revocation
#: list, it makes the verdict PARTIAL, never ACCEPTED.
NEEDS_PREVIOUS_RECEIPT = "previous-receipt"
#: R32 without the whole anchoring path of an acceptance signed by a retired key (AC-7).
NEEDS_ANCHORING_PATH = "anchoring-path"
#: AC-18: a signature in an era whose key history was not given is not checked; like the
#: previous receipt, it makes the verdict PARTIAL, never ACCEPTED (AR-20).
NEEDS_ERA_HISTORY = "era-key-history"
#: The beginnings of R32's not-checked reasons, and of the report's limits for them (AR-20).
LINK_NOT_CHECKED = "link not checked"
NOT_ANCHORED = "signed by a retired key, not anchored to its key change"
#: acceptance-v1.md, AC-13: an acceptance below a chain break is never anchored.
BEFORE_BREAK = "signed before a chain break, not anchored across it"

#: Which key may sign which line, by the completion's binding. ``gate`` is the key
#: the verified enrollment line names; ``witness`` and ``plane`` are trust anchors.
ROLE_OF_LINE = {
    "enrollment": "plane",
    "acceptance": "plane",
    "witness": "witness",
}
ROLE_OF_COMPLETION = {
    BINDING_ENROLLMENT: "gate",
    BINDING_WITNESSED: "witness",
    BINDING_CERTIFICATE: "certificate",
}
_ROLE_NAMES = {"plane": "the plane's acceptance key", "witness": "the plane's level-2 witness key",
               "gate": "the enrolled gate key", "certificate": "a certificate"}


def plane_keys(anchors: Any, kind: str) -> tuple[bytes, ...]:
    """The keys taken as the plane's acceptance key for a line ``kind`` (AC-4, AC-5):
    ``acceptance``, the keys taken at this acceptance's seq; ``enrollment``, every key of the
    plane's line of acceptance keys; ``revocations``, the newest key alone; ``retired``, the
    retired keys of the line. Without a key history, the pinned key (no retired key)."""
    if not isinstance(anchors, TrustAnchors):
        return ()
    line = anchors.plane_line
    if line is None:
        return () if kind == "retired" else (anchors.plane_key,)
    return tuple(getattr(line, kind))


def _plane_signer(envelope: Any, anchors: Any, kind: str) -> bytes | None:
    """The first of :func:`plane_keys` for ``kind`` that ``envelope`` verifies under, or None."""
    for key in plane_keys(anchors, kind):
        if signatures.signed_by(envelope, {"plane": key}):
            return key
    return None


def role_keys(receipt: Any, anchors: Any) -> dict[str, bytes | None]:
    """The raw key for each role: the plane's acceptance and witness keys from the
    trust anchors, and the gate key from the enrollment line, but only when that
    line verifies under a key of the plane's line of acceptance keys and the key is not
    one of the plane's own."""
    if not isinstance(anchors, TrustAnchors):
        return {}
    keys: dict[str, bytes | None] = {"plane": anchors.plane_key, "witness": anchors.witness_key,
                                     "gate": None}
    line = receipt.line("enrollment") if isinstance(receipt, Receipt) else None
    if line is not None and (_plane_signer(line.envelope, anchors, "enrollment") is not None
                             or _enrollment_unknown(anchors)):
        raw = _b64_std(_get(line.statement, "predicate", "key", "publicKey"))
        if raw is not None \
                and signatures.is_key_of(_get(line.statement, "predicate", "key", "algorithm"),
                                         raw) \
                and raw not in (anchors.plane_key, anchors.witness_key) \
                and raw not in plane_keys(anchors, "enrollment"):
            keys["gate"] = raw
    return keys


def _enrollment_unknown(anchors: Any) -> bool:
    """AC-18: whether an enrollment that no key of the line verifies is not checked, the
    line's first era being above 0 (the key that signed it may be of an era not given). The
    completion is then checked under the gate key that enrollment names."""
    return (getattr(getattr(anchors, "plane_line", None), "first_era", 0) or 0) > 0


def _unsafe_gate_key(receipt: Any, anchors: Any) -> bool:
    """True when the plane-signed enrollment names a gate key that is not a key of the
    algorithm its ``key.algorithm`` names, in its one form: a small-order or
    non-canonical Ed25519 key (``ztip.v2.keys``), a P-256 point not on the curve, a key
    of the other algorithm (VF-17, VF-20): refused ``KEY_INVALID``, never used."""
    line = receipt.line("enrollment") if isinstance(receipt, Receipt) else None
    if line is None or not isinstance(anchors, TrustAnchors) or \
            (_plane_signer(line.envelope, anchors, "enrollment") is None
             and not _enrollment_unknown(anchors)):
        return False
    key = _get(line.statement, "predicate", "key")
    raw = _b64_std(_get(key, "publicKey"))
    return raw is not None and not signatures.is_key_of(_get(key, "algorithm"), raw)


def _signed_line(envelope: Any, role: str, keys: Mapping[str, Any], kind: str) -> str | None:
    """None when ``envelope`` verifies under ``role``'s key, else why not."""
    if keys.get(role) is None:
        return f"{kind}: no key for {_ROLE_NAMES[role]} was available"
    signers = signatures.signed_by(envelope, keys)
    if role in signers:
        return None
    if signers:
        return (f"{kind}: signed by {_ROLE_NAMES[signers[0]]}, which may not sign a {kind} "
                f"line; no signature verifies under {_ROLE_NAMES[role]}")
    return f"{kind}: no signature verifies under {_ROLE_NAMES[role]}"


def r2_signatures(*, receipt: Receipt | None = None, anchors: TrustAnchors | None = None,
                  bundle_check: Any = None) -> RuleResult:
    """R2. For each line, at least one signature verifies under a trusted key for
    that line's role; other signatures on the line are ignored; a line with no
    signature is invalid (R1).

    Roles: the enrollment and the acceptance are signed by the plane's acceptance
    key; the witness line by the plane's level-2 witness key; the completion by
    the gate key the verified enrollment names (binding ``plane-enrollment``), by
    the witness key (``plane-witnessed``), or by a certificate (``oidc-certificate``:
    the line is a Sigstore bundle whose chain, timestamp or log entry and
    signature ``bundle_check`` verified with the Sigstore library). A valid
    signature by the wrong role is refused. The ``keyid`` is never read: every
    signature is tried against the role's key. Lines ZTIP ignores are not
    verified. Without the plane's acceptance key nothing can verify: refused.
    A plane-signed enrollment that names a small-order or non-canonical gate key
    is refused ``KEY_INVALID`` and the key is never used: with one, a trivial
    signature would verify for any message.

    ``facts`` carries ``signers``: for each line kind, the key or route that
    signed it. A certificate route whose bundle could not be verified (the
    ``github`` route, or no Sigstore library or trust root) leaves the rule not
    checked, with ``needs`` saying why.
    """
    rule = "R2"
    if not isinstance(anchors, TrustAnchors):
        return _refuse(rule, [C.SIGNATURE_INVALID], "no trusted plane acceptance key was given, "
                                                    "so no signature can be verified")
    if not isinstance(receipt, Receipt):
        return _refuse(rule, [C.SIGNATURE_INVALID], "no receipt file")
    keys = role_keys(receipt, anchors)
    completion = receipt.statement("completion")
    btype = _get(completion, "predicate", "repository", "binding", "type")
    problems: list[str] = []
    codes: set[str] = set()
    signers: dict[str, str] = {}
    unchecked = None
    witness_missing = False
    era_unchecked: list[str] = []
    plane_line = anchors.plane_line
    first_era = getattr(plane_line, "first_era", 0) or 0
    for line in receipt.lines:
        kind = line.kind
        if kind is None:
            continue
        role = lookup(ROLE_OF_COMPLETION, btype) if kind == "completion" \
            else lookup(ROLE_OF_LINE, kind)
        if role is None:
            problems.append(f"{kind}: no signing role for binding {_safe(btype)}")
            codes.add(C.SIGNATURE_INVALID)
            continue
        if role == "certificate":
            if line.bundle is None:
                problems.append("completion: a certificate-route completion travels as a "
                                "Sigstore bundle with its certificate")
                codes.add(C.SIGNATURE_INVALID)
            elif not isinstance(bundle_check, certificates.BundleCheck):
                problems.append("completion: the certificate was not verified")
                codes.add(C.SIGNATURE_INVALID)
            elif bundle_check.status == "verified":
                signers[kind] = f"certificate ({_safe(_get(completion, 'predicate', 'issuer', 'signingRoute'))})"
            elif bundle_check.status == "not_checked":
                unchecked = bundle_check
            else:
                # A trusted root that is not the pinned one is R1's, at stage 2 (VF-9); the
                # bundle is not verified either way.
                problems.append("completion: " + bundle_check.detail)
                codes.add(C.SIGNATURE_INVALID)
            continue
        if role == "gate" and keys.get("gate") is None:
            if receipt.count("enrollment") == 0:
                # The enrollment line is missing: a stage 6 fault (R7, R22), not a
                # signature fault, so R2 gives no code for it.
                continue
            if _unsafe_gate_key(receipt, anchors):
                codes.add(C.KEY_INVALID)
                problems.append("completion: the enrollment names a gate key that is no key "
                                "of its algorithm in its one form, which is never used")
                continue
            problems.append("completion: no gate key, because the enrollment line is not "
                            "signed by the plane's acceptance key or names one of the "
                            "plane's own keys")
            codes.add(C.SIGNATURE_INVALID)
            continue
        if role == "witness" and keys.get("witness") is None:
            # The plane-witnessed route's key was not given: an input left out, so the
            # lines it signs are not checked (INCOMPLETE), never a bad signature.
            witness_missing = True
            continue
        if role == "plane" and kind in ("enrollment", "acceptance"):
            # AC-4, AC-5, AC-8: the acceptance under the keys taken at its seq; the
            # enrollment under any key of the plane's line of acceptance keys.
            signer = _plane_signer(line.envelope, anchors, kind)
            if signer is not None:
                signers[kind] = f"{role} key {signatures.key_id(signer)}"
                continue
            # AC-18: in an era whose key history was not given no key is known, so the
            # signature is not checked: this acceptance's there, and an enrollment no key of
            # the line verifies while the line's first era is above 0.
            if (kind == "acceptance" and getattr(plane_line, "unknown", False)) or \
                    (kind == "enrollment" and first_era > 0):
                era_unchecked.append(kind)
                continue
        why = _signed_line(line.envelope, role, keys, kind)
        if why:
            problems.append(why)
            codes.add(C.SIGNATURE_INVALID)
        else:
            signers[kind] = f"{role} key {signatures.key_id(keys[role])}"
    if problems:
        return RuleResult(rule, REFUSED, tuple(sorted(codes or {C.SIGNATURE_INVALID})),
                          "; ".join(problems[:4]), None, {"signers": signers})
    if witness_missing:
        return RuleResult(rule, NOT_CHECKED, (), "the plane's witness key was not given, so "
                          "the lines it signs are not checked", None, {"signers": signers})
    if unchecked is not None:
        return RuleResult(rule, NOT_CHECKED, (), unchecked.detail, unchecked.needs,
                          {"signers": signers})
    if era_unchecked:
        return RuleResult(rule, NOT_CHECKED, (), f"{keyhistory.not_given(first_era)}: the "
                          f"{' and the '.join(era_unchecked)} line's signature",
                          NEEDS_ERA_HISTORY, {"signers": signers})
    return _ok(rule, "every line is signed by its role's key", {"signers": signers})


#: The oldest revocation list a verifier counts by default, measured against its
#: own clock (``--revocation-max-age`` changes it). An older list gives "revocation
#: not checked" and the verdict is at best PARTIAL.
DEFAULT_REVOCATION_MAX_AGE = timedelta(days=DEFAULT_REVOCATION_MAX_AGE_DAYS)


def r3_key_status(*, enrollment: Any = None, time_verified: datetime | None = None,
                  revocations: Any = None, completion: Any = None,
                  anchors: TrustAnchors | None = None, plane_id: str | None = None,
                  now: datetime | None = None,
                  max_age: timedelta = DEFAULT_REVOCATION_MAX_AGE) -> RuleResult:
    """R3. At the plane's ``timeVerified``, the key that signed the completion was
    enrolled and valid, and was not revoked.

    Never judged at a time the gate wrote (``issuedOn``). Binding
    ``plane-enrollment``: the enrollment's window (``validFrom`` <= time <=
    ``validUntil``, issued no later) is decided here, ``KEY_EXPIRED`` outside it,
    and the gate key must not be revoked. ``plane-witnessed``: the plane's witness
    key must not be revoked. ``oidc-certificate``: a short-lived certificate with
    no plane-enrolled key to revoke; the list is still required and read, so that
    "revocation not checked" means the same on every route (a trust root's own
    revocations since its snapshot are a stated limit).

    ``revocations`` is the plane's signed revocation list, the exact bytes of its
    file (:mod:`ztip.v2.revocations`), verified here under the plane's acceptance
    key from ``anchors``. In this order:

    * a list that cannot be used (not signed by the plane, another plane,
      malformed) is refused ``KEY_REVOKED`` (the key's status is unknown); one
      that names a small-order or non-canonical key is refused ``KEY_INVALID``;
    * a list dated later than the verifier's clock ``now`` plus the skew is
      refused ``TIME_INVALID``;
    * a key revoked at or before ``timeVerified`` is ``KEY_REVOKED``, whatever the
      list's age: a revocation, once signed, stays true;
    * otherwise revocation is not checked (``needs`` is ``revocation-list``, the
      verdict at best PARTIAL, never ACCEPTED) when there is no list, no clock,
      a list issued before ``timeVerified`` (it cannot speak for that moment), or
      a list older than ``max_age`` at the verifier's clock ("revocation not
      checked: list is N days old"). A later list is better evidence than an
      earlier one: it can name a compromise discovered after the acceptance.

    ``facts`` carries ``revocationList``, the list's issue time, whenever a list
    was read, so the report can always print its age.
    """
    rule = "R3"
    btype = _get(completion, "predicate", "repository", "binding", "type") \
        if completion is not None else BINDING_ENROLLMENT
    keys: list[tuple[str, Any]] = []
    if btype == BINDING_CERTIFICATE:
        pass  # a short-lived certificate: no plane-enrolled key; the list is still read
    elif btype == BINDING_WITNESSED:
        witness = anchors.witness_key if isinstance(anchors, TrustAnchors) else None
        if witness is None:
            return _not_checked(rule, "no witness key was given, so its status is unknown")
        keys.append(("the plane's witness key", signatures.key_id(witness)))
    else:
        p = _get(enrollment, "predicate")
        start, end, issued = (parse_time(_get(p, k))
                              for k in ("validFrom", "validUntil", "issuedOn"))
        if isinstance(time_verified, datetime) and _aware(time_verified) \
                and isinstance(enrollment, Mapping):
            if None in (start, end, issued) or not (
                    issued <= time_verified and start <= time_verified <= end):
                return _refuse(rule, [C.KEY_EXPIRED],
                               "the enrollment was not valid at the plane's timeVerified")
        keys.append(("the gate key", _get(p, "key", "keyId")))
    if not (isinstance(time_verified, datetime) and _aware(time_verified)):
        return _not_checked(rule, "the plane's timeVerified is unknown, so the key's status "
                                  "at that time was not checked")
    if revocations is None:
        return RuleResult(rule, NOT_CHECKED, (), "revocation not checked: no revocation list "
                                                 "was given", NEEDS_REVOCATION_LIST)
    if not isinstance(anchors, TrustAnchors):
        return _not_checked(rule, "no trust anchors were given, so the revocation list could not "
                                  "be verified")
    listed, why, code = None, "", None
    for key in plane_keys(anchors, "revocations"):
        listed, why, code = revocation_list.read_coded(revocations, plane_key=key,
                                                       plane_id=plane_id)
        if listed is not None or why != revocation_list.NOT_SIGNED:
            break
    if listed is None and why == revocation_list.NOT_SIGNED and any(
            revocation_list.read_coded(revocations, plane_key=key, plane_id=plane_id)[1]
            != revocation_list.NOT_SIGNED for key in plane_keys(anchors, "retired")):
        # AC-4: a revocation list is judged under the newest key of the line alone; a
        # retired key never signs a current list.
        return _refuse(rule, [C.KEY_INVALID], "the revocation list is signed by a retired key "
                                              "of the plane's line of acceptance keys: a "
                                              "retired key never signs a current list")
    if listed is None:
        return _refuse(rule, [code], f"the revocation list given cannot be used ({why}), "
                                     "so the key's status is unknown")
    facts = {"revocationList": listed.issued_on}
    issued_on = _iso(listed.issued_on)
    if not (isinstance(now, datetime) and _aware(now)):
        return RuleResult(rule, NOT_CHECKED, (), "revocation not checked: no verifier clock to "
                                                 "judge the list's age",
                          NEEDS_REVOCATION_LIST, facts)
    if not isinstance(max_age, timedelta):
        return RuleResult(rule, NOT_CHECKED, (), "revocation not checked: no maximum age for "
                                                 "the list was given",
                          NEEDS_REVOCATION_LIST, facts)
    if listed.issued_on - now > _SKEW:
        return RuleResult(rule, REFUSED, (C.TIME_INVALID,),
                          f"the revocation list is dated {issued_on}, later than the verifier's "
                          f"clock ({_iso(now)}) plus five minutes", None, facts)
    revoked = [label for label, kid in keys if listed.revoked_at(kid, time_verified)]
    if revoked:
        return RuleResult(rule, REFUSED, (C.KEY_REVOKED,),
                          ", ".join(revoked) + " was revoked at or before the plane's "
                                               "timeVerified", None, facts)
    if listed.issued_on < time_verified:
        return RuleResult(rule, NOT_CHECKED, (),
                          f"revocation not checked: the revocation list was issued "
                          f"{issued_on}, before the plane accepted the receipt "
                          f"({_iso(time_verified)})", NEEDS_REVOCATION_LIST, facts)
    age = now - listed.issued_on
    if age > max_age:
        return RuleResult(rule, NOT_CHECKED, (),
                          f"revocation not checked: list is {age.days} days old at the "
                          f"verifier's clock, older than the maximum of {max_age.days} days "
                          f"(issued {issued_on})", NEEDS_REVOCATION_LIST, facts)
    if not keys:
        return _ok(rule, "a certificate route: no plane-enrolled key to revoke (revocation "
                         f"list issued {issued_on} read)", facts)
    return _ok(rule, f"not revoked in the list issued {issued_on}", facts)


def _iso(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


# -- R4 to R8: what the statements are about, and who may say it ---------------

def r4_predicate_types(completion: Any, *, enrollment: Any = None,
                       acceptance: Any = None, witness: Any = None,
                       completion_required: bool = True) -> RuleResult:
    """R4. Statement type and predicate type are the known v1 values, line by line.
    The verdict passes only statements that match their schema, and then the
    completion is not required here (R0 judges a missing one)."""
    rule = "R4"
    wrong = []
    for label, statement, expected, required in (
            ("completion", completion, COMPLETION_PREDICATE, completion_required),
            ("enrollment", enrollment, GATE_KEY_PREDICATE, False),
            ("acceptance", acceptance, ACCEPTANCE_PREDICATE, False),
            ("witness", witness, WITNESS_PREDICATE, False)):
        if statement is None and not required:
            continue
        if (not isinstance(statement, Mapping)
                or statement.get("_type") != STATEMENT_TYPE
                or statement.get("predicateType") != expected
                or not isinstance(statement.get("predicate"), Mapping)):
            wrong.append(label)
    if wrong:
        return _refuse(rule, [C.PREDICATE_UNKNOWN],
                       "not the known statement and predicate type: " + ", ".join(wrong))
    return _ok(rule)


_TREE_LENGTH = {"sha1": 40, "sha256": 64}
_HEX = re.compile(r"[0-9a-f]+")


def r5_subjects(completion: Any, *, enrollment: Any = None,
                acceptance: Any = None) -> RuleResult:
    """R5. Exactly one subject, whose ``gitTree`` length agrees with ``objectFormat``.

    40 hex characters is SHA-1, 64 is SHA-256; the length and ``objectFormat``
    must agree, and neither wins over the other. Other digest algorithms beside
    ``gitTree`` are ignored, as in-toto requires. The acceptance names one tree of
    the same format; the enrollment's subject is the SHA-256 of its own public
    key's bytes, and its ``keyId`` is its ``key.algorithm``, ``:SHA256:`` and that digest.
    """
    rule = "R5"
    problems = []
    if completion is not None:
        fmt = _get(completion, "predicate", "objectFormat")
        tree = _single_tree(completion)
        want = lookup(_TREE_LENGTH, fmt)
        if want is None:
            problems.append("objectFormat is not sha1 or sha256")
        elif tree is None or len(tree) != want:
            problems.append(f"completion subject is not one {fmt} gitTree")
        if acceptance is not None:
            accepted_tree = _single_tree(acceptance)
            if accepted_tree is None or (want is not None and len(accepted_tree) != want):
                problems.append("acceptance subject is not one gitTree of the same format")
    elif acceptance is not None:
        accepted_tree = _single_tree(acceptance)
        if accepted_tree is None or len(accepted_tree) not in _TREE_LENGTH.values():
            problems.append("acceptance subject is not one gitTree")
    if enrollment is not None:
        problems.extend(_enrollment_subject_problems(enrollment))
    if problems:
        return _refuse(rule, [C.SUBJECT_INVALID], "; ".join(problems))
    return _ok(rule)


def _enrollment_subject_problems(enrollment: Any) -> list[str]:
    subject = _get(enrollment, "subject")
    digest = _get(subject, 0, "digest", "sha256")
    if not (isinstance(subject, list) and len(subject) == 1 and isinstance(digest, str)
            and len(digest) == 64 and _HEX.fullmatch(digest)):
        return ["enrollment subject is not one sha256 digest"]
    raw = _b64_std(_get(enrollment, "predicate", "key", "publicKey"))
    if raw is None or hashlib.sha256(raw).hexdigest() != digest:
        return ["enrollment subject is not the SHA-256 of its public key"]
    algorithm = _get(enrollment, "predicate", "key", "algorithm")
    if _get(enrollment, "predicate", "key", "keyId") != f"{algorithm}:SHA256:{digest}":
        return ["enrollment keyId is not its algorithm, :SHA256: and the subject digest"]
    return []


def r6_subject_is_tree(completion: Any, *, tree: str | None) -> RuleResult:
    """R6. The subject equals the tree being judged, computed by the verifier itself."""
    rule = "R6"
    if tree is None:
        return _not_checked(rule, "no tree in hand: the subject was not compared with "
                                  "anything the verifier computed")
    subject = _single_tree(completion)
    if subject is None or not isinstance(tree, str) or subject != tree:
        return _refuse(rule, [C.SUBJECT_MISMATCH],
                       f"subject {_safe(subject)} is not the tree in hand {_safe(tree)}")
    return _ok(rule)


def r7_repository_binding(completion: Any, *, repository: JudgedRepository | None,
                          plane_id: str | None, enrollment: Any = None,
                          enrollment_digest: str | None = None,
                          certificate: CertificateIdentity | None = None,
                          contracts: ContractHistory | None = None) -> RuleResult:
    """R7. The repository is the one being judged, and the binding's, never the
    issuer's own word.

    ``repository`` (the repository being judged) is a required input. The
    completion's repository and every contract text in hand must name it, with
    its address, and wherever a contract text carries a numeric repository id it
    must equal the judged repository's, at every level. Below level 2 the judged
    id is optional: given without one, the contract's id is not compared and the
    report says "repository not checked" by id; at level 2 a judged repository
    given without an id is refused. At level 2 the contract must carry the id and
    the owner id. Early warning and level 1: ``repository.binding`` names line 1
    by digest, line 1 lists the repository, was enrolled by the expected plane
    (``plane_id``), and the issuer is the enrolled gate. Level 2 (binding
    ``oidc-certificate`` or ``plane-witnessed``): the certificate's repository
    address and numeric id are the judged repository's, its owner id is the
    contract's, and the issuer id is the identity the certificate was issued to.
    On the plane-witnessed route the identity is the one the witness statement
    records. ``enrollment_digest`` is the SHA-256 of line 1's exact bytes.
    """
    rule = "R7"
    if not isinstance(repository, JudgedRepository) or not isinstance(repository.name, str) \
            or not isinstance(repository.uri, str):
        return _refuse(rule, [C.REPOSITORY_MISMATCH],
                       "the repository being judged was not given")
    problems = []
    p = _get(completion, "predicate")
    level = _get(p, "assurance", "level")
    binding = _get(p, "repository", "binding")
    if _get(p, "repository", "name") != repository.name:
        problems.append("the completion names another repository")
    versions = contracts.versions if isinstance(contracts, ContractHistory) else ()
    for version in versions:
        terms = version.terms
        if terms is None:
            continue
        if terms.repository_name != repository.name or terms.repository_uri != repository.uri:
            problems.append(f"contract {_safe(version.digest)[:12]} is for another repository")
        elif terms.repository_id is not None and terms.repository_id != repository.id \
                and (repository.id is not None or level == LEVEL_2):
            # Below level 2 the judged id is optional: when it is not given, the
            # contract's id is not compared (the report says so).
            problems.append("the contract's repository id is not the judged repository's id")
        elif level == LEVEL_2 and (terms.repository_id is None
                                   or terms.repository_owner_id is None):
            problems.append("a level-2 contract must carry the repository id and owner id")
    btype = _get(binding, "type")
    if btype == BINDING_ENROLLMENT:
        if level not in (EARLY_WARNING, LEVEL_1):
            problems.append("an enrollment binding cannot carry level " + _safe(level))
        if enrollment is None or enrollment_digest is None:
            problems.append("no enrollment line to bind the repository to")
        else:
            if _get(binding, "digest", "sha256") != enrollment_digest:
                problems.append("the binding names another enrollment line")
            repositories = _get(enrollment, "predicate", "repositories")
            if not isinstance(repositories, list) or repository.name not in repositories:
                problems.append("the judged repository is not enrolled for this key")
            gate = gate_id_of(_get(p, "issuer", "id"))
            if gate is None or gate != _get(enrollment, "predicate", "gate", "id"):
                problems.append("the issuer is not the enrolled gate")
            if not isinstance(plane_id, str) or \
                    _get(enrollment, "predicate", "plane", "id") != plane_id:
                problems.append("the enrollment comes from another plane")
    elif btype in (BINDING_CERTIFICATE, BINDING_WITNESSED):
        if level != LEVEL_2:
            problems.append(f"a {btype} binding is for level-2 only")
        if certificate is None:
            if problems:
                return _refuse(rule, [C.REPOSITORY_MISMATCH], "; ".join(problems))
            return _refuse(rule, [C.REPOSITORY_MISMATCH],
                           "no readable certificate claims: the completion carries no "
                           "certificate the verifier could read", needs=NEEDS_SIGNATURE_VERIFIER)
        if not isinstance(certificate, CertificateIdentity):
            problems.append("the certificate claims are not readable")
        else:
            if certificate.repository_uri != repository.uri:
                problems.append("certificate repository address is not the judged one")
            if repository.id is None or certificate.repository_id != repository.id:
                problems.append("certificate repository id is not the judged one")
            if not isinstance(certificate.signer, str) or \
                    _get(p, "issuer", "id") != certificate.signer:
                problems.append("the issuer id is not the certificate's identity")
            for version in versions:
                if version.terms is not None and version.terms.repository_owner_id is not None \
                        and certificate.repository_owner_id != version.terms.repository_owner_id:
                    problems.append("certificate owner id is not the contract's")
                    break
    else:
        problems.append(f"unknown binding type {_safe(btype)}")
    if problems:
        return _refuse(rule, [C.REPOSITORY_MISMATCH], "; ".join(problems))
    return _ok(rule)


def r8_level_ceiling(completion: Any, *, enrollment: Any = None) -> RuleResult:
    """R8. The level claimed is not above the key's ceiling.

    An enrolled key's ceiling is ``level-1`` only when the enrollment says so and
    its posture check PASSED; otherwise it is ``early-warning``. An enrolled key
    can never sign ``level-2``; that takes a platform identity.
    """
    rule = "R8"
    level = _get(completion, "predicate", "assurance", "level")
    if not _member(level, LEVEL_RANK):
        return _refuse(rule, [C.LEVEL_OVERCLAIMED], f"unknown level {_safe(level)}")
    btype = _get(completion, "predicate", "repository", "binding", "type")
    if btype in (BINDING_CERTIFICATE, BINDING_WITNESSED):
        return _ok(rule, "a platform identity, not an enrolled key: R7 and R26 to R31 judge it")
    if not isinstance(enrollment, Mapping):
        return _refuse(rule, [C.LEVEL_OVERCLAIMED], "no enrollment, so no ceiling")
    ceiling = EARLY_WARNING
    if (_get(enrollment, "predicate", "ceiling") == LEVEL_1
            and _get(enrollment, "predicate", "posture", "result") == "PASSED"):
        ceiling = LEVEL_1
    if LEVEL_RANK[level] > LEVEL_RANK[ceiling]:
        return _refuse(rule, [C.LEVEL_OVERCLAIMED],
                       f"claims {level} with a key whose ceiling is {ceiling}")
    return _ok(rule)


# -- R9 to R13: the contract ---------------------------------------------------

def r9_level_required(completion: Any, *, contracts: ContractHistory | None) -> RuleResult:
    """R9. The level is at least what the current contract requires for a merge.

    A contract that does not say requires ``level-1``. ``early-warning`` is
    enough only when the contract says ``early-warning`` itself. Which version is
    current is the plane's word (its records, or ``currentContract`` in its
    signed acceptance), never the order the caller listed versions in.
    """
    rule = "R9"
    terms = _current_terms(contracts)
    if terms is None:
        return _not_checked(rule, "the current contract is unknown or its text is not "
                                  "in hand")
    required = terms.required_level
    if required == EARLY_WARNING and not terms.required_level_explicit:
        required = DEFAULT_REQUIRED_LEVEL
    level = _get(completion, "predicate", "assurance", "level")
    if not _member(required, LEVEL_RANK) or not _member(level, LEVEL_RANK):
        return _refuse(rule, [C.LEVEL_INSUFFICIENT],
                       f"cannot compare level {_safe(level)} with {_safe(required)}")
    if LEVEL_RANK[level] < LEVEL_RANK[required]:
        return _refuse(rule, [C.LEVEL_INSUFFICIENT],
                       f"{level} is below the {required} the contract requires")
    return _ok(rule)


def r10_contract_published(completion: Any, *,
                           contracts: ContractHistory | None) -> RuleResult:
    """R10. The repository has a published contract and the digest names one version."""
    rule = "R10"
    if not isinstance(contracts, ContractHistory) or not contracts.versions:
        return _refuse(rule, [C.POLICY_NOT_PUBLISHED], "no published contract")
    if contracts.find(_contract_digest(completion)) is None:
        return _refuse(rule, [C.CONTRACT_UNKNOWN],
                       "the contract digest names no published version")
    return _ok(rule)


def r11_contract_not_tightened(completion: Any, *,
                               contracts: ContractHistory | None) -> RuleResult:
    """R11. An older contract version passes only if the current one does not tighten it.

    Needs to know which version is current: online the plane's numbered history,
    offline the digest the plane named in its acceptance. Without that, it is not
    checked. Without both texts it fails closed with ``CONTRACT_UNVERIFIABLE``
    (that case is R12).
    """
    rule = "R11"
    named, current, reason = _named_and_current(completion, contracts)
    if reason:
        return _not_checked(rule, reason)
    if current is not None and named.digest == current.digest:
        return _ok(rule, "the named version is the current one")
    if current is None or named.terms is None or current.terms is None:
        return _refuse(rule, [C.CONTRACT_UNVERIFIABLE],
                       "an older contract version was named and its text or the current "
                       "text is not in hand, so tightening cannot be ruled out")
    tightened = current.terms.tightenings(named.terms)
    if tightened:
        return _refuse(rule, [C.CONTRACT_TIGHTENED],
                       "the current version tightens the named one: " + "; ".join(tightened))
    return _ok(rule)


def r12_contract_verifiable(completion: Any, *,
                            contracts: ContractHistory | None) -> RuleResult:
    """R12. When an older version is named, both texts must be in hand, or it fails closed."""
    rule = "R12"
    named, current, reason = _named_and_current(completion, contracts)
    if reason:
        return _not_checked(rule, reason)
    if current is not None and named.digest == current.digest:
        return _ok(rule, "the named version is the current one")
    if current is None or named.terms is None or current.terms is None:
        return _refuse(rule, [C.CONTRACT_UNVERIFIABLE],
                       "older contract named without the texts to compare")
    return _ok(rule)


def _named_and_current(completion: Any, contracts: Any):
    if not isinstance(contracts, ContractHistory):
        return None, None, "no contract history"
    named = contracts.find(_contract_digest(completion))
    if named is None:
        return None, None, "the named contract is not published (R10)"
    current = contracts.current
    if current is None and isinstance(contracts.current_digest, str):
        # The plane named the current version by digest and its text is not in
        # hand: the same version is fine; an older one cannot be compared.
        return (named, named, "") if named.digest == contracts.current_digest \
            else (named, None, "")
    if current is None:
        return None, None, ("which version is current is not known from the plane, so "
                            "currency was not checked")
    return named, current, ""


def r13_results_cover_contract(completion: Any, *,
                               contracts: ContractHistory | None) -> RuleResult:
    """R13. The results answer exactly the named contract's checks.

    Every check of the named contract version has exactly one result, matched by
    id and definition digest; every result is for a check of that version; and
    a ``PASSED`` completion under a contract with no checks is refused
    (``NO_CHECK_RESULTS``): nothing it requires was verified.
    """
    rule = "R13"
    named = contracts.find(_contract_digest(completion)) \
        if isinstance(contracts, ContractHistory) else None
    if named is None or named.terms is None:
        return _not_checked(rule, "the named contract's text is not in hand")
    checks = _get(completion, "predicate", "checks")
    if not isinstance(checks, list):
        return _refuse(rule, [C.RESULTS_DO_NOT_COVER_REQUEST], "checks is not an array")
    found_codes, problems = [], []
    required_ids = {check_id for check_id, _ in named.terms.checks}
    if not named.terms.checks and _get(completion, "predicate", "result") == "PASSED":
        found_codes.append(C.NO_CHECK_RESULTS)
        problems.append("PASSED under a contract with no checks")
    by_id = _checks_by_id(checks)
    for check_id, digest in named.terms.checks:
        matching = by_id.get(check_id, [])
        if len(matching) != 1:
            found_codes.append(C.RESULTS_DO_NOT_COVER_REQUEST)
            problems.append(f"{check_id}: {len(matching)} results")
        elif _get(matching[0], "definition", "digest", "sha256") != digest:
            found_codes.append(C.CHECK_DEFINITION_MISMATCH)
            problems.append(f"{check_id}: definition is not the contract's")
    extra = [_safe(_get(c, "id")) for c in checks if not _member(_get(c, "id"), required_ids)]
    if extra:
        found_codes.append(C.CHECK_NOT_IN_CONTRACT)
        problems.append("results for checks the contract does not have: "
                        + ", ".join(extra[:10]) + (", ..." if len(extra) > 10 else ""))
    if found_codes:
        return _refuse(rule, found_codes, "; ".join(problems))
    return _ok(rule)


# -- R14 to R17: the checks and the claim --------------------------------------

def r14_check_sources(completion: Any) -> RuleResult:
    """R14. No check definition comes from the tree under test."""
    rule = "R14"
    checks = _get(completion, "predicate", "checks")
    if not isinstance(checks, list):
        return _refuse(rule, [C.CHECK_SOURCE_UNTRUSTED], "checks is not an array")
    bad = [_safe(_get(c, "id")) for c in checks
           if not _member(_get(c, "definition", "annotations", "source"),
                          TRUSTED_CHECK_SOURCES)]
    if bad:
        return _refuse(rule, [C.CHECK_SOURCE_UNTRUSTED],
                       "definition not from the contract or base revision: " + ", ".join(bad))
    return _ok(rule)


def r15_result_consistency(completion: Any) -> RuleResult:
    """R15. PASSED has at least one check, every check PASSED and no reason code;
    FAILED has at least one reason code; every reason code is an issuer code."""
    rule = "R15"
    result = _get(completion, "predicate", "result")
    reasons = _get(completion, "predicate", "reasonCodes")
    checks = _get(completion, "predicate", "checks")
    found, problems = [], []
    if not isinstance(reasons, list):
        found.append(C.REASON_CODES_INCONSISTENT)
        problems.append("reasonCodes is not an array")
        reasons = None
    elif not all(_member(r, C.ISSUER_REASON_CODES) for r in reasons) \
            or len(set(reasons)) != len(reasons):
        found.append(C.REASON_CODES_INCONSISTENT)
        problems.append("a reason code is not an issuer code, or one is repeated")
    if result == "PASSED":
        if not isinstance(checks, list) or not checks:
            found.append(C.NO_CHECK_RESULTS)
            problems.append("PASSED with no check results")
        elif any(_get(c, "result") != "PASSED" for c in checks):
            found.append(C.RESULTS_CONTRADICT_STATUS)
            problems.append("PASSED with a check that did not pass")
        if reasons:
            found.append(C.REASON_CODES_INCONSISTENT)
            problems.append("PASSED with reason codes")
    elif result == "FAILED":
        if reasons is not None and not reasons:
            found.append(C.REASON_CODES_INCONSISTENT)
            problems.append("FAILED with no reason code")
    else:
        found.append(C.RESULTS_CONTRADICT_STATUS)
        problems.append(f"result {_safe(result)} is neither PASSED nor FAILED")
    if found:
        return _refuse(rule, found, "; ".join(problems))
    return _ok(rule)


def r16_clean_copy(completion: Any) -> RuleResult:
    """R16. Level 1 and level 2 need ``cleanCopy`` exactly true."""
    rule = "R16"
    level = _get(completion, "predicate", "assurance", "level")
    if level == EARLY_WARNING:
        return _ok(rule)
    if _get(completion, "predicate", "assurance", "cleanCopy") is not True:
        return _refuse(rule, [C.NOT_CLEAN_COPY],
                       f"{_safe(level)} needs the checks to run on a clean copy")
    return _ok(rule)


def r17_identifiers(completion: Any, *, enrollment: Any = None, acceptance: Any = None,
                    contracts: ContractHistory | None = None,
                    witness: Any = None) -> RuleResult:
    """R17. Every identifier uses the restricted character set (``ztip.v2.identifiers``).

    Every field listed in ``IDENTIFIER_FIELDS``, in every statement and every
    contract text in hand: repository names, gate, check and session ids, version
    labels, URIs (including a level-2 issuer id) and path patterns. That
    identifiers are never placed inside a command is a rule for implementations,
    not something a receipt can show.
    """
    rule = "R17"
    documents = {"completion": [completion], "enrollment": [enrollment],
                 "acceptance": [acceptance], "witness": [witness],
                 "contract": [v.document for v in (contracts.versions if isinstance(
                     contracts, ContractHistory) else ()) if v.document is not None]}
    bad = []
    for statement, path, kind, required in IDENTIFIER_FIELDS:
        for document in documents[statement]:
            if document is None:
                continue
            for value in _walk(document, path, required):
                ok = is_valid_issuer_id(value) if kind == "issuer_id" else is_valid(kind, value)
                if not ok:
                    bad.append(f"{statement} {'.'.join(path)}")
                    break
    if bad:
        return _refuse(rule, [C.IDENTIFIER_INVALID],
                       "outside the restricted characters: " + ", ".join(dict.fromkeys(bad)))
    return _ok(rule)


_ABSENT = object()


def _walk(node: Any, path: tuple[str, ...], required: bool):
    """Every value at ``path``; a missing required value yields ``_ABSENT``."""
    if not path:
        yield node
        return
    head, rest = path[0], path[1:]
    if head == "*":
        if isinstance(node, list):
            for item in node:
                yield from _walk(item, rest, required)
        elif required:
            yield _ABSENT
    elif head in ("<key>", "<value>"):
        if isinstance(node, Mapping):
            for key, value in node.items():
                yield key if head == "<key>" else value
        elif required:
            yield _ABSENT
    elif isinstance(node, Mapping) and head in node:
        yield from _walk(node[head], rest, required)
    elif required:
        yield _ABSENT


# -- R18 to R21: freshness, time, issuer, enforcement --------------------------

def r18_nonce(completion: Any, *, plane_id: str | None, nonce_record: NonceRecord | None = None,
              completion_digest: str | None = None, time_verified: datetime | None = None,
              acceptance: Any = None, contracts: ContractHistory | None = None) -> RuleResult:
    """R18. The nonce was issued by the expected plane for this repository and
    tree, used once, within its lifetime.

    Online (the plane): ``nonce_record`` is what the plane recorded when it issued
    the nonce, ``completion_digest`` the SHA-256 of this completion's line,
    ``time_verified`` the plane's clock. Resubmitting the same completion is not
    reuse. The lifetime is capped at a day whatever the record says.
    Offline: the nonce must equal the one the plane's acceptance names, and the
    acceptance's ``timeVerified`` must fall within the named contract's nonce
    lifetime after the plane-recorded ``nonceIssuedOn``. Every condition that is
    true is reported: a nonce can be both reused and expired.
    """
    rule = "R18"
    p = _get(completion, "predicate")
    nonce = _get(p, "nonce")
    if not isinstance(plane_id, str) or _get(p, "plane", "id") != plane_id:
        return _refuse(rule, [C.NONCE_UNKNOWN], "the nonce was not issued by the expected plane")
    if nonce_record is not None:
        if not isinstance(nonce_record, NonceRecord):
            return _refuse(rule, [C.NONCE_UNKNOWN], "the nonce record is not readable")
        issued_for = (nonce_record.nonce, nonce_record.plane_id, nonce_record.repository,
                      nonce_record.tree)
        claimed = (nonce, plane_id, _get(p, "repository", "name"), _single_tree(completion))
        if not isinstance(nonce, str) or issued_for != claimed:
            return _refuse(rule, [C.NONCE_UNKNOWN],
                           "the plane did not issue this nonce for this plane, repository "
                           "and tree")
        found, problems = [], []
        if (nonce_record.consumed_by is not None
                and (completion_digest is None
                     or nonce_record.consumed_by != completion_digest)):
            found.append(C.NONCE_REUSED)
            problems.append("the nonce was already used by another completion")
        lifetime = nonce_record.lifetime if isinstance(nonce_record.lifetime, timedelta) \
            else timedelta(0)
        issued_at = nonce_record.issued_at
        expired = _expired(issued_at, lifetime, time_verified)
        if expired:
            found.append(C.NONCE_EXPIRED)
            problems.append("the nonce's lifetime has passed")
        if found:
            return _refuse(rule, found, "; ".join(problems))
        if expired is None:
            return _not_checked(rule, "no plane time given, so the lifetime was not checked")
        return _ok(rule)
    if acceptance is not None:
        a = _get(acceptance, "predicate")
        if not isinstance(nonce, str) or _get(a, NONCE_EXTENSION) != nonce:
            return _refuse(rule, [C.NONCE_UNKNOWN],
                           "the nonce is not the one the acceptance line was issued for")
        named = contracts.find(_contract_digest(completion)) \
            if isinstance(contracts, ContractHistory) else None
        if named is None or named.terms is None:
            return _not_checked(rule, "the nonce matches the acceptance; its lifetime needs "
                                      "the named contract's text")
        lifetime = timedelta(minutes=named.terms.nonce_lifetime_minutes)
        expired = _expired(parse_time(_get(a, NONCE_ISSUED_EXTENSION)), lifetime,
                           parse_time(_get(a, "timeVerified")))
        if expired is None:
            return _refuse(rule, [C.NONCE_UNKNOWN], "the acceptance gives no readable nonce "
                                                    "issue time or verification time")
        if expired:
            return _refuse(rule, [C.NONCE_EXPIRED],
                           "the plane accepted the completion after the nonce's lifetime")
        return _ok(rule)
    return _not_checked(rule, "no nonce record and no acceptance line to compare the nonce "
                              "with (R22 refuses a receipt without an acceptance line)")


def _expired(issued_at: Any, lifetime: timedelta, time_verified: Any) -> bool | None:
    if not (isinstance(issued_at, datetime) and _aware(issued_at)
            and isinstance(time_verified, datetime) and _aware(time_verified)):
        return None
    lifetime = min(max(lifetime, timedelta(0)), timedelta(minutes=MAX_NONCE_LIFETIME_MINUTES))
    # A difference, never a sum: a time near the year 9999 plus the lifetime would not
    # be a time at all.
    return time_verified - issued_at > lifetime


def r19_times(completion: Any, *, nonce_issued_at: datetime | None,
              time_verified: datetime | None, now: datetime | None = None) -> RuleResult:
    """R19. The completion's times are in order and inside the plane's own times.

    ``startedOn`` <= ``finishedOn`` <= ``issuedOn``, all RFC 3339 UTC; the nonce's
    issue time <= ``issuedOn`` <= the acceptance's ``timeVerified``, each with
    five minutes of clock skew, so a time the gate wrote is never taken on its
    own word. ``nonce_issued_at`` and ``time_verified`` are the plane's clock: its
    nonce record and its own time online, ``nonceIssuedOn`` and ``timeVerified``
    from its signed acceptance offline. ``now`` is the verifier's own clock: a
    ``timeVerified`` more than five minutes ahead of it is refused. Without
    ``now`` (or with a time that is not timezone-aware) that cannot be ruled out,
    so the rule is not checked: it never holds on less than all three clocks.
    """
    rule = "R19"
    p = _get(completion, "predicate")
    started, finished, issued = (parse_time(_get(p, k))
                                 for k in ("startedOn", "finishedOn", "issuedOn"))
    if started is None or finished is None or issued is None:
        return _refuse(rule, [C.TIME_INVALID], "a time is not RFC 3339 UTC")
    problems = []
    if not started <= finished <= issued:
        problems.append("times are out of order")
    known = all(isinstance(t, datetime) and _aware(t) for t in (nonce_issued_at, time_verified))
    if known:
        if nonce_issued_at - issued > _SKEW:
            problems.append("issued before the plane issued the nonce")
        if issued - time_verified > _SKEW:
            problems.append("issued after the plane verified it")
        if isinstance(now, datetime) and _aware(now) and time_verified - now > _SKEW:
            problems.append("the plane's verification time is in the future")
    if problems:
        return _refuse(rule, [C.TIME_INVALID], "; ".join(problems))
    if not known:
        return _not_checked(rule, "without the plane's nonce issue time and verification "
                                  "time the completion's times were only checked for order")
    if not (isinstance(now, datetime) and _aware(now)):
        return _not_checked(rule, "the verifier's clock was not given, so a verification "
                                  "time in the future was not ruled out")
    return _ok(rule)


def r20_issuer_profile(completion: Any, *, contracts: ContractHistory | None) -> RuleResult:
    """R20. ``issuer.profile`` is at least the current contract's minimum."""
    rule = "R20"
    terms = _current_terms(contracts)
    if terms is None:
        return _not_checked(rule, "the current contract is unknown or its text is not "
                                  "in hand")
    profile = _get(completion, "predicate", "issuer", "profile")
    if not _is_int(profile) or profile < terms.min_issuer_profile:
        return _refuse(rule, [C.ISSUER_PROFILE_TOO_OLD],
                       f"issuer profile {_safe(profile)} is below the contract's "
                       f"minimum {terms.min_issuer_profile}")
    return _ok(rule)


def r21_enforcement(completion: Any, *, contracts: ContractHistory | None,
                    session_record: SessionRecord | None = None,
                    acceptance: Any = None, repository: JudgedRepository | None = None,
                    plane_id: str | None = None) -> RuleResult:
    """R21. If the named contract requires runtime enforcement, the issuer's own
    enforcement block covers the agent's whole work session, from the start the
    plane recorded to the end of the check run, with no gap.

    The work window is a session the plane minted: online ``session_record``,
    offline the plane's ``.../ztip/session`` in its acceptance. The block must
    name that session, start at or before the plane-recorded start and at or
    before ``startedOn``, end at or after ``finishedOn``, and report no gap.
    Online, the session record must be the expected plane's (``plane_id``) and
    for the repository being judged (``repository``), or it is refused. Work done
    before the session started is not covered by any receipt. The block sits
    inside the issuer-signed statement, so once R2 holds it was written by the
    issuing gate; a helper beside the gate cannot add it.

    ``facts`` carries ``window``: the plane-recorded session start and the end
    of the check run (``finishedOn``), the time enforcement was shown to be in
    place, or ``None`` when the contract does not require enforcement. The
    verdict prints it: a short window proves little.
    """
    rule = "R21"
    p = _get(completion, "predicate")
    if isinstance(p, Mapping) and "enforcement" in p and \
            _get(p, "repository", "binding", "type") != BINDING_ENROLLMENT:
        return _refuse(rule, [C.ENFORCEMENT_EVIDENCE_MISSING],
                       "runtime enforcement evidence comes only from a gate (a completion "
                       "bound by plane enrollment); this issuer is not a gate, so its "
                       "enforcement block is refused")
    named = contracts.find(_contract_digest(completion)) \
        if isinstance(contracts, ContractHistory) else None
    if named is None or named.terms is None:
        return _not_checked(rule, "the named contract's text is not in hand")
    if not named.terms.require_enforcement:
        return _ok(rule, "the named contract does not require runtime enforcement",
                   {"window": None})
    block = _get(p, "enforcement")
    if not isinstance(block, Mapping) or not isinstance(_get(block, "evidenceDigest", "sha256"),
                                                         str):
        return _refuse(rule, [C.ENFORCEMENT_EVIDENCE_MISSING],
                       "the contract requires enforcement evidence and there is none")
    if session_record is not None:
        if not isinstance(session_record, SessionRecord):
            return _refuse(rule, [C.ENFORCEMENT_EVIDENCE_MISSING],
                           "the session record is not readable")
        if not isinstance(repository, JudgedRepository) or not isinstance(plane_id, str) \
                or session_record.repository != repository.name \
                or session_record.plane_id != plane_id:
            return _refuse(rule, [C.ENFORCEMENT_EVIDENCE_MISSING],
                           "the plane's session record is not for the judged repository "
                           "and the expected plane")
        session_id, session_start = session_record.session_id, session_record.started_at
    elif acceptance is not None:
        session = _get(acceptance, "predicate", SESSION_EXTENSION)
        session_id, session_start = _get(session, "id"), parse_time(_get(session, "startedOn"))
        if not isinstance(session_id, str) or session_start is None:
            return _refuse(rule, [C.ENFORCEMENT_EVIDENCE_MISSING],
                           "the plane named no work session for this completion")
    else:
        return _not_checked(rule, "no plane record of the work session")
    if _get(block, "session") != session_id:
        return _refuse(rule, [C.ENFORCEMENT_EVIDENCE_MISSING],
                       "the enforcement evidence is for another session")
    covered_from = parse_time(_get(block, "coveredFrom"))
    covered_to = parse_time(_get(block, "coveredTo"))
    started = parse_time(_get(p, "startedOn"))
    finished = parse_time(_get(p, "finishedOn"))
    gaps = _get(block, "gaps")
    reasons = _get(p, "reasonCodes")
    continuous = (
        None not in (covered_from, covered_to, started, finished)
        and isinstance(session_start, datetime) and _aware(session_start)
        and session_start <= started
        and covered_from <= session_start and covered_from <= started
        and covered_to >= finished
        and _is_int(gaps) and 0 <= gaps <= ALLOWED_LIVENESS_GAPS
        and not (isinstance(reasons, list) and C.ENFORCEMENT_NOT_CONTINUOUS in reasons)
    )
    if not continuous:
        detail = ("the work session the plane recorded starts after the check run began, so "
                  "the covered window would be empty or negative"
                  if isinstance(session_start, datetime) and _aware(session_start)
                  and started is not None and session_start > started else
                  "enforcement evidence does not cover the session from its start to the "
                  "end of the check run without a gap")
        return _refuse(rule, [C.ENFORCEMENT_NOT_CONTINUOUS], detail)
    return _ok(rule, "enforcement covered the session to the end of the check run",
               {"window": (session_start, finished)})


# -- R22 to R25: acceptance, history, legacy, evidence -------------------------

def r22_acceptance(completion: Any, acceptance: Any, *, completion_digest: str | None,
                   repository: JudgedRepository | None, plane_id: str | None,
                   enrollment_digest: str | None = None,
                   contracts: ContractHistory | None = None,
                   nonce_record: NonceRecord | None = None,
                   session_record: SessionRecord | None = None,
                   witness_digest: str | None = None) -> RuleResult:
    """R22. The acceptance line agrees with the completion, the receipt and the
    inputs.

    It names the same subject, names lines 1 and 2 by digest (and no other; on
    the plane-witnessed route the completion and the witness line), its
    policy digest is the completion's contract digest, its verifier is the
    expected plane, its ``resourceUri`` is the judged repository's address, its
    result, level and reason codes agree with the completion (``COMPLETION_FAILED``
    exactly when the completion failed; only acceptance codes), and its nonce,
    nonce issue time, current contract and session agree with the completion and
    with the plane's records when they are given. At level 2 its run (``.../ztip/
    run``) is the completion's run. The digests are SHA-256 of the exact line
    bytes. Whether the plane key signed it is the signature half.
    """
    rule = "R22"
    if acceptance is None:
        return _refuse(rule, [C.ACCEPTANCE_MISSING], "no acceptance line")
    a = _get(acceptance, "predicate")
    if (not isinstance(acceptance, Mapping) or acceptance.get("_type") != STATEMENT_TYPE
            or acceptance.get("predicateType") != ACCEPTANCE_PREDICATE
            or not isinstance(a, Mapping)):
        return _refuse(rule, [C.ACCEPTANCE_MISMATCH],
                       "the acceptance line is not a verification summary")
    if not isinstance(completion, Mapping):
        return _refuse(rule, [C.ACCEPTANCE_MISMATCH], "there is no completion to match")
    p = _get(completion, "predicate")
    problems = []
    tree = _single_tree(completion)
    if tree is None or _single_tree(acceptance) != tree:
        problems.append("another subject")
    named = _named_inputs(_get(a, "inputAttestations"))
    if named is None:
        problems.append("inputAttestations are not distinct named digests")
        named = {}
    if completion_digest is not None and named.get(INPUT_COMPLETION) != completion_digest:
        problems.append("does not name this completion")
    btype = _get(p, "repository", "binding", "type")
    if btype == BINDING_ENROLLMENT:
        # Judged by inputAttestations alone: the completion's own binding digest is R7's.
        if enrollment_digest is None or named.get(INPUT_ENROLLMENT) != enrollment_digest:
            problems.append("does not name this enrollment")
        extra = set(named) - {INPUT_COMPLETION, INPUT_ENROLLMENT}
    elif btype == BINDING_WITNESSED:
        if witness_digest is None or named.get(INPUT_WITNESS) != witness_digest:
            problems.append("does not name this witness line")
        extra = set(named) - {INPUT_COMPLETION, INPUT_WITNESS}
    else:
        extra = set(named) - {INPUT_COMPLETION}
    if extra:
        problems.append("names inputs that are not lines of this receipt")
    if _get(a, "policy", "digest", "sha256") != _contract_digest(completion) \
            or not isinstance(_contract_digest(completion), str):
        problems.append("another contract")
    if not isinstance(plane_id, str) or _get(a, "verifier", "id") != plane_id \
            or _get(p, "plane", "id") != plane_id:
        problems.append("not verified by the expected plane")
    if not isinstance(repository, JudgedRepository) or \
            _get(a, "resourceUri") != repository.uri:
        problems.append("resourceUri is not the judged repository's address")
    if isinstance(repository, JudgedRepository) and repository.id is not None:
        link = chain_of(acceptance)
        if link is None or link[2] != repository.id:
            problems.append("its chain is not for the judged repository's id")
    problems.extend(_verdict_problems(p, a))
    if _get(a, NONCE_EXTENSION) != _get(p, "nonce"):
        problems.append("another nonce")
    if isinstance(nonce_record, NonceRecord) and \
            parse_time(_get(a, NONCE_ISSUED_EXTENSION)) != nonce_record.issued_at:
        problems.append("nonceIssuedOn is not the plane's record")
    current = _get(a, CURRENT_CONTRACT_EXTENSION)
    if isinstance(contracts, ContractHistory) and contracts.numbered:
        plane_current = contracts.current
        if _get(current, "digest", "sha256") != plane_current.digest \
                or _get(current, "number") != plane_current.number:
            problems.append("currentContract is not the plane's current version")
    if _get(p, "assurance", "level") == LEVEL_2:
        run, accepted_run = _get(p, "source", "run"), _get(a, RUN_EXTENSION)
        if not isinstance(run, Mapping) or not isinstance(accepted_run, Mapping) or \
                _run_key(run) is None or _run_key(run) != _run_key(accepted_run):
            problems.append("the acceptance does not name the completion's run")
    session = _get(a, SESSION_EXTENSION)
    if session is not None and _get(p, "enforcement") is not None \
            and _get(session, "id") != _get(p, "enforcement", "session"):
        problems.append("names another work session")
    if isinstance(session_record, SessionRecord) and session is not None and (
            _get(session, "id") != session_record.session_id
            or parse_time(_get(session, "startedOn")) != session_record.started_at):
        problems.append("the session is not the plane's record")
    if problems:
        return _refuse(rule, [C.ACCEPTANCE_MISMATCH], "; ".join(problems))
    if completion_digest is None:
        return _not_checked(rule, "the completion line's digest was not computed, so the "
                                  "acceptance was not shown to name it")
    return _ok(rule)


def _verdict_problems(p: Any, a: Any) -> list[str]:
    problems = []
    verdict = _get(a, "verificationResult")
    levels = _get(a, "verifiedLevels")
    reasons = _get(a, REASON_CODES_EXTENSION)
    if not isinstance(reasons, list) or not all(
            _member(r, C.ACCEPTANCE_REASON_CODES) for r in reasons):
        problems.append("reason codes outside the acceptance vocabulary")
        reasons = []
    completion_failed = _get(p, "result") == "FAILED"
    if completion_failed != (C.COMPLETION_FAILED in reasons):
        problems.append("COMPLETION_FAILED must be listed exactly when the completion failed")
    if verdict == "PASSED":
        if _get(p, "result") != "PASSED":
            problems.append("PASSED over a completion that did not pass")
        level = _get(p, "assurance", "level")
        if not _member(level, VERIFIED_LEVEL) or levels != [VERIFIED_LEVEL[level]]:
            problems.append("verifiedLevels is not the level claimed")
        if reasons:
            problems.append("PASSED with reason codes")
    elif verdict == "FAILED":
        if levels != ["FAILED"]:
            problems.append("FAILED without verifiedLevels FAILED")
        if not reasons:
            problems.append("FAILED without a reason code")
    else:
        problems.append("verificationResult is neither PASSED nor FAILED")
    return problems


def r22_acceptance_signature(*, acceptance_envelope: Any = None,
                             anchors: TrustAnchors | None = None,
                             receipt: Receipt | None = None,
                             key_history_problem: str = "",
                             key_history_untrusted: str = "",
                             unweighed: tuple[str, ...] = ()) -> RuleResult:
    """R22, signature half. The acceptance line is signed by the plane acceptance key in
    force at its seq.

    Inputs: line 3's envelope and the trust anchors, whose plane key is the key in force
    (the pinned key, or the new key of the key history's last change at or below the
    acceptance's seq). A valid signature by any other role (the gate key, the witness key)
    is refused. ``key_history_problem`` is why a key history given could not be used: it is
    refused ``KEY_INVALID``, and the pinned key alone is then in force.
    ``key_history_untrusted`` is why the history holds a chain break whose new key no walk
    back from the pinned key reaches, wherever it sits (AC-14): such a break is read as
    absent, and refused ``CHAIN_BREAK_UNTRUSTED``. ``unweighed`` names the other, previous
    and anchoring receipts whose acceptance sits in an era whose key history was not given
    (AC-18): weighed for nothing, and the rule is then not checked.
    """
    rule = "R22.signature"
    if not isinstance(anchors, TrustAnchors):
        return _refuse(rule, [C.SIGNATURE_INVALID], "no trusted plane acceptance key was given")
    if key_history_problem or key_history_untrusted:
        codes = [C.CHAIN_BREAK_UNTRUSTED] if key_history_untrusted else []
        if key_history_problem:
            codes.append(C.KEY_INVALID)
            unsigned = acceptance_envelope is not None and _signed_line(
                acceptance_envelope, "plane",
                role_keys(receipt, anchors) or {"plane": anchors.plane_key}, "acceptance")
        else:
            # AC-18: in an era whose key history was not given no signature is checked, an
            # untrusted break beside the line or not.
            unsigned = acceptance_envelope is not None and \
                _plane_signer(acceptance_envelope, anchors, "acceptance") is None \
                and not getattr(anchors.plane_line, "unknown", False)
        if unsigned:
            codes.append(C.SIGNATURE_INVALID)
        return _refuse(rule, codes, "; ".join(
            why for why in (key_history_problem, key_history_untrusted) if why))
    if acceptance_envelope is None:
        return _not_checked(rule, "no acceptance line to verify (R22 refuses its absence)")
    signer = _plane_signer(acceptance_envelope, anchors, "acceptance")
    line = anchors.plane_line
    first_era = getattr(line, "first_era", 0) or 0
    if signer is None and getattr(line, "unknown", False):
        return RuleResult(rule, NOT_CHECKED, (), f"{keyhistory.not_given(first_era)}: this "
                          "acceptance sits in that era, and no key is known there (AC-18)",
                          NEEDS_ERA_HISTORY)
    if signer is not None and unweighed:
        return RuleResult(rule, NOT_CHECKED, (), f"{keyhistory.not_given(first_era)}: "
                          f"{', '.join(unweighed)} weighed for nothing (AC-18)",
                          NEEDS_ERA_HISTORY)
    if signer is not None:
        return _ok(rule, "signed by the plane acceptance key " + signatures.key_id(signer))
    keys = role_keys(receipt, anchors) or {"plane": anchors.plane_key}
    why = _signed_line(acceptance_envelope, "plane", keys, "acceptance") or \
        "acceptance: no signature verifies under the plane's acceptance key in force at its seq"
    return _refuse(rule, [C.SIGNATURE_INVALID], why)


def r23_receipt_history(acceptance: Any, *, others: Iterable[Any] | None = None,
                        refused_others: Iterable[tuple[str, str]] = (),
                        now: datetime | None = None, own_digest: str | None = None,
                        other_digests: Iterable[str | None] | None = None,
                        previous: Any = None, previous_digest: str | None = None,
                        history: Any = None, own_content: str | None = None,
                        other_contents: Iterable[str | None] | None = None,
                        previous_content: str | None = None,
                        anchors: Iterable[tuple[int, Any, str | None, str | None]] = ()
                        ) -> RuleResult:
    """R23. Several receipts for one tree and repository: all are kept, the newest
    acceptance decides, and the receipt counts only when that decision is PASSED.

    ``acceptance`` is this receipt's line 3 and ``own_digest`` its line digest; ``others``
    are every other acceptance the plane holds for the same tree and repository (offline:
    the ones the holder has), ``other_digests`` their line digests (None for a statement
    given without its bytes). ``previous`` and ``previous_digest`` are the previous
    receipt's acceptance, when it counts, and ``history`` the key history.

    Every acceptance held for the repository, the previous and the anchoring receipts'
    included and whatever their tree, is weighed for a fork (AR-17): two different
    acceptances at one seq, by signed content (AC-2; ``own_content``, ``other_contents``,
    ``previous_content`` and each anchor's), or a fork the key history shows (AC-6), are
    ``CONFLICTING_RECEIPTS``; one given twice, in any envelope, counts once. Then the newest of this receipt's and the other
    receipts' acceptances, by chain seq and never by ``timeVerified``, decides. A newer
    ``FAILED`` acceptance than this receipt's is ``TREE_DECIDED_FAILED``. When this
    receipt's own acceptance is the newest and ``FAILED``, the rule holds with ``decided``
    ``FAILED``: the verdict, which demands a ``PASSED`` acceptance and a ``PASSED``
    decision, refuses with the plane's own reason codes. ``facts`` carries ``decided``,
    ``failuresBefore`` (failed acceptances older than the deciding one) and ``receipts``.

    ``refused_others`` are other receipts the verifier was handed that cannot
    count, each as ``(code, why)``: one over the receipt size cap
    (``RECEIPT_TOO_LARGE``), or one without an acceptance line signed by the
    plane's acceptance key (``SIGNATURE_INVALID``). They refuse: what the auditor
    was given about the tree's history cannot be weighed, and that is about the
    receipts, not about the auditor's own inputs.

    ``now`` is the verifier's clock. An acceptance, this receipt's or any other,
    whose ``timeVerified`` is later than ``now`` plus the five minutes of clock
    skew is refused ``TIME_INVALID``: it would otherwise be the newest and
    decide. Without ``now`` that cannot be ruled out, so when other acceptances
    were given and the history would hold, the rule is not checked.
    """
    rule = "R23"
    try:
        refused = [(code, why) for code, why in refused_others]
    except (TypeError, ValueError):
        return _refuse(rule, [C.CONFLICTING_RECEIPTS], "the other receipts are not readable")
    if refused:
        return _refuse(rule, [code for code, _ in refused],
                       "; ".join(why for _, why in refused[:4]))
    if acceptance is None:
        return _not_checked(rule, "no acceptance")
    tree = _single_tree(acceptance)
    resource = _get(acceptance, "predicate", "resourceUri")
    own_link = chain_of(acceptance)
    try:
        candidates = [acceptance] + list(others or ())
        digests = [own_digest] + list(other_digests or ())
        contents = [own_content] + list(other_contents or ())
    except TypeError:
        return _refuse(rule, [C.CONFLICTING_RECEIPTS], "the other acceptances are not a list")
    digests += [None] * (len(candidates) - len(digests))
    contents += [None] * (len(candidates) - len(contents))
    entries: list[tuple[int, datetime, str]] = []
    held: list[Held] = []
    for acc, digest, content in zip(candidates, digests, contents):
        when = parse_time(_get(acc, "predicate", "timeVerified"))
        verdict = _get(acc, "predicate", "verificationResult")
        link = chain_of(acc)
        if when is None or verdict not in ("PASSED", "FAILED") or link is None:
            return _refuse(rule, [C.CONFLICTING_RECEIPTS],
                           "an acceptance has no readable time, result or chain, so the "
                           "receipts cannot be ordered")
        if tree is None or _single_tree(acc) != tree \
                or _get(acc, "predicate", "resourceUri") != resource \
                or own_link is None or link[2] != own_link[2]:
            return _refuse(rule, [C.CONFLICTING_RECEIPTS],
                           "an acceptance for another tree or repository was given")
        entries.append((link[0], when, verdict))
        held.append(Held(link[0], link[1], digest, acc, content))
    # AR-28: another receipt's acceptance at seq 0 of a later era that does not name the
    # break that started the era crosses it (AC-13).
    for one in held[1:]:
        crossing = era_start_fault(one, history)
        if crossing:
            return _refuse(rule, [C.CHAIN_BREAK], "another receipt's acceptance: " + crossing)
    # The previous receipt's and the anchoring receipts' acceptances for this tree and
    # repository decide too, whatever input they arrived through (AR-17).
    before = chain_of(previous) if previous is not None else None
    extra: list[Held] = []
    if before is not None and before[2] == own_link[2]:
        extra.append(Held(before[0], before[1], previous_digest, previous, previous_content))
    for _, statement, digest, content in anchors:
        at = chain_of(statement)
        if at is not None and at[2] == own_link[2]:
            extra.append(Held(at[0], at[1], digest, statement, content))
    for one in extra:
        if _single_tree(one.statement) != tree \
                or _get(one.statement, "predicate", "resourceUri") != resource:
            continue
        when = parse_time(_get(one.statement, "predicate", "timeVerified"))
        verdict = _get(one.statement, "predicate", "verificationResult")
        if when is None or verdict not in ("PASSED", "FAILED"):
            return _refuse(rule, [C.CONFLICTING_RECEIPTS],
                           "an acceptance has no readable time, result or chain, so the "
                           "receipts cannot be ordered")
        entries.append((one.seq, when, verdict))
    clock = now if isinstance(now, datetime) and _aware(now) else None
    if clock is not None:
        future = [i for i, entry in enumerate(entries) if entry[1] - clock > _SKEW]
        if future:
            which = ", ".join("this receipt's" if i == 0 else f"held {i}" for i in future[:4])
            return _refuse(rule, [C.TIME_INVALID],
                           f"an acceptance is dated after the verifier's clock plus five "
                           f"minutes ({which}); it can never decide which result is newest")
    # Every acceptance held for the repository is weighed for a fork, the previous and the
    # anchoring receipts' too, whatever their tree (AR-17).
    weighed = list(held) + extra
    fork = seq_fork(weighed, history) or history_fork(weighed, history)
    if fork:
        return _refuse(rule, [C.CONFLICTING_RECEIPTS], fork)
    seqs = {seq for seq, _, _ in entries}
    newest = max(seqs)
    decided = next(verdict for seq, _, verdict in entries if seq == newest)
    failures = len({seq for seq, _, verdict in entries if seq < newest and verdict == "FAILED"})
    facts = {"decided": decided, "failuresBefore": failures, "receipts": len(seqs)}
    if decided != "PASSED" and entries[0][0] == newest:
        # This receipt's own acceptance is the newest and it says FAILED: the verdict
        # refuses with the plane's own reason codes (it demands a PASSED acceptance and
        # decided PASSED); TREE_DECIDED_FAILED is kept for a receipt that a newer
        # failure for the same tree overrides.
        return _ok(rule, "this receipt's own acceptance is the newest for the tree, and it is "
                         "FAILED: the verdict refuses with its reason codes", facts)
    if decided != "PASSED":
        return RuleResult(rule, REFUSED, (C.TREE_DECIDED_FAILED,),
                          "a newer acceptance for this tree is FAILED", None, facts)
    detail = f"passed after {failures} failures" if failures else "passed"
    if clock is None and len(seqs) > 1:
        return RuleResult(rule, NOT_CHECKED, (),
                          "the verifier's clock was not given, so an acceptance dated in the "
                          "future, which would be the newest, was not ruled out", None, facts)
    return _ok(rule, detail, facts)


@dataclass(frozen=True)
class Held:
    """An acceptance the verifier holds for the repository: its chain seq and link, its line
    digest (None for a statement given without its bytes) and the statement."""

    seq: tuple[int, int]
    link: str
    digest: str | None
    statement: Any
    #: The signed content (payload type and payload) of a line given as bytes, else None.
    content: str | None = None

    def identity(self) -> str:
        """The test of the same acceptance for forks (AC-2): its signed content, whatever the
        envelope bytes around it. A statement given without its bytes (a library caller's)
        is known by its text."""
        return "content:" + self.content if self.content is not None else \
            "statement:" + same_statement_key(self.statement)


def seq_fork(held: Iterable[Held], history: Any = None) -> str:
    """Why two of ``held`` are different acceptances at one seq (a fork, by signed content,
    AC-2), or ``""``."""
    first: dict[int, Held] = {}
    for one in held:
        other = first.setdefault(one.seq, one)
        if other.identity() != one.identity():
            return (f"two different acceptances, each signed by the plane, sit at the chain "
                    f"position {where(one.seq)}: a fork{retired_note(one.seq, history)}")
    return ""


def where(at: Any) -> str:
    """A chain position as text: ``era E seq S``."""
    if isinstance(at, tuple) and len(at) == 2:
        return f"era {at[0]} seq {at[1]}"
    return f"seq {at}"


def retired_note(seq: Any, history: Any) -> str:
    """AC-2: when a retired key of the line signs at ``seq``, a fork there may be the plane's
    or a forgery made with that key once it leaked; the reason says so."""
    if history is None or getattr(history, "fork", "") or not history.changes:
        return ""
    if history.key_at(seq) == history.newest():
        return ""
    return (" (a retired key of the line signs at that seq: the plane's own fork, or a "
            "forgery made with that key once it leaked; refused either way)")


def line_content(envelope: Any) -> str | None:
    """A line's signed content: its payload type and payload, or None."""
    if not isinstance(envelope, Mapping):
        return None
    kind, payload = envelope.get("payloadType"), envelope.get("payload")
    if not isinstance(kind, str) or not isinstance(payload, str):
        return None
    return kind + "\x00" + payload


def history_fork(held: Iterable[Held], history: Any) -> str:
    """Why the key history shows a fork (AC-6), or ``""``: a second handover, or an
    acceptance held at a change's seq whose link is not the change's fork marker. An
    acceptance at the seq before whose line digest is another is not by itself a fork (its
    envelope may have been written again): a link or an anchoring path that needs it refuses
    it."""
    if history is None:
        return ""
    fork = getattr(history, "fork", "")
    if fork:
        return fork
    # The acceptances held, by position: each record is weighed against those at its own
    # position alone, so the test takes time in proportion to the records and the acceptances
    # (AC-17), in the order they were given.
    at: dict[tuple[int, int], list[Held]] = {}
    for one in held:
        at.setdefault(one.seq, []).append(one)
    for change in history.markers():
        # At seq 0 of a later era the acceptance names the era's break, never a marker
        # (AR-24, AC-13, AR-27); a break is never a marker.
        if getattr(change, "kind", "change") == "break" or change.seq == 0:
            continue
        for one in at.get(change.at, ()):
            if one.link != change.last:
                return (f"the acceptance held at {where(one.seq)} links to another acceptance "
                        "than the key change there names as the old key's last: a fork")
    return ""


_SHA256_HEX = re.compile(r"[0-9a-f]{%d}" % SHA256_HEX_LENGTH)
_NUMERIC_ID = re.compile(r"[0-9]{1,%d}" % NUMERIC_ID_MAX_DIGITS)


def chain_of(acceptance: Any) -> tuple[tuple[int, int], str, str] | None:
    """``((era, seq), previousDigest, repositoryId)`` of an acceptance's chain block when it
    reads (closed, each member of its type and form, the genesis value exactly at era 0 seq
    0 and only there), else None. ``(era, seq)`` is its position (AC-1)."""
    block = _get(acceptance, "predicate", CHAIN_EXTENSION)
    if not isinstance(block, Mapping) or set(block) != {"era", "seq", "previousDigest",
                                                        "repositoryId"}:
        return None
    seq, previous, repository = block["seq"], block["previousDigest"], block["repositoryId"]
    era = block["era"]
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < GENESIS_SEQ:
        return None
    if not isinstance(era, int) or isinstance(era, bool) or era < 0:
        return None
    if not isinstance(previous, Mapping) or set(previous) != {"sha256"}:
        return None
    digest = previous["sha256"]
    if not isinstance(digest, str) or not _SHA256_HEX.fullmatch(digest) \
            or (digest == GENESIS_DIGEST) != ((era, seq) == (0, GENESIS_SEQ)):
        return None
    if not isinstance(repository, str) or not _NUMERIC_ID.fullmatch(repository):
        return None
    return (era, seq), digest, repository


def same_statement_key(statement: Any) -> str:
    """One text for one statement: two acceptances are the same statement exactly when
    these are equal (member order aside; numbers, strings and names compared exactly)."""
    return json.dumps(statement, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def r32_chain_link(acceptance: Any, *, previous: Any = None,
                   previous_digest: str | None = None,
                   previous_refused: tuple[str, str] | None = None,
                   given: bool = False, own_digest: str | None = None,
                   history: Any = None, own_content: str | None = None,
                   previous_content: str | None = None,
                   anchors: Iterable[tuple[int, Any, str | None, str | None]] = (),
                   anchors_refused: Iterable[tuple[int, str, str]] = ()) -> RuleResult:
    """R32. The acceptance's chain link holds, and an acceptance signed by a retired key is
    anchored to its key change.

    First, whether or not the previous receipt was given, a fork the key history shows
    (AR-24): a second handover, or an acceptance held at a change's seq (this receipt's, the
    previous receipt's or an anchoring receipt's) whose link is not the change's fork marker.
    At seq 0 the link is the genesis and holds with no previous receipt. Above 0 the previous
    receipt's acceptance (``previous``, its line digest ``previous_digest``) must be the one
    the link names: the steps AR-21 to AR-23, a link naming exact bytes (AC-2).
    ``previous_refused`` is ``(code, why)`` when the previous receipt was given but cannot
    count (AR-21). Then the anchoring receipts: ``anchors`` are those that count, each
    ``(number, statement, line digest, signed content)``, and ``anchors_refused`` those that
    do not, each ``(number, code, why)`` (AR-25). Last, when this acceptance's key in force
    is a retired key of the line, its anchoring path (AC-7, AR-26). Without the previous
    receipt (``given`` false) a link above 0 is not checked (AR-20), and without the whole
    path an acceptance signed by a retired key is not anchored: neither ends the rule, and
    the verdict is at best PARTIAL.
    """
    rule = "R32"
    link = chain_of(acceptance)
    if link is None:
        return _not_checked(rule, "this acceptance has no chain block that reads (stage 4)")
    seq, previous_digest_named, repository = link
    own = Held(seq, previous_digest_named, own_digest, acceptance, own_content)
    held = [own]
    before = chain_of(previous) if given and previous_refused is None else None
    prior = None
    if before is not None and before[2] == repository:
        prior = Held(before[0], before[1], previous_digest, previous, previous_content)
        held.append(prior)
    faults: list[tuple[str, str]] = [(code, why) for _, code, why in anchors_refused]
    path: list[tuple[int, Held]] = []
    for number, statement, digest, content in anchors:
        at = chain_of(statement)
        if at is None or at[2] != repository:
            faults.append((C.CHAIN_LINK_MISMATCH, f"anchoring receipt {number} has no chain "
                                                  "block that reads, or is for another "
                                                  "repository"))
            continue
        path.append((number, Held(at[0], at[1], digest, statement, content)))
    fork = history_fork(held + [one for _, one in path], history)
    if fork:
        return _refuse(rule, [C.CONFLICTING_RECEIPTS], fork)
    if given and previous_refused is not None:
        return _refuse(rule, [previous_refused[0]], previous_refused[1])
    # AR-27: every era is a chain of its own.
    breaking = chain_break_fault(own, prior, [one for _, one in path], history)
    if breaking:
        return _refuse(rule, [C.CHAIN_BREAK], breaking)
    era, number = seq
    restart = history.era_break(era) if history is not None and number == GENESIS_SEQ \
        and not getattr(history, "fork", "") else None
    not_checked: list[str] = []
    linked = ""
    if not given:
        if restart is not None:
            linked = f"the first acceptance of era {era}: it names the break that started it"
        elif seq != (0, GENESIS_SEQ):
            not_checked.append(f"{LINK_NOT_CHECKED}: {where(seq)} without the "
                               + ("break record that started its era" if number == GENESIS_SEQ
                                  else "previous receipt"))
    elif before is None or before[2] != repository or before[0] >= seq:
        if before is not None and before[2] == repository and before[0] == seq:
            fork = seq_fork(held, history)
            if fork:
                return _refuse(rule, [C.CONFLICTING_RECEIPTS],
                               f"the previous receipt's acceptance is another acceptance at "
                               f"this position, {where(seq)}: {fork}")
        return _refuse(rule, [C.CHAIN_LINK_MISMATCH],
                       "the previous receipt's acceptance has no chain that reads, is for "
                       "another repository, or is not below this acceptance's seq")
    elif number - before[0][1] > 1:
        return _refuse(rule, [C.CHAIN_GAP],
                       f"the previous receipt's acceptance is {where(before[0])}, more than "
                       f"one below {where(seq)}")
    elif previous_digest != previous_digest_named:
        return _refuse(rule, [C.CHAIN_LINK_MISMATCH],
                       "the previous receipt's acceptance line is not the one this link names: "
                       "the link is stale or names another acceptance at that seq, or the "
                       "previous receipt is not the plane's exact bytes (an unsigned member "
                       "changed or a signature added changes the line digest)")
    else:
        linked = f"linked to {where(before[0])}"
    # AR-25: an anchoring receipt that is another acceptance (by signed content) at a seq
    # already held: this acceptance's, the previous receipt's or another anchoring receipt's.
    known = {own.seq: own.identity()}
    if prior is not None:
        known.setdefault(prior.seq, prior.identity())
    for number, one in path:
        other = known.setdefault(one.seq, one.identity())
        if other != one.identity():
            faults.append((C.CONFLICTING_RECEIPTS,
                           f"anchoring receipt {number} is another "
                           f"acceptance at the chain position {where(one.seq)} than one "
                           f"already held there: a fork{retired_note(one.seq, history)}"))
    if faults:
        return _refuse(rule, [code for code, _ in faults], "; ".join(why for _, why in faults[:4]))
    refusal, missing = anchoring(own, [one for _, one in path], history)
    if refusal:
        return _refuse(rule, [C.CHAIN_LINK_MISMATCH], refusal)
    if missing:
        not_checked.append(missing)
    if not_checked:
        needs = NEEDS_PREVIOUS_RECEIPT if not_checked[0].startswith(LINK_NOT_CHECKED) \
            else NEEDS_ANCHORING_PATH
        return RuleResult(rule, NOT_CHECKED, (), "; ".join(not_checked), needs)
    if linked:
        return _ok(rule, linked)
    return _ok(rule, "the genesis: era 0 seq 0 has no previous acceptance")


def era_start_fault(one: Held, history: Any) -> str:
    """AR-27, AR-28: why an acceptance held at seq 0 of a later era crosses the break that
    started the era (it does not name that break record's line), or ``""``; nothing without
    a key history whose line holds the break."""
    if history is None or getattr(history, "fork", "") or one.seq[1] != GENESIS_SEQ:
        return ""
    started = history.era_break(one.seq[0])
    if started is None or one.link in started.lines:
        return ""
    return (f"the acceptance at {where(one.seq)}, where era {one.seq[0]} starts after a chain "
            "break, does not name the break record: a path across a break is never "
            "continuous")


def chain_break_fault(own: Held, prior: Held | None, path: Iterable[Held], history: Any
                      ) -> str:
    """AR-27: why a link would cross a chain break, or ``""``: this acceptance, the previous
    receipt's or an anchoring receipt's at seq 0 of a later era that does not name the break
    that started it, or a previous receipt in another era than this acceptance (AC-13)."""
    for which, one in [("this acceptance", own), ("the previous receipt's acceptance", prior)] \
            + [("an anchoring receipt's acceptance", one) for one in path]:
        if one is None:
            continue
        crossing = era_start_fault(one, history)
        if crossing:
            return f"{which}: {crossing}"
    if prior is not None and prior.seq[0] != own.seq[0]:
        return (f"the previous receipt's acceptance is at {where(prior.seq)}, in another era "
                f"than this one at {where(own.seq)}: a path across a break is never "
                "continuous")
    return ""


def anchoring(own: Held, path: Iterable[Held], history: Any) -> tuple[str, str]:
    """AR-26: when ``own``'s key in force is a retired key of the line, its anchoring path
    (AC-7), transitive: across every later key change of its era up to the seq before the
    last one's, whose fork marker the newest key signs. ``(why a link of the path does not
    hold, why the path is not whole)``, both ``""`` when it is anchored or needs no
    anchoring. An acceptance in an era before the line's last is never anchored (AC-13).
    Only the links whose two ends are held are checked, so the work is bounded by the
    receipts given, never by the seqs."""
    if history is None or getattr(history, "fork", "") or not history.changes:
        return "", ""
    key = history.key_at(own.seq)
    # AC-18: in an era whose key history was not given no key is known, and the acceptance
    # is still before a break.
    if (key is None and history.given(own.seq)) or key == history.newest():
        return "", ""
    era, mine = own.seq
    if era < history.last_era():
        # AC-13: anchoring stops at a break; the receipts given are weighed, never a path.
        ended = history.ending_break(era)
        return "", (f"{BEFORE_BREAK}: {where(own.seq)} is before the chain break at "
                    f"{where(ended.at) if ended is not None else 'its era'}")
    crossings = [c for c in history.changes if c.kind == "change" and c.era == era]
    if not crossings:
        return "", ""
    change = crossings[-1]
    by_seq: dict[int, list[Held]] = {mine: [own]}
    for one in path:
        if one.seq[0] == era and mine < one.seq[1] < change.seq:
            by_seq.setdefault(one.seq[1], []).append(one)
    for at in sorted(by_seq):
        if at == mine:
            continue
        lower = by_seq.get(at - 1, [])
        if lower and not any(h.digest is not None and h.digest == by_seq[at][0].link
                             for h in lower):
            return (f"the anchoring path does not hold: the acceptance at era {era} seq {at} "
                    f"does not link to the one held at seq {at - 1} (the link names another "
                    "acceptance, or not the plane's exact bytes)"), ""
    for crossed in crossings:
        if crossed.seq <= mine:
            continue
        top = by_seq.get(crossed.seq - 1, [])
        if top and not any(h.digest is not None and h.digest == crossed.last for h in top):
            return (f"the anchoring path does not hold: the acceptance held at era {era} seq "
                    f"{crossed.seq - 1} is not the one the key change at seq {crossed.seq} "
                    "names as the old key's last (another acceptance, or not the plane's "
                    "exact bytes)"), ""
    if len(by_seq) - 1 != change.seq - 1 - mine:
        return "", (f"{NOT_ANCHORED}: {where(own.seq)} is signed by a retired key, and the "
                    f"acceptances from seq {mine + 1} to seq {change.seq - 1} of era {era}, "
                    "the one the last key change names, were not all given")
    return "", ""


def r24_legacy_receipt(*, is_legacy: bool, newly_shipped: bool,
                       grace_ends: datetime | None = None, now: datetime | None) -> RuleResult:
    """R24. An unsigned receipt in the old format counts only during the changeover grace.

    A newly shipped old-format receipt is always refused. A stored one counts
    until ``grace_ends`` (the changeover sets it; no grace means none counts).
    """
    rule = "R24"
    if is_legacy is False:
        return _ok(rule, "a signed receipt, not the old format")
    if newly_shipped is not False:
        return _refuse(rule, [C.LEGACY_UNSIGNED], "new receipts must be signed")
    if not isinstance(grace_ends, datetime) or not isinstance(now, datetime) \
            or now >= grace_ends:
        return _refuse(rule, [C.LEGACY_UNSIGNED],
                       "legacy unsigned receipt outside the changeover grace")
    return _ok(rule, "legacy, unsigned: counts until the grace ends")


def r25_check_outputs(completion: Any, *, outputs: Mapping[str, bytes] | None) -> RuleResult:
    """R25. Every kept check output is supplied and matches its ``outputDigest``.

    A check that kept an output (has an ``outputDigest``) whose output was not
    supplied leaves the rule not checked; a supplied output that does not match,
    or that is for a check that kept none, is refused. When no check kept an
    output there is nothing that could be compared: the rule holds and says so.
    """
    rule = "R25"
    checks = _get(completion, "predicate", "checks")
    if not isinstance(checks, list):
        return _refuse(rule, [C.EVIDENCE_DIGEST_MISMATCH], "checks is not an array")
    if outputs is None:
        outputs = {}
    if not isinstance(outputs, Mapping):
        return _refuse(rule, [C.EVIDENCE_DIGEST_MISMATCH], "the outputs are not readable")
    kept = {}
    for check in checks:
        want = _get(check, "outputDigest", "sha256")
        if want is not None:
            kept[_safe(_get(check, "id"))] = (_get(check, "id"), want)
    bad, missing = [], []
    by_id = _checks_by_id(checks)
    for check_id, data in outputs.items():
        matching = by_id.get(check_id, []) if isinstance(check_id, str) else []
        want = _get(matching[0], "outputDigest", "sha256") if len(matching) == 1 else None
        if isinstance(data, (bytes, bytearray)) and len(data) > MAX_OUTPUT_BYTES:
            bad.append(f"{_safe(check_id)} (over the cap of {MAX_OUTPUT_BYTES} bytes)")
        elif not isinstance(data, (bytes, bytearray)) or not isinstance(want, str) \
                or hashlib.sha256(bytes(data)).hexdigest() != want:
            bad.append(_safe(check_id))
    for label, (check_id, _) in kept.items():
        if not isinstance(check_id, str) or check_id not in outputs:
            missing.append(label)
    if bad:
        return _refuse(rule, [C.EVIDENCE_DIGEST_MISMATCH],
                       "output does not match its digest: " + ", ".join(bad))
    if missing:
        return _not_checked(rule, "kept output not supplied: " + ", ".join(missing))
    if not kept:
        return _ok(rule, "no check kept an output: nothing could be compared")
    return _ok(rule, f"{len(kept)} kept outputs match")


# -- R26 to R31: the level-2 signing identity ------------------------------------

def _level_2(completion: Any) -> bool:
    return _get(completion, "predicate", "assurance", "level") == LEVEL_2


def _no_certificate(rule: str, code: str) -> RuleResult:
    return _refuse(rule, [code], "no readable signing identity: a level-2 completion without "
                                 "certificate claims (or a witness line) is refused",
                   needs=NEEDS_SIGNATURE_VERIFIER)


def _named_terms(completion: Any, contracts: Any):
    named = contracts.find(_contract_digest(completion)) \
        if isinstance(contracts, ContractHistory) else None
    return named.terms if named is not None else None


def r26_signer(completion: Any, *, certificate: CertificateIdentity | None = None,
               contracts: ContractHistory | None = None) -> RuleResult:
    """R26. A level-2 completion was signed by a signing workflow, at a workflow
    commit, that the named contract allows.

    The token issuer (.1.8) is GitHub Actions'; the identity the certificate was
    issued to is its Build Signer URI (.1.9), and that URI with its Build Signer
    Digest (.1.10) is a pair the contract's ``level2.signers`` lists; the
    completion's ``issuer.id`` is that identity. A contract with no level-2 terms
    allows no signer. Holds trivially below level 2.
    """
    rule = "R26"
    if not _level_2(completion):
        return _ok(rule, "not a level-2 completion: no signing identity to judge")
    if not isinstance(certificate, CertificateIdentity):
        return _no_certificate(rule, C.SIGNER_NOT_ALLOWED)
    problems = []
    if certificate.issuer != GITHUB_TOKEN_ISSUER:
        problems.append(f"token issuer {_safe(certificate.issuer)} is not GitHub Actions'")
    if not isinstance(certificate.signer, str) or certificate.signer != certificate.build_signer_uri:
        problems.append("the certificate's identity is not its build signer")
    if _get(completion, "predicate", "issuer", "id") != certificate.signer:
        problems.append("the completion's issuer id is not the certificate's identity")
    terms = _named_terms(completion, contracts)
    if terms is not None:
        if terms.level2 is None:
            problems.append("the named contract allows no level-2 signer")
        elif not terms.level2.allows_signer(certificate.build_signer_uri,
                                            certificate.signer_digest):
            problems.append(f"signing workflow {_safe(certificate.build_signer_uri)} at "
                            f"{_safe(certificate.signer_digest)} is not one the contract allows")
    if problems:
        return _refuse(rule, [C.SIGNER_NOT_ALLOWED], "; ".join(problems))
    if terms is None:
        return _not_checked(rule, "the named contract's text is not in hand, so the allowed "
                                  "signers are unknown")
    return _ok(rule)


def r27_runner(completion: Any, *, certificate: CertificateIdentity | None = None,
               contracts: ContractHistory | None = None) -> RuleResult:
    """R27. A level-2 completion was signed on GitHub's hosted runners: the Runner
    Environment (.1.11) is ``github-hosted``. Self-hosted runners are refused:
    whoever runs the machine controls the result. Holds trivially below level 2.
    """
    rule = "R27"
    if not _level_2(completion):
        return _ok(rule, "not a level-2 completion: no runner to judge")
    if not isinstance(certificate, CertificateIdentity):
        return _no_certificate(rule, C.RUNNER_NOT_HOSTED)
    terms = _named_terms(completion, contracts)
    wanted = terms.level2.runner_environment if terms is not None and terms.level2 \
        else HOSTED_RUNNER
    if certificate.runner_environment != HOSTED_RUNNER or wanted != HOSTED_RUNNER:
        return _refuse(rule, [C.RUNNER_NOT_HOSTED],
                       f"runner environment {_safe(certificate.runner_environment)}, not "
                       f"{HOSTED_RUNNER}")
    return _ok(rule)


def r28_trigger(completion: Any, *, certificate: CertificateIdentity | None = None,
                contracts: ContractHistory | None = None) -> RuleResult:
    """R28. The event that started the level-2 run (Build Trigger, .1.20) is one the
    named contract allows: its ``level2.triggers``, or ``pull_request``,
    ``merge_group``, ``push`` and ``workflow_dispatch`` when it lists none or has no
    ``level2`` block.
    ``pull_request_target`` and ``workflow_run`` are never allowed. Holds
    trivially below level 2.
    """
    rule = "R28"
    if not _level_2(completion):
        return _ok(rule, "not a level-2 completion: no trigger to judge")
    if not isinstance(certificate, CertificateIdentity):
        return _no_certificate(rule, C.TRIGGER_NOT_ALLOWED)
    terms = _named_terms(completion, contracts)
    if terms is None:
        return _not_checked(rule, "the named contract's text is not in hand")
    # A contract without a level2 block allows no signer (R26); its triggers are the default.
    allowed = terms.level2.triggers if terms.level2 is not None else LEVEL2_TRIGGERS
    if not _member(certificate.trigger, allowed):
        return _refuse(rule, [C.TRIGGER_NOT_ALLOWED],
                       f"trigger {_safe(certificate.trigger)} is not one the contract allows")
    return _ok(rule)


_RUN_URI = re.compile(r"/actions/runs/([0-9]{1,%d})/attempts/([0-9]{1,%d})"
                      % (NUMERIC_ID_MAX_DIGITS, len(str(RUN_ATTEMPT_MAX))))


def _run_key(run: Any) -> tuple[str, int] | None:
    run_id, attempt = _get(run, "id"), _get(run, "attempt")
    if isinstance(run_id, str) and _is_int(attempt):
        return run_id, attempt
    return None


def _run_of_uri(uri: Any, repository_uri: Any) -> tuple[str, int] | None:
    """Run id and attempt from a Run Invocation URI, which must be under the
    certificate's own repository address."""
    if not isinstance(uri, str) or not isinstance(repository_uri, str) \
            or not uri.startswith(repository_uri + "/"):
        return None
    match = _RUN_URI.fullmatch(uri[len(repository_uri):])
    return (match.group(1), int(match.group(2))) if match else None


def r29_run(completion: Any, *, certificate: CertificateIdentity | None = None,
            acceptance: Any = None, nonce_record: NonceRecord | None = None,
            commit: str | None = None) -> RuleResult:
    """R29. The level-2 run and source agree everywhere.

    The completion's ``source.run`` id and attempt are the certificate's Run
    Invocation URI's (.1.21, a run of the certificate's own repository), and the
    run the plane bound the nonce to: its nonce record online, the acceptance's
    ``.../ztip/run`` offline. A partial re-run keeps the first attempt's nonce and
    is refused. ``source.ref`` is the certificate's Source Repository Ref (.1.14):
    ``RUN_MISMATCH``. ``source.commit`` is its Source Repository Digest (.1.13), and
    so is the commit the acceptance records with the run (``.../ztip/run``
    ``commit``): the plane resolved that commit's tree and found it equal to the
    subject before it signed. ``SUBJECT_MISMATCH`` otherwise. That is what lets an
    auditor verify from the receipt, the contract and the trust anchors alone: for
    a pull request the certificate's commit is the platform's test-merge commit,
    which a later clone does not hold. A ``commit`` the verifier resolved the tree
    in hand from is compared too, when given. With neither nonce record nor
    acceptance the run is not checked, and with neither acceptance nor ``commit``
    the commit is not. Holds trivially below level 2.
    """
    rule = "R29"
    if not _level_2(completion):
        return _ok(rule, "not a level-2 completion: no build run to judge")
    if not isinstance(certificate, CertificateIdentity):
        return _no_certificate(rule, C.RUN_MISMATCH)
    p = _get(completion, "predicate")
    run = _run_key(_get(p, "source", "run"))
    found, problems, unchecked = [], [], []
    if run is None or _run_of_uri(certificate.run_invocation_uri,
                                  certificate.repository_uri) != run:
        found.append(C.RUN_MISMATCH)
        problems.append("the completion's run is not the certificate's run")
    if _get(p, "source", "ref") != certificate.source_ref or certificate.source_ref is None:
        found.append(C.RUN_MISMATCH)
        problems.append("the completion's ref is not the certificate's")
    if nonce_record is not None:
        bound = (nonce_record.run_id, nonce_record.run_attempt) \
            if isinstance(nonce_record, NonceRecord) else None
        if bound != run:
            found.append(C.RUN_MISMATCH)
            problems.append("the plane bound the nonce to another run or attempt")
    elif acceptance is not None:
        if _run_key(_get(acceptance, "predicate", RUN_EXTENSION)) != run:
            found.append(C.RUN_MISMATCH)
            problems.append("the acceptance names another run, or none")
    else:
        unchecked.append("the run the nonce was bound to")
    source = _get(p, "source", "commit")
    if source != certificate.source_digest or certificate.source_digest is None:
        found.append(C.SUBJECT_MISMATCH)
        problems.append("the completion's commit is not the certificate's")
    if acceptance is not None:
        recorded = _get(acceptance, "predicate", RUN_EXTENSION, "commit")
        if not isinstance(recorded, str) or recorded != certificate.source_digest:
            found.append(C.SUBJECT_MISMATCH)
            problems.append("the acceptance does not record the certificate's commit")
    if commit is None:
        if acceptance is None:
            unchecked.append("the commit the tree in hand was resolved from")
    elif commit != certificate.source_digest:
        found.append(C.SUBJECT_MISMATCH)
        problems.append("the tree in hand is not the tree of the certificate's commit")
    if found:
        return _refuse(rule, found, "; ".join(problems))
    if unchecked:
        return _not_checked(rule, "not given: " + ", ".join(unchecked))
    return _ok(rule)


def r30_signing_route(completion: Any, *, certificate: CertificateIdentity | None = None,
                      contracts: ContractHistory | None = None) -> RuleResult:
    """R30. The level-2 completion names its signing route, the route agrees with
    its binding and with the trust root that verified the identity, and the named
    contract allows it.

    Routes: ``github`` and ``public-good`` sign with a certificate
    (``oidc-certificate`` binding); ``plane-witnessed`` with the plane's witness
    key (``plane-witnessed`` binding). A route that disagrees with the binding or
    with the trust root that verified the identity is ``SIGNING_ROUTE_NOT_ALLOWED``.
    The licensee chooses the routes a contract accepts (``level2.allowedSigningRoutes``;
    all three when absent); a route it does not list is
    ``ROUTE_NOT_ALLOWED``. Both are reported when both hold. Holds trivially below
    level 2.
    """
    rule = "R30"
    if not _level_2(completion):
        return _ok(rule, "not a level-2 completion: no signing route to judge")
    route = _get(completion, "predicate", "issuer", "signingRoute")
    btype = _get(completion, "predicate", "repository", "binding", "type")
    if not _member(route, BINDING_OF_ROUTE):
        return _refuse(rule, [C.SIGNING_ROUTE_NOT_ALLOWED],
                       f"the completion names no known signing route ({_safe(route)})")
    problems = []
    if BINDING_OF_ROUTE[route] != btype:
        problems.append(f"route {route} does not sign with a {_safe(btype)} binding")
    if isinstance(certificate, CertificateIdentity) and certificate.route != route:
        problems.append(f"the identity was verified on route {_safe(certificate.route)}, "
                        f"not {route}")
    codes = [C.SIGNING_ROUTE_NOT_ALLOWED] if problems else []
    terms = _named_terms(completion, contracts)
    if terms is not None:
        # A contract without level2.allowedSigningRoutes (or without a level2 block)
        # accepts all three routes.
        listed = terms.level2.signing_routes if terms.level2 is not None else None
        if route not in (listed if listed is not None else DEFAULT_SIGNING_ROUTES):
            problems.append(f"the contract does not list route {route} in "
                            "level2.allowedSigningRoutes"
                            + (" (absent: all three)" if listed is None else ""))
            codes.append(C.ROUTE_NOT_ALLOWED)
    if problems:
        return _refuse(rule, codes, "; ".join(problems))
    if not isinstance(certificate, CertificateIdentity):
        return _no_certificate(rule, C.SIGNING_ROUTE_NOT_ALLOWED)
    if terms is None:
        return _not_checked(rule, "the named contract's text is not in hand")
    return _ok(rule, f"route {route} named, and allowed by the contract")


def r31_witness(completion: Any, *, witness: Any = None,
                completion_payload_digest: str | None = None, plane_id: str | None = None,
                acceptance: Any = None, witness_key: Any = None) -> RuleResult:
    """R31. On the plane-witnessed route, the witness line records that the expected
    plane checked a GitHub Actions token issued for exactly this completion.

    Its subject and the token's audience (``sha256:<hex>``) are the SHA-256 of the
    completion statement's exact payload bytes; the token issuer is GitHub
    Actions'; the witness is the expected plane; the plane witnessed it while the
    token was valid, after the completion was issued and no later than its
    acceptance (five minutes of skew); its ``witness.keyId`` is exactly the id of the
    witness key the verifier is given (``witness_key``), its algorithm included. The
    witness key's signature is R2's. Holds trivially unless the completion is level 2
    with a plane-witnessed binding.
    """
    rule = "R31"
    if not _level_2(completion) or \
            _get(completion, "predicate", "repository", "binding", "type") != BINDING_WITNESSED:
        return _ok(rule, "not a plane-witnessed level-2 completion: no witness line to judge")
    if not isinstance(witness, Mapping) or witness.get("predicateType") != WITNESS_PREDICATE:
        return _refuse(rule, [C.WITNESS_MISMATCH], "no witness line")
    w = _get(witness, "predicate")
    problems = []
    if not isinstance(completion_payload_digest, str):
        problems.append("the completion's payload digest was not computed")
    if _get(witness, "subject", 0, "digest", "sha256") != completion_payload_digest \
            or _get(witness, "subject", 1) is not None:
        problems.append("the witness is about another completion")
    if _get(w, "token", "audience") != f"sha256:{completion_payload_digest}":
        problems.append("the token was issued for another statement")
    if _get(w, "token", "issuer") != GITHUB_TOKEN_ISSUER:
        problems.append("the token was not issued by GitHub Actions")
    if not isinstance(plane_id, str) or _get(w, "witness", "id") != plane_id:
        problems.append("the witness is not the expected plane")
    if witness_key is not None and _get(w, "witness", "keyId") != signatures.key_id(witness_key):
        problems.append("the witness line names another key than the witness key")
    witnessed = parse_time(_get(w, "witnessedOn"))
    issued_at, expires_at = (parse_time(_get(w, "token", k)) for k in ("issuedAt", "expiresAt"))
    issued_on = parse_time(_get(completion, "predicate", "issuedOn"))
    verified = parse_time(_get(acceptance, "predicate", "timeVerified"))
    if None in (witnessed, issued_at, expires_at) or not issued_at <= witnessed <= expires_at:
        problems.append("the plane did not witness the token while it was valid")
    elif issued_on is not None and issued_on - witnessed > _SKEW:
        problems.append("witnessed before the completion was issued")
    if witnessed is not None and verified is not None and witnessed - verified > _SKEW:
        problems.append("witnessed after the plane accepted the completion")
    if problems:
        return _refuse(rule, [C.WITNESS_MISMATCH], "; ".join(problems))
    return _ok(rule)


# -- the rule table ------------------------------------------------------------

@dataclass(frozen=True)
class Rule:
    id: str
    codes: tuple[str, ...]
    check: Callable[..., RuleResult]
    needs_signature_verifier: bool = False


RULES: tuple[Rule, ...] = (
    Rule("R0", (C.STATEMENT_INVALID, C.CONTRACT_INVALID), r0_statements),
    Rule("R1", (C.ENVELOPE_INVALID, C.RECEIPT_TOO_LARGE), r1_receipt),
    Rule("R2", (C.SIGNATURE_INVALID, C.KEY_INVALID), r2_signatures, True),
    Rule("R3", (C.KEY_REVOKED, C.KEY_EXPIRED, C.KEY_INVALID, C.TIME_INVALID), r3_key_status,
         True),
    Rule("R4", (C.PREDICATE_UNKNOWN,), r4_predicate_types),
    Rule("R5", (C.SUBJECT_INVALID,), r5_subjects),
    Rule("R6", (C.SUBJECT_MISMATCH,), r6_subject_is_tree),
    Rule("R7", (C.REPOSITORY_MISMATCH,), r7_repository_binding),
    Rule("R8", (C.LEVEL_OVERCLAIMED,), r8_level_ceiling),
    Rule("R9", (C.LEVEL_INSUFFICIENT,), r9_level_required),
    Rule("R10", (C.POLICY_NOT_PUBLISHED, C.CONTRACT_UNKNOWN), r10_contract_published),
    Rule("R11", (C.CONTRACT_TIGHTENED, C.CONTRACT_UNVERIFIABLE), r11_contract_not_tightened),
    Rule("R12", (C.CONTRACT_UNVERIFIABLE,), r12_contract_verifiable),
    Rule("R13", (C.RESULTS_DO_NOT_COVER_REQUEST, C.CHECK_DEFINITION_MISMATCH,
                 C.CHECK_NOT_IN_CONTRACT, C.NO_CHECK_RESULTS), r13_results_cover_contract),
    Rule("R14", (C.CHECK_SOURCE_UNTRUSTED,), r14_check_sources),
    Rule("R15", (C.NO_CHECK_RESULTS, C.RESULTS_CONTRADICT_STATUS,
                 C.REASON_CODES_INCONSISTENT), r15_result_consistency),
    Rule("R16", (C.NOT_CLEAN_COPY,), r16_clean_copy),
    Rule("R17", (C.IDENTIFIER_INVALID,), r17_identifiers),
    Rule("R18", (C.NONCE_UNKNOWN, C.NONCE_REUSED, C.NONCE_EXPIRED), r18_nonce),
    Rule("R19", (C.TIME_INVALID,), r19_times),
    Rule("R20", (C.ISSUER_PROFILE_TOO_OLD,), r20_issuer_profile),
    Rule("R21", (C.ENFORCEMENT_EVIDENCE_MISSING, C.ENFORCEMENT_NOT_CONTINUOUS),
         r21_enforcement),
    Rule("R22", (C.ACCEPTANCE_MISSING, C.ACCEPTANCE_MISMATCH), r22_acceptance),
    Rule("R22.signature", (C.SIGNATURE_INVALID, C.KEY_INVALID, C.CHAIN_BREAK_UNTRUSTED),
         r22_acceptance_signature,
         True),
    Rule("R23", (C.CONFLICTING_RECEIPTS, C.TREE_DECIDED_FAILED, C.SIGNATURE_INVALID,
                 C.RECEIPT_TOO_LARGE, C.TIME_INVALID, C.CHAIN_BREAK), r23_receipt_history),
    Rule("R24", (C.LEGACY_UNSIGNED,), r24_legacy_receipt),
    Rule("R25", (C.EVIDENCE_DIGEST_MISMATCH,), r25_check_outputs),
    Rule("R26", (C.SIGNER_NOT_ALLOWED,), r26_signer),
    Rule("R27", (C.RUNNER_NOT_HOSTED,), r27_runner),
    Rule("R28", (C.TRIGGER_NOT_ALLOWED,), r28_trigger),
    Rule("R29", (C.RUN_MISMATCH, C.SUBJECT_MISMATCH), r29_run),
    Rule("R30", (C.SIGNING_ROUTE_NOT_ALLOWED, C.ROUTE_NOT_ALLOWED), r30_signing_route),
    Rule("R31", (C.WITNESS_MISMATCH,), r31_witness),
    Rule("R32", (C.CHAIN_LINK_MISMATCH, C.CHAIN_GAP, C.CHAIN_BREAK, C.CONFLICTING_RECEIPTS,
                 C.SIGNATURE_INVALID, C.RECEIPT_TOO_LARGE), r32_chain_link),
)

#: The rule ids a verdict needs, one result each. Fixed here, apart from
#: :data:`RULES`, so that a verdict over a shortened table cannot be accepted.
RULE_IDS = frozenset({
    "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11", "R12",
    "R13", "R14", "R15", "R16", "R17", "R18", "R19", "R20", "R21", "R22",
    "R22.signature", "R23", "R24", "R25", "R26", "R27", "R28", "R29", "R30", "R31", "R32",
})


#: The stage of each rule (``docs/v2/acceptance-rules.md``, The stages): a verifier runs
#: the stages in order and reports the codes of the first stage with a fault only. R0 and
#: R1 span the reading stages: their results carry each fault's stage in ``facts``.
STAGES = {
    1: "bytes and encoding",
    2: "the envelope and carrier shape",
    3: "type values",
    4: "the statement schema",
    5: "signatures and keys",
    6: "bindings between lines",
    7: "the verdict rules",
}
RULE_STAGE = {
    "R0": 4, "R1": 1, "R2": 5, "R3": 5, "R4": 4, "R5": 4, "R6": 7, "R7": 6, "R8": 7,
    "R9": 7, "R10": 7, "R11": 7, "R12": 7, "R13": 7, "R14": 7, "R15": 7, "R16": 7,
    "R17": 4, "R18": 7, "R19": 7, "R20": 7, "R21": 7, "R22": 6, "R22.signature": 5,
    "R23": 7, "R24": 7, "R25": 7, "R26": 7, "R27": 7, "R28": 7, "R29": 7, "R30": 7,
    "R31": 6, "R32": 7,
}
#: The stage of the codes the verdict itself adds (COMPLETION_FAILED, the acceptance's).
VERDICT_STAGE = 7


def stage_faults(result: RuleResult) -> tuple[tuple[int, str], ...]:
    """``(stage, code)`` for every code a refused rule gave."""
    if result.status != REFUSED:
        return ()
    stages = (result.facts or {}).get("stages") if isinstance(result.facts, Mapping) else None
    if stages:
        return tuple(stages)
    return tuple((RULE_STAGE[result.rule], code) for code in result.codes)


# -- helpers -------------------------------------------------------------------

_TIME = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:[.]([0-9]{1,%d}))?Z"
    % MAX_FRACTION_DIGITS)


def parse_time(value: Any) -> datetime | None:
    """An RFC 3339 time in UTC with a ``Z`` suffix, or None.

    ASCII digits only; at most six fraction digits (microseconds; more is refused,
    never truncated); no leap second (``:60`` is refused); no offsets, so that two
    readers can never disagree about the instant.
    """
    if not isinstance(value, str):
        return None
    match = _TIME.fullmatch(value)
    if not match:
        return None
    year, month, day, hour, minute, second = (int(g) for g in match.groups()[:6])
    fraction = match.group(7) or ""
    try:
        return datetime(year, month, day, hour, minute, second,
                        int(fraction.ljust(6, "0")) if fraction else 0, tzinfo=timezone.utc)
    except ValueError:
        return None


def _aware(value: datetime) -> bool:
    return value.tzinfo is not None and value.utcoffset() is not None


def _get(node: Any, *path: Any) -> Any:
    for key in path:
        if isinstance(key, int):
            if not isinstance(node, list) or not 0 <= key < len(node):
                return None
            node = node[key]
        else:
            if not isinstance(node, Mapping):
                return None
            node = node.get(key)
    return node


#: ``value in collection`` for a string value, False for anything else: every lookup
#: keyed by a value read from an input goes through the guard (``ztip.v2.guard``).
_member = member


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _single_tree(statement: Any) -> str | None:
    """The one ``gitTree`` a statement is about, or None if it is not exactly that.

    Other algorithms in the digest set are ignored, as in-toto requires."""
    subject = _get(statement, "subject")
    if not isinstance(subject, list) or len(subject) != 1:
        return None
    tree = _get(subject, 0, "digest", "gitTree")
    if not isinstance(tree, str) or len(tree) not in (40, 64) or not _HEX.fullmatch(tree):
        return None
    return tree


def _checks_by_id(checks: list) -> dict[str, list]:
    """The check results grouped by id, built once, so that matching contract
    checks against results stays linear however many results a statement has."""
    grouped: dict[str, list] = {}
    for check in checks:
        check_id = _get(check, "id")
        if isinstance(check_id, str):
            grouped.setdefault(check_id, []).append(check)
    return grouped


def _contract_digest(completion: Any) -> Any:
    return _get(completion, "predicate", "contract", "digest", "sha256")


def _current_terms(contracts: Any):
    current = contracts.current if isinstance(contracts, ContractHistory) else None
    return current.terms if current else None


def _named_inputs(inputs: Any) -> dict[str, Any] | None:
    if not isinstance(inputs, list):
        return None
    named: dict[str, Any] = {}
    for item in inputs:
        name = _get(item, "name")
        if not isinstance(name, str) or name in named:
            return None
        named[name] = _get(item, "digest", "sha256")
    return named


def _b64_std(value: Any) -> bytes | None:
    """Strict standard base64, as the gate-key predicate's ``publicKey`` uses."""
    if not isinstance(value, str):
        return None
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None


def _safe(value: Any) -> str:
    """Render a statement-supplied value for a detail line: never a raw control
    character, never unbounded, never a walk of a nested structure."""
    if isinstance(value, (list, dict)):
        return f"<{type(value).__name__}>"
    text = value if isinstance(value, str) else repr(value)
    text = text[:200]
    if not (text.isprintable() and text.isascii()):
        text = json.dumps(text)
    return text if len(text) <= SHOWN_IN_DETAIL else text[:SHOWN_IN_DETAIL - 3] + "..."
