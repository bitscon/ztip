"""ZTIP 2.0 acceptance rules R1 to R25 as pure functions.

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
    contract text, ...). Nothing is claimed either way, and :func:`accepted`
    treats it as not accepted. A verifier lists such rules as not checked.

Rules that need a signature verifier (R2, R3 and the signature half of R22) are
declared here with their inputs and refuse until that verifier exists, with
``needs`` set to :data:`NEEDS_SIGNATURE_VERIFIER`: a signature nobody checked
counts as an invalid one. The rules below them assume their statements came out
of envelopes whose signatures were verified; on their own they establish
consistency, not authenticity.

Malformed statements are refused, never raised on: an attacker chooses the
shape of what reaches a verifier.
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

from . import codes as C
from .identifiers import gate_id_of, is_valid
from .model import CertificateIdentity, ContractHistory, NonceRecord
from .statements import (
    ACCEPTANCE_PREDICATE,
    BINDING_CERTIFICATE,
    BINDING_ENROLLMENT,
    CLOCK_SKEW_SECONDS,
    COMPLETION_PREDICATE,
    DEFAULT_REQUIRED_LEVEL,
    EARLY_WARNING,
    GATE_KEY_PREDICATE,
    INPUT_COMPLETION,
    INPUT_ENROLLMENT,
    LEVEL_1,
    LEVEL_2,
    LEVEL_RANK,
    LEVELS,
    MAX_NONCE_LIFETIME_MINUTES,
    NONCE_EXTENSION,
    PAYLOAD_TYPE,
    REASON_CODES_EXTENSION,
    STATEMENT_TYPE,
    TRUSTED_CHECK_SOURCES,
    VERIFIED_LEVEL,
)

OK = "ok"
REFUSED = "refused"
NOT_CHECKED = "not_checked"

#: Marks a result that cannot be decided until signatures are verified.
NEEDS_SIGNATURE_VERIFIER = "signature-verifier"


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


def accepted(results: Iterable[RuleResult]) -> bool:
    """True only when there is at least one result and every one is ``ok``."""
    results = list(results)
    return bool(results) and all(r.status == OK for r in results)


def _ok(rule: str, detail: str = "", facts: Mapping[str, Any] | None = None) -> RuleResult:
    return RuleResult(rule, OK, (), detail, None, facts)


def _refuse(rule: str, codes: Iterable[str], detail: str,
            needs: str | None = None) -> RuleResult:
    ordered = tuple(dict.fromkeys(codes))
    return RuleResult(rule, REFUSED, ordered, detail, needs)


def _not_checked(rule: str, detail: str) -> RuleResult:
    return RuleResult(rule, NOT_CHECKED, (), detail)


# ── R1 to R3: the envelope and its signatures ──────────────────────────────

def r1_envelope(envelope: Any) -> RuleResult:
    """R1. A line is a DSSE envelope with payload type ``application/vnd.in-toto+json``.

    Shape only: a non-empty base64 payload and at least one non-empty base64
    signature. Whether a signature verifies is R2.
    """
    rule = "R1"
    if not isinstance(envelope, Mapping):
        return _refuse(rule, [C.ENVELOPE_INVALID], "the line is not a JSON object")
    if envelope.get("payloadType") != PAYLOAD_TYPE:
        return _refuse(rule, [C.ENVELOPE_INVALID],
                       f"payloadType is {_safe(envelope.get('payloadType'))}, "
                       f"not {PAYLOAD_TYPE}")
    if not _b64(envelope.get("payload")):
        return _refuse(rule, [C.ENVELOPE_INVALID], "payload is not non-empty base64")
    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        return _refuse(rule, [C.ENVELOPE_INVALID], "no signatures")
    for sig in signatures:
        if not isinstance(sig, Mapping) or not _b64(sig.get("sig")):
            return _refuse(rule, [C.ENVELOPE_INVALID],
                           "a signature entry has no non-empty base64 sig")
        if "keyid" in sig and not isinstance(sig["keyid"], str):
            return _refuse(rule, [C.ENVELOPE_INVALID], "a keyid is not a string")
    return _ok(rule)


def r2_signatures(*, envelopes: Any = None, trusted_keys: Any = None) -> RuleResult:
    """R2. Each signature verifies under a trusted key for its role.

    Inputs: every envelope of the receipt, and the trusted public keys by role
    (the plane's acceptance key, the enrolled gate key from line 1; or the
    Sigstore trust root and expected signer at level 2). The ``keyid`` only
    narrows the search, never decides. Needs the signature verifier.
    """
    return _refuse("R2", [C.SIGNATURE_INVALID],
                   "signatures are not verified by this module; until the signature "
                   "verifier exists an unverified signature counts as invalid",
                   needs=NEEDS_SIGNATURE_VERIFIER)


def r3_key_status(*, enrollment: Any = None, completion: Any = None,
                  revocations: Any = None) -> RuleResult:
    """R3. The signing key was enrolled and not revoked at the completion's ``issuedOn``.

    Inputs: the verified enrollment (``validFrom``, ``validUntil``, ``key.keyId``),
    the verified completion, and a verified plane-signed revocation list. Which
    key actually signed comes from R2, so this needs the signature verifier too.
    """
    return _refuse("R3", [C.KEY_REVOKED],
                   "the signing key's status cannot be established without the "
                   "signature verifier; until it exists the key counts as revoked",
                   needs=NEEDS_SIGNATURE_VERIFIER)


# ── R4 to R8: what the statements are about, and who may say it ───────────

def r4_predicate_types(completion: Any, *, enrollment: Any = None,
                       acceptance: Any = None) -> RuleResult:
    """R4. Statement type and predicate type are the known v1 values, line by line."""
    rule = "R4"
    wrong = []
    for label, statement, expected, required in (
            ("completion", completion, COMPLETION_PREDICATE, True),
            ("enrollment", enrollment, GATE_KEY_PREDICATE, False),
            ("acceptance", acceptance, ACCEPTANCE_PREDICATE, False)):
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
    """R5. Exactly one subject, a ``gitTree`` whose length matches ``objectFormat``.

    The acceptance line names one ``gitTree`` too; the enrollment line names the
    SHA-256 of its own public key, and its ``keyId`` is that digest.
    """
    rule = "R5"
    problems = []
    fmt = _get(completion, "predicate", "objectFormat")
    tree = _single_tree(completion)
    if fmt not in _TREE_LENGTH:
        problems.append("objectFormat is not sha1 or sha256")
    elif tree is None or len(tree) != _TREE_LENGTH[fmt]:
        problems.append(f"completion subject is not one {fmt} gitTree")
    if acceptance is not None:
        accepted_tree = _single_tree(acceptance)
        if accepted_tree is None or len(accepted_tree) not in (40, 64):
            problems.append("acceptance subject is not one gitTree")
    if enrollment is not None:
        problems.extend(_enrollment_subject_problems(enrollment))
    if problems:
        return _refuse(rule, [C.SUBJECT_INVALID], "; ".join(problems))
    return _ok(rule)


def _enrollment_subject_problems(enrollment: Any) -> list[str]:
    subject = _get(enrollment, "subject")
    if not (isinstance(subject, list) and len(subject) == 1
            and isinstance(_get(subject, 0, "digest"), Mapping)
            and set(_get(subject, 0, "digest")) == {"sha256"}):
        return ["enrollment subject is not one sha256 digest"]
    digest = _get(subject, 0, "digest", "sha256")
    raw = _b64_std(_get(enrollment, "predicate", "key", "publicKey"))
    if raw is None or hashlib.sha256(raw).hexdigest() != digest:
        return ["enrollment subject is not the SHA-256 of its public key"]
    if _get(enrollment, "predicate", "key", "keyId") != "SHA256:" + digest:
        return ["enrollment keyId is not SHA256:<subject digest>"]
    return []


def r6_subject_is_tree(completion: Any, *, tree: str | None) -> RuleResult:
    """R6. The subject equals the tree being judged, computed by the verifier itself."""
    rule = "R6"
    if tree is None:
        return _not_checked(rule, "no tree in hand: the subject was not compared with "
                                  "anything the verifier computed")
    subject = _single_tree(completion)
    if subject is None or subject != tree:
        return _refuse(rule, [C.SUBJECT_MISMATCH],
                       f"subject {_safe(subject)} is not the tree in hand {_safe(tree)}")
    return _ok(rule)


def r7_repository_binding(completion: Any, *, enrollment: Any = None,
                          enrollment_digest: str | None = None,
                          certificate: CertificateIdentity | None = None,
                          contracts: ContractHistory | None = None) -> RuleResult:
    """R7. The repository is the binding's, never the issuer's own word.

    Early warning and level 1: ``repository.binding`` names line 1 by digest, the
    repository is one the enrollment lists, and the issuer is the enrolled gate.
    Level 2: the certificate's repository address and numeric id equal the ones
    the operator published with the contract. ``enrollment_digest`` is the
    SHA-256 of line 1's exact envelope bytes, computed by the caller.
    """
    rule = "R7"
    level = _get(completion, "predicate", "assurance", "level")
    binding = _get(completion, "predicate", "repository", "binding")
    name = _get(completion, "predicate", "repository", "name")
    btype = _get(binding, "type")
    if btype == BINDING_ENROLLMENT:
        if level not in (EARLY_WARNING, LEVEL_1):
            return _refuse(rule, [C.REPOSITORY_MISMATCH],
                           "an enrollment binding cannot carry level " + _safe(level))
        if enrollment is None or enrollment_digest is None:
            return _refuse(rule, [C.REPOSITORY_MISMATCH],
                           "no enrollment line to bind the repository to")
        problems = []
        if _get(binding, "digest", "sha256") != enrollment_digest:
            problems.append("the binding names another enrollment line")
        repositories = _get(enrollment, "predicate", "repositories")
        if not isinstance(repositories, list) or name not in repositories:
            problems.append(f"repository {_safe(name)} is not enrolled for this key")
        gate = gate_id_of(_get(completion, "predicate", "issuer", "id"))
        if gate is None or gate != _get(enrollment, "predicate", "gate", "id"):
            problems.append("the issuer is not the enrolled gate")
        if problems:
            return _refuse(rule, [C.REPOSITORY_MISMATCH], "; ".join(problems))
        return _ok(rule)
    if btype == BINDING_CERTIFICATE:
        if level != LEVEL_2:
            return _refuse(rule, [C.REPOSITORY_MISMATCH],
                           "a certificate binding is for level-2 only")
        if certificate is None:
            return _refuse(rule, [C.REPOSITORY_MISMATCH],
                           "the certificate's repository claims come from the signature "
                           "verifier, which does not exist yet",
                           needs=NEEDS_SIGNATURE_VERIFIER)
        terms = _current_terms(contracts)
        if terms is None:
            return _not_checked(rule, "no published contract to compare the certificate "
                                      "with")
        problems = []
        if terms.repository_uri is None or certificate.repository_uri != terms.repository_uri:
            problems.append("certificate repository address is not the published one")
        if terms.repository_id is None or certificate.repository_id != terms.repository_id:
            problems.append("certificate repository id is not the published one")
        if name != terms.repository_name:
            problems.append("repository name is not the published one")
        if problems:
            return _refuse(rule, [C.REPOSITORY_MISMATCH], "; ".join(problems))
        return _ok(rule)
    return _refuse(rule, [C.REPOSITORY_MISMATCH],
                   f"unknown binding type {_safe(btype)}")


def r8_level_ceiling(completion: Any, *, enrollment: Any = None) -> RuleResult:
    """R8. The level claimed is not above the key's ceiling.

    An enrolled key's ceiling is ``level-1`` only when the enrollment says so and
    its posture check PASSED; otherwise it is ``early-warning``. An enrolled key
    can never sign ``level-2``; that takes a platform identity.
    """
    rule = "R8"
    level = _get(completion, "predicate", "assurance", "level")
    if level not in LEVELS:
        return _refuse(rule, [C.LEVEL_OVERCLAIMED], f"unknown level {_safe(level)}")
    btype = _get(completion, "predicate", "repository", "binding", "type")
    if btype == BINDING_CERTIFICATE:
        return _ok(rule)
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


# ── R9 to R13: the contract ─────────────────────────────────────────────────

def r9_level_required(completion: Any, *, contracts: ContractHistory | None) -> RuleResult:
    """R9. The level is at least what the current contract requires for a merge.

    A contract that does not say requires ``level-1``. ``early-warning`` is
    enough only when the contract says ``early-warning`` itself.
    """
    rule = "R9"
    terms = _current_terms(contracts)
    if terms is None:
        return _not_checked(rule, "no current contract text")
    required = terms.required_level
    if required == EARLY_WARNING and not terms.required_level_explicit:
        required = DEFAULT_REQUIRED_LEVEL
    level = _get(completion, "predicate", "assurance", "level")
    if required not in LEVELS or level not in LEVELS:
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
    if contracts is None or not contracts.versions:
        return _refuse(rule, [C.POLICY_NOT_PUBLISHED], "no published contract")
    if contracts.find(_contract_digest(completion)) is None:
        return _refuse(rule, [C.CONTRACT_UNKNOWN],
                       "the contract digest names no published version")
    return _ok(rule)


def r11_contract_not_tightened(completion: Any, *,
                               contracts: ContractHistory | None) -> RuleResult:
    """R11. An older contract version passes only if the current one does not tighten it.

    Without both texts the comparison cannot be made, and the rule fails closed
    with ``CONTRACT_UNVERIFIABLE`` (that case is R12).
    """
    rule = "R11"
    named = contracts.find(_contract_digest(completion)) if contracts else None
    current = contracts.current if contracts else None
    if named is None or current is None:
        return _not_checked(rule, "the named contract is not published (R10)")
    if named.digest == current.digest:
        return _ok(rule)
    if named.terms is None or current.terms is None:
        return _refuse(rule, [C.CONTRACT_UNVERIFIABLE],
                       "an older contract version was named and its text or the current "
                       "text is not in hand, so tightening cannot be ruled out")
    tightened = current.terms.tightenings(named.terms)
    if tightened:
        return _refuse(rule, [C.CONTRACT_TIGHTENED],
                       f"current {_safe(current.version)} tightens "
                       f"{_safe(named.version)}: " + "; ".join(tightened))
    return _ok(rule)


def r12_contract_verifiable(completion: Any, *,
                            contracts: ContractHistory | None) -> RuleResult:
    """R12. When an older version is named, both texts must be in hand, or it fails closed."""
    rule = "R12"
    named = contracts.find(_contract_digest(completion)) if contracts else None
    current = contracts.current if contracts else None
    if named is None or current is None:
        return _not_checked(rule, "the named contract is not published (R10)")
    if named.digest == current.digest:
        return _ok(rule)
    if named.terms is None or current.terms is None:
        return _refuse(rule, [C.CONTRACT_UNVERIFIABLE],
                       "older contract named without the texts to compare")
    return _ok(rule)


def r13_results_cover_contract(completion: Any, *,
                               contracts: ContractHistory | None) -> RuleResult:
    """R13. Every check of the named contract has exactly one result, by id and digest."""
    rule = "R13"
    named = contracts.find(_contract_digest(completion)) if contracts else None
    if named is None or named.terms is None:
        return _not_checked(rule, "the named contract's text is not in hand")
    checks = _get(completion, "predicate", "checks")
    if not isinstance(checks, list):
        return _refuse(rule, [C.RESULTS_DO_NOT_COVER_REQUEST], "checks is not an array")
    found_codes, problems = [], []
    for check_id, digest in named.terms.checks:
        matching = [c for c in checks if _get(c, "id") == check_id]
        if len(matching) != 1:
            found_codes.append(C.RESULTS_DO_NOT_COVER_REQUEST)
            problems.append(f"{check_id}: {len(matching)} results")
        elif _get(matching[0], "definition", "digest", "sha256") != digest:
            found_codes.append(C.CHECK_DEFINITION_MISMATCH)
            problems.append(f"{check_id}: definition is not the contract's")
    if found_codes:
        return _refuse(rule, found_codes, "; ".join(problems))
    return _ok(rule)


# ── R14 to R17: the checks and the claim ────────────────────────────────────

def r14_check_sources(completion: Any) -> RuleResult:
    """R14. No check definition comes from the tree under test."""
    rule = "R14"
    checks = _get(completion, "predicate", "checks")
    if not isinstance(checks, list):
        return _refuse(rule, [C.CHECK_SOURCE_UNTRUSTED], "checks is not an array")
    bad = [_safe(_get(c, "id")) for c in checks
           if _get(c, "definition", "annotations", "source") not in TRUSTED_CHECK_SOURCES]
    if bad:
        return _refuse(rule, [C.CHECK_SOURCE_UNTRUSTED],
                       "definition not from the contract or base revision: " + ", ".join(bad))
    return _ok(rule)


def r15_result_consistency(completion: Any) -> RuleResult:
    """R15. PASSED has at least one check, every check PASSED and no reason code;
    FAILED has at least one reason code."""
    rule = "R15"
    result = _get(completion, "predicate", "result")
    reasons = _get(completion, "predicate", "reasonCodes")
    checks = _get(completion, "predicate", "checks")
    found, problems = [], []
    if not isinstance(reasons, list):
        found.append(C.REASON_CODES_INCONSISTENT)
        problems.append("reasonCodes is not an array")
        reasons = None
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


_URI = re.compile(r"https://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+")


def r17_identifiers(completion: Any, *, enrollment: Any = None) -> RuleResult:
    """R17. Every identifier uses the restricted character set (``ztip.v2.identifiers``).

    Repository, gate, check and session ids; a level-2 issuer is an ``https`` URI
    of URI characters only. That identifiers are never placed inside a command
    is a rule for implementations, not something a receipt can show.
    """
    rule = "R17"
    bad = []
    p = _get(completion, "predicate")
    if not is_valid("repository", _get(p, "repository", "name")):
        bad.append("repository")
    issuer = _get(p, "issuer", "id")
    if gate_id_of(issuer) is not None:
        if not is_valid("gate_issuer_id", issuer):
            bad.append("gate id")
    elif not (isinstance(issuer, str) and _URI.fullmatch(issuer)):
        bad.append("issuer id")
    checks = _get(p, "checks")
    for check in checks if isinstance(checks, list) else [None]:
        if not is_valid("check_id", _get(check, "id")):
            bad.append("check id")
            break
    enforcement = _get(p, "enforcement")
    if enforcement is not None and not is_valid("session_id", _get(enforcement, "session")):
        bad.append("session id")
    if enrollment is not None:
        if not is_valid("gate_id", _get(enrollment, "predicate", "gate", "id")):
            bad.append("enrolled gate id")
        repos = _get(enrollment, "predicate", "repositories")
        if not isinstance(repos, list) or not all(is_valid("repository", r) for r in repos):
            bad.append("enrolled repository")
    if bad:
        return _refuse(rule, [C.IDENTIFIER_INVALID],
                       "outside the restricted characters: " + ", ".join(bad))
    return _ok(rule)


# ── R18 to R21: freshness, time, issuer, enforcement ────────────────────────

def r18_nonce(completion: Any, *, nonce_record: NonceRecord | None = None,
              completion_digest: str | None = None, now: datetime | None = None,
              acceptance: Any = None) -> RuleResult:
    """R18. The nonce was issued by this plane for this repository and tree, used
    once, within its lifetime.

    Online (the plane): ``nonce_record`` is what the plane recorded when it issued
    the nonce, ``completion_digest`` the SHA-256 of this completion's envelope
    bytes, ``now`` the plane's clock. Resubmitting the same completion is not
    reuse. The lifetime is capped at a day whatever the record says.
    Offline: without a record, the nonce must equal the one the acceptance line
    was issued for.
    """
    rule = "R18"
    p = _get(completion, "predicate")
    nonce = _get(p, "nonce")
    if nonce_record is not None:
        issued_for = (nonce_record.nonce, nonce_record.plane_id, nonce_record.repository,
                      nonce_record.tree)
        claimed = (nonce, _get(p, "plane", "id"), _get(p, "repository", "name"),
                   _single_tree(completion))
        if not isinstance(nonce, str) or issued_for != claimed:
            return _refuse(rule, [C.NONCE_UNKNOWN],
                           "the plane did not issue this nonce for this plane, repository "
                           "and tree")
        if (nonce_record.consumed_by is not None
                and (completion_digest is None
                     or nonce_record.consumed_by != completion_digest)):
            return _refuse(rule, [C.NONCE_REUSED],
                           "the nonce was already used by another completion")
        if now is None:
            return _not_checked(rule, "no current time given, so the lifetime was not "
                                      "checked")
        lifetime = min(nonce_record.lifetime, timedelta(minutes=MAX_NONCE_LIFETIME_MINUTES))
        if now > nonce_record.issued_at + lifetime:
            return _refuse(rule, [C.NONCE_EXPIRED], "the nonce's lifetime has passed")
        return _ok(rule)
    if acceptance is not None:
        if not isinstance(nonce, str) or _get(acceptance, "predicate", NONCE_EXTENSION) != nonce:
            return _refuse(rule, [C.NONCE_UNKNOWN],
                           "the nonce is not the one the acceptance line was issued for")
        return _ok(rule)
    return _refuse(rule, [C.NONCE_UNKNOWN],
                   "no nonce record and no acceptance line to compare the nonce with")


def r19_times(completion: Any, *, now: datetime) -> RuleResult:
    """R19. ``startedOn`` <= ``finishedOn`` <= ``issuedOn``, all RFC 3339 UTC, none
    more than five minutes in the future."""
    rule = "R19"
    p = _get(completion, "predicate")
    started, finished, issued = (parse_time(_get(p, k))
                                 for k in ("startedOn", "finishedOn", "issuedOn"))
    if started is None or finished is None or issued is None:
        return _refuse(rule, [C.TIME_INVALID], "a time is not RFC 3339 UTC")
    if not started <= finished <= issued:
        return _refuse(rule, [C.TIME_INVALID], "times are out of order")
    if issued > now + timedelta(seconds=CLOCK_SKEW_SECONDS):
        return _refuse(rule, [C.TIME_INVALID], "issued in the future beyond clock skew")
    return _ok(rule)


def r20_issuer_profile(completion: Any, *, contracts: ContractHistory | None) -> RuleResult:
    """R20. ``issuer.profile`` is at least the current contract's minimum."""
    rule = "R20"
    terms = _current_terms(contracts)
    if terms is None:
        return _not_checked(rule, "no current contract text")
    profile = _get(completion, "predicate", "issuer", "profile")
    if not isinstance(profile, int) or isinstance(profile, bool) \
            or profile < terms.min_issuer_profile:
        return _refuse(rule, [C.ISSUER_PROFILE_TOO_OLD],
                       f"issuer profile {_safe(profile)} is below the contract's "
                       f"minimum {terms.min_issuer_profile}")
    return _ok(rule)


def r21_enforcement(completion: Any, *, contracts: ContractHistory | None) -> RuleResult:
    """R21. If the named contract requires runtime enforcement, the issuer's own
    enforcement block covers the whole work window with no gap.

    The block sits inside the issuer-signed statement, so once R2 holds it was
    written by the issuing gate; a helper beside the gate cannot add it.
    """
    rule = "R21"
    named = contracts.find(_contract_digest(completion)) if contracts else None
    if named is None or named.terms is None:
        return _not_checked(rule, "the named contract's text is not in hand")
    if not named.terms.require_enforcement:
        return _ok(rule)
    p = _get(completion, "predicate")
    block = _get(p, "enforcement")
    if not isinstance(block, Mapping) or not _get(block, "evidenceDigest", "sha256"):
        return _refuse(rule, [C.ENFORCEMENT_EVIDENCE_MISSING],
                       "the contract requires enforcement evidence and there is none")
    covered_from = parse_time(_get(block, "coveredFrom"))
    covered_to = parse_time(_get(block, "coveredTo"))
    started = parse_time(_get(p, "startedOn"))
    finished = parse_time(_get(p, "finishedOn"))
    gaps = _get(block, "gaps")
    reasons = _get(p, "reasonCodes")
    continuous = (
        None not in (covered_from, covered_to, started, finished)
        and covered_from <= started and covered_to >= finished
        and isinstance(gaps, int) and not isinstance(gaps, bool) and gaps == 0
        and not (isinstance(reasons, list) and C.ENFORCEMENT_NOT_CONTINUOUS in reasons)
    )
    if not continuous:
        return _refuse(rule, [C.ENFORCEMENT_NOT_CONTINUOUS],
                       "enforcement evidence does not cover the work window without a gap")
    return _ok(rule)


# ── R22 to R25: acceptance, history, legacy, evidence ───────────────────────

def r22_acceptance(completion: Any, acceptance: Any, *, completion_digest: str,
                   enrollment_digest: str | None = None,
                   contracts: ContractHistory | None = None) -> RuleResult:
    """R22. The acceptance line names the same subject, names lines 1 and 2 by
    digest, and its policy digest is the completion's contract digest.

    Also: its verifier is the plane that issued the nonce, its result, level,
    reason codes and nonce agree with the completion, and its ``resourceUri`` is
    the repository address published with the contract. The digests are SHA-256
    of the exact envelope bytes, computed by the caller. Whether the plane key
    signed it is the signature half (needs the signature verifier).
    """
    rule = "R22"
    if acceptance is None:
        return _refuse(rule, [C.ACCEPTANCE_MISSING], "no acceptance line")
    a = _get(acceptance, "predicate")
    p = _get(completion, "predicate")
    problems = []
    if (not isinstance(acceptance, Mapping) or acceptance.get("_type") != STATEMENT_TYPE
            or acceptance.get("predicateType") != ACCEPTANCE_PREDICATE
            or not isinstance(a, Mapping)):
        return _refuse(rule, [C.ACCEPTANCE_MISMATCH],
                       "the acceptance line is not a verification summary")
    tree = _single_tree(completion)
    if tree is None or _single_tree(acceptance) != tree:
        problems.append("another subject")
    named = _named_inputs(_get(a, "inputAttestations"))
    if named is None:
        problems.append("inputAttestations are not distinct named digests")
        named = {}
    if named.get(INPUT_COMPLETION) != completion_digest:
        problems.append("does not name this completion")
    btype = _get(p, "repository", "binding", "type")
    if btype == BINDING_ENROLLMENT:
        if (enrollment_digest is None or named.get(INPUT_ENROLLMENT) != enrollment_digest
                or _get(p, "repository", "binding", "digest", "sha256") != enrollment_digest):
            problems.append("does not name this enrollment")
        extra = set(named) - {INPUT_COMPLETION, INPUT_ENROLLMENT}
    else:
        extra = set(named) - {INPUT_COMPLETION}
    if extra:
        problems.append("names inputs that are not lines of this receipt")
    if _get(a, "policy", "digest", "sha256") != _contract_digest(completion) \
            or _contract_digest(completion) is None:
        problems.append("another contract")
    if _get(a, "verifier", "id") != _get(p, "plane", "id"):
        problems.append("another plane")
    verdict = _get(a, "verificationResult")
    levels = _get(a, "verifiedLevels")
    reasons = _get(a, REASON_CODES_EXTENSION)
    if verdict == "PASSED":
        if _get(p, "result") != "PASSED":
            problems.append("PASSED over a completion that did not pass")
        if levels != [VERIFIED_LEVEL.get(_get(p, "assurance", "level"), "?")]:
            problems.append("verifiedLevels is not the level claimed")
        if reasons != []:
            problems.append("PASSED with reason codes")
    elif verdict == "FAILED":
        if levels != ["FAILED"]:
            problems.append("FAILED without verifiedLevels FAILED")
        if not isinstance(reasons, list) or not reasons:
            problems.append("FAILED without a reason code")
    else:
        problems.append("verificationResult is neither PASSED nor FAILED")
    if _get(a, NONCE_EXTENSION) != _get(p, "nonce"):
        problems.append("another nonce")
    terms = _current_terms(contracts)
    if terms is not None and terms.repository_uri is not None \
            and _get(a, "resourceUri") != terms.repository_uri:
        problems.append("resourceUri is not the published repository address")
    if problems:
        return _refuse(rule, [C.ACCEPTANCE_MISMATCH], "; ".join(problems))
    return _ok(rule)


def r22_acceptance_signature(*, acceptance_envelope: Any = None,
                             plane_key: Any = None) -> RuleResult:
    """R22, signature half. The acceptance line is signed by the plane acceptance key.

    Inputs: line 3's envelope and the plane's public key, obtained apart from the
    plane. Needs the signature verifier.
    """
    return _refuse("R22.signature", [C.SIGNATURE_INVALID],
                   "the plane's signature on the acceptance line is not verified by this "
                   "module; until the signature verifier exists it counts as invalid",
                   needs=NEEDS_SIGNATURE_VERIFIER)


def r23_receipt_history(acceptances: Iterable[Any]) -> RuleResult:
    """R23. Several receipts for one tree and repository: all are kept, the newest
    acceptance decides, and two newest with different results conflict.

    ``facts`` carries ``decided`` (PASSED or FAILED), ``failuresBefore`` (failed
    acceptances older than the deciding one) and ``receipts`` (how many).
    """
    rule = "R23"
    entries = []
    for acc in acceptances:
        when = parse_time(_get(acc, "predicate", "timeVerified"))
        verdict = _get(acc, "predicate", "verificationResult")
        if when is None or verdict not in ("PASSED", "FAILED"):
            return _refuse(rule, [C.CONFLICTING_RECEIPTS],
                           "an acceptance has no readable time or result, so the receipts "
                           "cannot be ordered")
        entries.append((when, verdict))
    if not entries:
        return _not_checked(rule, "no acceptances")
    newest = max(when for when, _ in entries)
    deciding = {verdict for when, verdict in entries if when == newest}
    if len(deciding) > 1:
        return _refuse(rule, [C.CONFLICTING_RECEIPTS],
                       "two newest acceptances with the same time disagree")
    decided = deciding.pop()
    failures = sum(1 for when, verdict in entries if when < newest and verdict == "FAILED")
    detail = (f"passed after {failures} failures" if decided == "PASSED" and failures
              else decided.lower())
    return _ok(rule, detail, {"decided": decided, "failuresBefore": failures,
                              "receipts": len(entries)})


def r24_legacy_receipt(*, is_legacy: bool, newly_shipped: bool,
                       grace_ends: datetime | None = None, now: datetime) -> RuleResult:
    """R24. An unsigned receipt in the old format counts only during the changeover grace.

    A newly shipped old-format receipt is always refused. A stored one counts
    until ``grace_ends`` (the changeover sets it; no grace means none counts).
    """
    rule = "R24"
    if not is_legacy:
        return _ok(rule)
    if newly_shipped:
        return _refuse(rule, [C.LEGACY_UNSIGNED], "new receipts must be signed")
    if grace_ends is None or now >= grace_ends:
        return _refuse(rule, [C.LEGACY_UNSIGNED],
                       "legacy unsigned receipt outside the changeover grace")
    return _ok(rule, "legacy, unsigned: counts until the grace ends")


def r25_check_outputs(completion: Any, *, outputs: Mapping[str, bytes]) -> RuleResult:
    """R25. Each supplied check output matches the ``outputDigest`` of its check."""
    rule = "R25"
    checks = _get(completion, "predicate", "checks")
    bad = []
    for check_id, data in outputs.items():
        matching = [c for c in checks if _get(c, "id") == check_id] \
            if isinstance(checks, list) else []
        want = _get(matching[0], "outputDigest", "sha256") if len(matching) == 1 else None
        if not isinstance(data, (bytes, bytearray)) or not isinstance(want, str) \
                or hashlib.sha256(data).hexdigest() != want:
            bad.append(_safe(check_id))
    if bad:
        return _refuse(rule, [C.EVIDENCE_DIGEST_MISMATCH],
                       "output does not match its digest: " + ", ".join(bad))
    return _ok(rule)


# ── the rule table ──────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Rule:
    id: str
    codes: tuple[str, ...]
    check: Callable[..., RuleResult]
    needs_signature_verifier: bool = False


RULES: tuple[Rule, ...] = (
    Rule("R1", (C.ENVELOPE_INVALID,), r1_envelope),
    Rule("R2", (C.SIGNATURE_INVALID,), r2_signatures, True),
    Rule("R3", (C.KEY_REVOKED, C.KEY_EXPIRED), r3_key_status, True),
    Rule("R4", (C.PREDICATE_UNKNOWN,), r4_predicate_types),
    Rule("R5", (C.SUBJECT_INVALID,), r5_subjects),
    Rule("R6", (C.SUBJECT_MISMATCH,), r6_subject_is_tree),
    Rule("R7", (C.REPOSITORY_MISMATCH,), r7_repository_binding),
    Rule("R8", (C.LEVEL_OVERCLAIMED,), r8_level_ceiling),
    Rule("R9", (C.LEVEL_INSUFFICIENT,), r9_level_required),
    Rule("R10", (C.POLICY_NOT_PUBLISHED, C.CONTRACT_UNKNOWN), r10_contract_published),
    Rule("R11", (C.CONTRACT_TIGHTENED, C.CONTRACT_UNVERIFIABLE), r11_contract_not_tightened),
    Rule("R12", (C.CONTRACT_UNVERIFIABLE,), r12_contract_verifiable),
    Rule("R13", (C.RESULTS_DO_NOT_COVER_REQUEST, C.CHECK_DEFINITION_MISMATCH),
         r13_results_cover_contract),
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
    Rule("R22.signature", (C.SIGNATURE_INVALID,), r22_acceptance_signature, True),
    Rule("R23", (C.CONFLICTING_RECEIPTS,), r23_receipt_history),
    Rule("R24", (C.LEGACY_UNSIGNED,), r24_legacy_receipt),
    Rule("R25", (C.EVIDENCE_DIGEST_MISMATCH,), r25_check_outputs),
)


# ── helpers ─────────────────────────────────────────────────────────────────

_TIME = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z")


def parse_time(value: Any) -> datetime | None:
    """An RFC 3339 time in UTC with a ``Z`` suffix, or None. Offsets are refused so
    that two readers can never disagree about the instant."""
    if not isinstance(value, str):
        return None
    match = _TIME.fullmatch(value)
    if not match:
        return None
    try:
        base = datetime.strptime(match.group(1), "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None
    micros = int((match.group(2) or "0")[:6].ljust(6, "0"))
    return base.replace(microsecond=micros, tzinfo=timezone.utc)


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


def _single_tree(statement: Any) -> str | None:
    """The one ``gitTree`` a statement is about, or None if it is not exactly that."""
    subject = _get(statement, "subject")
    if not isinstance(subject, list) or len(subject) != 1:
        return None
    digest = _get(subject, 0, "digest")
    if not isinstance(digest, Mapping) or set(digest) != {"gitTree"}:
        return None
    tree = digest["gitTree"]
    if not isinstance(tree, str) or len(tree) not in (40, 64) or not _HEX.fullmatch(tree):
        return None
    return tree


def _contract_digest(completion: Any) -> Any:
    return _get(completion, "predicate", "contract", "digest", "sha256")


def _current_terms(contracts: ContractHistory | None):
    current = contracts.current if contracts else None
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


_B64 = re.compile(r"[A-Za-z0-9+/]*={0,2}|[A-Za-z0-9_-]*={0,2}")


def _b64(value: Any) -> bytes | None:
    """Decode DSSE base64 (standard or URL-safe; the protocol allows either).

    Returns None, never raises, for anything that is not non-empty base64.
    """
    if not isinstance(value, str) or not value or not _B64.fullmatch(value):
        return None
    padded = value + "=" * (-len(value) % 4)
    try:
        if "-" in value or "_" in value:
            data = base64.urlsafe_b64decode(padded)
        else:
            data = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    return data or None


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
    character, never unbounded."""
    text = value if isinstance(value, str) else repr(value)
    if not (text.isprintable() and text.isascii()):
        text = json.dumps(text)
    return text if len(text) <= 80 else text[:77] + "..."
