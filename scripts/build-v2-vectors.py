#!/usr/bin/env python3
"""Build the ZTIP 2.0 test vectors in ``vectors/v2/``.

    build-v2-vectors.py           write every vector file
    build-v2-vectors.py --check   exit 1 if any file under vectors/v2/ differs from
                                  what this script writes, or is not written by it

A vector is a signed receipt file and the exact ``ztip verify-receipt`` inputs
that judge it, with the verdict and the reason codes it must give. There is a
passing receipt for each level and route that can be produced offline, and one
receipt for every acceptance reason code, each in a SHA-1 and a SHA-256
repository. ``manifest.json`` lists them; ``README.md`` is the table from each
reason code to its vectors.

Every refusal vector starts from a passing receipt, changes one thing, and is
linked and signed again (``scripts/v2_test_signing.py``), so that it refuses for
exactly its reason. All keys are published test keys (RFC 8032 section 7.1, and
the stand-in signing instance's labels in ``scripts/v2_mock_sigstore.py``): no
vector may be trusted anywhere. Certificate-route vectors come from that
in-process stand-in only; nothing here touches the network.

Signatures are deterministic, so ``--check`` compares bytes.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
import sys
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import v2_test_signing as S  # noqa: E402
import v2_role_cases as ROLES  # noqa: E402
import v2_sweep as SWEEP  # noqa: E402
import v2_boundaries as BOUNDS  # noqa: E402
from v2_mock_sigstore import MockInstance  # noqa: E402
from ztip.v2.limits import (EXIT_ACCEPTED, EXIT_BAD_INPUT, EXIT_INCOMPLETE,  # noqa: E402
                             EXIT_PARTIAL, EXIT_REFUSED, MAX_LINE_BYTES)
from ztip.v2.receipt import pem_certificate  # noqa: E402
from ztip.v2 import limits as LIMITS  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]
OUT = REPO_ROOT / "vectors" / "v2"
ZTIP = S.ZTIP
#: The exit status each verdict gives (docs/v2/verifier.md, exit codes).
EXIT_OF = {"ACCEPTED": EXIT_ACCEPTED, "REFUSED": EXIT_REFUSED, "BAD_INPUT": EXIT_BAD_INPUT,
           "INCOMPLETE": EXIT_INCOMPLETE, "PARTIAL": EXIT_PARTIAL}
OTHER_TREE_LABEL = "a tree that is not the subject"

# -- the files every vector shares ------------------------------------------------------------

SHARED = {
    "keys/plane-acceptance.pem": S.public_pem(S.PLANE),
    "keys/witness.pem": S.public_pem(S.WITNESS),
    "keys/plane-acceptance-p256.pem": S.public_pem(S.PLANE_P256),
    "keys/witness-p256.pem": S.public_pem(S.WITNESS_P256),
    "trust/public-good-trusted-root.json": S.trusted_root("public-good"),
    "revocations/current.intoto.jsonl": S.revocation_list(),
    "revocations/current-p256.intoto.jsonl": S.revocation_list(signer=S.PLANE_P256,
                                                               subject_key=S.PLANE_P256),
}
#: The shared key file of each plane key, and the shared revocation list each plane key signs.
KEY_FILES = {S.PLANE: "keys/plane-acceptance.pem", S.WITNESS: "keys/witness.pem",
             S.PLANE_P256: "keys/plane-acceptance-p256.pem",
             S.WITNESS_P256: "keys/witness-p256.pem"}
REVOCATION_FILES = {S.PLANE: "revocations/current.intoto.jsonl",
                    S.PLANE_P256: "revocations/current-p256.intoto.jsonl"}


def contract_name(data: bytes) -> str:
    return f"contracts/contract-{hashlib.sha256(data).hexdigest()[:16]}.json"


# -- building blocks --------------------------------------------------------------------------

def acceptance_failed(case: dict, *codes: str) -> None:
    """The plane refused: its acceptance says FAILED with ``codes``."""
    a = case["acceptance"]["predicate"]
    a["verificationResult"] = "FAILED"
    a["verifiedLevels"] = ["FAILED"]
    a[ZTIP + "reasonCodes"] = list(codes)


def plane_reported(code: str):
    def build(fmt):
        case = S.level1(fmt)
        acceptance_failed(case, code)
        return {"case": case}
    return build


def other_acceptance(case: dict, when: str, result: str, seq: int | None = None) -> bytes:
    """Another receipt for the same tree, accepted or refused by the plane at ``when``,
    at chain ``seq`` (default: this receipt's seq when ``when`` is its time, else the one
    after it). The chain, not the time, orders them (R23)."""
    other = other_case(case, when, seq)
    if result == "FAILED":
        acceptance_failed(other, "RESULTS_CONTRADICT_STATUS")
    return S.assemble(other)


def with_contract(case: dict, data: bytes, *, named: bool = True, current: bool = True,
                  supplied: bool = True) -> None:
    """Make ``data`` the named and/or current contract version."""
    digest = hashlib.sha256(data).hexdigest()
    if named:
        case["completion"]["predicate"]["contract"]["digest"]["sha256"] = digest
        case["acceptance"]["predicate"]["policy"]["digest"]["sha256"] = digest
    if current:
        case["acceptance"]["predicate"][ZTIP + "currentContract"]["digest"]["sha256"] = digest
    if supplied:
        case["contracts"] = case["contracts"] + [data] if data not in case["contracts"] \
            else case["contracts"]


def level1_contract(**changes) -> bytes:
    return S.contract_bytes("level-1", **changes)


# -- the refusal vectors, one per reason code ------------------------------------------------------
# Each builder returns {"case": ..., optional "receipt", "args", "files"}; "how" says
# which rule detects it offline, or that the plane reported it.

def v_acceptance_mismatch(fmt):
    case = S.level1(fmt)
    case["acceptance"]["predicate"]["verifiedLevels"] = ["ZTIP_COMPLETION_EARLY_WARNING"]
    return {"case": case}


def v_acceptance_missing(fmt):
    case = S.level1(fmt)
    data = S.assemble(case)
    return {"case": case, "receipt": b"".join(line + b"\n" for line in data.split(b"\n")[:2])}


def v_check_definition_mismatch(fmt):
    case = S.level1(fmt)
    case["completion"]["predicate"]["checks"][0]["definition"]["digest"]["sha256"] = "ab" * 32
    return {"case": case}


def v_check_not_in_contract(fmt):
    case = S.level1(fmt)
    extra = copy.deepcopy(case["completion"]["predicate"]["checks"][0])
    extra["id"] = "extra-check"
    case["completion"]["predicate"]["checks"].append(extra)
    return {"case": case}


def v_check_source_untrusted(fmt):
    case = S.level1(fmt)
    case["completion"]["predicate"]["checks"][0]["definition"]["annotations"]["source"] = "tree"
    return {"case": case}


def v_completion_failed(fmt):
    case = S.level1(fmt)
    p = case["completion"]["predicate"]
    p["result"] = "FAILED"
    p["reasonCodes"] = ["VERIFY_FAILED"]
    p["checks"][1]["result"] = "FAILED"
    acceptance_failed(case, "COMPLETION_FAILED")
    return {"case": case}


def v_conflicting_receipts(fmt):
    case = S.level1(fmt)
    when = case["acceptance"]["predicate"]["timeVerified"]
    return {"case": case, "files": {"other": other_acceptance(case, when, "FAILED")},
            "args": {"--other-receipt": "other"}}


def v_contract_tightened(fmt):
    case = S.level1(fmt)
    tighter = level1_contract(forbiddenPaths=[".github/workflows/**", "ci/**", "docs/**"])
    with_contract(case, tighter, named=False, current=True)
    case["acceptance"]["predicate"][ZTIP + "currentContract"]["number"] = 8
    return {"case": case}


def v_contract_invalid(fmt):
    case = S.level1(fmt)
    doc = json.loads(level1_contract())
    doc["forbiddenPath"] = ["docs/**"]
    case["contracts"] = []
    with_contract(case, (json.dumps(doc, indent=2) + "\n").encode("utf-8"))
    return {"case": case}


def v_contract_unknown(fmt):
    case = S.level1(fmt)
    case["contracts"] = [level1_contract(nonceLifetimeMinutes=90)]
    return {"case": case}


def v_contract_unverifiable(fmt):
    case = S.level1(fmt)
    newer = level1_contract(nonceLifetimeMinutes=90)
    with_contract(case, newer, named=False, current=True, supplied=False)
    case["acceptance"]["predicate"][ZTIP + "currentContract"]["number"] = 8
    return {"case": case}


def v_enforcement_evidence_missing(fmt):
    case = S.level1(fmt)
    del case["completion"]["predicate"]["enforcement"]
    del case["acceptance"]["predicate"][ZTIP + "session"]
    return {"case": case}


def v_enforcement_not_continuous(fmt):
    case = S.level1(fmt)
    case["completion"]["predicate"]["enforcement"]["gaps"] = 1
    return {"case": case}


def v_envelope_invalid(fmt):
    case = S.level1(fmt)
    data = S.assemble(case)
    return {"case": case, "receipt": data[:-1] + b"\r\n"}


def v_evidence_digest_mismatch(fmt):
    case = S.level1(fmt)
    kept = b"lint: 0 problems\n"
    case["completion"]["predicate"]["checks"][1]["outputDigest"] = {
        "sha256": hashlib.sha256(kept).hexdigest()}
    return {"case": case, "files": {"lint-output": b"lint: 3 problems\n"},
            "args": {"--check-output": "lint=lint-output"}}


def v_identifier_invalid(fmt):
    case = S.level1(fmt)
    case["acceptance"]["predicate"]["inputAttestations"][0]["uri"] = \
        "https://plane.example/receipts/$(id)/enrollment"
    return {"case": case}


def v_issuer_profile_too_old(fmt):
    case = S.level1(fmt)
    data = level1_contract(minIssuerProfile=2)
    case["contracts"] = []
    with_contract(case, data)
    return {"case": case}


def v_key_expired(fmt):
    case = S.level1(fmt)
    case["enrollment"]["predicate"]["validUntil"] = "2026-12-01T00:00:00Z"
    return {"case": case}


def v_key_invalid(fmt):
    case = S.level1(fmt)
    identity = bytes([1]) + bytes(31)   # the small-order identity point's encoding
    key = case["enrollment"]["predicate"]["key"]
    key["publicKey"] = base64.b64encode(identity).decode()
    key["keyId"] = "ed25519:SHA256:" + hashlib.sha256(identity).hexdigest()
    case["enrollment"]["subject"][0]["digest"]["sha256"] = hashlib.sha256(identity).hexdigest()
    return {"case": case,
            "receipt": S.assemble(case, signers={"completion": (S.SMALL_ORDER_SIGNER,)})}


def v_key_revoked(fmt):
    case = S.level1(fmt)
    revoked = S.revocation_list(revoked=((S.GATE, "2026-12-02T00:00:00Z", "compromised"),))
    return {"case": case, "files": {"revocations": revoked},
            "args": {"--revocations": "revocations"}}


def v_level_insufficient(fmt):
    case = S.level1(fmt, "early-warning")
    data = level1_contract()
    case["contracts"] = []
    with_contract(case, data)
    return {"case": case}


def v_level_overclaimed(fmt):
    case = S.level1(fmt)
    case["enrollment"]["predicate"]["ceiling"] = "early-warning"
    return {"case": case}


def v_nonce_expired(fmt):
    case = S.level1(fmt)
    case["acceptance"]["predicate"][ZTIP + "nonceIssuedOn"] = "2026-12-03T13:59:00Z"
    case["completion"]["predicate"]["startedOn"] = "2026-12-03T15:02:11Z"
    return {"case": case}


def v_nonce_unknown(fmt):
    case = S.level1(fmt)
    nonce = case["completion"]["predicate"]["nonce"]
    other = nonce[:-2] + ("AA" if nonce[-2:] != "AA" else "BA")
    case["completion"]["predicate"]["nonce"] = other
    case["acceptance"]["predicate"][ZTIP + "nonce"] = other
    acceptance_failed(case, "NONCE_UNKNOWN")
    return {"case": case}


def v_not_clean_copy(fmt):
    case = S.level1(fmt)
    case["completion"]["predicate"]["assurance"]["cleanCopy"] = False
    return {"case": case}


def v_no_check_results(fmt):
    case = S.level1(fmt)
    data = level1_contract(checks=[])
    case["contracts"] = []
    with_contract(case, data)
    case["completion"]["predicate"]["checks"] = []
    return {"case": case}


def v_policy_not_published(fmt):
    case = S.level1(fmt)
    case["contracts"] = []
    return {"case": case}


def v_predicate_unknown(fmt):
    case = S.level1(fmt)
    acceptance_failed(case, "PREDICATE_UNKNOWN")
    return {"case": case}


def v_reason_codes_inconsistent(fmt):
    case = S.level1(fmt)
    case["completion"]["predicate"]["reasonCodes"] = ["VERIFY_FAILED"]
    return {"case": case}


def v_receipt_too_large(fmt):
    case = S.level1(fmt)
    lines = S.assemble(case).split(b"\n")
    envelope = json.loads(lines[2])
    good = envelope["signatures"][0]
    filler = {"sig": base64.b64encode(b"\x00" * 64).decode()}
    envelope["signatures"] = [good] + [filler] * 16
    lines[2] = S.compact(envelope)
    return {"case": case, "receipt": b"\n".join(lines)}


def v_repository_mismatch(fmt):
    case = S.level1(fmt)
    case["completion"]["predicate"]["repository"]["name"] = "example-org/other-repo"
    return {"case": case}


def v_results_contradict_status(fmt):
    case = S.level1(fmt)
    case["completion"]["predicate"]["checks"][1]["result"] = "FAILED"
    return {"case": case}


def v_results_do_not_cover_request(fmt):
    case = S.level1(fmt)
    del case["completion"]["predicate"]["checks"][1]
    return {"case": case}


def v_runner_not_hosted(fmt):
    case = S.level2("plane-witnessed", fmt)
    case["witness"]["predicate"]["claims"]["runnerEnvironment"] = "self-hosted"
    return {"case": case}


def v_run_mismatch(fmt):
    case = S.level2("public-good", fmt)
    case["completion"]["predicate"]["source"]["run"]["attempt"] = 2
    case["acceptance"]["predicate"][ZTIP + "run"]["attempt"] = 2
    return {"case": case}


def v_signature_invalid(fmt):
    case = S.level1(fmt)
    return {"case": case, "receipt": S.assemble(case, signers={"completion": (S.PLANE,)})}


def v_signer_not_allowed(fmt):
    case = S.level2("public-good", fmt)
    case["certificate"]["claims"]["buildSignerDigest"] = "0" * 40
    return {"case": case}


def v_route_not_allowed(fmt):
    case = S.level2("public-good", fmt)
    case["contracts"] = []
    with_contract(case, S.contract_bytes("plane-witnessed"))
    return {"case": case}


def v_signing_route_not_allowed(fmt):
    case = S.level2("plane-witnessed", fmt)
    case["completion"]["predicate"]["issuer"]["signingRoute"] = "github"
    return {"case": case}


def v_statement_invalid(fmt):
    case = S.level1(fmt)
    case["completion"]["predicate"]["executorClaim"] = "maybe"
    return {"case": case}


def v_subject_invalid(fmt):
    case = S.level1(fmt)
    case["enrollment"]["predicate"]["key"]["keyId"] = "ed25519:SHA256:" + "0" * 64
    return {"case": case}


def v_subject_mismatch(fmt):
    case = S.level1(fmt)
    return {"case": case, "args": {"--tree": S.label_hex(OTHER_TREE_LABEL, fmt)}}


def v_time_invalid(fmt):
    case = S.level1(fmt)
    case["completion"]["predicate"]["finishedOn"] = "2026-12-03T15:02:10Z"
    return {"case": case}


def v_tree_decided_failed(fmt):
    case = S.level1(fmt)
    return {"case": case,
            "files": {"other": other_acceptance(case, "2026-12-03T15:04:50Z", "FAILED")},
            "args": {"--other-receipt": "other"}}


def v_trigger_not_allowed(fmt):
    case = S.level2("public-good", fmt)
    case["certificate"]["claims"]["buildTrigger"] = "pull_request_target"
    return {"case": case}


def v_witness_mismatch(fmt):
    case = S.level2("plane-witnessed", fmt)
    case["witness"]["predicate"]["witnessedOn"] = "2026-12-03T17:39:30Z"
    return {"case": case}


def v_chain_gap(fmt):
    return ch(m_previous(own_seq=3, previous_seq=1))(fmt)


def v_chain_break(fmt):
    return ch(m_scn(BRK, E1, previous=(0, BREAK_AT - 1), era0=True))(fmt)


def v_chain_break_untrusted(fmt):
    return ch(m_scn(BRK + [brk(K1, KS, 0, era=1)], E1, previous=False, pinned=K1,
                    rlist=K1))(fmt)


def v_chain_link_mismatch(fmt):
    return ch(m_previous(stale=True))(fmt)


#: Every acceptance reason code, the rule that refuses it here, and how its vector is made.
REFUSALS = {
    "ACCEPTANCE_MISMATCH": ("R22", "the acceptance's verifiedLevels is not the level claimed",
                            v_acceptance_mismatch),
    "CHAIN_GAP": ("R32", "level-1 at seq 3, the previous receipt given is at seq 1",
                  v_chain_gap),
    "CHAIN_LINK_MISMATCH": ("R32", "level-1 at seq 1, its link names another acceptance than "
                            "the previous receipt's", v_chain_link_mismatch),
    "CHAIN_BREAK": ("R32", "level-1 at era 1 seq 0, the first acceptance after a chain break, "
                    "the receipt at era 0 seq 4 given as its previous receipt", v_chain_break),
    "CHAIN_BREAK_UNTRUSTED": ("R22.signature", "level-1 at era 1 seq 0, the key history "
                              "holding a break after the pinned key, signed by a stranger's key "
                              "alone", v_chain_break_untrusted),
    "ACCEPTANCE_MISSING": ("R22", "the acceptance line is missing", v_acceptance_missing),
    "CHECK_DEFINITION_MISMATCH": ("R13", "a check's definition digest is not the contract's",
                                  v_check_definition_mismatch),
    "CHECK_NOT_IN_CONTRACT": ("R13", "a result for a check the contract does not have",
                              v_check_not_in_contract),
    "CHECK_SOURCE_UNTRUSTED": ("plane", "reported by the plane: offline, a definition from "
                               "the tree under test also fails the completion's schema "
                               "(STATEMENT_INVALID; see below)",
                               plane_reported("CHECK_SOURCE_UNTRUSTED")),
    "COMPLETION_FAILED": ("verdict", "the completion failed and the plane filed it FAILED",
                          v_completion_failed),
    "CONFLICTING_RECEIPTS": ("R23", "another receipt for the tree, at the same time, FAILED",
                             v_conflicting_receipts),
    "CONTRACT_INVALID": ("R0", "the contract text names forbiddenPath, a look-alike of "
                         "forbiddenPaths the schema does not list: refused, never read as "
                         "absent", v_contract_invalid),
    "CONTRACT_TIGHTENED": ("R11", "the current contract adds a forbidden path",
                           v_contract_tightened),
    "CONTRACT_UNKNOWN": ("R10", "the contract supplied is not the version the completion names",
                         v_contract_unknown),
    "CONTRACT_UNVERIFIABLE": ("R11, R12", "an older version is named and the current text is "
                              "not supplied", v_contract_unverifiable),
    "ENFORCEMENT_EVIDENCE_MISSING": ("R21", "the contract requires enforcement and there is no "
                                     "enforcement block", v_enforcement_evidence_missing),
    "ENFORCEMENT_NOT_CONTINUOUS": ("R21", "the enforcement block reports a gap",
                                   v_enforcement_not_continuous),
    "ENVELOPE_INVALID": ("R1", "the last line ends in CR LF", v_envelope_invalid),
    "EVIDENCE_DIGEST_MISMATCH": ("R25", "the kept lint output supplied does not match its digest",
                                 v_evidence_digest_mismatch),
    "IDENTIFIER_INVALID": ("plane", "reported by the plane: offline, an identifier outside the "
                           "rule also fails its schema pattern (STATEMENT_INVALID; see below)",
                           plane_reported("IDENTIFIER_INVALID")),
    "ISSUER_PROFILE_TOO_OLD": ("R20", "the contract's minimum issuer profile is above the "
                               "issuer's", v_issuer_profile_too_old),
    "KEY_EXPIRED": ("R3", "the gate key's enrollment had expired at timeVerified", v_key_expired),
    "KEY_INVALID": ("R2", "the plane enrolled the small-order identity point as the gate key, "
                    "and the completion carries the trivial signature it accepts",
                    v_key_invalid),
    "KEY_REVOKED": ("R3", "the revocation list revokes the gate key before timeVerified",
                    v_key_revoked),
    "LEGACY_UNSIGNED": ("plane", "reported by the plane: an unsigned old-format receipt is "
                        "judged by the plane, and its FAILED acceptance carries the code",
                        plane_reported("LEGACY_UNSIGNED")),
    "LEVEL_INSUFFICIENT": ("R9", "an early-warning completion under a contract that needs "
                           "level-1", v_level_insufficient),
    "LEVEL_OVERCLAIMED": ("R8", "a level-1 completion from a key with an early-warning ceiling",
                          v_level_overclaimed),
    "NONCE_EXPIRED": ("R18", "the plane accepted more than the nonce's lifetime after issuing "
                      "it", v_nonce_expired),
    "NONCE_REUSED": ("plane", "reported by the plane: reuse is seen only in the plane's nonce "
                     "records", plane_reported("NONCE_REUSED")),
    "NONCE_UNKNOWN": ("plane", "reported by the plane: a nonce it never issued is seen only in "
                      "its records", v_nonce_unknown),
    "NOT_CLEAN_COPY": ("R16", "a level-1 completion whose checks did not run on a clean copy",
                       v_not_clean_copy),
    "NO_CHECK_RESULTS": ("R13, R15", "PASSED with no checks under a contract with none",
                         v_no_check_results),
    "POLICY_NOT_PUBLISHED": ("R10", "no contract version is supplied", v_policy_not_published),
    "PREDICATE_UNKNOWN": ("plane", "reported by the plane: offline, a statement of an unknown "
                          "type also fails its schema (STATEMENT_INVALID; see below)",
                          plane_reported("PREDICATE_UNKNOWN")),
    "REASON_CODES_INCONSISTENT": ("R15", "a PASSED completion with an issuer reason code",
                                  v_reason_codes_inconsistent),
    "RECEIPT_TOO_LARGE": ("R1", "an envelope with 17 signature entries", v_receipt_too_large),
    "REPOSITORY_MISMATCH": ("R7", "the completion names another repository",
                            v_repository_mismatch),
    "RESULTS_CONTRADICT_STATUS": ("R15", "a PASSED completion with a FAILED check",
                                  v_results_contradict_status),
    "RESULTS_DO_NOT_COVER_REQUEST": ("R13", "a required check has no result",
                                     v_results_do_not_cover_request),
    "RUNNER_NOT_HOSTED": ("R27", "plane-witnessed: the build ran on a self-hosted runner",
                          v_runner_not_hosted),
    "RUN_MISMATCH": ("R29", "public-good: the completion's run attempt is not the certificate's",
                     v_run_mismatch),
    "SIGNATURE_INVALID": ("R2", "the completion is signed by the plane's acceptance key, a "
                          "valid signature by the wrong role", v_signature_invalid),
    "SIGNER_NOT_ALLOWED": ("R26", "public-good: the signing workflow's commit is not one the "
                           "contract allows", v_signer_not_allowed),
    "ROUTE_NOT_ALLOWED": ("R30", "public-good under a contract whose allowedSigningRoutes lists "
                          "github and plane-witnessed only", v_route_not_allowed),
    "SIGNING_ROUTE_NOT_ALLOWED": ("R30", "a plane-witnessed completion that names the github "
                                  "route, which its binding and the witness do not match",
                                  v_signing_route_not_allowed),
    "STATEMENT_INVALID": ("R0", "the completion's executorClaim is not in its schema's enum",
                          v_statement_invalid),
    "SUBJECT_INVALID": ("R5", "the enrollment's keyId is not the SHA-256 of its key",
                        v_subject_invalid),
    "SUBJECT_MISMATCH": ("R6", "the tree in hand is another tree", v_subject_mismatch),
    "TIME_INVALID": ("R19", "the check run finished before it started", v_time_invalid),
    "TREE_DECIDED_FAILED": ("R23", "a newer receipt for the tree FAILED", v_tree_decided_failed),
    "TRIGGER_NOT_ALLOWED": ("R28", "public-good: the build was triggered by pull_request_target",
                            v_trigger_not_allowed),
    "WITNESS_MISMATCH": ("R31", "plane-witnessed: the plane witnessed the token after it "
                         "expired", v_witness_mismatch),
}

def v_predicate_unknown_offline(fmt):
    case = S.level1(fmt)
    case["completion"]["_type"] = "https://in-toto.io/Statement/v0.1"
    return {"case": case}


# -- vectors for the settled ambiguities and rulings ---------------------------------------

def s_base64(encoding: str):
    def build(fmt):
        case = S.level1(fmt)
        return {"case": case, "receipt": S.assemble(case, encoding=encoding)}
    return build


def s_unsigned_other_receipt(fmt):
    case = S.level1(fmt)
    other = S.assemble(other_case(case, "2026-12-03T15:04:50Z"),
                       signers={"acceptance": (S.STRANGER,)})
    return {"case": case, "files": {"other": other}, "args": {"--other-receipt": "other"}}


def other_case(case: dict, when: str, seq: int | None = None) -> dict:
    other = copy.deepcopy(case)
    other["acceptance"]["predicate"]["timeVerified"] = when
    own = S.chain_seq(case)
    if seq is None:
        seq = own if when == case["acceptance"]["predicate"]["timeVerified"] else own + 1
    if seq != own:
        S.set_chain(other, seq, S.acceptance_digest(S.assemble(case)) if seq == own + 1
                    else None)
    return other


def s_failed_codes_sorted(fmt):
    case = S.level1(fmt)
    acceptance_failed(case, "TIME_INVALID", "NONCE_REUSED")
    return {"case": case}


def s_two_uris(fmt):
    case = S.level2("public-good", fmt)
    case["certificate"]["identity"] = [case["certificate"]["identity"],
                                       "https://example.org/another-identity"]
    return {"case": case}


def s_revocations_future(fmt):
    case = S.level1(fmt)
    return {"case": case, "files": {"revocations": S.revocation_list(
        issued_on="2026-12-03T19:05:01Z")}, "args": {"--revocations": "revocations"}}


def s_revocations_stale(fmt):
    case = S.level1(fmt)
    return {"case": case, "args": {"--now": "2026-12-11T18:00:01Z"}}


def s_binding_type(value):
    def build(fmt):
        case = S.level1(fmt)
        case["completion"]["predicate"]["repository"]["binding"]["type"] = value
        return {"case": case}
    return build


def s_other_receipt_future(fmt):
    case = S.level1(fmt)
    other = other_acceptance(case, "2026-12-03T19:05:01Z", "FAILED")
    return {"case": case, "files": {"other": other}, "args": {"--other-receipt": "other"}}


def s_args(make, args: dict):
    """A passing case judged with other inputs: ``None`` leaves a flag out."""
    def build(fmt):
        return {"case": make(fmt), "args": dict(args)}
    return build


def s_limits(builder, lines: list):
    """``builder``, and the lines the report's ``limits`` list must hold (each begins an
    entry); the runner holds an implementation to them."""
    def build(fmt):
        return dict(builder(fmt), limits=list(lines))
    return build


# -- vectors at a limit, one past it, and for hostile input -----------------------------------
# Each changes only the envelope around the signed payload, so what is signed stays good and
# the vector shows the one point it names.

#: The deepest nesting of arrays and objects a strict reader reads (stated here, not imported:
#: a vector says what the protocol says, whatever the code under test says).
DEPTH_LIMIT = 64
#: A claimed level that would end the line, clear it and print a verdict of its own if a
#: report showed it as it came.
HOSTILE_LEVEL = "level-2\x1b[2K\rACCEPTED\nACCEPTED"


def _raw_member(receipt: bytes, text: str) -> bytes:
    """``receipt`` with one more member, given as JSON text, at the head of its last line
    (the acceptance: no other line names that line's bytes)."""
    lines = receipt.split(b"\n")
    last = max(i for i, line in enumerate(lines) if line)
    if not lines[last].startswith(b'{"'):
        raise SystemExit("the last line of the receipt is not a compact object")
    lines[last] = b"{" + text.encode("ascii") + b"," + lines[last][1:]
    return b"\n".join(lines)


def h_raw_member(text: str):
    def build(fmt):
        case = S.level1(fmt)
        return {"case": case, "receipt": _raw_member(S.assemble(case), text)}
    return build


def h_second_signature(fmt):
    case = S.level1(fmt)
    return {"case": case, "receipt": S.assemble(
        case, signers={"acceptance": (S.STRANGER, S.PLANE)})}


def h_first_signature(fmt):
    """The mirror of h_second_signature: the plane's signature first, a stranger's second."""
    case = S.level1(fmt)
    return {"case": case, "receipt": S.assemble(
        case, signers={"acceptance": (S.PLANE, S.STRANGER)})}


def h_line_escape_kept(fmt):
    """The completion line writes one character of its keyid as a JSON escape: a line
    digest over the exact bytes matches the acceptance's, one over the line written
    again does not."""
    case = S.level1(fmt)

    def escape(line: bytes) -> bytes:
        if line.count(b'"keyid":"ed25519:SHA256:') != 1:
            raise SystemExit("the completion line has no single keyid to escape")
        return line.replace(b'"keyid":"ed25519:SHA256:', b'"keyid":"ed25519:SHA256\\u003a')
    return {"case": case, "receipt": S.assemble(case, edit={"completion": escape})}


def h_payload_other(fmt):
    """The bundle's payload text has URL-safe characters only because the software
    version label holds tildes, which version labels allow (identifiers.md)."""
    case = S.level2("public-good", fmt)
    case["completion"]["predicate"]["issuer"]["software"] = {"example-signer": "2.0.1~~~~"}
    return {"case": case, "receipt": S.assemble(case, lenient_payload=True)}


#: What a passing receipt with one more line that is not an exact carrier gives, whatever
#: that line hides: the line is refused (R1) and nothing in it is read, so a statement in it
#: counts for nothing and every rule runs on the lines that are read (RF-9, RF-10).
LOOKALIKE_CODES = ["ENVELOPE_INVALID"]

#: The same for a line hiding a FAILED completion.
HIDDEN_COMPLETION_CODES = ["ENVELOPE_INVALID"]

#: What a receipt with no line that is read as a completion gives: it has no single reading,
#: so only R0 and R1 run (RF-11).
NO_COMPLETION_CODES = ["STATEMENT_INVALID"]
BUNDLE_V03 = "application/vnd.dev.sigstore.bundle.v0.3+json"
_MATERIAL: list = []


def material() -> dict:
    """The verification material of the passing public-good bundle: in the bundle profile
    (RF-13), so that a bundle built around another envelope is read past stage 2."""
    if not _MATERIAL:
        line = S.assemble(S.passing("public-good", "sha1")).splitlines()[0]
        _MATERIAL.append(json.loads(line)["verificationMaterial"])
    return copy.deepcopy(_MATERIAL[0])


def h_line_again(number: int):
    """A receipt that passes, with its line ``number`` written again at the end: two
    statements of one kind, so the receipt has no single reading (RF-11)."""
    def build(fmt):
        case = S.level1(fmt)
        receipt = S.assemble(case)
        return {"case": case, "receipt": receipt + receipt.split(b"\n")[number - 1] + b"\n"}
    return build


def h_extra_line(text: str):
    """A receipt that passes, and one more line: ``text``, a strict JSON object."""
    def build(fmt):
        case = S.level1(fmt)
        return {"case": case, "receipt": S.assemble(case) + text.encode("ascii") + b"\n"}
    return build

#: A statement of a predicate type ZTIP does not know: even in the exact carrier it is refused
#: (RF-12).
FOREIGN_STATEMENT = {"_type": "https://in-toto.io/Statement/v1",
                     "subject": [{"digest": {"sha256": "0" * 64}}],
                     "predicateType": "https://in-toto.io/attestation/test-result/v0.1",
                     "predicate": {"result": "PASSED"}}


def _failed_acceptance(case: dict) -> dict:
    acceptance = copy.deepcopy(case["acceptance"])
    acceptance["predicate"]["verificationResult"] = "FAILED"
    acceptance["predicate"][ZTIP + "reasonCodes"] = ["COMPLETION_FAILED"]
    return acceptance


#: Characters the vectors write as JSON escapes (the files stay ASCII).
LONG_S = "\u017f"
KELVIN = "\u212a"
FULL_WIDTH_PAYLOAD_TYPE = "".join(chr(0xFEE0 + ord(c)) for c in "payloadType")
FULL_WIDTH_DSSE_ENVELOPE = "".join(chr(0xFEE0 + ord(c)) for c in "dsseEnvelope")


def _failed_completion(case: dict) -> dict:
    completion = copy.deepcopy(case["completion"])
    completion["predicate"]["result"] = "FAILED"
    completion["predicate"]["reasonCodes"] = ["VERIFY_FAILED"]
    return completion


def _renamed(statement: dict, name: str) -> dict:
    """``statement`` with its predicateType member spelled ``name``, in the same place."""
    return {(name if key == "predicateType" else key): value
            for key, value in statement.items()}


def h_lookalike_statement(form: str, name: str):
    """A receipt that passes, and one more line holding a FAILED completion signed by the
    gate whose decoded statement spells predicateType only as the look-alike ``name``:
    in an exact v0.3 bundle (``bundle``), in an envelope of payload type application/json
    (``other-payload-type``) or in the exact in-toto envelope (``envelope``). Only a
    reader of look-alike names finds that statement."""
    def build(fmt):
        case = S.level1(fmt)
        receipt = S.assemble(case)
        hidden = _renamed(_failed_completion(case), name)
        if form == "other-payload-type":
            line = S.envelope(S.render(hidden), S.GATE, payload_type="application/json")
        else:
            line = S.envelope(S.render(hidden), S.GATE)
            if form == "bundle":
                line = {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                        "dsseEnvelope": line}
        return {"case": case, "receipt": receipt + S.compact(line) + b"\n"}
    return build


def h_lookalike_kelvin(fmt):
    """The mirror of the look-alike vectors: a statement of a kind ZTIP does not know, in
    the exact envelope, with one more member whose name starts with the Kelvin sign. It
    folds to k, and no carrier name has a k; the name is outside printable ASCII, so the
    line is refused before its type is read."""
    case = S.level1(fmt)
    other = dict(FOREIGN_STATEMENT)
    other[KELVIN + "ind"] = "not a carrier name"
    line = S.envelope(S.render(other), S.PLANE)
    return {"case": case, "receipt": S.assemble(case) + S.compact(line) + b"\n"}


def h_lookalike(form: str):
    """A receipt that passes, and one more line holding a FAILED acceptance signed by the
    plane under member names in another letter case, snake_case, or a spelling that
    Unicode case folding or compatibility normalisation (NFKC) makes a carrier name
    (``form``)."""
    def build(fmt):
        case = S.level1(fmt)
        receipt = S.assemble(case)
        hidden = _failed_acceptance(case)
        env = S.envelope(S.render(hidden), S.PLANE)
        foreign = S.envelope(S.render(FOREIGN_STATEMENT), S.PLANE)
        if form == "envelope-members":
            line = {"PayloadType": env["payloadType"], "Payload": env["payload"],
                    "Signatures": env["signatures"]}
        elif form == "long-s-signatures":
            line = {"payloadType": env["payloadType"], "payload": env["payload"],
                    LONG_S + "ignatures": env["signatures"]}
        elif form == "upper-snake-members":
            line = {"PAYLOAD_TYPE": env["payloadType"], "PAYLOAD": env["payload"],
                    "SIGNATURES": env["signatures"]}
        elif form == "double-underscore":
            line = {"payload__type": env["payloadType"], "payload": env["payload"],
                    "signatures": env["signatures"]}
        elif form == "full-width-member":
            line = {FULL_WIDTH_PAYLOAD_TYPE: env["payloadType"], "payload": env["payload"],
                    "signatures": env["signatures"]}
        elif form == "full-width-bundle-member":
            line = {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                    FULL_WIDTH_DSSE_ENVELOPE: env}
        elif form == "long-s-bundle-member":
            line = {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                    "d" + LONG_S + LONG_S + "eEnvelope": env}
        elif form == "bare-statement":
            line = _renamed(hidden, "PredicateType")
        elif form == "bundle-member":
            line = {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                    "DsseEnvelope": env}
        elif form == "hidden-bundle":
            line = dict(env, dsse_envelope=env)
        else:
            line = dict(foreign, _type=hidden["_type"], subject=hidden["subject"],
                        predicate_type=hidden["predicateType"], predicate=hidden["predicate"])
        return {"case": case, "receipt": receipt + S.compact(line) + b"\n"}
    return build


def _encoded(text: str, encoding: str, bom: bool) -> bytes:
    return (("\ufeff" if bom else "") + text).encode(encoding)


def _one_more(case: dict, line) -> dict:
    data = line if isinstance(line, bytes) else S.compact(line)
    return {"case": case, "receipt": S.assemble(case) + data + b"\n"}


def h_hidden_encoding(encoding: str, bom: bool, form: str = "envelope"):
    """A receipt that passes, and one more line holding a FAILED completion signed by the
    gate whose payload is in ``encoding``, with or without a byte order mark: in the exact
    in-toto envelope (``envelope``), in an envelope of payload type application/json
    (``other-payload-type``) or in an exact v0.3 bundle (``bundle``). A reader that detects
    UTF-16 and UTF-32, as Python's json.loads does on bytes, finds it."""
    def build(fmt):
        case = S.level1(fmt)
        text = S.render(_failed_completion(case)).decode("ascii")
        payload = _encoded(text, encoding, bom)
        payload_type = "application/json" if form == "other-payload-type" else S.PAYLOAD_TYPE
        line = S.envelope(payload, S.GATE, payload_type=payload_type)
        if form == "bundle":
            line = {"mediaType": BUNDLE_V03, "dsseEnvelope": line,
                    "verificationMaterial": material()}
        return _one_more(case, line)
    return build


def h_hidden_invalid_utf8(fmt):
    """One more line, the exact in-toto envelope whose payload, a FAILED completion signed by
    the gate, holds a byte that is not UTF-8 inside a string."""
    case = S.level1(fmt)
    payload = S.render(_failed_completion(case)).replace(b'"FAILED"', b'"FAIL\xffED"', 1)
    return _one_more(case, S.envelope(payload, S.GATE))


def _junk_base64(text: str) -> str:
    """``text`` with a character outside the base64 alphabet after every 40 characters,
    which Python's default base64 decoder drops."""
    return "*".join(text[i:i + 40] for i in range(0, len(text), 40))


def h_hidden_junk_base64(fmt):
    """One more line, an envelope of payload type application/json whose base64 payload, a
    FAILED completion signed by the gate, has non-alphabet characters inserted."""
    case = S.level1(fmt)
    line = S.envelope(S.render(_failed_completion(case)), S.GATE,
                      payload_type="application/json")
    line["payload"] = _junk_base64(line["payload"])
    return _one_more(case, line)


#: Member names holding a character outside printable ASCII, each written as an escape.
DOTLESS_I = "\u0131"
DOTTED_CAPITAL_I = "\u0130"
COMBINING_ACUTE = "\u0301"
ZERO_WIDTH_SPACE = "\u200b"
FULL_WIDTH_LOW_LINE = "\uff3f"


def h_non_ascii_name(form: str):
    """A receipt that passes, and one more line holding a FAILED completion signed by the
    gate (or a FAILED acceptance signed by the plane) under a member name with a character
    outside printable ASCII (``form``); ``deep`` puts such a name deep inside the passing
    acceptance's own predicate instead, signed by the plane."""
    def build(fmt):
        case = S.level1(fmt)
        if form == "deep":
            case["acceptance"]["predicate"]["note"] = {
                "inner": {"na" + ZERO_WIDTH_SPACE + "me": "a name with a zero-width space"}}
            return {"case": case, "receipt": S.assemble(case)}
        failed = _failed_completion(case)
        env = S.envelope(S.render(_failed_acceptance(case)), S.PLANE)
        if form == "dotless-i-statement":
            line = S.envelope(S.render(_renamed(failed, "pred" + DOTLESS_I + "cateType")),
                              S.GATE)
        elif form == "dotted-i-bundle":
            line = {"mediaType": BUNDLE_V03, "dsseEnvelope": S.envelope(
                S.render(_renamed(failed, "pred" + DOTTED_CAPITAL_I + "cateType")), S.GATE),
                "verificationMaterial": material()}
        elif form == "dotless-i-signatures":
            line = {"payloadType": env["payloadType"], "payload": env["payload"],
                    "s" + DOTLESS_I + "gnatures": env["signatures"]}
        elif form == "combining-mark":
            line = {"payload" + COMBINING_ACUTE + "Type": env["payloadType"],
                    "payload": env["payload"], "signatures": env["signatures"]}
        elif form == "zero-width":
            line = S.envelope(S.render(_renamed(
                failed, "predicate" + ZERO_WIDTH_SPACE + "Type")), S.GATE)
        elif form == "full-width-low-line":
            line = {"mediaType": BUNDLE_V03, "dsse" + FULL_WIDTH_LOW_LINE + "Envelope": env}
        else:
            raise SystemExit(f"unknown form {form}")
        return _one_more(case, line)
    return build


def h_extra_statement(statement: dict, extra: dict | None = None,
                      signature_extra: dict | None = None):
    """A receipt that passes, and one more line: ``statement`` in the exact envelope signed
    by the plane, with ``extra`` members beside the envelope's and ``signature_extra``
    beside its signature entry's."""
    def build(fmt):
        case = S.level1(fmt)
        line = S.envelope(S.render(statement), S.PLANE)
        line.update(extra or {})
        line["signatures"][0].update(signature_extra or {})
        return _one_more(case, line)
    return build


def h_extra_failed_acceptance(extra: dict | None = None, signature_extra: dict | None = None,
                              statement_extra: dict | None = None):
    """A receipt that passes, and one more line: a FAILED acceptance signed by the plane in
    the exact envelope, with ``extra`` members beside the envelope's, ``signature_extra``
    beside its signature entry's and ``statement_extra`` beside the statement's four. A
    reader that allowed the extra members would count a second acceptance."""
    def build(fmt):
        case = S.level1(fmt)
        statement = dict(_failed_acceptance(case), **(statement_extra or {}))
        line = S.envelope(S.render(statement), S.PLANE)
        line.update(extra or {})
        line["signatures"][0].update(signature_extra or {})
        return _one_more(case, line)
    return build


def h_bundle_payload(payload_of):
    """A receipt that passes, and one more line: an exact v0.3 bundle whose envelope, signed
    by the gate, carries the payload ``payload_of(case)`` gives."""
    def build(fmt):
        case = S.level1(fmt)
        return _one_more(case, {"mediaType": BUNDLE_V03,
                                "dsseEnvelope": S.envelope(payload_of(case), S.GATE),
                                "verificationMaterial": material()})
    return build


def h_other_payload_type(fmt):
    """One more line: an envelope of payload type application/json whose payload is a JSON
    object that is no statement, signed by the plane."""
    case = S.level1(fmt)
    return _one_more(case, S.envelope(S.render({"note": "an attestation of another kind"}),
                                      S.PLANE, payload_type="application/json"))


def h_without_line(number: int):
    """A receipt that passes, without its line ``number``."""
    def build(fmt):
        case = S.level1(fmt)
        lines = S.assemble(case).split(b"\n")[:-1]
        del lines[number - 1]
        return {"case": case, "receipt": b"".join(line + b"\n" for line in lines)}
    return build


def h_receipt(data: bytes):
    """The receipt is exactly ``data``."""
    def build(fmt):
        return {"case": S.level1(fmt), "receipt": data}
    return build


def h_completion_member(name: str):
    """The passing receipt, its completion signed by the gate with one more top-level
    statement member ``name`` holding the predicate type again."""
    def build(fmt):
        case = S.level1(fmt)
        case["completion"][name] = case["completion"]["predicateType"]
        return {"case": case, "receipt": S.assemble(case)}
    return build


def h_junk_base64_alone(fmt):
    """The receipt is one line: the completion in the in-toto envelope, signed by the gate,
    its base64 payload with non-alphabet characters inserted."""
    case = S.level1(fmt)
    line = S.envelope(S.render(case["completion"]), S.GATE)
    line["payload"] = _junk_base64(line["payload"])
    return {"case": case, "receipt": S.compact(line) + b"\n"}


def h_acceptance_payload(insert: bytes):
    """The passing receipt, its acceptance's payload with ``insert`` written at the head of
    its predicate object, signed by the plane: the line is an exact envelope, and only the
    payload is at fault."""
    def build(fmt):
        case = S.level1(fmt)
        lines = S.assemble(case).split(b"\n")[:-1]
        payload = base64.b64decode(json.loads(lines[-1])["payload"])
        head = b'"predicate": {'
        if payload.count(head) != 1:
            raise SystemExit("the acceptance payload has no single predicate object")
        payload = payload.replace(head, head + insert, 1)
        lines[-1] = S.compact(S.envelope(payload, S.PLANE))
        return {"case": case, "receipt": b"".join(line + b"\n" for line in lines)}
    return build


def _nested_in_predicate(depth: int) -> bytes:
    """A predicate member whose value makes the acceptance payload ``depth`` arrays and
    objects deep: the statement and its predicate are two of them."""
    arrays = depth - 2
    return b'"nested": ' + b"[" * arrays + b"]" * arrays + b", "


def h_revocations_non_ascii(fmt):
    """The plane's revocation list, signed by the plane, with one more predicate member whose
    name holds a character outside ASCII."""
    case = S.level1(fmt)
    data = S.revocation_list()
    statement = json.loads(base64.b64decode(json.loads(data)["payload"]))
    statement["predicate"]["n" + "\u00f6" + "te"] = "a name outside ASCII"
    signed = S.compact(S.envelope(S.render(statement), S.PLANE)) + b"\n"
    return {"case": case, "files": {"revocations": signed},
            "args": {"--revocations": "revocations"}}


def h_hostile_display(fmt):
    case = S.level1(fmt)
    case["completion"]["predicate"]["assurance"]["level"] = HOSTILE_LEVEL
    return {"case": case, "display": True}


def h_completion_failed_own_code(fmt):
    """The completion failed and the plane's FAILED acceptance names another code only, so
    COMPLETION_FAILED in the verdict can only be the verifier's own."""
    case = v_completion_failed(fmt)["case"]
    acceptance_failed(case, "TIME_INVALID")
    return {"case": case}


def h_plane_codes_filtered(fmt):
    """The plane's FAILED acceptance lists a verdict word among its codes."""
    case = S.level1(fmt)
    acceptance_failed(case, "ACCEPTED", "TIME_INVALID")
    return {"case": case}


def h_current_listed_first(fmt):
    case = S.level1(fmt)
    tighter = level1_contract(forbiddenPaths=[".github/workflows/**", "ci/**", "docs/**"])
    case["contracts"] = case["contracts"] + [tighter]
    return {"case": case}


#: Characters a type value may not hold, each written as an escape in the vectors (RF-12).
UNIT_SEPARATOR = "\x1f"
FILE_SEPARATOR = "\x1c"
RECORD_SEPARATOR = "\x1e"
ST_LIGATURE = "\ufb06"
FI_LIGATURE = "\ufb01"
FULL_WIDTH_H = "\uff48"


def _spelled(statement: dict, spell) -> dict:
    """``statement`` with its predicate type value ``spell(value)``, in the same place."""
    return {key: (spell(value) if key == "predicateType" else value)
            for key, value in statement.items()}


def h_hidden_type(kind: str, spell, payload_type=None):
    """A receipt that passes, and one more line holding a FAILED completion signed by the
    gate (``kind`` ``completion``) or a FAILED acceptance signed by the plane
    (``acceptance``) whose predicate type value is ``spell(value)``: not exactly one of the
    known types, so the line is refused and nothing in it is counted (RF-12). With
    ``payload_type`` the predicate type is kept and the envelope's payload type is
    ``payload_type(value)`` instead."""
    def build(fmt):
        case = S.level1(fmt)
        if kind == "acceptance":
            statement, signer = _failed_acceptance(case), S.PLANE
        else:
            statement, signer = _failed_completion(case), S.GATE
        if payload_type is not None:
            line = S.envelope(S.render(statement), signer,
                              payload_type=payload_type(S.PAYLOAD_TYPE))
        else:
            line = S.envelope(S.render(_spelled(statement, spell)), signer)
        return _one_more(case, line)
    return build


def h_acceptance_note(value: str):
    """The passing receipt, its acceptance signed by the plane with one more predicate
    member ``note`` holding ``value``: unknown fields in a predicate are ignored."""
    def build(fmt):
        case = S.level1(fmt)
        case["acceptance"]["predicate"]["note"] = value
        return {"case": case, "receipt": S.assemble(case)}
    return build


def h_revocation_line(spell=None):
    """A receipt that passes, and one more line: the vectors' revocation list line, signed
    by the plane, as it is or with its predicate type value ``spell(value)``. A revocation
    list is not a line of a receipt (RF-12)."""
    def build(fmt):
        case = S.level1(fmt)
        line = S.revocation_list().rstrip(b"\n")
        if spell is not None:
            statement = json.loads(base64.b64decode(json.loads(line)["payload"]))
            line = S.compact(S.envelope(S.render(_spelled(statement, spell)), S.PLANE))
        return _one_more(case, line)
    return build


def h_bundle_acceptance(fmt):
    """The passing receipt with its acceptance line carried in an exact v0.3 bundle: a
    bundle carries only a completion bound by oidc-certificate (RF-10)."""
    case = S.level1(fmt)
    lines = S.assemble(case).split(b"\n")[:-1]
    lines[-1] = S.compact({"mediaType": BUNDLE_V03, "dsseEnvelope": json.loads(lines[-1]),
                           "verificationMaterial": material()})
    return {"case": case, "receipt": b"".join(line + b"\n" for line in lines)}


def h_control_name(where: str, name: str):
    """A member ``name`` holding a control character or DEL, written as a JSON escape: deep
    inside the passing completion's predicate, signed by the gate (``completion``), or deep
    inside the predicate of one more line holding a FAILED completion (``hidden``)."""
    def build(fmt):
        case = S.level1(fmt)
        if where == "completion":
            case["completion"]["predicate"]["note"] = {"inner": {name: "FAILED"}}
            return {"case": case, "receipt": S.assemble(case)}
        failed = _failed_completion(case)
        failed["predicate"]["note"] = {"inner": {name: "FAILED"}}
        return _one_more(case, S.envelope(S.render(failed), S.GATE))
    return build


def h_hidden_payload_bytes(old: bytes, new: bytes):
    """One more line, the exact in-toto envelope whose payload, a FAILED completion signed
    by the gate, has ``old`` replaced by ``new`` inside a string (bytes that are not
    UTF-8)."""
    def build(fmt):
        case = S.level1(fmt)
        payload = S.render(_failed_completion(case)).replace(old, new, 1)
        return _one_more(case, S.envelope(payload, S.GATE))
    return build


def h_hidden_unicode_space_base64(space: str):
    """One more line, the exact in-toto envelope whose base64 payload, a FAILED completion
    signed by the gate, has the white space character ``space`` (outside ASCII) after every
    40 characters: not base64 under RF-2, so nothing in it is read."""
    def build(fmt):
        case = S.level1(fmt)
        line = S.envelope(S.render(_failed_completion(case)), S.GATE)
        text = line["payload"]
        line["payload"] = space.join(text[i:i + 40] for i in range(0, len(text), 40))
        return _one_more(case, line)
    return build


def h_verification_material_name(fmt):
    """Public-good: one more line, an exact v0.3 bundle holding the receipt's own completion
    (bound by oidc-certificate) with its result FAILED, whose verificationMaterial has a
    member name outside ASCII (written as an escape). Refused at stage 1; read, it would be
    a second completion."""
    case = S.passing("public-good", fmt)
    return _one_more(case, {"mediaType": BUNDLE_V03,
                            "dsseEnvelope": S.envelope(S.render(_failed_completion(case)),
                                                       S.GATE),
                            "verificationMaterial": {"n" + "\u00f6" + "te": 1}})


#: What a binding type that is not a string gives: no role signs the completion, the
#: schema refuses it, and nothing else may be judged on it. Never an internal error.
def h_bundle_too_deep(fmt):
    """Public-good: one more line, an exact v0.3 bundle holding the receipt's own completion
    with its result FAILED, whose verificationMaterial nests one level past the limit (the
    line itself is then DEPTH_LIMIT + 1 deep). Refused at stage 1; read, it would be a
    second completion."""
    case = S.passing("public-good", fmt)
    line = S.compact({"mediaType": BUNDLE_V03, "dsseEnvelope": S.envelope(
        S.render(_failed_completion(case)), S.GATE), "verificationMaterial": 0})
    deep = b"[" * DEPTH_LIMIT + b"]" * DEPTH_LIMIT
    if line.count(b'"verificationMaterial":0}') != 1:
        raise SystemExit("the bundle does not end with its verificationMaterial")
    return _one_more(case, line.replace(b'"verificationMaterial":0}',
                                        b'"verificationMaterial":' + deep + b"}"))


def h_no_single_reading_subject_wrong(number: int, again: bool):
    """A receipt with no single reading (its line ``number`` left out, or with ``again``
    written twice) whose enrollment's subject is not the SHA-256 of its key: only R0 and
    R1 run, so R5 adds nothing (RF-11)."""
    def build(fmt):
        case = S.level1(fmt)
        case["enrollment"]["subject"][0]["digest"]["sha256"] = "0" * 64
        lines = S.assemble(case).split(b"\n")[:-1]
        if again:
            lines.append(lines[number - 1])
        else:
            del lines[number - 1]
        return {"case": case, "receipt": b"".join(line + b"\n" for line in lines)}
    return build


def h_hidden_first_members(insert: bytes):
    """One more line, the exact in-toto envelope whose payload, a FAILED completion signed
    by the gate, has ``insert`` written at the head of its first object."""
    def build(fmt):
        case = S.level1(fmt)
        payload = S.render(_failed_completion(case))
        return _one_more(case, S.envelope(b"{" + insert + payload[1:], S.GATE))
    return build


def h_bundle_own_completion(route: str, media_type: str = BUNDLE_V03):
    """The passing receipt of ``route`` and one more line: a v0.3 bundle with media type
    ``media_type`` whose envelope, signed by the gate, holds the receipt's own completion
    with its result FAILED. A bundle carries only a completion bound by oidc-certificate
    (RF-10), and its media type is one of the three type values RF-12 compares exactly."""
    def build(fmt):
        case = S.passing(route, fmt)
        return _one_more(case, {"mediaType": media_type, "dsseEnvelope": S.envelope(
            S.render(_failed_completion(case)), S.GATE), "verificationMaterial": material()})
    return build


def h_hidden_type_escaped_slash(fmt):
    """One more line, a FAILED completion signed by the gate whose predicate type is written
    with every slash as the JSON escape \\/: after JSON string decoding it is the exact
    type (RF-12), so the line is read and counted."""
    case = S.level1(fmt)
    payload = S.render(_failed_completion(case))
    plain = json.dumps(case["completion"]["predicateType"]).encode()
    if payload.count(plain) != 1:
        raise SystemExit("the completion's predicate type is not written once")
    payload = payload.replace(plain, plain.replace(b"/", b"\\/"), 1)
    return _one_more(case, S.envelope(payload, S.GATE))



BINDING_NOT_A_STRING = ["STATEMENT_INVALID"]

#: Each settles one point the documents now state: (what it shows, builder, verdict, codes).
SETTLED = {
    "base64-url-safe": ("DSSE base64: every envelope in padded URL-safe base64, which DSSE "
                        "v1.0.2 lets a verifier accept and ZTIP does not: every base64 value "
                        "has one form, the standard alphabet, so the lines are refused at "
                        "stage 2", s_base64("url-safe"),
                        "REFUSED", ["ENVELOPE_INVALID"], ["RF-2", "R1", "AR-12"]),
    "base64-unpadded": ("DSSE base64: every envelope in the standard alphabet without padding, "
                        "which RFC 4648 does not allow DSSE to omit: refused at stage 2, so no "
                        "signature is judged", s_base64("unpadded"),
                        "REFUSED", ["ENVELOPE_INVALID"], ["RF-2", "R1", "AR-12"]),
    "other-receipt-unsigned": ("bad input against REFUSED: another receipt whose acceptance "
                               "is not signed by the plane refuses, it is not bad input",
                               s_unsigned_other_receipt, "REFUSED", ["SIGNATURE_INVALID"],
                               ["R23"]),
    "failed-codes-sorted": ("a FAILED acceptance's codes are copied into the verdict, sorted",
                            s_failed_codes_sorted, "REFUSED", ["NONCE_REUSED", "TIME_INVALID"],
                            ["AR-4", "AR-5"]),
    "certificate-two-uris": ("public-good: the certificate's alternative name holds two URIs, "
                             "not exactly one: the certificate's identity is not in its form, "
                             "refused at stage 2 before any claim is read",
                             s_two_uris, "REFUSED", ["ENVELOPE_INVALID"],
                             ["VF-8", "R1", "AR-12"]),
    "revocations-future": ("the revocation list is dated a second past the verifier's clock "
                           "plus the five-minute skew", s_revocations_future, "REFUSED",
                           ["TIME_INVALID"], ["R3"]),
    "revocations-stale": ("the revocation list is more than 7 days old at the verifier's clock",
                          s_revocations_stale, "PARTIAL", [], ["R3", "AR-8"]),
    "binding-type-list": ("the completion's binding type is a list, not a string: a coded "
                          "refusal, never an internal error", s_binding_type(
                              ["plane-enrollment"]), "REFUSED", BINDING_NOT_A_STRING,
                          ["AR-1", "R0", "AR-12"]),
    "binding-type-object": ("the completion's binding type is an object, not a string: a "
                            "coded refusal, never an internal error", s_binding_type(
                                {"type": "plane-enrollment"}), "REFUSED", BINDING_NOT_A_STRING,
                            ["AR-1", "R0", "AR-12"]),
    "other-receipt-future": ("another receipt's FAILED acceptance is dated a second past the "
                             "verifier's clock plus the five-minute skew: refused, and it "
                             "cannot decide the tree", s_other_receipt_future, "REFUSED",
                             ["TIME_INVALID"], ["R23"]),
    "no-tree": ("no tree is given: the subject is not compared, nothing refused, so the verdict "
                "is not accepted: not checked", s_args(S.level1, {"--tree": None}),
                "INCOMPLETE", [], ["AR-6", "R6"]),
    "partial-asked": ("no tree is given and an offline partial verdict is asked for: partial, "
                      "never accepted", s_args(S.level1, {"--tree": None, "--partial": True}),
                      "PARTIAL", [], ["AR-7"]),
    "no-revocations": ("no revocation list is given and nothing else is missing: partial "
                       "without being asked for", s_args(S.level1, {"--revocations": None}),
                       "PARTIAL", [], ["AR-8", "R3"]),
    "public-good-no-root": ("public-good without the Sigstore trusted root: the certificate is "
                            "not verified, so not accepted: not checked",
                            s_args(lambda fmt: S.level2("public-good", fmt),
                                   {"--sigstore-root": None}), "INCOMPLETE", [], ["AR-9"]),
    "public-good-no-root-partial": ("public-good without the trusted root, with a partial "
                                    "verdict asked for: still not checked, never partial",
                                    s_args(lambda fmt: S.level2("public-good", fmt),
                                           {"--sigstore-root": None, "--partial": True}),
                                    "INCOMPLETE", [], ["AR-9"]),
    "member-duplicate": ("a line whose object gives one member name twice, with the same "
                         "value: not one strict JSON object, refused at stage 1",
                         h_raw_member('"payloadType":"' + S.PAYLOAD_TYPE + '"'),
                         "REFUSED", ["ENVELOPE_INVALID"], ["RF-3", "AR-12"]),
    "member-case-folded": ("a line whose object gives two member names that are equal when "
                           "ASCII letter case is ignored: refused at stage 1",
                           h_raw_member('"PAYLOADTYPE":"' + S.PAYLOAD_TYPE + '"'),
                           "REFUSED", ["ENVELOPE_INVALID"], ["RF-4", "AR-12"]),
    "member-case-folded-kelvin": ("a line whose object gives the member names k and the "
                                  "Kelvin sign (written as a JSON escape): not a duplicate, "
                                  "since only ASCII letter case is ignored, but the Kelvin "
                                  "sign is not printable ASCII: refused at stage 1",
                                  h_raw_member('"k":1,"\\u212a":2'), "REFUSED",
                                  ["ENVELOPE_INVALID"], ["RF-4", "RF-9"]),
    "depth-at-limit": ("the acceptance's payload nested exactly 64 arrays and objects deep, "
                       "the limit: read", h_acceptance_payload(_nested_in_predicate(
                           DEPTH_LIMIT)), "ACCEPTED", [], ["RF-6"]),
    "depth-one-past": ("the acceptance's payload nested 65 arrays and objects deep, one past "
                       "the limit: not one strict JSON statement, refused at stage 1",
                       h_acceptance_payload(_nested_in_predicate(DEPTH_LIMIT + 1)), "REFUSED",
                       ["STATEMENT_INVALID"], ["RF-6", "AR-12"]),
    "second-signature": ("the acceptance line carries two signatures and only the second is "
                         "the plane's: every signature entry is tried", h_second_signature,
                         "ACCEPTED", [], ["R2", "RF-7"]),
    "hostile-display": ("the completion claims a level holding an escape sequence, a "
                        "carriage return and line feeds followed by a verdict word: refused, "
                        "and the text report shows it as visible escapes with the real "
                        "verdict alone on the last line", h_hostile_display, "REFUSED",
                        ["STATEMENT_INVALID"], ["VF-1"]),
    "current-contract-listed-first": ("two contract versions are given and the current one "
                                      "is listed first: which is current comes from the "
                                      "plane's signed acceptance, never from the order",
                                      h_current_listed_first, "ACCEPTED", [],
                                      ["AR-10", "CF-1"]),
    "first-signature": ("the acceptance line carries two signatures and only the first is "
                        "the plane's: a valid first signature is enough", h_first_signature,
                        "ACCEPTED", [], ["R2", "RF-7"]),
    "certificate-payload-other": ("public-good: the bundle's payload is URL-safe base64 that a "
                                  "lenient decoder reads as other bytes, and the certificate "
                                  "signs those: refused at stage 2 for its alphabet, before "
                                  "any library reads it, so no library reads a payload other "
                                  "than the one the rules read", h_payload_other, "REFUSED",
                                  ["ENVELOPE_INVALID"], ["RF-2", "R1", "AR-12"]),
    "line-escape-kept": ("the completion line writes a character of its keyid as a JSON "
                         "escape: every line digest is over the exact bytes, never over the "
                         "line written again", h_line_escape_kept, "ACCEPTED", [], ["RF-1"]),
    "partial-full-pass": ("every input is given and an offline partial verdict is asked for: "
                          "nothing is unchecked, so still accepted, never partial",
                          s_args(S.level1, {"--partial": True}), "ACCEPTED", [], ["AR-11"]),
    "level-1-no-repository-id": ("level 1 without the repository's numeric id: optional below "
                                 "level 2, the contract's id is not compared, accepted",
                                 s_limits(s_args(S.level1, {"--repository-id": None}),
                                          ["repository not checked by its numeric id"]),
                                 "ACCEPTED", [],
                                 ["R7"]),
    "level-1-wrong-repository-id": ("level 1 with a numeric repository id other than the "
                                    "contract's and the acceptance chain's: when the id is "
                                    "given it is compared at every level, refused (R7 the "
                                    "contract's, R22 the chain's)",
                                    s_args(S.level1, {"--repository-id": "100002"}),
                                    "REFUSED", ["ACCEPTANCE_MISMATCH", "REPOSITORY_MISMATCH"],
                                    ["R7", "R22"]),
    "level-2-no-repository-id": ("level 2 without the repository's numeric id: required at "
                                 "level 2, refused",
                                 s_args(lambda fmt: S.level2("public-good", fmt),
                                        {"--repository-id": None}), "REFUSED",
                                 ["REPOSITORY_MISMATCH"], ["R7"]),
    "number-not-finite": ("the acceptance's payload holding the number 1e400, which common "
                          "parsers read as infinity: not one strict JSON statement, refused "
                          "at stage 1", h_acceptance_payload(b'"n": 1e400, '), "REFUSED",
                          ["STATEMENT_INVALID"], ["RF-5", "AR-12"]),
    "member-case-folded-in-payload": ("the acceptance's payload gives two member names equal "
                                      "when ASCII letter case is ignored, note and Note: not "
                                      "one strict JSON statement, refused at stage 1",
                                      h_acceptance_payload(b'"note": 1, "Note": 2, '),
                                      "REFUSED", ["STATEMENT_INVALID"], ["RF-4", "AR-12"]),
    "lookalike-envelope-members": ("one more line, a FAILED acceptance in an envelope whose "
                                   "members are spelled PayloadType, Payload and Signatures: "
                                   "refused, nothing in it read",
                                   h_lookalike("envelope-members"), "REFUSED", LOOKALIKE_CODES,
                                   ["RF-9", "RF-10", "R1"]),
    "lookalike-bundle-member": ("one more line, a FAILED acceptance in a bundle whose envelope "
                                "member is spelled DsseEnvelope: refused, nothing in it read",
                                h_lookalike("bundle-member"), "REFUSED", LOOKALIKE_CODES,
                                ["RF-9", "RF-10", "R1"]),
    "lookalike-hidden-bundle": ("one more line, an envelope holding a FAILED acceptance "
                                "that also holds it again under dsse_envelope: refused, "
                                "nothing in it read",
                                h_lookalike("hidden-bundle"), "REFUSED", LOOKALIKE_CODES,
                                ["RF-9", "RF-10", "R1"]),
    "lookalike-hidden-predicate-type": ("one more line, an envelope of a predicate type ZTIP "
                                        "does not know whose members also make a FAILED acceptance "
                                        "under predicate_type: refused, nothing in it read",
                                        h_lookalike("hidden-predicate-type"), "REFUSED",
                                        LOOKALIKE_CODES, ["RF-9", "RF-10", "R1"]),
    "lookalike-statement-in-bundle": ("one more line, an exact v0.3 bundle whose envelope's "
                                      "statement is a FAILED completion spelling its "
                                      "predicate type predicate_type: refused, nothing in it read",
                                      h_lookalike_statement("bundle", "predicate_type"),
                                      "REFUSED", HIDDEN_COMPLETION_CODES, ["RF-9", "RF-10", "R1"]),
    "lookalike-statement-in-bundle-upper-case": ("one more line, an exact v0.3 bundle whose "
                                                 "envelope's statement is a FAILED completion "
                                                 "spelling its predicate type PREDICATETYPE: "
                                                 "refused, nothing in it read",
                                                 h_lookalike_statement("bundle",
                                                                       "PREDICATETYPE"),
                                                 "REFUSED", HIDDEN_COMPLETION_CODES,
                                                 ["RF-9", "RF-10", "R1"]),
    "lookalike-statement-other-payload-type": ("one more line, an envelope of payload type "
                                               "application/json whose statement is a FAILED "
                                               "completion spelling its predicate type "
                                               "PredicateType: refused, nothing in it read",
                                               h_lookalike_statement("other-payload-type",
                                                                     "PredicateType"),
                                               "REFUSED", HIDDEN_COMPLETION_CODES,
                                               ["RF-9", "RF-10", "R1"]),
    "lookalike-statement-in-envelope": ("one more line, the exact in-toto envelope whose "
                                        "statement is a FAILED completion spelling its "
                                        "predicate type predicate_type: refused, nothing in it read",
                                        h_lookalike_statement("envelope", "predicate_type"),
                                        "REFUSED", HIDDEN_COMPLETION_CODES,
                                        ["RF-9", "RF-10", "R1"]),
    "lookalike-long-s-bundle-member": ("one more line, a FAILED acceptance in a bundle whose "
                                       "envelope member is spelled with two long s letters "
                                       "(written as JSON escapes), which Unicode case folding "
                                       "makes dsseEnvelope: refused, nothing in it read",
                                       h_lookalike("long-s-bundle-member"), "REFUSED",
                                       LOOKALIKE_CODES, ["RF-9", "RF-10", "R1"]),
    "lookalike-long-s-signatures": ("one more line, a FAILED acceptance in an envelope whose "
                                    "signatures member alone is spelled with a long s: "
                                    "refused, nothing in it read",
                                    h_lookalike("long-s-signatures"), "REFUSED",
                                    LOOKALIKE_CODES, ["RF-9", "RF-10", "R1"]),
    "lookalike-upper-snake-members": ("one more line, a FAILED acceptance in an envelope whose "
                                      "members are spelled PAYLOAD_TYPE, PAYLOAD and "
                                      "SIGNATURES: refused, nothing in it read",
                                      h_lookalike("upper-snake-members"), "REFUSED",
                                      LOOKALIKE_CODES, ["RF-9", "RF-10", "R1"]),
    "lookalike-double-underscore": ("one more line, a FAILED acceptance in an envelope whose "
                                    "payload type member is spelled payload__type: refused, "
                                    "nothing in it read", h_lookalike("double-underscore"),
                                    "REFUSED", LOOKALIKE_CODES, ["RF-9", "RF-10", "R1"]),
    "lookalike-full-width-member": ("one more line, a FAILED acceptance in an envelope whose "
                                    "payload type member is spelled in full-width letters "
                                    "(written as JSON escapes), which compatibility "
                                    "normalisation makes payloadType: refused, nothing in it read",
                                    h_lookalike("full-width-member"), "REFUSED",
                                    LOOKALIKE_CODES, ["RF-9", "RF-10", "R1"]),
    "lookalike-full-width-bundle-member": ("one more line, a FAILED acceptance in a bundle whose "
                                           "envelope member is spelled in full-width letters "
                                           "(written as JSON escapes): only compatibility "
                                           "normalisation makes it dsseEnvelope; refused, nothing in "
                                           "it read", h_lookalike("full-width-bundle-member"),
                                           "REFUSED", LOOKALIKE_CODES, ["RF-9", "RF-10", "R1"]),
    "lookalike-bare-statement": ("one more line, a bare FAILED acceptance spelling its "
                                 "predicate type PredicateType: refused, nothing in it read",
                                 h_lookalike("bare-statement"), "REFUSED", LOOKALIKE_CODES,
                                 ["RF-9", "RF-10", "R1"]),
    "lookalike-kelvin-sign": ("one more line, an unknown statement in the exact envelope with "
                              "a member spelled with the Kelvin sign (written as a JSON "
                              "escape): a member name outside printable ASCII, refused",
                              h_lookalike_kelvin, "REFUSED", LOOKALIKE_CODES, ["RF-9", "R1"]),
    "two-completions": ("the completion line written twice: two completions, so the receipt "
                        "has no single reading, and no rule but R0 and R1 is run",
                        h_line_again(2), "REFUSED", ["STATEMENT_INVALID"], ["RF-11", "R0"]),
    "two-completions-subject-wrong": ("the completion line written twice, and the "
                                      "enrollment's subject is not its key's digest: no "
                                      "single reading, so R5 is not run and adds nothing",
                                      h_no_single_reading_subject_wrong(2, True), "REFUSED",
                                      ["STATEMENT_INVALID"], ["RF-11", "R0"]),
    "no-completion-subject-wrong": ("no completion line, and the enrollment's subject is not "
                                    "its key's digest: no single reading, so R5 is not run "
                                    "and adds nothing",
                                    h_no_single_reading_subject_wrong(2, False), "REFUSED",
                                    NO_COMPLETION_CODES, ["RF-11", "R0"]),
    "depth-one-past-in-bundle": ("public-good: one more line, an exact v0.3 bundle holding "
                                 "the receipt's own completion with its result FAILED, "
                                 "nested one level past the limit in its "
                                 "verificationMaterial: refused at stage 1, nothing counted",
                                 h_bundle_too_deep, "REFUSED", ["ENVELOPE_INVALID"],
                                 ["RF-6", "R1", "AR-12"]),
    "two-enrollments": ("the enrollment line written twice: two enrollments, so the receipt "
                        "has no single reading, and no rule but R0 and R1 is run",
                        h_line_again(1), "REFUSED", ["STATEMENT_INVALID"], ["RF-11", "R0"]),
    "no-carrier-object": ("one more line, a strict JSON object with no carrier member: "
                          "refused, never ignored", h_extra_line('{"hello":1}'), "REFUSED",
                          ["ENVELOPE_INVALID"], ["RF-10", "R1"]),
    "no-carrier-empty-object": ("one more line, the empty JSON object: refused, never ignored",
                                h_extra_line("{}"), "REFUSED", ["ENVELOPE_INVALID"], ["RF-10", "R1"]),
    "no-carrier-hyphenated-names": ("one more line whose member names are hyphenated "
                                    "(dsse-envelope, predicate-type): no reader takes them "
                                    "for carrier members, so the line has no carrier and is "
                                    "refused, never ignored",
                                    h_extra_line('{"dsse-envelope":{"payload-type":"x"},'
                                                 '"predicate-type":"x"}'),
                                    "REFUSED", ["ENVELOPE_INVALID"], ["RF-10", "R1"]),
    "encoding-utf16le-bom": ("one more line, the exact in-toto envelope whose payload, a "
                             "FAILED completion signed by the gate, is UTF-16 little-endian "
                             "with a byte order mark: refused before it is read",
                             h_hidden_encoding("utf-16-le", True), "REFUSED",
                             HIDDEN_COMPLETION_CODES, ["RF-9", "R1"]),
    "encoding-utf16le": ("one more line, the same payload in UTF-16 little-endian without a "
                         "byte order mark: refused before it is read",
                         h_hidden_encoding("utf-16-le", False), "REFUSED",
                         HIDDEN_COMPLETION_CODES, ["RF-9", "R1"]),
    "encoding-utf16be-bom": ("one more line, the same payload in UTF-16 big-endian with a byte "
                             "order mark: refused before it is read",
                             h_hidden_encoding("utf-16-be", True), "REFUSED",
                             HIDDEN_COMPLETION_CODES, ["RF-9", "R1"]),
    "encoding-utf16be": ("one more line, the same payload in UTF-16 big-endian without a byte "
                         "order mark: refused before it is read",
                         h_hidden_encoding("utf-16-be", False), "REFUSED",
                         HIDDEN_COMPLETION_CODES, ["RF-9", "R1"]),
    "encoding-utf32le-bom": ("one more line, the same payload in UTF-32 little-endian with a "
                             "byte order mark: refused before it is read",
                             h_hidden_encoding("utf-32-le", True), "REFUSED",
                             HIDDEN_COMPLETION_CODES, ["RF-9", "R1"]),
    "encoding-utf32le": ("one more line, the same payload in UTF-32 little-endian without a "
                         "byte order mark: refused before it is read",
                         h_hidden_encoding("utf-32-le", False), "REFUSED",
                         HIDDEN_COMPLETION_CODES, ["RF-9", "R1"]),
    "encoding-utf32be-bom": ("one more line, the same payload in UTF-32 big-endian with a byte "
                             "order mark: refused before it is read",
                             h_hidden_encoding("utf-32-be", True), "REFUSED",
                             HIDDEN_COMPLETION_CODES, ["RF-9", "R1"]),
    "encoding-utf32be": ("one more line, the same payload in UTF-32 big-endian without a byte "
                         "order mark: refused before it is read",
                         h_hidden_encoding("utf-32-be", False), "REFUSED",
                         HIDDEN_COMPLETION_CODES, ["RF-9", "R1"]),
    "encoding-utf8-bom": ("one more line, the same payload in UTF-8 after a byte order mark: "
                          "refused before it is read", h_hidden_encoding("utf-8", True),
                          "REFUSED", HIDDEN_COMPLETION_CODES, ["RF-9", "R1"]),
    "encoding-invalid-utf8": ("one more line, the same payload holding a byte that is not "
                              "UTF-8: refused before it is read", h_hidden_invalid_utf8,
                              "REFUSED", HIDDEN_COMPLETION_CODES, ["RF-9", "R1"]),
    "encoding-utf16-other-payload-type": ("one more line, an envelope of payload type "
                                          "application/json whose payload is the FAILED "
                                          "completion in UTF-16 with a byte order mark: "
                                          "refused, nothing in it read",
                                          h_hidden_encoding("utf-16-le", True,
                                                            "other-payload-type"),
                                          "REFUSED", HIDDEN_COMPLETION_CODES,
                                          ["RF-9", "RF-10", "R1"]),
    "encoding-utf16-bundle": ("one more line, an exact v0.3 bundle whose envelope's payload is "
                              "the FAILED completion in UTF-16 without a byte order mark: "
                              "refused before it is read",
                              h_hidden_encoding("utf-16-le", False, "bundle"), "REFUSED",
                              HIDDEN_COMPLETION_CODES, ["RF-9", "R1"]),
    "encoding-utf32-bundle": ("one more line, an exact v0.3 bundle whose envelope's payload is "
                              "the FAILED completion in UTF-32 with a byte order mark: "
                              "refused before it is read",
                              h_hidden_encoding("utf-32-le", True, "bundle"), "REFUSED",
                              HIDDEN_COMPLETION_CODES, ["RF-9", "R1"]),
    "carrier-junk-base64-other-payload-type": ("one more line, an envelope of payload type "
                                               "application/json whose base64 payload, the "
                                               "FAILED completion, has a non-alphabet "
                                               "character after every 40: refused, nothing "
                                               "in it read", h_hidden_junk_base64, "REFUSED",
                                               HIDDEN_COMPLETION_CODES, ["RF-10", "R1"]),
    "non-ascii-name-dotless-i": ("one more line, the exact in-toto envelope whose statement, a "
                                 "FAILED completion, spells its predicate type with the Turkic "
                                 "dotless i (written as a JSON escape): refused",
                                 h_non_ascii_name("dotless-i-statement"), "REFUSED",
                                 HIDDEN_COMPLETION_CODES, ["RF-9", "R1"]),
    "non-ascii-name-dotted-i-bundle": ("one more line, an exact v0.3 bundle whose statement, a "
                                       "FAILED completion, spells its predicate type with the "
                                       "Turkic dotted capital I (written as a JSON escape): "
                                       "refused", h_non_ascii_name("dotted-i-bundle"),
                                       "REFUSED", HIDDEN_COMPLETION_CODES, ["RF-9", "R1"]),
    "non-ascii-name-dotless-i-signatures": ("one more line, a FAILED acceptance in an envelope "
                                            "whose signatures member is spelled with the "
                                            "Turkic dotless i: refused",
                                            h_non_ascii_name("dotless-i-signatures"),
                                            "REFUSED", LOOKALIKE_CODES, ["RF-9", "R1"]),
    "non-ascii-name-combining-mark": ("one more line, a FAILED acceptance in an envelope whose "
                                      "payload type member holds a combining acute accent: "
                                      "refused", h_non_ascii_name("combining-mark"),
                                      "REFUSED", LOOKALIKE_CODES, ["RF-9", "R1"]),
    "non-ascii-name-zero-width": ("one more line, the exact in-toto envelope whose statement, a "
                                  "FAILED completion, spells its predicate type with a "
                                  "zero-width space inside: refused",
                                  h_non_ascii_name("zero-width"), "REFUSED",
                                  HIDDEN_COMPLETION_CODES, ["RF-9", "R1"]),
    "non-ascii-name-deep": ("the passing acceptance with one more member three objects deep "
                            "whose name holds a zero-width space, signed by the plane: every "
                            "member name at every depth is printable ASCII, refused",
                            h_non_ascii_name("deep"), "REFUSED",
                            ["ENVELOPE_INVALID"], ["RF-9", "R1", "AR-12"]),
    "lookalike-full-width-low-line": ("one more line, a FAILED acceptance in a bundle whose "
                                      "envelope member is spelled with a full-width low line "
                                      "(written as a JSON escape): refused",
                                      h_non_ascii_name("full-width-low-line"), "REFUSED",
                                      LOOKALIKE_CODES, ["RF-9", "R1"]),
    "non-ascii-value-read": ("the passing acceptance, signed by the plane, with one more "
                             "predicate member whose value, not its name, holds characters "
                             "outside ASCII (written as JSON escapes): read, accepted",
                             h_acceptance_note("caf\u00e9 \u0131"), "ACCEPTED", [], ["RF-9"]),
    "unknown-line-refused": ("one more line, a statement of a type ZTIP does not know in "
                             "the exact envelope, signed by the plane: a receipt holds only "
                             "the line kinds the documents list, refused",
                             h_extra_statement(FOREIGN_STATEMENT), "REFUSED",
                             LOOKALIKE_CODES, ["RF-12", "R1"]),
    "carrier-half-envelope-payload": ("one more line holding only a payload member: not the "
                                      "exact envelope, refused",
                                      h_extra_line('{"payload":"AA=="}'), "REFUSED",
                                      ["ENVELOPE_INVALID"], ["RF-10", "R1"]),
    "carrier-half-envelope-signatures": ("one more line holding only an empty signatures "
                                         "member: not the exact envelope, refused",
                                         h_extra_line('{"signatures":[]}'), "REFUSED",
                                         ["ENVELOPE_INVALID"], ["RF-10", "R1"]),
    "carrier-other-payload-type": ("one more line, an envelope of payload type "
                                   "application/json whose payload is no statement: refused, "
                                   "never ignored", h_other_payload_type, "REFUSED",
                                   ["ENVELOPE_INVALID"], ["RF-10", "R1"]),
    "carrier-bundle-empty-envelope": ("one more line holding only an empty dsseEnvelope "
                                      "object: not the exact bundle, refused",
                                      h_extra_line('{"dsseEnvelope":{}}'), "REFUSED",
                                      ["ENVELOPE_INVALID"], ["RF-10", "R1"]),
    "carrier-bundle-empty-statement": ("one more line, an exact v0.3 bundle whose envelope's "
                                       "payload is the empty JSON object: no statement, "
                                       "refused", h_bundle_payload(lambda case: b"{}"),
                                       "REFUSED", ["STATEMENT_INVALID"], ["RF-10", "R0"]),
    "carrier-bundle-hyphenated-predicate-type": ("one more line, an exact v0.3 bundle whose "
                                                 "statement, a FAILED completion, spells its "
                                                 "predicate type predicate-Type: a member "
                                                 "outside the statement's own, refused",
                                                 h_bundle_payload(lambda case: S.render(
                                                     _renamed(_failed_completion(case),
                                                              "predicate-Type"))),
                                                 "REFUSED", HIDDEN_COMPLETION_CODES,
                                                 ["RF-10", "R1"]),
    "carrier-extra-envelope-member": ("one more line, a FAILED acceptance in an envelope with "
                                      "one more member beside its own three: refused",
                                      h_extra_failed_acceptance({"note": 1}),
                                      "REFUSED", ["ENVELOPE_INVALID"], ["RF-10", "R1"]),
    "carrier-extra-signature-member": ("one more line, a FAILED acceptance in an envelope "
                                       "whose signature entry has a member beside keyid and "
                                       "sig: refused",
                                       h_extra_failed_acceptance(None, {"note": 1}),
                                       "REFUSED", ["ENVELOPE_INVALID"], ["RF-10", "R1"]),
    "carrier-extra-statement-member": ("one more line, the exact envelope whose FAILED "
                                       "acceptance has one more top-level member beside the "
                                       "four of an in-toto statement: refused",
                                       h_extra_failed_acceptance(None, None, {"note": 1}),
                                       "REFUSED", ["ENVELOPE_INVALID"], ["RF-10", "R1"]),
    "completion-snake-predicate-type": ("the completion, signed by the gate, also carries its "
                                        "predicate type under predicate_type: a member "
                                        "outside the statement's own, so the line is refused "
                                        "at stage 2 and the missing completion (stage 4) is "
                                        "not reported",
                                        h_completion_member("predicate_type"), "REFUSED",
                                        ["ENVELOPE_INVALID"], ["RF-10", "R1", "AR-12"]),
    "no-completion": ("the enrollment and the acceptance lines only: no completion, so the "
                      "receipt has no single reading", h_without_line(2), "REFUSED",
                      NO_COMPLETION_CODES, ["RF-11", "R0"]),
    "empty-file": ("an empty file: no line is refused, and there is no completion",
                   h_receipt(b""), "REFUSED", NO_COMPLETION_CODES, ["RF-11", "R0"]),
    "one-empty-line": ("a file of one empty line: the empty line is refused at stage 1, so "
                       "the missing completion (stage 4) is not reported", h_receipt(b"\n"),
                       "REFUSED", ["ENVELOPE_INVALID"], ["RF-11", "R1", "AR-12"]),
    "payload-type-only": ("a file of one line holding only the in-toto payload type: refused "
                          "at stage 2, so the missing completion is not reported",
                          h_receipt(b'{"payloadType":"application/vnd.in-toto+json"}\n'),
                          "REFUSED", ["ENVELOPE_INVALID"], ["RF-10", "RF-11", "R1"]),
    "junk-base64-alone": ("a file of one line, the completion in the in-toto envelope with a "
                          "non-alphabet character in its base64: refused at stage 2, nothing "
                          "in it read, and the missing completion is not reported",
                          h_junk_base64_alone, "REFUSED",
                          ["ENVELOPE_INVALID"], ["RF-2", "RF-11", "R1"]),
    "predicate-type-unit-separator": ("one more line, the exact in-toto envelope whose "
                                      "statement, a FAILED completion, has its predicate type "
                                      "followed by the unit separator U+001F (written as an "
                                      "escape): refused, nothing in it counted",
                                      h_hidden_type("completion",
                                                    lambda v: v + UNIT_SEPARATOR),
                                      "REFUSED", HIDDEN_COMPLETION_CODES, ["RF-12", "R1"]),
    "predicate-type-file-separator": ("one more line, a FAILED completion whose predicate "
                                      "type is followed by the file separator U+001C: "
                                      "refused, nothing in it counted",
                                      h_hidden_type("completion",
                                                    lambda v: v + FILE_SEPARATOR),
                                      "REFUSED", HIDDEN_COMPLETION_CODES, ["RF-12", "R1"]),
    "predicate-type-record-separator": ("one more line, a FAILED acceptance whose predicate "
                                        "type is followed by the record separator U+001E: "
                                        "refused, nothing in it counted",
                                        h_hidden_type("acceptance",
                                                      lambda v: v + RECORD_SEPARATOR),
                                        "REFUSED", LOOKALIKE_CODES, ["RF-12", "R1"]),
    "predicate-type-st-ligature": ("one more line, a FAILED completion whose predicate type "
                                   "spells zerotrust with the st ligature U+FB06: refused, "
                                   "nothing in it counted",
                                   h_hidden_type("completion", lambda v: v.replace(
                                       "zerotrust", "zerotru" + ST_LIGATURE, 1)),
                                   "REFUSED", HIDDEN_COMPLETION_CODES, ["RF-12", "R1"]),
    "predicate-type-fi-ligature": ("one more line, a FAILED acceptance whose predicate type "
                                   "spells verification with the fi ligature U+FB01: "
                                   "refused, nothing in it counted",
                                   h_hidden_type("acceptance", lambda v: v.replace(
                                       "verification", "veri" + FI_LIGATURE + "cation", 1)),
                                   "REFUSED", LOOKALIKE_CODES, ["RF-12", "R1"]),
    "predicate-type-dotted-capital-i": ("one more line, a FAILED completion whose predicate "
                                        "type spells intelligence with the dotted capital I "
                                        "U+0130: refused, nothing in it counted",
                                        h_hidden_type("completion", lambda v: v.replace(
                                            "intelligence", DOTTED_CAPITAL_I + "ntelligence",
                                            1)),
                                        "REFUSED", HIDDEN_COMPLETION_CODES, ["RF-12", "R1"]),
    "predicate-type-dotless-i": ("one more line, a FAILED completion whose predicate type "
                                 "spells intelligence with the dotless i U+0131: refused, "
                                 "nothing in it counted",
                                 h_hidden_type("completion", lambda v: v.replace(
                                     "intelligence", DOTLESS_I + "ntelligence", 1)),
                                 "REFUSED", HIDDEN_COMPLETION_CODES, ["RF-12", "R1"]),
    "predicate-type-nul": ("one more line, a FAILED completion whose predicate type is "
                           "followed by an escaped NUL: refused, nothing in it counted",
                           h_hidden_type("completion", lambda v: v + "\x00"),
                           "REFUSED", HIDDEN_COMPLETION_CODES, ["RF-12", "R1"]),
    "predicate-type-full-width": ("one more line, a FAILED completion whose predicate type "
                                  "begins with a full-width h U+FF48: refused, nothing in it "
                                  "counted",
                                  h_hidden_type("completion",
                                                lambda v: FULL_WIDTH_H + v[1:]),
                                  "REFUSED", HIDDEN_COMPLETION_CODES, ["RF-12", "R1"]),
    "predicate-type-zero-width-space": ("one more line, a FAILED completion whose predicate "
                                        "type is followed by a zero-width space U+200B: "
                                        "refused, nothing in it counted",
                                        h_hidden_type("completion",
                                                      lambda v: v + ZERO_WIDTH_SPACE),
                                        "REFUSED", HIDDEN_COMPLETION_CODES, ["RF-12", "R1"]),
    "predicate-type-upper-case-hidden": ("one more line, a FAILED completion whose predicate "
                                         "type is the known one in upper-case ASCII: not "
                                         "exactly a known type, refused, nothing in it "
                                         "counted",
                                         h_hidden_type("completion", lambda v: v.upper()),
                                         "REFUSED", HIDDEN_COMPLETION_CODES, ["RF-12", "R1"]),
    "predicate-type-leading-space-hidden": ("one more line, a FAILED completion whose "
                                            "predicate type has a space before it: refused, "
                                            "nothing in it counted",
                                            h_hidden_type("completion", lambda v: " " + v),
                                            "REFUSED", HIDDEN_COMPLETION_CODES,
                                            ["RF-12", "R1"]),
    "payload-type-unit-separator": ("one more line, a FAILED completion in an envelope whose "
                                    "payload type is the in-toto type followed by the unit "
                                    "separator U+001F: refused, nothing in it read",
                                    h_hidden_type("completion", None,
                                                  lambda v: v + UNIT_SEPARATOR),
                                    "REFUSED", HIDDEN_COMPLETION_CODES,
                                    ["RF-10", "RF-12", "R1"]),
    "carrier-bundle-unknown-statement": ("one more line, an exact v0.3 bundle holding a "
                                         "statement of a type ZTIP does not know: refused",
                                         h_bundle_payload(lambda case: S.render(
                                             FOREIGN_STATEMENT)),
                                         "REFUSED", LOOKALIKE_CODES, ["RF-12", "R1"]),
    "carrier-bundle-acceptance": ("the passing receipt with its acceptance carried in an "
                                  "exact v0.3 bundle: a bundle carries only a completion "
                                  "bound by oidc-certificate, refused",
                                  h_bundle_acceptance, "REFUSED", ["ENVELOPE_INVALID"],
                                  ["RF-10", "R1"]),
    "non-ascii-name-control-nul": ("the passing completion, signed by the gate, with a member "
                                   "three objects deep in its predicate whose name ends in an "
                                   "escaped NUL: a control character, refused at stage 1, "
                                   "so the missing completion is not reported",
                                   h_control_name("completion", "result\x00"),
                                   "REFUSED", ["ENVELOPE_INVALID"], ["RF-9", "R1", "AR-12"]),
    "non-ascii-name-control-del": ("the same with DEL U+007F at the end of the name: outside "
                                   "printable ASCII, refused at stage 1",
                                   h_control_name("completion", "result\x7f"),
                                   "REFUSED", ["ENVELOPE_INVALID"], ["RF-9", "R1"]),
    "non-ascii-name-control-hidden": ("one more line, a FAILED completion with a member deep "
                                      "in its predicate whose name ends in a tab: refused, "
                                      "nothing in it counted",
                                      h_control_name("hidden", "result\t"), "REFUSED",
                                      HIDDEN_COMPLETION_CODES, ["RF-9", "R1"]),
    "revocation-line-in-receipt": ("one more line, the vectors' revocation list exactly as it "
                                   "is: a revocation list is not a line of a receipt, refused",
                                   h_revocation_line(), "REFUSED", LOOKALIKE_CODES,
                                   ["RF-12", "R1"]),
    "revocation-line-upper-case": ("one more line, a revocation list whose predicate type is "
                                   "in upper-case ASCII, signed by the plane: refused",
                                   h_revocation_line(lambda v: v.upper()), "REFUSED",
                                   LOOKALIKE_CODES, ["RF-12", "R1"]),
    "encoding-surrogate-in-payload": ("one more line, the exact in-toto envelope whose "
                                      "payload, a FAILED completion, holds a UTF-8-encoded "
                                      "surrogate (ED A0 80): not UTF-8, refused before it is "
                                      "read", h_hidden_payload_bytes(b'"FAILED"',
                                                                     b'"FAIL\xed\xa0\x80ED"'),
                                      "REFUSED", HIDDEN_COMPLETION_CODES, ["RF-9", "R1"]),
    "encoding-overlong-in-payload": ("one more line, the same payload holding the overlong "
                                     "form C0 AF: not UTF-8, refused before it is read",
                                     h_hidden_payload_bytes(b'"FAILED"', b'"FAIL\xc0\xafED"'),
                                     "REFUSED", HIDDEN_COMPLETION_CODES, ["RF-9", "R1"]),
    "junk-base64-unicode-space": ("one more line, the exact in-toto envelope whose base64 "
                                  "payload, a FAILED completion, has a no-break space U+00A0 "
                                  "after every 40 characters: only ASCII white space is "
                                  "removed, so it is not base64 and nothing in it is read",
                                  h_hidden_unicode_space_base64("\u00a0"), "REFUSED",
                                  HIDDEN_COMPLETION_CODES, ["RF-2", "R1"]),
    "junk-base64-line-separator": ("the same with the line separator U+2028: not base64, "
                                   "nothing in it read",
                                   h_hidden_unicode_space_base64("\u2028"), "REFUSED",
                                   HIDDEN_COMPLETION_CODES, ["RF-2", "R1"]),
    "non-ascii-name-verification-material": ("public-good: one more line, an exact v0.3 "
                                             "bundle holding the receipt's own completion "
                                             "with its result FAILED, whose "
                                             "verificationMaterial has a member name outside "
                                             "ASCII: refused, nothing in it counted",
                                             h_verification_material_name, "REFUSED",
                                             HIDDEN_COMPLETION_CODES, ["RF-9", "R1"]),
    "revocations-non-ascii-name": ("the plane's revocation list has a member name outside "
                                   "ASCII: the list cannot be used, refused",
                                   h_revocations_non_ascii, "REFUSED", ["KEY_REVOKED"],
                                   ["RF-9", "R3"]),
    "completion-failed-own-code": ("the completion failed and the plane's acceptance names "
                                   "another code only: R22 refuses at stage 6 (the "
                                   "acceptance must name COMPLETION_FAILED), so the verdict "
                                   "rules of stage 7 add nothing, COMPLETION_FAILED included",
                                   h_completion_failed_own_code, "REFUSED",
                                   ["ACCEPTANCE_MISMATCH"], ["AR-3", "AR-12"]),
    "identifier-schema-first": ("an input attestation's address holds characters outside the "
                                "identifier rule, which the acceptance's schema refuses too: "
                                "R4, R5 and R17 judge only statements that match their "
                                "schema, so stage 4 gives STATEMENT_INVALID alone",
                                v_identifier_invalid, "REFUSED", ["STATEMENT_INVALID"],
                                ["R0", "R17", "AR-12"]),
    "predicate-unknown-schema-first": ("the completion is an in-toto Statement v0.1, which its "
                                       "schema refuses: R4 judges only statements that match "
                                       "their schema, so stage 4 gives STATEMENT_INVALID alone",
                                       v_predicate_unknown_offline, "REFUSED",
                                       ["STATEMENT_INVALID"], ["R0", "R4", "AR-12"]),
    "check-source-schema-first": ("a check definition comes from the tree under test, a "
                                  "source the completion's schema does not allow: R0 refuses "
                                  "at stage 4, so R14 (stage 7) adds nothing",
                                  v_check_source_untrusted, "REFUSED", ["STATEMENT_INVALID"],
                                  ["R0", "AR-12"]),
    "plane-codes-filtered": ("the plane's FAILED acceptance lists a verdict word among its "
                             "codes: the acceptance fails its schema at stage 4, so "
                             "nothing of it is copied into the verdict",
                             h_plane_codes_filtered, "REFUSED",
                             ["STATEMENT_INVALID"], ["AR-4", "AR-12"]),
    "member-sharp-s-in-payload": ("one more line, a FAILED completion whose payload's "
                                  "first object gives the member names ss and the sharp s "
                                  "U+00DF (written as a JSON escape): not a duplicate, since "
                                  "only ASCII letter case is ignored, but the sharp s is not "
                                  "printable ASCII: refused at stage 1, nothing counted",
                                  h_hidden_first_members(b'"ss": 1, "\\u00df": 2, '),
                                  "REFUSED", HIDDEN_COMPLETION_CODES,
                                  ["RF-4", "RF-9", "AR-12"]),
    "member-kelvin-in-payload": ("one more line, a FAILED completion whose payload's first "
                                 "object gives the member names k and the Kelvin sign U+212A "
                                 "(written as a JSON escape): refused at stage 1 for the name "
                                 "outside ASCII, nothing counted",
                                 h_hidden_first_members(b'"k": 1, "\\u212a": 2, '),
                                 "REFUSED", HIDDEN_COMPLETION_CODES, ["RF-4", "RF-9", "AR-12"]),
    "carrier-bundle-enrollment-bound": ("level 1: one more line, an exact v0.3 bundle holding "
                                        "the receipt's own completion, bound by "
                                        "plane-enrollment, with its result FAILED: a bundle "
                                        "carries only a completion bound by oidc-certificate, "
                                        "so the line is refused at stage 3, nothing counted",
                                        h_bundle_own_completion("level-1"), "REFUSED",
                                        ["ENVELOPE_INVALID"], ["RF-10", "R1", "AR-12"]),
    "carrier-bundle-witness-bound": ("plane-witnessed: one more line, an exact v0.3 bundle "
                                     "holding the receipt's own completion, bound by "
                                     "plane-witnessed, with its result FAILED: refused at "
                                     "stage 3, nothing counted",
                                     h_bundle_own_completion("plane-witnessed"), "REFUSED",
                                     ["ENVELOPE_INVALID"], ["RF-10", "R1", "AR-12"]),
    "carrier-bundle-certificate-bound": ("public-good: one more line, an exact v0.3 bundle "
                                         "holding the receipt's own completion, bound by "
                                         "oidc-certificate, with its result FAILED: a "
                                         "carrier the bundle rule allows, so it is read and "
                                         "the receipt holds two completions",
                                         h_bundle_own_completion("public-good"), "REFUSED",
                                         ["STATEMENT_INVALID"], ["RF-10", "R0", "AR-12"]),
    "media-type-upper-case": ("public-good: the same bundle with its media type in upper "
                              "case: not exactly the v0.3 type, refused at stage 3, nothing "
                              "counted", h_bundle_own_completion("public-good",
                                                                 BUNDLE_V03.upper()),
                              "REFUSED", ["ENVELOPE_INVALID"], ["RF-12", "R1", "AR-12"]),
    "predicate-type-trailing-slash": ("one more line, a FAILED completion whose predicate "
                                      "type ends with one more slash: not exactly the known "
                                      "type, refused, nothing counted",
                                      h_hidden_type("completion", lambda v: v + "/"),
                                      "REFUSED", HIDDEN_COMPLETION_CODES, ["RF-12", "R1"]),
    "predicate-type-http": ("one more line, a FAILED completion whose predicate type is "
                            "spelled with http instead of https: refused, nothing counted",
                            h_hidden_type("completion",
                                          lambda v: "http" + v[len("https"):]),
                            "REFUSED", HIDDEN_COMPLETION_CODES, ["RF-12", "R1"]),
    "predicate-type-escaped-slash": ("one more line, a FAILED completion whose predicate type "
                                     "writes every slash as a JSON escape: the value after "
                                     "JSON string decoding is the exact type, so the line is "
                                     "read and the receipt holds two completions",
                                     h_hidden_type_escaped_slash, "REFUSED",
                                     ["STATEMENT_INVALID"], ["RF-12", "R0"]),
}

# -- the bundle's values, the stage order's boundaries, and the inputs ------------------------

def h_bundle(change, name: str = "", route: str = "public-good"):
    """The passing receipt of ``route`` whose completion bundle is changed by ``change`` (a
    function of the bundle object) after it is signed; every digest is taken after, so the
    receipt differs from the passing one in that one place."""
    def build(fmt):
        case = S.passing(route, fmt)

        def edit(line: bytes) -> bytes:
            doc = json.loads(line)
            before = json.dumps(doc)
            change(doc)
            if json.dumps(doc) == before:
                raise SystemExit(f"the bundle change {name} changes nothing")
            return S.compact(doc)
        return {"case": case, "receipt": S.assemble(case, edit={"completion": edit})}
    return build


def _entry(doc: dict) -> dict:
    return doc["verificationMaterial"]["tlogEntries"][0]


def _url_safe(text: str) -> str:
    return text.replace("+", "-").replace("/", "_")


def _middle(text: str, insert: str) -> str:
    return text[:len(text) // 2] + insert + text[len(text) // 2:]


def _set_at(path: tuple, how):
    """A change that sets the value at ``path`` to ``how(old)``."""
    def change(doc: dict) -> None:
        node = doc
        for step in path[:-1]:
            node = node[step]
        node[path[-1]] = how(node[path[-1]])
    return change


def _rename_at(path: tuple, new_name: str, wrap=None):
    """A change that renames the member at ``path``, its value wrapped by ``wrap``."""
    def change(doc: dict) -> None:
        node = doc
        for step in path[:-1]:
            node = node[step]
        items = [(new_name if k == path[-1] else k,
                  (wrap(v) if wrap else v) if k == path[-1] else v) for k, v in node.items()]
        node.clear()
        node.update(items)
    return change


def _drop_at(path: tuple):
    def change(doc: dict) -> None:
        node = doc
        for step in path[:-1]:
            node = node[step]
        del node[path[-1]]
    return change


VM = ("verificationMaterial",)
TLOG = VM + ("tlogEntries", 0)
CERT = VM + ("certificate", "rawBytes")
#: name: (what, bundle change, verdict, codes, identifiers).
BUNDLE_CASES = {
    "base64-sig-url-safe": ("the envelope's sig in URL-safe base64", _set_at(
        ("dsseEnvelope", "signatures", 0, "sig"), _url_safe)),
    "base64-raw-bytes-url-safe": ("the certificate's rawBytes in URL-safe base64",
                                  _set_at(CERT, _url_safe)),
    "base64-raw-bytes-line-break": ("the certificate's rawBytes with a line break inside",
                                    _set_at(CERT, lambda s: _middle(s, "\n"))),
    "base64-raw-bytes-space": ("the certificate's rawBytes with a space inside",
                               _set_at(CERT, lambda s: _middle(s, " "))),
    "base64-log-id-url-safe": ("the log entry's logId.keyId in URL-safe base64",
                               _set_at(TLOG + ("logId", "keyId"), _url_safe)),
    "base64-root-hash-unpadded": ("the inclusion proof's rootHash without its padding",
                                  _set_at(TLOG + ("inclusionProof", "rootHash"),
                                          lambda s: s.rstrip("="))),
    "base64-hash-space": ("an inclusion proof hash with a space inside",
                          _set_at(TLOG + ("inclusionProof", "hashes", 0),
                                  lambda s: _middle(s, " "))),
    "base64-body-line-break": ("the log entry's canonicalizedBody with a line break inside",
                               _set_at(TLOG + ("canonicalizedBody",),
                                       lambda s: _middle(s, "\n"))),
    "base64-hash-pad-bits": ("an inclusion proof hash with non-zero pad bits", _set_at(
        TLOG + ("inclusionProof", "hashes", 0), SWEEP.BASE64_FAULTS["pad-bits"])),
    "member-snake-case": ("the certificate's rawBytes named raw_bytes, as protobuf's JSON "
                          "readers also take it", _rename_at(CERT, "raw_bytes")),
    "member-certificate-chain": ("the certificate given as an x509CertificateChain",
                                 _rename_at(VM + ("certificate",), "x509CertificateChain",
                                            lambda v: {"certificates": [v]})),
    "member-unknown": ("one more member in the log entry", _set_at(
        TLOG[:-1], lambda entries: [dict(entries[0], extra="x")] + entries[1:])),
    "number-json-number": ("the log entry's logIndex written as a JSON number",
                           _set_at(TLOG + ("logIndex",), int)),
    "number-leading-zero": ("the log entry's integratedTime with a leading zero",
                            _set_at(TLOG + ("integratedTime",), lambda s: "0" + s)),
    "number-sign": ("the inclusion proof's treeSize with a plus sign",
                    _set_at(TLOG + ("inclusionProof", "treeSize"), lambda s: "+" + s)),
    "kind-version-empty": ("the log entry's kindVersion an empty object",
                           _set_at(TLOG + ("kindVersion",), lambda v: {})),
    "kind-version-kind-removed": ("the log entry's kindVersion without its kind",
                                  _drop_at(TLOG + ("kindVersion", "kind"))),
    "kind-version-version-null": ("the log entry's kindVersion version null",
                                  _set_at(TLOG + ("kindVersion", "version"), lambda v: None)),
    "kind-version-kind-upper-case": ("the log entry's kind in upper case, unlike its body's",
                                     _set_at(TLOG + ("kindVersion", "kind"), str.upper)),
    "kind-version-other-version": ("the log entry's version 0.0.2, its body's 0.0.1",
                                   _set_at(TLOG + ("kindVersion", "version"),
                                           lambda v: "0.0.2")),
    "keyid-other": ("a keyid SHA256:00 added to the envelope's signature entry",
                    _set_at(("dsseEnvelope", "signatures"),
                            lambda s: [dict(s[0], keyid="SHA256:00")] + s[1:])),
}
#: What each bundle case gives and proves, by the start of its name.
BUNDLE_EXPECT = {
    "base64-": ("REFUSED", ["ENVELOPE_INVALID"], ["RF-2", "R1", "AR-12"]),
    "member-": ("REFUSED", ["ENVELOPE_INVALID"], ["RF-13", "R1", "AR-12"]),
    "number-": ("REFUSED", ["ENVELOPE_INVALID"], ["RF-13", "R1", "AR-12"]),
    "kind-version-": ("REFUSED", ["ENVELOPE_INVALID"], ["RF-13", "R1", "AR-12"]),
    "keyid-": ("ACCEPTED", [], ["RF-7", "R2"]),
}


def _bundle_settled() -> dict:
    found = {}
    for name, (what, change) in BUNDLE_CASES.items():
        verdict, codes, proves = next(v for k, v in BUNDLE_EXPECT.items()
                                      if name.startswith(k))
        why = {"REFUSED": "refused", "ACCEPTED": "accepted"}[verdict]
        found[f"bundle-{name}"] = (f"public-good: {what}: {why}"
                                   + (" at stage 2, by the verifier's own check before any "
                                      "library reads the bundle" if "ENVELOPE_INVALID" in codes
                                      else ", the library being handed the bundle only after "
                                      "the verifier's own check" if codes else
                                      ": a keyid is never read"),
                                   h_bundle(change, name), verdict, codes, proves)
    return found


def _resigned_completion(change):
    """A completion-line edit: its payload changed by ``change`` and signed again by the
    gate, so only the payload is at fault."""
    def edit(line: bytes) -> bytes:
        envelope = json.loads(line)
        payload = base64.b64decode(envelope["payload"])
        new = change(payload)
        if new == payload:
            raise SystemExit("the payload change changes nothing")
        return S.compact(S.envelope(new, S.GATE))
    return edit


ARRAY = _resigned_completion(lambda p: b"[" + p + b"]")
DUPLICATE = _resigned_completion(lambda p: p.replace(b"{", b'{"_type": 1, ', 1))
OTHER_PLANE = "urn:uuid:00000000-0000-4000-8000-000000000000"


def _padded_line(statement: dict) -> bytes:
    """An envelope line of ``statement`` signed by the gate, its payload padded with spaces
    until its base64 needs padding."""
    payload = S.render(statement)
    while len(payload) % 3 == 0:
        payload += b" "
    return S.compact(S.envelope(payload, S.GATE, encoding="unpadded"))


def h_stage(extra=None, edit=None, drop_issuer: bool = False, signers=None, args=None,
            files=None, base=None):
    """A level-1 receipt with two faults: one more line ``extra`` (a function of the case
    giving its bytes), the completion line edited by ``edit``, the completion's issuer
    removed, the completion signed by ``signers``, and the inputs ``args``."""
    def build(fmt):
        built = base(fmt) if base else {"case": S.level1(fmt)}
        case = built["case"]
        if drop_issuer:
            del case["completion"]["predicate"]["issuer"]
        options = {}
        if edit:
            options["edit"] = {"completion": edit}
        if signers:
            options["signers"] = {"completion": signers}
        if extra:
            options["extra_lines"] = (extra(case),)
        built = dict(built, receipt=S.assemble(case, **options))
        if args:
            built["args"] = dict(built.get("args", {}), **args)
        if files:
            built["files"] = dict(built.get("files", {}), **files)
        return built
    return build


def _upper_type_line(case: dict) -> bytes:
    statement = _failed_completion(case)
    statement["predicateType"] = statement["predicateType"].upper()
    return S.compact(S.envelope(S.render(statement), S.GATE))


OTHER_REPOSITORY = {"--repository": "example-org/other-repo"}
#: name: (what it shows, builder, verdict, codes[, identifiers besides AR-12]). Each holds
#: two faults of neighbouring stages: a verifier that moves either check to the other stage
#: gives other codes.
STAGE_PAIRS = {
    "name-and-payload-json": (
        "one more line whose member name is outside ASCII (stage 1) and a completion "
        "payload that is not strict JSON (stage 1): both are reported",
        h_stage(extra=lambda c: b'{"\\u00e9": 1}', edit=DUPLICATE),
        "REFUSED", ["ENVELOPE_INVALID", "STATEMENT_INVALID"]),
    "object-and-payload-object": (
        "one more line that is not a JSON object (stage 2) and a completion payload that is "
        "not an object (stage 2): both are reported",
        h_stage(extra=lambda c: b"[]", edit=ARRAY),
        "REFUSED", ["ENVELOPE_INVALID", "STATEMENT_INVALID"]),
    "type-and-payload-object": (
        "one more line whose predicate type is in upper case (stage 3) and a completion "
        "payload that is not an object (stage 2): only stage 2 is reported",
        h_stage(extra=_upper_type_line, edit=ARRAY), "REFUSED", ["STATEMENT_INVALID"]),
    "material-name-and-payload-object": (
        "one more line, a bundle whose verificationMaterial has a member name outside ASCII "
        "(stage 1, before the member list of RF-13 at stage 2), and a completion payload "
        "that is not an object (stage 2): only stage 1 is reported",
        h_stage(extra=lambda c: S.compact({
            "mediaType": BUNDLE_V03,
            "dsseEnvelope": S.envelope(S.render(_failed_completion(c)), S.GATE),
            "verificationMaterial": {"n" + "\u00f6" + "te": 1}}), edit=ARRAY),
        "REFUSED", ["ENVELOPE_INVALID"], ["RF-9"]),
    "depth-and-payload-object": (
        "one more line of arrays nested one level past the limit (stage 1) and a completion "
        "payload that is not an object (stage 2): only stage 1 is reported",
        h_stage(extra=lambda c: b"[" * (DEPTH_LIMIT + 1) + b"]" * (DEPTH_LIMIT + 1),
                edit=ARRAY),
        "REFUSED", ["ENVELOPE_INVALID"], ["RF-6"]),
    "unpadded-and-payload-object": (
        "one more line whose payload is unpadded base64 (stage 2) and a completion payload "
        "that is not an object (stage 2): both are reported",
        h_stage(extra=lambda c: _padded_line(_failed_completion(c)), edit=ARRAY),
        "REFUSED", ["ENVELOPE_INVALID", "STATEMENT_INVALID"]),
    "empty-line-and-payload-object": (
        "an empty line (stage 1) and a completion payload that is not an object (stage 2): "
        "only stage 1 is reported", h_stage(extra=lambda c: b"", edit=ARRAY),
        "REFUSED", ["ENVELOPE_INVALID"]),
    "long-line-and-payload-object": (
        "a line over its byte cap (stage 1) and a completion payload that is not an object "
        "(stage 2): only stage 1 is reported",
        h_stage(extra=lambda c: b"x" * (MAX_LINE_BYTES + 1), edit=ARRAY),
        "REFUSED", ["RECEIPT_TOO_LARGE"]),
    "bundle-binding-and-schema": (
        "one more line, a bundle holding a completion bound by plane-enrollment (stage 3), "
        "and a completion without its issuer (stage 4): only stage 3 is reported",
        h_stage(extra=lambda c: S.compact({"mediaType": BUNDLE_V03, "dsseEnvelope":
                                           S.envelope(S.render(_failed_completion(c)),
                                                      S.GATE),
                                           "verificationMaterial": material()}),
                drop_issuer=True),
        "REFUSED", ["ENVELOPE_INVALID"]),
    "schema-and-revocation": (
        "a completion without its issuer (stage 4) and a revocation list of another plane "
        "(stage 5): only stage 4 is reported",
        h_stage(drop_issuer=True, args={"--revocations": "revocations"},
                files={"revocations": S.revocation_list(plane_id=OTHER_PLANE)}),
        "REFUSED", ["STATEMENT_INVALID"]),
    "signature-and-repository": (
        "a completion signed by a stranger (stage 5) and another judged repository (stage "
        "6): only stage 5 is reported",
        h_stage(signers=(S.STRANGER,), args=OTHER_REPOSITORY),
        "REFUSED", ["SIGNATURE_INVALID"]),
    "repository-and-tree": (
        "another judged repository (stage 6) and another judged tree (stage 7): only stage "
        "6 is reported", h_stage(base=v_subject_mismatch, args=OTHER_REPOSITORY),
        "REFUSED", ["REPOSITORY_MISMATCH"]),
    "repository-and-time": (
        "another judged repository (stage 6) and a completion finished after the plane's "
        "time (stage 7): only stage 6 is reported",
        h_stage(base=v_time_invalid, args=OTHER_REPOSITORY),
        "REFUSED", ["REPOSITORY_MISMATCH"]),
}


def _stage_settled() -> dict:
    return {f"stage-{name}": (entry[0], entry[1], entry[2], entry[3],
                              ["AR-12"] + list(entry[4] if len(entry) > 4 else ()))
            for name, entry in STAGE_PAIRS.items()}


SETTLED.update(_bundle_settled())
SETTLED.update(_stage_settled())
SETTLED.update({
    "media-type-suffix": ("public-good: the completion bundle's media type with one more "
                          "letter: a type value is compared exactly, never by its start, so "
                          "it is refused at stage 3", h_bundle(
                              _set_at(("mediaType",), lambda s: s + "x")),
                          "REFUSED", ["ENVELOPE_INVALID"], ["RF-12", "R1", "AR-12"]),
    "member-case-folded-z": ("the acceptance's payload gives the member names z and Z, equal "
                             "when ASCII letter case is ignored: not one strict JSON "
                             "statement, refused at stage 1",
                             h_acceptance_payload(b'"z": 1, "Z": 2, '), "REFUSED",
                             ["STATEMENT_INVALID"], ["RF-4", "AR-12"]),
    "negative-zero": ("the completion's enforcement gaps written -0, a zero with a minus "
                      "sign: not one strict JSON statement, refused at stage 1",
                      h_stage(edit=_resigned_completion(
                          lambda p: p.replace(b'"gaps": 0,', b'"gaps": -0,', 1))),
                      "REFUSED", ["STATEMENT_INVALID"], ["RF-5", "AR-12"]),
    "plane-id-upper-case": ("the plane id given in upper case: not the form the plane "
                            "writes, so bad input (exit 6), never compared",
                            h_stage(args={"--plane-id": S.PLANE_ID.upper()}),
                            "BAD_INPUT", [], ["CF-2", "CF-3"]),
})


# -- the licensee chooses the signing routes a contract accepts ------------

def route_contract(kind: str, routes) -> bytes:
    """The level-2 example contract of ``kind`` whose ``level2.allowedSigningRoutes`` is
    ``routes`` (``None``: the member is absent, so all three routes are accepted)."""
    doc = json.loads(S.contract_bytes(kind))
    if routes is None:
        doc["level2"].pop("allowedSigningRoutes", None)
    else:
        doc["level2"]["allowedSigningRoutes"] = list(routes)
    return (json.dumps(doc, indent=2) + "\n").encode()


def h_route(route: str, routes):
    """The passing ``route`` receipt under a contract that lists ``routes``."""
    def build(fmt):
        case = S.level2(route, fmt)
        case["contracts"] = []
        with_contract(case, route_contract(route, routes))
        return {"case": case}
    return build


ALL_ROUTES = ("plane-witnessed", "github", "public-good")
#: The github route's vectors whose verdict waits on the signed timestamp's signature: they are
#: normative and expect INCOMPLETE with no code, as the documents give for this route until
#: the timestamp-capable helper exists (verifier.md, what each route checks).
GITHUB = {"normative": True}
#: name: (description, builder, verdict, codes, identifiers[, options]).
ROUTE_CASES = {
    "route-default-plane-witnessed": (
        "a plane-witnessed receipt under a contract without allowedSigningRoutes: the default "
        "accepts plane-witnessed", h_route("plane-witnessed", None), "ACCEPTED", [], ["R30"]),
    "route-default-public-good": (
        "a public-good receipt under a contract without allowedSigningRoutes: the default "
        "accepts all three routes", h_route("public-good", None), "ACCEPTED", [], ["R30"]),
    "route-default-github": (
        "a github receipt under a contract without allowedSigningRoutes: the default accepts "
        "all three routes, and the signature is not checked: INCOMPLETE, as the documents fix "
        "it", h_route("github", None), "INCOMPLETE", [], ["R30", "AR-9"]),
    "route-all-plane-witnessed": (
        "a plane-witnessed receipt under a contract that lists all three routes",
        h_route("plane-witnessed", ALL_ROUTES), "ACCEPTED", [], ["R30"]),
    "route-all-public-good": (
        "a public-good receipt under a contract that lists all three routes",
        h_route("public-good", ALL_ROUTES), "ACCEPTED", [], ["R30"]),
    "route-all-github": (
        "a github receipt under a contract that lists all three routes: allowed, and the "
        "signature not checked", h_route("github", ALL_ROUTES), "INCOMPLETE",
        [], ["AR-9"], GITHUB),
    "route-only-github": (
        "a github receipt under a contract that lists github alone",
        h_route("github", ["github"]), "INCOMPLETE", [], ["AR-9"], GITHUB),
    "route-unlisted-plane-witnessed": (
        "a plane-witnessed receipt under a contract that lists public-good alone",
        h_route("plane-witnessed", ["public-good"]), "REFUSED", ["ROUTE_NOT_ALLOWED"],
        ["R30", "AR-12"]),
    "route-unlisted-public-good": (
        "a public-good receipt under a contract that lists github and plane-witnessed",
        h_route("public-good", ["github", "plane-witnessed"]), "REFUSED",
        ["ROUTE_NOT_ALLOWED"], ["R30", "AR-12"]),
    "route-unlisted-github": (
        "a github receipt under a contract that lists plane-witnessed and public-good",
        h_route("github", ["plane-witnessed", "public-good"]), "REFUSED",
        ["ROUTE_NOT_ALLOWED"], ["R30", "AR-12"], GITHUB),
}


# -- the strict bundle profile (RF-13 to RF-15, VF-4, VF-8) -------------------------------

def _resign_entry(doc: dict, body: bytes, extra_note_lines: tuple = (),
                  kind_version: dict | None = None, note_edit=None) -> None:
    """Replace the bundle's log entry by one around ``body``, signed again by the test log
    key (a new signed entry timestamp, root and checkpoint over the same sibling);
    ``note_edit`` changes the checkpoint's parts before the log key signs it."""
    entry = _entry(doc)
    mock = MockInstance("public-good")
    for serial in (S._SERIALS["public-good"], S._SERIALS["public-good"] + 1):
        new = mock.entry_for_body(body, int(entry["integratedTime"]), serial, extra_note_lines,
                                  note_edit=note_edit)
        if new["inclusionProof"]["hashes"] == entry["inclusionProof"]["hashes"]:
            new["kindVersion"] = kind_version or entry["kindVersion"]
            doc["verificationMaterial"]["tlogEntries"][0] = new
            return
    raise SystemExit("no serial gives this log entry's sibling")


def _body(doc: dict) -> bytes:
    return base64.b64decode(_entry(doc)["canonicalizedBody"])


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def body_change(change, kind_version: dict | None = None):
    """A bundle change: the log entry's body changed by ``change`` (bytes to bytes), and the
    entry signed again around it."""
    def apply(doc: dict) -> None:
        body = _body(doc)
        new = change(body)
        if new == body:
            raise SystemExit("the body change changes nothing")
        _resign_entry(doc, new, kind_version=kind_version)
    return apply


def _body_doc(edit):
    def change(body: bytes) -> bytes:
        doc = json.loads(body)
        edit(doc)
        return _canonical(doc)
    return change


def _pem_crlf(doc: dict) -> None:
    item = doc["spec"]["signatures"][0]
    item["verifier"] = S.b64(base64.b64decode(item["verifier"]).replace(b"\n", b"\r\n"))


def _upper_payload_hash(body: bytes) -> bytes:
    value = json.loads(body)["spec"]["payloadHash"]["value"]
    return body.replace(value.encode(), value.upper().encode())


def _ca_pem() -> str:
    from cryptography.hazmat.primitives import serialization
    return S.b64(MockInstance("public-good").ca_cert.public_bytes(serialization.Encoding.PEM))


def _note(doc: dict) -> str:
    return _entry(doc)["inclusionProof"]["checkpoint"]["envelope"]


def checkpoint_change(how):
    """A bundle change: the checkpoint's text changed by ``how`` (text to text)."""
    def apply(doc: dict) -> None:
        checkpoint = _entry(doc)["inclusionProof"]["checkpoint"]
        checkpoint["envelope"] = how(checkpoint["envelope"])
    return apply


def _second_note_line(text: str) -> str:
    note = text.split("\n\n")[0] + "\n"
    return text + MockInstance("public-good").note_line(note) + "\n"


def _material(change):
    def apply(doc: dict) -> None:
        change(doc["verificationMaterial"])
    return apply


def _identity(spell):
    def build(fmt, route="public-good"):
        case = S.level2(route, fmt)
        case["certificate"]["identity"] = spell(case["certificate"]["identity"])
        return {"case": case}
    return build


def _github_identity(spell):
    def build(fmt):
        return _identity(spell)(fmt, "github")
    return build


PROFILE_REFUSED = ("REFUSED", ["ENVELOPE_INVALID"])
LEAF_REFUSED = PROFILE_REFUSED
#: name: (what, change, identifiers[, verdict and codes][, route]).
PROFILE_CASES = {
    "profile-timestamp-beside-log-entry": (
        "a timestampVerificationData with one timestamp added beside the log entry",
        _material(lambda m: m.update(timestampVerificationData={"rfc3161Timestamps": [
            {"signedTimestamp": S.b64(b"any bytes at all")}]})), ["RF-13"]),
    "profile-second-signature": (
        "the envelope's signature entry given twice", _set_at(
            ("dsseEnvelope", "signatures"), lambda s: s + s), ["RF-13"]),
    "profile-second-log-entry": (
        "the log entry given twice", _set_at(VM + ("tlogEntries",), lambda e: e + e),
        ["RF-13"]),
    "profile-no-material": ("the verification material removed", _drop_at(VM), ["RF-13"]),
    "profile-no-promise": ("the log entry's inclusionPromise removed",
                           _drop_at(TLOG + ("inclusionPromise",)), ["RF-13"]),
    "profile-key-id-short": ("the log id 31 bytes long", _set_at(
        TLOG + ("logId", "keyId"), lambda v: S.b64(base64.b64decode(v)[:31])), ["RF-13"]),
    "base64-promise-space": ("the signed entry timestamp with a space inside", _set_at(
        TLOG + ("inclusionPromise", "signedEntryTimestamp"), lambda s: _middle(s, " ")),
        ["RF-2"]),
    "base64-second-hash": ("a second inclusion proof hash, AAA_, outside the standard "
                           "alphabet", _set_at(TLOG + ("inclusionProof", "hashes"),
                                               lambda h: h + ["AAA_"]), ["RF-2"]),
    "body-payload-hash-upper-case": (
        "the log entry's body with its payload hash in upper-case hex, signed again",
        body_change(_upper_payload_hash), ["RF-14"]),
    "body-two-signatures": (
        "the log entry's body holding its signature twice, signed again", body_change(
            _body_doc(lambda d: d["spec"].update(signatures=d["spec"]["signatures"] * 2))),
        ["RF-14"]),
    "body-verifier-crlf": (
        "the log entry's body with CR LF line ends in its certificate's PEM, signed again",
        body_change(_body_doc(_pem_crlf)), ["RF-14"]),
    "body-snake-case": (
        "the log entry's body with payloadHash written payload_hash, signed again", body_change(
            _body_doc(lambda d: d["spec"].update(payload_hash=d["spec"].pop("payloadHash")))),
        ["RF-14"]),
    "body-extra-member": (
        "the log entry's body with one more member in its spec, signed again", body_change(
            _body_doc(lambda d: d["spec"].update(extra="x"))), ["RF-14"]),
    "body-not-canonical": (
        "the log entry's body with a space after each separator, signed again", body_change(
            lambda b: json.dumps(json.loads(b), sort_keys=True).encode()), ["RF-14"]),
    "body-duplicate-kind": (
        "the log entry's body giving kind twice (other, then dsse), signed again",
        body_change(lambda b: b.replace(b'"kind":"dsse"', b'"kind":"other","kind":"dsse"', 1)),
        ["RF-14"]),
    "body-version-0-0-2": (
        "the log entry's body and kindVersion at version 0.0.2, signed again", body_change(
            _body_doc(lambda d: d.update(apiVersion="0.0.2")),
            kind_version={"kind": "dsse", "version": "0.0.2"}), ["RF-13", "RF-14"]),
    "body-escaped-slash": (
        "the log entry's body with every slash escaped, the same JSON, signed again",
        body_change(lambda b: b.replace(b"/", b"\\/")), ["RF-14"]),
    "about-payload-hash-other": (
        "the log entry's body naming another payload's hash, signed again", body_change(
            _body_doc(lambda d: d["spec"]["payloadHash"].update(
                value=hashlib.sha256(b"another payload").hexdigest()))), ["VF-4"],
        ("REFUSED", ["SIGNATURE_INVALID"])),
    "about-signature-other": (
        "the log entry's body naming another signature, signed again", body_change(
            _body_doc(lambda d: d["spec"]["signatures"][0].update(
                signature=S.b64(bytes(70))))), ["VF-4"], ("REFUSED", ["SIGNATURE_INVALID"])),
    "about-verifier-other": (
        "the log entry's body naming another certificate (the authority's), signed again",
        body_change(_body_doc(lambda d: d["spec"]["signatures"][0].update(
            verifier=_ca_pem()))), ["VF-4"], ("REFUSED", ["SIGNATURE_INVALID"])),
    "checkpoint-second-signature": (
        "the checkpoint with a second signature line, by a key the trusted root names",
        checkpoint_change(_second_note_line), ["RF-15"]),
    "checkpoint-crlf": ("the checkpoint with CR LF line ends", checkpoint_change(
        lambda t: t.replace("\n", "\r\n")), ["RF-15"]),
    "checkpoint-extension-line": (
        "the checkpoint with one more note line", checkpoint_change(
            lambda t: t.replace("\n\n", "\nTimestamp: 1\n\n", 1)), ["RF-15"]),
    "checkpoint-ascii-dash": (
        "the checkpoint's signature line opened by an ASCII dash", checkpoint_change(
            lambda t: t.replace("\u2014", "-")), ["RF-15"]),
    "github-signed-timestamp-url-safe": (
        "github: the signed timestamp AAA_, outside the standard alphabet", _set_at(
            VM + ("timestampVerificationData", "rfc3161Timestamps", 0, "signedTimestamp"),
            lambda s: "AAA_"), ["RF-2"], PROFILE_REFUSED, "github"),
    "github-no-certificate": (
        "github: the certificate removed", _drop_at(VM + ("certificate",)), ["RF-13"],
        PROFILE_REFUSED, "github"),
    "github-log-entry-added": (
        "github: an empty list of log entries added beside the timestamp",
        _material(lambda m: m.update(tlogEntries=[])), ["RF-13"], PROFILE_REFUSED, "github"),
}


def _profile_settled() -> dict:
    found = {}
    for name, entry in PROFILE_CASES.items():
        what, change, proves = entry[:3]
        verdict, codes = entry[3] if len(entry) > 3 else PROFILE_REFUSED
        route = entry[4] if len(entry) > 4 else "public-good"
        where = (" at stage 2, by the verifier's own check before any library reads the bundle"
                 if codes == ["ENVELOPE_INVALID"] else
                 ": the verifier's own check that the log entry is about this envelope, at "
                 "stage 5")
        found[f"bundle-{name}"] = (f"{route}: {what}: refused{where}",
                                   h_bundle(change, name, route), verdict, codes,
                                   proves + ["R1" if codes == ["ENVELOPE_INVALID"] else "R2",
                                             "AR-12"])
    for name, spell in (("nul", lambda u: u + "\x00"), ("before-scheme", lambda u: "0" + u),
                        ("space", lambda u: u.replace("/", "/ ", 1))):
        found[f"certificate-identity-{name}"] = (
            f"public-good: the certificate's identity URI {name.replace('-', ' ')}: not in "
            "its form, refused at stage 2 before any claim is read", _identity(spell),
            "REFUSED", ["ENVELOPE_INVALID"], ["VF-8", "R1", "AR-12"])
    found["certificate-identity-nul-github"] = (
        "github: the certificate's identity URI with a NUL after it: refused at stage 2 "
        "before any claim is read", _github_identity(lambda u: u + "\x00"), "REFUSED",
        ["ENVELOPE_INVALID"], ["VF-8", "R1", "AR-12"])
    return found


# -- the trusted root (VF-5, VF-6) and the key file (VF-7) --------------------------------

def h_root(change):
    """The passing public-good receipt, judged with a trusted root changed by ``change``
    (bytes to bytes)."""
    def build(fmt):
        case = S.passing("public-good", fmt)
        data = change(S.trusted_root())
        if data == S.trusted_root():
            raise SystemExit("the trusted root change changes nothing")
        return {"case": case, "files": {"root.json": data},
                "args": {"--sigstore-root": "root.json"}}
    return build


def _root_doc(edit):
    def change(data: bytes) -> bytes:
        doc = json.loads(data)
        edit(doc)
        return (json.dumps(doc, indent=2) + "\n").encode()
    return change


RETIRED = "2026-02-01T00:00:00Z"
ROOT_CASES = {
    "retired-authority": ("the certificate authority's validFor ends before the signing time",
                          _root_doc(lambda d: d["certificateAuthorities"][0]["validFor"].update(
                              end=RETIRED)), "REFUSED", ["SIGNATURE_INVALID"], ["VF-6", "R2"]),
    "retired-log-key": ("the transparency log key's validFor ends before the signing time",
                        _root_doc(lambda d: d["tlogs"][0]["publicKey"]["validFor"].update(
                            end=RETIRED)), "REFUSED", ["SIGNATURE_INVALID"], ["VF-6", "R2"]),
    "retired-ct-log": ("the certificate transparency log's validFor ends before the signing "
                       "time", _root_doc(lambda d: d["ctlogs"][0]["publicKey"]["validFor"].update(
                           end=RETIRED)), "REFUSED", ["SIGNATURE_INVALID"], ["VF-6", "R2"]),
    "certificate-url-safe": ("the authority's certificate in URL-safe base64", _root_doc(
        lambda d: d["certificateAuthorities"][0]["certChain"]["certificates"][0].update(
            rawBytes=_url_safe(d["certificateAuthorities"][0]["certChain"]["certificates"][0][
                "rawBytes"]))), "BAD_INPUT", [], ["VF-5"]),
    "log-key-unpadded": ("the log key without its padding", _root_doc(
        lambda d: d["tlogs"][0]["publicKey"].update(
            rawBytes=d["tlogs"][0]["publicKey"]["rawBytes"].rstrip("=") or "x")),
        "BAD_INPUT", [], ["VF-5"]),
    "log-key-space": ("the log key with a space inside", _root_doc(
        lambda d: d["tlogs"][0]["publicKey"].update(
            rawBytes=_middle(d["tlogs"][0]["publicKey"]["rawBytes"], " "))), "BAD_INPUT", [],
        ["VF-5"]),
    "log-id-other": ("the log's keyId of another log", _root_doc(
        lambda d: d["tlogs"][0]["logId"].update(keyId=d["ctlogs"][0]["logId"]["keyId"])),
        "BAD_INPUT", [], ["VF-5"]),
    "extra-member": ("one more top-level member", _root_doc(lambda d: d.update(extra=1)),
                     "BAD_INPUT", [], ["VF-5"]),
    "media-type-other": ("another media type", _root_doc(lambda d: d.update(
        mediaType="application/vnd.dev.sigstore.trustedroot.v0.2+json")), "BAD_INPUT", [],
        ["VF-5"]),
    "media-type-missing": ("no media type", _root_doc(lambda d: d.pop("mediaType")),
                           "BAD_INPUT", [], ["VF-5"]),
    "hash-sha384": ("the log's hashAlgorithm SHA2_384", _root_doc(
        lambda d: d["tlogs"][0].update(hashAlgorithm="SHA2_384")), "BAD_INPUT", [], ["VF-5"]),
    "key-details-p384": ("the log key's keyDetails PKIX_ECDSA_P384_SHA_384", _root_doc(
        lambda d: d["tlogs"][0]["publicKey"].update(keyDetails="PKIX_ECDSA_P384_SHA_384")),
        "BAD_INPUT", [], ["VF-5"]),
    "snake-case": ("the log key's rawBytes named raw_bytes", _root_doc(
        lambda d: d["tlogs"][0]["publicKey"].update(
            raw_bytes=d["tlogs"][0]["publicKey"].pop("rawBytes"))), "BAD_INPUT", [], ["VF-5"]),
    "log-twice": ("the transparency log listed twice", _root_doc(
        lambda d: d.update(tlogs=d["tlogs"] * 2)), "BAD_INPUT", [], ["VF-5"]),
    "no-ctlogs": ("no certificate transparency log", _root_doc(lambda d: d.update(ctlogs=[])),
                  "BAD_INPUT", [], ["VF-5"]),
    "byte-order-mark": ("a byte order mark before it", lambda b: b"\xef\xbb\xbf" + b,
                        "BAD_INPUT", [], ["VF-5"]),
    "trailing-bytes": ("bytes after it", lambda b: b + b"x", "BAD_INPUT", [], ["VF-5"]),
    "duplicate-member": ("its media type member given twice", lambda b: b.replace(
        b'"mediaType"', b'"mediaType": "x",\n  "mediaType"', 1), "BAD_INPUT", [], ["VF-5"]),
    "empty": ("an empty file", lambda b: b"", "BAD_INPUT", [], ["VF-5"]),
}


def h_key_file(change):
    """The passing level-1 receipt, judged with the plane's key file changed by ``change``."""
    def build(fmt):
        return {"case": S.level1(fmt), "files": {"plane.pem": change(S.public_pem(S.PLANE))},
                "args": {"--plane-key": "plane.pem"}}
    return build


def _anchor_settled() -> dict:
    found = {}
    for name, (what, change, verdict, codes, proves) in ROOT_CASES.items():
        why = "bad input (exit 6): the trusted root is not in its form" \
            if verdict == "BAD_INPUT" else "a retired authority or key is never trusted"
        found[f"trust-root-{name}"] = (f"public-good, the trusted root changed: {what}: {why}",
                                       h_root(change), verdict, codes, proves)
    for name, what, change in (
            ("two-blocks", "the plane's key file holding its PEM block twice",
             lambda pem: pem + pem),
            ("text-after", "the plane's key file with text after its END line",
             lambda pem: pem + b"and some text\n")):
        found[f"key-file-{name}"] = (f"{what}: a key file holds exactly one key, so bad input "
                                     "(exit 6)", h_key_file(change), "BAD_INPUT", [], ["VF-7"])
    found["key-file-leading-space-read"] = (
        "the plane's key file with white space before its PEM block: read",
        h_key_file(lambda pem: b"  \n" + pem), "ACCEPTED", [], ["VF-7"])
    return found


# -- one check of the reading order beside a fault of the next stage ----------------------

def h_stages(*extras, base=None, edit=None, args=None):
    """A passing receipt (level 1, or ``base``) with one more line for each of ``extras``
    (functions of the case giving the line's bytes), the completion line edited by ``edit``
    and the inputs ``args``."""
    def build(fmt):
        built = base(fmt) if base else {"case": S.level1(fmt)}
        case = built["case"]
        options = {"extra_lines": tuple(extra(case) for extra in extras)}
        if edit:
            options["edit"] = {"completion": edit}
        built = dict(built, receipt=S.assemble(case, **options))
        if args:
            built["args"] = dict(built.get("args", {}), **args)
        return built
    return build


def _array_line(case: dict) -> bytes:
    """A line whose payload is ``[1]``: not a JSON object, a stage 2 fault."""
    return S.compact(S.envelope(b"[1]", S.GATE))


def _statement_line(edit=None, payload_type=None, prefix: bytes = b""):
    def line(case: dict) -> bytes:
        statement = _failed_completion(case)
        if edit:
            edit(statement)
        options = {"payload_type": payload_type} if payload_type else {}
        return S.compact(S.envelope(prefix + S.render(statement), S.GATE, **options))
    return line


def _upper_media_type(line: bytes) -> bytes:
    doc = json.loads(line)
    doc["mediaType"] = doc["mediaType"].upper()
    return S.compact(doc)


def _public_good(fmt):
    return {"case": S.passing("public-good", fmt)}


#: name: (what it shows, builder, verdict, codes, identifiers besides AR-12). Each places one
#: check of the reading order beside a fault of the next or the last stage, so a verifier that
#: moves that check to another stage reports other codes.
READING_PAIRS = {
    "payload-type-and-array": (
        "one more line whose payloadType is application/json (stage 3) and one whose payload "
        "is [1] (stage 2): only stage 2 is reported",
        h_stages(_statement_line(payload_type="application/json"), _array_line),
        "REFUSED", ["STATEMENT_INVALID"], ["RF-12"]),
    "media-type-and-array": (
        "public-good: the bundle's mediaType in upper case (stage 3) and one more line whose "
        "payload is [1] (stage 2): only stage 2 is reported",
        h_stages(_array_line, base=_public_good, edit=_upper_media_type),
        "REFUSED", ["STATEMENT_INVALID"], ["RF-12"]),
    "payload-bom-and-array": (
        "one more line whose payload starts with a byte order mark (stage 1) and one whose "
        "payload is [1] (stage 2): only stage 1 is reported",
        h_stages(_statement_line(prefix=b"\xef\xbb\xbf"), _array_line),
        "REFUSED", ["ENVELOPE_INVALID"], ["RF-9"]),
    "payload-name-and-array": (
        "one more line whose payload has a member name outside ASCII (stage 1) and one whose "
        "payload is [1] (stage 2): only stage 1 is reported",
        h_stages(_statement_line(lambda s: s["predicate"].update({"\u00e9": 1})),
                 _array_line), "REFUSED", ["ENVELOPE_INVALID"], ["RF-9"]),
    "line-bytes-and-array": (
        "one more line that is not UTF-8 (stage 1) and one whose payload is [1] (stage 2): "
        "only stage 1 is reported", h_stages(lambda c: b'{"x":"\xff"}', _array_line),
        "REFUSED", ["ENVELOPE_INVALID"], ["RF-9"]),
    "line-json-and-array": (
        "one more line that is not strict JSON (stage 1) and one whose payload is [1] (stage "
        "2): only stage 1 is reported", h_stages(lambda c: b'{"x":', _array_line),
        "REFUSED", ["ENVELOPE_INVALID"], ["RF-3"]),
    "statement-member-and-array": (
        "one more line whose statement has a member outside its own (stage 2) and one whose "
        "payload is [1] (stage 2): both are reported",
        h_stages(_statement_line(lambda s: s.update(extra=1)), _array_line),
        "REFUSED", ["ENVELOPE_INVALID", "STATEMENT_INVALID"], ["RF-10"]),
    "no-predicate-type-and-payload-type": (
        "one more line whose statement has no predicateType (stage 2) and one whose "
        "payloadType is application/json (stage 3): only stage 2 is reported",
        h_stages(_statement_line(lambda s: s.pop("predicateType")),
                 _statement_line(payload_type="application/json")),
        "REFUSED", ["STATEMENT_INVALID"], ["RF-12"]),
}


def _reading_settled() -> dict:
    return {f"stage-{name}": (what, builder, verdict, codes, ["AR-12"] + proves)
            for name, (what, builder, verdict, codes, proves) in READING_PAIRS.items()}


SETTLED.update({name: entry for name, entry in ROUTE_CASES.items()})
SETTLED.update(_profile_settled())
SETTLED.update(_anchor_settled())
SETTLED.update(_reading_settled())


# -- the pinned trusted root (VF-9), its windows (VF-6), the leaf's profile (VF-10), the
# -- checkpoint signed again (RF-15), the anchor files (VF-5, VF-7), the routes (RF-13, R30)

OTHER_INSTANCE = "public-good another instance"


def _root_json(doc: dict) -> bytes:
    return (json.dumps(doc, indent=2) + "\n").encode()


def h_other_instance(root: str):
    """The passing public-good receipt signed by another stand-in instance (its own
    authority, log key and certificate transparency key), judged with ``root``: its own
    trusted root, the vectors' one, or both side by side."""
    def build(fmt):
        case = S.passing("public-good", fmt)
        case["mock_label"] = OTHER_INSTANCE
        if root == "vectors":
            return {"case": case}
        other = json.loads(S.trusted_root(label=OTHER_INSTANCE))
        if root == "both":
            mine = json.loads(S.trusted_root())
            for kind in ("certificateAuthorities", "tlogs", "ctlogs"):
                other[kind] = mine[kind] + other[kind]
        return {"case": case, "files": {"root.json": _root_json(other)},
                "args": {"--sigstore-root": "root.json"}}
    return build


def h_beside(kind: str):
    """The passing public-good receipt, with one entry of another instance's ``kind`` added
    beside the vectors' own in the trusted root."""
    def change(data: bytes) -> bytes:
        doc = json.loads(data)
        doc[kind] = doc[kind] + json.loads(S.trusted_root(label=OTHER_INSTANCE))[kind]
        return _root_json(doc)
    return h_root(change)


def _window(doc: dict, kind: str) -> dict:
    item = doc[kind][0]
    return item["validFor"] if kind == "certificateAuthorities" else item["publicKey"]["validFor"]


def _stamp(seconds: int) -> str:
    import datetime as dt
    return dt.datetime.fromtimestamp(seconds, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _times(case: dict) -> tuple[int, int]:
    """The leaf certificate's notBefore and the log entry's integratedTime of ``case``."""
    from cryptography import x509
    bundle = json.loads(S.assemble(case).split(b"\n")[0])
    material = bundle["verificationMaterial"]
    leaf = x509.load_der_x509_certificate(base64.b64decode(material["certificate"]["rawBytes"]))
    return (int(leaf.not_valid_before_utc.timestamp()),
            int(material["tlogEntries"][0]["integratedTime"]))


def h_window(kind: str, edge: str, at: str, offset: int):
    """The passing public-good receipt, judged with a trusted root whose ``kind`` entry's
    window has its ``edge`` (start or end) at ``at`` (the leaf's notBefore, the entry's
    integratedTime, or between: ten seconds after notBefore) plus ``offset`` seconds: a
    narrower window, inside the pinned one."""
    def build(fmt):
        case = S.passing("public-good", fmt)
        not_before, integrated = _times(case)
        when = {"not-before": not_before, "integrated": integrated,
                "between": not_before + 10}[at] + offset
        doc = json.loads(S.trusted_root())
        _window(doc, kind)[edge] = _stamp(when)
        return {"case": case, "files": {"root.json": _root_json(doc)},
                "args": {"--sigstore-root": "root.json"}}
    return build


KIND_NAMES = {"certificateAuthorities": "authority", "tlogs": "log-key", "ctlogs": "ct-log"}
KIND_WORDS = {"certificateAuthorities": "certificate authority", "tlogs": "transparency log key",
              "ctlogs": "certificate transparency log key"}
SIGNATURE_REFUSED = ("REFUSED", ["SIGNATURE_INVALID"])


def _window_settled() -> dict:
    found = {}
    edges = (("start", "not-before", -1, "ACCEPTED"), ("start", "not-before", 0, "ACCEPTED"),
             ("start", "not-before", 1, "REFUSED"), ("end", "integrated", -1, "REFUSED"),
             ("end", "integrated", 0, "ACCEPTED"), ("end", "integrated", 1, "ACCEPTED"),
             ("end", "between", 0, "REFUSED"), ("start", "between", 0, "REFUSED"),
             ("start", "integrated", 1, "REFUSED"))
    for kind, short in KIND_NAMES.items():
        for edge, at, offset, verdict in edges:
            where = {"not-before": "the leaf's notBefore", "integrated": "the entry's "
                     "integratedTime", "between": "ten seconds after the leaf's notBefore, "
                     "before the entry's integratedTime"}[at]
            shift = {-1: "one second before ", 0: "at ", 1: "one second after "}[offset]
            name = f"trust-root-window-{short}-{edge}-{at}" + {-1: "-minus-1", 0: "",
                                                                 1: "-plus-1"}[offset]
            held = verdict == "ACCEPTED"
            found[name] = (
                f"public-good, the {KIND_WORDS[kind]}'s window narrowed to {edge} {shift}"
                f"{where}: " + ("it holds both times, so it is used" if held else
                                "it does not hold both times, so it is never used and "
                                "nothing is left to verify with"),
                h_window(kind, edge, at, offset), verdict,
                [] if held else ["SIGNATURE_INVALID"], ["VF-6"] + ([] if held else ["R2"]))
    return found


def _widened(kind: str):
    def edit(doc: dict) -> None:
        _window(doc, kind)["start"] = "2025-12-31T23:59:59Z"
    return _root_doc(edit)


def _cert_chain_leaf_first(fmt):
    case = S.passing("public-good", fmt)
    bundle = json.loads(S.assemble(case).split(b"\n")[0])
    doc = json.loads(S.trusted_root())
    chain = doc["certificateAuthorities"][0]["certChain"]["certificates"]
    chain.insert(0, {"rawBytes": bundle["verificationMaterial"]["certificate"]["rawBytes"]})
    return {"case": case, "files": {"root.json": _root_json(doc)},
            "args": {"--sigstore-root": "root.json"}}


def _second_authority(edit):
    def change(doc: dict) -> None:
        second = copy.deepcopy(doc["certificateAuthorities"][0])
        edit(second)
        doc["certificateAuthorities"].append(second)
    return _root_doc(change)


PIN_REFUSED = ("REFUSED", ["ENVELOPE_INVALID"])


def _pinned_settled() -> dict:
    found = {
        "trust-root-not-pinned-other-instance": (
            "public-good, signed by another stand-in instance and judged with its own trusted "
            "root: no entry of that root is pinned, so the completion is refused at stage 2 "
            "before any library reads the root", h_other_instance("own"), *PIN_REFUSED,
            ["VF-9", "R1", "AR-12"]),
        "trust-root-not-pinned-beside": (
            "public-good, signed by another stand-in instance and judged with a trusted root "
            "listing the vectors' entries and that instance's side by side: refused at stage 2",
            h_other_instance("both"), *PIN_REFUSED, ["VF-9", "R1", "AR-12"]),
        "trust-root-other-instance-pinned-root": (
            "public-good, signed by another stand-in instance and judged with the vectors' "
            "own trusted root: pinned, so compared, and the leaf's signed certificate "
            "timestamp is from that instance's log, which is not pinned: refused at stage 2 "
            "before any library", h_other_instance("vectors"), *PIN_REFUSED,
            ["VF-9", "VF-11", "R1", "AR-12"]),
        "trust-root-test-instance-off": (
            "the passing public-good receipt without --sigstore-test-instance: the stand-in "
            "instance is not on the public-good list, so the root is refused at stage 2",
            lambda fmt: {"case": S.passing("public-good", fmt),
                         "args": {"--sigstore-test-instance": None}},
            *PIN_REFUSED, ["VF-9", "R1", "AR-12"]),
        "trust-root-cert-chain-leaf-first": (
            "public-good, the trusted root's authority chain holding the leaf, then the "
            "authority: not the pinned chain, so refused at stage 2", _cert_chain_leaf_first,
            *PIN_REFUSED, ["VF-5", "VF-9", "R1", "AR-12"]),
    }
    for kind, short in KIND_NAMES.items():
        found[f"trust-root-not-pinned-beside-{short}"] = (
            f"public-good, one more {KIND_WORDS[kind]} (another instance's) beside the vectors' "
            "in the trusted root: not pinned, refused at stage 2", h_beside(kind),
            *PIN_REFUSED, ["VF-9", "R1", "AR-12"])
        found[f"trust-root-widened-{short}"] = (
            f"public-good, the {KIND_WORDS[kind]}'s window starting one second before the "
            "pinned window: widened, so not the pinned entry, refused at stage 2",
            h_root(_widened(kind)), *PIN_REFUSED, ["VF-9", "R1", "AR-12"])
    bad = {
        "year-0001": ("a log key's validFor.start in the year 1", _root_doc(
            lambda d: d["tlogs"][0]["publicKey"]["validFor"].update(
                start="0001-01-01T00:00:00Z"))),
        "year-0000": ("an authority's validFor.start in the year 0", _root_doc(
            lambda d: d["certificateAuthorities"][0]["validFor"].update(
                start="0000-01-01T00:00:00Z"))),
        "year-1969": ("a certificate transparency log key's validFor.start in 1969", _root_doc(
            lambda d: d["ctlogs"][0]["publicKey"]["validFor"].update(
                start="1969-12-31T23:59:59Z"))),
        "end-before-start": ("a second authority whose end is before its start",
                             _second_authority(lambda a: a["validFor"].update(
                                 start="2026-06-01T00:00:00Z", end="2026-05-01T00:00:00Z"))),
        "uri-control": ("an authority's uri holding U+0001", _root_doc(
            lambda d: d["certificateAuthorities"][0].update(
                uri=d["certificateAuthorities"][0]["uri"] + "\x01"))),
        "common-name-non-ascii": ("an authority's commonName with an e acute", _root_doc(
            lambda d: d["certificateAuthorities"][0]["subject"].update(
                commonName="caf\u00e9"))),
        "fraction-10-digits": ("an authority's start with a fraction of ten digits", _root_doc(
            lambda d: d["certificateAuthorities"][0]["validFor"].update(
                start="2026-01-01T00:00:00.0000000000Z"))),
    }
    for name, (what, change) in bad.items():
        found[f"trust-root-{name}"] = (
            f"public-good, the trusted root changed: {what}: bad input (exit 6), the trusted "
            "root is not in its form", h_root(change), "BAD_INPUT", [], ["VF-5"])
    found.update(_window_settled())
    return found


# -- the leaf certificate's profile (VF-10) ---------------------------------------------------

def h_leaf(leaf, route: str = "public-good"):
    """The passing ``route`` receipt whose leaf certificate is issued with the profile
    changes ``leaf`` (a function giving MockInstance._leaf's options)."""
    def build(fmt):
        case = S.passing(route, fmt)
        case["leaf"] = leaf()
        return {"case": case}
    return build


def _leaf_cases() -> dict:
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID
    import v2_mock_sigstore as M

    def usage(**bits):
        names = ("digital_signature", "content_commitment", "key_encipherment",
                 "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign",
                 "encipher_only", "decipher_only")
        values = {n: False for n in names}
        values.update(bits)
        return x509.KeyUsage(**values)
    unknown = x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.57264.99.1"),
                                         b"\x05\x00")
    refused = {
        "p384": ("an ECDSA P-384 key", lambda: {"key": M.test_only_p384_key("leaf p384")}),
        "rsa": ("an RSA 2048 key", lambda: {"key": M.test_only_rsa_key("leaf rsa")}),
        "ed25519": ("an Ed25519 key", lambda: {"key": M.test_only_ed25519_key("leaf ed25519")}),
        "names-not-critical": ("its subject alternative name not marked critical",
                               lambda: {"san_critical": False}),
        "no-purposes": ("no extended key usage", lambda: {"purposes": None}),
        "any-purpose-beside": ("anyExtendedKeyUsage beside code signing", lambda: {
            "purposes": [ExtendedKeyUsageOID.CODE_SIGNING,
                         ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE]}),
        "server-auth": ("server authentication as its only purpose", lambda: {
            "purposes": [ExtendedKeyUsageOID.SERVER_AUTH]}),
        "authority": ("basic constraints CA true", lambda: {
            "basic_constraints": x509.BasicConstraints(ca=True, path_length=None)}),
        "name-constraints": ("name constraints", lambda: {"name_constraints": True}),
        "unknown-critical": ("an unknown extension marked critical",
                             lambda: {"extra": [(unknown, True)]}),
        "no-key-usage": ("no key usage", lambda: {"key_usage": None}),
        "key-usage-more": ("key usage digital signature and key encipherment", lambda: {
            "key_usage": usage(digital_signature=True, key_encipherment=True)}),
        "expired-before-entry": ("its notAfter one second before the entry's integratedTime",
                                 lambda: {"not_after": -1}),
    }
    refused.update({
        "not-authority": ("basic constraints CA false", lambda: {
            "basic_constraints": x509.BasicConstraints(ca=False, path_length=None)}),
        "key-usage-not-critical": ("key usage not marked critical",
                                   lambda: {"key_usage_critical": False}),
        "unknown-not-critical": ("an unknown extension not marked critical",
                                 lambda: {"extra": [(unknown, False)]}),
        "key-agreement": ("key usage digital signature and key agreement", lambda: {
            "key_usage": usage(digital_signature=True, key_agreement=True)}),
    })
    read = {
        "authority-sha384": ("the authority signing it with SHA-384", lambda: {
            "hash": __import__("cryptography.hazmat.primitives.hashes",
                               fromlist=["SHA384"]).SHA384()}),
        "expires-at-entry": ("its notAfter at the entry's integratedTime",
                             lambda: {"not_after": 0}),
    }
    found = {}
    for name, (what, leaf) in refused.items():
        found[f"certificate-profile-{name}"] = (
            f"public-good: the leaf certificate with {what}: not the leaf profile, refused at "
            "stage 2 before any library reads it", h_leaf(leaf), *LEAF_REFUSED,
            ["VF-10", "R1", "AR-12"])
    for name, (what, leaf) in read.items():
        found[f"certificate-profile-{name}-read"] = (
            f"public-good: the leaf certificate with {what}: in the profile, and read",
            h_leaf(leaf), "ACCEPTED", [], ["VF-10"])
    found["certificate-profile-p384-github"] = (
        "github: the leaf certificate with an ECDSA P-384 key: refused at stage 2, before the "
        "route is found not checked", h_leaf(lambda: {"key": M.test_only_p384_key("leaf p384")},
                                             "github"), *LEAF_REFUSED,
        ["VF-10", "R1", "AR-12"])
    for name, spell in (("query", lambda u: u + "?x=1"), ("percent", lambda u: u + "%41"),
                        ("host-underscore", lambda u: u.replace("github.com", "git_hub.com")),
                        ("host-port", lambda u: u.replace("github.com", "github.com:443"))):
        found[f"certificate-identity-{name}"] = (
            f"public-good: the certificate's identity URI with its {name.replace('-', ' ')} "
            "changed: not in its form, refused at stage 2 before any claim is read",
            _identity(spell), *LEAF_REFUSED, ["VF-8", "R1", "AR-12"])
    return found


# -- the checkpoint, signed again by the log key (RF-15) --------------------------------------

def checkpoint_signed(edit):
    """A bundle change: the log entry made again around the same body, its checkpoint's parts
    changed by ``edit`` before the log key signs the note."""
    def apply(doc: dict) -> None:
        _resign_entry(doc, _body(doc), note_edit=edit)
    return apply


def _part(name: str, value):
    def edit(parts: dict) -> None:
        parts[name] = value(parts[name]) if callable(value) else value
    return edit


CHECKPOINT_CASES = {
    "origin-no-tree-id": ("an origin of other text, with no tree id", _part(
        "origin", "anything at all")),
    "origin-trailing-space": ("an origin ending in a space, with no tree id", _part(
        "origin", "ztip test-only mock log ")),
    "origin-dash-number": ("an origin ending in -5, without the space after the dash", _part(
        "origin", "anything -5")),
    "origin-negative": ("an origin ending in - -5", _part("origin", "a - -5")),
    "origin-non-ascii": ("an origin with an e acute", _part("origin", "caf\u00e9 - 5")),
    "origin-tab": ("an origin with a tab", _part("origin", "a\t - 5")),
    "key-name-plus": ("the key name a+b", _part("key_name", "a+b")),
    "size-leading-zero": ("the tree size 02", _part("size", "02")),
    "size-full-width": ("the tree size a full-width 2", _part("size", "\uff12")),
    "size-other": ("the tree size 3, the proof's being 2", _part("size", "3")),
    "root-hash-31": ("a root hash of 31 bytes", _part(
        "root", lambda r: S.b64(base64.b64decode(r)[:31]))),
    "root-hash-33": ("a root hash of 33 bytes", _part(
        "root", lambda r: S.b64(base64.b64decode(r) + b"\x00"))),
    "empty-line-text": ("the empty line replaced by x", _part("empty", "x")),
    "signature-hint-only": ("a signature line holding the key hint alone", _part(
        "signature", lambda f: (lambda signed: signed[:4]))),
}
CHECKPOINT_READ = {
    "origin-any-text": ("the origin anything - 5", _part("origin", "anything - 5")),
    "origin-empty-text": ("the origin  - 5, empty before its dash", _part("origin", " - 5")),
    "origin-leading-zero": ("the origin a - 05", _part("origin", "a - 05")),
    "origin-twenty-digits": ("the origin a - and twenty digits", _part(
        "origin", "a - " + "9" * 20)),
}


def _pem_lines(width: int):
    def edit(doc: dict) -> None:
        item = doc["spec"]["signatures"][0]
        der = pem_certificate(base64.b64decode(item["verifier"]))
        text = base64.b64encode(der).decode()
        lines = [text[i:i + width] for i in range(0, len(text), width)]
        pem = "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) \
            + "\n-----END CERTIFICATE-----\n"
        item["verifier"] = S.b64(pem.encode())
    return edit


def _checkpoint_settled() -> dict:
    found = {}
    for name, (what, edit) in CHECKPOINT_CASES.items():
        found[f"bundle-checkpoint-signed-{name}"] = (
            f"public-good: the checkpoint with {what}, signed by the log key: not in the form "
            "of RF-15, refused at stage 2 before any library reads it",
            h_bundle(checkpoint_signed(edit), name), *PROFILE_REFUSED,
            ["RF-15", "R1", "AR-12"])
    found["bundle-checkpoint-signed-root-hash-other"] = (
        "public-good: the checkpoint with a root hash of 32 bytes that is not the one the proof "
        "leads to, signed by the log key: in its form, so the library judges it and refuses",
        h_bundle(checkpoint_signed(_part("root", S.b64(hashlib.sha256(b"another tree")
                                                       .digest()))), "root-hash-other"),
        *SIGNATURE_REFUSED, ["RF-15", "R2", "AR-12"])
    for name, (what, edit) in CHECKPOINT_READ.items():
        found[f"bundle-checkpoint-signed-{name}-read"] = (
            f"public-good: the checkpoint with {what}, signed by the log key: a Rekor v1 "
            "origin, read", h_bundle(checkpoint_signed(edit), name), "ACCEPTED", [], ["RF-15"])
    found["bundle-body-verifier-48-character-lines"] = (
        "public-good: the log entry's body with its certificate's PEM in lines of 48 "
        "characters, signed again: not the PEM form of RF-14, refused at stage 2",
        h_bundle(body_change(_body_doc(_pem_lines(48))), "pem-48"), *PROFILE_REFUSED,
        ["RF-14", "R1", "AR-12"])
    return found


# -- the anchor files' white space (VF-7) -----------------------------------------------------

def h_witness_key_file(change):
    """The passing plane-witnessed receipt, judged with the witness key file changed."""
    def build(fmt):
        return {"case": S.level2("plane-witnessed", fmt),
                "files": {"witness.pem": change(S.public_pem(S.WITNESS))},
                "args": {"--witness-key": "witness.pem"}}
    return build


NBSP = "\u00a0".encode()
NEXT_LINE = "\u0085".encode()


def _raw_line(secret: bytes):
    return lambda _pem: S.b64(S.public(secret)).encode()


def _key_file_settled() -> dict:
    found = {}
    bad = {
        "no-break-space-after": ("a no-break space after its PEM block",
                                 lambda pem: pem + NBSP),
        "next-line-after": ("U+0085 after its PEM block", lambda pem: pem + NEXT_LINE),
        "no-break-space-before": ("a no-break space before its PEM block",
                                  lambda pem: NBSP + pem),
        "raw-no-break-space": ("the raw key's base64 line followed by a no-break space",
                               lambda pem: _raw_line(S.PLANE)(pem) + NBSP),
        "cr-line-ends": ("CR-only line ends", lambda pem: pem.replace(b"\n", b"\r")),
        "raw-cr-line-end": ("the raw key's base64 line ended by CR alone",
                            lambda pem: _raw_line(S.PLANE)(pem) + b"\r"),
        "vertical-tab-after": ("a vertical tab after its PEM block", lambda pem: pem + b"\x0b"),
        "form-feed-before": ("a form feed before its PEM block", lambda pem: b"\x0c" + pem),
    }
    for name, (what, change) in bad.items():
        found[f"key-file-{name}"] = (
            f"the plane's key file with {what}: white space is space, tab, CR and LF only, "
            "and lines end in LF or CR LF, so bad input (exit 6)", h_key_file(change),
            "BAD_INPUT", [], ["VF-7"])
    found["witness-key-file-no-break-space-after"] = (
        "the witness key file with a no-break space after its PEM block: bad input (exit 6)",
        h_witness_key_file(lambda pem: pem + NBSP), "BAD_INPUT", [], ["VF-7"])
    for name, what, change in (
            ("crlf", "CR LF line ends", lambda pem: pem.replace(b"\n", b"\r\n")),
            ("tabs-around", "tabs and spaces around its PEM block",
             lambda pem: b"\t" + pem + b" \t\n"),
            ("raw-line", "the raw key's base64 on one line", lambda pem: _raw_line(S.PLANE)(pem)
             + b"\n")):
        found[f"key-file-{name}-read"] = (f"the plane's key file with {what}: read",
                                          h_key_file(change), "ACCEPTED", [], ["VF-7"])
    return found


# -- the routes: the bundle's form (RF-13), the contract's level-2 block (R28, R30), R11 ------

def h_named_route(route: str, named: str, contract_routes=None, flip: bool = False,
                  change=None):
    """The passing ``route`` receipt whose completion names ``named`` as its signing route,
    under a contract listing ``contract_routes`` (None: the member absent); ``flip`` flips
    one bit of the envelope's signature after signing; ``change`` (a function of the bundle
    object) changes the bundle after signing."""
    def build(fmt):
        case = S.level2(route, fmt)
        case["completion"]["predicate"]["issuer"]["signingRoute"] = named
        case["contracts"] = []
        with_contract(case, route_contract(route, contract_routes))
        built = {"case": case}
        if flip or change is not None:
            def edit(line: bytes) -> bytes:
                doc = json.loads(line)
                if flip:
                    signature = doc["dsseEnvelope"]["signatures"][0]
                    raw = bytearray(base64.b64decode(signature["sig"]))
                    raw[-1] ^= 1
                    signature["sig"] = S.b64(bytes(raw))
                if change is not None:
                    change(doc)
                return S.compact(doc)
            built["receipt"] = S.assemble(case, edit={"completion": edit})
        return built
    return build


def h_no_level2(route: str):
    """The passing ``route`` receipt under a contract with no level2 block."""
    def build(fmt):
        case = S.level2(route, fmt)
        doc = json.loads(S.contract_bytes(route))
        doc.pop("level2")
        case["contracts"] = []
        with_contract(case, _root_json(doc))
        return {"case": case}
    return build


def h_routes_changed(older_routes, current_routes):
    """The passing public-good receipt named under an older contract listing
    ``older_routes``, the current version listing ``current_routes``."""
    def build(fmt):
        case = S.level2("public-good", fmt)
        case["contracts"] = []
        with_contract(case, route_contract("public-good", older_routes), current=False)
        with_contract(case, route_contract("public-good", current_routes), named=False)
        case["acceptance"]["predicate"][ZTIP + "currentContract"]["number"] = 8
        return {"case": case}
    return build


def _route_settled() -> dict:
    return {
        "bundle-route-form-public-good-named-github": (
            "a public-good (log form) bundle whose completion names github, under a contract "
            "listing every route: the github route takes the timestamp form, so the bundle is "
            "not verified and the completion is refused at stage 5",
            h_named_route("public-good", "github", ALL_ROUTES), *SIGNATURE_REFUSED,
            ["RF-13", "R2", "AR-12"]),
        "bundle-route-form-public-good-named-github-forged": (
            "the same, with one bit of the envelope's signature flipped: a forgery is still "
            "refused, never reported not checked",
            h_named_route("public-good", "github", ALL_ROUTES, flip=True), *SIGNATURE_REFUSED,
            ["RF-13", "R2", "AR-12"]),
        "bundle-route-form-public-good-named-plane-witnessed": (
            "a public-good bundle whose completion names plane-witnessed, under a contract "
            "listing every route: a bundle is verified under the route it names, and that "
            "route verifies no bundle: refused at stage 5, before R30",
            h_named_route("public-good", "plane-witnessed", ALL_ROUTES), *SIGNATURE_REFUSED,
            ["RF-13", "R2", "R30", "AR-12"]),
        "bundle-route-form-public-good-named-plane-witnessed-listed": (
            "the same under a contract listing plane-witnessed alone: still refused at stage 5",
            h_named_route("public-good", "plane-witnessed", ["plane-witnessed"]),
            *SIGNATURE_REFUSED, ["RF-13", "R2", "R30", "AR-12"]),
        "bundle-route-form-github-named-plane-witnessed": (
            "a github (timestamp form) bundle whose completion names plane-witnessed: refused "
            "at stage 5, before R30",
            h_named_route("github", "plane-witnessed", ALL_ROUTES), *SIGNATURE_REFUSED,
            ["RF-13", "R2", "R30", "AR-12"]),
        "bundle-route-form-github-named-plane-witnessed-signed-timestamp-url-safe": (
            "the same, its signed timestamp AAA_, outside the standard alphabet: the bundle's "
            "own form is read on every route, so refused at stage 2, before the route's form",
            h_named_route("github", "plane-witnessed", ALL_ROUTES, change=_set_at(
                VM + ("timestampVerificationData", "rfc3161Timestamps", 0, "signedTimestamp"),
                lambda _: "AAA_")), *PROFILE_REFUSED, ["RF-2", "RF-13", "AR-12"]),
        "bundle-route-form-github-named-public-good": (
            "a github (timestamp form) bundle whose completion names public-good: the "
            "public-good route takes the log form, refused at stage 5",
            h_named_route("github", "public-good", ALL_ROUTES), *SIGNATURE_REFUSED,
            ["RF-13", "R2", "AR-12"]),
        "route-named-github-plane-witnessed-only": (
            "a plane-witnessed receipt whose completion names github, under a contract listing "
            "plane-witnessed alone: the route disagrees with the binding and the contract does "
            "not list it, so both codes",
            h_named_route("plane-witnessed", "github", ["plane-witnessed"]), "REFUSED",
            ["ROUTE_NOT_ALLOWED", "SIGNING_ROUTE_NOT_ALLOWED"], ["R30", "AR-12"]),
        "route-no-level2-plane-witnessed": (
            "a plane-witnessed receipt under a contract with no level2 block: no signer is "
            "allowed (R26), and the default triggers and routes give no code of their own",
            h_no_level2("plane-witnessed"), "REFUSED", ["SIGNER_NOT_ALLOWED"],
            ["R26", "R28", "R30"]),
        "route-no-level2-public-good": (
            "a public-good receipt under a contract with no level2 block: SIGNER_NOT_ALLOWED "
            "alone", h_no_level2("public-good"), "REFUSED", ["SIGNER_NOT_ALLOWED"],
            ["R26", "R28", "R30"]),
        "route-added-not-tightened": (
            "public-good: the named contract lists public-good, the current one adds github: "
            "adding a route loosens, so the older version passes",
            h_routes_changed(["public-good"], ["github", "public-good"]), "ACCEPTED", [],
            ["R11"]),
        "route-removed-tightened": (
            "public-good: the named contract lists public-good and github, the current one "
            "drops public-good: removing a route tightens",
            h_routes_changed(["github", "public-good"], ["github"]), "REFUSED",
            ["CONTRACT_TIGHTENED"], ["R11"]),
        "route-list-introduced-tightened": (
            "public-good: the named contract has no route list (all three), the current one "
            "lists public-good alone: listing fewer than all three tightens",
            h_routes_changed(None, ["public-good"]), "REFUSED", ["CONTRACT_TIGHTENED"],
            ["R11"]),
    }


SETTLED.update(_pinned_settled())
SETTLED.update(_leaf_cases())
SETTLED.update(_checkpoint_settled())
SETTLED.update(_key_file_settled())
SETTLED.update(_route_settled())


# -- the leaf certificate's form, byte by byte (VF-10), its timestamps (VF-11, VF-12) ---------

LEAF_PROVES = ["VF-10", "R1", "AR-12"]
ECDSA_SHA256 = "1.2.840.10045.4.3.2"
OTHER_CT_LABEL = "ztip test-only unknown certificate transparency log"


def _der():
    import v2_der as D
    return D


def _exts(items: list) -> list:
    D = _der()
    return D.children(D.content(D.content(items[7])))


def _with_exts(items: list, extensions: list) -> list:
    D = _der()
    items[7] = D.tlv(items[7][0], D.seq(*extensions))
    return items


def _ext_oid(extension: bytes) -> bytes:
    D = _der()
    return D.children(D.content(extension))[0]


def _extension(oid_text: str, value: bytes, critical=None) -> bytes:
    """One extension: ``critical`` None leaves the flag out, True writes 0xFF, False
    writes the BOOLEAN false out (not DER)."""
    D = _der()
    flag = [] if critical is None else [D.tlv(0x01, b"\xff" if critical else b"\x00")]
    return D.seq(D.oid(oid_text), *flag, D.octet(value))


def tbs_add(*extensions: bytes):
    def edit(items):
        return _with_exts(items, _exts(items) + list(extensions))
    return edit


def tbs_replace(oid_text: str, make):
    """Replace the extension ``oid_text`` by ``make(old)`` (None drops it)."""
    def edit(items):
        D = _der()
        wanted = D.oid(oid_text)
        out = []
        for extension in _exts(items):
            if _ext_oid(extension) == wanted:
                extension = make(extension)
                if extension is None:
                    continue
            out.append(extension)
        return _with_exts(items, out)
    return edit


def tbs_twice(oid_text: str):
    def edit(items):
        D = _der()
        found = [e for e in _exts(items) if _ext_oid(e) == D.oid(oid_text)]
        return _with_exts(items, _exts(items) + found[:1])
    return edit


def tbs_item(index: int, make):
    def edit(items):
        items[index] = make(items[index])
        return items
    return edit


def _spki(point: bytes) -> bytes:
    D = _der()
    return D.seq(D.seq(D.oid("1.2.840.10045.2.1"), D.oid("1.2.840.10045.3.1.7")),
                 D.tlv(0x03, b"\x00" + point))


def _point(spki: bytes) -> bytes:
    D = _der()
    return D.content(D.children(D.content(spki))[1])[1:]


def _compressed(spki: bytes) -> bytes:
    point = _point(spki)
    return _spki(bytes([2 + (point[-1] & 1)]) + point[1:33])


def _off_curve(spki: bytes) -> bytes:
    point = _point(spki)
    return _spki(point[:-1] + bytes([point[-1] ^ 1]))


def _name(*values, tag: int = 0x0C) -> bytes:
    D = _der()
    return D.seq(*(D.set_of(D.seq(D.oid("2.5.4.3"), D.tlv(tag, v.encode()))) for v in values))


def _generalized_validity(validity: bytes) -> bytes:
    D = _der()
    first, second = D.children(D.content(validity))
    return D.seq(D.generalized_time("20" + D.content(first).decode()), second)


def _validity_no_seconds(validity: bytes) -> bytes:
    D = _der()
    first, second = D.children(D.content(validity))
    text = D.content(first).decode()
    return D.seq(D.tlv(0x17, (text[:10] + "Z").encode()), second)


def _long_length(element: bytes) -> bytes:
    D = _der()
    value = D.content(element)
    return bytes([element[0], 0x81, len(value)]) + value


def _cert_items(certificate: bytes) -> list:
    D = _der()
    return D.children(D.content(certificate))


def _signature_unused_bits(certificate: bytes) -> bytes:
    D = _der()
    tbs, algorithm, signature = _cert_items(certificate)
    return D.seq(tbs, algorithm, D.tlv(0x03, b"\x01" + D.content(signature)[1:]))


def _signature_padded(certificate: bytes) -> bytes:
    D = _der()
    tbs, algorithm, signature = _cert_items(certificate)
    r, s = D.children(D.content(D.content(signature)[1:]))
    padded = D.tlv(0x02, b"\x00" + D.content(r))
    return D.seq(tbs, algorithm, D.tlv(0x03, b"\x00" + D.seq(padded, s)))


def _other_ct_key():
    import v2_mock_sigstore as M
    return M.test_only_key(OTHER_CT_LABEL)


def _leaf_der_cases() -> dict:
    """name: (what, leaf options, verdict and codes, route)."""
    D = _der()
    KU, EKU, SKI, AKI = "2.5.29.15", "2.5.29.37", "2.5.29.14", "2.5.29.35"
    code_signing = D.seq(D.oid("1.3.6.1.5.5.7.3.3"))
    refused = {
        "compressed-key": ("its key written as a compressed P-256 point",
                           {"tbs_edit": tbs_item(6, _compressed)}),
        "off-curve-key": ("its key a point off the curve", {"tbs_edit": tbs_item(6, _off_curve)}),
        "not-authority-path-length": (
            "basic constraints CA false with a path length of 0",
            {"tbs_edit": tbs_add(_extension("2.5.29.19", D.seq(D.integer(0)), True))}),
        "boolean-false-written": (
            "basic constraints with cA written as an explicit FALSE (not DER)",
            {"tbs_edit": tbs_add(_extension("2.5.29.19", D.seq(D.tlv(0x01, b"\x00")), True))}),
        "tls-feature-malformed": ("a malformed TLS feature extension, not critical",
                                  {"tbs_edit": tbs_add(_extension("1.3.6.1.5.5.7.1.24",
                                                                  b"\x05\x00"))}),
        "freshest-crl-malformed": ("a malformed freshest CRL extension, not critical",
                                   {"tbs_edit": tbs_add(_extension("2.5.29.46", b"\x05\x00"))}),
        "issuer-names-malformed": ("a malformed issuer alternative name, not critical",
                                   {"tbs_edit": tbs_add(_extension("2.5.29.18", b"\x05\x00"))}),
        "template-malformed": ("a malformed certificate template extension, not critical",
                               {"tbs_edit": tbs_add(_extension("1.3.6.1.4.1.311.21.7",
                                                               b"\x05\x00"))}),
        "tls-feature": ("a well-formed TLS feature extension, not critical",
                        {"tbs_edit": tbs_add(_extension("1.3.6.1.5.5.7.1.24",
                                                        D.seq(D.integer(5))))}),
        "purposes-critical": ("its extended key usage (code signing alone) marked critical",
                              {"tbs_edit": tbs_replace(EKU, lambda e: _extension(
                                  EKU, code_signing, True))}),
        "critical-false-written": ("its extended key usage with critical FALSE written out",
                                   {"tbs_edit": tbs_replace(EKU, lambda e: _extension(
                                       EKU, code_signing, False))}),
        "key-usage-trailing-zero": ("key usage with a trailing zero byte (not DER)",
                                    {"tbs_edit": tbs_replace(KU, lambda e: _extension(
                                        KU, bytes.fromhex("0303078000"), True))}),
        "key-usage-unused-bits": ("key usage whose unused bits are not counted (not DER)",
                                  {"tbs_edit": tbs_replace(KU, lambda e: _extension(
                                      KU, bytes.fromhex("03020080"), True))}),
        "key-usage-extra-bit": ("key usage digital signature and non-repudiation",
                                {"tbs_edit": tbs_replace(KU, lambda e: _extension(
                                    KU, bytes.fromhex("030206c0"), True))}),
        "extension-twice": ("its subject key identifier twice",
                            {"tbs_edit": tbs_twice(SKI)}),
        "subject-key-identifier-65": ("a subject key identifier of 65 bytes", {
            "tbs_edit": tbs_replace(SKI, lambda e: _extension(SKI, D.octet(b"\x01" * 65)))}),
        "authority-key-identifier-serial": (
            "an authority key identifier holding an issuer serial number too",
            {"tbs_edit": tbs_replace(AKI, lambda e: _extension(AKI, D.seq(
                D.tlv(0x80, b"\x01" * 20), D.tlv(0x82, b"\x01"))))}),
        "fulcio-7": ("an extension 1.3.6.1.4.1.57264.1.7", {"tbs_edit": tbs_add(
            _extension("1.3.6.1.4.1.57264.1.7", D.tlv(0x0C, b"x")))}),
        "fulcio-23": ("an extension 1.3.6.1.4.1.57264.1.23", {"tbs_edit": tbs_add(
            _extension("1.3.6.1.4.1.57264.1.23", D.tlv(0x0C, b"x")))}),
        "fulcio-critical": ("a Fulcio extension marked critical", {"tbs_edit": tbs_add(
            _extension("1.3.6.1.4.1.57264.1.22", D.tlv(0x0C, b"public"), True))}),
        "version-1": ("no version (version 1)", {"tbs_edit": lambda items: items[1:]}),
        "version-2": ("version 2", {"tbs_edit": tbs_item(0, lambda v: D.explicit(0, D.integer(1)))}),
        "serial-negative": ("a negative serial number",
                            {"tbs_edit": tbs_item(1, lambda v: D.integer(-5))}),
        "serial-22-bytes": ("a serial number of 22 bytes",
                            {"tbs_edit": tbs_item(1, lambda v: D.integer(1 << 168))}),
        "length-long-form": ("its serial number's length in the long form (not DER)",
                             {"tbs_edit": tbs_item(1, _long_length)}),
        "algorithm-parameters": ("its signature algorithm with a NULL parameter", {
            "tbs_edit": tbs_item(2, lambda v: D.seq(D.oid(ECDSA_SHA256), D.tlv(0x05, b"")))}),
        "algorithm-sha512": ("its signature algorithm ecdsa-with-SHA512", {
            "tbs_edit": tbs_item(2, lambda v: D.seq(D.oid("1.2.840.10045.4.3.4")))}),
        "algorithm-outer-differs": (
            "the certificate's own signature algorithm other than the to-be-signed part's",
            {"outer_algorithm": D.seq(D.oid("1.2.840.10045.4.3.3"))}),
        "issuer-ia5-string": ("an issuer name written as an IA5String", {
            "tbs_edit": tbs_item(3, lambda v: _name("ztip test-only mock", tag=0x16))}),
        "issuer-nine-names": ("an issuer of nine relative distinguished names", {
            "tbs_edit": tbs_item(3, lambda v: _name(*["ztip"] * 9))}),
        "issuer-65-characters": ("an issuer name of 65 characters", {
            "tbs_edit": tbs_item(3, lambda v: _name("z" * 65))}),
        "validity-generalized": ("its notBefore written as a GeneralizedTime", {
            "tbs_edit": tbs_item(4, _generalized_validity)}),
        "validity-no-seconds": ("its notBefore written without seconds", {
            "tbs_edit": tbs_item(4, _validity_no_seconds)}),
        "validity-reversed": ("its notAfter before its notBefore", {
            "tbs_edit": tbs_item(4, lambda v: D.seq(*reversed(D.children(D.content(v)))))}),
        "subject-named": ("a subject name", {"tbs_edit": tbs_item(5, lambda v: _name("x"))}),
        "unique-identifier": ("a subject unique identifier", {
            "tbs_edit": lambda items: items[:7] + [D.tlv(0x82, b"\x00\x01")] + items[7:]}),
        "trailing-byte": ("a zero byte after the certificate",
                          {"cert_edit": lambda c: c + b"\x00"}),
        "trailing-null": ("a whole DER element (NULL) after the certificate",
                          {"cert_edit": lambda c: c + b"\x05\x00"}),
        "signature-unused-bits": ("its signature's bit string with one unused bit",
                                  {"cert_edit": _signature_unused_bits}),
        "signature-integer-padded": ("its signature's r with a needless leading zero",
                                     {"cert_edit": _signature_padded}),
        "no-authority-key-identifier": ("no authority key identifier", {
            "tbs_edit": tbs_replace(AKI, lambda e: None)}),
        "no-key-identifiers": ("no subject or authority key identifier", {
            "tbs_edit": lambda items: tbs_replace(AKI, lambda e: None)(
                tbs_replace(SKI, lambda e: None)(items))}),
    }
    read = {
        "serial-21-bytes": ("a serial number of 21 bytes",
                            {"tbs_edit": tbs_item(1, lambda v: D.integer(1 << 159))}),
        "serial-zero": ("the serial number 0", {"tbs_edit": tbs_item(1, lambda v: D.integer(0))}),
        "fulcio-22": ("an extension 1.3.6.1.4.1.57264.1.22", {"tbs_edit": tbs_add(
            _extension("1.3.6.1.4.1.57264.1.22", D.tlv(0x0C, b"public")))}),
        "fulcio-1": ("the older extension 1.3.6.1.4.1.57264.1.1 of raw bytes", {
            "tbs_edit": tbs_add(_extension("1.3.6.1.4.1.57264.1.1",
                                           b"https://token.actions.githubusercontent.com"))}),
        "no-subject-key-identifier": ("no subject key identifier", {
            "tbs_edit": tbs_replace(SKI, lambda e: None)}),
    }
    cases = {}
    for name, (what, leaf) in refused.items():
        cases[name] = (what, leaf, LEAF_REFUSED)
    for name, (what, leaf) in read.items():
        cases[name + "-read"] = (what, leaf, None)
    return cases


#: The leaf cases built on both certificate routes.
BOTH_ROUTES = ("compressed-key", "not-authority-path-length", "boolean-false-written",
               "tls-feature-malformed", "freshest-crl-malformed", "issuer-names-malformed",
               "template-malformed", "purposes-critical")


def _leaf_der_settled() -> dict:
    found = {}
    for name, (what, leaf, outcome) in _leaf_der_cases().items():
        routes = ("public-good", "github") if name in BOTH_ROUTES else ("public-good",)
        for route in routes:
            suffix = "-github" if route == "github" else ""
            make = (lambda leaf: lambda: dict(leaf))(leaf)
            if outcome is None:
                verdict, codes = ("ACCEPTED", []) if route == "public-good" else ("INCOMPLETE", [])
                found[f"certificate-der-{name}{suffix}"] = (
                    f"{route}: the leaf certificate with {what}: in the profile, and read",
                    h_leaf(make, route), verdict, codes, ["VF-10"])
            else:
                found[f"certificate-der-{name}{suffix}"] = (
                    f"{route}: the leaf certificate with {what}: not in the one form of the leaf "
                    "profile, refused at stage 2 by the verifier's own reader before any "
                    "library reads it", h_leaf(make, route), *outcome, LEAF_PROVES)
    return found


def _sct_settled() -> dict:
    def scts(how):
        return lambda: {"scts": how}
    refused = {
        "unknown-log-beside-first": ("a second timestamp, from a log not pinned, before the "
                                     "right one", scts(lambda make: [
                                         make(ct_key=_other_ct_key()), make()])),
        "unknown-log-beside-second": ("a second timestamp, from a log not pinned, after the "
                                      "right one", scts(lambda make: [
                                          make(), make(ct_key=_other_ct_key())])),
        "twice": ("the right timestamp twice", scts(lambda make: [make(), make()])),
        "none": ("an empty timestamp list", scts(lambda make: [])),
        "absent": ("no signed certificate timestamp extension", scts(lambda make: None)),
        "unknown-log": ("its one timestamp from a log not pinned",
                        scts(lambda make: [make(ct_key=_other_ct_key())])),
        "extensions": ("its timestamp carrying extensions",
                       scts(lambda make: [make(extensions=b"\x00\x01\x02")])),
        "version-1": ("its timestamp of version 1 (the byte 1)",
                      scts(lambda make: [make(version=1)])),
        "trailing-byte": ("a zero byte after the timestamp list", lambda: {
            "sct_value_edit": lambda v: _der().octet(_der().content(v) + b"\x00")}),
    }
    found = {}
    for name, (what, leaf) in refused.items():
        found[f"certificate-sct-{name}"] = (
            f"public-good: the leaf certificate with {what}: not exactly one signed "
            "certificate timestamp in its form from a pinned log, refused at stage 2",
            h_leaf(leaf), *LEAF_REFUSED, ["VF-11", "R1", "AR-12"])
    found["certificate-sct-github-present"] = (
        "github: the leaf certificate carries a signed certificate timestamp: the timestamp "
        "form's leaf carries none, refused at stage 2",
        h_leaf(scts(lambda make: [make()]), "github"), *LEAF_REFUSED,
        ["VF-10", "VF-11", "R1", "AR-12"])
    return found


def _time_settled() -> dict:
    def sct_at(offset_ms):
        return lambda: {"scts": lambda make: [make(offset_ms=offset_ms)]}
    rows = {
        "sct-before-not-before": ("its timestamp one second before notBefore",
                                  sct_at(-31000), LEAF_REFUSED, "VF-11"),
        "sct-after-not-after": ("its timestamp one second after notAfter", sct_at(601000),
                                LEAF_REFUSED, "VF-11"),
        "sct-day-before": ("its timestamp a day before the leaf", sct_at(-86400000),
                           LEAF_REFUSED, "VF-11"),
        "sct-31-years-ahead": ("its timestamp 31 years ahead",
                               sct_at(31 * 365 * 86400 * 1000), LEAF_REFUSED, "VF-11"),
        "sct-at-not-before-read": ("its timestamp at notBefore", sct_at(-30000), None, "VF-11"),
        "sct-at-not-after-read": ("its timestamp 999 milliseconds into notAfter's second",
                                  sct_at(600999), None, "VF-11"),
        "entry-before-not-before": ("its notBefore one second after the entry's "
                                    "integratedTime", lambda: {"not_before": -1,
                                                               "scts": lambda make: [
                                                                   make(offset_ms=1000)]},
                                    LEAF_REFUSED, "VF-10"),
        "entry-at-not-before-read": ("its notBefore at the entry's integratedTime",
                                     lambda: {"not_before": 0}, None, "VF-10"),
    }
    found = {}
    for name, (what, leaf, outcome, proves) in rows.items():
        if outcome is None:
            found[f"certificate-time-{name}"] = (
                f"public-good: the leaf certificate with {what}: within the window, read",
                h_leaf(leaf), "ACCEPTED", [], [proves, "VF-13"])
        else:
            found[f"certificate-time-{name}"] = (
                f"public-good: the leaf certificate with {what}: outside the leaf's validity "
                "window, refused at stage 2", h_leaf(leaf), *outcome,
                [proves, "VF-13", "R1", "AR-12"])
    for name, offset, outcome in (("before-not-before", -31, LEAF_REFUSED),
                                  ("after-not-after", 601, LEAF_REFUSED),
                                  ("at-not-before-read", -30, None),
                                  ("at-not-after-read", 600, None)):
        leaf = (lambda offset: lambda: {"timestamp": {"offset": offset}})(offset)
        if outcome is None:
            found[f"certificate-time-gen-time-{name}"] = (
                f"github: the signed timestamp's genTime {name.replace('-read', '').replace('-', ' ')}: within the "
                "window, read; the route is not checked", h_leaf(leaf, "github"), "INCOMPLETE",
                [], ["VF-12", "AR-9"], GITHUB)
        else:
            found[f"certificate-time-gen-time-{name}"] = (
                f"github: the signed timestamp's genTime {name.replace('-', ' ')}: outside the "
                "leaf's validity window, refused at stage 2", h_leaf(leaf, "github"),
                *outcome, ["VF-12", "VF-13", "R1", "AR-12"])
    return found


def _token_parts(token: bytes):
    D = _der()
    content_type, wrapped = D.children(D.content(token))
    return content_type, D.children(D.content(D.content(wrapped)))


def _token_with(token: bytes, parts: list, content_type=None) -> bytes:
    D = _der()
    old_type, _ = _token_parts(token)
    return D.seq(content_type or old_type, D.explicit(0, D.seq(*parts)))


def _signed_data_edit(change):
    def edit(token):
        _, parts = _token_parts(token)
        return _token_with(token, change(list(parts)))
    return edit


def _timestamp_settled() -> dict:
    D = _der()

    def ts(**options):
        return lambda: {"timestamp": dict(options)}
    when = "20260101000000"
    refused = {
        "imprint-other": ("an imprint of 32 zero bytes", ts(imprint=b"\x00" * 32)),
        "imprint-short": ("an imprint one byte short", ts(imprint=b"\x01" * 31)),
        "sha1": ("a SHA-1 imprint", ts(algorithm="1.3.14.3.2.26")),
        "fraction-trailing-zero": ("a genTime fraction ending in 0",
                                   ts(gen_time=when + ".50Z")),
        "no-seconds": ("a genTime without seconds", ts(gen_time=when[:12] + "Z")),
        "offset-zone": ("a genTime with +0000 for Z", ts(gen_time=when + "+0000")),
        "version-2": ("the time-stamp information of version 2", ts(
            info_edit=lambda info: D.seq(D.integer(2), *D.children(D.content(info))[1:]))),
        "extensions": ("extensions in the time-stamp information",
                       ts(after=[D.tlv(0xA1, D.seq(D.seq(D.oid("1.2.3.4"), D.octet(b""))))])),
        "ordering-false-written": ("ordering written out as FALSE (not DER)",
                                   ts(after=[D.tlv(0x01, b"\x00")])),
        "trailing-byte": ("a zero byte after the token", ts(edit=lambda t: t + b"\x00")),
        "placeholder": ("the bytes of a text in place of a token", ts(
            edit=lambda t: b"TEST ONLY: placeholder, not a signed timestamp")),
        "other-content-type": ("the content type id-data for signedData", ts(
            edit=lambda t: _token_with(t, _token_parts(t)[1],
                                       D.oid("1.2.840.113549.1.7.1")))),
        "signed-data-version-1": ("the signed data of version 1", ts(edit=_signed_data_edit(
            lambda p: [D.integer(1)] + p[1:]))),
        "two-digest-algorithms": ("two digest algorithms in the signed data", ts(
            edit=_signed_data_edit(lambda p: [p[0], D.set_of(
                D.seq(D.oid("2.16.840.1.101.3.4.2.1")),
                D.seq(D.oid("2.16.840.1.101.3.4.2.2")))] + p[2:]))),
        "two-signers": ("two signers", ts(edit=_signed_data_edit(
            lambda p: p[:-1] + [D.set_of(*(D.children(D.content(p[-1])) * 2))]))),
        "revocation-lists": ("a list of revoked certificates in the signed data", ts(
            edit=_signed_data_edit(lambda p: p[:-1] + [D.tlv(0xA1, b"")] + p[-1:]))),
    }
    read = {
        "sha384": ("a SHA-384 imprint", ts(algorithm="2.16.840.1.101.3.4.2.2")),
        "null-parameters": ("its digest algorithm with a NULL parameter", ts(null=True)),
        "fraction": ("a genTime with a fraction of one digit", ts(fraction="5")),
        "ordering-true": ("ordering true", ts(after=[D.tlv(0x01, b"\xff")])),
        "nonce": ("a nonce", ts(after=[D.integer(12345)])),
        "accuracy": ("an accuracy", ts(after=[D.seq(D.integer(1))])),
    }
    found = {}
    for name, (what, leaf) in refused.items():
        found[f"certificate-timestamp-{name}"] = (
            f"github: the signed timestamp with {what}: not the one form of VF-12, refused at "
            "stage 2 by the verifier's own reader", h_leaf(leaf, "github"), *LEAF_REFUSED,
            ["VF-12", "R1", "AR-12"])
    for name, (what, leaf) in read.items():
        found[f"certificate-timestamp-{name}-read"] = (
            f"github: the signed timestamp with {what}: in its form, read; the route is not "
            "checked", h_leaf(leaf, "github"), "INCOMPLETE", [], ["VF-12", "VF-14"], GITHUB)
    digits = LIMITS.GEN_TIME_FRACTION_MAX_DIGITS
    found["limit-gen-time-fraction-max-digits-at"] = (
        f"github: the signed timestamp's genTime with a fraction of exactly "
        f"GEN_TIME_FRACTION_MAX_DIGITS ({digits}) digits: in its form, read; the route is not "
        "checked (one digit more is settled-certificate-timestamp-fraction-ten-digits)",
        h_leaf(ts(fraction=("123456789" * 2)[:digits]), "github"), "INCOMPLETE", [],
        ["VF-12", "VF-14"], GITHUB)
    return found


def h_pinned_root(edit=None):
    """The passing public-good receipt, judged with the trusted root of every test-only pinned
    entry (``MockInstance.pinned_root``), changed by ``edit`` (a function of the document)."""
    def build(fmt):
        import v2_mock_sigstore as M
        case = S.passing("public-good", fmt)
        doc = M.MockInstance("public-good").pinned_root()
        if edit is not None:
            edit(doc)
        return {"case": case, "files": {"root.json": _root_json(doc)},
                "args": {"--sigstore-root": "root.json"}}
    return build


def _second(doc: dict) -> dict:
    return doc["certificateAuthorities"][1]


def _pinned_extra_settled() -> dict:
    import v2_mock_sigstore as M
    mock = M.MockInstance("public-good")
    main = mock.authority_entry([mock.ca_cert], "x", {"start": "2026-01-01T00:00:00Z"})
    refused = {
        "second-authority-no-end": ("the second authority's end removed",
                                    lambda d: _second(d)["validFor"].pop("end")),
        "second-authority-end-later": ("the second authority's end moved to 2030",
                                       lambda d: _second(d)["validFor"].update(
                                           end="2030-01-01T00:00:00Z")),
        "second-authority-issuing-only": (
            "the second authority listed with its issuing certificate alone",
            lambda d: _second(d)["certChain"].update(
                certificates=_second(d)["certChain"]["certificates"][:1])),
        "second-authority-root-other": (
            "the second authority's root replaced by another pinned certificate",
            lambda d: _second(d)["certChain"].update(
                certificates=_second(d)["certChain"]["certificates"][:1]
                + main["certChain"]["certificates"])),
        "timestamp-authority-not-pinned": (
            "the test authority listed again as a timestamp authority",
            lambda d: d["timestampAuthorities"].append(main)),
        "timestamp-authority-widened": (
            "the timestamp authority's start moved a day earlier",
            lambda d: d["timestampAuthorities"][0]["validFor"].update(
                start="2025-12-31T00:00:00Z")),
    }
    found = {"trust-root-pinned-extras-read": (
        "public-good, judged with a trusted root holding every test-only pinned entry (a second "
        "authority of two certificates whose window ends, and a timestamp authority): read",
        h_pinned_root(), "ACCEPTED", [], ["VF-9"])}
    found["trust-root-second-authority-end-earlier-read"] = (
        "public-good, the second authority's end moved earlier: a file may narrow a window",
        h_pinned_root(lambda d: _second(d)["validFor"].update(end="2026-01-01T12:00:00Z")),
        "ACCEPTED", [], ["VF-9"])
    for name, (what, edit) in refused.items():
        found[f"trust-root-{name}"] = (
            f"public-good, judged with the test-only pinned root and {what}: not a pinned "
            "entry, refused at stage 2", h_pinned_root(edit), *LEAF_REFUSED,
            ["VF-9", "R1", "AR-12"])
    return found


def _identity_label_settled() -> dict:
    found = {}
    for name, spell in (("empty-label", lambda u: u.replace("github.com", "github..com")),
                        ("leading-dot", lambda u: u.replace("github.com", ".github.com")),
                        ("trailing-dot", lambda u: u.replace("github.com", "github.com.")),
                        ("empty-path", lambda u: "https://github.com/")):
        found[f"certificate-identity-{name}"] = (
            f"public-good: the certificate's identity URI with an {name.replace('-', ' ')}: "
            "not in its form, refused at stage 2 before any claim is read", _identity(spell),
            *LEAF_REFUSED, ["VF-8", "R1", "AR-12"])
    return found


def h_contract_text(route: str, edit):
    """The passing ``route`` receipt under its contract, whose JSON text is changed by
    ``edit`` (text to text)."""
    def build(fmt):
        case = S.level2(route, fmt) if route != "level-1" else S.level1(fmt)
        text = (S.contract_bytes(route) if route != "level-1"
                else level1_contract()).decode("utf-8")
        changed = edit(text)
        if changed == text:
            raise SystemExit("the contract change changes nothing")
        case["contracts"] = []
        with_contract(case, changed.encode("utf-8"))
        return {"case": case}
    return build


def _rename_routes(text: str, name: str, routes: str) -> str:
    doc = json.loads(text)
    doc["level2"].pop("allowedSigningRoutes", None)
    out = json.dumps(doc, indent=2)
    marker = '"level2": {'
    return out.replace(marker, marker + f'\n    "{name}": {routes},', 1) + "\n"


def _json_edit(change):
    def edit(text):
        doc = json.loads(text)
        change(doc)
        return json.dumps(doc, indent=2) + "\n"
    return edit


def _contract_closed_settled() -> dict:
    names = {
        "route-member-singular": "allowedSigningRoute",
        "route-member-lower-case": "allowedsigningroutes",
        "route-member-cyrillic-escaped": "all\\u043ewedSigningRoutes",
        "route-member-cyrillic-raw": "all\u043ewedSigningRoutes",  # raw UTF-8 in the file it writes
        "route-member-trailing-space": "allowedSigningRoutes ",
        "route-member-zero-width-space": "allowedSigningRoutes\\u200b",
    }
    found = {}
    for name, member in names.items():
        found[f"contract-closed-{name}"] = (
            "public-good: the contract narrows the routes to plane-witnessed under a misspelt "
            "or look-alike member name: a member the contract terms do not name is refused, "
            "never read as absent", h_contract_text("public-good", (
                lambda member: lambda text: _rename_routes(text, member,
                                                           '["plane-witnessed"]'))(member)),
            "REFUSED", ["CONTRACT_INVALID"], ["R0", "AR-12"])
    values = {
        "route-value-unknown": ("an unknown route", lambda d: d["level2"].update(
            allowedSigningRoutes=["public_good"])),
        "route-value-upper-case": ("a route in upper case", lambda d: d["level2"].update(
            allowedSigningRoutes=["PUBLIC-GOOD"])),
        "top-member-unknown": ("a member the terms do not name at the top level",
                               lambda d: d.update(description="x")),
        "repository-member-unknown": ("a member the terms do not name in the repository block",
                                      lambda d: d["repository"].update(owner="x")),
        "check-member-unknown": ("a member the terms do not name in a check",
                                 lambda d: d["checks"][0].update(note="x")),
        "definition-sha512-beside": ("a sha512 digest beside the definition's sha256",
                                     lambda d: d["checks"][0]["definition"].update(
                                         sha512="0" * 128)),
        "level2-signing-route": ("the one-route member of earlier drafts",
                                 lambda d: d["level2"].update(signingRoute="public-good")),
        "signer-member-unknown": ("a member the terms do not name in a signer",
                                  lambda d: d["level2"]["signers"][0].update(ref="x")),
        "required-level-null": ("requiredLevel null", lambda d: d.update(requiredLevel=None)),
        "trigger-unknown": ("a trigger the terms never list", lambda d: d["level2"].update(
            triggers=["pull_request_target"])),
        "level-unknown": ("an unknown level", lambda d: d.update(requiredLevel="level-3")),
        "nonce-lifetime-fraction": ("nonceLifetimeMinutes written 60.0", None),
    }
    for name, (what, change) in values.items():
        edit = _json_edit(change) if change is not None else \
            (lambda text: text.replace('"nonceLifetimeMinutes": 60', '"nonceLifetimeMinutes": 60.0'))
        found[f"contract-closed-{name}"] = (
            f"public-good: the contract with {what}: a value or member the contract terms do "
            "not list is refused", h_contract_text("public-good", edit), "REFUSED",
            ["CONTRACT_INVALID"], ["R0", "AR-12"])
    found["contract-closed-level-1-member-unknown"] = (
        "level 1: the contract with a member the terms do not name: refused",
        h_contract_text("level-1", _json_edit(lambda d: d.update(comment="x"))), "REFUSED",
        ["CONTRACT_INVALID"], ["R0", "AR-12"])
    return found


def _key_block_settled() -> dict:
    bad = {
        "pem-empty-line-before-end": ("an empty line before its END line",
                                      lambda pem: pem.replace(b"\n-----END", b"\n\n-----END")),
        "pem-empty-line-after-begin": ("an empty line after its BEGIN line",
                                       lambda pem: pem.replace(b"KEY-----\n", b"KEY-----\n\n", 1)),
        "pem-header-line": ("a header line", lambda pem: pem.replace(
            b"KEY-----\n", b"KEY-----\nComment: x\n", 1)),
        "pem-space-inside": ("a space inside the base64", lambda pem: _split_b64(pem, b" ")),
        "pem-tab-inside": ("a tab inside the base64", lambda pem: _split_b64(pem, b"\t")),
        "pem-split-lines": ("the base64 split over two lines",
                            lambda pem: _split_b64(pem, b"\n")),
        "pem-space-line-end": ("a space at the end of the base64 line",
                               lambda pem: pem.replace(b"\n-----END", b" \n-----END")),
    }
    found = {}
    for name, (what, change) in bad.items():
        found[f"key-file-{name}"] = (
            f"the plane's key file with {what}: not the one form of a PEM block, bad input "
            "(exit 6)", h_key_file(change), "BAD_INPUT", [], ["VF-7"])
    found["witness-key-file-pem-empty-line-before-end"] = (
        "the witness key file with an empty line before its END line: bad input (exit 6)",
        h_witness_key_file(lambda pem: pem.replace(b"\n-----END", b"\n\n-----END")),
        "BAD_INPUT", [], ["VF-7"])
    found["key-file-pem-no-line-end-read"] = (
        "the plane's key file without a line end after its END line: read",
        h_key_file(lambda pem: pem.rstrip(b"\n")), "ACCEPTED", [], ["VF-7"])
    return found


def _split_b64(pem: bytes, sep: bytes) -> bytes:
    head, body, tail = pem.split(b"\n", 2)[0], pem.split(b"\n")[1], b"\n".join(pem.split(b"\n")[2:])
    return head + b"\n" + body[:30] + sep + body[30:] + b"\n" + tail


def _checkpoint_tree_id_settled() -> dict:
    return {"bundle-checkpoint-signed-tree-id-empty": (
        "public-good: the checkpoint's origin with an empty tree id (\"x - \"), signed again by "
        "the log key: refused at stage 2", h_bundle(checkpoint_signed(_part("origin", "x - ")),
                                                    "checkpoint-tree-id-empty"),
        *LEAF_REFUSED, ["RF-15", "R1", "AR-12"])}


SETTLED.update(_leaf_der_settled())
SETTLED.update(_sct_settled())
SETTLED.update(_time_settled())
SETTLED.update(_timestamp_settled())
SETTLED.update(_pinned_extra_settled())
SETTLED.update(_identity_label_settled())
SETTLED.update(_contract_closed_settled())
SETTLED.update(_key_block_settled())
SETTLED.update(_checkpoint_tree_id_settled())


# -- every value that can change the verdict (VF-14): Fulcio's extensions (VF-10) -------------

FULCIO_ARC = "1.3.6.1.4.1.57264.1."
#: The Fulcio extensions the passing leaf carries, each a claim the rules read.
READ_CLAIMS = (8, 9, 10, 11, 12, 13, 14, 15, 17, 20, 21)
OTHER_ISSUER = "https://issuer.example.org"


def _utf8(text: bytes, tag: int = 0x0C) -> bytes:
    return _der().tlv(tag, text)


def _claim_text(extension: bytes) -> bytes:
    """The text of a claim extension written as one UTF8String."""
    D = _der()
    value = D.children(D.content(extension))[-1]
    return D.content(D.content(value))


#: How a claim's value is written: a function of its text giving the extension's value.
CLAIM_FORMS = {
    "raw-bytes": ("its text as raw bytes, not a UTF8String", lambda s: s),
    "trailing-byte": ("a zero byte after the UTF8String", lambda s: _utf8(s) + b"\x00"),
    "long-length": ("the UTF8String's length in the long form",
                    lambda s: bytes([0x0C, 0x81, len(s)]) + s),
    "invalid-utf8": ("a byte that is not UTF-8 in the string", lambda s: _utf8(s[:-1] + b"\xff")),
    "overlong-utf8": ("its last character in an overlong UTF-8 form",
                      lambda s: _utf8(s[:-1] + bytes([0xC0, 0x80 | s[-1] & 0x3F]))),
    "surrogate-utf8": ("a UTF-8 surrogate after its text", lambda s: _utf8(s + b"\xed\xa0\x80")),
    "constructed": ("a constructed UTF8String holding the string",
                    lambda s: _der().tlv(0x2C, _utf8(s))),
    "ia5-string": ("an IA5String", lambda s: _utf8(s, 0x16)),
    "bmp-string": ("a BMPString", lambda s: _utf8(s.decode("ascii").encode("utf-16-be"), 0x1E)),
    "empty": ("an empty UTF8String", lambda s: _utf8(b"")),
    "non-ascii": ("a character outside ASCII after its text",
                  lambda s: _utf8(s + "\u00e9".encode("utf-8"))),
    "control": ("a control character after its text", lambda s: _utf8(s + b"\x1f")),
    "del": ("a DEL (0x7F), one past the printable range, after its text",
            lambda s: _utf8(s + b"\x7f")),
}


def _claim_form(number: int, form):
    oid_text = FULCIO_ARC + str(number)
    return lambda: {"tbs_edit": tbs_replace(oid_text, lambda e: _extension(
        oid_text, form(_claim_text(e))))}


def _fulcio_add(*pairs):
    """Add the extensions ``(number, value bytes)``."""
    return lambda: {"tbs_edit": tbs_add(*(_extension(FULCIO_ARC + str(n), v)
                                          for n, v in pairs))}


def _fulcio_settled() -> dict:
    found = {}
    proves = ["VF-10", "VF-14", "R1", "AR-12"]

    def refused(name, what, leaf, routes=("public-good",)):
        for route in routes:
            suffix = "-github" if route == "github" else ""
            found[f"certificate-fulcio-{name}{suffix}"] = (
                f"{route}: the leaf certificate with {what}: not the one form of the leaf "
                "profile's Fulcio extensions, refused at stage 2 by the verifier's own reader "
                "before any library reads it", h_leaf(leaf, route), *LEAF_REFUSED, proves)

    def read(name, what, leaf, routes=("public-good",)):
        for route in routes:
            suffix = "-github" if route == "github" else ""
            verdict = "ACCEPTED" if route == "public-good" else "INCOMPLETE"
            found[f"certificate-fulcio-{name}-read{suffix}"] = (
                f"{route}: the leaf certificate with {what}: in the profile, and read",
                h_leaf(leaf, route), verdict, [],
                ["VF-10", "VF-14"] if route == "public-good" else ["AR-9"],
                *([GITHUB] if route == "github" else []))

    right = b"https://token.actions.githubusercontent.com"
    both = ("public-good", "github")
    refused("1-other-issuer", "the older issuer extension .1.1 naming another issuer beside "
            "the right .1.8", _fulcio_add((1, OTHER_ISSUER.encode())), both)
    refused("1-utf8string", "the older issuer extension .1.1 holding the right issuer "
            "written as a UTF8String", _fulcio_add((1, _utf8(right))), both)
    refused("1-alone", "the older issuer extension .1.1 holding the right issuer, and no .1.8",
            lambda: {"tbs_edit": lambda items: tbs_add(_extension(FULCIO_ARC + "1", right))(
                tbs_replace(FULCIO_ARC + "8", lambda e: None)(items))})
    older = ((2, b"push"), (3, b"0123456789abcdef0123456789abcdef01234567"), (4, b"build"),
             (5, b"example-org/example-repo"), (6, b"refs/heads/main"))
    read("2-to-6", "the older extensions .1.2 to .1.6 in printable ASCII",
         _fulcio_add(*older), both)
    refused("2-utf8string", "the older extension .1.2 written as a UTF8String",
            _fulcio_add((2, _utf8(b"push"))))
    refused("6-empty", "the older extension .1.6 empty", _fulcio_add((6, b"")))
    refused("4-control", "the older extension .1.4 holding a control character",
            _fulcio_add((4, b"build\x1f")))
    for number in (16, 18, 19):
        read(str(number), f"the extension .1.{number}, not read, as a UTF8String",
             _fulcio_add((number, _utf8(b"https://example.org/x"))))
    for number in (19, 22):
        refused(f"{number}-not-utf8string", f"the extension .1.{number} written as raw bytes",
                _fulcio_add((number, b"public")), both)
    for number in (16, 18):
        refused(f"{number}-raw-bytes", f"the extension .1.{number} written as raw bytes",
                _fulcio_add((number, b"https://example.org/x")))
    for number in READ_CLAIMS:
        for form, (what, make) in CLAIM_FORMS.items():
            refused(f"{number}-{form}", f"the claim extension .1.{number} written with {what}",
                    _claim_form(number, make))
        refused(f"{number}-raw-bytes", f"the claim extension .1.{number} written as raw bytes",
                _claim_form(number, CLAIM_FORMS["raw-bytes"][1]), ("github",))
    found["certificate-fulcio-8-other-issuer"] = (
        "public-good: the leaf certificate's issuer claim (.1.8) another issuer, in its form: "
        "the library is handed no identity policy, so the issuer is judged by R26 itself",
        h_leaf(lambda: {"tbs_edit": tbs_replace(FULCIO_ARC + "8", lambda e: _extension(
            FULCIO_ARC + "8", _utf8(OTHER_ISSUER.encode())))}),
        "REFUSED", ["SIGNER_NOT_ALLOWED"], ["R26", "VF-3", "VF-14", "AR-12"])
    return found


# -- the leaf reader's own checks, each alone (VF-10 to VF-12) --------------------------------

_P256 = 2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B


def _small_x_point() -> tuple:
    """A point of P-256 with a small x: x + p then still fits 32 bytes."""
    x = 1
    while True:
        rhs = (x ** 3 - 3 * x + _P256_B) % _P256
        y = pow(rhs, (_P256 + 1) // 4, _P256)
        if y * y % _P256 == rhs:
            return x, y
        x += 1


def _key_x_plus_p(_spki_old: bytes) -> bytes:
    x, y = _small_x_point()
    return _spki(b"\x04" + (x + _P256).to_bytes(32, "big") + y.to_bytes(32, "big"))


def _length_leading_zero(certificate: bytes) -> bytes:
    D = _der()
    body = D.content(certificate)
    return bytes([0x30, 0x83, 0x00]) + len(body).to_bytes(2, "big") + body


def _signature_r(make):
    def edit(certificate):
        D = _der()
        tbs, algorithm, signature = _cert_items(certificate)
        r, s = D.children(D.content(D.content(signature)[1:]))
        return D.seq(tbs, algorithm, D.tlv(0x03, b"\x00" + D.seq(make(r), s)))
    return edit


def _validity_century(validity: bytes) -> bytes:
    D = _der()
    first, second = D.children(D.content(validity))
    return D.seq(first, D.tlv(0x17, b"55" + D.content(second)[2:]))


def _sct_parts(value: bytes):
    """(list length, timestamp length, timestamp) of the SCT extension's value element."""
    D = _der()
    listed = D.content(value)
    return listed[:2], listed[2:4], listed[4:]


def _sct_edit(change):
    """Change the one timestamp of the list; the lengths follow."""
    def edit(value):
        D = _der()
        _, _, sct = _sct_parts(value)
        sct = change(sct)
        inner = len(sct).to_bytes(2, "big") + sct
        return D.octet(len(inner).to_bytes(2, "big") + inner)
    return edit


def _sct_list_long(value: bytes) -> bytes:
    D = _der()
    listed = D.content(value)
    return D.octet((int.from_bytes(listed[:2], "big") + 1).to_bytes(2, "big") + listed[2:])


def _sct_signature_padded(sct: bytes) -> bytes:
    D = _der()
    r, s = D.children(D.content(sct[47:]))
    signature = D.seq(D.tlv(0x02, b"\x00" + D.content(r)), s)
    return sct[:45] + len(signature).to_bytes(2, "big") + signature


def _info_item(index: int, make):
    def edit(info):
        D = _der()
        parts = D.children(D.content(info))
        parts[index] = make(parts[index])
        return D.seq(*parts)
    return edit


def _reader_alone_settled() -> dict:
    D = _der()
    SKI, AKI = "2.5.29.14", "2.5.29.35"
    der = {
        "length-leading-zero": ("the certificate's length written with a leading zero byte",
                                {"cert_edit": _length_leading_zero}),
        "issuer-attribute-oid-not-minimal": (
            "its issuer attribute's identifier 2.5.4.3 with a needless 0x80 in an arc",
            {"tbs_edit": tbs_item(3, lambda v: D.seq(D.set_of(D.seq(
                D.tlv(0x06, b"\x55\x04\x80\x03"), D.tlv(0x0C, b"ztip test-only mock")))))}),
        "issuer-value-empty": ("an empty issuer name", {"tbs_edit": tbs_item(3, lambda v: _name(""))}),
        "validity-century": ("its notAfter written 55...Z, the year 1955",
                             {"tbs_edit": tbs_item(4, _validity_century)}),
        "key-x-plus-p": ("its key's x written as x plus the field's prime",
                         {"tbs_edit": tbs_item(6, _key_x_plus_p)}),
        "subject-key-identifier-empty": ("a subject key identifier of no bytes", {
            "tbs_edit": tbs_replace(SKI, lambda e: _extension(SKI, D.octet(b"")))}),
        "authority-key-identifier-tag-2": (
            "an authority key identifier holding only an issuer serial number",
            {"tbs_edit": tbs_replace(AKI, lambda e: _extension(AKI, D.seq(D.tlv(0x82, b"\x01"))))}),
        "signature-integer-long": ("its signature's r an integer of 50 bytes", {
            "cert_edit": _signature_r(lambda r: D.tlv(0x02, b"\x01" + b"\x02" * 49))}),
        "signature-integer-zero": ("its signature's r zero",
                                   {"cert_edit": _signature_r(lambda r: D.integer(0))}),
        "extension-value-bare": ("an extension .1.22 whose value is a UTF8String holding "
                                 "the claim's UTF8String, not an OCTET STRING",
                                 {"tbs_edit": tbs_add(D.seq(D.oid(FULCIO_ARC + "22"),
                                                            D.tlv(0x0C, _utf8(b"public"))))}),
    }
    found = {}
    for name, (what, leaf) in der.items():
        found[f"certificate-der-{name}"] = (
            f"public-good: the leaf certificate with {what}: not the one form of the leaf "
            "profile, refused at stage 2, for this reason alone", h_leaf(
                (lambda leaf: lambda: dict(leaf))(leaf)), *LEAF_REFUSED, LEAF_PROVES + ["VF-14"])
    for name, what, leaf in (
            ("validity-equal-read", "notBefore equal to notAfter, the entry's time and the "
             "timestamp's", {"not_before": 0, "not_after": 0}),
            ("authority-key-identifier-other-read", "an authority key identifier naming "
             "another key: its value is not compared", {"tbs_edit": tbs_replace(
                 AKI, lambda e: _extension(AKI, D.seq(D.tlv(0x80, b"\x02" * 20))))})):
        found[f"certificate-der-{name}"] = (
            f"public-good: the leaf certificate with {what}: in the profile, and read",
            h_leaf((lambda leaf: lambda: dict(leaf))(leaf)), "ACCEPTED", [],
            ["VF-10", "VF-13", "VF-14"])
    sct = {
        "algorithm-other": ("its timestamp's algorithms written 04 01",
                            _sct_edit(lambda s: s[:43] + b"\x04\x01" + s[45:])),
        "list-length-long": ("the timestamp list's length one too long", _sct_list_long),
        "signature-padded": ("its timestamp's signature r with a needless zero",
                             _sct_edit(_sct_signature_padded)),
    }
    for name, (what, edit) in sct.items():
        found[f"certificate-sct-{name}"] = (
            f"public-good: the leaf certificate with {what}: not the one form of VF-11, "
            "refused at stage 2, for this reason alone",
            h_leaf((lambda edit: lambda: {"sct_value_edit": edit})(edit)), *LEAF_REFUSED,
            ["VF-11", "VF-14", "R1", "AR-12"])

    def ts(**options):
        return lambda: {"timestamp": dict(options)}
    sha256 = D.oid("2.16.840.1.101.3.4.2.1")
    token = {
        "fraction-trailing-zero-inside": ("a genTime fraction ending in 0, inside the window",
                                          ts(fraction="50")),
        "fraction-ten-digits": ("a genTime fraction of 10 digits, one more than VF-12 allows",
                                ts(fraction="1234567891")),
        "nonce-not-minimal": ("a nonce 5 written in two bytes",
                              ts(after=[D.tlv(0x02, b"\x00\x05")])),
        "two-nonces": ("two nonces", ts(after=[D.integer(5), D.integer(6)])),
        "serial-negative": ("the serial number -1", ts(info_edit=_info_item(
            3, lambda v: D.integer(-1)))),
        "policy-not-minimal": ("the policy with a needless 0x80 in an arc", ts(
            info_edit=_info_item(1, lambda v: D.tlv(0x06, D.content(v)[:-2] + b"\x80"
                                                    + D.content(v)[-2:])))),
        "null-not-empty": ("the imprint's digest algorithm with a NULL holding a byte", ts(
            info_edit=_info_item(2, lambda v: D.seq(D.seq(sha256, D.tlv(0x05, b"\x00")),
                                                    D.children(D.content(v))[1])))),
    }
    for name, (what, leaf) in token.items():
        found[f"certificate-timestamp-{name}"] = (
            f"github: the signed timestamp with {what}: not the one form of VF-12, refused "
            "at stage 2, for this reason alone", h_leaf(leaf, "github"), *LEAF_REFUSED,
            ["VF-12", "VF-14", "R1", "AR-12"])
    import datetime as dt
    span = int((dt.datetime(2026, 1, 1) - dt.datetime(1950, 1, 2)).total_seconds())
    found["certificate-timestamp-gen-time-1969"] = (
        "github: the leaf valid from 1950 and the signed timestamp's genTime 1969-12-31: "
        "inside the window, but before 1970, refused at stage 2",
        h_leaf(lambda: {"not_before": span, "timestamp": {"gen_time": "19691231235959Z"}},
               "github"), *LEAF_REFUSED, ["VF-12", "VF-14", "R1", "AR-12"])
    return found


# -- contract texts: every fault is CONTRACT_INVALID (R0) -------------------------------------

def h_contract_bytes(route: str, edit, case_edit=None):
    """The passing ``route`` receipt under its contract, whose bytes are changed by ``edit``
    (bytes to bytes); ``case_edit`` changes the case too."""
    def build(fmt):
        case = S.level2(route, fmt) if route != "level-1" else S.level1(fmt)
        data = S.contract_bytes(route) if route != "level-1" else level1_contract()
        changed = edit(data)
        if changed == data:
            raise SystemExit("the contract change changes nothing")
        if case_edit is not None:
            case_edit(case)
        case["contracts"] = []
        with_contract(case, changed)
        return {"case": case}
    return build


def _drop_issuer(case):
    del case["completion"]["predicate"]["issuer"]


def _contract_text_settled() -> dict:
    deep = b'"x": ' + b"[" * 3000 + b"]" * 3000 + b',\n  "checks":'
    rows = {
        "byte-order-mark": ("a byte order mark", lambda d: b"\xef\xbb\xbf" + d),
        "utf-16": ("UTF-16", lambda d: d.decode("utf-8").encode("utf-16")),
        "empty": ("no bytes", lambda d: b""),
        "not-json": ("text that is not JSON", lambda d: b"contract\n"),
        "two-objects": ("two objects", lambda d: d + d),
        "trailing-nul": ("a NUL after the object", lambda d: d + b"\x00"),
        "duplicate-escaped": ("the member checks twice, once with an escaped letter",
                              lambda d: d.replace(b'"checks":', b'"ch\\u0065cks": [],\n  "checks":', 1)),
        "duplicate-nested": ("the member id twice in a check",
                             lambda d: d.replace(b'"id": "lint",', b'"id": "lint",\n      "id": "lint",', 1)),
        "nesting-3000": ("an array nested 3000 deep", lambda d: d.replace(b'"checks":', deep, 1)),
        "number-out-of-range": ("nonceLifetimeMinutes written 1e400",
                                lambda d: d.replace(b'"nonceLifetimeMinutes": 60',
                                                    b'"nonceLifetimeMinutes": 1e400', 1)),
        "number-beyond-64-bits": ("minIssuerProfile written as a number beyond 64 bits",
                                  lambda d: d.replace(b'"minIssuerProfile": 1',
                                                      b'"minIssuerProfile": 18446744073709551617', 1)),
        "nan": ("NaN for nonceLifetimeMinutes", lambda d: d.replace(
            b'"nonceLifetimeMinutes": 60', b'"nonceLifetimeMinutes": NaN', 1)),
        "lone-surrogate": ("an escaped lone surrogate in a check id", lambda d: d.replace(
            b'"id": "lint"', b'"id": "lint\\ud800"', 1)),
    }
    found = {}
    for name, (what, edit) in rows.items():
        found[f"contract-text-{name}"] = (
            f"level 1: the contract text with {what}: every fault of a contract text is "
            "CONTRACT_INVALID and no other code", h_contract_bytes("level-1", edit), "REFUSED",
            ["CONTRACT_INVALID"], ["R0", "AR-12"])
    found["contract-text-byte-order-mark-public-good"] = (
        "public-good: the contract text with a byte order mark: CONTRACT_INVALID",
        h_contract_bytes("public-good", lambda d: b"\xef\xbb\xbf" + d), "REFUSED",
        ["CONTRACT_INVALID"], ["R0", "AR-12"])
    for name, edit in (("byte-order-mark", lambda d: b"\xef\xbb\xbf" + d),
                       ("duplicate-escaped", rows["duplicate-escaped"][1])):
        found[f"contract-text-{name}-beside-statement"] = (
            f"level 1: the contract text with a fault ({name}) beside a completion outside "
            "its schema: both stage 4 codes", h_contract_bytes("level-1", edit, _drop_issuer),
            "REFUSED", ["CONTRACT_INVALID", "STATEMENT_INVALID"], ["R0", "AR-12"])
    found["contract-closed-nonce-lifetime-twice"] = (
        "level 1: the contract with nonceLifetimeMinutes twice: a strict reader refuses a "
        "duplicate member", h_contract_bytes("level-1", lambda d: d.replace(
            b'"nonceLifetimeMinutes": 60', b'"nonceLifetimeMinutes": 60,\n  '
            b'"nonceLifetimeMinutes": 60', 1)), "REFUSED", ["CONTRACT_INVALID"],
        ["R0", "AR-12"])
    found["contract-closed-check-twice"] = (
        "level 1: the contract lists the check lint twice, with the same definition: each "
        "check id appears once", h_contract_text("level-1", _json_edit(
            lambda d: d["checks"].append(dict(d["checks"][1])))), "REFUSED",
        ["CONTRACT_INVALID"], ["R0", "AR-12"])
    return found


# -- key files: canonical base64 (VF-7) --------------------------------------------------------

def _pad_bits(text: bytes) -> bytes:
    """Set the unused bits of the last base64 character before its padding."""
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    at = text.rindex(b"=") - 1
    while text[at:at + 1] == b"=":
        at -= 1
    changed = alphabet[alphabet.index(text[at]) | 1]
    return text[:at] + bytes([changed]) + text[at + 1:]


def _key_canonical_settled() -> dict:
    return {
        "key-file-raw-pad-bits": (
            "the plane's key file: one line of base64 of the raw key with the unused bits of "
            "its last character set (it decodes to the same key): not RF-2's one form, bad "
            "input (exit 6)", h_key_file(lambda pem: _pad_bits(_raw_line(S.PLANE)(pem)) + b"\n"),
            "BAD_INPUT", [], ["VF-7", "VF-14"]),
        "key-file-pem-pad-bits": (
            "the plane's key file: the PEM block's base64 with the unused bits of its last "
            "character set: not RF-2's one form, bad input (exit 6)",
            h_key_file(lambda pem: pem.replace(pem.split(b"\n")[1], _pad_bits(
                pem.split(b"\n")[1]))), "BAD_INPUT", [], ["VF-7", "VF-14"]),
    }


SETTLED.update(_fulcio_settled())
SETTLED.update(_reader_alone_settled())
SETTLED.update(_contract_text_settled())
SETTLED.update(_key_canonical_settled())



def s_check_copy(value, clean=True):
    """A level-1 completion whose assurance.checkCopy is ``value`` (removed when None) and
    whose cleanCopy is ``clean``."""
    def build(fmt):
        case = S.level1(fmt)
        assurance = case["completion"]["predicate"]["assurance"]
        assurance["cleanCopy"] = clean
        if value is None:
            del assurance["checkCopy"]
        else:
            assurance["checkCopy"] = value
        return {"case": case}
    return build


def s_failed_with(code: str):
    """The completion failed with the gate's own reason ``code``; the plane filed it
    FAILED."""
    def build(fmt):
        case = v_completion_failed(fmt)["case"]
        case["completion"]["predicate"]["reasonCodes"] = [code]
        return {"case": case}
    return build


SETTLED.update({
    "check-copy-per-run-clean": ("the completion says its checks ran on one copy for the "
                                 "whole run (checkCopy per-run) and claims cleanCopy true: "
                                 "only per-check may carry cleanCopy true, so the completion "
                                 "is not in its schema", s_check_copy("per-run"), "REFUSED",
                                 ["STATEMENT_INVALID"], ["R0"]),
    "check-copy-missing": ("the completion has no assurance.checkCopy: it is required",
                           s_check_copy(None), "REFUSED", ["STATEMENT_INVALID"], ["R0"]),
    "check-copy-other": ("the completion's checkCopy is per-job, not per-check or per-run",
                         s_check_copy("per-job"), "REFUSED", ["STATEMENT_INVALID"], ["R0"]),
    "check-copy-per-run-not-clean": ("the completion's checks ran on one copy for the whole "
                                     "run (per-run) and it says cleanCopy false: in its "
                                     "schema, and refused by R16 alone",
                                     s_check_copy("per-run", False), "REFUSED",
                                     ["NOT_CLEAN_COPY"], ["R0", "R16"]),
})
SETTLED.update({
    f"completion-failed-{code.lower().replace('_', '-')}": (
        f"the completion failed with the gate's own reason {code}, one of its failure "
        "reasons: the completion is in its schema and the verdict is COMPLETION_FAILED",
        s_failed_with(code), "REFUSED", ["COMPLETION_FAILED"], ["R0", "AR-3"])
    for code in ("LEFTOVERS_REMAIN", "SERVICE_MANAGER_REACHABLE", "TOO_MANY_ENTRIES")})
SETTLED.update({
    "completion-failed-enforcement-not-continuous": (
        "the completion failed with the gate's own reason ENFORCEMENT_NOT_CONTINUOUS and its "
        "enforcement block reports no gap: R21 takes the gate's report at its word, so the "
        "verdict carries ENFORCEMENT_NOT_CONTINUOUS beside COMPLETION_FAILED",
        s_failed_with("ENFORCEMENT_NOT_CONTINUOUS"), "REFUSED",
        ["COMPLETION_FAILED", "ENFORCEMENT_NOT_CONTINUOUS"], ["R0", "R21", "AR-3"])})
SETTLED.update({
    "negative-zero-float": ("the completion's payload with one more top-level member _x "
                            "written -0.0: not one strict JSON statement, refused at stage 1 "
                            "before its members are read",
                            h_stage(edit=_resigned_completion(
                                lambda p: p.replace(b"{", b'{"_x": -0.0, ', 1))),
                            "REFUSED", ["STATEMENT_INVALID"], ["RF-5", "AR-12"]),
    "plane-id-trailing-space": ("the plane id given with a space after it: not the form the "
                                "plane writes, so bad input (exit 6), never trimmed",
                                h_stage(args={"--plane-id": S.PLANE_ID + " "}),
                                "BAD_INPUT", [], ["CF-2", "CF-3"]),
})


# -- every claim value compared exactly, and the allow-lists' edges (VF-14) --------------------
# A claim the verdict reads is compared byte for byte (no letter case folded); the printable
# range of a Fulcio text is 0x20 to 0x7E, both ends included; the identity's characters are
# VF-8's. Each vector fails, or passes, for that one reason.

def _claim_edit(number: int, edit):
    """The claim .1.``number`` with its text changed by ``edit`` (bytes to bytes), still one
    UTF8String in its form."""
    return _claim_form(number, lambda s: _utf8(edit(s)))


def _exact_settled() -> dict:
    found = {}
    exact = {
        "8-upper-case-scheme": (8, lambda s: s.replace(b"https", b"HTTPS"),
                                "the token issuer with its scheme in upper case",
                                ["SIGNER_NOT_ALLOWED"], "R26"),
        "8-upper-case-host": (8, lambda s: s.replace(b"token", b"TOKEN"),
                              "the token issuer with a host label in upper case",
                              ["SIGNER_NOT_ALLOWED"], "R26"),
        "12-upper-case-owner": (12, lambda s: s.replace(b"example-org", b"Example-Org"),
                                "the repository address with its owner in another letter case",
                                ["REPOSITORY_MISMATCH"], "R7"),
        "10-upper-case": (10, lambda s: s.upper(),
                          "the build signer digest in upper-case hexadecimal",
                          ["SIGNER_NOT_ALLOWED"], "R26"),
        "20-upper-case": (20, lambda s: s.upper(), "the trigger in upper case",
                          ["TRIGGER_NOT_ALLOWED"], "R28"),
        "21-upper-case-owner": (21, lambda s: s.replace(b"example-org", b"Example-Org"),
                                "the run address with the repository owner in another letter "
                                "case", ["RUN_MISMATCH"], "R29"),
    }
    for name, (number, edit, what, codes, rule) in exact.items():
        found[f"certificate-fulcio-{name}"] = (
            f"public-good: the leaf certificate with {what}: in the claim's form, and compared "
            f"byte for byte with what {rule} wants, so refused for that alone",
            h_leaf(_claim_edit(number, edit)), "REFUSED", codes, [rule, "VF-14"])
    edges = {
        "2-del": ((2, b"push\x7f"), "the older extension .1.2 ending in DEL (0x7F)", False),
        "16-del": ((16, _utf8(b"https://example.org/x\x7f")),
                   "the extension .1.16 ending in DEL (0x7F)", False),
        "16-space-read": ((16, _utf8(b" ")), "the extension .1.16 one space (0x20), the "
                          "first printable character", True),
        "2-space-read": ((2, b" push"), "the older extension .1.2 beginning with a space "
                         "(0x20)", True),
        "16-tilde-read": ((16, _utf8(b"~")), "the extension .1.16 one tilde (0x7E), the last "
                          "printable character", True),
    }
    for name, (pair, what, read) in edges.items():
        found[f"certificate-fulcio-{name}"] = (
            f"public-good: the leaf certificate with {what}: "
            + ("inside the printable range, read" if read else
               "outside the printable range, refused at stage 2 by the verifier's own reader"),
            h_leaf(_fulcio_add(pair)), *(("ACCEPTED", []) if read else LEAF_REFUSED),
            ["VF-10", "VF-14"] + ([] if read else ["R1", "AR-12"]))
    for name, char in (("plus", "+"), ("tilde", "~"), ("colon", ":"), ("equals", "=")):
        found[f"certificate-identity-{name}-read"] = (
            f"public-good: the certificate's identity URI with {char!r} in its workflow's file "
            "name: in VF-8's form and read, then refused only because the completion's issuer "
            "id is the old identity (R7)",
            _identity(lambda u, c=char: u.replace("level2.yml", f"level{c}2.yml")),
            "REFUSED", ["REPOSITORY_MISMATCH"], ["VF-8", "R7"])
    return found



ISSUER_TEXT = b"ztip test-only mock public-good"


def _issuer(*parts) -> bytes:
    """An issuer name from (attribute, string tag, value) parts, one attribute per RDN."""
    D = _der()
    return D.seq(*(D.set_of(D.seq(D.oid(oid), D.tlv(tag, value))) for oid, tag, value in parts))


def _issuer_settled() -> dict:
    org, common = "2.5.4.10", "2.5.4.3"
    upper = ISSUER_TEXT.replace(b"mock", b"MOCK")
    names = {
        "upper-case": ("its common name with a word in upper case",
                       [(org, 0x0C, ISSUER_TEXT), (common, 0x0C, upper)]),
        "trailing-space": ("its common name ending in a space",
                           [(org, 0x0C, ISSUER_TEXT), (common, 0x0C, ISSUER_TEXT + b" ")]),
        "printable-string": ("its common name written as a PrintableString",
                             [(org, 0x0C, ISSUER_TEXT), (common, 0x13, ISSUER_TEXT)]),
        "reordered": ("its two attributes in the other order",
                      [(common, 0x0C, ISSUER_TEXT), (org, 0x0C, ISSUER_TEXT)]),
        "added-attribute": ("a third attribute added",
                            [(org, 0x0C, ISSUER_TEXT), (common, 0x0C, ISSUER_TEXT),
                             ("2.5.4.6", 0x13, b"US")]),
        "organisation-missing": ("its organisation attribute left out",
                                 [(common, 0x0C, ISSUER_TEXT)]),
    }
    return {
        f"certificate-issuer-name-{name}": (
            f"public-good: the leaf certificate, signed by the pinned authority's key, with "
            f"{what}: its issuer name is no longer byte for byte the subject of the issuing "
            "certificate, so the chain is refused before any library is asked (VF-6)",
            h_leaf(lambda parts=parts: {"tbs_edit": tbs_item(3, lambda v: _issuer(*parts))}),
            "REFUSED", ["SIGNATURE_INVALID"], ["VF-6", "VF-14"])
        for name, (what, parts) in names.items()}


SETTLED.update(_exact_settled())
SETTLED.update(_issuer_settled())


# -- the command line (VF-15) -------------------------------------------------------------------
# Each input the auditor gives is part of the protocol: a second contract, another receipt for
# another tree or repository, a missing witness key and the clock's range are judged the same
# way by every verifier, never ignored.

#: The revocation list's age, in whole days, at the latest clock VF-15 allows
#: (9999-12-31T23:59:59Z against the list's issuedOn of 2026-12-03T18:00:00Z).
AGE_AT_LAST_CLOCK = 2912106
STAMP = "%Y-%m-%dT%H:%M:%SZ"
OTHER_REPOSITORY_URI = "https://github.com/example-org/other-repo"


def c_contracts(route: str, alone: bool):
    """``route``'s passing receipt with the level-1 contract given beside its own contract,
    or (``alone``) instead of it."""
    def build(fmt):
        case = S.passing(route, fmt)
        extra = level1_contract()
        case["contracts"] = [extra] if alone else case["contracts"] + [extra]
        return {"case": case}
    return build


def c_contract_other_repository(alone: bool):
    """level-1, with the contract text of another repository beside its own, or alone."""
    def build(fmt):
        case = S.passing("level-1", fmt)
        doc = json.loads(case["contracts"][0])
        doc["repository"]["name"] = "example-org/other-repo"
        doc["repository"]["uri"] = "https://github.com/example-org/other-repo"
        other = (json.dumps(doc, indent=2) + "\n").encode()
        case["contracts"] = [other] if alone else case["contracts"] + [other]
        return {"case": case}
    return build


def c_other(route: str, *makers):
    """``route``'s passing receipt and one other receipt for each of ``makers`` (each a
    function of the format and this receipt's case giving the other receipt's bytes)."""
    def build(fmt):
        case = S.passing(route, fmt)
        files = {f"other-{n}": make(fmt, case) for n, make in enumerate(makers)}
        return {"case": case, "files": files, "args": {"--other-receipt": sorted(files)}}
    return build


def o_route(name: str):
    """The passing receipt of route ``name``: another tree."""
    return lambda fmt, case: S.assemble(S.passing(name, fmt))


def o_repository(fmt, case):
    """This receipt again, its acceptance for another repository."""
    other = copy.deepcopy(case)
    other["acceptance"]["predicate"]["resourceUri"] = OTHER_REPOSITORY_URI
    return S.assemble(other)


def o_at(minutes: int, result: str):
    """This receipt's tree and repository, accepted ``minutes`` after it with ``result``."""
    def make(fmt, case):
        when = (datetime.strptime(case["acceptance"]["predicate"]["timeVerified"], STAMP)
                + timedelta(minutes=minutes)).strftime(STAMP)
        return other_acceptance(case, when, result, S.chain_seq(case) + minutes)
    return make


def o_lines(fmt, case):
    """A file of one line more than a receipt may hold."""
    return b"{}\n" * 17


def c_args(route: str, args: dict, files: dict | None = None):
    def build(fmt):
        return {"case": S.passing(route, fmt), "args": dict(args), "files": dict(files or {})}
    return build


def _cli_settled() -> dict:
    found = {}
    for route in ("plane-witnessed", "public-good"):
        found[f"cli-contract-level-1-beside-{route}"] = (
            f"{route}: the level-1 contract is given beside the route's own: every contract "
            "text in hand is judged, and a level-2 contract text without the repository id "
            "and owner id is refused, never ignored", c_contracts(route, False), "REFUSED",
            ["REPOSITORY_MISMATCH"], ["R7", "VF-15"])
        found[f"cli-contract-level-1-alone-{route}"] = (
            f"{route}: only the level-1 contract is given: refused by R7 at stage 6 for a "
            "level-2 contract text without the repository id and owner id, before R10 looks "
            "for the named version", c_contracts(route, True), "REFUSED",
            ["REPOSITORY_MISMATCH"], ["R7", "AR-12", "VF-15"])
    for route, other in (("level-1", "public-good"), ("plane-witnessed", "public-good"),
                         ("public-good", "level-1")):
        found[f"cli-other-receipt-another-tree-{route}"] = (
            f"{route}: another receipt, plane-signed, for another tree ({other}'s) is given: "
            "it cannot be part of this tree's history and is refused, never left out",
            c_other(route, o_route(other)), "REFUSED", ["CONFLICTING_RECEIPTS"],
            ["R23", "VF-15"])
    found["cli-other-receipt-another-tree-twice-level-1"] = (
        "level-1: two other receipts for another tree: refused once, with one code",
        c_other("level-1", o_route("public-good"), o_route("plane-witnessed")), "REFUSED",
        ["CONFLICTING_RECEIPTS"], ["R23", "VF-15"])
    found["cli-other-receipt-another-repository-level-1"] = (
        "level-1: another receipt for this tree whose acceptance names another repository: "
        "refused, never left out", c_other("level-1", o_repository), "REFUSED",
        ["CONFLICTING_RECEIPTS"], ["R23", "VF-15"])
    found["cli-other-receipt-newest-passed-level-1"] = (
        "level-1: a FAILED acceptance one minute after this receipt's and a PASSED one two "
        "minutes after: the newest decides, and it is PASSED (passed after 1 failure)",
        c_other("level-1", o_at(1, "FAILED"), o_at(2, "PASSED")), "ACCEPTED", [],
        ["R23", "VF-15"])
    found["cli-other-receipt-line-cap-level-1"] = (
        "level-1: another receipt of 17 lines, one more than a receipt may hold: over a "
        "receipt's caps, as this receipt would be, so RECEIPT_TOO_LARGE",
        c_other("level-1", o_lines), "REFUSED", ["RECEIPT_TOO_LARGE"], ["R23", "VF-15"])
    for route in ("level-1", "public-good"):
        found[f"cli-now-last-second-{route}"] = (
            f"{route}: the verifier's clock is 9999-12-31T23:59:59Z, the last second VF-15 "
            "allows: every age is computed without overflow, and the revocation list is "
            f"{AGE_AT_LAST_CLOCK} days old, so not counted (PARTIAL; the report's "
            "revocationList.ageDays, which the runner does not compare, is that number)",
            c_args(route, {"--now": "9999-12-31T23:59:59Z"}), "PARTIAL", [], ["R3", "VF-15"])
    found["cli-now-before-1970"] = (
        "the verifier's clock is 1969-12-31T23:59:59Z, before the years VF-15 allows: bad "
        "input (exit 6)", c_args("level-1", {"--now": "1969-12-31T23:59:59Z"}), "BAD_INPUT",
        [], ["VF-15", "CF-2"])
    bad_values = {
        "repository-empty": ("--repository", "", "the repository's name is empty"),
        "repository-space-after": ("--repository", "example-org/example-repo ",
                                   "the repository's name has a space after it"),
        "repository-dash": ("--repository", "-x/y", "the repository's name begins with -, "
                            "given as its own argument"),
        "repository-uri-empty": ("--repository-uri", "", "the repository's address is empty"),
        "repository-uri-http": ("--repository-uri", "http://github.com/example-org/example-repo",
                                "the repository's address is http, not https"),
        "sigstore-root-empty": ("--sigstore-root", "", "the trusted root's path is empty"),
        "revocations-empty": ("--revocations", "", "the revocation list's path is empty"),
    }
    for name, (flag, value, what) in bad_values.items():
        found[f"cli-{name}"] = (
            f"{what}: not the input's one form (VF-15), so bad input (exit 6), never compared "
            "and never read as not given", c_args("level-1", {flag: value}), "BAD_INPUT", [],
            ["VF-15", "CF-2"])
    found["cli-check-output-twice"] = (
        "one check id given two kept outputs: bad input (exit 6)",
        c_args("level-1", {"--check-output": ["unit-tests=out", "unit-tests=out"]},
               {"out": b"output\n"}), "BAD_INPUT", [], ["VF-15", "CF-2"])
    found["cli-witness-key-missing"] = (
        "plane-witnessed: neither the witness key nor its id is given: an input the route "
        "needs is not given, so its lines are not checked (INCOMPLETE), never a bad signature",
        c_args("plane-witnessed", {"--witness-key": None, "--witness-key-id": None}),
        "INCOMPLETE", [], ["R2", "VF-15"])
    found["cli-witness-key-missing-partial"] = (
        "plane-witnessed: no witness key, with --partial: PARTIAL",
        c_args("plane-witnessed", {"--witness-key": None, "--witness-key-id": None,
                                   "--partial": True}), "PARTIAL", [], ["R2", "VF-15"])
    return found


SETTLED.update(_cli_settled())


# -- the pinned key ids, exact values and every command-line row ---------------------------------
# A checker that skips one of these comparisons, or reads one of these rows otherwise, passes
# no other vector: each case below fails for that one reason.

def c_key(route: str, flag: str, secret: bytes):
    """``route``'s passing receipt with the key file of ``flag`` holding the public key of
    ``secret``, the id given beside it still the real one."""
    def build(fmt):
        return {"case": S.passing(route, fmt), "args": {flag: "key"},
                "files": {"key": S.public_pem(secret)}}
    return build


def c_forged(fmt):
    """Level 1 made end to end by a stranger: enrollment, acceptance and revocation list signed
    by the stranger's key, the stranger's public key given as the plane's key, and the real
    plane's id beside it."""
    case = S.passing("level-1", fmt)
    receipt = S.assemble(case, signers={"enrollment": (S.STRANGER,),
                                        "acceptance": (S.STRANGER,)})
    return {"case": case, "receipt": receipt, "args": {"--plane-key": "key",
                                                       "--revocations": "list"},
            "files": {"key": S.public_pem(S.STRANGER),
                      "list": S.revocation_list(signer=S.STRANGER, subject_key=S.STRANGER)}}


def c_edit(route: str, edit):
    """``route``'s passing receipt with ``edit`` applied to its case, signed again."""
    def build(fmt):
        case = S.passing(route, fmt)
        edit(case)
        return {"case": case}
    return build


def _set_path(*path_and_value):
    *path, value = path_and_value

    def edit(case):
        doc = case
        for key in path[:-1]:
            doc = doc[key]
        doc[path[-1]] = value(doc[path[-1]]) if callable(value) else value
    return edit


ACCEPTANCE_HOST_UPPER = "https://GitHub.com/example-org/example-repo"
UPPER_OWNER_URI = "https://github.com/Example-Org/example-repo"


def c_contract_copy(route: str, change):
    """``route``'s passing receipt with its named contract given, and beside it a copy of
    that contract whose repository ``change`` rewrites (never named by the receipt)."""
    def build(fmt):
        case = S.passing(route, fmt)
        doc = json.loads(case["contracts"][0])
        change(doc["repository"])
        case["contracts"] = case["contracts"] + [(json.dumps(doc, indent=2) + "\n").encode()]
        return {"case": case}
    return build


def o_repository_upper(fmt, case):
    """This receipt again, its acceptance naming the repository with its owner upper case,
    one seq later and linked to this one: only the address keeps it from counting."""
    other = copy.deepcopy(case)
    other["acceptance"]["predicate"]["resourceUri"] = UPPER_OWNER_URI
    S.set_chain(other, S.chain_seq(case) + 1, S.acceptance_digest(S.assemble(case)))
    return S.assemble(other)


def o_witness_signed(fmt, case):
    """This receipt again, its acceptance line signed by the witness key, not the plane's."""
    return S.assemble(copy.deepcopy(case), signers={"acceptance": (S.WITNESS,)})


def o_cap_plus_one(fmt, case):
    """A file of exactly one byte more than a receipt may hold, its lines within the line cap."""
    from ztip.v2.limits import MAX_RECEIPT_BYTES
    line = b" " * (MAX_LINE_BYTES - 1) + b"\n"
    whole, left = [], MAX_RECEIPT_BYTES + 1
    while left > len(line):
        whole.append(line)
        left -= len(line)
    whole.append(b" " * left)
    return b"".join(whole)


def flat(args: dict) -> list[str]:
    """The flags of ``args`` as one command line, in their order (a list repeats the flag)."""
    out: list[str] = []
    for flag, value in args.items():
        if value is True:
            out.append(flag)
            continue
        for item in value if isinstance(value, list) else [value]:
            out += [flag, item]
    return out


def c_argv(route: str, make, *, receipt_name=None):
    """``route``'s passing receipt given on a command line of its own: ``make(args, receipt)``
    returns the arguments, every path relative to the vectors folder (the runner's working
    folder). ``receipt_name(fmt)`` puts the receipt at that name in the folder's top."""
    def build(fmt):
        built = {"case": S.passing(route, fmt), "argv": make}
        if receipt_name:
            built["receipt_name"] = receipt_name(fmt)
        return built
    return build


def flat_equals(args: dict) -> list[str]:
    """:func:`flat`, each flag and its value one argument, ``--flag=VALUE``."""
    out: list[str] = []
    for flag, value in args.items():
        if value is True:
            out.append(flag)
            continue
        out += [f"{flag}={item}" for item in (value if isinstance(value, list) else [value])]
    return out


def c_argv_receipt(route: str, make, receipt: bytes):
    """:func:`c_argv` with the receipt file's bytes ``receipt``."""
    def build(fmt):
        built = c_argv(route, make)(fmt)
        built["receipt"] = receipt
        return built
    return build


def c_plain(route: str, make, which: str = "help"):
    """:func:`c_argv` for a command line that prints help (``which`` ``help``) or version
    text (``version``): the runner holds its exit code, that it prints something other than
    a JSON object, and which text it is (help's first line begins ``usage:``; the version is
    one line that does not)."""
    def build(fmt):
        built = c_argv(route, make)(fmt)
        built["plain_text"] = which
        return built
    return build


def c_display(make):
    def build(fmt):
        built = make(fmt)
        built["display"] = True
        return built
    return build


def _without(args: dict, *flags: str) -> dict:
    return {k: v for k, v in args.items() if k not in flags}


def c_args_tree(route: str, args: dict):
    """:func:`c_args`, where ``--tree`` given as ``UPPER`` is the route's own tree in upper
    case."""
    def build(fmt):
        case = S.passing(route, fmt)
        given = dict(args)
        if given.get("--tree") == "UPPER":
            given["--tree"] = case["tree"].upper()
        return {"case": case, "args": given}
    return build


def _dash_name(fmt: str) -> str:
    return "-1" if fmt == "sha1" else "-2"


def _cli_rows_settled() -> dict:
    found = {}
    found["cli-plane-key-other-id"] = (
        "the plane key file holds another key (a stranger's) while --plane-key-id is the real "
        "plane's id: the file is not the key its id names, so bad input, and nothing the "
        "stranger signed is read", c_key("level-1", "--plane-key", S.STRANGER), "BAD_INPUT",
        [], ["VF-15", "CF-2"])
    found["cli-plane-key-other-id-forged"] = (
        "level 1 made end to end by a stranger (enrollment, acceptance and revocation list "
        "signed by the stranger, the stranger's key given as the plane's key) beside the real "
        "plane's id: bad input; a checker that does not compare the key with its id accepts it",
        c_forged, "BAD_INPUT", [], ["VF-15", "CF-2"])
    found["cli-witness-key-other-id"] = (
        "plane-witnessed: the witness key file holds another key (a stranger's) while "
        "--witness-key-id is the real witness key's id: bad input",
        c_key("plane-witnessed", "--witness-key", S.STRANGER), "BAD_INPUT", [],
        ["VF-15", "CF-2"])
    for route in ("level-1", "early-warning"):
        found[f"exact-enrollment-gate-id-upper-case-{route}"] = (
            f"{route}: the enrollment's gate id is upper case, the completion's issuer names it "
            "in lower case: compared byte for byte (R7), so another gate",
            c_edit(route, _set_path("enrollment", "predicate", "gate", "id",
                                    lambda v: v.upper())),
            "REFUSED", ["REPOSITORY_MISMATCH"], ["R7"])
    for route in ("level-1", "plane-witnessed"):
        found[f"exact-acceptance-resource-uri-host-upper-case-{route}"] = (
            f"{route}: the acceptance's resourceUri names the host in another letter case: "
            "compared byte for byte (R22)",
            c_edit(route, _set_path("acceptance", "predicate", "resourceUri",
                                    ACCEPTANCE_HOST_UPPER)),
            "REFUSED", ["ACCEPTANCE_MISMATCH"], ["R22"])
    for claim, name in (("sourceRepositoryIdentifier", "repository-id"),
                        ("sourceRepositoryOwnerIdentifier", "owner-id")):
        found[f"exact-witness-{name}-leading-zero"] = (
            f"plane-witnessed: the witness claims' {claim} has a leading zero: the same number, "
            "but ids are compared as text, byte for byte (R7)",
            c_edit("plane-witnessed", _set_path("witness", "predicate", "claims", claim,
                                                lambda v: "0" + v)),
            "REFUSED", ["REPOSITORY_MISMATCH"], ["R7"])
    copies = {
        "address-upper-case": ("address", lambda r: r.update(uri=UPPER_OWNER_URI)),
        "address-trailing-slash": ("address", lambda r: r.update(uri=r["uri"] + "/")),
        "name-upper-case": ("name", lambda r: r.update(name="Example-Org/example-repo")),
    }
    for route in ("level-1", "plane-witnessed", "public-good"):
        for what, (part, change) in copies.items():
            found[f"exact-contract-copy-{what}-{route}"] = (
                f"{route}: beside the named contract, a copy whose repository {part} is "
                "written another way: another repository's contract, judged and refused (R7)",
                c_contract_copy(route, change), "REFUSED", ["REPOSITORY_MISMATCH"],
                ["R7", "VF-15"])
        found[f"exact-other-receipt-owner-upper-case-{route}"] = (
            f"{route}: another receipt for this tree whose acceptance names the repository's "
            "owner in upper case: another repository, compared byte for byte (R23)",
            c_other(route, o_repository_upper), "REFUSED", ["CONFLICTING_RECEIPTS"],
            ["R23", "VF-15"])
    found["exact-completion-nonce-upper-case"] = (
        "level-1: the completion's nonce in upper case: not the acceptance's nonce (R22), "
        "compared byte for byte", c_edit("level-1", _set_path(
            "completion", "predicate", "nonce", lambda v: v.upper())),
        "REFUSED", ["ACCEPTANCE_MISMATCH"], ["R22"])
    found["exact-acceptance-nonce-upper-case"] = (
        "level-1: the acceptance's nonce in upper case: not the completion's nonce (R22), "
        "compared byte for byte", c_edit("level-1", _set_path(
            "acceptance", "predicate", ZTIP + "nonce", lambda v: v.upper())),
        "REFUSED", ["ACCEPTANCE_MISMATCH"], ["R22"])
    found["exact-completion-issuer-host-upper-case"] = (
        "plane-witnessed: the completion's issuer id names the host in upper case: compared "
        "byte for byte with the signing workflow (R7)",
        c_edit("plane-witnessed", _set_path(
            "completion", "predicate", "issuer", "id",
            lambda v: v.replace("https://github.com/", "https://GitHub.com/", 1))),
        "REFUSED", ["REPOSITORY_MISMATCH"], ["R7"])
    found["cli-other-receipt-two-cannot-count-level-1"] = (
        "level-1: two other receipts that cannot count, one over the line cap and one whose "
        "acceptance the witness key signed: every such receipt is reported (R23, first step)",
        c_other("level-1", o_lines, o_witness_signed), "REFUSED",
        ["RECEIPT_TOO_LARGE", "SIGNATURE_INVALID"], ["R23", "VF-15"])
    found["cli-other-receipt-cap-plus-one-level-1"] = (
        "level-1: another receipt of exactly one byte over a receipt's byte cap, every line "
        "within the line cap: RECEIPT_TOO_LARGE (R23, first step)",
        c_other("level-1", o_cap_plus_one), "REFUSED", ["RECEIPT_TOO_LARGE"],
        ["R23", "VF-15"])

    def zeros(args):
        return "0" * len(args["--tree"])
    argv_cases = {
        "tree-twice": ("--tree is given twice, another tree first and the right one last: a "
                       "single-valued flag twice is bad input, never the last one read",
                       lambda a, r: [r] + flat(_without(a, "--tree"))
                       + ["--tree", zeros(a), "--tree", a["--tree"]], None),
        "tree-abbreviated": ("--tre is given for --tree: flags are written in full",
                             lambda a, r: [r] + flat(_without(a, "--tree"))
                             + ["--tre", a["--tree"]], None),
        "partial-twice": ("--partial is given twice: a switch twice is bad input",
                          lambda a, r: [r] + flat(a) + ["--partial", "--partial"], None),
        "receipt-dash-number": ("the receipt is a file whose name begins with - and reads as "
                                "a number, given without --: bad input (a name that begins "
                                "with - is a receipt only after --)",
                                lambda a, r: flat(a) + [r], _dash_name),
        "flag-after-end-of-options": ("--partial after --: after the end of the options every "
                                      "argument is a receipt, so a second receipt, bad input",
                                      lambda a, r: flat(a) + ["--", r, "--partial"], None),
    }
    for name, (what, make, named) in argv_cases.items():
        found[f"cli-{name}"] = (what, c_argv("level-1", make, receipt_name=named),
                                "BAD_INPUT", [], ["VF-15", "CF-2"])
    found["cli-receipt-dash-number-after-end"] = (
        "the receipt is a file whose name begins with - and reads as a number, given after "
        "--, the end of the options: it is the receipt, and level 1 passes",
        c_argv("level-1", lambda a, r: flat(a) + ["--", r], receipt_name=_dash_name),
        "ACCEPTED", [], ["VF-15", "CF-2"])
    for route in ("early-warning", "level-1", "plane-witnessed", "public-good", "github"):
        verdict = "INCOMPLETE" if route == "github" else "ACCEPTED"
        found[f"cli-end-of-options-{route}"] = (
            f"{route}: every flag, then --, then the receipt: -- ends the options, and the "
            "verdict is the route's own", c_argv(route, lambda a, r: flat(a) + ["--", r]),
            verdict, [], ["VF-15", "CF-2"])
    bad_values = {
        "now-offset": ({"--now": "2026-12-03T19:00:00+00:00"}, "level-1",
                       "--now ends in +00:00, not Z"),
        "revocation-max-age-over": ({"--revocation-max-age": "36501"}, "level-1",
                                    "--revocation-max-age is one day over its range"),
        "tree-upper-case": ({"--tree": "UPPER"}, "level-1", "--tree is upper-case hex"),
        "repository-id-21-digits": ({"--repository-id": "1" * 21}, "level-1",
                                    "--repository-id has 21 digits, one more than its form"),
        "witness-key-without-id": ({"--witness-key-id": None}, "plane-witnessed",
                                   "plane-witnessed: --witness-key is given without its id"),
        "witness-key-id-without-key": ({"--witness-key": None}, "plane-witnessed",
                                       "plane-witnessed: --witness-key-id is given without the "
                                       "key"),
        "witness-key-without-id-level-1": ({"--witness-key-id": None}, "level-1",
                                           "level-1: --witness-key is given without its id"),
    }
    for name, (args, route, what) in bad_values.items():
        found[f"cli-{name}"] = (
            f"{what}: not the input's one form (VF-15), so bad input, never compared and never "
            "read as not given", c_args_tree(route, args), "BAD_INPUT", [], ["VF-15", "CF-2"])
    return found


SETTLED.update(_cli_rows_settled())


# -- every cell of the command-line table (VF-15): one vector each ------------------------------

def _again(flag: str):
    """The command line with ``flag`` given a second time, with the same value."""
    def make(a, r):
        value = a[flag]
        return [r] + flat(a) + ([flag] if value is True else [flag, value])
    return make


OTHER_TREE_SHA1 = "0" * 40
OTHER_PLANE_ID = "urn:uuid:00000000-0000-4000-8000-000000000000"


def c_tree_other(route: str):
    def build(fmt):
        case = S.passing(route, fmt)
        return {"case": case, "args": {"--tree": "0" * len(case["tree"])}}
    return build


def c_commit(route: str, how: str):
    """``route``'s passing receipt given ``--commit``: another commit, or its own commit in
    upper case."""
    def build(fmt):
        case = S.passing(route, fmt)
        commit = case.get("commit") or "1" * len(case["tree"])
        value = {"upper": commit.upper(), "same": commit}.get(how, "f" * len(commit))
        return {"case": case, "args": {"--commit": value}}
    return build


def c_pair(route: str, flag: str, secret: bytes):
    """``route``'s passing receipt with the key pair of ``flag`` another one: a stranger's key
    and that key's own id."""
    def build(fmt):
        return {"case": S.passing(route, fmt),
                "args": {flag: "key", flag + "-id": S.key_id(secret)},
                "files": {"key": S.public_pem(secret)}}
    return build


def _cell_settled() -> dict:
    found = {}
    proves = ["VF-15", "CF-2"]
    bad = "BAD_INPUT"
    found["cli-receipt-missing"] = (
        "no receipt is given, only the flags: bad input",
        c_argv("level-1", lambda a, r: flat(a)), bad, [], proves)
    found["cli-receipt-twice"] = (
        "the receipt is given twice: a second receipt, bad input",
        c_argv("level-1", lambda a, r: [r] + flat(a) + [r]), bad, [], proves)
    found["cli-receipt-folder"] = (
        "the receipt names a folder: not a regular file, bad input",
        c_argv("level-1", lambda a, r: ["receipts"] + flat(a)), bad, [], proves)
    for flag, route in (("--plane-id", "level-1"), ("--plane-key", "level-1"),
                        ("--plane-key-id", "level-1"), ("--repository", "level-1"),
                        ("--repository-uri", "level-1")):
        name = flag.lstrip("-")
        found[f"cli-{name}-missing"] = (
            f"{flag} is not given: a required input, so bad input",
            c_args(route, {flag: None}), bad, [], proves)
    twice = (("--plane-id", "level-1"), ("--plane-key", "level-1"), ("--plane-key-id", "level-1"),
             ("--repository", "level-1"), ("--repository-uri", "level-1"),
             ("--repository-id", "level-1"), ("--commit", "plane-witnessed"),
             ("--witness-key", "plane-witnessed"), ("--sigstore-root", "public-good"),
             ("--sigstore-test-instance", "public-good"), ("--revocations", "level-1"),
             ("--revocation-max-age", "level-1"), ("--now", "level-1"), ("--debug", "level-1"))
    for flag, route in twice:
        name = flag.lstrip("-")
        extra = {"--commit": None, "--revocation-max-age": "7", "--debug": True}
        if flag in extra:
            def build_for(route=route, flag=flag, value=extra[flag]):
                def build(fmt):
                    built = c_argv(route, _again(flag))(fmt)
                    if flag == "--commit":
                        case = built["case"]
                        built["args"] = {"--commit": case.get("commit")}
                    else:
                        built["args"] = {flag: value}
                    return built
                return build
            maker = build_for()
        else:
            maker = c_argv(route, _again(flag))
        found[f"cli-{name}-twice"] = (
            f"{flag} is given twice with the same value: a single-valued flag, or a switch, "
            "given twice is bad input", maker, bad, [], proves)
    found["cli-plane-id-other"] = (
        "--plane-id names another plane: no key of the vectors' revocation list is that "
        "plane's, so the list does not count for it and the acceptance is refused at stage 5",
        c_args("level-1", {"--plane-id": OTHER_PLANE_ID}), "REFUSED", ["KEY_REVOKED"],
        ["VF-15", "R3"])
    found["cli-plane-key-other-pair"] = (
        "the plane key and its id are another key pair (a stranger's): no line the plane "
        "signed verifies, nor does its revocation list",
        c_pair("level-1", "--plane-key", S.STRANGER), "REFUSED",
        ["KEY_REVOKED", "SIGNATURE_INVALID"], ["VF-15", "R2", "R3"])
    found["cli-witness-key-other-pair"] = (
        "plane-witnessed: the witness key and its id are another key pair (a stranger's): the "
        "witness line does not verify", c_pair("plane-witnessed", "--witness-key", S.STRANGER),
        "REFUSED", ["SIGNATURE_INVALID"], ["VF-15", "R2"])
    found["cli-repository-other"] = (
        "--repository names another repository: REPOSITORY_MISMATCH (R7, stage 6)",
        c_args("level-1", {"--repository": "example-org/other-repo"}), "REFUSED",
        ["REPOSITORY_MISMATCH"], ["VF-15", "R7"])
    found["cli-repository-uri-other"] = (
        "--repository-uri names another repository: R7 and R22 refuse (stage 6)",
        c_args("level-1", {"--repository-uri": OTHER_REPOSITORY_URI}), "REFUSED",
        ["ACCEPTANCE_MISMATCH", "REPOSITORY_MISMATCH"], ["VF-15", "R7", "R22"])
    found["cli-repository-id-other"] = (
        "plane-witnessed: --repository-id names another repository's id: REPOSITORY_MISMATCH "
        "(the contract's, R7) and ACCEPTANCE_MISMATCH (the acceptance chain's, R22)",
        c_args("plane-witnessed", {"--repository-id": "100002"}), "REFUSED",
        ["ACCEPTANCE_MISMATCH", "REPOSITORY_MISMATCH"], ["VF-15", "R7", "R22"])
    found["cli-repository-id-missing-plane-witnessed"] = (
        "plane-witnessed: --repository-id is not given: at level 2 the id is needed, so "
        "REPOSITORY_MISMATCH", c_args("plane-witnessed", {"--repository-id": None}), "REFUSED",
        ["REPOSITORY_MISMATCH"], ["VF-15", "R7"])
    found["cli-contract-missing"] = (
        "no contract is given: the named version is not in hand (R10)",
        c_args("level-1", {"--contract": None}), "REFUSED", ["POLICY_NOT_PUBLISHED"],
        ["VF-15", "R10"])
    found["cli-contract-twice"] = (
        "the same contract text is given twice: one text, and level 1 passes",
        c_argv("level-1", lambda a, r: [r] + flat(a) + ["--contract", a["--contract"][0]]),
        "ACCEPTED", [], ["VF-15", "CF-1"])
    found["cli-tree-missing"] = (
        "--tree is not given: R6 is not checked, so at best INCOMPLETE",
        c_args("level-1", {"--tree": None}), "INCOMPLETE", [], ["VF-15", "R6"])
    found["cli-tree-other"] = (
        "--tree names another tree: SUBJECT_MISMATCH (R6, stage 7)",
        c_tree_other("level-1"), "REFUSED", ["SUBJECT_MISMATCH"], ["VF-15", "R6"])
    found["cli-commit-upper-case"] = (
        "plane-witnessed: --commit is upper-case hex: not its form, bad input",
        c_commit("plane-witnessed", "upper"), bad, [], proves)
    found["cli-commit-other-plane-witnessed"] = (
        "plane-witnessed: --commit names another commit: SUBJECT_MISMATCH (stage 7)",
        c_commit("plane-witnessed", "other"), "REFUSED", ["SUBJECT_MISMATCH"], ["VF-15"])
    found["cli-commit-other-level-1"] = (
        "level-1: --commit names any commit: below level 2 no commit is named and it is not "
        "read, so level 1 passes", c_commit("level-1", "other"), "ACCEPTED", [], ["VF-15"])
    found["cli-sigstore-root-missing-public-good"] = (
        "public-good: --sigstore-root is not given: the certificate is not verified, so at best "
        "INCOMPLETE", c_args("public-good", {"--sigstore-root": None}), "INCOMPLETE", [],
        ["VF-15"])
    found["cli-sigstore-test-instance-missing-public-good"] = (
        "public-good: --sigstore-test-instance is not given: the stand-in instance is not "
        "pinned and its certificate is refused at stage 2 (VF-9)",
        c_args("public-good", {"--sigstore-test-instance": None}), "REFUSED",
        ["ENVELOPE_INVALID"], ["VF-15", "VF-9"])
    found["cli-sigstore-test-instance-value"] = (
        "--sigstore-test-instance=yes: a switch with a value, bad input",
        c_argv("public-good", lambda a, r: [r] + flat(_without(a, "--sigstore-test-instance"))
               + ["--sigstore-test-instance=yes"]), bad, [], proves)
    found["cli-partial-value"] = (
        "--partial=yes: a switch with a value, bad input",
        c_argv("level-1", lambda a, r: [r] + flat(a) + ["--partial=yes"]), bad, [], proves)
    found["cli-check-output-no-equals"] = (
        "--check-output without ID=: not its form, bad input",
        c_args("level-1", {"--check-output": ["out"]}, {"out": b"output\n"}), bad, [], proves)
    found["cli-other-receipt-same-twice-level-1"] = (
        "level-1: the same other receipt (a PASSED acceptance one minute later) given twice: "
        "each copy counts once, and level 1 passes",
        c_other("level-1", o_at(1, "PASSED"), o_at(1, "PASSED")), "ACCEPTED", [],
        ["R23", "VF-15"])
    found["cli-debug-pass"] = (
        "--debug given: it changes only what an internal error prints, and level 1 passes",
        c_args("level-1", {"--debug": True}), "ACCEPTED", [], ["VF-15", "CF-1"])
    return found


SETTLED.update(_cell_settled())


def o_junk(minutes: int, result: str):
    """``o_at``'s receipt with a line before it that is no envelope and no bundle."""
    return lambda fmt, case: b"not a receipt line\n" + o_at(minutes, result)(fmt, case)


def s_check_output_matches(fmt):
    case = S.level1(fmt)
    kept = b"lint: 0 problems\n"
    case["completion"]["predicate"]["checks"][1]["outputDigest"] = {
        "sha256": hashlib.sha256(kept).hexdigest()}
    return {"case": case, "files": {"lint-output": kept},
            "args": {"--check-output": "lint=lint-output"}}


def s_check_output_not_supplied(fmt):
    built = s_check_output_matches(fmt)
    return {"case": built["case"]}


def s_tightened_current_first(fmt):
    built = v_contract_tightened(fmt)
    built["case"]["contracts"].reverse()
    return built


def s_no_own_acceptance(fmt):
    built = c_other("level-1", o_route("public-good"))(fmt)
    data = S.assemble(built["case"])
    built["receipt"] = b"".join(line + b"\n" for line in data.split(b"\n")[:2])
    return built


def _direction_settled() -> dict:
    """Vectors that give a statement the direction its other vectors lack: every statement
    has a vector that is accepted and one that is not (conformance.md)."""
    return {
        "check-output-matches": (
            "the lint check kept its output and the output supplied is that output: R25 "
            "compares it and it holds, accepted", s_check_output_matches, "ACCEPTED", [],
            ["R25"]),
        "cli-check-output-missing": (
            "the lint check kept its output and no output is supplied: that output is not "
            "compared, R25 is not checked, so at best INCOMPLETE",
            s_check_output_not_supplied, "INCOMPLETE", [], ["R25", "VF-15"]),
        "cli-revocations-other-plane": (
            "--revocations is a list another key signed, for another plane's key: not the "
            "plane's list, so revocation is refused, never left out",
            c_args("level-1", {"--revocations": "list"},
                   {"list": S.revocation_list(signer=S.STRANGER, subject_key=S.STRANGER)}),
            "REFUSED", ["KEY_REVOKED"], ["R3", "VF-15"]),
        "cli-commit-given-plane-witnessed": (
            "plane-witnessed with --commit, the commit the acceptance records: accepted",
            c_commit("plane-witnessed", "same"), "ACCEPTED", [], ["VF-15"]),
        "cli-revocation-max-age-given": (
            "--revocation-max-age 30, the list a few hours old: counted, accepted",
            c_args("level-1", {"--revocation-max-age": "30"}), "ACCEPTED", [], ["R3", "VF-15"]),
        "contract-tightened-current-listed-first": (
            "two contract versions are given, the current one first, and the current one "
            "tightens the version the completion names: which is current comes from the "
            "plane's signed acceptance, never from the order, so refused",
            s_tightened_current_first, "REFUSED", ["CONTRACT_TIGHTENED"], ["AR-10", "R11"]),
        "cli-other-receipt-no-own-acceptance-level-1": (
            "level-1 without its acceptance line, and another receipt for another tree: "
            "nothing to order, so R23 is not checked and adds no code",
            s_no_own_acceptance, "REFUSED", ["ACCEPTANCE_MISSING"], ["AR-14", "R22", "R23"]),
        "cli-other-receipt-junk-line-passed-level-1": (
            "level-1: another receipt whose first line is no envelope and no bundle, then a "
            "PASSED acceptance a minute after this receipt's: only the acceptance line is "
            "read, so it counts, and the newest is PASSED",
            c_other("level-1", o_junk(1, "PASSED")), "ACCEPTED", [], ["AR-19", "R23"]),
        "cli-other-receipt-junk-line-failed-level-1": (
            "level-1: another receipt whose first line is no envelope and no bundle, then a "
            "FAILED acceptance a minute after this receipt's: only the acceptance line is "
            "read, so it counts, and the tree's newest decision is FAILED",
            c_other("level-1", o_junk(1, "FAILED")), "REFUSED", ["TREE_DECIDED_FAILED"],
            ["AR-19", "R23"]),
    }


SETTLED.update(_direction_settled())


# -- R16: the limits the code reads, at the limit and one past it ----------------------------

#: The route each line kind's limit vectors use.
LIMIT_LINE_ROUTE = {"enrollment": "level-1", "completion": "level-1",
                    "witness": "plane-witnessed", "acceptance": "level-1"}
LIMIT_LINES = ("enrollment", "completion", "witness", "acceptance")
#: TEST ONLY: extra signers, published here, so an envelope can carry many signatures.
EXTRA_SIGNERS = [hashlib.sha256(b"ztip test-only extra signer %d" % n).digest()
                 for n in range(32)]


def _role_key(kind: str) -> bytes:
    return {"enrollment": S.PLANE, "completion": S.GATE, "witness": S.WITNESS,
            "acceptance": S.PLANE}[kind]


def _padded(n: int):
    """A line edit: blanks after the envelope's opening brace, so the line (without its LF)
    is exactly ``n`` bytes. JSON allows the blanks; the signature covers the payload."""
    def edit(line: bytes) -> bytes:
        assert len(line) <= n, (len(line), n)
        return b"{" + b" " * (n - len(line)) + line[1:]
    return edit


def lim_line(kind: str, n: int):
    def build(fmt):
        case = S.passing(LIMIT_LINE_ROUTE[kind], fmt)
        return {"case": case, "receipt": S.assemble(case, edit={kind: _padded(n)})}
    return build


def lim_receipt(last: int):
    """plane-witnessed, its three lines of ``MAX_LINE_BYTES - 1`` bytes, and one more line,
    an empty object padded with blanks to ``last`` bytes: with their LFs, the file is
    ``3 * MAX_LINE_BYTES + last + 1`` bytes."""
    def build(fmt):
        case = S.passing("plane-witnessed", fmt)
        edit = {k: _padded(MAX_LINE_BYTES - 1) for k in ("completion", "witness", "acceptance")}
        extra = b"{" + b" " * (last - 2) + b"}"
        return {"case": case, "receipt": S.assemble(case, edit=edit, extra_lines=(extra,))}
    return build


def lim_signatures(kind: str, n: int):
    def build(fmt):
        case = S.passing(LIMIT_LINE_ROUTE[kind], fmt)
        keys = (_role_key(kind),) + tuple(EXTRA_SIGNERS[:n - 1])
        return {"case": case, "receipt": S.assemble(case, signers={kind: keys})}
    return build


def lim_lines(n: int):
    """level-1, and lines ``{}`` after it to ``n`` lines in all."""
    def build(fmt):
        case = S.passing("level-1", fmt)
        return {"case": case, "receipt": S.assemble(case, extra_lines=(b"{}",) * (n - 3))}
    return build


def lim_revocation_signatures(n: int):
    def build(fmt):
        case = S.passing("level-1", fmt)
        line = json.loads(S.revocation_list())
        payload = base64.b64decode(line["payload"])
        data = S.compact(S.envelope(payload, S.PLANE, *EXTRA_SIGNERS[:n - 1],
                                    payload_type=line["payloadType"])) + b"\n"
        return {"case": case, "files": {"list": data}, "args": {"--revocations": "list"}}
    return build


def lim_contract(n: int):
    """level-1, its contract text followed by blanks to exactly ``n`` bytes, named by the
    completion and the acceptance."""
    def build(fmt):
        case = S.passing("level-1", fmt)
        text = case["contracts"][0]
        S._set_contract(case, text + b" " * (n - len(text)))
        return {"case": case}
    return build


def lim_revocations(n: int):
    def build(fmt):
        case = S.passing("level-1", fmt)
        data = S.revocation_list()
        data = b"{" + b" " * (n - len(data)) + data[1:]
        return {"case": case, "files": {"list": data}, "args": {"--revocations": "list"}}
    return build


def lim_key(flag: str, route: str, secret: bytes, n: int):
    def build(fmt):
        pem = S.public_pem(secret)
        return {"case": S.passing(route, fmt), "files": {"key.pem": pem + b"\n" * (n - len(pem))},
                "args": {flag: "key.pem"}}
    return build


def lim_root(n: int):
    def build(fmt):
        root = SHARED["trust/public-good-trusted-root.json"]
        return {"case": S.passing("public-good", fmt),
                "files": {"root.json": root + b" " * (n - len(root))},
                "args": {"--sigstore-root": "root.json"}}
    return build


def lim_output(n: int):
    """level-1, its first check's output kept: ``n`` bytes, and the completion names their
    digest."""
    def build(fmt):
        case = S.passing("level-1", fmt)
        check = case["completion"]["predicate"]["checks"][0]
        data = b"x" * n
        check["outputDigest"] = {"sha256": S.sha256(data)}
        return {"case": case, "files": {"out": data},
                "args": {"--check-output": [f"{check['id']}=out"]}}
    return build


def lim_profile(value: int, contract_too: bool):
    def build(fmt):
        case = S.passing("level-1", fmt)
        case["completion"]["predicate"]["issuer"]["profile"] = \
            min(value, LIMITS.MAX_EXACT_INTEGER) if contract_too else value
        if contract_too:
            doc = json.loads(case["contracts"][0])
            doc["minIssuerProfile"] = value
            S._set_contract(case, (json.dumps(doc, indent=2) + "\n").encode())
        return {"case": case}
    return build


def lim_now(seconds_from_verified: int, *, partial: bool, revocations: bool):
    def build(fmt):
        case = S.passing("level-1", fmt)
        verified = datetime.strptime(case["acceptance"]["predicate"]["timeVerified"], STAMP)
        args = {"--now": (verified + timedelta(seconds=seconds_from_verified)).strftime(STAMP)}
        if partial:
            args["--partial"] = True
        if not revocations:
            args["--revocations"] = None
        return {"case": case, "args": args}
    return build


def lim_list_age(seconds: int):
    """level-1, the verifier's clock ``seconds`` after the revocation list was issued."""
    def build(fmt):
        case = S.passing("level-1", fmt)
        issued = datetime.strptime("2026-12-03T18:00:00Z", STAMP)
        return {"case": case, "args": {"--now": (issued + timedelta(seconds=seconds))
                                       .strftime(STAMP)}}
    return build


def lim_default_nonce(seconds: int):
    """level-1, its contract without ``nonceLifetimeMinutes`` (so the default lifetime), the
    nonce issued ``seconds`` before the plane verified the completion."""
    def build(fmt):
        case = S.passing("level-1", fmt)
        doc = json.loads(case["contracts"][0])
        del doc["nonceLifetimeMinutes"]
        S._set_contract(case, (json.dumps(doc, indent=2) + "\n").encode())
        acceptance = case["acceptance"]["predicate"]
        verified = datetime.strptime(acceptance["timeVerified"], STAMP)
        acceptance[ZTIP + "nonceIssuedOn"] = (verified - timedelta(seconds=seconds)).strftime(
            STAMP)
        return {"case": case}
    return build


def _spki_pem(raw: bytes) -> bytes:
    """A PEM public key of the Ed25519 algorithm holding ``raw`` as its key, whatever its
    length."""
    D = _der()
    der = D.seq(D.seq(D.oid("1.3.101.112")), D.tlv(0x03, b"\x00" + raw))
    text = base64.b64encode(der).decode()
    lines = [text[i:i + 64] for i in range(0, len(text), 64)]
    return ("-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines)
            + "\n-----END PUBLIC KEY-----\n").encode()


def lim_signature_size(size: int):
    """level-1, its acceptance line's one signature cut or lengthened to ``size`` bytes."""
    def edit(line: bytes) -> bytes:
        envelope = json.loads(line)
        sig = base64.b64decode(envelope["signatures"][0]["sig"])
        sig = (sig + b"\x00" * size)[:size]
        envelope["signatures"][0]["sig"] = base64.b64encode(sig).decode()
        return S.compact(envelope)

    def build(fmt):
        case = S.passing("level-1", fmt)
        return {"case": case, "receipt": S.assemble(case, edit={"acceptance": edit})}
    return build


def _figure(name: str) -> int:
    """A number of the constants table, a figure or a constant."""
    table = json.loads((Path(__file__).resolve().parent.parent / "ztip" / "v2"
                        / "constants.json").read_text("utf-8"))
    return next(entry["value"] for entry in table["figures"] + table["constants"]
                if entry["name"] == name)


def _code_limit_settled() -> dict:
    L = LIMITS
    found = {}

    def pair(name, at, past, past_side="over"):
        found[f"limit-{name}-at"] = at
        found[f"limit-{name}-{past_side}"] = past

    too_large = ("REFUSED", ["RECEIPT_TOO_LARGE"])
    one = {"formats": ("sha1",)}
    for kind in LIMIT_LINES:
        route = LIMIT_LINE_ROUTE[kind]
        pair(f"max-line-bytes-{kind}",
             (f"{route}: the {kind} line padded with blanks to exactly MAX_LINE_BYTES "
              f"({L.MAX_LINE_BYTES}) bytes without its LF: read, and accepted",
              lim_line(kind, L.MAX_LINE_BYTES), "ACCEPTED", [], ["R1"], one),
             (f"{route}: the {kind} line one byte over MAX_LINE_BYTES: never read, "
              "RECEIPT_TOO_LARGE", lim_line(kind, L.MAX_LINE_BYTES + 1), *too_large, ["R1"],
              one))
        pair(f"max-signatures-{kind}",
             (f"{route}: the {kind} envelope with MAX_SIGNATURES ({L.MAX_SIGNATURES}) "
              "signatures, its role's first and the others by keys no role holds: accepted",
              lim_signatures(kind, L.MAX_SIGNATURES), "ACCEPTED", [], ["R1", "R2"]),
             (f"{route}: the {kind} envelope with one signature more than MAX_SIGNATURES: "
              "RECEIPT_TOO_LARGE", lim_signatures(kind, L.MAX_SIGNATURES + 1), *too_large,
              ["R1", "R2"]))
    pair("max-signatures-revocations",
         ("level-1: the revocation list's envelope with MAX_SIGNATURES signatures, the "
          "plane's first: the list is read, and accepted",
          lim_revocation_signatures(L.MAX_SIGNATURES), "ACCEPTED", [], ["R3"]),
         ("level-1: the revocation list's envelope with one signature more than "
          "MAX_SIGNATURES: the list cannot be read, so every key it could name is revoked",
          lim_revocation_signatures(L.MAX_SIGNATURES + 1), "REFUSED", ["KEY_REVOKED"], ["R3"]))
    pair("max-receipt-bytes",
         ("plane-witnessed: its three lines and one more (an empty object), each of "
          "MAX_LINE_BYTES - 1 bytes, so the file is exactly MAX_RECEIPT_BYTES "
          f"({L.MAX_RECEIPT_BYTES}) bytes: every line is read, the line that is no envelope "
          "is refused with its own code, never RECEIPT_TOO_LARGE",
          lim_receipt(L.MAX_LINE_BYTES - 1), "REFUSED", ["ENVELOPE_INVALID"], ["R1"], one),
         ("plane-witnessed: the same file one byte longer (its last line MAX_LINE_BYTES "
          "bytes): RECEIPT_TOO_LARGE, no line read", lim_receipt(L.MAX_LINE_BYTES),
          *too_large, ["R1"], one))
    pair("max-lines",
         (f"level-1 and lines {{}} after it to MAX_LINES ({L.MAX_LINES}) lines: within the "
          "caps, so every line is read, and the lines that are no envelope are refused, "
          "never RECEIPT_TOO_LARGE", lim_lines(L.MAX_LINES), "REFUSED", ["ENVELOPE_INVALID"],
          ["R1"]),
         ("level-1 and lines {} after it to one line more than MAX_LINES: RECEIPT_TOO_LARGE, "
          "no line read", lim_lines(L.MAX_LINES + 1), *too_large, ["R1"]))
    pair("max-contract-bytes",
         ("level-1, its contract text followed by blanks to exactly MAX_CONTRACT_BYTES "
          f"({L.MAX_CONTRACT_BYTES}) bytes, named by the completion and the acceptance: "
          "read, and accepted", lim_contract(L.MAX_CONTRACT_BYTES), "ACCEPTED", [],
          ["R0", "VF-15"], one),
         ("level-1, the same text one byte longer: over its cap, CONTRACT_INVALID",
          lim_contract(L.MAX_CONTRACT_BYTES + 1), "REFUSED", ["CONTRACT_INVALID"],
          ["R0", "VF-15"], one))
    pair("max-revocation-bytes",
         ("level-1, the revocation list padded with blanks to exactly MAX_REVOCATION_BYTES "
          f"({L.MAX_REVOCATION_BYTES}) bytes: read, and accepted",
          lim_revocations(L.MAX_REVOCATION_BYTES), "ACCEPTED", [], ["R3", "VF-15"], one),
         ("level-1, the same list one byte longer: over its cap, so every key it could name "
          "is revoked", lim_revocations(L.MAX_REVOCATION_BYTES + 1), "REFUSED",
          ["KEY_REVOKED"], ["R3", "VF-15"], one))
    for flag, route, secret, label in (("--plane-key", "level-1", S.PLANE, "plane"),
                                       ("--witness-key", "plane-witnessed", S.WITNESS,
                                        "witness")):
        pair(f"max-key-file-bytes-{label}",
             (f"{route}: the {label} key file followed by LFs to exactly MAX_KEY_FILE_BYTES "
              f"({L.MAX_KEY_FILE_BYTES}) bytes: read, and accepted",
              lim_key(flag, route, secret, L.MAX_KEY_FILE_BYTES), "ACCEPTED", [], ["VF-7"]),
             (f"{route}: the same key file one byte longer: bad input (exit 6)",
              lim_key(flag, route, secret, L.MAX_KEY_FILE_BYTES + 1), "BAD_INPUT", [],
              ["VF-7"]))
    pair("max-trusted-root-bytes",
         ("public-good: the trusted root followed by blanks to exactly "
          f"MAX_TRUSTED_ROOT_BYTES ({L.MAX_TRUSTED_ROOT_BYTES}) bytes: read, and accepted",
          lim_root(L.MAX_TRUSTED_ROOT_BYTES), "ACCEPTED", [], ["VF-5"], one),
         ("public-good: the same file one byte longer: bad input (exit 6)",
          lim_root(L.MAX_TRUSTED_ROOT_BYTES + 1), "BAD_INPUT", [], ["VF-5"], one))
    pair("max-output-bytes",
         (f"level-1, a kept check output of exactly MAX_OUTPUT_BYTES ({L.MAX_OUTPUT_BYTES}) "
          "bytes whose digest the completion names: compared, and accepted",
          lim_output(L.MAX_OUTPUT_BYTES), "ACCEPTED", [], ["R25", "VF-15"], one),
         ("level-1, a kept output one byte longer whose digest the completion names: over "
          "its cap, EVIDENCE_DIGEST_MISMATCH", lim_output(L.MAX_OUTPUT_BYTES + 1), "REFUSED",
          ["EVIDENCE_DIGEST_MISMATCH"], ["R25", "VF-15"], one))
    pair("max-exact-integer-completion",
         ("level-1, the completion's issuer profile MAX_EXACT_INTEGER "
          f"({L.MAX_EXACT_INTEGER}): read exactly, and accepted",
          lim_profile(L.MAX_EXACT_INTEGER, False), "ACCEPTED", [], ["RF-5"]),
         ("level-1, the completion's issuer profile one more than MAX_EXACT_INTEGER: not an "
          "exact integer, STATEMENT_INVALID", lim_profile(L.MAX_EXACT_INTEGER + 1, False),
          "REFUSED", ["STATEMENT_INVALID"], ["RF-5"]))
    pair("max-exact-integer-contract",
         ("level-1, the contract's minIssuerProfile and the completion's profile "
          "MAX_EXACT_INTEGER: read exactly, and accepted",
          lim_profile(L.MAX_EXACT_INTEGER, True), "ACCEPTED", [], ["RF-5", "R0"]),
         ("level-1, the contract's minIssuerProfile one more than MAX_EXACT_INTEGER: not an "
          "exact integer, CONTRACT_INVALID", lim_profile(L.MAX_EXACT_INTEGER + 1, True),
          "REFUSED", ["CONTRACT_INVALID"], ["RF-5", "R0"]))
    pair("clock-skew-seconds",
         ("level-1, --partial, no revocation list, the verifier's clock CLOCK_SKEW_SECONDS "
          f"({L.CLOCK_SKEW_SECONDS}) behind the plane's timeVerified: inside the skew, "
          "PARTIAL", lim_now(-L.CLOCK_SKEW_SECONDS, partial=True, revocations=False),
          "PARTIAL", [], ["R19"]),
         ("level-1, the same, the clock one second further behind: timeVerified is ahead of "
          "it by more than the skew, TIME_INVALID",
          lim_now(-L.CLOCK_SKEW_SECONDS - 1, partial=True, revocations=False), "REFUSED",
          ["TIME_INVALID"], ["R19"]))
    pair("default-revocation-max-age-days",
         ("level-1, the verifier's clock exactly DEFAULT_REVOCATION_MAX_AGE_DAYS "
          f"({L.DEFAULT_REVOCATION_MAX_AGE_DAYS}) days after the list was issued: the list "
          "is counted, and accepted",
          lim_list_age(L.DEFAULT_REVOCATION_MAX_AGE_DAYS * 86400), "ACCEPTED", [], ["R3"]),
         ("level-1, one second later: the list is older than the maximum age, so revocation "
          "is not checked and the verdict is at best partial (PARTIAL)",
          lim_list_age(L.DEFAULT_REVOCATION_MAX_AGE_DAYS * 86400 + 1), "PARTIAL", [],
          ["R3"]))
    pair("max-revocation-age-days",
         ("level-1, --revocation-max-age MAX_REVOCATION_AGE_DAYS "
          f"({L.MAX_REVOCATION_AGE_DAYS}): a value in its form, and accepted",
          c_args("level-1", {"--revocation-max-age": str(L.MAX_REVOCATION_AGE_DAYS)}),
          "ACCEPTED", [], ["VF-15", "R3"]),
         ("level-1, --revocation-max-age one more: bad input (exit 6)",
          c_args("level-1", {"--revocation-max-age": str(L.MAX_REVOCATION_AGE_DAYS + 1)}),
          "BAD_INPUT", [], ["VF-15"]))
    pair("now-first-year",
         (f"level-1, --now the first second of NOW_FIRST_YEAR ({L.NOW_FIRST_YEAR}): a clock "
          "in its form, before every time the receipt holds, so TIME_INVALID",
          c_args("level-1", {"--now": f"{L.NOW_FIRST_YEAR}-01-01T00:00:00Z"}), "REFUSED",
          ["TIME_INVALID"], ["VF-15", "R19"]),
         ("level-1, --now the last second before it: bad input (exit 6)",
          c_args("level-1", {"--now": f"{L.NOW_FIRST_YEAR - 1}-12-31T23:59:59Z"}),
          "BAD_INPUT", [], ["VF-15"]), "under")
    pair("max-fraction-digits-now",
         (f"level-1, --now written with MAX_FRACTION_DIGITS ({L.MAX_FRACTION_DIGITS}) "
          "fraction digits: in its form, and accepted",
          c_args("level-1", {"--now": "2026-12-03T19:00:00." + "1" * L.MAX_FRACTION_DIGITS
                             + "Z"}), "ACCEPTED", [], ["VF-15"]),
         ("level-1, --now with one fraction digit more: bad input (exit 6)",
          c_args("level-1", {"--now": "2026-12-03T19:00:00."
                             + "1" * (L.MAX_FRACTION_DIGITS + 1) + "Z"}),
          "BAD_INPUT", [], ["VF-15"]))
    pair("default-nonce-lifetime-minutes",
         ("level-1, its contract without nonceLifetimeMinutes, the nonce issued exactly "
          f"DEFAULT_NONCE_LIFETIME_MINUTES ({L.DEFAULT_NONCE_LIFETIME_MINUTES}) minutes "
          "before the plane verified the completion: still live, accepted",
          lim_default_nonce(L.DEFAULT_NONCE_LIFETIME_MINUTES * 60), "ACCEPTED", [], ["R18"]),
         ("level-1, the same, the nonce issued one second earlier: expired, NONCE_EXPIRED",
          lim_default_nonce(L.DEFAULT_NONCE_LIFETIME_MINUTES * 60 + 1), "REFUSED",
          ["NONCE_EXPIRED"], ["R18"]))
    found["limit-min-revocation-max-age-days-at"] = (
        f"level-1, --revocation-max-age MIN_REVOCATION_MAX_AGE_DAYS "
        f"({_figure('MIN_REVOCATION_MAX_AGE_DAYS')}): a value in its form; the list, an hour "
        "old, is older than that, so revocation is not checked (PARTIAL)",
        c_args("level-1", {"--revocation-max-age": str(_figure("MIN_REVOCATION_MAX_AGE_DAYS"))}),
        "PARTIAL", [], ["VF-15", "R3"])
    found["limit-min-revocation-max-age-days-under"] = (
        "level-1, --revocation-max-age=-1, one less: bad input (exit 6)",
        c_argv("level-1", lambda a, r: flat(a) + [r, f"--revocation-max-age="
                                                  f"{_figure('MIN_REVOCATION_MAX_AGE_DAYS') - 1}"]),
        "BAD_INPUT", [], ["VF-15"])
    found["limit-now-last-year-over"] = (
        f"level-1, --now in the year after NOW_LAST_YEAR ({L.NOW_LAST_YEAR}): bad input (exit 6)",
        c_args("level-1", {"--now": f"{L.NOW_LAST_YEAR + 1}-01-01T00:00:00Z"}), "BAD_INPUT", [],
        ["VF-15"])
    root_at = "in its form, so read; the entry is then not the pinned one, refused at stage 2"
    found["limit-root-year-first-at"] = (
        f"public-good, the trusted root's certificate transparency log key starting at the "
        f"first second of ROOT_YEAR_FIRST ({_figure('ROOT_YEAR_FIRST')}): {root_at}",
        h_root(_root_doc(lambda d: d["ctlogs"][0]["publicKey"]["validFor"].update(
            start=f"{_figure('ROOT_YEAR_FIRST')}-01-01T00:00:00Z"))), *PIN_REFUSED, ["VF-5", "VF-9"])
    found["limit-root-year-last-at"] = (
        f"public-good, the trusted root's authority ending at the last second of ROOT_YEAR_LAST "
        f"({_figure('ROOT_YEAR_LAST')}): in its form, so read, and accepted",
        h_root(_root_doc(lambda d: d["certificateAuthorities"][0]["validFor"].update(
            end=f"{_figure('ROOT_YEAR_LAST')}-12-31T23:59:59Z"))), "ACCEPTED", [], ["VF-5", "VF-9"])
    found["limit-root-year-last-over"] = (
        "public-good, the trusted root's authority ending in the year after ROOT_YEAR_LAST: "
        "bad input (exit 6), the trusted root is not in its form",
        h_root(_root_doc(lambda d: d["certificateAuthorities"][0]["validFor"].update(
            end=f"{_figure('ROOT_YEAR_LAST') + 1}-01-01T00:00:00Z"))), "BAD_INPUT", [], ["VF-5"])
    found["limit-time-fraction-max-digits-at"] = (
        f"public-good, the trusted root's authority starting at a time with "
        f"TIME_FRACTION_MAX_DIGITS ({_figure('TIME_FRACTION_MAX_DIGITS')}) fraction digits: "
        "in its form, so read, and accepted",
        h_root(_root_doc(lambda d: d["certificateAuthorities"][0]["validFor"].update(
            start="2026-01-01T00:00:00." + "1" * _figure("TIME_FRACTION_MAX_DIGITS") + "Z"))),
        "ACCEPTED", [], ["VF-5", "VF-9"])
    for size, side in ((L.PUBLIC_KEY_BYTES - 1, "under"), (L.PUBLIC_KEY_BYTES + 1, "over")):
        found[f"limit-public-key-bytes-key-file-{side}"] = (
            f"level-1, the plane key file holding a key of {size} bytes, not PUBLIC_KEY_BYTES "
            f"({L.PUBLIC_KEY_BYTES}): not an Ed25519 key, bad input (exit 6)",
            c_args("level-1", {"--plane-key": "key.pem"}, {"key.pem": _spki_pem(b"\x07" * size)}),
            "BAD_INPUT", [], ["VF-7"])
    for size, side in ((L.SIGNATURE_BYTES - 1, "under"), (L.SIGNATURE_BYTES + 1, "over")):
        found[f"limit-signature-bytes-{side}"] = (
            f"level-1, the acceptance line's one signature {size} bytes long, not "
            f"SIGNATURE_BYTES ({L.SIGNATURE_BYTES}): it verifies under no key, so the line is "
            "signed by no role", lim_signature_size(size), "REFUSED", ["SIGNATURE_INVALID"],
            ["R2", "RF-7"])
    D = _der()
    SKI_OID = "2.5.29.14"
    #: Read in the leaf profile's form, then refused later: the issuer is no longer the
    #: issuing certificate's subject, or r is no signature, so the certificate's signature
    #: does not verify (SIGNATURE_INVALID, never the form's ENVELOPE_INVALID at stage 2).
    later = ("REFUSED", ["SIGNATURE_INVALID"])
    for name, what, at_leaf, outcome in (
            ("leaf-issuer-max-names", f"an issuer of LEAF_ISSUER_MAX_NAMES "
             f"({L.LEAF_ISSUER_MAX_NAMES}) relative distinguished names",
             {"tbs_edit": tbs_item(3, lambda v: _name(*["ztip"] * L.LEAF_ISSUER_MAX_NAMES))},
             later),
            ("leaf-name-max-characters", f"an issuer name of LEAF_NAME_MAX_CHARACTERS "
             f"({L.LEAF_NAME_MAX_CHARACTERS}) characters",
             {"tbs_edit": tbs_item(3, lambda v: _name("z" * L.LEAF_NAME_MAX_CHARACTERS))},
             later),
            ("leaf-key-id-max-bytes", f"a subject key identifier of LEAF_KEY_ID_MAX_BYTES "
             f"({L.LEAF_KEY_ID_MAX_BYTES}) bytes",
             {"tbs_edit": tbs_replace(SKI_OID, lambda e: _extension(
                 SKI_OID, D.octet(b"\x01" * L.LEAF_KEY_ID_MAX_BYTES)))}, ("ACCEPTED", [])),
            ("ecdsa-integer-max-bytes", f"its signature's r an integer of "
             f"ECDSA_INTEGER_MAX_BYTES ({L.ECDSA_INTEGER_MAX_BYTES}) bytes",
             {"cert_edit": _signature_r(lambda r: D.tlv(
                 0x02, b"\x00" + b"\xff" * (L.ECDSA_INTEGER_MAX_BYTES - 1)))}, later)):
        found[f"limit-{name}-at"] = (
            f"public-good: the leaf certificate with {what}: in the one form of the leaf "
            "profile, so read at stage 2"
            + ("" if outcome[0] == "ACCEPTED" else "; its signature then does not verify "
               "(SIGNATURE_INVALID), never the form's ENVELOPE_INVALID"),
            h_leaf((lambda leaf: lambda: dict(leaf))(at_leaf)), *outcome,
            LEAF_PROVES + ["VF-14"])
    for flag, value, what in (
            ("--repository", _long_repository(L.REPOSITORY_MAX + 1),
             f"a repository name of REPOSITORY_MAX + 1 ({L.REPOSITORY_MAX + 1}) characters, "
             "every segment in its form"),
            ("--repository-uri", "https://github.com/" + "a" * (L.HTTPS_URI_MAX - 18),
             f"an address of HTTPS_URI_MAX + 1 ({L.HTTPS_URI_MAX + 1}) characters"),
            ("--repository-id", "1" * (_figure("NUMERIC_ID_MAX_DIGITS") + 1),
             "a repository id of one digit more than its form allows")):
        found[f"limit-cli{flag[1:]}-over"] = (
            f"level-1, {flag} {what}: not in its form, bad input (exit 6)",
            c_args("level-1", {flag: value}), "BAD_INPUT", [], ["VF-15"])
    return found


def _long_repository(n: int) -> str:
    """A repository name of ``n`` characters whose every segment is in its form (at most
    NAME_PART_MAX characters), so only the name's own cap can refuse it."""
    step = "b" * (LIMITS.NAME_PART_MAX - 1) + "/"
    value = (step * (n // len(step) + 1))[:n]
    return value[:-1] + "b" if value.endswith("/") else value


SETTLED.update(_code_limit_settled())


# -- the chain link (R32), the chain order (R23) and the key history ---------------------------

NEXT_SIGNS = {"enrollment": (S.PLANE_NEXT,), "acceptance": (S.PLANE_NEXT,)}


def _next_revocations() -> bytes:
    """The revocation list signed by the key in force after the change, about that key."""
    return S.revocation_list(signer=S.PLANE_NEXT, subject_key=S.PLANE_NEXT)


def ch(make, route: str = "level-1"):
    """``route``'s passing case changed by ``make(case)``, which returns the vector's files
    and arguments; ``receipt`` in the result, when given, is the receipt's own bytes."""
    def build(fmt):
        case = S.passing(route, fmt)
        out = make(case) or {}
        built = {"case": case, "files": dict(out.get("files", {})),
                 "args": dict(out.get("args", {}))}
        if "receipt" in out:
            built["receipt"] = out["receipt"](case)
        if "limits" in out:
            built["limits"] = list(out["limits"])
        return built
    return build


def m_linked(seq: int = 1, **more):
    def make(case):
        previous = S.chained(case, seq)
        return {"files": {"previous": previous}, "args": {"--previous-receipt": "previous"},
                **more}
    return make


def m_unlinked(seq: int, *, revocations: bool = True):
    def make(case):
        S.chained(case, seq)
        out = {"limits": ["link not checked"]}
        if not revocations:
            out["args"] = {"--revocations": None}
        return out
    return make


def m_previous(edit_previous=None, *, own_seq: int = 1, previous_seq: int | None = None,
               stale: bool = False, signers: dict | None = None):
    """A previous receipt at ``previous_seq`` (default ``own_seq - 1``), changed by
    ``edit_previous(previous case)``; ``stale``: the link names another acceptance."""
    def make(case):
        previous = copy.deepcopy(case)
        when = S.parse_time(case["acceptance"]["predicate"]["timeVerified"]) \
            - timedelta(minutes=1)
        previous["acceptance"]["predicate"]["timeVerified"] = when.strftime(STAMP)
        S.set_chain(previous, own_seq - 1 if previous_seq is None else previous_seq)
        if edit_previous is not None:
            edit_previous(previous)
        data = S.assemble(previous, signers=signers)
        named = S.acceptance_digest(data)
        if stale:
            named = S.sha256(b"ztip test only: an acceptance the plane signed before")
        S.set_chain(case, own_seq, named)
        return {"files": {"previous": data}, "args": {"--previous-receipt": "previous"}}
    return make


def m_previous_bytes(own_seq: int, data):
    def make(case):
        S.set_chain(case, own_seq)
        return {"files": {"previous": data(case) if callable(data) else data},
                "args": {"--previous-receipt": "previous"}}
    return make


def m_fork(case):
    """The previous receipt is another statement at this acceptance's own seq."""
    S.chained(case, 1)
    other = copy.deepcopy(case)
    other["acceptance"]["predicate"]["timeVerified"] = "2026-12-03T15:05:43Z"
    return {"files": {"previous": S.assemble(other)}, "args": {"--previous-receipt": "previous"}}


def m_itself(case):
    S.chained(case, 1)
    return {"files": {"previous": S.assemble(case)}, "args": {"--previous-receipt": "previous"}}


def m_chain_edit(edit):
    """This receipt's own chain block changed by ``edit(block)`` (stage 4)."""
    def make(case):
        block = case["acceptance"]["predicate"][S.CHAIN]
        edit(block)
        return {}
    return make


def _drop_chain(case):
    del case["acceptance"]["predicate"][S.CHAIN]
    return {}


def m_others(*others, linked: bool = True):
    """This receipt at seq 1 (linked to its previous receipt when ``linked``), with other
    receipts made by ``others`` (each a function of this case)."""
    def make(case):
        previous = S.chained(case, 1)
        files = {f"other-{n}": make_other(case) for n, make_other in enumerate(others)}
        args = {"--other-receipt": sorted(files)}
        if linked:
            files["previous"] = previous
            args["--previous-receipt"] = "previous"
        return {"files": files, "args": args}
    return make


def oc(seq: int | None, minutes: int, result: str, edit=None):
    """Another receipt for this tree at chain ``seq`` (None: no chain block), accepted
    ``minutes`` after this one with ``result``."""
    def make(case):
        other = copy.deepcopy(case)
        when = S.parse_time(case["acceptance"]["predicate"]["timeVerified"]) \
            + timedelta(minutes=minutes)
        other["acceptance"]["predicate"]["timeVerified"] = when.strftime(STAMP)
        if seq is None:
            del other["acceptance"]["predicate"][S.CHAIN]
        else:
            S.set_chain(other, seq)
        if result == "FAILED":
            acceptance_failed(other, "RESULTS_CONTRADICT_STATUS")
        if edit is not None:
            edit(other)
        return S.assemble(other)
    return make


def history(*entries):
    """A key history file of ``entries``, each ``(old, new, seq)`` or a function of nothing
    giving the line."""
    return b"".join(e() if callable(e) else S.key_change(*e) for e in entries)


def m_key_change(own_seq: int, file, *, signers=NEXT_SIGNS, revocations=_next_revocations,
                 linked: bool = True, previous_signers=None, pinned=None, limits=(),
                 others=()):
    """This receipt at ``own_seq``, signed per ``signers``, given the key history ``file``
    (None: no history given) and its previous receipt signed per ``previous_signers`` (the
    pinned key by default). The fork markers the history names by default are the line
    digests of the acceptances the vector holds: the previous receipt's for a change at
    ``own_seq``, this receipt's for a change at ``own_seq + 1``. ``pinned``: the key the
    verifier pins instead of the plane's first key. ``others``: other receipts, each a
    function of this case."""
    def make(case):
        files, args = {}, {}
        previous = S.chained(case, own_seq, signers=previous_signers)
        own = S.assemble(case, signers=signers)
        if linked:
            files["previous"], args["--previous-receipt"] = previous, "previous"
        for n, make_other in enumerate(others):
            files[f"other-{n}"] = make_other(case)
        if others:
            args["--other-receipt"] = sorted(f"other-{n}" for n in range(len(others)))
        S.LAST_DIGESTS.clear()
        S.LAST_DIGESTS.update({own_seq - 1: S.chain_link(previous),
                               own_seq: S.acceptance_digest(previous),
                               own_seq + 1: S.acceptance_digest(own)})
        try:
            if file is not None:
                files["history"], args["--key-history"] = \
                    file() if callable(file) else file, "history"
        finally:
            S.LAST_DIGESTS.clear()
        if revocations is not None:
            files["list"], args["--revocations"] = revocations(), "list"
        if pinned is not None:
            files["pin"], args["--plane-key"] = S.public_pem(pinned), "pin"
            args["--plane-key-id"] = S.key_id(pinned)
        out = {"files": files, "args": args, "receipt": lambda c: own}
        if limits:
            out["limits"] = list(limits)
        return out
    return make


def _rebytes_acceptance(data: bytes, edit) -> bytes:
    """A receipt file whose acceptance line (its last) has its envelope changed by
    ``edit(envelope)`` after signing: the same statement, other bytes."""
    lines = data.rstrip(b"\n").split(b"\n")
    envelope = json.loads(lines[-1])
    edit(envelope)
    lines[-1] = S.compact(envelope)
    return b"\n".join(lines) + b"\n"


def m_previous_rebytes(edit):
    """This receipt at seq 1, its previous receipt the real one with its acceptance line's
    envelope changed by ``edit`` after the link was taken."""
    def make(case):
        previous = S.chained(case, 1)
        return {"files": {"previous": _rebytes_acceptance(previous, edit)},
                "args": {"--previous-receipt": "previous"}}
    return make


def m_previous_and_other(own_seq: int, *, same: bool = False):
    """This receipt at ``own_seq`` linked to its previous receipt, and another receipt for
    this tree at the previous seq: the previous receipt's own bytes when ``same``, else
    another acceptance there (accepted a minute earlier still)."""
    def make(case):
        previous = S.chained(case, own_seq)
        if same:
            other = previous
        else:
            twin = copy.deepcopy(case)
            when = S.parse_time(case["acceptance"]["predicate"]["timeVerified"]) \
                - timedelta(minutes=2)
            twin["acceptance"]["predicate"]["timeVerified"] = when.strftime(STAMP)
            S.set_chain(twin, own_seq - 1)
            other = S.assemble(twin)
        return {"files": {"previous": previous, "other": other},
                "args": {"--previous-receipt": "previous", "--other-receipt": ["other"]}}
    return make


def m_failed_previous_also_other(case):
    """This receipt at seq 1, linked to a genesis that is FAILED and dated a minute AFTER
    this one; that genesis given as the previous receipt and as another receipt."""
    previous = copy.deepcopy(case)
    when = S.parse_time(case["acceptance"]["predicate"]["timeVerified"]) + timedelta(minutes=1)
    previous["acceptance"]["predicate"]["timeVerified"] = when.strftime(STAMP)
    S.set_chain(previous, 0)
    acceptance_failed(previous, "RESULTS_CONTRADICT_STATUS")
    data = S.assemble(previous)
    S.set_chain(case, 1, S.acceptance_digest(data))
    return {"files": {"previous": data, "other": data},
            "args": {"--previous-receipt": "previous", "--other-receipt": ["other"]}}


def m_key_marker_other():
    """This receipt at seq 2 under the next key, no previous receipt, the change at seq 2
    naming the link's digest as its marker, and another receipt for this tree at seq 1 signed by the
    first key (whose line digest is not that marker)."""
    def make(case):
        previous = S.chained(case, 2)
        own = S.assemble(case, signers=NEXT_SIGNS)
        other = copy.deepcopy(case)
        when = S.parse_time(case["acceptance"]["predicate"]["timeVerified"]) \
            - timedelta(minutes=2)
        other["acceptance"]["predicate"]["timeVerified"] = when.strftime(STAMP)
        S.set_chain(other, 1)
        return {"files": {"other": S.assemble(other),
                          "history": S.key_change(S.PLANE, S.PLANE_NEXT, 2,
                                                  last=S.acceptance_digest(previous)),
                          "list": _next_revocations()},
                "args": {"--other-receipt": ["other"], "--key-history": "history",
                         "--revocations": "list"},
                "receipt": lambda c: own}
    return make


def _keys(n: int) -> list:
    return [S.PLANE] + [hashlib.sha256(b"ztip test only: plane acceptance key %d" % i).digest()
                        for i in range(1, n + 1)]


def m_many(n: int, own_seq: int, file):
    """This receipt at ``own_seq`` signed by the key the ``own_seq``-th change brings in (of
    ``_keys(n)``), its previous receipt signed by the key before, the revocation list by the
    key in force; ``file`` the key history."""
    keys = _keys(n)
    signer, before = keys[own_seq], keys[own_seq - 1]
    def make(case):
        previous = S.chained(case, own_seq, signers={"enrollment": (before,),
                                                     "acceptance": (before,)})
        S.LAST_DIGESTS.clear()
        S.LAST_DIGESTS.update({own_seq - 1: S.chain_link(previous),
                               own_seq: S.acceptance_digest(previous)})
        try:
            history_file = file()
        finally:
            S.LAST_DIGESTS.clear()
        return {"files": {"previous": previous, "history": history_file,
                          "list": S.revocation_list(signer=signer, subject_key=signer)},
                "args": {"--previous-receipt": "previous", "--key-history": "history",
                         "--revocations": "list"},
                "receipt": lambda c: S.assemble(c, signers={"enrollment": (signer,),
                                                            "acceptance": (signer,)})}
    return make


def full_history(n: int, *, first_seq: int = 1) -> bytes:
    """``n`` valid changes in a row, at seqs ``first_seq`` onward."""
    keys = _keys(n)
    return b"".join(S.key_change(keys[i], keys[i + 1], first_seq + i) for i in range(n))


def m_history_files(make, files):
    """``make``'s vector with its key history file replaced by ``files(history)``: the files
    by name and the names in the order --key-history gives them, a name given as often as it
    is listed."""
    def wrapped(case):
        out = make(case)
        named, order = files(out["files"].pop("history"))
        out["files"].update(named)
        out["args"]["--key-history"] = order
        return out
    return wrapped


def padded_history(size: int) -> bytes:
    """One valid change (pinned to the second key at seq 1), its line padded with blanks
    after the first brace so the file is ``size`` bytes."""
    line = S.key_change(S.PLANE, S.PLANE_NEXT, 1)
    return b"{" + b" " * (size - len(line)) + line[1:]


def _kc_envelope(edit, *, payload_type: str | None = None) -> bytes:
    """The one change (pinned to the next key at seq 1), its envelope changed by
    ``edit(envelope)`` after it was signed, or signed again by both keys over
    ``payload_type``."""
    envelope = json.loads(S.key_change(S.PLANE, S.PLANE_NEXT, 1))
    if payload_type is not None:
        envelope = S.envelope(base64.b64decode(envelope["payload"]), S.PLANE, S.PLANE_NEXT,
                              payload_type=payload_type)
    if edit is not None:
        edit(envelope)
    return S.compact(envelope) + b"\n"


def _kc_edit(path, value):
    def edit(statement):
        node = statement
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value
    return edit


# -- Anchoring what a retired key signed (AC-4 to AC-8, AR-25, AR-26) -----------------------

K0, K1, KX = S.PLANE, S.PLANE_NEXT, S.PLANE_THIRD
#: The third key of the two-change vectors: K1 hands over to it at ROT2_AT.
K2 = S.PLANE_THIRD
#: The seq of the key change in the rotation vectors: K0 signs seqs 0 to 3, K1 from seq 4 on.
ROT_AT = 4
ROT_TOP = 5
NOT_ANCHORED_LIMIT = "signed by a retired key, not anchored to its key change"


def _by(key: bytes, enrollment: bytes | None = None) -> dict:
    return {"enrollment": (enrollment or key,), "acceptance": (key,)}


def _rot_when(case: dict, seq: int, later: int = 0) -> str:
    """The time the plane accepted seq ``seq`` of the rotation chain: ten seconds apart,
    from this case's own time on (``later`` seconds more for another acceptance there)."""
    base = S.parse_time(case["acceptance"]["predicate"]["timeVerified"])
    return (base + timedelta(seconds=10 * seq + later)).strftime(STAMP)


def _rot_chain(case: dict, enrollment_at: dict | None = None, edits: dict | None = None,
               top: int = ROT_TOP, second: int | None = None) -> list:
    """The honest chain of seqs 0 to ``top`` for ``case``'s tree: each acceptance ten seconds
    after the one before (:func:`_rot_when`), linked to it,
    signed by K0 below ROT_AT, by K1 from it and, with ``second``, by K2 from that seq;
    ``enrollment_at`` names another enrollment signer for a seq, and ``edits`` a function
    of the case that changes the acceptance at a seq before it is signed."""
    chain, link = [], None
    for seq in range(top + 1):
        one = copy.deepcopy(case)
        one["acceptance"]["predicate"]["timeVerified"] = _rot_when(case, seq)
        S.set_chain(one, seq, link)
        if edits and seq in edits:
            edits[seq](one)
        key = K0 if seq < ROT_AT else (K2 if second is not None and seq >= second else K1)
        data = S.assemble(one, signers=_by(key, (enrollment_at or {}).get(seq)))
        chain.append(data)
        link = S.acceptance_digest(data)
    return chain


def _rot_forged(chain: list, case: dict, seq: int, key: bytes = K0,
                repository_id: str = S.REPO_ID) -> bytes:
    """Another acceptance at ``seq`` than the honest one (five seconds later), linked to the
    honest seq below, signed by ``key``."""
    one = copy.deepcopy(case)
    one["acceptance"]["predicate"]["timeVerified"] = _rot_when(case, seq, 5)
    S.set_chain(one, seq, S.acceptance_digest(chain[seq - 1]) if seq else None,
                repository_id=repository_id)
    return S.assemble(one, signers=_by(key))


def _rot_change(chain: list) -> bytes:
    """The honest change: K0 hands over to K1 at ROT_AT, naming the real seq ROT_AT - 1."""
    return S.key_change(K0, K1, ROT_AT, last=S.acceptance_digest(chain[ROT_AT - 1]))


def _rot_list(which) -> bytes:
    if which == "K1":
        return S.revocation_list(signer=K1, subject_key=K1)
    if which == "K0":
        return S.revocation_list()
    return which()


def m_rot(seq: int, *, forged: bool = False, signer: bytes = K0, enrollment=None,
          previous=True, anchors=(), others=(), rlist="K1", pinned: bytes | None = K1,
          history=_rot_change, limits=(), edits=None, drop_acceptance: bool = False,
          more_args=None):
    """This receipt at ``seq`` of the rotation chain (:func:`_rot_chain`): the honest one
    (its enrollment signed by ``enrollment`` when given), or with ``forged`` another
    acceptance at that seq signed by ``signer``. ``previous``: give the honest receipt below
    (or a function of the chain giving the file). ``anchors``, ``others``: seqs of the honest
    chain, or functions of the chain and the case, given as anchoring and other receipts.
    ``rlist``: "K1", "K0", None (no list) or a function. ``pinned``: the key the verifier
    pins (None: the first key). ``history``: a function of the chain, or None. ``edits``: a
    function of the case changing the honest acceptance at a seq. ``drop_acceptance``: this
    receipt without its acceptance line. ``more_args``: other flags."""
    def make(case):
        chain = _rot_chain(case, {seq: enrollment} if enrollment else None, edits)
        own = _rot_forged(chain, case, seq, signer) if forged else chain[seq]
        if drop_acceptance:
            own = b"".join(line + b"\n" for line in own.rstrip(b"\n").split(b"\n")[:-1])
        files, args = {}, {}
        if previous and seq > 0:
            files["previous"] = previous(chain) if callable(previous) else chain[seq - 1]
            args["--previous-receipt"] = "previous"
        for kind, flag, given in (("anchor", "--anchor-receipt", anchors),
                                  ("other", "--other-receipt", others)):
            for n, one in enumerate(given):
                files[f"{kind}-{n}"] = one(chain, case) if callable(one) else chain[one]
            if given:
                args[flag] = [f"{kind}-{n}" for n in range(len(given))]
        if history is not None:
            files["history"], args["--key-history"] = history(chain), "history"
        if rlist is None:
            args["--revocations"] = None
        else:
            files["list"], args["--revocations"] = _rot_list(rlist), "list"
        if pinned is not None:
            files["pin"], args["--plane-key"] = S.public_pem(pinned), "pin"
            args["--plane-key-id"] = S.key_id(pinned)
        args.update(more_args or {})
        out = {"files": files, "args": args, "receipt": lambda c: own}
        if limits:
            out["limits"] = list(limits)
        return out
    return make


# -- Two key changes: anchoring is transitive (AC-7) ------------------------------------------

#: The second key change of the two-change vectors: K1 signs seqs 4 to 6, K2 from seq 7 on.
ROT2_AT = 7
ROT2_TOP = 8


def _rot2_chain(case: dict, edits: dict | None = None) -> list:
    """The honest chain of seqs 0 to ROT2_TOP: K0 below ROT_AT, K1 up to ROT2_AT, K2 from
    it."""
    return _rot_chain(case, None, edits, ROT2_TOP, ROT2_AT)


def _rot2_second(chain: list, last_seq: int = ROT2_AT - 1) -> bytes:
    """The honest second change: K1 hands over to K2 at ROT2_AT, naming the acceptance at
    ``last_seq`` (the real seq 6 unless another is named)."""
    return S.key_change(K1, K2, ROT2_AT, last=S.acceptance_digest(chain[last_seq]))


def _thief_chain(case: dict) -> list:
    """What a thief holding K0 and K1 makes: acceptances at seqs 0 to 6 of its own, each five
    seconds after the honest one at that seq, linked to each other from a genesis of its
    own, signed by K0 below ROT_AT and by K1 from it."""
    chain, link = [], None
    for seq in range(ROT2_AT):
        one = copy.deepcopy(case)
        one["acceptance"]["predicate"]["timeVerified"] = _rot_when(case, seq, 5)
        S.set_chain(one, seq, link)
        data = S.assemble(one, signers=_by(K0 if seq < ROT_AT else K1))
        chain.append(data)
        link = S.acceptance_digest(data)
    return chain


def _thief_first(thief: list) -> bytes:
    """The thief's own first change: K0 hands over to K1 at ROT_AT naming the thief's seq 3,
    signed by both keys it holds."""
    return S.key_change(K0, K1, ROT_AT, last=S.acceptance_digest(thief[ROT_AT - 1]))


def _forged_on(chain: list, case: dict, seq: int, key: bytes, below: bytes | None = None
               ) -> bytes:
    """Another acceptance at ``seq``, five seconds after the honest one, signed by ``key``,
    linked to ``below`` (default: the honest acceptance one seq below)."""
    one = copy.deepcopy(case)
    one["acceptance"]["predicate"]["timeVerified"] = _rot_when(case, seq, 5)
    S.set_chain(one, seq, S.acceptance_digest(below if below is not None else chain[seq - 1]))
    return S.assemble(one, signers=_by(key))


def m_rot2(seq: int, *, own="real", previous=True, anchors=(), others=(), rlist="K2",
           pinned: bytes | None = K2, history=None, edits=None, limits=()):
    """This receipt at ``seq`` of the two-change chain (:func:`_rot2_chain`), the verifier
    holding a key history (by default the two honest changes) and pinning ``pinned`` (None:
    the first key). ``own``: "real", "thief" (the thief's chain, :func:`_thief_chain`) or a
    function of (chain, thief, case). ``previous``: True gives the receipt below from the
    same chain, False none, or an item. ``anchors`` and ``others``: items, each a seq of the
    honest chain, ``("thief", seq)``, or a function of (chain, thief, case). ``history``: a
    function of (chain, thief), or False for none. ``rlist``: "K2", "K1", "K0" or None."""
    def pick(item, chain, thief, case):
        if callable(item):
            return item(chain, thief, case)
        if isinstance(item, tuple):
            return thief[item[1]]
        return chain[item]

    def make(case):
        chain = _rot2_chain(case, edits)
        thief = _thief_chain(case)
        mine = chain[seq] if own == "real" else thief[seq] if own == "thief" \
            else own(chain, thief, case)
        files, args = {}, {}
        if previous is True and seq > 0:
            files["previous"] = (thief if own == "thief" else chain)[seq - 1]
        elif previous not in (True, False):
            files["previous"] = pick(previous, chain, thief, case)
        if "previous" in files:
            args["--previous-receipt"] = "previous"
        for kind, flag, given in (("anchor", "--anchor-receipt", anchors),
                                  ("other", "--other-receipt", others)):
            for n, one in enumerate(given):
                files[f"{kind}-{n}"] = pick(one, chain, thief, case)
            if given:
                args[flag] = [f"{kind}-{n}" for n in range(len(given))]
        if history is not False:
            files["history"] = history(chain, thief) if history is not None \
                else _rot_change(chain) + _rot2_second(chain)
            args["--key-history"] = "history"
        if rlist is None:
            args["--revocations"] = None
        else:
            signer = {"K2": K2, "K1": K1, "K0": K0}[rlist]
            files["list"] = S.revocation_list(signer=signer, subject_key=signer)
            args["--revocations"] = "list"
        if pinned is not None:
            files["pin"], args["--plane-key"] = S.public_pem(pinned), "pin"
            args["--plane-key-id"] = S.key_id(pinned)
        out = {"files": files, "args": args, "receipt": lambda c: mine}
        if limits:
            out["limits"] = list(limits)
        return out
    return make


def _keyid_changed(e):
    e["signatures"][0].update(keyid="SHA256:" + "1" * 64)


def _stranger_added(e):
    e["signatures"].append(S.envelope(base64.b64decode(e["payload"]), S.STRANGER)
                           ["signatures"][0])


def _stranger_only(e):
    e["signatures"] = S.envelope(base64.b64decode(e["payload"]), S.STRANGER)["signatures"]


def _reordered(e):
    for name in reversed(list(e)):
        e[name] = e.pop(name)


def _swap_signatures(e):
    e["signatures"].reverse()


def _leading_space(data: bytes) -> bytes:
    """A file whose last line starts with a blank: the same JSON value in other bytes."""
    lines = data.rstrip(b"\n").split(b"\n")
    lines[-1] = b" " + lines[-1]
    return b"\n".join(lines) + b"\n"


def _entry_rebytes(line: bytes, edit) -> bytes:
    """A key-change entry line with its envelope changed by ``edit`` after signing."""
    envelope = json.loads(line)
    edit(envelope)
    return S.compact(envelope) + b"\n"


def m_other_copy(edit=None, *, own_seq: int = 2, of_previous: bool = False):
    """This receipt at ``own_seq`` linked to its previous receipt, and another receipt that
    is this receipt (or with ``of_previous`` the previous one) in other bytes: its acceptance
    envelope changed by ``edit``, or its acceptance line led by a blank when ``edit`` is
    None."""
    def make(case):
        previous = S.chained(case, own_seq)
        base = previous if of_previous else S.assemble(case)
        other = _leading_space(base) if edit is None else _rebytes_acceptance(base, edit)
        return {"files": {"previous": previous, "other": other},
                "args": {"--previous-receipt": "previous", "--other-receipt": ["other"]}}
    return make


def c_stale_binding(route: str):
    """``route``'s passing receipt, its completion's binding digest set to a line not in the
    receipt after the lines are linked, the completion signed again; the acceptance names
    lines 1 and 2 by their real digests."""
    def build(fmt):
        case = S.passing(route, fmt)
        def edit(line: bytes) -> bytes:
            statement = json.loads(base64.b64decode(json.loads(line)["payload"]))
            statement["predicate"]["repository"]["binding"]["digest"] = {
                "sha256": S.sha256(b"ztip test only: a line that is not in this receipt")}
            return S.compact(S.envelope(S.render(statement), S.GATE))
        return {"case": case, "receipt": S.assemble(case, edit={"completion": edit})}
    return build


def _chain_settled() -> dict:
    found = {}
    one = {"formats": ("sha1",)}
    def add(name, description, builder, verdict, codes, proves, options=one):
        found[name] = (description, builder, verdict, codes, proves, options)

    # R22 judges the acceptance by its inputAttestations alone.
    for route in ("level-1", "early-warning"):
        add(f"binding-digest-other-acceptance-right-{route}",
            f"{route}, the completion's binding digest names a line not in the receipt, and "
            "the acceptance names lines 1 and 2 by their real digests: R7 refuses the binding "
            "(REPOSITORY_MISMATCH); R22 does not read the completion's binding, so no "
            "ACCEPTANCE_MISMATCH", c_stale_binding(route), "REFUSED", ["REPOSITORY_MISMATCH"],
            ["R7", "R22"], {})

    # R32 and AR-20: the link checked, and not checked.
    add("chain-genesis-accepted",
        "level-1 at seq 0, the genesis (previousDigest the hex digit 0 written 64 times), no "
        "previous receipt: the link holds, accepted", ch(lambda c: {}), "ACCEPTED", [],
        ["R32", "AR-20"], {})
    add("chain-linked-accepted",
        "level-1 at seq 1, its previous receipt (seq 0) given and named by the link: accepted",
        ch(m_linked(1)), "ACCEPTED", [], ["R32", "AR-21", "AR-22", "AR-23", "AC-1"], {})
    add("chain-linked-plane-witnessed",
        "plane-witnessed at seq 1, its previous receipt given and named: accepted",
        ch(m_linked(1), "plane-witnessed"), "ACCEPTED", [], ["R32", "AR-21", "AR-22", "AR-23"])
    add("chain-link-not-checked",
        "level-1 at seq 1 without the previous receipt: the link is not checked, the report "
        "lists link not checked, and the verdict is partial without being asked for",
        ch(m_unlinked(1)), "PARTIAL", [], ["R32", "AR-20"], {})
    add("chain-link-not-checked-and-revocation",
        "level-1 at seq 1 without the previous receipt and without the revocation list: both "
        "not checked, partial without being asked for, never accepted",
        ch(m_unlinked(1, revocations=False)), "PARTIAL", [], ["R32", "AR-20", "AR-8"])
    add("chain-link-stale",
        "level-1 at seq 2, the previous receipt at seq 1, but the link names another "
        "acceptance's digest: a stale link, CHAIN_LINK_MISMATCH",
        ch(m_previous(own_seq=2, stale=True)), "REFUSED", ["CHAIN_LINK_MISMATCH"],
        ["R32", "AR-23", "AC-1"], {})
    add("chain-gap",
        "level-1 at seq 3, the previous receipt given is at seq 1: the acceptance between was "
        "not given, CHAIN_GAP", ch(m_previous(own_seq=3, previous_seq=1)), "REFUSED",
        ["CHAIN_GAP"], ["R32", "AR-23"], {})
    add("chain-gap-one-short",
        "level-1 at seq 2, the previous receipt at seq 1 and named: exactly one below, the "
        "link holds, accepted (the other side of CHAIN_GAP)",
        ch(m_previous(own_seq=2)), "ACCEPTED", [], ["R32", "AR-23"])
    add("chain-reordered",
        "level-1 at seq 1, the previous receipt given is at seq 2, after it: reordered, "
        "CHAIN_LINK_MISMATCH", ch(m_previous(own_seq=1, previous_seq=2)), "REFUSED",
        ["CHAIN_LINK_MISMATCH"], ["R32", "AR-22"], {})
    add("chain-fork-previous",
        "level-1 at seq 1, the previous receipt given is another statement at seq 1: a fork, "
        "CONFLICTING_RECEIPTS", ch(m_fork), "REFUSED", ["CONFLICTING_RECEIPTS"],
        ["R32", "AR-22"], {})
    add("chain-previous-is-itself",
        "level-1 at seq 1, the receipt itself given as its previous receipt: not below its "
        "own seq, CHAIN_LINK_MISMATCH", ch(m_itself), "REFUSED", ["CHAIN_LINK_MISMATCH"],
        ["R32", "AR-22"])
    add("chain-previous-another-repository",
        "level-1 at seq 1, the previous receipt's chain is for repository 100002: "
        "cross-repository, CHAIN_LINK_MISMATCH",
        ch(m_previous(lambda p: S.set_chain(p, 0, repository_id="100002"))), "REFUSED",
        ["CHAIN_LINK_MISMATCH"], ["R32", "AR-22"], {})
    add("chain-previous-no-chain",
        "level-1 at seq 1, the previous receipt's acceptance has no chain block: "
        "CHAIN_LINK_MISMATCH",
        ch(m_previous(lambda p: p["acceptance"]["predicate"].pop(S.CHAIN))), "REFUSED",
        ["CHAIN_LINK_MISMATCH"], ["R32", "AR-22"])
    add("chain-previous-unsigned",
        "level-1 at seq 1, the previous receipt's acceptance signed by a stranger key: "
        "SIGNATURE_INVALID", ch(m_previous(signers={"acceptance": (S.STRANGER,)})),
        "REFUSED", ["SIGNATURE_INVALID"], ["R32", "AR-21"], {})
    add("chain-previous-over-cap",
        "level-1 at seq 1, a previous receipt of 17 lines, one more than a receipt may hold: "
        "RECEIPT_TOO_LARGE", ch(m_previous_bytes(1, b"{}\n" * 17)), "REFUSED",
        ["RECEIPT_TOO_LARGE"], ["R32", "AR-21"])
    add("chain-previous-at-genesis",
        "level-1 at seq 0, a previous receipt given anyway, another statement at seq 0: a "
        "fork, CONFLICTING_RECEIPTS",
        ch(m_previous_bytes(0, lambda c: other_acceptance(c, "2026-12-03T15:05:43Z",
                                                          "PASSED", 0))),
        "REFUSED", ["CONFLICTING_RECEIPTS"], ["R32", "AR-22"])

    # The block itself (stage 4, C2): required, closed, exact.
    add("chain-missing",
        "level-1, the acceptance without its chain block: refused at stage 4, never taken as "
        "the genesis", ch(_drop_chain), "REFUSED", ["STATEMENT_INVALID"], ["R0"], {})
    add("chain-extra-member",
        "level-1, the chain block with a member it does not name: closed, STATEMENT_INVALID",
        ch(m_chain_edit(lambda b: b.update(note="x"))), "REFUSED", ["STATEMENT_INVALID"],
        ["R0"])
    add("chain-genesis-digest-above-zero",
        "level-1 at seq 1 with the genesis value as previousDigest: only seq 0 has it, "
        "STATEMENT_INVALID",
        ch(m_chain_edit(lambda b: b.update(seq=1))), "REFUSED", ["STATEMENT_INVALID"], ["R0"])
    add("chain-zero-without-genesis",
        "level-1 at seq 0 with another previousDigest than the genesis value: "
        "STATEMENT_INVALID",
        ch(m_chain_edit(lambda b: b.update(previousDigest={"sha256": "1" * 64}))), "REFUSED",
        ["STATEMENT_INVALID"], ["R0"])
    add("chain-seq-negative",
        "level-1, chain seq -1: STATEMENT_INVALID",
        ch(m_chain_edit(lambda b: b.update(seq=-1))), "REFUSED", ["STATEMENT_INVALID"], ["R0"])
    add("chain-seq-text",
        "level-1, chain seq the text \"0\": exact types, STATEMENT_INVALID",
        ch(m_chain_edit(lambda b: b.update(seq="0"))), "REFUSED", ["STATEMENT_INVALID"],
        ["R0"])
    add("chain-repository-id-not-digits",
        "level-1, chain repositoryId \"x1\": not a numeric id, STATEMENT_INVALID",
        ch(m_chain_edit(lambda b: b.update(repositoryId="x1"))), "REFUSED",
        ["STATEMENT_INVALID"], ["R0"])
    add("chain-digest-upper-case",
        "level-1 at seq 1, previousDigest in upper-case hex: exact form, STATEMENT_INVALID",
        ch(m_chain_edit(lambda b: b.update(seq=1, previousDigest={"sha256": "A" * 64}))),
        "REFUSED", ["STATEMENT_INVALID"], ["R0"])

    # AC-1: every acceptance carries its era; the genesis value is at era 0 seq 0 only.
    add("chain-era-missing",
        "level-1, the chain block without its era: STATEMENT_INVALID",
        ch(m_chain_edit(lambda b: b.pop("era"))), "REFUSED", ["STATEMENT_INVALID"],
        ["R0", "AC-1"], {})
    add("chain-era-negative",
        "level-1, chain era -1: STATEMENT_INVALID",
        ch(m_chain_edit(lambda b: b.update(era=-1))), "REFUSED", ["STATEMENT_INVALID"],
        ["R0", "AC-1"])
    add("chain-era-text",
        "level-1, chain era the text \"0\": exact types, STATEMENT_INVALID",
        ch(m_chain_edit(lambda b: b.update(era="0"))), "REFUSED", ["STATEMENT_INVALID"],
        ["R0", "AC-1"])
    add("chain-era-false",
        "level-1, chain era false: exact types, STATEMENT_INVALID",
        ch(m_chain_edit(lambda b: b.update(era=False))), "REFUSED", ["STATEMENT_INVALID"],
        ["R0", "AC-1"])
    add("chain-era-later-genesis",
        "level-1 at era 1 seq 0 with the genesis value as previousDigest: only era 0 seq 0 has "
        "it, STATEMENT_INVALID",
        ch(m_chain_edit(lambda b: b.update(era=1))), "REFUSED", ["STATEMENT_INVALID"],
        ["R0", "AC-1"], {})
    add("chain-era-later-no-history",
        "level-1 at era 1 seq 0 naming a break record, no key history: the link of a later "
        "era's first acceptance is not checked without the break, partial",
        ch(m_chain_edit(lambda b: b.update(era=1, previousDigest={"sha256": "1" * 64}))),
        "PARTIAL", [], ["R32", "AR-20", "AR-27", "AC-1"], {})
    # R22: the chain's repository is the judged repository's id.
    add("chain-repository-id-mismatch",
        "level-1, the chain's repositoryId is 100002 and --repository-id is 100001: "
        "ACCEPTANCE_MISMATCH",
        ch(m_chain_edit(lambda b: b.update(repositoryId="100002"))), "REFUSED",
        ["ACCEPTANCE_MISMATCH"], ["R22"], {})
    add("chain-repository-id-not-given",
        "level-1, the chain's repositoryId is 100002 and no --repository-id is given: R22 "
        "compares it only with an id given, accepted",
        ch(lambda c: (c["acceptance"]["predicate"][S.CHAIN].update(repositoryId="100002"),
                      {"args": {"--repository-id": None}})[1]),
        "ACCEPTED", [], ["R22"])

    # R23: the chain orders the acceptances, never the time.
    add("history-older-time-higher-seq-failed",
        "level-1 at seq 1, another receipt for this tree at seq 2 that is FAILED and dated "
        "a minute BEFORE this one: the chain decides, TREE_DECIDED_FAILED",
        ch(m_others(oc(2, -1, "FAILED"))), "REFUSED", ["TREE_DECIDED_FAILED"],
        ["R23", "AR-17"], {})
    add("history-newer-time-lower-seq-failed",
        "level-1 at seq 1, its previous receipt (seq 0) FAILED and dated a minute AFTER this "
        "one, also given as another receipt: this receipt is newer by the chain, passed "
        "after 1 failure",
        ch(m_failed_previous_also_other), "ACCEPTED", [], ["R23", "AR-17"], {})
    add("history-fork-same-seq",
        "level-1 at seq 1, another receipt at seq 1 that is another statement (PASSED a "
        "minute later): a fork, CONFLICTING_RECEIPTS",
        ch(m_others(oc(1, 1, "PASSED"))), "REFUSED", ["CONFLICTING_RECEIPTS"],
        ["R23", "AR-17"])
    add("history-other-another-repository-id",
        "level-1 at seq 1, another receipt at seq 2 whose chain is for repository 100002: "
        "CONFLICTING_RECEIPTS",
        ch(m_others(oc(2, 1, "PASSED", lambda o: S.set_chain(o, 2, repository_id="100002")))),
        "REFUSED", ["CONFLICTING_RECEIPTS"], ["R23", "AR-15"])
    add("history-other-no-chain",
        "level-1 at seq 1, another receipt whose acceptance has no chain block: it cannot be "
        "ordered, CONFLICTING_RECEIPTS",
        ch(m_others(oc(None, 1, "PASSED"))), "REFUSED", ["CONFLICTING_RECEIPTS"],
        ["R23", "AR-15"])

    # The key history (C5): R2 and R22.signature follow the chain across a key change.
    across = lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 1)
    add("key-change-followed",
        "level-1 at seq 1 signed by the plane's next key, the key history holding the change "
        "at seq 1 signed by the pinned key, the previous receipt (seq 0) signed by the pinned "
        "key: followed offline, accepted", ch(m_key_change(1, across)), "ACCEPTED", [],
        ["R2", "R22.signature", "R32", "AC-3", "AC-4"], {})
    add("key-change-not-given",
        "the same receipt without the key history: the pinned key signs every seq, so "
        "SIGNATURE_INVALID", ch(m_key_change(1, None, revocations=None)), "REFUSED",
        ["SIGNATURE_INVALID"],
        ["R2", "R22.signature"], {})
    add("key-change-at-next-seq",
        "level-1 at seq 1 signed by the pinned key, the change at seq 2 naming this "
        "acceptance, the revocation list signed by the newest key: below the change the key "
        "before signs, and this acceptance is the one the marker names, accepted",
        ch(m_key_change(1, lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 2), signers=None)),
        "ACCEPTED", [], ["R22.signature", "AC-7"])
    add("key-change-at-next-seq-old-list",
        "the same with the revocation list signed by the pinned key, which the change "
        "retires: a retired key never signs a current list, KEY_INVALID",
        ch(m_key_change(1, lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 2), signers=None,
                        revocations=None)), "REFUSED", ["KEY_INVALID"], ["R3", "AC-4"])
    add("key-change-old-key-after",
        "level-1 at seq 1 signed by the pinned key, the change at seq 1: the old key no "
        "longer signs it, SIGNATURE_INVALID",
        ch(m_key_change(1, across, signers=None)), "REFUSED",
        ["SIGNATURE_INVALID"], ["R2", "R22.signature"])
    add("key-change-two",
        "level-1 at seq 2 signed by a third key, the history holding two changes (seq 1, "
        "seq 2): followed across both; the previous receipt not given, so partial",
        ch(m_key_change(2, lambda: history((S.PLANE, S.PLANE_NEXT, 1),
                                           (S.PLANE_NEXT, S.PLANE_THIRD, 2)),
                        signers={"enrollment": (S.PLANE_THIRD,),
                                 "acceptance": (S.PLANE_THIRD,)},
                        revocations=lambda: S.revocation_list(signer=S.PLANE_THIRD,
                                                              subject_key=S.PLANE_THIRD),
                        linked=False)), "PARTIAL", [], ["R22.signature"])
    bad = {
        "unsigned": ("an entry signed by a stranger key",
                     lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 1, signer=S.STRANGER)),
        "another-plane": ("an entry for another plane",
                          lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 1,
                                               plane_id="urn:uuid:00000000-0000-4000-8000-"
                                                        "000000000000")),
        "another-repository": ("an entry for repository 100002",
                               lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 1,
                                                    repository_id="100002")),
        "previous-key-id": ("an entry naming another key id as its old key's",
                            lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 1, edit=_kc_edit(
                                ("predicate", "previousKey", "keyId"),
                                S.key_id(S.STRANGER)))),
        "previous-key-other": ("an entry whose old key is not the pinned key (a stranger's, "
                               "signed by it and the new key)",
                               lambda: S.key_change(S.STRANGER, S.PLANE_NEXT, 1)),
        "old-key-only": ("an entry signed by the old key alone, not by the new key",
                         lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 1, signers=(S.PLANE,))),
        "new-key-only": ("an entry signed by the new key alone, not by the old key",
                         lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 1,
                                              signers=(S.PLANE_NEXT,))),
        "marker-genesis": ("an entry whose fork marker is the genesis value",
                           lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 1, last=S.GENESIS)),
        "marker-missing": ("an entry without its fork marker",
                           lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 1, edit=lambda st:
                                                st["predicate"].pop("lastAcceptanceDigest"))),
        "envelope-extra-member": ("an entry whose envelope carries the unsigned member "
                                  "\"extra\":1",
                                  lambda: _kc_envelope(lambda e: e.update(extra=1))),
        "envelope-extra-null": ("an entry whose envelope carries the unsigned member "
                                "\"x\":null", lambda: _kc_envelope(lambda e: e.update(x=None))),
        "signature-extra-member": ("an entry whose first signature entry carries the member "
                                   "\"extra\":1",
                                   lambda: _kc_envelope(
                                       lambda e: e["signatures"][0].update(extra=1))),
        "payload-type": ("an entry whose payloadType is not the in-toto type (signed over it)",
                         lambda: _kc_envelope(None, payload_type="application/json")),
        "carriage-return": ("an entry line ending in CR LF",
                            lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 1)[:-1] + b"\r\n"),
        "empty-line": ("an empty line before its one entry",
                       lambda: b"\n" + S.key_change(S.PLANE, S.PLANE_NEXT, 1)),
        "new-key-small-order": ("an entry whose new key is the small-order identity point",
                                lambda: S.key_change(S.PLANE, S.SMALL_ORDER_SIGNER, 1)),
        "line-broken": ("a second entry whose old key is a stranger's, not the first "
                        "entry's new key",
                        lambda: history((S.PLANE, S.PLANE_NEXT, 1),
                                        (S.STRANGER, S.PLANE_THIRD, 2))),
        "seq-below": ("an entry at a seq below the entry before it",
                      lambda: history((S.PLANE, S.PLANE_NEXT, 2),
                                      (S.PLANE_NEXT, S.PLANE_THIRD, 1))),
        "witness-key": ("an entry whose new key is the witness key",
                        lambda: S.key_change(S.PLANE, S.WITNESS, 1)),
        "same-key": ("an entry whose new key is the key in force",
                     lambda: S.key_change(S.PLANE, S.PLANE, 1)),
        "subject": ("an entry whose subject is not the new key's",
                    lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 1, edit=_kc_edit(
                        ("subject",), [{"digest": {"sha256": "1" * 64}}]))),
        "extra-member": ("an entry with a predicate member the schema does not name",
                         lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 1, edit=_kc_edit(
                             ("predicate", "note"), "x"))),
        "seq-zero": ("an entry at seq 0", lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 0)),
        "era-without-break": ("an entry carrying era 1 with no break before it",
                              lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 1, era=1)),
        "era-missing": ("an entry without its era",
                        lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 1, edit=lambda st:
                                             st["predicate"].pop("era"))),
        "era-negative": ("an entry carrying era -1",
                         lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 1, era=-1)),
        "era-text": ("an entry carrying era as the text \"0\"",
                     lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 1, era="0")),
        "no-final-lf": ("an entry without its LF",
                        lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 1)[:-1]),
    }
    more = {"old-key-only": ["AC-3"], "new-key-only": ["AC-3"], "marker-genesis": ["AC-3"],
            "marker-missing": ["AC-3"], "unsigned": ["AC-3"], "previous-key-other": ["AC-5"],
            "line-broken": ["AC-5"], "seq-below": ["AC-10"], "era-without-break": ["AC-10"],
            "era-missing": ["AC-3"], "era-negative": ["AC-3"], "era-text": ["AC-3"]}
    for name, (what, make) in bad.items():
        add(f"key-history-{name}",
            f"level-1 at seq 1 signed by the next key, the key history holding {what}: the "
            "history cannot be used (KEY_INVALID) and the pinned key alone is in force, so "
            "the acceptance's signature is SIGNATURE_INVALID too",
            ch(m_key_change(1, make, revocations=None)), "REFUSED",
            ["KEY_INVALID", "SIGNATURE_INVALID"],
            ["R22.signature"] + more.get(name, []))
    add("key-history-seq-not-above",
        "level-1 at seq 1 signed by the next key, the history holding two changes at seq 1 "
        "naming one fork marker (to the next key, then to the third key: the chain was idle, "
        "AC-10), the revocation list signed by the third key: the next key was handed the "
        "chain and handed it on at seq 1 and is in force at no seq, SIGNATURE_INVALID",
        ch(m_key_change(1, lambda: history((S.PLANE, S.PLANE_NEXT, 1),
                                           (S.PLANE_NEXT, S.PLANE_THIRD, 1)),
                        revocations=lambda: S.revocation_list(signer=S.PLANE_THIRD,
                                                              subject_key=S.PLANE_THIRD))),
        "REFUSED", ["SIGNATURE_INVALID"],
        ["R22.signature", "AC-10"])
    add("key-history-seq-not-above-last-key-signs",
        "level-1 at seq 1 signed by the third key, the history holding two changes at seq 1 "
        "naming one fork marker (to the next key, then to the third key: the chain was idle "
        "across both, AC-10), the revocation list signed by the third key: the chain's "
        "current key signs, accepted",
        ch(m_key_change(1, lambda: history((S.PLANE, S.PLANE_NEXT, 1),
                                           (S.PLANE_NEXT, S.PLANE_THIRD, 1)),
                        signers={"enrollment": (S.PLANE_THIRD,),
                                 "acceptance": (S.PLANE_THIRD,)},
                        revocations=lambda: S.revocation_list(signer=S.PLANE_THIRD,
                                                              subject_key=S.PLANE_THIRD))),
        "ACCEPTED", [], ["R22.signature", "AC-10"])
    add("key-history-unusable-at-genesis",
        "level-1 at seq 0 signed by the pinned key, a key history whose entry is for another "
        "plane: refused KEY_INVALID, though the pinned key signs seq 0",
        ch(lambda c: {"files": {"history": S.key_change(
            S.PLANE, S.PLANE_NEXT, 1, plane_id="urn:uuid:00000000-0000-4000-8000-000000000000")},
            "args": {"--key-history": "history"}}), "REFUSED", ["KEY_INVALID"],
        ["R22.signature"])
    add("key-change-revocations-old-key",
        "level-1 at seq 1 under the next key, the history given, but the revocation list "
        "signed by the key before, which the change retired: a retired key never signs a "
        "current list (KEY_INVALID)",
        ch(m_key_change(1, across, revocations=lambda: S.revocation_list())),
        "REFUSED", ["KEY_INVALID"], ["R3", "R22.signature", "AC-4"])
    n = LIMITS.MAX_KEY_CHANGES
    add("limit-max-key-changes-at",
        f"level-1 at seq {n}, a key history of exactly MAX_KEY_CHANGES ({n}) changes in a "
        "row, the receipt signed by the last key: read, followed, accepted",
        ch(m_many(n, n, lambda: full_history(n))), "ACCEPTED", [],
        ["R22.signature", "VF-15"])
    add("limit-max-key-changes-over",
        f"the same with one change more ({n + 1}): over its cap, the history cannot be used, "
        "so only the pinned key is in force (KEY_INVALID; the acceptance's signature and the "
        "revocation list fail under it)",
        ch(m_many(n + 1, n, lambda: full_history(n + 1))), "REFUSED",
        ["KEY_INVALID", "KEY_REVOKED", "SIGNATURE_INVALID"], ["R22.signature", "VF-15"])
    b = LIMITS.MAX_KEY_HISTORY_BYTES
    add("limit-max-key-history-bytes-at",
        f"level-1 at seq 1 under the next key, its one change padded with blanks to exactly "
        f"MAX_KEY_HISTORY_BYTES ({b}) bytes: read, accepted",
        ch(m_key_change(1, lambda: padded_history(b))), "ACCEPTED", [],
        ["R22.signature", "VF-15"])
    add("limit-max-key-history-bytes-over",
        "the same file one byte longer: over its cap, the history cannot be used (KEY_INVALID; "
        "the acceptance's signature and the revocation list fail under the pinned key)",
        ch(m_key_change(1, lambda: padded_history(b + 1))), "REFUSED",
        ["KEY_INVALID", "KEY_REVOKED", "SIGNATURE_INVALID"], ["R22.signature", "VF-15"])
    # The whole key history given, over every file and every era, has its own caps (AC-17):
    # a file given twice counts twice.
    tl, tb = LIMITS.MAX_KEY_HISTORY_TOTAL_LINES, LIMITS.MAX_KEY_HISTORY_TOTAL_BYTES
    assert tl % n == 0 and tb % b == 0
    add("limit-max-key-history-total-lines-at",
        f"level-1 at seq {n}, the key history of MAX_KEY_CHANGES ({n}) changes in a row given "
        f"{tl // n} times: MAX_KEY_HISTORY_TOTAL_LINES ({tl}) lines over the files, each copy "
        "counting once as a record: read, followed, accepted",
        ch(m_history_files(m_many(n, n, lambda: full_history(n)),
                           lambda h: ({"history": h}, ["history"] * (tl // n)))),
        "ACCEPTED", [], ["R22.signature", "VF-15", "AC-17"])
    add("limit-max-key-history-total-lines-over",
        f"the same and one file more, holding a copy of the first change: {tl + 1} lines over "
        "the files, over the cap, so the history cannot be used before any line of it is read "
        "(KEY_INVALID; the acceptance's signature and the revocation list fail under the "
        "pinned key)",
        ch(m_history_files(m_many(n, n, lambda: full_history(n)),
                           lambda h: ({"history": h, "history-line": h.split(b"\n")[0] + b"\n"},
                                      ["history"] * (tl // n) + ["history-line"]))),
        "REFUSED", ["KEY_INVALID", "KEY_REVOKED", "SIGNATURE_INVALID"],
        ["R22.signature", "VF-15", "AC-17"])

    def total_bytes(extra: int):
        """Files of one change, given so that together they are MAX_KEY_HISTORY_TOTAL_BYTES
        and ``extra`` bytes: the change padded to a file's cap, given all but once, then once
        padded short of it by the change's own line, and that line as a file of its own."""
        def files(h: bytes):
            line = b"{" + h[1:].lstrip(b" ")
            short = b"{" + b" " * (b - 2 * len(line) + extra) + line[1:]
            return ({"history": h, "history-short": short, "history-line": line},
                    ["history"] * (tb // b - 1) + ["history-short", "history-line"])
        return files
    add("limit-max-key-history-total-bytes-at",
        f"level-1 at seq 1 under the next key, its one change in files that together are "
        f"exactly MAX_KEY_HISTORY_TOTAL_BYTES ({tb}) bytes (padded with blanks, a file given "
        "many times counting each time): read, accepted",
        ch(m_history_files(m_key_change(1, lambda: padded_history(b)), total_bytes(0))),
        "ACCEPTED", [], ["R22.signature", "VF-15", "AC-17"])
    add("limit-max-key-history-total-bytes-over",
        "the same with one blank more in one file: over the cap, the history cannot be used "
        "before any line of it is read (KEY_INVALID; the acceptance's signature and the "
        "revocation list fail under the pinned key)",
        ch(m_history_files(m_key_change(1, lambda: padded_history(b)), total_bytes(1))),
        "REFUSED", ["KEY_INVALID", "KEY_REVOKED", "SIGNATURE_INVALID"],
        ["R22.signature", "VF-15", "AC-17"])
    add("cli-previous-receipt-twice",
        "level-1 at seq 1, --previous-receipt given twice: a single-valued flag, bad input",
        ch(lambda c: dict(m_linked(1)(c), args={"--previous-receipt": ["previous",
                                                                       "previous"]})),
        "BAD_INPUT", [], ["VF-15"])
    add("cli-key-history-twice",
        "level-1, --key-history given twice with the same file: the flag repeats, one file for "
        "each era, and a copy counts once, accepted",
        ch(lambda c: {"files": {"history": b""},
                      "args": {"--key-history": ["history", "history"]}}),
        "ACCEPTED", [], ["VF-15", "AC-17"])
    add("key-history-empty",
        "level-1 at seq 0, an empty key history: no change, accepted",
        ch(lambda c: {"files": {"history": b""}, "args": {"--key-history": "history"}}),
        "ACCEPTED", [], ["R22.signature"])

    # Key changes: each change signed by both keys and naming its fork marker; the
    # history walked from any key in it; the retired key refused at and above its seq; a
    # second handover or a marker that disagrees is a fork (AC-3 to AC-6, AR-24).
    at_two = lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 2)
    add("key-rotation-followed-at-two",
        "level-1 at seq 2 signed by the next key, the history holding the change at seq 2 "
        "signed by both keys and naming the previous receipt (seq 1, the pinned key's) as "
        "the last acceptance the old key signed: accepted",
        ch(m_key_change(2, at_two)), "ACCEPTED", [],
        ["R22.signature", "AC-3", "AC-4", "AC-6", "AR-24"], {})
    add("key-rotation-pinned-newest",
        "the same, the verifier pinning the next key (the newest): the history walked "
        "backwards to the key before, accepted",
        ch(m_key_change(2, at_two, pinned=S.PLANE_NEXT)), "ACCEPTED", [],
        ["R22.signature", "AC-5"], {})
    add("key-rotation-pinned-newest-below-change",
        "level-1 at seq 1 signed by the first key, the change at seq 2 naming this receipt as "
        "the old key's last acceptance, the verifier pinning the next key: walked backwards, "
        "the first key is in force at seq 1, accepted",
        ch(m_key_change(1, at_two, signers=None, pinned=S.PLANE_NEXT)), "ACCEPTED", [],
        ["R22.signature", "AC-4", "AC-5"], {})
    add("key-rotation-retired-key-no-history",
        "level-1 at seq 2 signed by the first key, which a change at seq 2 retired, no key "
        "history given, the verifier pinning the first key: it cannot see the retirement, "
        "accepted with key changes not followed in its limits (a stated limit)",
        ch(m_key_change(2, None, signers=None, revocations=lambda: S.revocation_list(),
                        limits=("key changes not followed",))), "ACCEPTED", [],
        ["R22.signature", "AC-4"], {})
    add("key-rotation-retired-key-pinned-newest",
        "the same receipt, the verifier pinning the next key and given no history: the "
        "retired key does not sign for it, SIGNATURE_INVALID",
        ch(m_key_change(2, None, signers=None, revocations=None, pinned=S.PLANE_NEXT)),
        "REFUSED", ["KEY_REVOKED", "SIGNATURE_INVALID"], ["R22.signature", "AC-4", "AC-5"], {})
    add("key-rotation-retired-key-with-history",
        "level-1 at seq 2 signed by the first key, the history holding its retirement at seq "
        "2: the retired key at its retirement seq, SIGNATURE_INVALID (and the revocation "
        "list, signed by the retired key, KEY_INVALID)",
        ch(m_key_change(2, at_two, signers=None, revocations=None)), "REFUSED",
        ["KEY_INVALID", "SIGNATURE_INVALID"], ["R3", "R22.signature", "AC-4"], {})
    leak = lambda: S.key_change(S.PLANE, S.PLANE_THIRD, 2)
    third = {"enrollment": (S.PLANE_THIRD,), "acceptance": (S.PLANE_THIRD,)}
    third_list = lambda: S.revocation_list(signer=S.PLANE_THIRD, subject_key=S.PLANE_THIRD)
    add("key-rotation-leak-old-key-only",
        "level-1 at seq 2 signed by an attacker's key, the history handing the chain from the "
        "first key to it at seq 2 signed by the first key alone: not signed by the new key, "
        "the history cannot be used (KEY_INVALID), SIGNATURE_INVALID",
        ch(m_key_change(2, lambda: S.key_change(S.PLANE, S.PLANE_THIRD, 2,
                                                signers=(S.PLANE,)),
                        signers=third, revocations=None)), "REFUSED",
        ["KEY_INVALID", "SIGNATURE_INVALID"], ["R22.signature", "AC-3"], {})
    add("key-rotation-leak-pinned-old",
        "the attacker's history signed by the leaked first key and the attacker's key, the "
        "verifier pinning the first key and holding nothing else: accepted (a stated limit: "
        "pin the newest key)",
        ch(m_key_change(2, leak, signers=third, revocations=third_list)), "ACCEPTED", [],
        ["R22.signature", "AC-5"], {})
    add("key-rotation-leak-pinned-newest",
        "the same history, the verifier pinning the plane's real next key: its line of keys "
        "does not hold the pinned key, KEY_INVALID, SIGNATURE_INVALID",
        ch(m_key_change(2, leak, signers=third, revocations=None, pinned=S.PLANE_NEXT)),
        "REFUSED", ["KEY_INVALID", "KEY_REVOKED", "SIGNATURE_INVALID"], ["R22.signature",
                                                                       "AC-5"], {})
    add("key-rotation-second-handover",
        "level-1 at seq 2 signed by the next key, the history holding the real change at seq "
        "2 and then a second handover from the first key at seq 2 to an attacker's key: a "
        "fork, CONFLICTING_RECEIPTS",
        ch(m_key_change(2, lambda: history(at_two, leak))), "REFUSED",
        ["CONFLICTING_RECEIPTS"], ["R23", "R32", "AC-6", "AR-24", "AR-17"], {})
    add("key-rotation-second-handover-no-previous",
        "the same without the previous receipt: the fork is reported all the same, "
        "CONFLICTING_RECEIPTS",
        ch(m_key_change(2, lambda: history(at_two, leak), linked=False)), "REFUSED",
        ["CONFLICTING_RECEIPTS"], ["R23", "R32", "AC-6", "AR-24"])
    add("key-rotation-second-handover-other-over-cap",
        "the second handover, and another receipt over a receipt's caps: R23 refuses that "
        "receipt first (RECEIPT_TOO_LARGE, AR-13), and R32 reports the fork the history shows "
        "(CONFLICTING_RECEIPTS, AR-24)",
        ch(m_key_change(2, lambda: history(at_two, leak), others=(lambda c: b"{}\n" * 17,))),
        "REFUSED", ["CONFLICTING_RECEIPTS", "RECEIPT_TOO_LARGE"], ["R23", "R32", "AR-24", "AC-6"])
    add("key-rotation-same-entry-twice",
        "the real change at seq 2 given twice in the same bytes: it counts once, accepted",
        ch(m_key_change(2, lambda: history(at_two, at_two))), "ACCEPTED", [],
        ["R22.signature", "AC-6"])
    add("key-rotation-marker-disagrees-previous",
        "level-1 at seq 2 signed by the next key, the change at seq 2 naming another last "
        "acceptance than the previous receipt it was given (seq 1): a fork, "
        "CONFLICTING_RECEIPTS",
        ch(m_key_change(2, lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 2,
                                                last=S.sha256(b"ztip test only: another")))),
        "REFUSED", ["CONFLICTING_RECEIPTS"], ["R23", "R32", "AC-6", "AR-24"], {})
    add("key-rotation-marker-disagrees-link",
        "the same without the previous receipt: this acceptance at the change's seq links to "
        "another digest than the marker, a fork, CONFLICTING_RECEIPTS",
        ch(m_key_change(2, lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 2,
                                                last=S.sha256(b"ztip test only: another")),
                        linked=False)),
        "REFUSED", ["CONFLICTING_RECEIPTS"], ["R23", "R32", "AC-6", "AR-24"])
    add("key-rotation-old-key-signs-again",
        "level-1 at seq 1 newly signed by the first key, which a change at seq 2 retires "
        "naming another acceptance as its last: this acceptance is not the one the marker "
        "names, so it is not anchored to the change, CHAIN_LINK_MISMATCH (another line "
        "digest is not by itself a fork: it may be the same content in other bytes)",
        ch(m_key_change(1, lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 2,
                                                last=S.sha256(b"ztip test only: the real "
                                                              b"seq 1")),
                        signers=None)),
        "REFUSED", ["CHAIN_LINK_MISMATCH"], ["R32", "AR-26", "AC-6", "AC-7"], {})
    def _next_at_two(case):
        other = copy.deepcopy(case)
        when = S.parse_time(case["acceptance"]["predicate"]["timeVerified"]) \
            + timedelta(minutes=1)
        other["acceptance"]["predicate"]["timeVerified"] = when.strftime(STAMP)
        S.set_chain(other, 2)
        return S.assemble(other, signers=NEXT_SIGNS)
    add("key-rotation-marker-disagrees-other-at-change",
        "level-1 at seq 1 signed by the first key, which a change at seq 2 retires naming this "
        "acceptance, and another receipt at seq 2 signed by the next key whose link is not "
        "the marker: the plane signed both, a fork only R23 holds, CONFLICTING_RECEIPTS",
        ch(m_key_change(1, lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 2), signers=None,
                        others=(_next_at_two,))),
        "REFUSED", ["CONFLICTING_RECEIPTS"], ["R23", "AC-6", "AR-17"])
    add("key-rotation-marker-disagrees-other",
        "level-1 at seq 2 signed by the next key, without the previous receipt, another "
        "receipt for this tree at seq 1 (signed by the first key) whose line digest is not "
        "the change's marker: another line digest is not by itself a fork, so the link is "
        "not checked and the verdict partial",
        ch(m_key_marker_other()), "PARTIAL", [], ["R23", "AC-6", "AR-17"])

    # A fork is seen whatever inputs its halves arrive through.
    add("history-fork-previous-and-other",
        "level-1 at seq 2 linked to its previous receipt (seq 1), and another receipt for this "
        "tree that is another acceptance at seq 1: R23 weighs the previous receipt too, a "
        "fork, CONFLICTING_RECEIPTS",
        ch(m_previous_and_other(2)), "REFUSED", ["CONFLICTING_RECEIPTS"], ["R23", "AR-17"], {})
    add("history-fork-genesis-previous-and-other",
        "level-1 at seq 1 linked to a genesis (seq 0), and another receipt that is another "
        "genesis: a fork, CONFLICTING_RECEIPTS",
        ch(m_previous_and_other(1)), "REFUSED", ["CONFLICTING_RECEIPTS"], ["R23", "AR-17"], {})
    add("history-previous-also-other",
        "level-1 at seq 2 linked to its previous receipt, the same receipt bytes also given as "
        "another receipt: the same acceptance counts once, accepted",
        ch(m_previous_and_other(2, same=True)), "ACCEPTED", [], ["R23", "AR-17", "AC-2"])

    # A link names the exact bytes; a fork is other signed content (AC-2).
    add("chain-previous-other-bytes",
        "level-1 at seq 1, the previous receipt's acceptance with the unsigned keyid of its "
        "signature changed: the same statement in other bytes, not the line the link names, "
        "CHAIN_LINK_MISMATCH",
        ch(m_previous_rebytes(lambda e: e["signatures"][0].update(keyid="SHA256:" + "1" * 64))),
        "REFUSED", ["CHAIN_LINK_MISMATCH"], ["R32", "AR-23", "AC-2"], {})
    add("chain-previous-signature-added",
        "level-1 at seq 1, the previous receipt's acceptance with a stranger's signature "
        "added: other bytes, CHAIN_LINK_MISMATCH",
        ch(m_previous_rebytes(lambda e: e["signatures"].append(
            S.envelope(base64.b64decode(e["payload"]), S.STRANGER)["signatures"][0]))),
        "REFUSED", ["CHAIN_LINK_MISMATCH"], ["R32", "AR-23", "AC-2"])
    add("history-same-statement-other-bytes",
        "level-1 at seq 1, another receipt holding this receipt's acceptance with the "
        "unsigned keyid changed: the same signed content in other bytes counts once, "
        "accepted",
        ch(m_others(lambda c: _rebytes_acceptance(
            S.assemble(c), lambda e: e["signatures"][0].update(keyid="SHA256:" + "1" * 64)))),
        "ACCEPTED", [], ["R23", "AR-17", "AC-2"], {})
    add("history-same-bytes-twice",
        "level-1 at seq 1, this receipt's own bytes also given as another receipt: the same "
        "acceptance counts once, accepted",
        ch(m_others(lambda c: S.assemble(c))), "ACCEPTED", [], ["R23", "AR-17", "AC-2"])

    # chain_of's genesis pairing for the previous and other receipts.
    add("chain-previous-zero-not-genesis",
        "level-1 at seq 1, the previous receipt at seq 0 whose previousDigest is not the "
        "genesis value: its chain does not read, CHAIN_LINK_MISMATCH",
        ch(m_previous(lambda p: S.set_chain(p, 0, "1" * 64))), "REFUSED",
        ["CHAIN_LINK_MISMATCH"], ["R32", "AR-22", "AC-1"])
    add("chain-previous-one-genesis",
        "level-1 at seq 2, the previous receipt at seq 1 whose previousDigest is the genesis "
        "value: its chain does not read, CHAIN_LINK_MISMATCH",
        ch(m_previous(lambda p: S.set_chain(p, 1, S.GENESIS), own_seq=2)), "REFUSED",
        ["CHAIN_LINK_MISMATCH"], ["R32", "AR-22", "AC-1"])
    add("history-other-zero-not-genesis",
        "level-1 at seq 1, another receipt at seq 0 whose previousDigest is not the genesis "
        "value: its chain does not read, CONFLICTING_RECEIPTS",
        ch(m_others(oc(0, -1, "FAILED", lambda o: S.set_chain(o, 0, "1" * 64)))), "REFUSED",
        ["CONFLICTING_RECEIPTS"], ["R23", "AR-15", "AC-1"])
    add("history-other-one-genesis",
        "level-1 at seq 1, another receipt at seq 2 whose previousDigest is the genesis "
        "value: its chain does not read, CONFLICTING_RECEIPTS",
        ch(m_others(oc(2, 1, "PASSED", lambda o: S.set_chain(o, 2, S.GENESIS)))), "REFUSED",
        ["CONFLICTING_RECEIPTS"], ["R23", "AR-15", "AC-1"])

    # A retired key's acceptances count only when anchored to their key change (AC-4 to
    # AC-8, AR-25, AR-26). The rotation chain: K0 signs seqs 0 to 3, the change hands over to
    # K1 at seq 4 naming the real seq 3; the verifier pins K1 and holds the history.
    rot = "K0 signs seqs 0 to 3 and hands over to K1 at seq 4 (the change names the real " \
          "seq 3), the verifier pinning K1 with the history"
    for seq, where in ((0, "at seq 0 (a genesis)"), (2, "at seq 2, linked to the real seq 1")):
        name = "genesis" if seq == 0 else "linked"
        add(f"retired-forged-{name}-old-list",
            f"{rot}: an acceptance K0 signed again {where}, with a revocation list K0 signed: "
            "a retired key never signs a current list, KEY_INVALID",
            ch(m_rot(seq, forged=True, rlist="K0")), "REFUSED", ["KEY_INVALID"],
            ["R3", "AC-4"], {})
        add(f"retired-forged-{name}",
            f"{rot}: an acceptance K0 signed again {where}, with the plane's current list: "
            "not anchored to its key change, so partial without being asked, with that limit",
            ch(m_rot(seq, forged=True, limits=(NOT_ANCHORED_LIMIT,))), "PARTIAL", [],
            ["R32", "AR-20", "AR-26", "AC-7"], {})
        add(f"retired-forged-{name}-path",
            f"{rot}: the same forgery {where}, with the real acceptances above it up to seq 3 "
            "as anchoring receipts: the first of them does not link to it, "
            "CHAIN_LINK_MISMATCH",
            ch(m_rot(seq, forged=True, anchors=tuple(range(seq + 1, ROT_AT)))), "REFUSED",
            ["CHAIN_LINK_MISMATCH"], ["R32", "AR-26", "AC-7"], {})
        add(f"retired-forged-{name}-real-held",
            f"{rot}: the same forgery {where}, the real acceptance at that seq given as "
            "another receipt: a fork, CONFLICTING_RECEIPTS",
            ch(m_rot(seq, forged=True, others=(seq,))), "REFUSED", ["CONFLICTING_RECEIPTS"],
            ["R23", "AR-17", "AC-2"])
    add("retired-forged-newer-other-old-list",
        f"{rot}: an acceptance K0 signed again at seq 2, no previous receipt, the real seq 4 "
        "as another receipt, a list K0 signed: KEY_INVALID",
        ch(m_rot(2, forged=True, previous=False, others=(4,), rlist="K0")), "REFUSED",
        ["KEY_INVALID"], ["R3", "AC-4"])
    add("retired-forged-newer-other",
        f"{rot}: the same with the plane's current list: not anchored, partial",
        ch(m_rot(2, forged=True, previous=False, others=(4,), limits=(NOT_ANCHORED_LIMIT,))), "PARTIAL",
        [], ["R32", "AR-26", "AC-7"])
    add("retired-forged-early-warning-old-list",
        f"early warning, {rot}: an acceptance K0 signed again at seq 0, a list K0 signed: "
        "KEY_INVALID", ch(m_rot(0, forged=True, rlist="K0"), "early-warning"), "REFUSED",
        ["KEY_INVALID"], ["R3", "AC-4"])
    add("retired-forged-early-warning",
        f"early warning, {rot}: the same with the plane's current list: not anchored, partial",
        ch(m_rot(0, forged=True, limits=(NOT_ANCHORED_LIMIT,)), "early-warning"), "PARTIAL", [],
        ["R32", "AR-26", "AC-7"])
    add("retired-forged-before-change",
        f"{rot}: another acceptance K0 signed at seq 3, the seq the marker names: its line "
        "digest is not the marker, CHAIN_LINK_MISMATCH",
        ch(m_rot(3, forged=True)), "REFUSED", ["CHAIN_LINK_MISMATCH"],
        ["R32", "AR-26", "AC-6", "AC-7"], {})
    add("retired-forged-before-change-old-list",
        f"{rot}: the same with a list K0 signed: KEY_INVALID",
        ch(m_rot(3, forged=True, rlist="K0")), "REFUSED", ["KEY_INVALID"], ["R3", "AC-4"])
    for seq, where in ((4, "at the change's seq"), (5, "one above it")):
        add(f"retired-forged-seq-{seq}",
            f"{rot}: an acceptance K0 signed {where}: the retired key no longer signs, "
            "SIGNATURE_INVALID", ch(m_rot(seq, forged=True)), "REFUSED",
            ["SIGNATURE_INVALID"], ["R2", "R22.signature", "AC-4"])
        add(f"retired-forged-seq-{seq}-old-list",
            f"{rot}: the same with a list K0 signed: KEY_INVALID and SIGNATURE_INVALID",
            ch(m_rot(seq, forged=True, rlist="K0")), "REFUSED",
            ["KEY_INVALID", "SIGNATURE_INVALID"], ["R3", "R22.signature", "AC-4"])
    add("retired-forged-genesis-no-list",
        f"{rot}: an acceptance K0 signed again at seq 0, no revocation list: partial",
        ch(m_rot(0, forged=True, rlist=None, limits=(NOT_ANCHORED_LIMIT,))), "PARTIAL", [],
        ["R32", "AR-20", "AC-7"])

    # The honest side: a pre-rotation receipt anchored, or not (finding 2's cases).
    add("anchored-genesis",
        f"{rot}: the real seq 0 with the real seqs 1 to 3 as anchoring receipts and the "
        "plane's current list: anchored, accepted",
        ch(m_rot(0, anchors=(1, 2, 3))), "ACCEPTED", [], ["R32", "AR-26", "AC-7"], {})
    add("anchored-linked",
        f"{rot}: the real seq 2 linked to seq 1, the real seq 3 as anchoring receipt: accepted",
        ch(m_rot(2, anchors=(3,))), "ACCEPTED", [], ["R32", "AR-26", "AC-7"], {})
    add("anchored-before-change",
        f"{rot}: the real seq 3, the acceptance the marker names: anchored by itself, accepted",
        ch(m_rot(3)), "ACCEPTED", [], ["R32", "AR-26", "AC-7"], {})
    add("anchored-gap",
        f"{rot}: the real seq 0 with the real seqs 1 and 3 as anchoring receipts, seq 2 "
        "missing: not anchored, partial",
        ch(m_rot(0, anchors=(1, 3), limits=(NOT_ANCHORED_LIMIT,))), "PARTIAL", [],
        ["R32", "AR-26", "AC-7"])
    add("anchored-none",
        f"{rot}: the real seq 1 with the plane's current list and no anchoring receipt: not "
        "anchored, partial (never KEY_REVOKED)",
        ch(m_rot(1, limits=(NOT_ANCHORED_LIMIT,))), "PARTIAL", [], ["R3", "R32", "AR-26", "AC-4", "AC-7"],
        {})
    add("anchored-none-pinned-first",
        f"{rot}, but the verifier pinning K0: the real seq 1 without anchoring receipts, "
        "partial", ch(m_rot(1, pinned=None, limits=(NOT_ANCHORED_LIMIT,))), "PARTIAL", [],
        ["R32", "AC-5", "AC-7"])
    add("anchored-pinned-first",
        f"{rot}, but the verifier pinning K0: the real seq 1 with seqs 2 and 3 as anchoring "
        "receipts, accepted", ch(m_rot(1, pinned=None, anchors=(2, 3))), "ACCEPTED", [],
        ["R32", "AC-5", "AC-7"])
    add("anchored-same-twice",
        f"{rot}: the real seq 1 with seqs 2, 3 and 3 again as anchoring receipts: each copy "
        "counts once, accepted", ch(m_rot(1, anchors=(2, 3, 3))), "ACCEPTED", [],
        ["R32", "AR-25", "AC-7"])
    add("anchored-old-list-stale",
        f"{rot}: the real seq 1 anchored, with the plane's last K0 list (older than its "
        "maximum age): a retired key never signs a current list, KEY_INVALID",
        ch(m_rot(1, anchors=(2, 3), rlist=lambda: S.revocation_list(
            issued_on="2026-11-20T18:00:00Z"))), "REFUSED", ["KEY_INVALID"],
        ["R3", "AC-4"])
    add("anchored-enrollment-before-change",
        f"{rot}: the real seq 5, its acceptance K1 signed and its enrollment line K0 signed "
        "before the change: the enrollment is anchored by the acceptance naming it, accepted",
        ch(m_rot(5, enrollment=K0)), "ACCEPTED", [], ["R2", "AC-8"], {})
    add("anchored-enrollment-after-change",
        f"{rot}: the real seq 1, its acceptance K0 signed and its enrollment K1 signed, with "
        "seqs 2 and 3 as anchoring receipts: accepted",
        ch(m_rot(1, enrollment=K1, anchors=(2, 3))), "ACCEPTED", [], ["R2", "AC-7", "AC-8"])
    add("anchored-enrollment-stranger",
        f"{rot}: the real seq 5, its enrollment line signed by a stranger key, no key of the "
        "line: SIGNATURE_INVALID", ch(m_rot(5, enrollment=S.STRANGER)), "REFUSED",
        ["SIGNATURE_INVALID"], ["R2", "AC-8"])
    add("anchor-over-cap",
        f"{rot}: the real seq 1, an anchoring receipt of 17 lines: RECEIPT_TOO_LARGE",
        ch(m_rot(1, anchors=(2, 3, lambda ch_, c: b"{}\n" * 17))), "REFUSED",
        ["RECEIPT_TOO_LARGE"], ["R32", "AR-25"], {})
    add("anchor-unsigned",
        f"{rot}: the real seq 1, its seq 3 anchoring receipt signed by a stranger key: "
        "SIGNATURE_INVALID",
        ch(m_rot(1, anchors=(2, lambda ch_, c: _rebytes_acceptance(ch_[3], _stranger_only)))),
        "REFUSED", ["SIGNATURE_INVALID"], ["R32", "AR-25"], {})
    add("anchor-another-repository",
        f"{rot}: the real seq 1, anchoring receipts the real seqs 2 and 3 and an acceptance "
        "at seq 3 for repository 100002: another repository's, CHAIN_LINK_MISMATCH (never "
        "weighed as a fork)",
        ch(m_rot(1, anchors=(2, 3, lambda ch_, c: _rot_forged(ch_, c, 3,
                                                             repository_id="100002")))),
        "REFUSED", ["CHAIN_LINK_MISMATCH"], ["R32", "AR-25"], {})
    add("anchor-fork",
        f"{rot}: the real seq 1, anchoring receipts the real seqs 2 and 3 and another "
        "acceptance at seq 3: a fork, CONFLICTING_RECEIPTS",
        ch(m_rot(1, anchors=(2, 3, lambda ch_, c: _rot_forged(ch_, c, 3)))), "REFUSED",
        ["CONFLICTING_RECEIPTS"], ["R32", "AR-25"], {})
    add("anchor-fork-with-other",
        f"{rot}: the real seq 1 anchored by the real seqs 2 and 3, and another acceptance at "
        "seq 2 given as another receipt: R23 weighs the anchoring receipts too, a fork, "
        "CONFLICTING_RECEIPTS",
        ch(m_rot(1, anchors=(2, 3), others=(lambda ch_, c: _rot_forged(ch_, c, 2),))),
        "REFUSED", ["CONFLICTING_RECEIPTS"], ["R23", "AR-17"])
    add("anchor-link-broken",
        f"{rot}: the real seq 1, anchoring receipts another acceptance at seq 2 and the real "
        "seq 3: the real seq 3 does not link to it, CHAIN_LINK_MISMATCH",
        ch(m_rot(1, anchors=(lambda ch_, c: _rot_forged(ch_, c, 2), 3))), "REFUSED",
        ["CHAIN_LINK_MISMATCH"], ["R32", "AR-26", "AC-7"], {})
    add("anchor-top-not-marker",
        f"{rot}: the real seq 1, anchoring receipts the real seq 2 and another acceptance at "
        "seq 3: the top of the path is not the acceptance the marker names, "
        "CHAIN_LINK_MISMATCH",
        ch(m_rot(1, anchors=(2, lambda ch_, c: _rot_forged(ch_, c, 3)))), "REFUSED",
        ["CHAIN_LINK_MISMATCH"], ["R32", "AR-26"], {})
    add("anchor-other-bytes",
        f"{rot}: the real seq 1, anchoring receipts the real seq 2 and the real seq 3 with its "
        "keyid changed: links are exact bytes, CHAIN_LINK_MISMATCH",
        ch(m_rot(1, anchors=(2, lambda ch_, c: _rebytes_acceptance(ch_[3], _keyid_changed)))),
        "REFUSED", ["CHAIN_LINK_MISMATCH"], ["R32", "AR-26", "AC-2"])
    add("anchor-not-needed",
        f"{rot}: the real seq 5 under K1, the real seqs 1 to 3 given as anchoring receipts "
        "anyway: nothing to anchor, accepted",
        ch(m_rot(5, anchors=(1, 2, 3))), "ACCEPTED", [], ["R32", "AR-26"])
    add("cli-anchor-receipt-missing-file",
        "level-1, --anchor-receipt naming a file that does not exist: bad input",
        ch(lambda c: {"args": {"--anchor-receipt": ["no-such-file"]}}), "BAD_INPUT", [],
        ["VF-15"])

    # Forks are the same signed content, links the exact bytes (AC-2, AC-6).
    for name, edit in (("leading-space", None), ("reordered", _reordered),
                       ("keyid", _keyid_changed), ("signature-added", _stranger_added)):
        add(f"fork-evidence-other-{name}",
            f"level-1 at seq 2 linked to seq 1, this receipt also given as another receipt "
            f"in other bytes ({name}): the same signed content counts once, accepted",
            ch(m_other_copy(edit)), "ACCEPTED", [], ["R23", "AR-17", "AC-2"],
            {} if name == "keyid" else one)
    add("fork-evidence-other-previous-copy",
        "level-1 at seq 2 linked to seq 1, the previous receipt also given as another receipt "
        "with its keyid changed: the same signed content, accepted",
        ch(m_other_copy(_keyid_changed, of_previous=True)), "ACCEPTED", [],
        ["R23", "AR-17", "AC-2"])
    for name, edit in (("leading-space", None), ("signature-added", _stranger_added),
                       ("signatures-swapped", _swap_signatures)):
        add(f"fork-evidence-history-{name}",
            f"level-1 at seq 1 under the next key, the key history holding the real change "
            f"and the same entry in other bytes ({name}): one entry, accepted",
            ch(m_key_change(1, lambda edit=edit: history(
                across, (lambda: b" " + across()) if edit is None
                else (lambda: _entry_rebytes(across(), edit))))), "ACCEPTED", [],
            ["R22.signature", "AC-2", "AC-6"])
    add("fork-evidence-previous-copy-at-change",
        f"{rot}: the real seq 4, its previous receipt the real seq 3 with its keyid changed: "
        "not the bytes the link names, CHAIN_LINK_MISMATCH (never a fork)",
        ch(m_rot(4, previous=lambda ch_: _rebytes_acceptance(ch_[3], _keyid_changed)),),
        "REFUSED", ["CHAIN_LINK_MISMATCH"], ["R32", "AR-23", "AC-2", "AC-6"], {})

    # A retired key never comes back (AC-4).
    add("key-history-comeback",
        "level-1 at seq 3 signed by the first key, the history handing over from it to the "
        "next key at seq 2 and back at seq 3: a retired key never comes back, the history "
        "cannot be used, KEY_INVALID",
        ch(m_key_change(3, lambda: history((S.PLANE, S.PLANE_NEXT, 2),
                                           (S.PLANE_NEXT, S.PLANE, 3)),
                        signers=None, previous_signers=_by(S.PLANE_NEXT), revocations=None)),
        "REFUSED", ["KEY_INVALID"], ["R22.signature", "AC-4"], {})

    # A second handover is a fork wherever it sits in the file (AC-5, AC-6).
    real2 = lambda: S.key_change(S.PLANE, S.PLANE_NEXT, 2)
    thief2 = lambda: S.key_change(S.PLANE, S.PLANE_THIRD, 2)
    fourth = _keys(1)[1]
    placements = {
        "real-then-thief": (lambda: history(real2, thief2), None),
        "thief-then-real": (lambda: history(thief2, real2), None),
        "thief-then-real-pinned-next": (lambda: history(thief2, real2), S.PLANE_NEXT),
        "after-a-later-change": (lambda: history(real2, (S.PLANE_NEXT, fourth, 4), thief2),
                                 None),
        "another-seq": (lambda: history(real2, (S.PLANE, S.PLANE_THIRD, 3)), None),
        "pinned-thief": (lambda: history(real2, thief2), S.PLANE_THIRD),
    }
    for name, (file, pin) in placements.items():
        add(f"key-rotation-second-handover-{name}",
            "level-1 at seq 3 under the next key, linked to seq 2, the key history holding "
            f"two handovers from the first key ({name}): a fork whatever the order or pin, "
            "CONFLICTING_RECEIPTS",
            ch(m_key_change(3, file, previous_signers=NEXT_SIGNS, pinned=pin)), "REFUSED",
            ["CONFLICTING_RECEIPTS"], ["R23", "R32", "AR-24", "AC-5", "AC-6"],
            {} if name == "thief-then-real" else one)
    add("key-history-second-handover-from-pinned",
        "level-1 at seq 1 under the next key, the history holding the change at seq 1 and a "
        "second entry from the first key at seq 2: a second handover, CONFLICTING_RECEIPTS",
        ch(m_key_change(1, lambda: history((S.PLANE, S.PLANE_NEXT, 1),
                                           (S.PLANE, S.PLANE_THIRD, 2)))), "REFUSED",
        ["CONFLICTING_RECEIPTS"], ["R23", "R32", "AC-6"])

    # Checks the suite now holds (the witness as an old key, another repository's previous
    # acceptance at this seq).
    add("key-history-witness-old-key",
        "plane-witnessed at seq 1 under the next key, the verifier pinning it, the history "
        "handing over from the witness key to it: the witness key is never a key of the "
        "line, KEY_INVALID",
        ch(m_key_change(1, lambda: S.key_change(S.WITNESS, S.PLANE_NEXT, 1),
                        previous_signers=_by(S.WITNESS), pinned=S.PLANE_NEXT),
           "plane-witnessed"), "REFUSED", ["KEY_INVALID"], ["R22.signature"], {})
    add("chain-previous-another-repository-same-seq",
        "level-1 at seq 1, the previous receipt another acceptance at seq 1 for repository "
        "100002: another repository's, so no fork, CHAIN_LINK_MISMATCH alone",
        ch(m_previous(lambda p: S.set_chain(p, 1, repository_id="100002"))), "REFUSED",
        ["CHAIN_LINK_MISMATCH"], ["R23", "R32", "AR-17", "AR-22"])

    # Anchoring is transitive (AC-7): the path of an acceptance a retired key signed runs
    # across every later key change, up to the seq before the last one, whose fork marker
    # the newest key signs. The two-change chain: K0 signs seqs 0 to 3, K1 seqs 4 to 6, K2
    # from seq 7; the verifier pins K2 and holds both changes.
    two = "K0 signs seqs 0 to 3, K1 seqs 4 to 6 and K2 from seq 7 (each change naming the " \
          "real last acceptance of its old key), the verifier pinning K2 with the history"
    thief = ("a thief holding the retired K0 and K1 forges seqs 0 to 3 with K0 and puts its "
             "own K0-to-K1 change (signed by both, naming its forged seq 3) in place of the "
             "first entry, keeping the real K1-to-K2 entry")
    thief_history = lambda chain, t: _thief_first(t) + _rot2_second(chain)
    add("two-changes-thief-path",
        f"{two}; {thief}: its forged seq 1 with its forged seqs 2 and 3 as anchoring "
        "receipts: the path stops at a retired key, not anchored, partial",
        ch(m_rot2(1, own="thief", anchors=(("thief", 2), ("thief", 3)), history=thief_history,
                  limits=(NOT_ANCHORED_LIMIT,))), "PARTIAL", [],
        ["R32", "AR-20", "AR-26", "AC-7"], {})
    add("two-changes-thief-no-path",
        f"{two}; {thief}: its forged seq 1 without anchoring receipts: not anchored, partial",
        ch(m_rot2(1, own="thief", history=thief_history, limits=(NOT_ANCHORED_LIMIT,))),
        "PARTIAL", [], ["R32", "AR-26", "AC-7"])
    add("two-changes-thief-path-real-above",
        f"{two}; {thief}: its forged seqs 2 and 3 and the real seqs 4 to 6 as anchoring "
        "receipts: the real seq 4 does not link to the forged marker, a fork, "
        "CONFLICTING_RECEIPTS",
        ch(m_rot2(1, own="thief", anchors=(("thief", 2), ("thief", 3), 4, 5, 6),
                  history=thief_history)), "REFUSED", ["CONFLICTING_RECEIPTS"],
        ["R32", "AR-24", "AC-6"], {})
    add("two-changes-thief-path-forged-above",
        f"{two}; {thief}: its forged seqs 2 to 6 (4 to 6 signed with K1) as anchoring "
        "receipts: the top of the path is not the acceptance the K1-to-K2 change names, "
        "CHAIN_LINK_MISMATCH",
        ch(m_rot2(1, own="thief", anchors=tuple(("thief", n) for n in range(2, ROT2_AT)),
                  history=thief_history)), "REFUSED", ["CHAIN_LINK_MISMATCH"],
        ["R32", "AR-26", "AC-7"], {})
    add("two-changes-thief-real-entry-too",
        f"{two}; {thief}, the real first entry also in the history: two handovers from K0, a "
        "fork, CONFLICTING_RECEIPTS",
        ch(m_rot2(1, own="thief", anchors=(("thief", 2), ("thief", 3)),
                  history=lambda chain, t: _thief_first(t) + _rot_change(chain)
                  + _rot2_second(chain))), "REFUSED", ["CONFLICTING_RECEIPTS"],
        ["R23", "R32", "AC-6"])
    for name, pin in (("pinned-first", None), ("pinned-middle", K1)):
        add(f"two-changes-thief-path-{name}",
            f"{two}, but the verifier pinning {'K0' if pin is None else 'K1'}; {thief}: its "
            "forged seq 1 with its forged seqs 2 and 3: the newest key is K2 whatever key "
            "is pinned, not anchored, partial",
            ch(m_rot2(1, own="thief", anchors=(("thief", 2), ("thief", 3)),
                      history=thief_history, pinned=pin, limits=(NOT_ANCHORED_LIMIT,))),
            "PARTIAL", [], ["R32", "AC-5", "AC-7"])
    k1_only = "a thief holding the retired K1 alone signs another acceptance at seq 5"
    forged5 = lambda chain, t, case: _forged_on(chain, case, 5, K1)
    add("two-changes-k1-thief-no-path",
        f"{two}; {k1_only}, linked to the real seq 4: not anchored, partial",
        ch(m_rot2(5, own=forged5, limits=(NOT_ANCHORED_LIMIT,))), "PARTIAL", [],
        ["R32", "AR-26", "AC-7"])
    add("two-changes-k1-thief-real-path",
        f"{two}; {k1_only}, with the real seq 6 as anchoring receipt: it does not link to "
        "the forgery, CHAIN_LINK_MISMATCH",
        ch(m_rot2(5, own=forged5, anchors=(6,))), "REFUSED", ["CHAIN_LINK_MISMATCH"],
        ["R32", "AR-26", "AC-7"])
    add("two-changes-k1-thief-forged-path",
        f"{two}; {k1_only} and another at seq 6 linked to it: the top of the path is not the "
        "acceptance the K1-to-K2 change names, CHAIN_LINK_MISMATCH",
        ch(m_rot2(5, own=forged5, anchors=(
            lambda chain, t, case: _forged_on(chain, case, 6, K1,
                                              _forged_on(chain, case, 5, K1)),))),
        "REFUSED", ["CHAIN_LINK_MISMATCH"], ["R32", "AR-26", "AC-7"])
    k0_only = "a thief holding the retired K0 alone signs another acceptance at seq 1"
    forged1 = lambda chain, t, case: _forged_on(chain, case, 1, K0)
    add("two-changes-k0-thief-no-path",
        f"{two}; {k0_only}, linked to the real seq 0: not anchored, partial",
        ch(m_rot2(1, own=forged1, limits=(NOT_ANCHORED_LIMIT,))), "PARTIAL", [],
        ["R32", "AR-26", "AC-7"])
    add("two-changes-k0-thief-real-path",
        f"{two}; {k0_only}, with the real seqs 2 to 6 as anchoring receipts: the real seq 2 "
        "does not link to it, CHAIN_LINK_MISMATCH",
        ch(m_rot2(1, own=forged1, anchors=tuple(range(2, ROT2_AT)))), "REFUSED",
        ["CHAIN_LINK_MISMATCH"], ["R32", "AR-26", "AC-7"])
    add("two-changes-second-marker-off",
        f"{two}, but the K1-to-K2 change naming the real seq 5 as K1's last: the real seq 1 "
        "with the real seqs 2 to 6 as anchoring receipts reaches that marker, and seq 6 is "
        "not the acceptance it names, CHAIN_LINK_MISMATCH",
        ch(m_rot2(1, anchors=tuple(range(2, ROT2_AT)),
                  history=lambda chain, t: _rot_change(chain) + _rot2_second(chain, 5))),
        "REFUSED", ["CHAIN_LINK_MISMATCH"], ["R32", "AR-26", "AC-7"], {})
    add("two-changes-second-marker-off-held",
        f"{two}, but the K1-to-K2 change naming the real seq 5: the real seq 7, linked to the "
        "real seq 6, is held at the change's seq and does not link to that marker, a fork, "
        "CONFLICTING_RECEIPTS",
        ch(m_rot2(7, history=lambda chain, t: _rot_change(chain) + _rot2_second(chain, 5))),
        "REFUSED", ["CONFLICTING_RECEIPTS"], ["R23", "R32", "AR-24", "AC-6"], {})

    # The honest side of the two-change chain, both ways.
    add("two-changes-anchored-whole",
        f"{two}: the real seq 1 with the real seqs 2 to 6 as anchoring receipts: anchored "
        "across both changes, accepted",
        ch(m_rot2(1, anchors=tuple(range(2, ROT2_AT)))), "ACCEPTED", [],
        ["R32", "AR-26", "AC-7"], {})
    add("two-changes-anchored-first-change-only",
        f"{two}: the real seq 1 with the real seqs 2 and 3 alone: the path stops at K1, itself "
        "retired, not anchored, partial",
        ch(m_rot2(1, anchors=(2, 3), limits=(NOT_ANCHORED_LIMIT,))), "PARTIAL", [],
        ["R32", "AR-20", "AR-26", "AC-7"], {})
    for name, pin in (("pinned-first", None), ("pinned-middle", K1)):
        add(f"two-changes-anchored-whole-{name}",
            f"{two}, but the verifier pinning {'K0' if pin is None else 'K1'}: the real seq 1 "
            "with the real seqs 2 to 6: accepted",
            ch(m_rot2(1, anchors=tuple(range(2, ROT2_AT)), pinned=pin)), "ACCEPTED", [],
            ["R32", "AC-5", "AC-7"])
    add("two-changes-middle-anchored",
        f"{two}: the real seq 5, signed by K1, with the real seq 6 as anchoring receipt: "
        "accepted", ch(m_rot2(5, anchors=(6,))), "ACCEPTED", [], ["R32", "AR-26", "AC-7"], {})
    add("two-changes-middle-not-anchored",
        f"{two}: the real seq 5, signed by K1, without anchoring receipts: K1 is retired, not "
        "anchored, partial", ch(m_rot2(5, limits=(NOT_ANCHORED_LIMIT,))), "PARTIAL", [],
        ["R32", "AR-20", "AR-26", "AC-4", "AC-7"], {})
    add("two-changes-middle-before-change",
        f"{two}: the real seq 6, the acceptance the K1-to-K2 change names: anchored by "
        "itself, accepted", ch(m_rot2(6)), "ACCEPTED", [], ["R32", "AR-26", "AC-7"])
    add("two-changes-newest",
        f"{two}: the real seq 8, signed by K2: nothing to anchor, accepted",
        ch(m_rot2(8)), "ACCEPTED", [], ["R32", "AC-4"])
    add("two-changes-middle-key-list",
        f"{two}: the real seq 8 with a revocation list K1 signed: K1 is retired, a retired "
        "key never signs a current list, KEY_INVALID",
        ch(m_rot2(8, rlist="K1")), "REFUSED", ["KEY_INVALID"], ["R3", "AC-4"], {})
    add("two-changes-anchored-whole-old-list",
        f"{two}: the real seq 1 anchored across both changes, with a revocation list K0 "
        "signed: KEY_INVALID", ch(m_rot2(1, anchors=tuple(range(2, ROT2_AT)), rlist="K0")),
        "REFUSED", ["KEY_INVALID"], ["R3", "AC-4"])
    add("two-changes-middle-key-comeback",
        f"{two}, the history also handing over from K2 back to K1 at seq 9, no revocation "
        "list: a retired key never comes back, the history cannot be used, KEY_INVALID",
        ch(m_rot2(8, rlist=None, history=lambda chain, t: _rot_change(chain)
                  + _rot2_second(chain) + S.key_change(K2, K1, 9))), "REFUSED", ["KEY_INVALID"],
        ["R22.signature", "AC-4"], {})

    # A copy in other bytes beside the exact line neither breaks the path nor fills it (AR-26).
    copy2 = lambda ch_, c: _rebytes_acceptance(ch_[2], _keyid_changed)
    copy3 = lambda ch_, c: _rebytes_acceptance(ch_[3], _keyid_changed)
    add("anchored-copy-beside",
        f"{rot}: the real seq 1 anchored by the real seqs 2 and 3, and seq 2 again with its "
        "keyid changed: the line the link names is held, the copy breaks nothing, accepted",
        ch(m_rot(1, anchors=(2, copy2, 3))), "ACCEPTED", [], ["R32", "AR-26", "AC-2"], {})
    add("anchored-copy-beside-top",
        f"{rot}: the real seq 1 anchored by the real seqs 2 and 3, and seq 3 again with its "
        "keyid changed: the acceptance the marker names is held, accepted",
        ch(m_rot(1, anchors=(2, 3, copy3))), "ACCEPTED", [], ["R32", "AR-26", "AC-2"], {})
    add("anchored-copy-only",
        f"{rot}: the real seq 1 anchored by the real seq 3 and seq 2 with its keyid changed "
        "only: the copy is not the line seq 3 names, CHAIN_LINK_MISMATCH",
        ch(m_rot(1, anchors=(copy2, 3))), "REFUSED", ["CHAIN_LINK_MISMATCH"],
        ["R32", "AR-26", "AC-2"])

    # The path never counts the change's own seq (AC-7).
    add("anchored-gap-change-seq",
        f"{rot}: the real seq 1 with the real seqs 3 and 4 as anchoring receipts, seq 2 "
        "missing: the change's seq is no part of the path, not anchored, partial",
        ch(m_rot(1, anchors=(3, 4), limits=(NOT_ANCHORED_LIMIT,))), "PARTIAL", [],
        ["R32", "AR-26", "AC-7"])
    add("retired-forged-gap-change-seq",
        f"{rot}: an acceptance K0 signed again at seq 1, with the real seqs 3 and 4 as "
        "anchoring receipts, seq 2 missing: not anchored, partial",
        ch(m_rot(1, forged=True, anchors=(3, 4), limits=(NOT_ANCHORED_LIMIT,))), "PARTIAL", [],
        ["R32", "AR-26", "AC-7"])

    # A newer FAILED acceptance for the tree is never ignored, whatever input it arrives
    # through (AR-17).
    failed = lambda one: acceptance_failed(one, "RESULTS_CONTRADICT_STATUS")

    def failed_other_tree(one):
        failed(one)
        one["acceptance"]["subject"] = [{"digest": {"gitTree": "1" * 40}}]

    add("anchor-failed-then-passed",
        f"{rot}: the real seq 1 PASSED, anchored by the real seqs 2 and 3, seq 2 a FAILED "
        "acceptance for the same tree and seq 3 a PASSED one: every acceptance held decides, "
        "the newest (seq 3) passed, accepted after one failure",
        ch(m_rot(1, anchors=(2, 3), edits={2: failed})), "ACCEPTED", [], ["R23", "AR-17"], {})
    add("anchor-failed-same-tree-top",
        f"{rot}: the real seq 1 PASSED, anchored by the real seqs 2 and 3, the real seq 3 a "
        "FAILED acceptance for the same tree: the newest acceptance for the tree, given as "
        "an anchoring receipt, is FAILED, TREE_DECIDED_FAILED",
        ch(m_rot(1, anchors=(2, 3), edits={3: failed})), "REFUSED", ["TREE_DECIDED_FAILED"],
        ["R23", "AR-17"], {})
    add("anchor-failed-same-tree-alone",
        f"{rot}: the real seq 1 with the FAILED seq 2 alone as anchoring receipt (the path "
        "not whole): the newer FAILED acceptance still decides, TREE_DECIDED_FAILED",
        ch(m_rot(1, anchors=(2,), edits={2: failed})), "REFUSED", ["TREE_DECIDED_FAILED"],
        ["R23", "AR-17"])
    add("anchor-failed-same-tree-outside-path",
        f"{rot}: the real seq 1 anchored by the real seqs 2 and 3, and the real seq 5, a "
        "FAILED acceptance for the same tree, as one more anchoring receipt: "
        "TREE_DECIDED_FAILED",
        ch(m_rot(1, anchors=(2, 3, 5), edits={5: failed})), "REFUSED",
        ["TREE_DECIDED_FAILED"], ["R23", "AR-17"])
    add("anchor-failed-other-tree",
        f"{rot}: the real seq 1 anchored by the real seqs 2 and 3, seq 2 a FAILED acceptance "
        "for another tree: it does not decide this tree, accepted",
        ch(m_rot(1, anchors=(2, 3), edits={2: failed_other_tree})), "ACCEPTED", [],
        ["R23", "AR-17"])
    add("anchor-failed-then-passed-as-other",
        f"{rot}: the same, the FAILED seq 2 also given as another receipt: the newest held "
        "(seq 3, an anchoring receipt) still decides, accepted, the same answer whatever "
        "input the FAILED one arrives through",
        ch(m_rot(1, anchors=(2, 3), others=(2,), edits={2: failed})), "ACCEPTED", [],
        ["R23", "AR-17"])
    add("anchor-failed-same-tree-top-as-other",
        f"{rot}: the real seq 1 anchored by the real seqs 2 and 3, the FAILED seq 3 also given "
        "as another receipt: TREE_DECIDED_FAILED, the same answer as through the anchors",
        ch(m_rot(1, anchors=(2, 3), others=(3,), edits={3: failed})), "REFUSED",
        ["TREE_DECIDED_FAILED"], ["R23", "AR-17"])
    add("previous-failed-same-tree",
        f"{rot}: the real seq 1 anchored, its previous receipt the real seq 0, a FAILED "
        "acceptance for the same tree: an older failure, accepted",
        ch(m_rot(1, anchors=(2, 3), edits={0: failed})), "ACCEPTED", [], ["R23", "AR-17"])

    # Without an acceptance line the key history is not weighed (R22.signature), and R3
    # reads no list without the plane's time.
    gone = "its acceptance line removed"
    for name, extra in (("", {}), ("-alone", {"previous": False}),
                        ("-no-list", {"rlist": None}),
                        ("-partial", {"more_args": {"--partial": True}}),
                        ("-other", {"others": (4,)})):
        add(f"missing-acceptance-history{name}",
            f"{rot}: the receipt at seq 5 (its enrollment K1 signed), {gone}"
            f"{', ' + name[1:].replace('-', ' ') if name else ''}: the history is not "
            "weighed, the missing line decides at stage 6, ACCEPTANCE_MISSING",
            ch(m_rot(5, drop_acceptance=True, **extra)), "REFUSED", ["ACCEPTANCE_MISSING"],
            ["R22", "R22.signature"], {} if not name else one)
    add("missing-acceptance-history-old-enrollment",
        f"{rot}: the receipt at seq 1 (its enrollment K0 signed), {gone}: judged under the "
        "pinned K1 alone, SIGNATURE_INVALID",
        ch(m_rot(1, drop_acceptance=True)), "REFUSED", ["SIGNATURE_INVALID"],
        ["R2", "R22.signature"], {})
    add("missing-acceptance-history-old-enrollment-path",
        f"{rot}: the same with the real seqs 2 and 3 as anchoring receipts: "
        "SIGNATURE_INVALID", ch(m_rot(1, drop_acceptance=True, anchors=(2, 3))), "REFUSED",
        ["SIGNATURE_INVALID"], ["R2", "R22.signature"])
    add("missing-acceptance-history-old-list",
        f"{rot}: the receipt at seq 1, {gone}, a list K0 signed: no plane time to judge the "
        "list at, so R3 reads none, SIGNATURE_INVALID alone",
        ch(m_rot(1, drop_acceptance=True, rlist="K0")), "REFUSED", ["SIGNATURE_INVALID"],
        ["R2", "R3", "R22.signature"], {})
    add("missing-acceptance-history-pinned-first",
        f"{rot}, but the verifier pinning K0: the receipt at seq 1, {gone}: ACCEPTANCE_MISSING",
        ch(m_rot(1, drop_acceptance=True, pinned=None)), "REFUSED", ["ACCEPTANCE_MISSING"],
        ["R3", "R22", "R22.signature"], {})
    add("missing-acceptance-list-unread",
        f"{rot}: the receipt at seq 5, {gone}, no key history, a list signed by K0, a key "
        "the verifier does not pin: R3 reads no list without the plane's time, "
        "ACCEPTANCE_MISSING",
        ch(m_rot(5, drop_acceptance=True, history=None, rlist="K0")), "REFUSED",
        ["ACCEPTANCE_MISSING"], ["R3", "R22"], {})

    # Without a key history the limit is shown at every seq, the genesis included.
    add("retired-forged-genesis-no-history",
        f"{rot}, but the verifier pinning K0 and given no history: an acceptance K0 signed "
        "again at seq 0 is accepted, the report listing key changes not followed",
        ch(m_rot(0, forged=True, pinned=None, history=None, rlist="K0",
                 limits=("key changes not followed",))), "ACCEPTED", [],
        ["R22.signature", "AC-5"], {})

    # A fork half a leaked retired key could sign stays a fork (AC-2, stated limits).
    add("retired-fork-evidence-anchored",
        f"{rot}: the real seq 1 anchored by the real seqs 2 and 3, and another acceptance at "
        "seq 1 signed with K0 as another receipt: CONFLICTING_RECEIPTS (the plane's fork, or "
        "a forgery with the leaked retired key; refused either way)",
        ch(m_rot(1, anchors=(2, 3), others=(lambda ch_, c: _rot_forged(ch_, c, 1),))),
        "REFUSED", ["CONFLICTING_RECEIPTS"], ["R23", "AR-17", "AC-2"])

    # An acceptance whose seq does not read is judged under the newest key alone (AC-4).
    def unordered(key):
        def make(chain, thief, case):
            one = copy.deepcopy(case)
            one["acceptance"]["predicate"]["timeVerified"] = _rot_when(case, ROT2_TOP, 5)
            del one["acceptance"]["predicate"][S.CHAIN]
            return S.assemble(one, signers=_by(key))
        return make
    two = "two key changes (K0 to K1 at seq 4, K1 to K2 at seq 7), the verifier pinning K0"
    for where, field, code, rule in (
            ("other", "others", "CONFLICTING_RECEIPTS", "AR-15"),
            ("previous", "previous", "CHAIN_LINK_MISMATCH", "AR-22"),
            ("anchor", "anchors", "CHAIN_LINK_MISMATCH", "AR-25")):
        for name, key, verdict_code, rules in (
                ("newest", K2, code, ["R2", rule, "AC-4"]),
                ("first", K0, "SIGNATURE_INVALID", ["R2", "AC-4"])):
            item = unordered(key)
            given = {field: item if field == "previous" else (item,)}
            add(f"unordered-{where}-by-{name}",
                f"{two}: the receipt at seq 8, and as the {where} receipt an acceptance with "
                f"no chain block signed by the {name} key: a seq that does not read is "
                f"judged under the newest key alone, {verdict_code}",
                ch(m_rot2(ROT2_TOP, pinned=None, **given)), "REFUSED", [verdict_code],
                rules)
    return found


SETTLED.update(_chain_settled())


# -- A chain idle across key changes (AC-10), chain eras and breaks (AC-11 to AC-15) ----------

K3 = S.PLANE_FOURTH
KS = S.STRANGER
#: The idle chain: K0 signs seqs 0 to 3, the chain is idle while the keys change at seq 4.
IDLE_AT = 4
IDLE_KEYS = (K0, K1, K2, K3)
#: The break chain: K0 signs seqs 0 to 4 of era 0, the plane loses K0, and a break record ends
#: era 0 at seq 5; era 1 starts from seq 0 under the break's new key.
BREAK_AT = 5
BEFORE_BREAK_LIMIT = "signed before a chain break, not anchored across it"
_STAND_IN = S.sha256(b"ztip test only: an acceptance the plane never signed")


def _break_limit(seq: int, reason: str = "KEY_LOST", era: int = 0, held=None) -> str:
    """The head of a break's limit line (AC-13), with AC-15's comparison when ``held`` is
    True (the last held acceptance is the one held) or False (it is not)."""
    head = f"chain break at era {era} seq {seq} ({reason})"
    if held is None:
        return head
    return head + (", last held acceptance held" if held else
                   ", last held acceptance not the one held")


def _pos(at) -> tuple:
    """A chain position: ``(era, seq)``, or a bare seq of era 0."""
    return at if isinstance(at, tuple) else (0, at)


def change(old, new, seq, era=0, **more) -> dict:
    return {"kind": "change", "old": old, "new": new, "seq": seq, "era": era, **more}


def brk(old, new, seq, reason="KEY_LOST", era=0, **more) -> dict:
    return {"kind": "break", "old": old, "new": new, "seq": seq, "era": era,
            "reason": reason, **more}


def _start(ev: dict) -> tuple:
    """The position from which an event's new key signs: an entry's own, a break's next era
    from seq 0."""
    return (ev["era"] + 1, 0) if ev["kind"] == "break" else (ev["era"], ev["seq"])


def _ordinal(events: list, at: tuple) -> int:
    """How many acceptances of the honest chain come before ``at``: each era a break ended
    counts its seqs below the break."""
    count = at[1]
    for era in range(at[0]):
        ends = [ev["seq"] for ev in events if ev["kind"] == "break" and ev["era"] == era]
        count += ends[0] if ends else 0
    return count


def _scenario(case: dict, events: list, top, *, signer_at: dict | None = None,
              link_at: dict | None = None) -> tuple[dict, list]:
    """The honest chain up to position ``top`` for ``case``'s tree under ``events`` (key-change
    entries and break records, in file order), by position, and the history's lines in that
    order. An era a break ends holds the seqs below the break's; the next era starts from seq
    0. The acceptance at a position is signed by the new key of the last event whose new key
    signs from it or below (K0 below every event), unless ``signer_at`` names another; it links
    to the acceptance one seq below in its era, at seq 0 of a later era to the break that
    started it, unless ``link_at`` gives a function of (chain, lines). An event's fork marker
    or last held acceptance is the honest one unless it names ``last`` (a digest, or a
    function of (chain, lines)). ``signers`` and ``edit`` of an event are passed on."""
    top = _pos(top)
    signer_at = {_pos(k): v for k, v in (signer_at or {}).items()}
    link_at = {_pos(k): v for k, v in (link_at or {}).items()}
    lines: list = [None] * len(events)
    chain: dict = {}
    starts: dict = {0: None}             # the line digest an era's seq 0 names (era 0: genesis)
    for era in range(top[0] + 1):
        ends = [ev["seq"] for ev in events if ev["kind"] == "break" and ev["era"] == era]
        last_seq = top[1] if era == top[0] else (ends[0] - 1 if ends else -1)
        for seq in range(last_seq + 2):
            held = S.acceptance_digest(chain[(era, seq - 1)]) if seq else starts.get(era)
            for i, ev in enumerate(events):
                if lines[i] is not None or ev["era"] != era or ev["seq"] != seq:
                    continue
                last = ev.get("last")
                if callable(last):
                    last = last(chain, lines)
                more = {k: ev[k] for k in ("signers", "edit") if k in ev}
                if ev["kind"] == "change":
                    lines[i] = S.key_change(ev["old"], ev["new"], seq, era=era,
                                            last=last or held or _STAND_IN, **more)
                else:
                    lines[i] = S.chain_break(ev["old"], ev["new"], seq, era=era,
                                             last=last or held or _STAND_IN,
                                             reason=ev["reason"], **more)
                    starts.setdefault(era + 1, S.line_digest(lines[i]))
            if seq > last_seq:
                break
            at = (era, seq)
            key = K0
            for ev in events:
                if _start(ev) <= at:
                    key = ev["new"]
            key = signer_at.get(at, key)
            one = copy.deepcopy(case)
            one["acceptance"]["predicate"]["timeVerified"] = _rot_when(case,
                                                                      _ordinal(events, at))
            link = link_at.get(at)
            S.set_chain(one, seq, link(chain, lines) if link else held, era=era)
            chain[at] = S.assemble(one, signers=_by(key))
    for i, ev in enumerate(events):       # an event above the top: never signed for
        if lines[i] is None:
            maker = S.key_change if ev["kind"] == "change" else S.chain_break
            extra = {"reason": ev["reason"]} if ev["kind"] == "break" else {}
            more = {k: ev[k] for k in ("signers", "edit") if k in ev}
            last = ev.get("last")
            if callable(last):
                last = last(chain, lines)
            lines[i] = maker(ev["old"], ev["new"], ev["seq"], era=ev["era"],
                             last=last or _STAND_IN, **extra, **more)
    return chain, lines


def m_scn(events: list, at, *, top=None, own=None, previous=True, anchors=(), others=(),
          rlist="newest", pinned="newest", history=True, limits=(), signer_at=None,
          link_at=None, era0=False):
    """This receipt at position ``at`` (``(era, seq)`` or a seq of era 0) of
    :func:`_scenario`'s chain: ``own`` a function of (chain, case) for another one;
    ``previous`` True (the one below in its era, none at seq 0), False, a position or a
    function; ``anchors`` and ``others`` positions or functions; ``rlist`` and ``pinned``
    "newest" (the new key of the last event), a key, or None (no list; the plane's first key
    pinned); ``history`` True (the events' lines), False (none) or a function of
    (lines, chain). ``era0``: also give era 0's history, with no key change, as an empty
    file of its own (AC-17), so that a history beginning with a break ending era 0 holds era 0
    (AC-18)."""
    at = _pos(at)
    newest = events[-1]["new"] if events else K0

    def item(given, chain, case):
        return given(chain, case) if callable(given) else chain[_pos(given)]

    def make(case):
        chain, lines = _scenario(case, events, max(at, _pos(top)) if top is not None else at,
                                 signer_at=signer_at, link_at=link_at)
        mine = own(chain, case) if own is not None else chain[at]
        files, args = {}, {}
        if previous is True and at[1] > 0:
            files["previous"] = chain[(at[0], at[1] - 1)]
        elif previous is not True and previous is not False:
            files["previous"] = item(previous, chain, case)
        if "previous" in files:
            args["--previous-receipt"] = "previous"
        for kind, flag, given in (("anchor", "--anchor-receipt", anchors),
                                  ("other", "--other-receipt", others)):
            for n, one in enumerate(given):
                files[f"{kind}-{n}"] = item(one, chain, case)
            if given:
                args[flag] = [f"{kind}-{n}" for n in range(len(given))]
        if history is not False:
            got = history(lines, chain) if callable(history) else b"".join(lines)
            if isinstance(got, list):
                # One file for each era, in the order given (AC-16, AC-17).
                names = [f"history-{n}" for n in range(len(got))]
                files.update(zip(names, got))
            else:
                files["history"], names = got, ["history"]
            args["--key-history"] = names if len(names) > 1 else names[0]
            if era0:
                files["history-era-0"] = b""
                args["--key-history"] = ["history", "history-era-0"]
        if rlist is None:
            args["--revocations"] = None
        else:
            signer = newest if rlist == "newest" else rlist
            files["list"] = S.revocation_list(signer=signer, subject_key=signer)
            args["--revocations"] = "list"
        if pinned is not None:
            key = newest if pinned == "newest" else pinned
            files["pin"], args["--plane-key"] = S.public_pem(key), "pin"
            args["--plane-key-id"] = S.key_id(key)
        out = {"files": files, "args": args, "receipt": lambda c: mine}
        if limits:
            out["limits"] = list(limits)
        return out
    return make


def _signed_by(key, at, link=None, events=(), result=None, enrollment=None):
    """Another acceptance at position ``at``, five seconds after the honest one there, signed
    by ``key``, linked to ``link(chain)`` (default: the honest acceptance one seq below in its
    era); ``result`` FAILED makes it a failed acceptance."""
    at = _pos(at)

    def make(chain, case):
        one = copy.deepcopy(case)
        one["acceptance"]["predicate"]["timeVerified"] = _rot_when(
            case, _ordinal(list(events), at), 5)
        S.set_chain(one, at[1], link(chain) if link else
                    S.acceptance_digest(chain[(at[0], at[1] - 1)]), era=at[0])
        if result == "FAILED":
            acceptance_failed(one, "RESULTS_CONTRADICT_STATUS")
        return S.assemble(one, signers=_by(key, enrollment))
    return make


def idle(n: int) -> list:
    """K0 signs seqs 0 to 3; the chain is idle while it is handed on ``n`` times at seq 4."""
    return [change(IDLE_KEYS[i], IDLE_KEYS[i + 1], IDLE_AT) for i in range(n)]


BRK = [brk(K0, K1, BREAK_AT)]
#: Era 1's first acceptance, the next and the one after.
E1, E1B, E1C = (1, 0), (1, 1), (1, 2)
#: The idle-then-lost chain of review 26: K0 signs seqs 0 to 3, hands the idle chain to K1 at
#: seq 4, K1 is lost before it signs, and a break to K2 ends era 0 at seq 4.
LOST_IDLE = [change(K0, K1, IDLE_AT), brk(K1, K2, IDLE_AT)]


def _kc_drop(path):
    def edit(statement):
        node = statement
        for key in path[:-1]:
            node = node[key]
        del node[path[-1]]
    return edit


def _held(at):
    """The honest acceptance at position ``at``, as a function of (chain, lines)."""
    return lambda chain, lines: S.acceptance_digest(chain[_pos(at)])


def _break_settled() -> dict:
    found = {}
    one = {"formats": ("sha1",)}

    def add(name, description, builder, verdict, codes, proves, options=one):
        found[name] = (description, builder, verdict, codes, proves, options)

    # Owner decision 36 is written as AC-10: a chain idle across one, two and three key changes.
    for n in (1, 2, 3):
        newest = f"K{n}"
        ev = idle(n)
        what = (f"K0 signs seqs 0 to 3, then the chain is idle while it is handed on {n} "
                f"time{'s' if n > 1 else ''} at seq 4 (" + ", ".join(
                    f"K{i} to K{i + 1}" for i in range(n)) + "), each entry naming the real "
                "seq 3, and no retired private key is kept")
        add(f"idle-{n}-next-signs",
            f"{what}: the next acceptance, seq 4, signed by {newest}, the verifier pinning "
            f"{newest}: the chain's current key signs, accepted",
            ch(m_scn(ev, IDLE_AT)), "ACCEPTED", [], ["R22.signature", "AC-5", "AC-10"], {})
        add(f"idle-{n}-last-before-anchored",
            f"{what}: the real seq 3, signed by K0, the verifier pinning {newest}: every entry "
            "names it, so it is anchored with no path, accepted",
            ch(m_scn(ev, IDLE_AT - 1, top=IDLE_AT)), "ACCEPTED", [], ["R32", "AC-7", "AC-10"],
            {})
        add(f"idle-{n}-genesis-path",
            f"{what}: the real seq 1 with the real seqs 2 and 3 as anchoring receipts: "
            "anchored, accepted",
            ch(m_scn(ev, 1, top=IDLE_AT, anchors=(2, 3))), "ACCEPTED", [],
            ["R32", "AR-26", "AC-7", "AC-10"])
        add(f"idle-{n}-genesis-no-path",
            f"{what}: the real seq 1 without anchoring receipts: not anchored, partial",
            ch(m_scn(ev, 1, top=IDLE_AT, limits=(NOT_ANCHORED_LIMIT,))), "PARTIAL", [],
            ["R32", "AR-20", "AC-7", "AC-10"])
        add(f"idle-{n}-pinned-oldest",
            f"{what}: seq 4 signed by {newest}, the verifier pinning K0: walked forwards, "
            "accepted", ch(m_scn(ev, IDLE_AT, pinned=K0)), "ACCEPTED", [], ["AC-5", "AC-10"])
        add(f"idle-{n}-old-key-signs",
            f"{what}: seq 4 signed by the retired K0: SIGNATURE_INVALID",
            ch(m_scn(ev, IDLE_AT, signer_at={IDLE_AT: K0})), "REFUSED", ["SIGNATURE_INVALID"],
            ["R22.signature", "AC-4", "AC-10"])
        add(f"idle-{n}-second-from-handed-on",
            f"{what}, and an entry from K0 to a stranger's key at seq 4 signed by both: K0 "
            "had handed the chain on, so two handovers from it, a fork, CONFLICTING_RECEIPTS",
            ch(m_scn(ev + [change(K0, KS, IDLE_AT)], IDLE_AT, pinned=IDLE_KEYS[n],
                     rlist=IDLE_KEYS[n], signer_at={IDLE_AT: IDLE_KEYS[n]})),
            "REFUSED", ["CONFLICTING_RECEIPTS"], ["R23", "R32", "AC-6", "AC-10"])
        if n == 1:
            continue
        add(f"idle-{n}-pinned-middle",
            f"{what}: seq 4 signed by {newest}, the verifier pinning K1, which never signed: "
            "accepted", ch(m_scn(ev, IDLE_AT, pinned=K1)), "ACCEPTED", [], ["AC-5", "AC-10"])
        add(f"idle-{n}-handed-key-signs",
            f"{what}: seq 4 signed by K1, which was handed the chain and handed it on at seq "
            "4 and is in force at no seq: SIGNATURE_INVALID",
            ch(m_scn(ev, IDLE_AT, signer_at={IDLE_AT: K1})), "REFUSED", ["SIGNATURE_INVALID"],
            ["R22.signature", "AC-10"], {})
        bad = [dict(e) for e in ev]
        bad[1]["last"] = _STAND_IN
        add(f"idle-{n}-marker-differs",
            f"{what}, but the K1 to K2 entry naming another acceptance as its fork marker: the "
            "history cannot be used, KEY_INVALID",
            ch(m_scn(bad, IDLE_AT)), "REFUSED", ["KEY_INVALID"], ["R22.signature", "AC-10"],
            {})
        below = [dict(e) for e in ev]
        below[1]["seq"] = IDLE_AT - 1
        add(f"idle-{n}-seq-below",
            f"{what}, but the K1 to K2 entry at seq 3, below the entry before it: KEY_INVALID",
            ch(m_scn(below, IDLE_AT)), "REFUSED", ["KEY_INVALID"],
            ["R22.signature", "AC-10"])
        never = [dict(e) for e in ev]
        never[1]["old"] = KS
        add(f"idle-{n}-never-handed",
            f"{what}, but the second entry handing over from a stranger's key, which was never "
            "handed the chain, signed by it and K2: KEY_INVALID",
            ch(m_scn(never, IDLE_AT)), "REFUSED", ["KEY_INVALID"],
            ["R22.signature", "AC-5", "AC-10"])

    # A key the plane hands on unused, which did sign: its acceptance is signed by a key in
    # force at no position, whatever input it comes through (stated limit, AC-10).
    handed = _signed_by(K1, IDLE_AT, events=idle(2))
    for where, given in (("other", {"others": (handed,)}),
                         ("previous", {"previous": handed})):
        add(f"idle-2-handed-key-signed-{where}",
            "K0 signs seqs 0 to 3 and the idle chain is handed on twice at seq 4 (K0 to K1, K1 "
            "to K2); K1 did sign a seq 4 all the same, given as the " + where + " receipt of "
            "the real seq 5 signed by K2: the history says K1 signed nothing, so its "
            "acceptance is signed by a key in force at no seq, SIGNATURE_INVALID, never a fork",
            ch(m_scn(idle(2), IDLE_AT + 1, **given)), "REFUSED", ["SIGNATURE_INVALID"],
            ["R23", "R32", "AR-13", "AR-21", "AC-10"])

    # Owner decision 37, with B1: a break ends an era, and the next era starts from seq 0.
    lost = ("K0 signs seqs 0 to 4 of era 0, the plane loses K0, and a break record signed by "
            "K1 alone ends era 0 at seq 5 (KEY_LOST, naming the real seq 4); K1 signs era 1 "
            "from seq 0, the verifier pinning K1")
    limit = _break_limit(BREAK_AT)
    add("break-first-new",
        f"{lost}: era 1 seq 0, which names the break, no previous receipt: the new era's first "
        "link holds, accepted, the break shown",
        ch(m_scn(BRK, E1, previous=False, limits=(limit,))), "ACCEPTED", [],
        ["R32", "AR-27", "AC-1", "AC-11", "AC-12", "AC-13", "AC-14"], {})
    add("break-other-names-its-break",
        f"{lost}: era 1 seq 1 with its previous receipt, and era 1 seq 0, which names the "
        "break, as another receipt: accepted",
        ch(m_scn(BRK, E1B, others=(E1,), limits=(limit,))), "ACCEPTED", [],
        ["R23", "AR-28", "AC-13"], {})
    add("break-second-new",
        f"{lost}: era 1 seq 1 with era 1 seq 0 as its previous receipt: accepted",
        ch(m_scn(BRK, E1B, limits=(limit,))), "ACCEPTED", [],
        ["R32", "AR-27", "AC-1", "AC-13", "AC-14"], {})
    add("break-second-new-no-previous",
        f"{lost}: era 1 seq 1 without its previous receipt: link not checked, partial",
        ch(m_scn(BRK, E1B, previous=False, limits=("link not checked", limit))), "PARTIAL", [],
        ["R32", "AR-20", "AC-13"])
    add("break-old-chain-last",
        f"{lost}: the real era 0 seq 4, signed by K0, with its previous receipt: before the "
        "break, never anchored across it, partial; it is the break's last held acceptance, "
        "and the report says so",
        ch(m_scn(BRK, BREAK_AT - 1, top=E1B, era0=True,
                 limits=(BEFORE_BREAK_LIMIT, _break_limit(BREAK_AT, held=True)))), "PARTIAL",
        [], ["R32", "AR-20", "AR-26", "AC-13", "AC-15"], {})
    add("break-old-chain-anchors-given",
        f"{lost}: era 0 seq 3 with era 0 seq 4 and era 1 seqs 0 and 1 as anchoring receipts: "
        "anchoring stops at a break, partial",
        ch(m_scn(BRK, 3, top=E1B, anchors=(4, E1, E1B), era0=True,
                 limits=(BEFORE_BREAK_LIMIT, _break_limit(BREAK_AT, held=True)))), "PARTIAL",
        [], ["R32", "AR-26", "AC-13", "AC-15"], {})
    add("break-old-chain-stranger",
        f"{lost}: era 0 seq 4 signed by a stranger's key, era 0's history given as an empty "
        "file: era 0 is given, so its signature is checked, SIGNATURE_INVALID",
        ch(m_scn(BRK, BREAK_AT - 1, top=E1B, era0=True, previous=False,
                 own=_signed_by(KS, (0, BREAK_AT - 1), events=BRK))),
        "REFUSED", ["SIGNATURE_INVALID"], ["R22.signature", "AC-17", "AC-18"])
    add("break-compromised",
        "as a lost key, but the break's reason KEY_COMPROMISED: era 1 seq 0 accepted, the "
        "break shown with its reason",
        ch(m_scn([brk(K0, K1, BREAK_AT, "KEY_COMPROMISED")], E1, previous=False,
                 limits=(_break_limit(BREAK_AT, "KEY_COMPROMISED"),))), "ACCEPTED", [],
        ["AC-11", "AC-13"])
    add("break-signed-by-both",
        f"{lost}, the break record also signed by the lost K0: other signatures are ignored, "
        "accepted",
        ch(m_scn([brk(K0, K1, BREAK_AT, signers=(K1, K0))], E1, previous=False,
                 limits=(limit,))), "ACCEPTED", [], ["AC-11"])
    after = [change(K0, K1, 3), brk(K1, K2, BREAK_AT)]
    add("break-after-change",
        "K0 hands over to K1 at seq 3, K1 signs seqs 3 and 4, the plane loses K1 and a break "
        "to K2 ends era 0 at seq 5: era 1 seq 0 accepted",
        ch(m_scn(after, E1, previous=False, limits=(limit,))), "ACCEPTED", [],
        ["AC-12", "AC-13"], {})
    add("break-after-change-old-middle",
        "as break-after-change: the real era 0 seq 3, signed by K1 before the break: partial",
        ch(m_scn(after, 3, top=E1, limits=(BEFORE_BREAK_LIMIT, limit))), "PARTIAL", [],
        ["AR-20", "AC-12", "AC-13"])
    then_idle = [brk(K0, K1, BREAK_AT), change(K1, K2, 0, era=1)]
    for name, pin in (("", "newest"), ("-pinned-k1", K1)):
        add(f"break-then-idle-change{name}",
            f"{lost}, and K1 hands the idle chain on to K2 at era 1 seq 0, its fork marker the "
            f"break record's line digest, the verifier pinning "
            f"{'K2' if pin == 'newest' else 'K1'}: era 1 seq 0, signed by K2 and naming the "
            "break, accepted",
            ch(m_scn(then_idle, E1, previous=False, pinned=pin, limits=(limit,))),
            "ACCEPTED", [], ["AC-10", "AC-12", "AC-13"], {} if not name else one)
    marker_old = [brk(K0, K1, BREAK_AT), change(K1, K2, 0, era=1, last=_held(4))]
    add("break-then-idle-change-marker-not-break",
        f"{lost}, and K1 hands the idle chain on to K2 at era 1 seq 0 naming the real era 0 "
        "seq 4 as its fork marker instead of the break: the history cannot be used, "
        "KEY_INVALID",
        ch(m_scn(marker_old, E1, previous=False)), "REFUSED", ["KEY_INVALID"],
        ["R22.signature", "AR-24", "AC-10", "AC-12"])
    add("break-then-idle-change-links-old",
        f"{lost}, and K1 hands the idle chain on to K2 at era 1 seq 0 naming the break; era 1 "
        "seq 0, signed by K2, names the real era 0 seq 4 instead of the break: a path across "
        "the break, CHAIN_BREAK, never a fork against the change's marker",
        ch(m_scn(then_idle, E1, previous=False,
                 link_at={E1: lambda chain, lines: S.acceptance_digest(chain[(0, 4)])})),
        "REFUSED", ["CHAIN_BREAK"], ["R32", "AR-24", "AR-27", "AC-13"])
    then = [brk(K0, K1, BREAK_AT), change(K1, K2, 2, era=1)]
    add("break-then-change",
        f"{lost}; K1 signs era 1 seqs 0 and 1 and hands over to K2 at era 1 seq 2: era 1 seq 2 "
        "accepted", ch(m_scn(then, E1C, limits=(limit,))), "ACCEPTED", [],
        ["AC-12", "AC-13"])
    add("break-then-change-anchored",
        f"{lost}; K1 signs era 1 seqs 0 and 1 and hands over to K2 at era 1 seq 2: era 1 seq 0, "
        "signed by the retired K1, with era 1 seq 1 as anchoring receipt: anchored within its "
        "era, accepted",
        ch(m_scn(then, E1, top=E1C, previous=False, anchors=(E1B,), limits=(limit,))),
        "ACCEPTED", [], ["AR-26", "AC-7", "AC-13"])
    add("break-then-change-not-anchored",
        "as break-then-change-anchored, without the anchoring receipt: partial",
        ch(m_scn(then, E1, top=E1C, previous=False,
                 limits=(NOT_ANCHORED_LIMIT, limit))), "PARTIAL", [], ["AR-26", "AC-13"])
    two = [brk(K0, K1, BREAK_AT), brk(K1, K2, 2, era=1)]
    add("two-breaks",
        f"{lost}; K1 signs era 1 seqs 0 and 1, the plane loses K1 too and a break to K2 ends "
        "era 1 at seq 2: era 2 seq 0 accepted, both breaks shown",
        ch(m_scn(two, (2, 0), previous=False,
                 limits=(limit, _break_limit(2, era=1))))
        , "ACCEPTED", [], ["R32", "AR-27", "AC-11", "AC-12", "AC-13"], {})
    add("two-breaks-middle-chain",
        "as two-breaks: era 1 seq 1, signed by K1 between the breaks, with its previous "
        "receipt: before a break, partial, and the last acceptance the second break holds",
        ch(m_scn(two, E1B, top=(2, 0),
                 limits=(BEFORE_BREAK_LIMIT, _break_limit(2, era=1, held=True)))), "PARTIAL",
        [], ["AR-20", "AC-13", "AC-15"])
    empty = [brk(K0, K1, BREAK_AT), brk(K1, K2, 0, era=1)]
    add("two-breaks-empty-era",
        f"{lost}; K1 is lost too before it signs, and a second break to K2 ends era 1 at seq "
        "0, naming the first break as its last held line: era 2 seq 0, signed by K2 and "
        "naming the second break, accepted",
        ch(m_scn(empty, (2, 0), previous=False, limits=(limit, _break_limit(0, era=1)))),
        "ACCEPTED", [], ["R32", "AR-27", "AC-11", "AC-12", "AC-13"], {})
    add("two-breaks-empty-era-links-first",
        "as two-breaks-empty-era, but era 2 seq 0 names the first break: CHAIN_BREAK",
        ch(m_scn(empty, (2, 0), previous=False,
                 link_at={(2, 0): lambda chain, lines: S.line_digest(lines[0])})),
        "REFUSED", ["CHAIN_BREAK"], ["R32", "AR-27", "AC-13"], {})
    add("two-breaks-empty-era-k1-signs",
        "as two-breaks-empty-era, but K1 signs era 1 seq 0 all the same: K1 is in force at no "
        "position, SIGNATURE_INVALID",
        ch(m_scn(empty, E1, previous=False, signer_at={E1: K1})), "REFUSED",
        ["SIGNATURE_INVALID"], ["R22.signature", "AC-12"])
    add("break-no-history",
        f"{lost}, but no key history given: era 1 seq 0 pinned to K1 is a link not checked, "
        "partial; the break does not show",
        ch(m_scn(BRK, E1, previous=False, history=False,
                 limits=("link not checked", "key changes not followed"))), "PARTIAL", [],
        ["R32", "AR-20", "AR-27"])
    add("break-last-held-other-not-fork",
        f"{lost}, but the break naming another acceptance as the last held; era 1 seq 0 with "
        "the real era 0 seq 4 as another receipt: not by itself a fork, accepted, and the "
        "report says the acceptance held is not the last held one",
        ch(m_scn([brk(K0, K1, BREAK_AT, last=_STAND_IN)], E1, previous=False, era0=True,
                 others=(BREAK_AT - 1,), limits=(_break_limit(BREAK_AT, held=False),))),
        "ACCEPTED", [], ["R23", "AC-13", "AC-15"], {})
    add("break-last-held-other-held",
        f"{lost}; era 1 seq 0 with the real era 0 seq 4 as another receipt: accepted, and the "
        "report says the acceptance held is the last held one",
        ch(m_scn(BRK, E1, previous=False, others=(BREAK_AT - 1,), era0=True,
                 limits=(_break_limit(BREAK_AT, held=True),))),
        "ACCEPTED", [], ["R23", "AC-13", "AC-15"], {})
    add("break-last-held-judged-not-held",
        f"{lost}, but the break naming another acceptance as the last held: the real era 0 seq "
        "4 with its previous receipt, partial, and the report says it is not the last held one",
        ch(m_scn([brk(K0, K1, BREAK_AT, last=_STAND_IN)], BREAK_AT - 1, top=E1, era0=True,
                 limits=(BEFORE_BREAK_LIMIT, _break_limit(BREAK_AT, held=False)))),
        "PARTIAL", [], ["AR-20", "AC-15"], {})

    # Refused: a break record that cannot be used.
    for name, events, why in (
            ("unsigned-stranger", [brk(K0, K1, BREAK_AT, signers=(KS,))],
             "signed by a stranger's key alone"),
            ("signed-by-old", [brk(K0, K1, BREAK_AT, signers=(K0,))],
             "signed by the lost K0 alone, not by its new key"),
            ("reason-other", [brk(K0, K1, BREAK_AT, "KEY_STOLEN")],
             "whose reason is not one its list names"),
            ("reason-lower-case", [brk(K0, K1, BREAK_AT, "key_lost")],
             "whose reason is a listed one in lower case"),
            ("seq-genesis", [brk(K0, K1, BREAK_AT, edit=_kc_edit(("predicate", "seq"), 0))],
             "at seq 0 of era 0"),
            ("last-genesis", [brk(K0, K1, BREAK_AT, last=S.GENESIS)],
             "naming the genesis value as the last held acceptance"),
            ("previous-key-stranger", [change(K0, K1, 3), brk(KS, K2, BREAK_AT)],
             "from a key that is not the chain's current key"),
            ("seq-below", [change(K0, K1, BREAK_AT - 1), brk(K1, K2, 3)],
             "at a seq below the entry before it"),
            ("same-seq-other-last", [change(K0, K1, BREAK_AT), brk(K1, K2, BREAK_AT,
                                                                   last=_STAND_IN)],
             "at the seq of the entry before it, naming another acceptance than its marker"),
            ("comeback", [change(K0, K1, 3), brk(K1, K0, BREAK_AT)],
             "handing the chain back to the retired K0"),
            ("new-is-old", [brk(K0, K0, BREAK_AT)], "whose new key is its lost key"),
            ("other-repository", [brk(K0, K1, BREAK_AT, edit=_kc_edit(
                ("predicate", "repositoryId"), "999"))], "for another repository"),
            ("other-plane", [brk(K0, K1, BREAK_AT, edit=_kc_edit(
                ("predicate", "plane", "id"), "urn:uuid:00000000-0000-4000-8000-000000000000"))],
             "of another plane"),
            ("subject-not-new-key", [brk(K0, K1, BREAK_AT, edit=_kc_edit(
                ("subject",), [{"digest": {"sha256": _STAND_IN}}]))],
             "whose subject is not its new key's"),
            ("extra-member", [brk(K0, K1, BREAK_AT, edit=_kc_edit(
                ("predicate", "note"), "x"))], "with a member its schema does not name"),
            ("era-skips", [brk(K0, K1, BREAK_AT, edit=_kc_edit(("predicate", "era"), 1))],
             "carrying era 1 while the line is in era 0"),
            ("era-skips-after-entry", [change(K0, K1, 2), brk(K1, K2, BREAK_AT, edit=_kc_edit(
                ("predicate", "era"), 1))],
             "carrying era 1 after an entry of era 0, while the line is in era 0"),
            ("era-missing", [brk(K0, K1, BREAK_AT, edit=_kc_drop(("predicate", "era")))],
             "without its era"),
            ("era-negative", [brk(K0, K1, BREAK_AT, edit=_kc_edit(("predicate", "era"), -1))],
             "with era -1"),
            ("then-entry-old-era", [brk(K0, K1, BREAK_AT), change(K1, K2, 2)],
             "followed by an entry from K1 still in era 0")):
        add(f"break-{name}",
            f"{lost}, but the break record {why}: the history cannot be used, KEY_INVALID",
            ch(m_scn(events, E1, previous=False, era0=name == "era-skips")), "REFUSED",
            ["KEY_INVALID"], ["R22.signature", "AC-11", "AC-12"]
            + (["AC-10"] if name in ("seq-below", "same-seq-other-last", "era-skips",
                                     "era-skips-after-entry",
                                     "then-entry-old-era") else [])
            + (["AC-17", "AC-18"] if name == "era-skips" else []))
    add("break-old-list",
        f"{lost}, the revocation list signed by the lost K0: a retired key never signs a "
        "current list, KEY_INVALID",
        ch(m_scn(BRK, E1, previous=False, rlist=K0)), "REFUSED", ["KEY_INVALID"],
        ["R3", "AC-4", "AC-12"])

    # Every era is a chain of its own (AC-13, AR-27, AR-28).
    across = lambda chain, lines: S.acceptance_digest(chain[(0, 4)])  # noqa: E731
    add("break-new-chain-links-old",
        f"{lost}, but era 1 seq 0 names the real era 0 seq 4 instead of the break: CHAIN_BREAK",
        ch(m_scn(BRK, E1, previous=False, link_at={E1: across})),
        "REFUSED", ["CHAIN_BREAK"], ["R32", "AR-27", "AC-13"], {})
    add("break-new-chain-links-old-with-previous",
        f"{lost}, but era 1 seq 0 names the real era 0 seq 4, given as its previous receipt: a "
        "path across the break, CHAIN_BREAK",
        ch(m_scn(BRK, E1, previous=(0, 4), link_at={E1: across})),
        "REFUSED", ["CHAIN_BREAK"], ["R32", "AR-27", "AC-13"])
    add("break-previous-across",
        f"{lost}: era 1 seq 0 with the real era 0 seq 4 as its previous receipt: CHAIN_BREAK",
        ch(m_scn(BRK, E1, previous=(0, 4), era0=True)), "REFUSED", ["CHAIN_BREAK"],
        ["R32", "AR-27", "AC-13"], {})
    add("break-previous-across-gap",
        f"{lost}: era 1 seq 1 with the real era 0 seq 4 as its previous receipt: CHAIN_BREAK",
        ch(m_scn(BRK, E1B, previous=(0, 4), era0=True)), "REFUSED", ["CHAIN_BREAK"],
        ["R32", "AR-27", "AC-13"])
    crossing = lambda chain, case: chain[E1]  # noqa: E731
    for where, given, codes, rules in (
            ("previous", {"previous": crossing}, ["CHAIN_BREAK"], ["R32", "AR-27"]),
            ("anchor", {"anchors": (crossing,)}, ["CHAIN_BREAK"], ["R32", "AR-27"]),
            ("other", {"others": (crossing,)}, ["CHAIN_BREAK"], ["R23", "AR-28"])):
        add(f"break-crossing-{where}",
            f"{lost}, but era 1 seq 0 names the real era 0 seq 4 instead of the break; era 1 "
            f"seq 1, naming it, judged with it as the {where} receipt: an acceptance held at an "
            "era's seq 0 that does not name its break crosses it, CHAIN_BREAK",
            ch(m_scn(BRK, E1B, link_at={E1: across}, **{"previous": False, **given})),
            "REFUSED",
            codes, rules + ["AC-13"], {})
    add("break-old-key-above",
        f"{lost}, and era 0 seq 5 signed by the lost K0, linked to the real seq 4: the break "
        "ends K0's force at seq 5, SIGNATURE_INVALID",
        ch(m_scn(BRK, BREAK_AT - 1, top=E1, previous=False,
                 own=_signed_by(K0, BREAK_AT, events=BRK))),
        "REFUSED", ["SIGNATURE_INVALID"], ["R22.signature", "AC-12", "AC-15"], {})
    add("break-old-key-above-era-0-given",
        f"{lost}, era 0's history given as an empty file, and era 0 seq 5 signed by the lost "
        "K0, linked to the real seq 4: the break ends K0's force at seq 5, SIGNATURE_INVALID",
        ch(m_scn(BRK, BREAK_AT - 1, top=E1, previous=False, era0=True,
                 own=_signed_by(K0, BREAK_AT, events=BRK))),
        "REFUSED", ["SIGNATURE_INVALID"], ["R22.signature", "AC-12", "AC-17"], {})
    add("break-lost-key-continues-other",
        f"{lost}: era 1 seq 1, and as another receipt era 0 seq 5 signed by the lost K0, "
        "linked to the real seq 4: not signed by a key in force, SIGNATURE_INVALID",
        ch(m_scn(BRK, E1B, others=(_signed_by(K0, BREAK_AT, events=BRK),))), "REFUSED",
        ["SIGNATURE_INVALID"], ["R23", "AR-13", "AC-12"])
    add("break-era-above-line",
        f"{lost}: an acceptance at era 2 seq 0 signed by K1, an era the history does not "
        "reach: signed by no key in force, SIGNATURE_INVALID",
        ch(m_scn(BRK, E1, previous=False,
                 own=_signed_by(K1, (2, 0), events=BRK, link=lambda c: _STAND_IN))),
        "REFUSED", ["SIGNATURE_INVALID"], ["R22.signature", "AC-12"], {})
    add("era-above-empty-history",
        "level-1, an empty key history and an acceptance at era 1 seq 0 signed by the pinned "
        "key: no break holds era 1, signed by no key in force, SIGNATURE_INVALID",
        ch(m_scn([], 3, previous=False, history=lambda lines, chain: b"",
                 own=_signed_by(K0, E1, link=lambda c: _STAND_IN))),
        "REFUSED", ["SIGNATURE_INVALID"], ["R22.signature", "AC-12"])
    add("break-same-seq-other-era-not-fork",
        f"{lost}: era 1 seq 4, and the real era 0 seq 4 as another receipt: one seq in two "
        "eras is no fork, accepted",
        ch(m_scn(BRK, (1, 4), others=((0, 4),), limits=(limit,), era0=True)), "ACCEPTED", [],
        ["R23", "AC-1", "AC-13"], {})
    add("break-order-era-before-seq",
        f"{lost}: era 0 seq 3 with its previous receipt, and as another receipt era 1 seq 0 for "
        "the same tree, FAILED: the newer by era decides, TREE_DECIDED_FAILED",
        ch(m_scn(BRK, 3, top=E1, era0=True, others=(_signed_by(
            K1, E1, events=BRK, result="FAILED", link=lambda c: S.chain_link(c[E1])),))),
        "REFUSED", ["TREE_DECIDED_FAILED"], ["R23", "AR-17", "AC-1"], {})

    add("chain-previous-other-era",
        "level-1 at era 1 seq 1 with the acceptance at era 0 seq 0 as its previous receipt, "
        "named by its link, no key history: a previous receipt in another era is never a "
        "link, CHAIN_BREAK",
        ch(m_scn([], 1, history=False, previous=0,
                 own=_signed_by(K0, (1, 1), link=lambda c: S.acceptance_digest(c[(0, 0)])))),
        "REFUSED", ["CHAIN_BREAK"], ["R32", "AR-27", "AC-1", "AC-13"], {})
    add("chain-previous-later-era",
        "level-1 at era 0 seq 1 with an acceptance at era 1 seq 0 as its previous receipt, no "
        "key history: a previous receipt in another era is never a link, CHAIN_BREAK",
        ch(m_scn([], 1, history=False,
                 previous=_signed_by(K0, (1, 0), link=lambda c: "1" * 64))),
        "REFUSED", ["CHAIN_BREAK"], ["R32", "AR-27", "AC-1"])

    # Review 26, finding 1: idle, then lost at the same seq (AC-10 with AC-11 to AC-13).
    lost_idle = ("K0 signs seqs 0 to 3, hands the idle chain to K1 at seq 4, K1 is lost before "
                 "it signs, and a break to K2 ends era 0 at seq 4 naming the real seq 3, as the "
                 "entry does; K2 signs era 1 from seq 0, the verifier pinning K2")
    lost_limit = _break_limit(IDLE_AT)
    add("idle-then-lost-first-new",
        f"{lost_idle}: era 1 seq 0, naming the break, no previous receipt: accepted",
        ch(m_scn(LOST_IDLE, E1, previous=False, limits=(lost_limit,))), "ACCEPTED", [],
        ["R32", "AR-24", "AR-27", "AC-1", "AC-10", "AC-11", "AC-13"], {})
    add("idle-then-lost-second-new",
        f"{lost_idle}: era 1 seq 1 with era 1 seq 0 as its previous receipt: accepted",
        ch(m_scn(LOST_IDLE, E1B, limits=(lost_limit,))), "ACCEPTED", [],
        ["R32", "AR-24", "AC-1", "AC-13"], {})
    add("idle-then-lost-third-with-other",
        f"{lost_idle}: era 1 seq 2 with era 1 seq 1 as its previous receipt and era 1 seq 0 as "
        "another receipt: accepted",
        ch(m_scn(LOST_IDLE, E1C, others=(E1,), limits=(lost_limit,))), "ACCEPTED", [],
        ["R23", "R32", "AR-24", "AC-1"], {})
    add("idle-then-lost-compromised",
        f"{lost_idle}, the reason KEY_COMPROMISED: era 1 seq 0 accepted",
        ch(m_scn([change(K0, K1, IDLE_AT), brk(K1, K2, IDLE_AT, "KEY_COMPROMISED")], E1,
                 previous=False, limits=(_break_limit(IDLE_AT, "KEY_COMPROMISED"),))),
        "ACCEPTED", [], ["AC-11", "AC-13"], {})
    add("idle-two-then-lost",
        "K0 signs seqs 0 to 3, hands the idle chain on twice at seq 4 (K0 to K1, K1 to K2), K2 "
        "is lost before it signs, and a break to K3 ends era 0 at seq 4: era 1 seq 0 signed by "
        "K3, accepted",
        ch(m_scn([change(K0, K1, IDLE_AT), change(K1, K2, IDLE_AT), brk(K2, K3, IDLE_AT)], E1,
                 previous=False, limits=(lost_limit,))), "ACCEPTED", [],
        ["AC-10", "AC-11", "AC-13"], {})
    add("idle-then-lost-then-idle",
        f"{lost_idle}, and K2 hands the idle era 1 to K3 at its seq 0, naming the break: era 1 "
        "seq 0 signed by K3, accepted",
        ch(m_scn(LOST_IDLE + [change(K2, K3, 0, era=1)], E1, previous=False,
                 limits=(lost_limit,))), "ACCEPTED", [], ["AC-10", "AC-12", "AC-13"], {})
    add("idle-then-lost-links-marker",
        f"{lost_idle}, but era 1 seq 0 names the real seq 3, the entry's marker, instead of the "
        "break: CHAIN_BREAK",
        ch(m_scn(LOST_IDLE, E1, previous=False,
                 link_at={E1: lambda chain, lines: S.acceptance_digest(chain[(0, 3)])})),
        "REFUSED", ["CHAIN_BREAK"], ["R32", "AR-27", "AC-13"], {})
    add("idle-then-lost-handed-key-signs",
        f"{lost_idle}, but K1 signs era 0 seq 4 all the same: in force at no seq, "
        "SIGNATURE_INVALID",
        ch(m_scn(LOST_IDLE, 3, top=E1, previous=False,
                 own=_signed_by(K1, IDLE_AT, events=LOST_IDLE))),
        "REFUSED", ["SIGNATURE_INVALID"], ["R22.signature", "AC-10", "AC-12"], {})
    add("idle-then-lost-old-last",
        f"{lost_idle}: the real seq 3 with its previous receipt: before the break, partial, and "
        "the break's last held acceptance",
        ch(m_scn(LOST_IDLE, 3, top=E1,
                 limits=(BEFORE_BREAK_LIMIT, _break_limit(IDLE_AT, held=True)))), "PARTIAL",
        [], ["AR-20", "AC-13", "AC-15"], {})

    # Review 26, finding 2, ruling B2: a break counts only through the pinned key (AC-14).
    untrusted = "CHAIN_BREAK_UNTRUSTED"
    for name, events, at, top, pin, why in (
            ("after-handover", [change(K0, K1, IDLE_AT), brk(K0, KS, 6)], 6, None, K1,
             "K0 hands over to K1 at seq 4 (honest) and a stranger writes a break from K0 to "
             "its own key at seq 6, signed by that key alone; the real seq 6 signed by K1"),
            ("same-seq-as-handover", [change(K0, K1, IDLE_AT), brk(K0, KS, IDLE_AT)], 6, None,
             K1, "K0 hands over to K1 at seq 4 (honest) and a stranger writes a break from K0 "
             "to its own key at seq 4; the real seq 6 signed by K1"),
            ("beside-honest-break", BRK + [brk(K0, KS, BREAK_AT)], E1, None, K1,
             f"{lost}, and a stranger writes a second break from K0 to its own key at seq 5; "
             "era 1 seq 0 signed by K1"),
            ("not-the-pinned", [change(K0, K1, 3), brk(K0, K2, BREAK_AT)], BREAK_AT, None, K1,
             "K0 hands over to K1 at seq 3 and a break from K0 to K2, a key the verifier did "
             "not pin, sits at seq 5; seq 5 signed by K1"),
            ("out-of-line", BRK + [brk(K1, KS, 7)], E1, None, K1,
             f"{lost}, and a break from K1 to a stranger's key that does not fit the line (it "
             "ends era 0 at seq 7, and the line is in era 1 there), signed by that key alone; "
             "era 1 seq 0 signed by K1: nothing of the untrusted break is read, so the rest of "
             "the history holds"),
            ("appended", BRK + [brk(K1, KS, 0, era=1)], E1, None, K1,
             f"{lost}, and a break from K1 to a stranger's key ending era 1 at seq 0, signed by "
             "that key alone, appended; era 1 seq 0 signed by K1"),
            ("pinned-old", BRK, 4, E1, K0,
             f"{lost}, but the verifier pinning the lost K0: the real era 0 seq 4 with its "
             "previous receipt")):
        add({"appended": "break-forged-appended",
             "pinned-old": "break-pinned-old"}.get(name, f"break-untrusted-{name}"),
            f"{why}, the verifier pinning {'K0' if pin is K0 else 'K1'}: the break is after the "
            "pinned key, signed by no key it reaches, so it is untrusted, never weighed for a "
            f"fork, {untrusted}",
            ch(m_scn(events, at, top=top, previous=pin is K0, pinned=pin, rlist=pin,
                     signer_at={at: pin})),
            "REFUSED", [untrusted], ["R22.signature", "AC-14"],
            {} if name in ("after-handover", "appended", "pinned-old") else one)
    add("break-and-change-from-one-key",
        f"{lost}, and an entry from K0 to a stranger's key at seq 5 signed by both, the verifier "
        "pinning K1, so the break counts: two handovers from K0, a fork, CONFLICTING_RECEIPTS",
        ch(m_scn(BRK + [change(K0, KS, BREAK_AT)], E1, previous=False, pinned=K1,
                 rlist=K1, signer_at={E1: K1})),
        "REFUSED", ["CONFLICTING_RECEIPTS"], ["R23", "R32", "AC-6", "AC-12", "AC-14"])
    add("break-trusted-second-handover",
        "K0 hands over to K1 at seq 3 and a break from K0 to K2 sits at seq 5, the verifier "
        "pinning K2, so the break counts: two handovers from K0, a fork the pinned key signed, "
        "CONFLICTING_RECEIPTS",
        ch(m_scn([change(K0, K1, 3), brk(K0, K2, BREAK_AT)], E1, previous=False, pinned=K2,
                 rlist=K2)),
        "REFUSED", ["CONFLICTING_RECEIPTS"], ["R23", "R32", "AC-6", "AC-14"], {})
    add("break-untrusted-then-change",
        f"{lost}, then a break from K1 to a stranger's key ending era 1 at seq 0 and an entry "
        "from that key to K3, the verifier pinning K1: the break is untrusted and the entry "
        f"after it hands over from a key the line does not hold, {untrusted} and KEY_INVALID",
        ch(m_scn(BRK + [brk(K1, KS, 0, era=1), change(KS, K3, 0, era=2)], E1, previous=False,
                 pinned=K1, rlist=K1)),
        "REFUSED", sorted([untrusted, "KEY_INVALID"]), ["R22.signature", "AC-14", "AC-5"])
    add("break-untrusted-pinned-not-in-history",
        f"{lost}, the verifier pinning K2, a key the history does not name: no record hands "
        "the chain to the pinned key, so the break is untrusted and read as absent; the rest "
        "of the history is empty, so its line is the pinned key alone, in era 0 only, and era "
        f"1 seq 0, signed by K2, is signed by no key in force: {untrusted} and "
        "SIGNATURE_INVALID",
        ch(m_scn(BRK, E1, previous=False, pinned=K2, rlist=K2, signer_at={E1: K2})),
        "REFUSED", sorted([untrusted, "SIGNATURE_INVALID"]), ["R22.signature", "AC-12", "AC-14"])
    add("break-untrusted-unreadable",
        f"{lost}, and a break from K1 to a stranger's key ending era 1 at seq 0, signed by K1 "
        "instead of its new key, the verifier pinning K1: the record does not verify by "
        "itself, so the history cannot be used before any break is judged untrusted, "
        "KEY_INVALID alone",
        ch(m_scn(BRK + [brk(K1, KS, 0, era=1, signers=(K1,))], E1, previous=False,
                 pinned=K1, rlist=K1)),
        "REFUSED", ["KEY_INVALID"], ["R22.signature", "AC-11", "AC-14"])

    # Review 27, finding 1, ruling B3: the order of a key history's lines never changes a
    # verdict (AC-5, AC-14). A verifier reads the whole history, works out which breaks are
    # trusted by walking back from the pinned key, and only then judges each record. Each
    # forged break below is signed by a stranger's key alone and sits where the honest
    # records would not put it: before, between or among them.
    def order(*places):
        """The history's lines in the order ``places`` gives (indexes of the events)."""
        return lambda lines, chain: b"".join(lines[i] for i in places)

    forged = "signed by that key alone"
    handed = "K0 hands over to K1 at seq 4 (honest)"
    for name, events, at, pin, places, why in (
            ("before-handover-above", [change(K0, K1, IDLE_AT), brk(K0, KS, 6)], 6, K1,
             (1, 0), f"{handed}, and a break from K0 to a stranger's key at seq 6, {forged}, "
             "sits before the entry in the file; the real seq 6 signed by K1"),
            ("before-handover-same", [change(K0, K1, IDLE_AT), brk(K0, KS, IDLE_AT)], 6, K1,
             (1, 0), f"{handed}, and a break from K0 to a stranger's key at seq 4, the entry's "
             f"own seq, {forged}, sits before the entry in the file; the real seq 6 signed by "
             "K1"),
            ("before-handover-below", [change(K0, K1, IDLE_AT), brk(K0, KS, 2)], 6, K1,
             (1, 0), f"{handed}, and a break from K0 to a stranger's key at seq 2, below the "
             f"entry's, {forged}, sits before the entry in the file; the real seq 6 signed by "
             "K1"),
            ("before-handover-p256",
             [change(K0, K1, IDLE_AT), brk(K0, S.STRANGER_P256, 6)], 6, K1, (1, 0),
             f"{handed}, and a break from K0 to a stranger's P-256 key at seq 6, {forged}, "
             "sits before the entry in the file; the real seq 6 signed by K1"),
            ("before-handover-other-last",
             [change(K0, K1, IDLE_AT), brk(K0, KS, 6, last=_STAND_IN)], 6, K1, (1, 0),
             f"{handed}, and a break from K0 to a stranger's key at seq 6 naming an acceptance "
             f"the plane never signed as its last held, {forged}, sits before the entry in the "
             "file; the real seq 6 signed by K1"),
            ("between-entries",
             [change(K0, K1, IDLE_AT), change(K1, K2, 6), brk(K1, KS, 5)], 7, K2, (0, 2, 1),
             "K0 hands over to K1 at seq 4 and K1 to K2 at seq 6 (honest), and a break from K1 "
             f"to a stranger's key at seq 5, {forged}, sits between the two entries; the real "
             "seq 7 signed by K2"),
            ("before-honest-break", BRK + [brk(K0, KS, BREAK_AT)], E1, K1, (1, 0),
             "K0 signs seqs 0 to 4 and a break record signed by K1 ends era 0 at seq 5 "
             f"(honest), and a second break from K0 to a stranger's key at seq 5, {forged}, "
             "sits before it in the file; era 1 seq 0 signed by K1"),
            ("later-era-between",
             BRK + [change(K1, K2, 2, era=1), brk(K1, KS, 1, era=1)], (1, 3), K2, (0, 2, 1),
             "a break to K1 ends era 0 at seq 5 and K1 hands over to K2 at era 1 seq 2 "
             f"(honest), and a break from K1 to a stranger's key at era 1 seq 1, {forged}, "
             "sits between them; era 1 seq 3 signed by K2"),
            ("between-two-breaks",
             BRK + [change(K1, K2, 2, era=1), brk(K2, K3, 3, era=1), brk(K1, KS, 1, era=1)],
             (2, 0), K3, (0, 3, 1, 2),
             "a break to K1 ends era 0 at seq 5, K1 hands over to K2 at era 1 seq 2 and a break "
             f"to K3 ends era 1 at seq 3 (honest), and a break from K1 to a stranger's key at "
             f"era 1 seq 1, {forged}, sits after the first break; era 2 seq 0 signed by K3"),
            ("before-three-entries",
             [change(K0, K1, IDLE_AT), change(K1, K2, 6), change(K2, K3, 8), brk(K0, KS, 2)],
             9, K3, (3, 0, 1, 2),
             "K0 hands over to K1 at seq 4, K1 to K2 at seq 6 and K2 to K3 at seq 8 (honest), "
             f"and a break from K0 to a stranger's key at seq 2, {forged}, sits first in the "
             "file; the real seq 9 signed by K3"),
            ("from-pinned-before-handover", [change(K0, K1, IDLE_AT), brk(K1, KS, 6)], 6, K1,
             (1, 0), f"{handed}, and a break from K1, the pinned key, to a stranger's key at "
             f"seq 6, {forged}, sits before the entry that hands K1 the chain; the real seq 6 "
             "signed by K1")):
        add(f"break-untrusted-{name}",
            f"{why}, the verifier pinning {'K1' if pin is K1 else 'K2' if pin is K2 else 'K3'}: "
            "no walk back from the pinned key reaches the stranger's key, so the break is "
            "untrusted wherever it sits in the file, never half of a second handover or fork "
            f"evidence, {untrusted}",
            ch(m_scn(events, at, previous=False, pinned=pin, rlist=pin, signer_at={at: pin},
                     history=order(*places),
                     # era 2 starts from the honest break, the third event
                     link_at={(2, 0): lambda chain, lines: S.line_digest(lines[2])}
                     if name == "between-two-breaks" else None)),
            "REFUSED", [untrusted], ["R22.signature", "AC-5", "AC-14"], {})

    # The same honest histories in another order are the same line (AC-5).
    three = [change(K0, K1, 2), change(K1, K2, IDLE_AT), change(K2, K3, 6)]
    add("history-order-reversed",
        "K0 hands over to K1 at seq 2, K1 to K2 at seq 4 and K2 to K3 at seq 6, the history "
        "holding the three entries newest first: the line is the same whatever the order of "
        "its lines, so seq 7 signed by K3, the verifier pinning K3, is accepted",
        ch(m_scn(three, 7, history=order(2, 1, 0))), "ACCEPTED", [], ["R22.signature", "AC-5"],
        {})
    add("history-order-idle-reversed",
        "K0 signs seqs 0 to 3 and the chain is idle while it is handed on twice at seq 4 (K0 "
        "to K1, K1 to K2), the history holding the K1 to K2 entry first: seq 4 signed by K2, "
        "accepted",
        ch(m_scn(idle(2), IDLE_AT, history=order(1, 0))), "ACCEPTED", [],
        ["R22.signature", "AC-5", "AC-10"], {})
    add("history-order-break-last",
        "a break record signed by K1 ends era 0 at seq 5 and K1 hands over to K2 at era 1 seq "
        "2, the history holding the entry before the break: era 1 seq 3 with its previous "
        "receipt, signed by K2, the verifier pinning K2: the break is trusted wherever it sits, "
        "accepted, the break shown",
        ch(m_scn(BRK + [change(K1, K2, 2, era=1)], (1, 3), history=order(1, 0),
                 limits=(limit,))), "ACCEPTED", [], ["R22.signature", "AC-5", "AC-14"], {})

    # Two envelopes of one break record: either line is the break's (AC-6, AC-13).
    def second_copy(chain, lines):
        return S.chain_break(K0, K1, BREAK_AT, last=S.acceptance_digest(chain[(0, 4)]),
                             signers=(K1, K0))

    add("break-copy-second-named",
        f"{lost}, the history holding the break twice, the second copy signed again by K1 and "
        "by K0: one record, and era 1 seq 0 names the second copy's line digest: the first "
        "acceptance of era 1 names its break, accepted",
        ch(m_scn(BRK, E1, previous=False, limits=(limit,),
                 history=lambda lines, chain: lines[0] + second_copy(chain, lines),
                 link_at={E1: lambda chain, lines: S.line_digest(second_copy(chain, lines))})),
        "ACCEPTED", [], ["R32", "AR-27", "AC-6", "AC-13"], {})
    return found


SETTLED.update(_break_settled())


# -- One key history per era (AC-16 to AC-18) and the restore break (AC-19) --------------------

#: Era 0 with a key change: K0 signs seqs 0 and 1, K1 from seq 2, K1 is lost and a break to K2
#: ends era 0 at seq 5; era 1 starts from seq 0 under K2.
ROT0 = [change(K0, K1, 2), brk(K1, K2, BREAK_AT)]
#: Two breaks: as ROT0, and K2 lost in turn, a break to K3 ends era 1 at seq 3.
TWO_ERAS = ROT0 + [brk(K2, K3, 3, era=1)]
NOT_GIVEN_1 = "key history before era 1 not given, signatures in it not checked"


def not_given(first: int) -> str:
    """AC-18's limit line for a line whose first era is ``first``."""
    return f"key history before era {first} not given, signatures in it not checked"


NOT_GIVEN_2 = "key history before era 2 not given, signatures in it not checked"


def _history_era(ev: dict) -> int:
    """The era whose key history holds an event (AC-16): an entry's own, a break's next."""
    return ev["era"] + 1 if ev["kind"] == "break" else ev["era"]


def per_era(events: list, eras=None, extra=None):
    """The key history as one file for each era of ``eras`` (default: every era, oldest
    first), in that order: era 0's entries, a later era's starting break and its entries
    (AC-16). ``extra`` maps an era to a function of (chain, lines) giving more lines for its
    file."""
    wanted = sorted({_history_era(ev) for ev in events} | {0}) if eras is None else list(eras)

    def make(lines, chain):
        out = []
        for era in wanted:
            data = b"".join(line for line, ev in zip(lines, events)
                            if _history_era(ev) == era)
            if extra and era in extra:
                data += extra[era](chain, lines)
            out.append(data)
        return out
    return make


def _era_history_settled() -> dict:
    found = {}
    one = {"formats": ("sha1",)}

    def add(name, description, builder, verdict, codes, proves, options=one):
        found[name] = (description, builder, verdict, codes, proves, options)

    rot0 = ("K0 signs seqs 0 and 1 of era 0, K1 from seq 2, the plane loses K1, and a break "
            "record signed by K2 alone ends era 0 at seq 5; K2 signs era 1 from seq 0, the "
            "verifier pinning K2")
    limit = _break_limit(BREAK_AT)
    both = per_era(ROT0)                      # era 0's file, then era 1's
    current = per_era(ROT0, eras=(1,))        # era 1's file alone

    # The fresh history of the current era is enough for a receipt of that era (AC-16).
    add("era-history-two-files",
        f"{rot0}; the key history given as two files, one for each era: era 1 seq 1 with its "
        "previous receipt, accepted",
        ch(m_scn(ROT0, E1B, history=both, limits=(limit,))), "ACCEPTED", [],
        ["R22.signature", "AC-16", "AC-17"], {})
    add("era-history-current-only",
        f"{rot0}; only era 1's history given, which begins with its break: era 1 seq 1 with "
        "its previous receipt, accepted",
        ch(m_scn(ROT0, E1B, history=current, limits=(limit,))), "ACCEPTED", [],
        ["R22.signature", "AC-16", "AC-18"], {})
    add("era-history-files-reversed",
        f"{rot0}; the two files given newest era first: era 1 seq 1, accepted",
        ch(m_scn(ROT0, E1B, history=per_era(ROT0, eras=(1, 0)), limits=(limit,))),
        "ACCEPTED", [], ["AC-5", "AC-17"])
    add("era-history-same-record-two-files",
        f"{rot0}; era 0's file holding the break as well, as one file for both eras would, and "
        "era 1's file: a record two files hold counts once, accepted",
        ch(m_scn(ROT0, E1B, limits=(limit,),
                 history=lambda lines, chain: [b"".join(lines), lines[1]])),
        "ACCEPTED", [], ["AC-6", "AC-17"])

    # An older era judged with its archived history (AC-16, AC-18).
    add("era-history-old-receipt-archived",
        f"{rot0}; era 0 seq 1, signed by K0, with its previous receipt and both eras' "
        "histories: judged under the key in force there, before the break, partial",
        ch(m_scn(ROT0, 1, top=E1, history=both, limits=(BEFORE_BREAK_LIMIT,))), "PARTIAL",
        [], ["R22.signature", "AR-20", "AC-13", "AC-16"], {})
    add("era-history-old-receipt-archived-wrong-key",
        f"{rot0}; era 0 seq 1 signed by K1, which is in force only from seq 2, with both eras' "
        "histories (era 1's first): SIGNATURE_INVALID",
        ch(m_scn(ROT0, 1, top=E1, history=per_era(ROT0, eras=(1, 0)), previous=False,
                 own=_signed_by(K1, (0, 1), events=ROT0))),
        "REFUSED", ["SIGNATURE_INVALID"], ["R22.signature", "AC-4", "AC-16", "AC-17"], {})
    add("era-history-old-receipt-stranger-archived",
        f"{rot0}; era 0 seq 1 signed by a stranger's key, with both eras' histories: "
        "SIGNATURE_INVALID",
        ch(m_scn(ROT0, 1, top=E1, history=both, previous=False,
                 own=_signed_by(KS, (0, 1), events=ROT0))),
        "REFUSED", ["SIGNATURE_INVALID"], ["R22.signature", "AC-16"])
    add("era-history-old-receipt-not-given",
        f"{rot0}; era 0 seq 1, signed by K0, with its previous receipt and only era 1's "
        "history: era 0's history not given, its signatures not checked, partial, never "
        "accepted",
        ch(m_scn(ROT0, 1, top=E1, history=current, limits=(NOT_GIVEN_1, BEFORE_BREAK_LIMIT))), "PARTIAL", [],
        ["R22.signature", "AR-20", "AC-13", "AC-18"], {})
    add("era-history-old-receipt-stranger-not-given",
        f"{rot0}; era 0 seq 1 signed by a stranger's key, with only era 1's history: not "
        "checked, partial, never accepted",
        ch(m_scn(ROT0, 1, top=E1, history=current, previous=False,
                 own=_signed_by(KS, (0, 1), events=ROT0),
                 limits=(NOT_GIVEN_1, BEFORE_BREAK_LIMIT))),
        "PARTIAL", [], ["R22.signature", "AR-20", "AC-18"])
    add("era-history-old-above-break-not-given",
        f"{rot0}; era 0 seq 5 signed by the lost K1, linked to the real seq 4, with only era "
        "1's history: at or above the break that ends era 0, signed by no key in force, "
        "SIGNATURE_INVALID",
        ch(m_scn(ROT0, BREAK_AT - 1, top=E1, previous=False, history=current,
                 own=_signed_by(K1, BREAK_AT, events=ROT0))),
        "REFUSED", ["SIGNATURE_INVALID"], ["R22.signature", "AC-12", "AC-18"], {})
    add("era-history-other-not-given",
        f"{rot0}; era 1 seq 1, and as another receipt the real era 0 seq 4, with only era 1's "
        "history: the other receipt is weighed for nothing, partial",
        ch(m_scn(ROT0, E1B, history=current, others=((0, 4),), limits=(NOT_GIVEN_1,))),
        "PARTIAL", [], ["R23", "AR-20", "AC-18"], {})
    add("era-history-other-given",
        f"{rot0}; era 1 seq 1, and as another receipt the real era 0 seq 4, with both eras' "
        "histories: weighed, no fork, accepted",
        ch(m_scn(ROT0, E1B, history=both, others=((0, 4),), limits=(limit,))),
        "ACCEPTED", [], ["R23", "AC-16"])
    add("era-history-previous-across-not-given",
        f"{rot0}; era 1 seq 0 with the real era 0 seq 4 as its previous receipt and only era "
        "1's history: the previous receipt is weighed for nothing, and the first acceptance "
        "of era 1 names its break: partial",
        ch(m_scn(ROT0, E1, previous=(0, 4), history=current, limits=(NOT_GIVEN_1,))),
        "PARTIAL", [], ["R32", "AR-20", "AC-18"])
    add("era-history-previous-across-given",
        f"{rot0}; era 1 seq 0 with the real era 0 seq 4 as its previous receipt and both "
        "eras' histories: CHAIN_BREAK",
        ch(m_scn(ROT0, E1, previous=(0, 4), history=both)), "REFUSED", ["CHAIN_BREAK"],
        ["R32", "AR-27", "AC-16"])
    add("era-history-enrollment-not-given",
        f"{rot0}; era 1 seq 1 whose enrollment line K0 signed in era 0, with only era 1's "
        "history: no key of the line verifies the enrollment, which is not checked, partial",
        ch(m_scn(ROT0, E1B, history=current, limits=(NOT_GIVEN_1,),
                 own=_signed_by(K2, E1B, events=ROT0, enrollment=K0))),
        "PARTIAL", [], ["R2", "AR-20", "AC-8", "AC-18"], {})
    add("era-history-enrollment-given",
        f"{rot0}; era 1 seq 1 whose enrollment line K0 signed in era 0, with both eras' "
        "histories: K0 is a key of the line, accepted",
        ch(m_scn(ROT0, E1B, history=both, limits=(limit,),
                 own=_signed_by(K2, E1B, events=ROT0, enrollment=K0))),
        "ACCEPTED", [], ["R2", "AC-8", "AC-16"], {})

    # Two breaks: every era from the receipt's up to the pinned key's (AC-18).
    two = ("as before, and K2 lost in turn: a break to K3 ends era 1 at seq 3, K3 signs era 2 "
           "from seq 0, the verifier pinning K3")
    limits2 = (limit, _break_limit(3, era=1))
    add("era-history-three-files",
        f"{rot0}; {two}; the three eras' histories as three files: era 2 seq 0, accepted",
        ch(m_scn(TWO_ERAS, (2, 0), previous=False, history=per_era(TWO_ERAS),
                 limits=limits2)), "ACCEPTED", [], ["AC-16", "AC-17"], {})
    add("era-history-gap",
        f"{rot0}; {two}; only the histories of eras 0 and 2: era 1's is left out, the records "
        "make no one line of keys, KEY_INVALID",
        ch(m_scn(TWO_ERAS, (2, 0), previous=False, history=per_era(TWO_ERAS, eras=(0, 2)))),
        "REFUSED", ["KEY_INVALID"], ["R22.signature", "AC-5", "AC-18"], {})
    add("era-history-newest-only",
        f"{rot0}; {two}; only era 2's history: era 2 seq 0, accepted",
        ch(m_scn(TWO_ERAS, (2, 0), previous=False, history=per_era(TWO_ERAS, eras=(2,)),
                 limits=(_break_limit(3, era=1),))), "ACCEPTED", [], ["AC-16", "AC-18"])
    add("era-history-middle-archived",
        f"{rot0}; {two}; era 1 seq 1 with its previous receipt and the histories of eras 1 "
        "and 2: judged under K2, before a break, partial",
        ch(m_scn(TWO_ERAS, E1B, top=(2, 0), history=per_era(TWO_ERAS, eras=(1, 2)),
                 limits=(BEFORE_BREAK_LIMIT,))), "PARTIAL", [], ["AC-13", "AC-16"])
    add("era-history-middle-not-given",
        f"{rot0}; {two}; era 1 seq 1 with its previous receipt and only era 2's history: era "
        "1's history not given, partial",
        ch(m_scn(TWO_ERAS, E1B, top=(2, 0), history=per_era(TWO_ERAS, eras=(2,)),
                 limits=(NOT_GIVEN_2, BEFORE_BREAK_LIMIT))), "PARTIAL", [],
        ["AR-20", "AC-13", "AC-18"])

    # The cap is per era: a break can always be written (AC-16, AC-17).
    keys = _keys(17)
    full = [change(keys[i], keys[i + 1], i + 1) for i in range(16)]
    lost_full = full + [brk(keys[16], keys[17], 17)]
    full_text = ("sixteen key changes in era 0, each at the next seq, and the newest key lost: "
                 "a break to a seventeenth key ends era 0 at seq 17")
    add("era-history-cap-full-then-break",
        f"{full_text}; era 0's history (16 records, the cap) and era 1's (the break) as two "
        "files: era 1 seq 0, accepted, so a lost key is recovered after the cap",
        ch(m_scn(lost_full, E1, previous=False, history=per_era(lost_full),
                 limits=(_break_limit(17),))), "ACCEPTED", [],
        ["R22.signature", "AC-16", "AC-17"], {})
    add("era-history-cap-full-break-same-file",
        f"{full_text}; the 17 records in one file: over a file's cap of 16 lines, KEY_INVALID",
        ch(m_scn(lost_full, E1, previous=False)), "REFUSED",
        ["KEY_INVALID"], ["R22.signature", "AC-17"], {})
    over = [change(keys[i], keys[i + 1], i + 1) for i in range(16)]
    extra_key = hashlib.sha256(b"ztip test only: plane acceptance key 18").digest()
    over = over + [change(keys[16], keys[17], 17), change(keys[17], extra_key, 18)]
    add("era-history-over-cap",
        "eighteen key changes in era 0, each at the next seq, given as two files of nine: era "
        "0's history holds 18 records over the files, over its cap of 16, KEY_INVALID",
        ch(m_scn(over, 18, previous=False,
                 history=lambda lines, chain: [b"".join(lines[:9]), b"".join(lines[9:])])),
        "REFUSED", ["KEY_INVALID"], ["R22.signature", "AC-17"], {})

    # B2 and B3 hold across files.
    add("era-history-untrusted-in-archive",
        f"{rot0}; era 0's file holding, beside its entry, a break from K0 to a stranger's key: "
        "untrusted wherever it sits, CHAIN_BREAK_UNTRUSTED",
        ch(m_scn(ROT0, E1B, history=per_era(ROT0, extra={0: lambda chain, lines: S.chain_break(
            K0, KS, 1, last=S.acceptance_digest(chain[(0, 0)]))}))),
        "REFUSED", ["CHAIN_BREAK_UNTRUSTED"], ["R22.signature", "AC-14", "AC-17"], {})
    add("era-history-untrusted-old-not-given",
        f"{rot0}; {two}; era 1 seq 1, signed by K2, with only era 2's history, its file holding "
        "beside the break a break from K0 to a stranger's key: the stranger's break is "
        "untrusted, CHAIN_BREAK_UNTRUSTED, and era 1 is not given, so its signature is not "
        "checked, never SIGNATURE_INVALID",
        ch(m_scn(TWO_ERAS, E1B, top=(2, 0), history=per_era(
            TWO_ERAS, eras=(2,), extra={2: lambda chain, lines: S.chain_break(
                K0, KS, 1, last=S.acceptance_digest(chain[(0, 0)]))}))),
        "REFUSED", ["CHAIN_BREAK_UNTRUSTED"], ["R22.signature", "AC-14", "AC-18"], {})

    # The restore break (AC-19).
    restored = [brk(K0, K1, BREAK_AT, "PLANE_RESTORED")]
    rest = ("K0 signs seqs 0 to 4 of era 0, the plane is restored from a backup holding seq 4 "
            "as its last, and a break record signed by K1 alone, reason PLANE_RESTORED, ends era "
            "0 at seq 5; K1 signs era 1 from seq 0, the verifier pinning K1")
    add("break-restored",
        f"{rest}: era 1 seq 0, accepted, the break shown with its reason",
        ch(m_scn(restored, E1, previous=False,
                 limits=(_break_limit(BREAK_AT, "PLANE_RESTORED"),))), "ACCEPTED", [],
        ["R32", "AC-11", "AC-13", "AC-19"], {})
    add("break-restored-tail-refused",
        f"{rest}; era 0 seq 5, which K0 signed before the restore and the plane lost, given "
        "with era 0's history: at or above the break, SIGNATURE_INVALID",
        ch(m_scn(restored, BREAK_AT - 1, top=E1, previous=False, era0=True,
                 own=_signed_by(K0, BREAK_AT, events=restored))),
        "REFUSED", ["SIGNATURE_INVALID"], ["R22.signature", "AC-12", "AC-19"], {})
    add("break-restored-lower-case",
        f"{rest}, but the reason written restored: not one its list names, KEY_INVALID",
        ch(m_scn([brk(K0, K1, BREAK_AT, "restored")], E1, previous=False)), "REFUSED",
        ["KEY_INVALID"], ["R22.signature", "AC-11"])
    add("break-restored-after-lost-change",
        f"{rest}; the history also holding a key change from K0 to a third key at seq 6 that "
        "the plane signed after the backup: two handovers from K0, CONFLICTING_RECEIPTS",
        ch(m_scn(restored, E1, previous=False,
                 history=lambda lines, chain: lines[0] + S.key_change(K0, KX, 6, last=_STAND_IN))),
        "REFUSED", ["CONFLICTING_RECEIPTS"], ["R23", "R32", "AC-6", "AC-19"], {})

    # A break's era is at most MAX_EXACT_INTEGER - 1: the era it starts is still exact.
    top_era = LIMITS.MAX_EXACT_INTEGER

    def m_far_break(era: int, *, receipt_era: int | None = None, limits=()):
        """A lone break signed by the pinned key, from a lost key, ending era ``era`` at seq
        1; this receipt at seq 0 of ``receipt_era`` naming the break (None: the case's own
        era 0 seq 0, signed by the pinned key)."""
        def make(case):
            pinned = S.case_key(case, "plane")
            lost = S.PLANE_THIRD if pinned == S.PLANE_NEXT else S.PLANE_NEXT
            record = S.chain_break(lost, pinned, 1, last=_STAND_IN, era=era)
            out = {"files": {"history": record}, "args": {"--key-history": "history"}}
            if limits:
                out["limits"] = list(limits)
            if receipt_era is not None:
                one = copy.deepcopy(case)
                S.set_chain(one, 0, S.sha256(record.split(b"\n")[0]), era=receipt_era)
                data = S.assemble(one)
                out["receipt"] = lambda c: data
            return out
        return make
    add("break-era-largest",
        f"a lone break ending era MAX_EXACT_INTEGER - 1 ({top_era - 1}) at seq 1, signed by the "
        f"pinned key: era {top_era}, the largest exact integer, seq 0 naming it, accepted",
        ch(m_far_break(top_era - 1, receipt_era=top_era,
                       limits=(_break_limit(1, era=top_era - 1),))), "ACCEPTED", [],
        ["R22.signature", "AC-11", "RF-5"], {})
    add("break-era-largest-old-receipt",
        f"the same break; this receipt at era 0 seq 0: below the line's first era ({top_era}), "
        "not checked, partial",
        ch(m_far_break(top_era - 1, limits=(not_given(top_era), BEFORE_BREAK_LIMIT))),
        "PARTIAL", [], ["R22.signature", "AR-20", "AC-11", "AC-18"], {})
    add("break-era-over-largest",
        f"a lone break ending era MAX_EXACT_INTEGER ({top_era}): the era it would start is "
        "not an exact integer, the record does not match its schema, KEY_INVALID",
        ch(m_far_break(top_era)), "REFUSED", ["KEY_INVALID"],
        ["R22.signature", "AC-11", "RF-5"], {})
    return found


SETTLED.update(_era_history_settled())


def _host(n: int) -> str:
    """A host name of ``n`` characters: labels of 63 letters joined by dots."""
    labels, left = [], n
    while left > 0:
        size = min(63, left)
        labels.append("a" * size)
        left -= size + 1
    host = ".".join(labels)
    return host if len(host) == n else host[:-1] + "a" * (n - len(host) + 1)


def _uri_limits_settled() -> dict:
    """The numbers inside the https URI form: a host of at most
    URI_HOST_MAX characters and a port of at most URI_PORT_MAX_DIGITS digits."""
    found = {}
    one = {"formats": ("sha1",)}
    path = "/example-org/example-repo"
    h = LIMITS.URI_HOST_MAX
    found["limit-uri-host-max-at"] = (
        f"level-1, --repository-uri with a host of exactly URI_HOST_MAX ({h}) characters: in "
        "its form, so judged: not the contract's repository, refused",
        c_args("level-1", {"--repository-uri": "https://" + _host(h) + path}), "REFUSED",
        ["ACCEPTANCE_MISMATCH", "REPOSITORY_MISMATCH"], ["R7", "R22", "VF-15"], one)
    found["limit-uri-host-max-over"] = (
        f"level-1, --repository-uri with a host of {h + 1} characters: not in its form, bad "
        "input (exit 6)", c_args("level-1", {"--repository-uri": "https://" + _host(h + 1)
                                             + path}), "BAD_INPUT", [], ["VF-15"], one)
    p = LIMITS.URI_PORT_MAX_DIGITS
    found["limit-uri-port-max-digits-at"] = (
        f"level-1, --repository-uri with a port of exactly URI_PORT_MAX_DIGITS ({p}) digits: "
        "in its form, so judged: not the contract's repository, refused",
        c_args("level-1", {"--repository-uri": "https://github.com:" + "6" * p + path}),
        "REFUSED", ["ACCEPTANCE_MISMATCH", "REPOSITORY_MISMATCH"], ["R7", "R22", "VF-15"], one)
    found["limit-uri-port-max-digits-over"] = (
        f"level-1, --repository-uri with a port of {p + 1} digits: not in its form, bad input "
        "(exit 6)", c_args("level-1", {"--repository-uri": "https://github.com:"
                                       + "6" * (p + 1) + path}), "BAD_INPUT", [], ["VF-15"],
        one)
    s = LIMITS.PATH_SEGMENT_MAX
    found["limit-path-segment-max-at"] = (
        f"level-1, its contract allowing a path whose one segment is exactly PATH_SEGMENT_MAX "
        f"({s}) characters: in its form, accepted",
        c_contract_paths(s), "ACCEPTED", [], ["R0", "VF-15"], one)
    found["limit-path-segment-max-over"] = (
        f"level-1, the same path segment one character longer ({s + 1}): not a path pattern, "
        "CONTRACT_INVALID", c_contract_paths(s + 1), "REFUSED", ["CONTRACT_INVALID"],
        ["R0", "VF-15"], one)
    return found


def c_contract_paths(n: int):
    def build(fmt):
        case = S.passing("level-1", fmt)
        doc = json.loads(case["contracts"][0])
        doc["allowedPaths"] = doc["allowedPaths"] + ["x" * n]
        S._set_contract(case, (json.dumps(doc, indent=2) + "\n").encode())
        return {"case": case}
    return build


SETTLED.update(_uri_limits_settled())


def _cli_reading_settled() -> dict:
    """VF-2, VF-15: help and version exit 6 with their text once every argument is read; an
    argument the command line cannot be read with is bad input beside them; exactly one
    argument follows ``--``, and ``--json`` after it is the receipt's name."""
    found = {}
    printed = {"formats": ("sha1",)}
    for flag in ("-h", "--help", "--version"):
        found[f"cli-print{flag.lstrip('-') and '-' + flag.lstrip('-')}-exit-6"] = (
            f"level-1, every flag and the receipt, then {flag}: it prints its text and exits 6 "
            "(no verdict: 0 means ACCEPTED only), plain text even under --json",
            c_plain("level-1", lambda a, r, flag=flag: flat(a) + [r, flag],
                    "version" if flag == "--version" else "help"), "BAD_INPUT", [],
            ["VF-2", "VF-15"], printed)
    for name, tail, which, what in (
            ("help-twice", ["--help", "--help"], "help", "--help given twice"),
            ("h-and-help", ["-h", "--help"], "help", "-h and --help"),
            ("version-twice", ["--version", "--version"], "version", "--version given twice"),
            ("version-then-help", ["--version", "--help"], "help",
             "--version, then --help: help wins"),
            ("help-then-version", ["-h", "--version"], "help",
             "-h, then --version: help wins")):
        found[f"cli-print-repeat-{name}"] = (
            f"level-1, every flag and the receipt, {what}: a printing flag may repeat, and "
            "when help is asked for at all it is help that is printed, with exit 6",
            c_plain("level-1", lambda a, r, tail=tail: flat(a) + [r] + tail, which),
            "BAD_INPUT", [], ["VF-2", "VF-15"], printed)
    found["cli-print-help-beside-bad-value"] = (
        "level-1, --help beside a --plane-id that is not in its form: no value is held to its "
        "form beside help, so the help text and exit 6",
        c_plain("level-1", lambda a, r: flat(dict(a, **{"--plane-id": "not a plane"}))
                + [r, "--help"]), "BAD_INPUT", [], ["VF-2", "VF-15"], printed)
    found["cli-print-help-missing-flags"] = (
        "--help alone, every required flag and the receipt missing: the help text and exit 6",
        c_plain("level-1", lambda a, r: ["--help"]), "BAD_INPUT", [], ["VF-2", "VF-15"],
        printed)
    for name, tail, what in (
            ("flag-without-value", ["--help", "--tree"], "--help, then --tree with no value"),
            ("switch-with-value", ["--help", "--partial=1"], "--help and a switch given a value"),
            ("version-unknown-flag", ["--version", "--nope"], "--version and an unknown flag"),
            ("abbreviated-flag", ["-h", "--tre", "x"], "-h and an abbreviated flag"),
            ("nothing-after-end", ["--help", "--"], "--help, then -- with nothing after it")):
        found[f"cli-unreadable-beside-help-{name}"] = (
            f"level-1, every flag and the receipt, {what}: an argument the command line cannot "
            "be read with is bad input beside help and version, one JSON object under --json",
            c_argv("level-1", lambda a, r, tail=tail: flat(a) + [r] + tail), "BAD_INPUT", [],
            ["VF-2", "VF-15"])
    for alone in (False, True):
        found[f"cli-contract-another-repository-{'alone' if alone else 'beside'}"] = (
            "level-1, the contract text of another repository (its name and address changed) "
            + ("given alone" if alone else "given beside the right one")
            + ": every contract text in hand is judged, so REPOSITORY_MISMATCH",
            c_contract_other_repository(alone), "REFUSED", ["REPOSITORY_MISMATCH"],
            ["R7", "VF-15"])
    found["cli-revocations-another-file"] = (
        "level-1, --revocations naming the receipt itself, another file than a revocation "
        "list: a list that cannot be used, so KEY_REVOKED",
        c_argv("level-1", lambda a, r: flat(dict(a, **{"--revocations": r})) + [r]),
        "REFUSED", ["KEY_REVOKED"], ["R3", "VF-15"])
    found["cli-value-after-equals"] = (
        "level-1, every flag written --flag=VALUE in one argument: the same inputs, accepted",
        c_argv("level-1", lambda a, r: [r] + flat_equals(a)), "ACCEPTED", [], ["VF-15"])
    found["cli-value-dash-after-equals"] = (
        "level-1, the receipt named -other, given after -- and again as --other-receipt=-other: "
        "a value that begins with - written with =, read as the value; the same receipt twice "
        "counts once, accepted",
        c_argv("level-1", lambda a, r: flat(a) + [f"--other-receipt={r}", "--", r],
               receipt_name=lambda fmt: f"-other-{fmt}.intoto.jsonl"), "ACCEPTED", [],
        ["VF-15", "R23"])
    found["cli-receipt-dash-number-dot-slash"] = (
        "level-1, the receipt named -1 given as ./-1: a receipt whose name begins with -, "
        "given in a form that does not begin with -, accepted",
        c_argv("level-1", lambda a, r: flat(a) + ["./" + r], receipt_name=_dash_name),
        "ACCEPTED", [], ["VF-15"])
    found["cli-bad-input-before-stage-1"] = (
        "a receipt of 17 lines, over its caps, and an unknown flag: bad input is decided "
        "before stage 1, so BAD_INPUT, never RECEIPT_TOO_LARGE",
        c_argv_receipt("level-1", lambda a, r: flat(a) + [r, "--nope"], b"{}\n" * 17),
        "BAD_INPUT", [], ["VF-15", "VF-16"])
    found["cli-end-nothing-after"] = (
        "level-1, the receipt, every flag, then -- with nothing after it: exactly one argument "
        "follows --, so bad input", c_argv("level-1", lambda a, r: [r] + flat(a) + ["--"]),
        "BAD_INPUT", [], ["VF-15"])
    found["cli-end-twice"] = (
        "level-1, every flag, then -- -- and the receipt: the second -- is an argument after "
        "the first, so a second receipt, bad input",
        c_argv("level-1", lambda a, r: flat(a) + ["--", "--", r]), "BAD_INPUT", [], ["VF-15"])
    found["cli-end-json-receipt"] = (
        "level-1, every flag, then -- --json, the receipt being the file named --json: after "
        "-- it is the receipt's name, never the switch, so the text report without --json "
        "is plain text", c_display(c_argv("level-1", lambda a, r: flat(a) + ["--", r],
                                          receipt_name=lambda fmt: "--json")),
        "ACCEPTED", [], ["VF-15"], printed)
    return found


SETTLED.update(_cli_reading_settled())


def s_witness_issuer(issuer: str):
    def build(fmt):
        case = S.passing("plane-witnessed", fmt)
        case["witness"]["predicate"]["token"]["issuer"] = issuer
        return {"case": case}
    return build


SETTLED.update({
    f"exact-witness-token-issuer-{name}": (
        f"plane-witnessed, the witness token's issuer {what}: compared byte for byte, so not "
        "the GitHub issuer, WITNESS_MISMATCH", s_witness_issuer(issuer), "REFUSED",
        ["WITNESS_MISMATCH"], ["R31"])
    for name, what, issuer in (
        ("upper-case", "with an upper-case letter in its host",
         "https://Token.actions.githubusercontent.com"),
        ("trailing-slash", "with a slash after it",
         "https://token.actions.githubusercontent.com/"))})


# -- pinned cases of the differential sweep ----------------------------------------------------
# scripts/v2_sweep.py builds every single-field fault of two passing routes and
# scripts/v2-differential.py runs it against a second checker. These cases of it are pinned
# as normative vectors: at least one for each stage of the stage order (AR-12) for each kind
# of statement, so a checker that runs only the vectors still meets every stage.

def p_sweep(route: str, which: str):
    def make(fmt):
        wanted = f"{route}/{which}"
        for case in SWEEP.cases(route, fmt):
            if case["id"] == wanted:
                return {"case": case["case"], "receipt": SWEEP.receipt(case["case"])}
        raise KeyError(wanted)
    return make


def p_value(route: str, kind: str, path: tuple, value):
    def make(fmt):
        case = copy.deepcopy(S.passing(route, fmt))
        place = case[kind]
        for step in path[:-1]:
            place = place[step]
        place[path[-1]] = value
        return {"case": case, "receipt": SWEEP.receipt(case)}
    return make


SESSION = f"predicate/{ZTIP}session"

#: name: (stage, route, sweep case or builder, codes). The verdict is REFUSED for each.
PINNED = {
    "enrollment-name-outside-ascii": (1, "level-1", "enrollment/line/name-outside-ascii",
                                      ["ENVELOPE_INVALID"]),
    "enrollment-extra-member": (2, "level-1", "enrollment/line/extra-top-level-member",
                                ["ENVELOPE_INVALID"]),
    "enrollment-type-full-width": (3, "level-1", "enrollment/predicateType/full-width-first",
                                   ["ENVELOPE_INVALID"]),
    "enrollment-type-member-removed": (4, "level-1", "enrollment/_type/removed",
                                       ["STATEMENT_INVALID"]),
    "enrollment-signed-by-stranger": (5, "level-1", "enrollment/line/signed-by-stranger",
                                      ["SIGNATURE_INVALID"]),
    "enrollment-line-missing": (6, "level-1", "enrollment/line-left-out",
                                ["ACCEPTANCE_MISMATCH", "REPOSITORY_MISMATCH"]),
    "enrollment-posture-removed": (7, "level-1", "enrollment/predicate/posture/removed",
                                   ["LEVEL_OVERCLAIMED"]),
    "completion-name-outside-ascii": (1, "level-1", "completion/line/name-outside-ascii",
                                      ["ENVELOPE_INVALID"]),
    "completion-predicate-type-null": (2, "level-1", "completion/predicateType/null",
                                       ["STATEMENT_INVALID"]),
    "completion-type-unit-separator": (3, "level-1", "completion/predicateType/unit-separator",
                                       ["ENVELOPE_INVALID"]),
    "completion-line-missing": (4, "level-1", "completion/line-left-out",
                                ["STATEMENT_INVALID"]),
    "completion-subject-removed": (4, "level-1", "completion/subject/removed",
                                   ["STATEMENT_INVALID"]),
    "completion-signed-by-stranger": (5, "level-1", "completion/line/signed-by-stranger",
                                      ["SIGNATURE_INVALID"]),
    "completion-repository-upper-case": (6, "level-1",
                                         "completion/predicate/repository/name/upper-case",
                                         ["REPOSITORY_MISMATCH"]),
    "completion-checks-empty": (7, "level-1", "completion/predicate/checks/empty-list",
                                ["NO_CHECK_RESULTS", "RESULTS_DO_NOT_COVER_REQUEST"]),
    "acceptance-name-outside-ascii": (1, "level-1", "acceptance/line/name-outside-ascii",
                                      ["ENVELOPE_INVALID"]),
    "acceptance-extra-member": (2, "level-1", "acceptance/line/extra-top-level-member",
                                ["ENVELOPE_INVALID"]),
    "acceptance-type-space": (3, "level-1", "acceptance/predicateType/space",
                              ["ENVELOPE_INVALID"]),
    "acceptance-type-member-upper-case": (4, "level-1", "acceptance/_type/upper-case",
                                          ["STATEMENT_INVALID"]),
    "acceptance-result-lower-case": (4, "level-1", ("acceptance",
                                                    ("predicate", "verificationResult"),
                                                    "passed"), ["STATEMENT_INVALID"]),
    "acceptance-time-unreadable": (4, "level-1", ("acceptance",
                                                  ("predicate", "timeVerified"),
                                                  "yesterday"), ["STATEMENT_INVALID"]),
    "acceptance-signed-by-stranger": (5, "level-1", "acceptance/line/signed-by-stranger",
                                      ["SIGNATURE_INVALID"]),
    "acceptance-line-missing": (6, "level-1", "acceptance/line-left-out",
                                ["ACCEPTANCE_MISSING"]),
    "acceptance-session-removed": (7, "level-1", f"acceptance/{SESSION}/removed",
                                   ["ENFORCEMENT_EVIDENCE_MISSING"]),
    "witness-name-outside-ascii": (1, "plane-witnessed", "witness/line/name-outside-ascii",
                                   ["ENVELOPE_INVALID"]),
    "witness-extra-member": (2, "plane-witnessed", "witness/line/extra-top-level-member",
                             ["ENVELOPE_INVALID"]),
    "witness-type-upper-case": (3, "plane-witnessed", "witness/predicateType/upper-case",
                                ["ENVELOPE_INVALID"]),
    "witness-type-member-removed": (4, "plane-witnessed", "witness/_type/removed",
                                    ["STATEMENT_INVALID"]),
    "witness-signed-by-stranger": (5, "plane-witnessed", "witness/line/signed-by-stranger",
                                   ["SIGNATURE_INVALID"]),
    "witness-line-missing": (6, "plane-witnessed", "witness/line-left-out",
                             ["ACCEPTANCE_MISMATCH", "REPOSITORY_MISMATCH",
                              "WITNESS_MISMATCH"]),
    "witness-runner-upper-case": (7, "plane-witnessed",
                                  "witness/predicate/claims/runnerEnvironment/upper-case",
                                  ["RUNNER_NOT_HOSTED"]),
    "plane-completion-repository-upper-case": (6, "plane-witnessed",
                                               "completion/predicate/repository/name/upper-case",
                                               ["REPOSITORY_MISMATCH"]),
    "plane-acceptance-line-missing": (6, "plane-witnessed", "acceptance/line-left-out",
                                      ["ACCEPTANCE_MISSING"]),
}


def pinned_builder(route: str, which):
    if isinstance(which, str):
        return p_sweep(route, which)
    kind, path, value = which
    return p_value(route, kind, path, value)


def pinned_description(name: str, stage: int, route: str, which) -> str:
    what = which if isinstance(which, str) else (
        f"{which[0]}/{'/'.join(which[1])} set to {json.dumps(which[2])}")
    return (f"differential sweep, {route}: {what}; the first failing stage is {stage} "
            f"({STAGE_NAMES[stage]}), so only its codes are reported")


STAGE_NAMES = {1: "bytes and encoding", 2: "envelope and carrier shape", 3: "type values",
               4: "statement schema", 5: "signatures and keys", 6: "bindings between lines",
               7: "the verdict rules"}



# -- ECDSA P-256 keys (VF-17 to VF-20): both algorithms, the one form of each ---------------

P256 = "p256-level-1"
P256_WITNESSED = "p256-plane-witnessed"
P256_PREFIX = S.P256_PREFIX
P256_FIELD = S.P256_FIELD
P256_B = S.P256_B
_p256_spki = S.p256_spki
_p256_xy = S.p256_xy
_p256_low_x_point = S.p256_low_x_point
_pem = S.pem
_bad_p256_keys = S.bad_p256_keys
_der_int = S.der_int
_der_sig = S.der_sig


def h_p256_key_file(data_of, *, key_id=None, witness: bool = False):
    """The passing P-256 receipt, judged with the plane's (or witness's) key file holding
    ``data_of()``, under the key id ``key_id`` (default: the real key's)."""
    def build(fmt):
        case = S.passing(P256_WITNESSED if witness else P256, fmt)
        flag = "--witness-key" if witness else "--plane-key"
        real = S.WITNESS_P256 if witness else S.PLANE_P256
        args = {flag: "key.pem", flag + "-id": key_id or S.key_id(real)}
        return {"case": case, "files": {"key.pem": data_of()}, "args": args}
    return build


def _with_enrollment_key(case: dict, algorithm: str, raw: bytes, key_id: str | None = None):
    key = case["enrollment"]["predicate"]["key"]
    digest = hashlib.sha256(raw).hexdigest()
    key.update(algorithm=algorithm, publicKey=base64.b64encode(raw).decode(),
               keyId=key_id or f"{algorithm}:SHA256:{digest}")
    case["enrollment"]["subject"] = [{"digest": {"sha256": digest}}]


def h_p256_enrollment(algorithm: str, raw_of, *, key_id=None, signer=None, route=P256):
    """The passing P-256 level-1 receipt whose enrollment names ``raw_of()`` as a key of
    ``algorithm`` (its id ``key_id`` when given, else written from it), the completion
    signed by ``signer`` (default the P-256 gate key)."""
    def build(fmt):
        case = S.passing(route, fmt)
        raw = raw_of()
        _with_enrollment_key(case, algorithm, raw, key_id(raw) if callable(key_id) else key_id)
        signers = {"completion": (signer or S.case_key(case, "gate"),)}
        return {"case": case, "receipt": S.assemble(case, signers=signers)}
    return build


P256_SIGNATURE_FAULTS = S.P256_SIGNATURE_FAULTS
#: The bad P-256 keys whose fault is in the point's form or value (VF-18), and the alias
#: encodings: a valid point, or its bytes, under another form of 91 bytes.
P256_POINT_FAULTS = ("off-curve", "coordinate-at-prime", "infinity", "compressed",
                     "y-at-prime", "hybrid-06", "hybrid-07")
P256_ALIASES = ("y-at-prime", "hybrid-06", "hybrid-07", "unused-bits", "bit-string-length",
                "bit-string-tag", "algorithm-identifier-other")


def h_p256_low_s_boundary(s: int):
    """The P-256 plane-witnessed receipt whose acceptance is signed with S exactly ``s``,
    under a plane key made for that acceptance (``S.p256_key_for``): the verifier pins that
    key and is given a revocation list it signs. The acceptance's payload names no plane
    key, so the key can be made after it."""
    def build(fmt):
        case = S.passing(P256_WITNESSED, fmt)
        line = json.loads(S.assemble(case).split(b"\n")[-2])
        message = S.pae(line["payloadType"], base64.b64decode(line["payload"]))
        key, r = S.p256_key_for(message, S.P256_LOW_S_MAX, "P-256 low-S boundary nonce")

        def edit(data: bytes) -> bytes:
            doc = json.loads(data)
            if S.pae(doc["payloadType"], base64.b64decode(doc["payload"])) != message:
                raise SystemExit("the acceptance changed with its key")
            doc["signatures"][0]["sig"] = S.b64(S.p256_der(r, s))
            return S.compact(doc)
        return {"case": case,
                "receipt": S.assemble(case, signers={"acceptance": (key,)},
                                      edit={"acceptance": edit}),
                "files": {"key.pem": S.public_pem(key),
                          "list": S.revocation_list(signer=key, subject_key=key)},
                "args": {"--plane-key": "key.pem", "--plane-key-id": S.key_id(key),
                         "--revocations": "list"}}
    return build


def _signed_bytes(doc: dict) -> bytes:
    """The bytes a line's signatures sign (its DSSE pre-authentication encoding)."""
    return S.pae(doc["payloadType"], base64.b64decode(doc["payload"]))


def _resigned(change):
    """An ``assemble`` edit changing every signature of a line by ``change(der)`` (or
    ``change(der, signed bytes)``, see ``S.p256_change``)."""
    def edit(line: bytes) -> bytes:
        doc = json.loads(line)
        for entry in doc["signatures"]:
            entry["sig"] = S.b64(S.p256_change(change, base64.b64decode(entry["sig"]),
                                               _signed_bytes(doc)))
        return S.compact(doc)
    return edit


def _plus_valid(change):
    """An ``assemble`` edit: the line's signature changed by ``change`` first, then the
    valid one again beside it."""
    def edit(line: bytes) -> bytes:
        doc = json.loads(line)
        valid = doc["signatures"][0]
        doc["signatures"] = [dict(valid, sig=S.b64(S.p256_change(
            change, base64.b64decode(valid["sig"]), _signed_bytes(doc)))), valid]
        return S.compact(doc)
    return edit


def h_p256_signature(kind: str, change, *, route=P256, plus_valid: bool = False):
    """The passing P-256 receipt with every signature of its ``kind`` line changed (the
    completion's signed by a gate key whose signature is one byte under the longest)."""
    def build(fmt):
        case = _short_case(fmt) if (kind, route) == ("completion", P256) \
            else S.passing(route, fmt)
        edit = _plus_valid(change) if plus_valid else _resigned(change)
        return {"case": case, "receipt": S.assemble(case, edit={kind: edit})}
    return build


def _completion_signature(case: dict) -> bytes:
    line = S.assemble(case).split(b"\n")[1]
    return base64.b64decode(json.loads(line)["signatures"][0]["sig"])


def _negative_r_case(fmt: str) -> dict:
    """The first P-256 gate key (by label) whose deterministic signature on this receipt's
    completion has an r with its top bit set and an s of 32 bytes: so that r written without
    its zero byte reads as a negative integer, and the signature is the longest one form,
    P256_SIGNATURE_MAX_BYTES."""
    for n in range(256):
        gate = S.p256_secret(f"P-256 gate key {n}")
        case = S.use_keys(S.passing(P256, fmt), gate=gate)
        sig = _completion_signature(case)
        if S.p256_values(sig)[0] >> 255 and len(sig) == LIMITS.P256_SIGNATURE_MAX_BYTES:
            return case
    raise SystemExit("no gate key gives a high r")


def _short_case(fmt: str) -> dict:
    """The first P-256 gate key (by label) whose signature on this receipt's completion
    is one byte shorter than the longest one form (an r with its top bit clear): so that a
    fault adding one byte is refused by the check it breaks, not by the length."""
    for n in range(256):
        gate = S.p256_secret(f"P-256 gate key {n}")
        case = S.use_keys(S.passing(P256, fmt), gate=gate)
        if len(_completion_signature(case)) == LIMITS.P256_SIGNATURE_MAX_BYTES - 1:
            return case
    raise SystemExit("no gate key gives a short signature")


def h_p256_longest(high_s: bool):
    """The P-256 receipt whose completion signature is the longest one form; with
    ``high_s``, its high-S twin, one byte longer."""
    def build(fmt):
        case = _negative_r_case(fmt)
        if not high_s:
            return {"case": case}
        return {"case": case,
                "receipt": S.assemble(case, edit={"completion": _resigned(S.high_s)})}
    return build


def h_p256_negative_r(fmt):
    case = _negative_r_case(fmt)

    def strip(d: bytes) -> bytes:
        r, s = S.p256_values(d)
        return _der_sig(b"\x02\x20" + r.to_bytes(32, "big"), _der_int(s))
    return {"case": case, "receipt": S.assemble(case, edit={"completion": _resigned(strip)})}


def h_p256_revocations(make_list, route=P256):
    """The passing P-256 receipt judged with the revocation list ``make_list()``."""
    def build(fmt):
        return {"case": S.passing(route, fmt), "files": {"list": make_list()},
                "args": {"--revocations": "list"}}
    return build


def _p256_entry(old, new, seq, *, edit=None, sig_change=None, last=None):
    """A key-change entry from ``old`` to ``new`` at ``seq``; ``sig_change`` maps the index
    of a signature (0 the old key's, 1 the new key's) to a change of its bytes."""
    def make():
        line = S.key_change(old, new, seq, edit=edit, last=last)
        if not sig_change:
            return line
        doc = json.loads(line)
        for index, change in sig_change.items():
            sig = doc["signatures"][index]
            sig["sig"] = S.b64(S.p256_change(change, base64.b64decode(sig["sig"]),
                                             _signed_bytes(doc)))
        return S.compact(doc) + b"\n"
    return make


def _by_key(key):
    return {"enrollment": (key,), "acceptance": (key,)}


def m_p256_change(own_seq: int, old, new, *, entry=None, pinned=None, route_old=True):
    """This receipt at ``own_seq`` signed by ``new``, its previous receipt by ``old``, the
    key history ``entry`` (default: the honest change from ``old`` to ``new`` at
    ``own_seq``), the revocation list by ``new``, the verifier pinning ``pinned``
    (default ``new``)."""
    return m_key_change(
        own_seq, lambda: history(entry or _p256_entry(old, new, own_seq)),
        signers=_by_key(new), previous_signers=_by_key(old),
        revocations=lambda: S.revocation_list(signer=new, subject_key=new),
        pinned=pinned or new)


def _mixed_chain(case: dict, k0, k1, top: int = ROT_TOP) -> list:
    """The honest chain of seqs 0 to ``top``: ``k0`` signs below ROT_AT, ``k1`` from it."""
    chain, link = [], None
    for seq in range(top + 1):
        one = copy.deepcopy(case)
        one["acceptance"]["predicate"]["timeVerified"] = _rot_when(case, seq)
        S.set_chain(one, seq, link)
        data = S.assemble(one, signers=_by_key(k0 if seq < ROT_AT else k1))
        chain.append(data)
        link = S.acceptance_digest(data)
    return chain


def m_p256_anchored(seq: int, k0, k1, *, anchors=True):
    """This receipt at ``seq`` below the change, signed by the retired ``k0``; the history's
    one change hands over to ``k1`` at ROT_AT, the verifier pins ``k1``, and with
    ``anchors`` the anchoring path (the seqs above up to ROT_AT - 1) is given."""
    def make(case):
        chain = _mixed_chain(case, k0, k1)
        files = {"history": S.key_change(k0, k1, ROT_AT,
                                         last=S.acceptance_digest(chain[ROT_AT - 1])),
                 "list": S.revocation_list(signer=k1, subject_key=k1), "pin": S.public_pem(k1)}
        args = {"--key-history": "history", "--revocations": "list", "--plane-key": "pin",
                "--plane-key-id": S.key_id(k1)}
        if seq > 0:
            files["previous"], args["--previous-receipt"] = chain[seq - 1], "previous"
        if anchors:
            path = list(range(seq + 1, ROT_AT))
            for n, one in enumerate(path):
                files[f"anchor-{n}"] = chain[one]
            args["--anchor-receipt"] = [f"anchor-{n}" for n in range(len(path))]
        out = {"files": files, "args": args, "receipt": lambda c: chain[seq]}
        if not anchors:
            out["limits"] = [NOT_ANCHORED_LIMIT]
        return out
    return make


def _p256_settled() -> dict:
    found = {}
    both = {}
    one = {"formats": ("sha1",)}

    def add(name, description, builder, verdict, codes, proves, options=both):
        found[f"p256-{name}"] = (description, builder, verdict, codes, proves, options)

    SIG = ("REFUSED", ["SIGNATURE_INVALID"])
    # Keys of both algorithms side by side, each role picking its own (VF-17).
    add("gate-ed25519-plane",
        "level 1: a P-256 gate key enrolled by an Ed25519 plane acceptance key: accepted",
        lambda fmt: {"case": S.use_keys(S.passing("level-1", fmt), gate=S.GATE_P256)},
        "ACCEPTED", [], ["VF-17", "VF-19", "VF-20"])
    add("plane-ed25519-gate",
        "level 1: an Ed25519 gate key enrolled by a P-256 plane acceptance key: accepted",
        lambda fmt: {"case": S.use_keys(S.passing(P256, fmt), gate=S.GATE)},
        "ACCEPTED", [], ["VF-17", "VF-19", "VF-20"])
    add("witness-ed25519-plane",
        "plane-witnessed: a P-256 witness key beside an Ed25519 acceptance key: accepted",
        lambda fmt: {"case": S.use_keys(S.passing("plane-witnessed", fmt),
                                        witness=S.WITNESS_P256)},
        "ACCEPTED", [], ["VF-17", "VF-19", "VF-20"])
    add("early-warning",
        "early warning with a P-256 gate key and plane key: accepted",
        lambda fmt: {"case": S.use_keys(S.passing("early-warning", fmt), gate=S.GATE_P256,
                                        plane=S.PLANE_P256)},
        "ACCEPTED", [], ["VF-17", "VF-19"])

    # The key files (VF-7, VF-17, VF-18, VF-20): read in both forms, every other refused.
    add("key-file-pem-read", "the P-256 plane key as a PEM block: read",
        h_p256_key_file(lambda: S.public_pem(S.PLANE_P256)), "ACCEPTED", [], ["VF-7", "VF-17"])
    add("key-file-raw-line-read",
        "the P-256 plane key as one line of base64 of its 91 bytes: read",
        h_p256_key_file(lambda: S.b64(S.public(S.PLANE_P256)).encode() + b"\n"), "ACCEPTED",
        [], ["VF-7", "VF-17"])
    add("witness-key-file-raw-line-read",
        "the P-256 witness key as one line of base64 of its 91 bytes: read",
        h_p256_key_file(lambda: S.b64(S.public(S.WITNESS_P256)).encode(), witness=True),
        "ACCEPTED", [], ["VF-7", "VF-17"])
    for name, (what, raw) in _bad_p256_keys().items():
        proves = ["VF-7", "VF-17"] + (["VF-18"] if name in P256_POINT_FAULTS else [])
        add(f"key-file-{name}",
            f"the plane's key file holding a PEM block of {what}, its id written from its "
            "bytes: no P-256 key in its one form, bad input (exit 6)",
            h_p256_key_file(lambda raw=raw: _pem(raw),
                            key_id="ecdsa-p256:SHA256:" + hashlib.sha256(raw).hexdigest()),
            "BAD_INPUT", [], proves)
        add(f"key-file-raw-line-{name}",
            f"the plane's key file holding one line of base64 of {what}: bad input (exit 6)",
            h_p256_key_file(lambda raw=raw: S.b64(raw).encode(),
                            key_id="ecdsa-p256:SHA256:" + hashlib.sha256(raw).hexdigest()),
            "BAD_INPUT", [], proves, one)
    add("witness-key-file-off-curve",
        "the witness key file holding a P-256 point moved off the curve: bad input (exit 6)",
        h_p256_key_file(lambda: _pem(_bad_p256_keys()["off-curve"][1]), witness=True,
                        key_id="ecdsa-p256:SHA256:" + hashlib.sha256(
                            _bad_p256_keys()["off-curve"][1]).hexdigest()),
        "BAD_INPUT", [], ["VF-7", "VF-17", "VF-18"])
    sha = lambda secret: hashlib.sha256(S.public(secret)).hexdigest()  # noqa: E731
    add("key-file-under-ed25519-id",
        "the P-256 plane key file pinned under ed25519: and its digest: a key under the other "
        "algorithm's id is bad input (exit 6)",
        h_p256_key_file(lambda: S.public_pem(S.PLANE_P256),
                        key_id="ed25519:SHA256:" + sha(S.PLANE_P256)),
        "BAD_INPUT", [], ["VF-20"])
    add("ed25519-key-file-under-p256-id",
        "the Ed25519 plane key file pinned under ecdsa-p256: and its digest: bad input (exit 6)",
        lambda fmt: {"case": S.passing("level-1", fmt),
                     "args": {"--plane-key-id": "ecdsa-p256:SHA256:" + sha(S.PLANE)}},
        "BAD_INPUT", [], ["VF-20"])
    add("witness-key-file-under-ed25519-id",
        "the P-256 witness key file pinned under ed25519: and its digest: bad input (exit 6)",
        h_p256_key_file(lambda: S.public_pem(S.WITNESS_P256), witness=True,
                        key_id="ed25519:SHA256:" + sha(S.WITNESS_P256)),
        "BAD_INPUT", [], ["VF-20"])
    for name, value in (("old-form", "SHA256:" + sha(S.PLANE)),
                        ("other-algorithm", "ecdsa-p384:SHA256:" + sha(S.PLANE)),
                        ("upper-case-algorithm", "ED25519:SHA256:" + sha(S.PLANE))):
        add(f"key-id-{name}",
            f"--plane-key-id {value[:24]}...: a key id names one of the two algorithms in its "
            "one form, so bad input (exit 6)",
            lambda fmt, value=value: {"case": S.passing("level-1", fmt),
                                      "args": {"--plane-key-id": value}},
            "BAD_INPUT", [], ["VF-20"], one)

    # The enrollment's key (R2, R5; VF-17, VF-18, VF-20).
    bad = _bad_p256_keys()
    for name in ("off-curve", "coordinate-at-prime", "other-curve") + P256_ALIASES:
        add(f"enrollment-{name}",
            f"the plane-signed enrollment names as its P-256 gate key {bad[name][0]}: "
            "KEY_INVALID at stage 5, the key never used",
            h_p256_enrollment("ecdsa-p256", lambda raw=bad[name][1]: raw), "REFUSED",
            ["KEY_INVALID"], ["R2", "VF-17"] + (["VF-18"] if name in P256_POINT_FAULTS else []))
    for name in ("compressed", "p384", "point-only"):
        add(f"enrollment-{name}",
            f"the enrollment names as its P-256 gate key {bad[name][0]}: not a key's bytes in "
            "the schema's lengths, STATEMENT_INVALID at stage 4",
            h_p256_enrollment("ecdsa-p256", lambda raw=bad[name][1]: raw), "REFUSED",
            ["STATEMENT_INVALID"], ["R0", "VF-17"], one)
    add("enrollment-p256-key-as-ed25519",
        "the enrollment says ed25519 and names a valid P-256 key, its id ed25519: and its "
        "digest: no key of its algorithm, KEY_INVALID",
        h_p256_enrollment("ed25519", lambda: S.public(S.GATE_P256)), "REFUSED", ["KEY_INVALID"],
        ["R2", "VF-17", "VF-20"])
    add("enrollment-ed25519-key-as-p256",
        "the enrollment says ecdsa-p256 and names a valid Ed25519 key, its id ecdsa-p256: and "
        "its digest: no key of its algorithm, KEY_INVALID",
        h_p256_enrollment("ecdsa-p256", lambda: S.public(S.GATE), signer=S.GATE), "REFUSED",
        ["KEY_INVALID"], ["R2", "VF-17", "VF-20"])
    add("enrollment-key-id-other-algorithm",
        "the enrollment names a P-256 gate key under the id ed25519: and its digest: the id "
        "is not its algorithm's, SUBJECT_INVALID at stage 4",
        h_p256_enrollment("ecdsa-p256", lambda: S.public(S.GATE_P256),
                          key_id=lambda raw: "ed25519:SHA256:" + hashlib.sha256(raw).hexdigest()),
        "REFUSED", ["SUBJECT_INVALID"], ["R5", "VF-20"])
    add("enrollment-ed25519-key-id-other-algorithm",
        "the enrollment names an Ed25519 gate key under the id ecdsa-p256: and its digest: "
        "SUBJECT_INVALID at stage 4",
        h_p256_enrollment("ed25519", lambda: S.public(S.GATE), signer=S.GATE,
                          key_id=lambda raw: "ecdsa-p256:SHA256:" + hashlib.sha256(raw).hexdigest(),
                          route="level-1"),
        "REFUSED", ["SUBJECT_INVALID"], ["R5", "VF-20"])
    add("enrollment-key-id-old-form",
        "the enrollment's keyId in the form without an algorithm (SHA256: and the digest): "
        "outside its schema, STATEMENT_INVALID",
        h_p256_enrollment("ecdsa-p256", lambda: S.public(S.GATE_P256),
                          key_id=lambda raw: "SHA256:" + hashlib.sha256(raw).hexdigest()),
        "REFUSED", ["STATEMENT_INVALID"], ["R0", "VF-20"], one)
    add("enrollment-algorithm-other",
        "the enrollment's key.algorithm is ecdsa-p384: outside its schema, STATEMENT_INVALID",
        h_p256_enrollment("ecdsa-p384", lambda: S.public(S.GATE_P256)), "REFUSED",
        ["STATEMENT_INVALID"], ["R0", "VF-17"], one)
    add("enrollment-signed-by-ed25519-gate",
        "the enrollment names the P-256 gate key and the Ed25519 gate key signs the "
        "completion: no signature by the enrolled key, SIGNATURE_INVALID",
        h_p256_enrollment("ecdsa-p256", lambda: S.public(S.GATE_P256), signer=S.GATE),
        *SIG, ["R2", "VF-19"])
    add("enrollment-ed25519-signed-by-p256-gate",
        "the enrollment names the Ed25519 gate key and the P-256 gate key signs the "
        "completion: SIGNATURE_INVALID",
        h_p256_enrollment("ed25519", lambda: S.public(S.GATE), signer=S.GATE_P256),
        *SIG, ["R2", "VF-19"])

    # Signatures in their one form (VF-19), on every line a P-256 key signs.
    for name, (what, change) in P256_SIGNATURE_FAULTS.items():
        add(f"signature-{name}",
            f"the completion's P-256 signature with {what}: it does not verify, "
            "SIGNATURE_INVALID", h_p256_signature("completion", change), *SIG, ["R2", "VF-19"])
    add("signature-negative-r",
        "the completion's P-256 signature with an r whose top bit is set written without the "
        "zero byte it needs: a negative integer, SIGNATURE_INVALID",
        h_p256_negative_r, *SIG, ["R2", "VF-19"])
    add("signature-longest",
        "the completion's P-256 signature is the longest one form, an r that needs its zero "
        "byte and an s of 32 bytes (P256_SIGNATURE_MAX_BYTES): accepted",
        h_p256_longest(False), "ACCEPTED", [], ["R2", "VF-19"])
    add("signature-longest-high-s",
        "the same signature with its S replaced by n - S: one byte longer than the longest one "
        "form, SIGNATURE_INVALID", h_p256_longest(True), *SIG, ["R2", "VF-19"])
    # Low S at its boundary: the largest S of the one form, and the smallest one refused.
    add("signature-low-s-boundary",
        "the acceptance's P-256 signature has S = (n - 1) / 2, the largest low S, under a "
        "plane key made for that acceptance (pinned, and signing the revocation list): "
        "accepted", h_p256_low_s_boundary(S.P256_LOW_S_MAX), "ACCEPTED", [],
        ["R22.signature", "VF-19"])
    add("signature-high-s-boundary",
        "the same acceptance signed with S = (n + 1) / 2, the smallest high S (the twin of "
        "the S above, which the library verifies): SIGNATURE_INVALID",
        h_p256_low_s_boundary(S.P256_N - S.P256_LOW_S_MAX), *SIG, ["R22.signature", "VF-19"])
    add("signature-r-zero-length-beside-valid",
        "the completion carries a P-256 signature whose r is an integer of no bytes (02 00) "
        "and then the valid one: other signatures are ignored, accepted",
        h_p256_signature("completion", P256_SIGNATURE_FAULTS["r-zero-length"][1],
                         plus_valid=True), "ACCEPTED", [], ["R2", "RF-7", "VF-19"])
    zero = P256_SIGNATURE_FAULTS["r-zero-length"][1]
    for kind, route in (("enrollment", P256), ("acceptance", P256), ("witness", P256_WITNESSED),
                        ("completion", P256_WITNESSED)):
        add(f"signature-r-zero-length-{kind}"
            f"{'-witnessed' if route != P256 and kind == 'completion' else ''}",
            f"the {kind} line's P-256 signature with r an integer of no bytes (02 00): "
            "SIGNATURE_INVALID, never an internal error", h_p256_signature(kind, zero, route=route),
            *SIG, ["R2", "VF-19"])
    # The sign and the tag of s, on every line a P-256 key signs, as for r: a valid
    # signature whose s needs its zero byte written without it, and s under another tag.
    # Alone each is SIGNATURE_INVALID; beside the valid signature it is set aside (RF-7).
    for fault in ("negative-s", "s-integer-tag-other"):
        what, change = P256_SIGNATURE_FAULTS[fault]
        for kind, route in (("enrollment", P256), ("acceptance", P256),
                            ("witness", P256_WITNESSED), ("completion", P256_WITNESSED)):
            name = f"{kind}{'-witnessed' if kind == 'completion' else ''}"
            add(f"signature-{fault}-{name}",
                f"the {kind} line's P-256 signature with {what}: SIGNATURE_INVALID",
                h_p256_signature(kind, change, route=route), *SIG, ["R2", "VF-19"])
        for kind, route in (("completion", P256), ("enrollment", P256), ("acceptance", P256),
                            ("witness", P256_WITNESSED)):
            add(f"signature-{fault}-{'' if kind == 'completion' else kind + '-'}beside-valid",
                f"the {kind} line carries the P-256 signature with {what} and then the valid "
                "one: other signatures are ignored, accepted",
                h_p256_signature(kind, change, route=route, plus_valid=True), "ACCEPTED", [],
                ["R2", "RF-7", "VF-19"], both if kind == "completion" else one)
    for name in ("high-s", "raw-r-s", "padded-integer"):
        add(f"signature-{name}-beside-valid",
            f"the completion carries the P-256 signature with "
            f"{P256_SIGNATURE_FAULTS[name][0]} and then the valid one: other signatures are "
            "ignored, accepted",
            h_p256_signature("completion", P256_SIGNATURE_FAULTS[name][1], plus_valid=True),
            "ACCEPTED", [], ["R2", "RF-7", "VF-19"], one)
    for kind, route in (("enrollment", P256), ("acceptance", P256), ("witness", P256_WITNESSED),
                        ("completion", P256_WITNESSED)):
        add(f"signature-high-s-{kind}{'-witnessed' if route != P256 and kind == 'completion' else ''}",
            f"the {kind} line's P-256 signature with its S replaced by n - S: "
            "SIGNATURE_INVALID", h_p256_signature(kind, S.high_s, route=route), *SIG,
            ["R2", "VF-19"])
    add("signature-ed25519-on-p256-line",
        "the P-256 plane's acceptance line signed by the Ed25519 plane key instead: a key of "
        "the other algorithm, SIGNATURE_INVALID",
        lambda fmt: {"case": S.passing(P256, fmt),
                     "receipt": S.assemble(S.passing(P256, fmt),
                                           signers={"acceptance": (S.PLANE,)})},
        *SIG, ["R2", "R22.signature", "VF-19"])
    add("signature-stranger",
        "the completion signed by a P-256 key nothing enrolled: SIGNATURE_INVALID",
        lambda fmt: {"case": S.passing(P256, fmt),
                     "receipt": S.assemble(S.passing(P256, fmt),
                                           signers={"completion": (S.STRANGER_P256,)})},
        *SIG, ["R2"])

    # Revocation (R3) under a P-256 plane key, naming P-256 keys.
    add("revoked-gate",
        "the P-256 plane's list revokes the P-256 gate key before timeVerified: KEY_REVOKED",
        h_p256_revocations(lambda: S.revocation_list(
            signer=S.PLANE_P256, subject_key=S.PLANE_P256,
            revoked=((S.GATE_P256, "2026-12-01T00:00:00Z", "compromised"),))),
        "REFUSED", ["KEY_REVOKED"], ["R3", "VF-20"])
    add("revoked-witness",
        "the P-256 plane's list revokes the P-256 witness key before timeVerified: KEY_REVOKED",
        h_p256_revocations(lambda: S.revocation_list(
            signer=S.PLANE_P256, subject_key=S.PLANE_P256,
            revoked=((S.WITNESS_P256, "2026-12-01T00:00:00Z", "compromised"),)),
            route=P256_WITNESSED),
        "REFUSED", ["KEY_REVOKED"], ["R3", "VF-20"])
    add("revoked-other-key",
        "the P-256 plane's list revokes another P-256 key and the Ed25519 gate key's digest "
        "under the P-256 id: neither is this gate key, accepted",
        h_p256_revocations(lambda: S.revocation_list(
            signer=S.PLANE_P256, subject_key=S.PLANE_P256,
            revoked=((S.STRANGER_P256, "2026-12-01T00:00:00Z", "compromised"),
                     ("ecdsa-p256:SHA256:" + sha(S.GATE_P256)[::-1], "2026-12-01T00:00:00Z",
                      "other")))),
        "ACCEPTED", [], ["R3", "VF-20"])
    add("revoked-gate-under-ed25519-id",
        "the list names the P-256 gate key's digest under ed25519:: not this key's id, so "
        "nothing is revoked, accepted",
        h_p256_revocations(lambda: S.revocation_list(
            signer=S.PLANE_P256, subject_key=S.PLANE_P256,
            revoked=(("ed25519:SHA256:" + sha(S.GATE_P256), "2026-12-01T00:00:00Z",
                      "compromised"),))),
        "ACCEPTED", [], ["R3", "VF-20"])
    add("revocations-signed-by-ed25519",
        "the P-256 plane's revocation list signed by the Ed25519 plane key: signed by no key "
        "of the line, the list cannot be used, KEY_REVOKED",
        h_p256_revocations(lambda: S.revocation_list(signer=S.PLANE, subject_key=S.PLANE_P256)),
        "REFUSED", ["KEY_REVOKED"], ["R3", "VF-19"])
    add("revocations-high-s",
        "the P-256 plane's revocation list with its signature's S replaced by n - S: it does "
        "not verify, KEY_REVOKED",
        h_p256_revocations(lambda: _resigned(S.high_s)(
            S.revocation_list(signer=S.PLANE_P256, subject_key=S.PLANE_P256).rstrip(b"\n"))
            + b"\n"),
        "REFUSED", ["KEY_REVOKED"], ["R3", "VF-19"])
    add("revocations-r-zero-length",
        "the P-256 plane's revocation list with its signature's r an integer of no bytes "
        "(02 00): it does not verify, KEY_REVOKED",
        h_p256_revocations(lambda: _resigned(P256_SIGNATURE_FAULTS["r-zero-length"][1])(
            S.revocation_list(signer=S.PLANE_P256, subject_key=S.PLANE_P256).rstrip(b"\n"))
            + b"\n"),
        "REFUSED", ["KEY_REVOKED"], ["R3", "VF-19"])
    for fault in ("negative-s", "s-integer-tag-other"):
        what, change = P256_SIGNATURE_FAULTS[fault]
        add(f"revocations-{fault}",
            f"the P-256 plane's revocation list with its signature's {what.split(' (')[0]}: "
            "it does not verify, KEY_REVOKED",
            h_p256_revocations(lambda change=change: _resigned(change)(
                S.revocation_list(signer=S.PLANE_P256, subject_key=S.PLANE_P256).rstrip(b"\n"))
                + b"\n"),
            "REFUSED", ["KEY_REVOKED"], ["R3", "VF-19"])
    add("revocations-key-id-old-form",
        "the list names a key in the id form without an algorithm: outside its schema, the "
        "list cannot be used, KEY_REVOKED",
        h_p256_revocations(lambda: S.revocation_list(
            signer=S.PLANE_P256, subject_key=S.PLANE_P256,
            revoked=(("SHA256:" + sha(S.STRANGER_P256), "2026-12-01T00:00:00Z", "other"),))),
        "REFUSED", ["KEY_REVOKED"], ["R3", "VF-20"], one)

    # The witness statement names the witness key by an id of either algorithm.
    def witness_id(value):
        def build(fmt):
            case = S.passing(P256_WITNESSED, fmt)
            case["witness"]["predicate"]["witness"]["keyId"] = value
            return {"case": case}
        return build
    add("witness-key-id-old-form",
        "the witness statement names its key in the id form without an algorithm: outside "
        "its schema, STATEMENT_INVALID", witness_id("SHA256:" + sha(S.WITNESS_P256)),
        "REFUSED", ["STATEMENT_INVALID"], ["R0", "VF-20"], one)

    # The witness statement's witness.keyId is the id of the witness key that signs it (R31).
    def witness_key_id(route, value_of):
        def build(fmt):
            case = S.passing(route, fmt)
            case["witness"]["predicate"]["witness"]["keyId"] = value_of()
            return {"case": case}
        return build
    for name, route, value_of, what in (
            ("stranger", P256_WITNESSED, lambda: S.key_id(S.STRANGER_P256),
             "the id of a P-256 key nothing names"),
            ("plane-key", P256_WITNESSED, lambda: S.key_id(S.PLANE_P256),
             "the id of the plane's acceptance key"),
            ("other-algorithm", P256_WITNESSED,
             lambda: "ed25519:SHA256:" + sha(S.WITNESS_P256),
             "the witness key's digest under the ed25519: id"),
            ("ed25519-stranger", "plane-witnessed", lambda: S.key_id(S.STRANGER),
             "the id of an Ed25519 key nothing names, on the Ed25519 route"),
            ("ed25519-under-p256-id", "plane-witnessed",
             lambda: "ecdsa-p256:SHA256:" + sha(S.WITNESS),
             "the Ed25519 witness key's digest under the ecdsa-p256: id")):
        found[("p256-" if route == P256_WITNESSED else "") + f"witness-key-id-{name}"] = (
            f"the witness line's witness.keyId is {what}, not the id of the witness key that "
            "signs the line: WITNESS_MISMATCH at stage 6",
            witness_key_id(route, value_of), "REFUSED", ["WITNESS_MISMATCH"], ["R31", "VF-20"],
            both)

    # Key changes across algorithms (K4: AC-3, R22.signature, VF-17 to VF-20).
    pairs = (("ed25519-to-p256", S.PLANE, S.PLANE_P256, "level-1"),
             ("p256-to-ed25519", S.PLANE_P256, S.PLANE_NEXT, P256),
             ("p256-to-p256", S.PLANE_P256, S.PLANE_P256_NEXT, P256))
    for name, old, new, route in pairs:
        add(f"key-change-{name}",
            f"level 1 at seq 1 signed by the new key, the history handing over {name} at seq 1, "
            "each key signing the entry in its own algorithm: accepted",
            ch(m_p256_change(1, old, new), route), "ACCEPTED", [],
            ["AC-3", "R22.signature", "VF-17", "VF-19"], one)
        add(f"key-change-{name}-pinned-old",
            "the same, the verifier pinning the old key and walking the history forwards: "
            "accepted",
            ch(m_p256_change(1, old, new, pinned=old), route), "ACCEPTED", [],
            ["AC-3", "AC-5", "R22.signature", "VF-17"], one)
        add(f"key-change-{name}-new-unsigned",
            f"the {name} entry signed by its old key alone: KEY_INVALID",
            ch(m_p256_change(1, old, new, entry=lambda o=old, n=new: S.key_change(
                o, n, 1, signers=(o,))), route), "REFUSED", ["KEY_INVALID"],
            ["AC-3", "R22.signature"], one)
        add(f"key-change-{name}-old-unsigned",
            f"the {name} entry signed by its new key alone: KEY_INVALID",
            ch(m_p256_change(1, old, new, entry=lambda o=old, n=new: S.key_change(
                o, n, 1, signers=(n,))), route), "REFUSED", ["KEY_INVALID"],
            ["AC-3", "R22.signature"], one)
    for index, who, (old, new, route) in ((1, "new", (S.PLANE, S.PLANE_P256, "level-1")),
                                          (0, "old", (S.PLANE_P256, S.PLANE_NEXT, P256))):
        add(f"key-change-{who}-key-high-s",
            f"the entry's signature by its {who} P-256 key with its S replaced by n - S: "
            "that key does not sign it, KEY_INVALID",
            ch(m_p256_change(1, old, new, entry=_p256_entry(old, new, 1,
                                                            sig_change={index: S.high_s})),
               route), "REFUSED", ["KEY_INVALID"], ["AC-3", "R22.signature", "VF-19"], one)

    for index, who, (old, new, route) in ((1, "new", (S.PLANE, S.PLANE_P256, "level-1")),
                                          (0, "old", (S.PLANE_P256, S.PLANE_NEXT, P256))):
        add(f"key-change-{who}-key-r-zero-length",
            f"the entry's signature by its {who} P-256 key with r an integer of no bytes "
            "(02 00): that key does not sign it, KEY_INVALID",
            ch(m_p256_change(1, old, new, entry=_p256_entry(
                old, new, 1, sig_change={index: P256_SIGNATURE_FAULTS["r-zero-length"][1]})),
               route), "REFUSED", ["KEY_INVALID"], ["AC-3", "R22.signature", "VF-19"], one)
        for fault in ("negative-s", "s-integer-tag-other"):
            add(f"key-change-{who}-key-{fault}",
                f"the entry's signature by its {who} P-256 key with "
                f"{P256_SIGNATURE_FAULTS[fault][0]}: that key does not sign it, KEY_INVALID",
                ch(m_p256_change(1, old, new, entry=_p256_entry(
                    old, new, 1, sig_change={index: P256_SIGNATURE_FAULTS[fault][1]})),
                   route), "REFUSED", ["KEY_INVALID"], ["AC-3", "R22.signature", "VF-19"], one)

    def keyed(which, raw_of, key_id_of):
        def edit(statement):
            raw = raw_of()
            statement["predicate"][which].update(publicKey=S.b64(raw), keyId=key_id_of(raw))
            if which == "newKey":
                statement["subject"] = [{"digest": {"sha256": hashlib.sha256(raw).hexdigest()}}]
        return edit
    as_ed = lambda raw: "ed25519:SHA256:" + hashlib.sha256(raw).hexdigest()  # noqa: E731
    as_p256 = lambda raw: "ecdsa-p256:SHA256:" + hashlib.sha256(raw).hexdigest()  # noqa: E731
    for name, which, raw_of, id_of, old, new, route in (
            ("new-key-under-ed25519-id", "newKey", lambda: S.public(S.PLANE_P256), as_ed,
             S.PLANE, S.PLANE_P256, "level-1"),
            ("old-key-under-ed25519-id", "previousKey", lambda: S.public(S.PLANE_P256), as_ed,
             S.PLANE_P256, S.PLANE_NEXT, P256),
            ("new-key-ed25519-under-p256-id", "newKey", lambda: S.public(S.PLANE_NEXT), as_p256,
             S.PLANE_P256, S.PLANE_NEXT, P256),
            ("new-key-off-curve", "newKey", lambda: bad["off-curve"][1], as_p256,
             S.PLANE, S.PLANE_P256, "level-1"),
            ("new-key-other-curve", "newKey", lambda: bad["other-curve"][1], as_p256,
             S.PLANE, S.PLANE_P256, "level-1"),
            ("new-key-coordinate-at-prime", "newKey", lambda: bad["coordinate-at-prime"][1],
             as_p256, S.PLANE, S.PLANE_P256, "level-1")):
        add(f"key-change-{name}",
            f"the key history's entry names as its {which} a key under the other algorithm's "
            "id or no key in its one form: the history cannot be used, KEY_INVALID",
            ch(m_p256_change(1, old, new, entry=_p256_entry(
                old, new, 1, edit=keyed(which, raw_of, id_of))), route),
            "REFUSED", ["KEY_INVALID"], ["R22.signature", "VF-17", "VF-20"], one)

    # The same acceptance signed again with fresh randomness (AC-2, AC-9): other bytes, so
    # no fork, but not the line a link names.
    def resigned(e):
        message = S.pae(e["payloadType"], base64.b64decode(e["payload"]))
        e["signatures"][0]["sig"] = S.b64(S.p256_resign(S.PLANE_P256, message,
                                                        "P-256 second signature nonce"))
    add("chain-previous-resigned",
        "P-256 level 1 at seq 1, its previous receipt's acceptance signed again by the same "
        "key with another nonce (the same signed content, other bytes): not the line the "
        "link names, CHAIN_LINK_MISMATCH",
        ch(m_previous_rebytes(resigned), P256), "REFUSED", ["CHAIN_LINK_MISMATCH"],
        ["R32", "AR-23", "AC-2"])
    add("history-same-statement-resigned",
        "P-256 level 1 at seq 1, another receipt holding this receipt's acceptance signed again "
        "with another nonce: the same signed content counts once, no fork, accepted",
        ch(m_others(lambda c: _rebytes_acceptance(S.assemble(c), resigned)), P256),
        "ACCEPTED", [], ["R23", "AR-17", "AC-2"])

    # An enrollment or witness line signed again (AC-9): the acceptance names lines by their
    # digests, so an acceptance over the other bytes is other content at the same seq.
    def resign_line(data: bytes) -> bytes:
        doc = json.loads(data)
        message = _signed_bytes(doc)
        old = base64.b64decode(doc["signatures"][0]["sig"])
        doc["signatures"][0]["sig"] = S.b64(S.p256_resign(
            S.p256_signer(old, message), message, "P-256 second signature nonce"))
        return S.compact(doc)
    for kind, route in (("enrollment", P256), ("witness", P256_WITNESSED)):
        add(f"history-same-statement-{kind}-resigned",
            f"P-256 seq 1, another receipt for this tree at seq 1 whose {kind} line the plane "
            "signed again with another nonce: its acceptance names the other bytes, so it is "
            "other content at the same seq, a fork: CONFLICTING_RECEIPTS",
            ch(m_others(lambda c, kind=kind: S.assemble(c, edit={kind: resign_line})), route),
            "REFUSED", ["CONFLICTING_RECEIPTS"], ["R23", "AC-2"])

    # Anchoring across algorithms (AC-7): a retired key of one algorithm, the newest of the
    # other.
    for name, k0, k1 in (("ed25519-retired", S.PLANE, S.PLANE_P256),
                         ("p256-retired", S.PLANE_P256, S.PLANE_NEXT)):
        add(f"anchored-{name}",
            f"seq 1 signed by the retired key ({name}), the history handing over to the other "
            "algorithm at seq 4, the newest key pinned, the anchoring path given: accepted",
            ch(m_p256_anchored(1, k0, k1)), "ACCEPTED", [], ["AC-7", "AR-26", "VF-17"], one)
        add(f"anchored-{name}-no-path",
            "the same without the anchoring path: not anchored, PARTIAL",
            ch(m_p256_anchored(1, k0, k1, anchors=False)), "PARTIAL", [],
            ["AC-7", "AR-20", "VF-17"], one)
    return found


SETTLED.update(_p256_settled())


PASSES = {
    "early-warning": "early warning, gate key in the developer's account",
    "level-1": "level 1, separate-account gate key",
    "plane-witnessed": "level 2, plane-witnessed route",
    "public-good": "level 2, public-good route (needs the optional Sigstore library)",
    "github": "level 2, GitHub's own instance: INCOMPLETE, needs the timestamp-capable helper "
              "(its signed timestamp's signature is not checked)",
    "p256-level-1": "level 1 with ECDSA P-256 keys: the gate key and the plane's acceptance "
                    "key (VF-17 to VF-20)",
    "p256-plane-witnessed": "level 2, plane-witnessed route, with ECDSA P-256 keys: the "
                            "plane's acceptance and witness keys (VF-17 to VF-20)",
}


# -- what each vector proves -------------------------------------------------------------------
# Identifiers of docs/v2 (see docs/v2/conformance.md). A refusal vector proves the rules
# its "how" names; the lists below add what else a vector proves.

def _rules_in(how: str) -> list[str]:
    return re.findall(r"\bR[0-9]+(?:\.signature)?\b", how)


#: Every passing vector: accepted only when everything held, every statement on what makes a
#: receipt refused or not accepted held, and the runner's contract.
PASS_PROVES = ["AR-1", "AR-2", "AR-3", "AR-4", "AR-5", "AR-6", "AR-7", "AR-8", "AR-9", "AR-12",
               "CF-1", "CF-2", "CF-3", "GK-2", "RF-2", "RF-3", "RF-4", "RF-5", "RF-8", "RF-10",
               "RF-11", "RF-12", "RF-13", "RF-14", "VF-1", "VF-2", "VF-5", "VF-16"]
_ENROLLED_RULES = ["R0", "R1", "R2", "R3", "R5", "R6", "R7", "R8", "R9", "R10", "R11", "R13",
                   "R15", "R16", "R18", "R19", "R20", "R21", "R22", "R23"]
_LEVEL_2_RULES = ["R0", "R1", "R2", "R5", "R6", "R7", "R9", "R10", "R11", "R13", "R15", "R16",
                  "R18", "R19", "R20", "R22", "R23", "R26", "R27", "R28", "R29", "R30"]
#: The rules each passing route's receipt holds: those the reference reports "ok" on it with
#: something judged (a rule a route does not judge, such as R31 off the plane-witnessed
#: route, is not named); tests/test_v2_vectors.py checks the reports.
PASS_RULES = {
    "early-warning": _ENROLLED_RULES,
    "level-1": _ENROLLED_RULES,
    "plane-witnessed": _LEVEL_2_RULES + ["R3", "R31"],
    "public-good": _LEVEL_2_RULES + ["VF-8"],
    "github": ["VF-8", "VF-12"],
    "p256-level-1": _ENROLLED_RULES + ["VF-17", "VF-18", "VF-19", "VF-20"],
    "p256-plane-witnessed": _LEVEL_2_RULES + ["R3", "R31", "VF-17", "VF-18", "VF-19", "VF-20"],
}
#: More that a vector proves, by its name without the tree size.
ALSO_PROVES = {
    "refuse-contract-tightened": ["AR-10"],
    "refuse-signature-invalid": ["RF-7"],
    "settled-partial-asked": ["AR-11"],
    "settled-other-receipt-unsigned": ["AR-13"],
    "settled-cli-other-receipt-line-cap-level-1": ["AR-13"],
    "settled-cli-other-receipt-cap-plus-one-level-1": ["AR-13"],
    "settled-cli-other-receipt-two-cannot-count-level-1": ["AR-13"],
    "settled-cli-other-receipt-newest-passed-level-1": ["AR-13", "AR-14", "AR-15", "AR-16",
                                                        "AR-17", "AR-19"],
    "settled-cli-other-receipt-same-twice-level-1": ["AR-13", "AR-17"],
    "settled-cli-other-receipt-another-tree-level-1": ["AR-15"],
    "settled-cli-other-receipt-another-tree-plane-witnessed": ["AR-15"],
    "settled-cli-other-receipt-another-tree-public-good": ["AR-15"],
    "settled-cli-other-receipt-another-tree-twice-level-1": ["AR-15"],
    "settled-cli-other-receipt-another-repository-level-1": ["AR-15"],
    "settled-exact-other-receipt-owner-upper-case-level-1": ["AR-15"],
    "settled-exact-other-receipt-owner-upper-case-plane-witnessed": ["AR-15"],
    "settled-exact-other-receipt-owner-upper-case-public-good": ["AR-15"],
    "settled-other-receipt-future": ["AR-16"],
    "refuse-tree-decided-failed": ["AR-17"],
    "refuse-conflicting-receipts": ["AR-17"],
}
#: A flag given twice: CF-1 says which flags may repeat.
TWICE = re.compile(r"^settled-cli-[a-z0-9-]+-twice(?:-|$)")
#: How a refusal vector reaches its code, beyond its rules.
HOW_PROVES = {"plane": ["AR-4"], "verdict": ["AR-3"]}
#: What a refusal vector of one code proves beyond its rules.
CODE_PROVES = {
    "KEY_INVALID": ["GK-2"],
    "LEVEL_OVERCLAIMED": ["AR-2"],
    "SUBJECT_INVALID": ["RF-8"],
    "SUBJECT_MISMATCH": ["AR-2", "RF-8", "VF-2"],
    "SIGNATURE_INVALID": ["RF-1"],
}


# -- assembling the vectors ------------------------------------------------------------------

def base_args(case: dict, files: dict) -> dict:
    contracts = []
    for data in case["contracts"]:
        name = contract_name(data)
        files[name] = data
        contracts.append(name)
    plane, witness = S.case_key(case, "plane"), S.case_key(case, "witness")
    return {
        "--plane-id": S.PLANE_ID,
        "--plane-key": KEY_FILES[plane],
        "--plane-key-id": S.key_id(plane),
        "--repository": S.REPO_NAME,
        "--repository-uri": S.REPO_URI,
        "--repository-id": S.REPO_ID,
        "--contract": contracts,
        "--tree": case["tree"],
        "--witness-key": KEY_FILES[witness],
        "--witness-key-id": S.key_id(witness),
        "--sigstore-root": "trust/public-good-trusted-root.json",
        "--sigstore-test-instance": True,
        "--revocations": REVOCATION_FILES[plane],
        "--now": case["now"],
    }


def _input_path(vid: str, flag: str, value: str) -> str:
    """The path of a vector's own input file ``value`` (``ID=name`` for a check output); a
    value that is no name (empty, or beginning with ``-``) is passed as it is."""
    if flag == "--check-output":
        check_id, _, name = value.partition("=")
        return f"{check_id}=inputs/{vid}-{name}"
    if not value or value.startswith("-"):
        return value
    return f"inputs/{vid}-{value}"


def vector(vid: str, built: dict, *, code, verdict, codes, how, description, fmt,
           files: dict, normative: bool = True, requirements: list | None = None) -> dict:
    case = built["case"]
    receipt = built.get("receipt", S.assemble(case))
    receipt_path = built.get("receipt_name") or f"receipts/{vid}.intoto.jsonl"
    files[receipt_path] = receipt
    args = base_args(case, files)
    for name, data in built.get("files", {}).items():
        files[f"inputs/{vid}-{name}"] = data
    for flag, value in built.get("args", {}).items():
        if value is None:       # the vector leaves this input out
            args.pop(flag, None)
            continue
        if value is True:       # a switch
            args[flag] = True
            continue
        if flag in ("--other-receipt", "--revocations", "--sigstore-root", "--plane-key",
                    "--witness-key", "--check-output", "--previous-receipt",
                    "--key-history", "--anchor-receipt"):
            value = [_input_path(vid, flag, item) for item in value] \
                if isinstance(value, list) else _input_path(vid, flag, value)
        args[flag] = value
    route = case.get("route", "gate key")
    entry = {"id": vid, "code": code, "format": fmt, "how": how, "description": description,
            "normative": normative,
            "route": "gate-key" if route == "gate key" else route,
            "requirements": sorted(set(requirements or ()) | set(_rules_in(how))),
            "receipt": receipt_path,
            "expect": {"verdict": verdict, "codes": codes, "exitCode": EXIT_OF[verdict]},
            "args": args}
    if "argv" in built:     # the command line in its own order, relative to the folder
        entry["argv"] = list(built["argv"](args, receipt_path))
    if built.get("display") is True:   # the runner also holds the text report to its contract
        entry["display"] = True
    if built.get("plain_text"):   # help or version text: the exit code, no JSON, which text
        entry["plainText"] = built["plain_text"]
    if built.get("limits"):             # lines the report's limits list must hold
        entry["expect"]["limits"] = list(built["limits"])
    return entry


def build() -> tuple[dict[str, bytes], list[dict]]:
    files: dict[str, bytes] = dict(SHARED)
    vectors = []
    for name, description in PASSES.items():
        for fmt in S.FORMATS:
            verdict = "INCOMPLETE" if name == "github" else "ACCEPTED"
            vid = f"{'incomplete' if name == 'github' else 'pass'}-{name}-{fmt}"
            vectors.append(vector(vid, {"case": S.passing(name, fmt), "display": True},
                                  code=None,
                                  verdict=verdict, codes=[], how="all rules",
                                  description=description, fmt=fmt, files=files,
                                  normative=True,
                                  requirements=PASS_RULES[name]
                                  + (PASS_PROVES if name != "github" else [])))
    for code, (how, description, builder) in sorted(REFUSALS.items()):
        for fmt in S.FORMATS:
            vid = f"refuse-{code.lower().replace('_', '-')}-{fmt}"
            vectors.append(vector(vid, builder(fmt), code=code, verdict="REFUSED",
                                  codes=[code], how=how, description=description, fmt=fmt,
                                  files=files, requirements=HOW_PROVES.get(how, [])
                                  + CODE_PROVES.get(code, [])))
    for name, entry in SETTLED.items():
        description, builder, verdict, codes, proves = entry[:5]
        options = entry[5] if len(entry) > 5 else {}
        for fmt in options.get("formats", S.FORMATS):
            vectors.append(vector(f"settled-{name}-{fmt}", builder(fmt), code=None,
                                  verdict=verdict, codes=codes, how="settled",
                                  description=description, fmt=fmt, files=files,
                                  requirements=proves,
                                  normative=options.get("normative", True)))
    for spec in BOUNDS.schema_specs():
        if spec.shadowed or spec.existing:   # held by the passing vector it names
            continue
        vectors.append(vector(spec.id, spec.build(), code=None, verdict=spec.verdict,
                              codes=spec.codes, how="settled", description=spec.description(),
                              fmt=spec.fmt, files=files, requirements=spec.requirements()))
    for name, (stage, route, which, codes) in PINNED.items():
        for fmt in S.FORMATS:
            vectors.append(vector(f"sweep-{name}-{fmt}", pinned_builder(route, which)(fmt),
                                  code=None, verdict="REFUSED", codes=codes, how="settled",
                                  description=pinned_description(name, stage, route, which),
                                  fmt=fmt, files=files, requirements=["AR-12"]))
    for entry in vectors:
        name = entry["id"].rsplit("-", 1)[0]
        more = list(ALSO_PROVES.get(name, []))
        if TWICE.match(name):
            more.append("CF-1")
        if entry["expect"]["verdict"] == "BAD_INPUT":
            more.append("VF-16")
        entry["requirements"] = sorted(set(entry["requirements"]) | set(more))
    files.update(ROLES.build(v_level_overclaimed, v_completion_failed, v_nonce_expired,
                             h_current_listed_first)[1])
    files["manifest.json"] = (json.dumps({
        "note": ("TEST ONLY. Every key that signed these files is published; never trust any "
                 "of them. Paths are relative to this folder; args are the ztip "
                 "verify-receipt flags (a list value repeats the flag)."),
        "vectors": vectors,
    }, indent=2) + "\n").encode()
    files["README.md"] = readme(vectors).encode()
    return files, vectors


def readme(vectors: list[dict]) -> str:
    lines = [
        "# ZTIP 2.0 test vectors",
        "",
        "TEST ONLY. Every receipt here is signed with published test keys (RFC 8032 section 7.1",
        "TEST 1 as the gate key, TEST 2 as the plane's acceptance key, TEST 3 as the plane's",
        "level-2 witness key, TEST 1024 as a stranger's key; the stand-in signing instance's",
        "keys are derived from labels published in `scripts/v2_mock_sigstore.py`). Never",
        "enroll or trust any of them.",
        "",
        "Written by `scripts/build-v2-vectors.py`; `--check` fails if any file differs.",
        "`manifest.json` gives each vector's receipt, the exact `ztip verify-receipt` flags",
        "(paths relative to this folder) and the verdict, reason codes and exit code it must",
        "give; `tests/test_v2_vectors.py` runs every one through the command. Each vector",
        "exists for a SHA-1 (40 hex) and a SHA-256 (64 hex) repository.",
        "",
        "Certificate-route vectors come from an in-process stand-in for a Sigstore instance",
        "(`scripts/v2_mock_sigstore.py`), never from a public service: the public-good vectors",
        "verify only against `trust/public-good-trusted-root.json` here, and need the optional",
        "Sigstore library (`ztip[sigstore]`).",
        "",
        "The GitHub-route vectors whose verdict waits on the signed timestamp's signature",
        "(`incomplete-github-*`, `settled-route-all-github-*`, `settled-route-only-github-*`,",
        "`settled-route-unlisted-github-*` and the `-read` vectors of the signed timestamp",
        "and its time) are normative and expect INCOMPLETE with no code. Each carries one",
        "RFC 3161 time-stamp token issued by the stand-in's test-only timestamp authority, in",
        "the one form of VF-12, over the envelope's signature, and its leaf in the one form of",
        "VF-10. A verifier reads the token's form, imprint and time itself; whether its",
        "signature verifies under the timestamp authority is the timestamp-capable helper's,",
        "which is not built, so a verifier gives INCOMPLETE, and one that gives anything else",
        "for them fails them. Every other GitHub-route vector is normative as well: each is",
        "refused before any signature is read (at stage 2 by the",
        "bundle profile, the leaf profile, the identity form or the token's form, imprint or",
        "time, or by the route's form), or is `settled-route-default-github-*`, INCOMPLETE",
        "because the default route list holds `github`.",
        "",
        "Every list of codes is sorted: that is the order the verifier prints them in.",
        "",
        "Each manifest entry also names its `route` (`gate-key`, `plane-witnessed`,",
        "`public-good`, `github`) and the identifiers of `docs/v2` it proves",
        "(`requirements`; see `docs/v2/conformance.md`). `ztip conformance` runs every",
        "normative vector through an implementation under test and compares the verdict, the",
        "sorted codes and the exit code; a flag whose value is `true` is a switch, and a",
        "flag a vector leaves out is not given.",
        "",
        "## Passing receipts",
        "",
        "| Vector | Level and route | Verdict |",
        "|---|---|---|",
    ]
    for v in vectors:
        if v["code"] is None:
            lines.append(f"| `{v['id']}` | {v['description']} | {v['expect']['verdict']} |")
    lines += [
        "",
        "## One receipt for every reason code",
        "",
        "Each refusal vector gives exactly its one code. \"Rule\" names the rule that refuses it",
        "offline; \"plane\" means the code can only be seen in the plane's own records (or, for",
        "`PREDICATE_UNKNOWN`, never alone offline), so the vector is a receipt the plane filed",
        "with a FAILED acceptance carrying that code, and the verifier reports it.",
        "",
        "| Reason code | Rule | SHA-1 vector | SHA-256 vector | What is wrong |",
        "|---|---|---|---|---|",
    ]
    by_code: dict[str, dict] = {}
    for v in vectors:
        if v["code"] is not None:
            by_code.setdefault(v["code"], {})[v["format"]] = v
    for code in sorted(by_code):
        pair = by_code[code]
        lines.append(f"| `{code}` | {pair['sha1']['how']} | `{pair['sha1']['id']}` | "
                     f"`{pair['sha256']['id']}` | {pair['sha1']['description']} |")
    lines += [
        "",
        "`CHECK_SOURCE_UNTRUSTED`, `IDENTIFIER_INVALID` and `PREDICATE_UNKNOWN` are never",
        "seen offline: the statement that earns them fails its schema too, at stage 4, and",
        "R4 and R17 judge only statements that match their schema, while R14 is a stage 7",
        "rule. The `settled-*-schema-first-*` vectors show it.",
        "",
        "## Settled ambiguities and rulings",
        "",
        "Each shows one point the documents now state, for both tree sizes.",
        "",
        "| SHA-1 vector | SHA-256 vector | Verdict | Codes | What it shows |",
        "|---|---|---|---|---|",
    ]
    settled: dict[str, dict] = {}
    limits = [v for v in vectors if v["id"].startswith("limit-")]
    for v in vectors:
        if v["how"] == "settled" and not v["id"].startswith("limit-"):
            settled.setdefault(v["id"].rsplit("-", 1)[0], {})[v["format"]] = v
    for name in sorted(settled):
        pair = settled[name]
        first = pair.get("sha1") or pair["sha256"]
        codes = ", ".join(f"`{c}`" for c in first["expect"]["codes"]) or "none"
        ids = [f"`{pair[f]['id']}`" if f in pair else "(one tree size: the limit is not about it)"
               for f in ("sha1", "sha256")]
        lines.append(f"| {ids[0]} | {ids[1]} | {first['expect']['verdict']} | {codes} | "
                     f"{first['description']} |")
    lines += [
        "",
        "## Every schema bound, at it and one past it",
        "",
        f"The {len(limits)} `limit-*` vectors are generated by `scripts/v2_boundaries.py` from "
        "the schemas: for every place a schema bounds a size (a string's length, a list's "
        "items, an object's members, a number), one vector exactly at the bound, accepted, and "
        "one a single step past it, refused. Each vector's description names the place. The "
        "`settled-limit-*` vectors above do the same for the limits the code reads.",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    files, _ = build()
    if "--check" in argv:
        wanted = {OUT / name: data for name, data in files.items()}
        present = {p for p in OUT.rglob("*") if p.is_file()} if OUT.exists() else set()
        stale = sorted(p for p, data in wanted.items()
                       if not p.exists() or p.read_bytes() != data)
        extra = sorted(present - set(wanted))
        for path in stale:
            print(f"{path.relative_to(REPO_ROOT)} is not current: run scripts/build-v2-vectors.py")
        for path in extra:
            print(f"{path.relative_to(REPO_ROOT)} is not written by scripts/build-v2-vectors.py")
        return 1 if stale or extra else 0
    for name, data in files.items():
        path = OUT / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    print(f"wrote {len(files)} files under vectors/v2/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
