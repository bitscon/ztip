"""Known acceptance gaps in the 1.0-draft bundle verifier, pinned as they are.

``ztip.chain.verify_bundle`` checks that a 1.0-draft bundle is internally
consistent. It was never an acceptance verifier, and each bundle below verifies
clean today although no honest control plane should accept it. The cases come
from a review of the 1.0-draft verifier.

These tests pin today's behaviour on purpose. The legacy reader stays as it is
so that old receipts read the same way during the changeover; it is not being
patched. ZTIP 2.0 replaces it: the acceptance rules in ``ztip.v2.rules``
(documented in ``docs/v2/acceptance-rules.md``) refuse each case, and the rule
that does so is named on each test. If one of these tests starts failing, the
legacy reader's behaviour changed: decide that on purpose, and say so in the
changelog, rather than updating the expectation.
"""

import copy
import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from ztip.chain import reject_duplicate_keys, verify_bundle  # noqa: E402
from ztip.hashing import envelope_hash  # noqa: E402

EXAMPLE = REPO_ROOT / "examples" / "01-auto-authorized-success.json"


@pytest.fixture()
def chain():
    doc = json.loads(EXAMPLE.read_text("utf-8"), object_pairs_hook=reject_duplicate_keys)
    return [copy.deepcopy(e) for e in doc["envelopes"]]


def seal(envelope):
    envelope["integrity"]["hash_value"] = envelope_hash(envelope)
    return envelope


def verify(envelopes):
    return verify_bundle({"envelopes": envelopes})


def test_the_unmodified_example_verifies_clean(chain):
    assert verify(chain) == []


# Gap: a succeeded receipt that answers none of the declared checks.
# Replaced in 2.0 by R13 (RESULTS_DO_NOT_COVER_REQUEST).
def test_pinned_a_succeeded_receipt_answering_no_declared_check_verifies_clean(chain):
    request, decision, receipt = chain
    receipt["verification_results"] = [
        {"check_id": "chk-unrelated", "check_type": "lint", "passed": True}]
    seal(receipt)
    assert verify([request, decision, receipt]) == []


# Gap: a succeeded receipt with a failed required check (one passed, one failed).
# Replaced in 2.0 by R15 (RESULTS_CONTRADICT_STATUS).
def test_pinned_a_succeeded_receipt_with_a_failed_required_check_verifies_clean(chain):
    request, decision, receipt = chain
    assert len(receipt["verification_results"]) >= 2
    receipt["verification_results"][0]["passed"] = False
    seal(receipt)
    assert verify([request, decision, receipt]) == []


# Gap: no authorization at all.
# In 2.0 the authorization record leaves the receipt; inside the receipt its job is
# done by R7 (REPOSITORY_MISMATCH), R18 (NONCE_UNKNOWN) and R19 (TIME_INVALID).
def test_pinned_a_request_and_succeeded_receipt_without_a_decision_verifies_clean(chain):
    request, _decision, receipt = chain
    assert verify([request, receipt]) == []


# Gap: a rejected authorization with a succeeded receipt.
# Same replacement as above: R7, R18 and R19, with the plane's own request rules.
def test_pinned_a_rejected_decision_with_a_succeeded_receipt_verifies_clean(chain):
    request, decision, receipt = chain
    decision["authorization_status"] = "rejected"
    decision["reason_codes"] = ["POLICY_DENIED"]
    seal(decision)
    assert verify([request, decision, receipt]) == []


# Gap: two different succeeded receipts for one transaction.
# Replaced in 2.0 by R23 (CONFLICTING_RECEIPTS; the newest acceptance decides).
def test_pinned_two_different_succeeded_receipts_verify_clean(chain):
    request, decision, receipt = chain
    other = copy.deepcopy(receipt)
    other["receipt_id"] = "other"
    other["verification_results"] = [{"check_id": "x", "check_type": "y", "passed": True}]
    seal(other)
    assert verify([request, decision, receipt, other]) == []


# Gap: evidence whose hash does not match its content.
# Replaced in 2.0 by R25 (EVIDENCE_DIGEST_MISMATCH).
def test_pinned_evidence_whose_hash_does_not_match_its_content_verifies_clean(chain):
    request, decision, receipt = chain
    evidence = {
        "ztap_version": request["ztap_version"],
        "envelope_type": "evidence_record",
        "transaction_id": request["transaction_id"],
        "evidence_id": "ev1",
        "request_hash": request["integrity"]["hash_value"],
        "produced_by": receipt["target_actor"],
        "produced_at": receipt["completed_at"],
        "evidence_type": "test_result",
        "evidence_hash": "00" * 32,
        "evidence_content": {"tests_passed": 0, "tests_failed": 412},
        "integrity": {"canonicalization": "RFC8785-JCS", "hash_algorithm": "SHA-256"},
    }
    seal(evidence)
    assert verify([request, decision, receipt, evidence]) == []


# Gap: a receipt dated after the authorization expired, or before the request.
# Replaced in 2.0 by R19 (TIME_INVALID) and R18 (NONCE_EXPIRED).
@pytest.mark.parametrize("started,completed", [
    ("2030-01-01T00:00:00Z", "2030-01-01T00:00:01Z"),
    ("2020-01-01T00:00:00Z", "2020-01-01T00:00:01Z"),
])
def test_pinned_a_receipt_dated_outside_its_authorization_verifies_clean(chain, started,
                                                                          completed):
    request, decision, receipt = chain
    receipt["started_at"] = started
    receipt["completed_at"] = completed
    seal(receipt)
    assert verify([request, decision, receipt]) == []


# Gap: a receipt naming a decision that does not exist.
# Replaced in 2.0 by R22 (ACCEPTANCE_MISMATCH: the acceptance names the completion
# and enrollment by digest, so nothing can be named that is not there).
def test_pinned_a_receipt_citing_a_nonexistent_decision_verifies_clean(chain):
    request, decision, receipt = chain
    receipt["authorization_decision_ref"] = "no-such-decision"
    seal(receipt)
    assert verify([request, decision, receipt]) == []


# Gap: a receipt naming actors that differ from the request and the decision.
# Replaced in 2.0 by R7 (REPOSITORY_MISMATCH) and R22 (ACCEPTANCE_MISMATCH).
def test_pinned_a_receipt_with_actors_other_than_the_request_verifies_clean(chain):
    request, decision, receipt = chain
    receipt["target_actor"]["actor_id"] = "someone-else"
    receipt["control_plane"]["actor_id"] = "rogue-plane"
    seal(receipt)
    assert verify([request, decision, receipt]) == []


# Gap in the seal: members whose names start with an underscore are left out of the
# hash, so they can be added inside sealed content without changing it.
# Replaced in 2.0 by signing exact bytes (DSSE): no member is outside the signature.
def test_pinned_underscore_members_inside_sealed_content_leave_the_hash_unchanged(chain):
    request, decision, receipt = chain
    before = envelope_hash(request)
    request["requested_action"]["parameters"]["_environment_override"] = "production-eu"
    request["verification_requirements"][0]["expected_result"]["_also_accept"] = "degraded"
    assert envelope_hash(request) == before
    assert verify([request, decision, receipt]) == []
