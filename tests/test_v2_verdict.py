"""The one verdict over a ZTIP 2.0 receipt (``ztip.v2.verdict.evaluate``).

A receipt is ACCEPTED only when every rule in the rule table returned exactly
one result and all of them held, the completion PASSED, the acceptance PASSED
and the newest acceptance for the tree PASSED. Anything not checked makes the
verdict INCOMPLETE, or PARTIAL when the caller asked for an offline partial
verdict; neither is ever "accepted".

The three signature rules refuse until the signature verifier exists, so the
real verdict over the worked pass is REFUSED today. Tests that need to see the
rest of the verdict replace those three functions with test doubles through
pytest's monkeypatch: that is not a public way to accept anything.
"""

import copy
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from _v2_receipts import (  # noqa: E402
    EXAMPLES, OTHER_PLANE, PLANE, REFUSAL_TREE, REPO, TREE, ZTIP, contracts, load,
    receipt, statements,
)
from ztip.v2 import rules, verdict  # noqa: E402
from ztip.v2.model import (  # noqa: E402
    ContractHistory, ContractVersion, JudgedRepository, NonceRecord, SessionRecord,
)
from ztip.v2.verdict import (  # noqa: E402
    ACCEPTED, INCOMPLETE, PARTIAL, REFUSED, Inputs, evaluate,
)

LINT_OUTPUT = (EXAMPLES / "material" / "lint-output-refusal.txt").read_bytes()


def inputs(data=None, **kwargs):
    kwargs.setdefault("repository", REPO)
    kwargs.setdefault("plane_id", PLANE)
    kwargs.setdefault("contracts", contracts())
    kwargs.setdefault("tree", TREE)
    kwargs.setdefault("now", datetime(2026, 12, 3, 15, 5, 0, tzinfo=timezone.utc))
    if data is None:
        data = (EXAMPLES / "receipt-level-1-pass.intoto.jsonl").read_bytes()
    return Inputs(receipt=data, **kwargs)


@pytest.fixture()
def signatures_verified(monkeypatch):
    """Test doubles for the three signature rules, standing in for the
    signature verifier the next card brings."""
    def holds(rule):
        return lambda **_: rules.RuleResult(rule, rules.OK)
    monkeypatch.setattr(rules, "r2_signatures", holds("R2"))
    monkeypatch.setattr(rules, "r3_key_status", holds("R3"))
    monkeypatch.setattr(rules, "r22_acceptance_signature", holds("R22.signature"))


# -- what the verdict demands ------------------------------------------------------

def test_the_worked_pass_is_refused_without_trust_anchors():
    result = evaluate(inputs())
    assert result.outcome == REFUSED
    assert not result.accepted
    assert result.codes == ("SIGNATURE_INVALID",)
    refusing = {r.rule for r in result.results if r.status == rules.REFUSED}
    assert refusing == {"R2", "R22.signature"}


def test_the_worked_pass_is_accepted_once_signatures_hold(signatures_verified):
    result = evaluate(inputs())
    assert result.outcome == ACCEPTED, [(r.rule, r.status, r.detail) for r in result.results
                                        if r.status != rules.OK]
    assert result.summary().startswith("accepted; enforcement covered ")


@pytest.mark.requirement("AR-3")
def test_the_worked_refusal_is_refused(signatures_verified):
    data = (EXAMPLES / "receipt-level-1-refusal.intoto.jsonl").read_bytes()
    result = evaluate(inputs(data, tree=REFUSAL_TREE, outputs={"lint": LINT_OUTPUT}))
    assert result.outcome == REFUSED
    assert "COMPLETION_FAILED" in result.codes
    # Its own acceptance decides the tree: no second code says so.
    assert "TREE_DECIDED_FAILED" not in result.codes


@pytest.mark.requirement("AR-2")
def test_a_passed_completion_whose_acceptance_failed_is_refused(signatures_verified):
    enrollment, completion, acceptance = statements()
    p = acceptance["predicate"]
    p["verificationResult"] = "FAILED"
    p["verifiedLevels"] = ["FAILED"]
    p[ZTIP + "reasonCodes"] = ["NONCE_REUSED"]
    result = evaluate(inputs(receipt(enrollment, completion, acceptance)))
    assert result.outcome == REFUSED
    assert "NONCE_REUSED" in result.codes


def test_a_failed_acceptance_with_a_newer_pass_for_the_tree_is_still_refused(
        signatures_verified):
    """R23 decides PASSED for the tree, but this receipt's own acceptance failed."""
    enrollment, completion, acceptance = statements()
    newer = copy.deepcopy(acceptance)
    newer["predicate"]["timeVerified"] = "2026-12-03T16:00:00Z"
    p = acceptance["predicate"]
    p.update(verificationResult="FAILED", verifiedLevels=["FAILED"])
    p[ZTIP + "reasonCodes"] = ["NONCE_EXPIRED"]
    result = evaluate(inputs(receipt(enrollment, completion, acceptance),
                             other_acceptances=(newer,)))
    assert result.outcome == REFUSED
    assert "NONCE_EXPIRED" in result.codes


def test_a_newer_failed_acceptance_for_the_tree_refuses_an_older_pass(signatures_verified):
    newer = load("acceptance-level-1-pass.json")
    # Newer than this receipt's and not after the verifier's clock (15:05:00): a FAILED
    # acceptance dated after the clock plus the skew would be TIME_INVALID instead.
    newer["predicate"].update(timeVerified="2026-12-03T15:05:00Z", verificationResult="FAILED",
                              verifiedLevels=["FAILED"])
    newer["predicate"][ZTIP + "reasonCodes"] = ["COMPLETION_FAILED"]
    # Newer in the chain: R23 orders by seq, never by time.
    newer["predicate"][ZTIP + "chain"].update(seq=1, previousDigest={"sha256": "a" * 64})
    result = evaluate(inputs(other_acceptances=(newer,)))
    assert result.outcome == REFUSED
    assert "TREE_DECIDED_FAILED" in result.codes


# -- coverage: every rule, exactly once ----------------------------------------------

def test_every_rule_in_the_table_gives_exactly_one_result():
    result = evaluate(inputs())
    assert sorted(r.rule for r in result.results) == sorted(rules.RULE_IDS)
    assert len(result.results) == len(rules.RULE_IDS)


@pytest.mark.requirement("AR-2")
def test_there_is_no_public_way_to_accept_a_subset_of_results():
    assert not hasattr(rules, "accepted")
    assert not hasattr(verdict, "accepted")


def test_a_shortened_rule_table_never_gives_a_verdict(monkeypatch, signatures_verified):
    monkeypatch.setattr(rules, "RULES", rules.RULES[:1])
    with pytest.raises(RuntimeError):
        evaluate(inputs())


def test_a_doubled_rule_never_gives_a_verdict(monkeypatch):
    monkeypatch.setattr(rules, "RULES", rules.RULES + rules.RULES[:1])
    with pytest.raises(RuntimeError):
        evaluate(inputs())


def test_every_rule_id_has_a_way_to_read_the_input_bundle():
    assert set(verdict._APPLY) == rules.RULE_IDS


def test_the_required_inputs_are_required():
    data = (EXAMPLES / "receipt-level-1-pass.intoto.jsonl").read_bytes()
    with pytest.raises(TypeError):
        Inputs(receipt=data, plane_id=PLANE)  # no repository being judged
    with pytest.raises(TypeError):
        Inputs(receipt=data, repository=REPO)  # no expected plane


# -- not checked is never accepted -------------------------------------------------------

@pytest.mark.requirement("AR-6")
def test_a_rule_not_checked_makes_the_verdict_incomplete(signatures_verified):
    result = evaluate(inputs(tree=None))
    assert result.outcome == INCOMPLETE
    assert result.not_checked == ("R6",)
    assert not result.accepted
    assert result.summary().startswith("not accepted: not checked R6; ")


@pytest.mark.requirement("AR-7")
def test_an_offline_partial_verdict_is_named_partial_never_accepted(signatures_verified):
    result = evaluate(inputs(tree=None), partial=True)
    assert result.outcome == PARTIAL
    assert not result.accepted
    assert result.summary().startswith("partial: not checked R6")
    assert "accepted" not in result.summary()


def test_a_refusal_is_never_softened_to_partial(signatures_verified):
    enrollment, completion, acceptance = statements()
    completion["predicate"]["checks"][0]["result"] = "FAILED"
    result = evaluate(inputs(receipt(enrollment, completion, acceptance), tree=None),
                      partial=True)
    assert result.outcome == REFUSED


def test_without_the_planes_current_version_currency_is_not_checked(signatures_verified):
    enrollment, completion, acceptance = statements()
    del acceptance["predicate"][ZTIP + "currentContract"]
    result = evaluate(inputs(receipt(enrollment, completion, acceptance)), partial=True)
    assert result.outcome == REFUSED  # R0: the extension is required
    assert "STATEMENT_INVALID" in result.codes
    offline = evaluate(inputs(), partial=True)
    assert offline.outcome == ACCEPTED


# -- the findings, end to end --------------------------------------------------------

def test_a_completion_for_one_repository_is_not_accepted_under_anothers_contract(
        signatures_verified):
    enrollment, completion, acceptance = statements()
    enrollment["predicate"]["repositories"] = ["example-org/example-repo", "example-org/other-repo"]
    ledger = JudgedRepository("example-org/other-repo", "https://github.com/example-org/other-repo")
    doc = load("contracts/contract-terms-v7.json")
    doc["repository"] = {"name": "example-org/other-repo", "uri": "https://github.com/example-org/other-repo"}
    history = contracts(doc)
    completion["predicate"]["contract"]["digest"]["sha256"] = history.versions[0].digest
    acceptance["predicate"]["policy"]["digest"]["sha256"] = history.versions[0].digest
    acceptance["predicate"][ZTIP + "currentContract"]["digest"]["sha256"] = \
        history.versions[0].digest
    acceptance["predicate"]["resourceUri"] = ledger.uri
    result = evaluate(inputs(receipt(enrollment, completion, acceptance), repository=ledger,
                             contracts=history))
    assert result.outcome == REFUSED
    assert "REPOSITORY_MISMATCH" in result.codes


def test_an_invented_check_is_refused(signatures_verified):
    enrollment, completion, acceptance = statements()
    completion["predicate"]["checks"].append({
        "id": "made-up", "definition": {"digest": {"sha256": "3" * 64},
                                        "annotations": {"source": "contract"}},
        "result": "PASSED"})
    result = evaluate(inputs(receipt(enrollment, completion, acceptance)))
    assert "CHECK_NOT_IN_CONTRACT" in result.codes


def test_times_are_the_planes_not_the_gates(signatures_verified):
    enrollment, completion, acceptance = statements()
    completion["predicate"].update(startedOn="1999-01-01T00:00:00Z",
                                   finishedOn="1999-01-01T00:00:01Z",
                                   issuedOn="1999-01-01T00:00:02Z")
    result = evaluate(inputs(receipt(enrollment, completion, acceptance)))
    assert "TIME_INVALID" in result.codes


def test_an_enrollment_that_expired_in_2020_is_refused():
    enrollment, completion, acceptance = statements()
    enrollment["predicate"].update(validFrom="2019-01-01T00:00:00Z",
                                   validUntil="2020-01-01T00:00:00Z",
                                   issuedOn="2019-01-01T00:00:00Z")
    result = evaluate(inputs(receipt(enrollment, completion, acceptance)))
    assert "KEY_EXPIRED" in result.codes


def test_a_receipt_from_another_plane_is_refused(signatures_verified):
    result = evaluate(inputs(plane_id=OTHER_PLANE))
    assert result.outcome == REFUSED
    # R7 and R22 refuse at stage 6, so R18's NONCE_UNKNOWN (stage 7) is not reported (AR-12).
    assert {"REPOSITORY_MISMATCH", "ACCEPTANCE_MISMATCH"} <= set(result.codes)
    assert "NONCE_UNKNOWN" not in result.codes


def test_both_plane_ids_absent_is_refused_offline(signatures_verified):
    enrollment, completion, acceptance = statements()
    del enrollment["predicate"]["plane"]
    del acceptance["predicate"]["verifier"]["id"]
    result = evaluate(inputs(receipt(enrollment, completion, acceptance)))
    assert result.outcome == REFUSED


@pytest.mark.requirement("RF-3")
def test_a_duplicate_member_name_in_a_statement_is_refused(signatures_verified):
    enrollment, completion, acceptance = statements()
    text = __import__("json").dumps(completion)
    doubled = text.replace('"result": "PASSED", "reasonCodes"',
                           '"result": "FAILED", "result": "PASSED", "reasonCodes"', 1)
    assert doubled != text
    result = evaluate(inputs(receipt(enrollment, doubled.encode(), acceptance)))
    assert result.outcome == REFUSED
    assert "STATEMENT_INVALID" in result.codes


@pytest.mark.requirement("RF-3")
def test_a_duplicate_member_name_in_an_envelope_is_refused(signatures_verified):
    data = (EXAMPLES / "receipt-level-1-pass.intoto.jsonl").read_bytes()
    first, rest = data.split(b"\n", 1)
    doubled = first.replace(b'{"payloadType":', b'{"payloadType":"text/plain","payloadType":', 1)
    result = evaluate(inputs(doubled + b"\n" + rest))
    assert "ENVELOPE_INVALID" in result.codes


# -- lines are found by predicate type -------------------------------------------------

def test_the_order_of_lines_does_not_matter(signatures_verified):
    enrollment, completion, acceptance = statements()
    data = receipt(enrollment, completion, acceptance,
                   order=("acceptance", "enrollment", "completion"))
    assert evaluate(inputs(data)).outcome == ACCEPTED


def test_an_unknown_extra_line_is_refused(signatures_verified):
    # A receipt holds only the line kinds the documents list (receipt-file.md RF-12).
    enrollment, completion, acceptance = statements()
    other = {"_type": "https://in-toto.io/Statement/v1",
             "subject": [{"digest": {"gitTree": TREE}}],
             "predicateType": "https://example.org/some-other-predicate/v1",
             "predicate": {"anything": True}}
    from _v2_receipts import encode, payload
    data = receipt(enrollment, completion, acceptance, extra=[encode(payload(other))])
    result = evaluate(inputs(data))
    assert result.outcome == REFUSED and tuple(result.codes) == ("ENVELOPE_INVALID",)


def test_two_lines_of_one_kind_are_refused(signatures_verified):
    enrollment, completion, acceptance = statements()
    from _v2_receipts import encode, payload
    data = receipt(enrollment, completion, acceptance, extra=[encode(payload(completion))])
    result = evaluate(inputs(data))
    assert result.outcome == REFUSED
    assert "STATEMENT_INVALID" in result.codes


# -- online: the plane's own records --------------------------------------------------

def test_online_with_the_planes_records(signatures_verified):
    _, completion, _ = statements()
    record = NonceRecord(completion["predicate"]["nonce"], PLANE, "example-org/example-repo", TREE,
                         datetime(2026, 12, 3, 15, 1, 0, tzinfo=timezone.utc),
                         timedelta(minutes=60))
    session = SessionRecord("sess-0193", PLANE, "example-org/example-repo",
                            datetime(2026, 12, 3, 14, 31, 2, tzinfo=timezone.utc))
    history = contracts(numbers=[7])
    result = evaluate(inputs(contracts=history, nonce_record=record, session_record=session))
    assert result.outcome == ACCEPTED
    stale = contracts(numbers=[6])
    assert evaluate(inputs(contracts=ContractHistory(
        stale.versions + (ContractVersion.from_bytes(b'{"x": 1}', number=8),)),
        nonce_record=record, session_record=session)).outcome == REFUSED


def test_evaluate_reads_no_clock(signatures_verified):
    """Run long after the receipt was made: the verdict is the same."""
    later = datetime(2030, 1, 1, tzinfo=timezone.utc)
    assert evaluate(inputs(now=later)).outcome == ACCEPTED
