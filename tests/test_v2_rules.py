"""ZTIP 2.0 acceptance rules R1 to R25, as pure functions over parsed statements.

One passing and at least one failing case per rule. The rules that need a
signature verifier are declared, take their inputs, and refuse until that
verifier exists: an unverified signature never counts as a valid one.

Inputs are explicit: the tree in hand, the contract versions, the enrollment,
the nonce record and the current time are arguments, never ambient state.
"""

import copy
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from ztip.v2 import codes, rules  # noqa: E402
from ztip.v2.model import (  # noqa: E402
    CertificateIdentity,
    ContractHistory,
    ContractTerms,
    ContractVersion,
    NonceRecord,
)
from ztip.v2.rules import NOT_CHECKED, OK, REFUSED, RULES, accepted  # noqa: E402

EXAMPLES = REPO_ROOT / "examples" / "v2"

TREE = "1813be90555ebce12f8c98e4d189f43fb0fdd99d"
CONTRACT_V7 = "c6f9bb35610b3cd7a76930f0f365a7188996fa087ae9ae7c06233a79c89f2211"
CONTRACT_V6 = "6" * 64
ENROLLMENT_DIGEST = "ddfd48ed85f8b2d098eb30f1cc36737de07edd3ceaa23492d4d02956d66da71f"
COMPLETION_DIGEST = "9d5e0f3c4b2a1908f7e6d5c4b3a29180f7e6d5c4b3a29180f7e6d5c4b3a29180"
NOW = datetime(2026, 12, 3, 15, 4, 43, tzinfo=timezone.utc)


def load(name):
    return json.loads((EXAMPLES / name).read_text("utf-8"))


def terms_doc():
    return load("contracts/contract-terms-v7.json")


def history(*versions):
    return ContractHistory(tuple(versions))


def v7(doc=None):
    return ContractVersion("v7", CONTRACT_V7, ContractTerms.from_document(doc or terms_doc()))


@pytest.fixture()
def completion():
    return copy.deepcopy(load("completion-level-1-pass.json"))


@pytest.fixture()
def refusal():
    return copy.deepcopy(load("completion-level-1-refusal.json"))


@pytest.fixture()
def enrollment():
    return copy.deepcopy(load("gate-key-level-1.json"))


@pytest.fixture()
def acceptance():
    return copy.deepcopy(load("acceptance-level-1-pass.json"))


@pytest.fixture()
def contracts():
    return history(v7())


@pytest.fixture()
def nonce_record(completion):
    return NonceRecord(
        nonce=completion["predicate"]["nonce"],
        plane_id=completion["predicate"]["plane"]["id"],
        repository="acme/payments",
        tree=TREE,
        issued_at=datetime(2026, 12, 3, 15, 1, 0, tzinfo=timezone.utc),
        lifetime=timedelta(minutes=60),
        consumed_by=None,
    )


def refused_with(result, code):
    assert result.status == REFUSED, result
    assert code in result.codes, result
    return result


def ok(result):
    assert result.status == OK, result
    assert result.codes == (), result
    return result


# ── R1 envelope shape ───────────────────────────────────────────────────────

def _envelope():
    return {"payloadType": "application/vnd.in-toto+json",
            "payload": "eyJfdHlwZSI6ICJ4In0=",
            "signatures": [{"keyid": "SHA256:ab", "sig": "c2lnbmF0dXJl"}]}


def test_r1_a_dsse_envelope_with_the_in_toto_payload_type_passes():
    ok(rules.r1_envelope(_envelope()))


@pytest.mark.parametrize("mutate", [
    lambda e: e.update(payloadType="application/json"),
    lambda e: e.update(payload="not base64!"),
    lambda e: e.update(payload=7),
    lambda e: e.update(signatures=[]),
    lambda e: e.update(signatures=[{"keyid": "x"}]),
    lambda e: e.update(signatures=[{"sig": ""}]),
    lambda e: e.pop("payload"),
    lambda e: e.clear(),
])
def test_r1_anything_else_is_envelope_invalid(mutate):
    env = _envelope()
    mutate(env)
    refused_with(rules.r1_envelope(env), "ENVELOPE_INVALID")


def test_r1_a_non_object_is_envelope_invalid():
    refused_with(rules.r1_envelope(["payload"]), "ENVELOPE_INVALID")


# ── R2, R3 and the signature half of R22 need the signature verifier ────────

@pytest.mark.parametrize("rule_id", ["R2", "R3", "R22.signature"])
def test_signature_rules_are_declared_and_refuse_until_the_verifier_exists(rule_id):
    rule = next(r for r in RULES if r.id == rule_id)
    assert rule.needs_signature_verifier is True
    result = rule.check()
    assert result.status == REFUSED
    assert result.needs == rules.NEEDS_SIGNATURE_VERIFIER
    assert result.codes and set(result.codes) <= set(rule.codes)
    assert accepted([result]) is False


def test_signature_stubs_refuse_whatever_they_are_given(completion, enrollment):
    refused_with(rules.r2_signatures(envelopes=[_envelope()], trusted_keys={"k": b"x"}),
                 "SIGNATURE_INVALID")
    refused_with(rules.r3_key_status(enrollment=enrollment, completion=completion,
                                     revocations=frozenset()), "KEY_REVOKED")
    refused_with(rules.r22_acceptance_signature(acceptance_envelope=_envelope(),
                                                plane_key=b"k"), "SIGNATURE_INVALID")


def test_only_the_signature_rules_are_marked_as_needing_the_verifier():
    needing = {r.id for r in RULES if r.needs_signature_verifier}
    assert needing == {"R2", "R3", "R22.signature"}


# ── R4 statement and predicate types ────────────────────────────────────────

def test_r4_known_types_pass(completion, enrollment, acceptance):
    ok(rules.r4_predicate_types(completion, enrollment=enrollment, acceptance=acceptance))


@pytest.mark.parametrize("field,value", [
    ("_type", "https://in-toto.io/Statement/v0.1"),
    ("predicateType", "https://zerotrustintelligence.io/ztip/completion/v2"),
    ("predicateType", "https://zerotrustintelligence.io/ztip/gate-key/v1"),
])
def test_r4_unknown_types_are_refused(completion, field, value):
    completion[field] = value
    refused_with(rules.r4_predicate_types(completion), "PREDICATE_UNKNOWN")


def test_r4_an_enrollment_line_with_the_completion_type_is_refused(completion, enrollment):
    enrollment["predicateType"] = completion["predicateType"]
    refused_with(rules.r4_predicate_types(completion, enrollment=enrollment),
                 "PREDICATE_UNKNOWN")


# ── R5 subjects ─────────────────────────────────────────────────────────────

def test_r5_one_sha1_tree_with_object_format_sha1_passes(completion, enrollment, acceptance):
    ok(rules.r5_subjects(completion, enrollment=enrollment, acceptance=acceptance))


def test_r5_a_sha256_tree_with_object_format_sha256_passes(completion):
    completion["subject"] = [{"digest": {"gitTree": "ab" * 32}}]
    completion["predicate"]["objectFormat"] = "sha256"
    ok(rules.r5_subjects(completion))


@pytest.mark.parametrize("subject,fmt", [
    ([{"digest": {"gitTree": "ab" * 32}}], "sha1"),
    ([{"digest": {"gitTree": TREE}}], "sha256"),
    ([{"digest": {"gitTree": TREE}}, {"digest": {"gitTree": TREE}}], "sha1"),
    ([], "sha1"),
    ([{"digest": {"sha256": "ab" * 32}}], "sha1"),
    ([{"digest": {"gitTree": TREE.upper()}}], "sha1"),
    ([{"digest": {"gitTree": TREE, "sha1": TREE}}], "sha1"),
    ([{"digest": {"gitTree": TREE}}], "sha512"),
    ("not a list", "sha1"),
])
def test_r5_a_subject_that_disagrees_with_its_format_is_refused(completion, subject, fmt):
    completion["subject"] = subject
    completion["predicate"]["objectFormat"] = fmt
    refused_with(rules.r5_subjects(completion), "SUBJECT_INVALID")


def test_r5_an_enrollment_whose_subject_is_not_its_key_is_refused(completion, enrollment):
    enrollment["subject"] = [{"digest": {"sha256": "0" * 64}}]
    refused_with(rules.r5_subjects(completion, enrollment=enrollment), "SUBJECT_INVALID")


def test_r5_an_enrollment_whose_key_id_is_not_its_key_is_refused(completion, enrollment):
    enrollment["predicate"]["key"]["keyId"] = "SHA256:" + "0" * 64
    refused_with(rules.r5_subjects(completion, enrollment=enrollment), "SUBJECT_INVALID")


def test_r5_an_acceptance_with_two_subjects_is_refused(completion, acceptance):
    acceptance["subject"] = acceptance["subject"] * 2
    refused_with(rules.r5_subjects(completion, acceptance=acceptance), "SUBJECT_INVALID")


# ── R6 the subject is the tree in hand ──────────────────────────────────────

def test_r6_the_tree_in_hand_matches(completion):
    ok(rules.r6_subject_is_tree(completion, tree=TREE))


def test_r6_another_tree_is_a_mismatch(completion):
    refused_with(rules.r6_subject_is_tree(completion, tree="0" * 40), "SUBJECT_MISMATCH")


def test_r6_case_does_not_launder_a_tree(completion):
    refused_with(rules.r6_subject_is_tree(completion, tree=TREE.upper()), "SUBJECT_MISMATCH")


def test_r6_without_a_tree_in_hand_nothing_is_claimed(completion):
    result = rules.r6_subject_is_tree(completion, tree=None)
    assert result.status == NOT_CHECKED
    assert accepted([result]) is False


# ── R7 the repository comes from the binding ────────────────────────────────

def test_r7_enrolled_repository_and_gate_pass(completion, enrollment):
    ok(rules.r7_repository_binding(completion, enrollment=enrollment,
                                   enrollment_digest=ENROLLMENT_DIGEST))


@pytest.mark.parametrize("label", [
    "repository not enrolled", "binding digest not this enrollment", "gate not enrolled",
    "no enrollment", "level-1 with a certificate binding",
])
def test_r7_a_repository_the_binding_does_not_give_is_refused(completion, enrollment, label):
    kwargs = {"enrollment": enrollment, "enrollment_digest": ENROLLMENT_DIGEST}
    if label == "repository not enrolled":
        completion["predicate"]["repository"]["name"] = "acme/other"
    elif label == "binding digest not this enrollment":
        kwargs["enrollment_digest"] = "0" * 64
    elif label == "gate not enrolled":
        completion["predicate"]["issuer"]["id"] = "zti-gate:another-gate"
    elif label == "no enrollment":
        kwargs = {}
    elif label == "level-1 with a certificate binding":
        completion["predicate"]["repository"]["binding"] = {"type": "oidc-certificate"}
    refused_with(rules.r7_repository_binding(completion, **kwargs), "REPOSITORY_MISMATCH")


def _level2(completion):
    p = completion["predicate"]
    p["assurance"]["level"] = "level-2"
    p["issuer"]["id"] = "https://github.com/acme/payments/.github/workflows/z.yml@refs/heads/main"
    p["repository"]["binding"] = {"type": "oidc-certificate"}
    return completion


def test_r7_level_2_repository_from_the_certificate_passes(completion, contracts):
    cert = CertificateIdentity(repository_uri="https://github.com/acme/payments",
                               repository_id="123456")
    ok(rules.r7_repository_binding(_level2(completion), certificate=cert,
                                   contracts=contracts))


@pytest.mark.parametrize("cert", [
    CertificateIdentity("https://github.com/acme/other", "123456"),
    CertificateIdentity("https://github.com/acme/payments", "999"),
    CertificateIdentity("https://github.com/acme/payments", None),
])
def test_r7_level_2_certificate_for_another_repository_is_refused(completion, contracts, cert):
    refused_with(rules.r7_repository_binding(_level2(completion), certificate=cert,
                                             contracts=contracts), "REPOSITORY_MISMATCH")


def test_r7_level_2_without_certificate_claims_needs_the_verifier(completion, contracts):
    result = rules.r7_repository_binding(_level2(completion), contracts=contracts)
    assert result.status == REFUSED
    assert result.needs == rules.NEEDS_SIGNATURE_VERIFIER


# ── R8 level within the key's ceiling ───────────────────────────────────────

def test_r8_level_1_under_a_level_1_ceiling_passes(completion, enrollment):
    ok(rules.r8_level_ceiling(completion, enrollment=enrollment))


def test_r8_early_warning_under_a_level_1_ceiling_passes(completion, enrollment):
    completion["predicate"]["assurance"]["level"] = "early-warning"
    ok(rules.r8_level_ceiling(completion, enrollment=enrollment))


def test_r8_level_1_signed_by_an_early_warning_key_is_overclaimed(completion, enrollment):
    enrollment["predicate"]["ceiling"] = "early-warning"
    refused_with(rules.r8_level_ceiling(completion, enrollment=enrollment), "LEVEL_OVERCLAIMED")


def test_r8_a_failed_posture_drops_the_ceiling_to_early_warning(completion, enrollment):
    enrollment["predicate"]["posture"]["result"] = "FAILED"
    refused_with(rules.r8_level_ceiling(completion, enrollment=enrollment), "LEVEL_OVERCLAIMED")


def test_r8_a_level_1_ceiling_without_posture_is_early_warning(completion, enrollment):
    del enrollment["predicate"]["posture"]
    refused_with(rules.r8_level_ceiling(completion, enrollment=enrollment), "LEVEL_OVERCLAIMED")


def test_r8_an_enrolled_key_can_never_claim_level_2(completion, enrollment):
    completion["predicate"]["assurance"]["level"] = "level-2"
    refused_with(rules.r8_level_ceiling(completion, enrollment=enrollment), "LEVEL_OVERCLAIMED")


def test_r8_level_2_with_a_certificate_binding_passes(completion):
    ok(rules.r8_level_ceiling(_level2(completion)))


def test_r8_an_unknown_level_is_overclaimed(completion, enrollment):
    completion["predicate"]["assurance"]["level"] = "level-9"
    refused_with(rules.r8_level_ceiling(completion, enrollment=enrollment), "LEVEL_OVERCLAIMED")


# ── R9 level at least what the contract requires ────────────────────────────

def test_r9_level_1_meets_the_default(completion):
    doc = terms_doc()
    doc.pop("requiredLevel", None)
    ok(rules.r9_level_required(completion, contracts=history(v7(doc))))


def test_r9_new_contracts_default_to_level_1(completion):
    doc = terms_doc()
    doc.pop("requiredLevel", None)
    terms = ContractTerms.from_document(doc)
    assert terms.required_level == "level-1"
    completion["predicate"]["assurance"]["level"] = "early-warning"
    refused_with(rules.r9_level_required(completion, contracts=history(v7(doc))),
                 "LEVEL_INSUFFICIENT")


def test_r9_early_warning_merges_only_when_the_contract_says_so(completion):
    doc = terms_doc()
    doc["requiredLevel"] = "early-warning"
    completion["predicate"]["assurance"]["level"] = "early-warning"
    ok(rules.r9_level_required(completion, contracts=history(v7(doc))))


def test_r9_level_1_is_insufficient_when_level_2_is_required(completion):
    doc = terms_doc()
    doc["requiredLevel"] = "level-2"
    refused_with(rules.r9_level_required(completion, contracts=history(v7(doc))),
                 "LEVEL_INSUFFICIENT")


def test_r9_uses_the_current_contract_not_the_one_the_gate_named(completion):
    old = terms_doc()
    old["requiredLevel"] = "early-warning"
    new = terms_doc()
    new["requiredLevel"] = "level-2"
    contracts = history(ContractVersion("v7", CONTRACT_V7, ContractTerms.from_document(old)),
                        ContractVersion("v8", "8" * 64, ContractTerms.from_document(new)))
    refused_with(rules.r9_level_required(completion, contracts=contracts), "LEVEL_INSUFFICIENT")


# ── R10 published contract and known digest ─────────────────────────────────

def test_r10_a_published_digest_passes(completion, contracts):
    ok(rules.r10_contract_published(completion, contracts=contracts))


def test_r10_no_published_contract(completion):
    refused_with(rules.r10_contract_published(completion, contracts=history()),
                 "POLICY_NOT_PUBLISHED")


def test_r10_an_unknown_digest(completion, contracts):
    completion["predicate"]["contract"]["digest"]["sha256"] = "0" * 64
    refused_with(rules.r10_contract_published(completion, contracts=contracts),
                 "CONTRACT_UNKNOWN")


# ── R11 an older contract passes only if the current one does not tighten it ─

def _older_and_current(mutate_current):
    old = terms_doc()
    new = terms_doc()
    mutate_current(new)
    return history(ContractVersion("v6", CONTRACT_V7, ContractTerms.from_document(old)),
                   ContractVersion("v7", CONTRACT_V6, ContractTerms.from_document(new)))


def test_r11_the_current_contract_needs_no_comparison(completion, contracts):
    ok(rules.r11_contract_not_tightened(completion, contracts=contracts))


@pytest.mark.parametrize("label,mutate", [
    ("dropped check", lambda d: d["checks"].pop()),
    ("dropped forbidden path", lambda d: d["forbiddenPaths"].pop()),
    ("added allowed path", lambda d: d["allowedPaths"].append("docs/**")),
    ("unchanged", lambda d: None),
])
def test_r11_loosening_or_no_change_keeps_an_older_receipt(completion, label, mutate):
    ok(rules.r11_contract_not_tightened(completion, contracts=_older_and_current(mutate)))


@pytest.mark.parametrize("label,mutate", [
    ("added check", lambda d: d["checks"].append(
        {"id": "typecheck", "definition": {"sha256": "1" * 64}})),
    ("changed check definition", lambda d: d["checks"][0]["definition"].update(
        sha256="2" * 64)),
    ("added forbidden path", lambda d: d["forbiddenPaths"].append("secrets/**")),
    ("removed allowed path", lambda d: d["allowedPaths"].pop()),
    ("reworded allowed path", lambda d: d["allowedPaths"].__setitem__(0, "src/**/*")),
    ("session rule switched on", lambda d: d.update(requireEnforcement=True)),
    ("unknown key", lambda d: d.update(maxDiffLines=200)),
])
def test_r11_tightening_turns_an_older_receipt_red(completion, label, mutate):
    refused_with(rules.r11_contract_not_tightened(completion,
                                                  contracts=_older_and_current(mutate)),
                 "CONTRACT_TIGHTENED")


# ── R12 offline, without the older text, R11 cannot be decided ──────────────

def test_r12_the_current_contract_is_verifiable(completion, contracts):
    ok(rules.r12_contract_verifiable(completion, contracts=contracts))


def test_r12_an_older_contract_with_its_text_is_verifiable(completion):
    ok(rules.r12_contract_verifiable(completion, contracts=_older_and_current(lambda d: None)))


def test_r12_an_older_contract_without_its_text_fails_closed(completion):
    contracts = history(ContractVersion("v6", CONTRACT_V7, None),
                        ContractVersion("v7", CONTRACT_V6, ContractTerms.from_document(
                            terms_doc())))
    refused_with(rules.r12_contract_verifiable(completion, contracts=contracts),
                 "CONTRACT_UNVERIFIABLE")
    refused_with(rules.r11_contract_not_tightened(completion, contracts=contracts),
                 "CONTRACT_UNVERIFIABLE")


def test_r12_without_the_current_text_fails_closed(completion):
    contracts = history(ContractVersion("v6", CONTRACT_V7, ContractTerms.from_document(
        terms_doc())), ContractVersion("v7", CONTRACT_V6, None))
    refused_with(rules.r12_contract_verifiable(completion, contracts=contracts),
                 "CONTRACT_UNVERIFIABLE")


# ── R13 every required check has exactly one matching result ────────────────

def test_r13_every_required_check_answered_once(completion, contracts):
    ok(rules.r13_results_cover_contract(completion, contracts=contracts))


def test_r13_an_extra_unrequired_result_is_allowed(completion, contracts):
    completion["predicate"]["checks"].append({
        "id": "format", "definition": {"digest": {"sha256": "3" * 64},
                                       "annotations": {"source": "contract"}},
        "result": "PASSED"})
    ok(rules.r13_results_cover_contract(completion, contracts=contracts))


def test_r13_a_required_check_with_no_result(completion, contracts):
    completion["predicate"]["checks"].pop()
    refused_with(rules.r13_results_cover_contract(completion, contracts=contracts),
                 "RESULTS_DO_NOT_COVER_REQUEST")


def test_r13_a_required_check_answered_twice(completion, contracts):
    completion["predicate"]["checks"].append(copy.deepcopy(completion["predicate"]["checks"][0]))
    refused_with(rules.r13_results_cover_contract(completion, contracts=contracts),
                 "RESULTS_DO_NOT_COVER_REQUEST")


def test_r13_only_an_unrelated_check_answered(completion, contracts):
    completion["predicate"]["checks"] = [{
        "id": "unrelated", "definition": {"digest": {"sha256": "3" * 64},
                                          "annotations": {"source": "contract"}},
        "result": "PASSED"}]
    refused_with(rules.r13_results_cover_contract(completion, contracts=contracts),
                 "RESULTS_DO_NOT_COVER_REQUEST")


def test_r13_same_id_different_definition(completion, contracts):
    completion["predicate"]["checks"][0]["definition"]["digest"]["sha256"] = "4" * 64
    refused_with(rules.r13_results_cover_contract(completion, contracts=contracts),
                 "CHECK_DEFINITION_MISMATCH")


def test_r13_without_the_named_contract_text_nothing_is_claimed(completion):
    result = rules.r13_results_cover_contract(
        completion, contracts=history(ContractVersion("v7", CONTRACT_V7, None)))
    assert result.status == NOT_CHECKED


# ── R14 no check definition from the tree under test ────────────────────────

def test_r14_definitions_from_the_contract_pass(completion):
    ok(rules.r14_check_sources(completion))


def test_r14_a_definition_from_the_base_revision_passes(completion):
    ann = completion["predicate"]["checks"][0]["definition"]["annotations"]
    ann["source"] = "base-revision"
    ok(rules.r14_check_sources(completion))


@pytest.mark.parametrize("source", ["tree", "working-copy", None, ""])
def test_r14_a_definition_from_anywhere_else_is_untrusted(completion, source):
    ann = completion["predicate"]["checks"][1]["definition"]["annotations"]
    if source is None:
        del ann["source"]
    else:
        ann["source"] = source
    refused_with(rules.r14_check_sources(completion), "CHECK_SOURCE_UNTRUSTED")


# ── R15 result, checks and reason codes agree ───────────────────────────────

def test_r15_a_consistent_pass(completion):
    ok(rules.r15_result_consistency(completion))


def test_r15_a_consistent_failure(refusal):
    ok(rules.r15_result_consistency(refusal))


def test_r15_a_pass_with_no_checks(completion):
    completion["predicate"]["checks"] = []
    refused_with(rules.r15_result_consistency(completion), "NO_CHECK_RESULTS")


@pytest.mark.parametrize("outcome", ["FAILED", "UNAVAILABLE"])
def test_r15_a_pass_with_a_check_that_did_not_pass(completion, outcome):
    completion["predicate"]["checks"][1]["result"] = outcome
    refused_with(rules.r15_result_consistency(completion), "RESULTS_CONTRADICT_STATUS")


def test_r15_a_pass_with_a_reason_code(completion):
    completion["predicate"]["reasonCodes"] = ["VERIFY_FAILED"]
    refused_with(rules.r15_result_consistency(completion), "REASON_CODES_INCONSISTENT")


def test_r15_a_failure_without_a_reason_code(refusal):
    refusal["predicate"]["reasonCodes"] = []
    refused_with(rules.r15_result_consistency(refusal), "REASON_CODES_INCONSISTENT")


def test_r15_an_unknown_result(completion):
    completion["predicate"]["result"] = "WARNED"
    refused_with(rules.r15_result_consistency(completion), "RESULTS_CONTRADICT_STATUS")


# ── R16 clean copy at level 1 and 2 ─────────────────────────────────────────

def test_r16_level_1_on_a_clean_copy(completion):
    ok(rules.r16_clean_copy(completion))


def test_r16_early_warning_may_run_in_the_working_folder(completion):
    completion["predicate"]["assurance"].update(level="early-warning", cleanCopy=False)
    ok(rules.r16_clean_copy(completion))


@pytest.mark.parametrize("level", ["level-1", "level-2"])
@pytest.mark.parametrize("clean", [False, None, "true", 1])
def test_r16_level_1_and_2_need_clean_copy_true(completion, level, clean):
    completion["predicate"]["assurance"].update(level=level, cleanCopy=clean)
    refused_with(rules.r16_clean_copy(completion), "NOT_CLEAN_COPY")


# ── R17 identifiers in the restricted character set ─────────────────────────

def test_r17_the_example_identifiers_pass(completion, enrollment):
    ok(rules.r17_identifiers(completion, enrollment=enrollment))


@pytest.mark.parametrize("label,path,value", [
    ("repository with a quote", ["repository", "name"], "acme/pay\"ments"),
    ("gate with $(", ["issuer", "id"], "zti-gate:g$(id)"),
    ("gate with a newline", ["issuer", "id"], "zti-gate:gate\n"),
    ("check with a backtick", ["checks", 0, "id"], "unit`id`"),
    ("check with RLO", ["checks", 1, "id"], "li‮nt"),
    ("session with a zero-width space", ["enforcement", "session"], "sess​1"),
    ("level-2 issuer with a space", ["issuer", "id"], "https://example.org/a b"),
])
def test_r17_an_identifier_outside_the_rule_is_refused(completion, label, path, value):
    node = completion["predicate"]
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    refused_with(rules.r17_identifiers(completion), "IDENTIFIER_INVALID")


def test_r17_an_enrolled_repository_outside_the_rule_is_refused(completion, enrollment):
    enrollment["predicate"]["repositories"].append("acme/;rm -rf ~")
    refused_with(rules.r17_identifiers(completion, enrollment=enrollment), "IDENTIFIER_INVALID")


# ── R18 nonce ───────────────────────────────────────────────────────────────

def test_r18_a_fresh_nonce_issued_for_this_repository_and_tree(completion, nonce_record):
    ok(rules.r18_nonce(completion, nonce_record=nonce_record,
                       completion_digest=COMPLETION_DIGEST, now=NOW))


def test_r18_resubmitting_the_same_completion_is_not_reuse(completion, nonce_record):
    record = nonce_record._replace(consumed_by=COMPLETION_DIGEST)
    ok(rules.r18_nonce(completion, nonce_record=record,
                       completion_digest=COMPLETION_DIGEST, now=NOW))


@pytest.mark.parametrize("field,value", [
    ("nonce", "A" * 43), ("plane_id", "urn:uuid:00000000-0000-0000-0000-000000000000"),
    ("repository", "acme/other"), ("tree", "0" * 40),
])
def test_r18_a_nonce_not_issued_for_this_receipt_is_unknown(completion, nonce_record,
                                                            field, value):
    record = nonce_record._replace(**{field: value})
    refused_with(rules.r18_nonce(completion, nonce_record=record,
                                 completion_digest=COMPLETION_DIGEST, now=NOW),
                 "NONCE_UNKNOWN")


def test_r18_no_record_and_no_acceptance_is_unknown(completion):
    refused_with(rules.r18_nonce(completion, completion_digest=COMPLETION_DIGEST, now=NOW),
                 "NONCE_UNKNOWN")


def test_r18_a_nonce_used_by_another_completion_is_reused(completion, nonce_record):
    record = nonce_record._replace(consumed_by="e" * 64)
    refused_with(rules.r18_nonce(completion, nonce_record=record,
                                 completion_digest=COMPLETION_DIGEST, now=NOW),
                 "NONCE_REUSED")


def test_r18_a_nonce_past_its_lifetime_is_expired(completion, nonce_record):
    refused_with(rules.r18_nonce(completion, nonce_record=nonce_record,
                                 completion_digest=COMPLETION_DIGEST,
                                 now=NOW + timedelta(hours=1)), "NONCE_EXPIRED")


def test_r18_the_lifetime_may_be_raised_up_to_a_day(completion, nonce_record):
    record = nonce_record._replace(lifetime=timedelta(hours=24))
    ok(rules.r18_nonce(completion, nonce_record=record, completion_digest=COMPLETION_DIGEST,
                       now=NOW + timedelta(hours=20)))


def test_r18_a_lifetime_beyond_a_day_is_capped(completion, nonce_record):
    record = nonce_record._replace(lifetime=timedelta(days=30))
    refused_with(rules.r18_nonce(completion, nonce_record=record,
                                 completion_digest=COMPLETION_DIGEST,
                                 now=NOW + timedelta(hours=25)), "NONCE_EXPIRED")


def test_r18_offline_the_nonce_must_equal_the_acceptance_nonce(completion, acceptance):
    ok(rules.r18_nonce(completion, acceptance=acceptance))
    acceptance["predicate"]["https://zerotrustintelligence.io/ztip/nonce"] = "B" * 43
    refused_with(rules.r18_nonce(completion, acceptance=acceptance), "NONCE_UNKNOWN")


# ── R19 times ───────────────────────────────────────────────────────────────

def test_r19_ordered_times_in_the_past(completion):
    ok(rules.r19_times(completion, now=NOW))


def test_r19_within_five_minutes_of_skew_is_allowed(completion):
    ok(rules.r19_times(completion, now=NOW - timedelta(minutes=4)))


@pytest.mark.parametrize("label", [
    "started after finished", "finished after issued", "issued beyond skew",
    "not a time", "offset not UTC",
])
def test_r19_disordered_or_future_times(completion, label):
    p = completion["predicate"]
    now = NOW
    if label == "started after finished":
        p["startedOn"] = "2026-12-03T15:05:00Z"
    elif label == "finished after issued":
        p["finishedOn"] = "2026-12-03T15:04:42Z"
    elif label == "issued beyond skew":
        now = NOW - timedelta(minutes=6)
    elif label == "not a time":
        p["issuedOn"] = "soon"
    elif label == "offset not UTC":
        p["issuedOn"] = "2026-12-03T16:04:41+01:00"
    refused_with(rules.r19_times(completion, now=now), "TIME_INVALID")


# ── R20 issuer profile at least the contract minimum ────────────────────────

def test_r20_profile_meets_the_minimum(completion, contracts):
    ok(rules.r20_issuer_profile(completion, contracts=contracts))


def test_r20_profile_below_the_minimum(completion):
    doc = terms_doc()
    doc["minIssuerProfile"] = 2
    refused_with(rules.r20_issuer_profile(completion, contracts=history(v7(doc))),
                 "ISSUER_PROFILE_TOO_OLD")


# ── R21 runtime enforcement evidence ────────────────────────────────────────

def _enforcing():
    doc = terms_doc()
    doc["requireEnforcement"] = True
    return history(v7(doc))


def test_r21_continuous_enforcement_over_the_work_window(completion):
    ok(rules.r21_enforcement(completion, contracts=_enforcing()))


def test_r21_not_required_and_absent_passes(completion, contracts):
    del completion["predicate"]["enforcement"]
    ok(rules.r21_enforcement(completion, contracts=contracts))


def test_r21_required_and_missing(completion):
    del completion["predicate"]["enforcement"]
    refused_with(rules.r21_enforcement(completion, contracts=_enforcing()),
                 "ENFORCEMENT_EVIDENCE_MISSING")


@pytest.mark.parametrize("label", [
    "a gap", "starts after the work", "ends before the work", "issuer says not continuous",
])
def test_r21_evidence_that_does_not_cover_the_window(completion, label):
    p = completion["predicate"]
    if label == "a gap":
        p["enforcement"]["gaps"] = 1
    elif label == "starts after the work":
        p["enforcement"]["coveredFrom"] = "2026-12-03T15:02:12Z"
    elif label == "ends before the work":
        p["enforcement"]["coveredTo"] = "2026-12-03T15:04:39Z"
    elif label == "issuer says not continuous":
        p["result"] = "FAILED"
        p["reasonCodes"] = ["ENFORCEMENT_NOT_CONTINUOUS"]
    refused_with(rules.r21_enforcement(completion, contracts=_enforcing()),
                 "ENFORCEMENT_NOT_CONTINUOUS")


# ── R22 the acceptance line names this completion ───────────────────────────

def test_r22_an_acceptance_that_names_lines_1_and_2(completion, acceptance, contracts):
    ok(rules.r22_acceptance(completion, acceptance, completion_digest=COMPLETION_DIGEST,
                            enrollment_digest=ENROLLMENT_DIGEST, contracts=contracts))


def test_r22_no_acceptance(completion):
    refused_with(rules.r22_acceptance(completion, None, completion_digest=COMPLETION_DIGEST,
                                      enrollment_digest=ENROLLMENT_DIGEST),
                 "ACCEPTANCE_MISSING")


@pytest.mark.parametrize("label", [
    "another subject", "another completion", "enrollment not named", "another policy",
    "another plane", "passed over a failed completion", "level not the claimed one",
    "passed with reason codes", "another nonce", "another repository address",
    "not a summary",
])
def test_r22_an_acceptance_that_does_not_match(completion, acceptance, contracts, label):
    p = acceptance["predicate"]
    if label == "another subject":
        acceptance["subject"] = [{"digest": {"gitTree": "0" * 40}}]
    elif label == "another completion":
        p["inputAttestations"][1]["digest"]["sha256"] = "0" * 64
    elif label == "enrollment not named":
        p["inputAttestations"] = [p["inputAttestations"][1]]
    elif label == "another policy":
        p["policy"]["digest"]["sha256"] = "0" * 64
    elif label == "another plane":
        p["verifier"]["id"] = "urn:uuid:00000000-0000-0000-0000-000000000000"
    elif label == "passed over a failed completion":
        completion["predicate"]["result"] = "FAILED"
        completion["predicate"]["reasonCodes"] = ["VERIFY_FAILED"]
    elif label == "level not the claimed one":
        p["verifiedLevels"] = ["ZTIP_COMPLETION_LEVEL_2"]
    elif label == "passed with reason codes":
        p["https://zerotrustintelligence.io/ztip/reasonCodes"] = ["NONCE_REUSED"]
    elif label == "another nonce":
        p["https://zerotrustintelligence.io/ztip/nonce"] = "B" * 43
    elif label == "another repository address":
        p["resourceUri"] = "https://github.com/acme/other"
    elif label == "not a summary":
        acceptance["predicateType"] = "https://in-toto.io/attestation/svr/v0.1"
    refused_with(rules.r22_acceptance(completion, acceptance,
                                      completion_digest=COMPLETION_DIGEST,
                                      enrollment_digest=ENROLLMENT_DIGEST,
                                      contracts=contracts), "ACCEPTANCE_MISMATCH")


def test_r22_a_failed_summary_of_a_refusal_matches(refusal, acceptance):
    p = acceptance["predicate"]
    acceptance["subject"] = refusal["subject"]
    p["verificationResult"] = "FAILED"
    p["verifiedLevels"] = ["FAILED"]
    p["https://zerotrustintelligence.io/ztip/reasonCodes"] = ["RESULTS_CONTRADICT_STATUS"]
    p["https://zerotrustintelligence.io/ztip/nonce"] = refusal["predicate"]["nonce"]
    ok(rules.r22_acceptance(refusal, acceptance, completion_digest=COMPLETION_DIGEST,
                            enrollment_digest=ENROLLMENT_DIGEST))


# ── R23 several receipts for one tree ───────────────────────────────────────

def _summary(acceptance, when, result):
    a = copy.deepcopy(acceptance)
    a["predicate"]["timeVerified"] = when
    a["predicate"]["verificationResult"] = result
    return a


def test_r23_the_newest_acceptance_decides_and_failures_are_counted(acceptance):
    history_ = [_summary(acceptance, "2026-12-03T14:00:00Z", "FAILED"),
                _summary(acceptance, "2026-12-03T15:04:43Z", "PASSED"),
                _summary(acceptance, "2026-12-03T14:30:00Z", "FAILED")]
    result = ok(rules.r23_receipt_history(history_))
    assert result.facts == {"decided": "PASSED", "failuresBefore": 2, "receipts": 3}
    assert "passed after 2 failures" in result.detail


def test_r23_a_newer_failure_overrides_an_older_pass(acceptance):
    history_ = [_summary(acceptance, "2026-12-03T15:04:43Z", "PASSED"),
                _summary(acceptance, "2026-12-03T16:00:00Z", "FAILED")]
    assert ok(rules.r23_receipt_history(history_)).facts["decided"] == "FAILED"


def test_r23_two_newest_with_different_results_conflict(acceptance):
    history_ = [_summary(acceptance, "2026-12-03T15:04:43Z", "PASSED"),
                _summary(acceptance, "2026-12-03T15:04:43Z", "FAILED")]
    refused_with(rules.r23_receipt_history(history_), "CONFLICTING_RECEIPTS")


def test_r23_an_unreadable_time_conflicts(acceptance):
    history_ = [_summary(acceptance, "later", "PASSED"),
                _summary(acceptance, "2026-12-03T15:04:43Z", "FAILED")]
    refused_with(rules.r23_receipt_history(history_), "CONFLICTING_RECEIPTS")


# ── R24 legacy unsigned receipts ────────────────────────────────────────────

def test_r24_a_signed_receipt_is_not_legacy():
    ok(rules.r24_legacy_receipt(is_legacy=False, newly_shipped=True, now=NOW))


def test_r24_a_stored_legacy_pass_counts_during_the_grace():
    ok(rules.r24_legacy_receipt(is_legacy=True, newly_shipped=False,
                                grace_ends=NOW + timedelta(days=14), now=NOW))


def test_r24_a_stored_legacy_pass_stops_counting_after_the_grace():
    refused_with(rules.r24_legacy_receipt(is_legacy=True, newly_shipped=False,
                                          grace_ends=NOW, now=NOW), "LEGACY_UNSIGNED")


def test_r24_a_newly_shipped_legacy_receipt_is_refused_even_in_the_grace():
    refused_with(rules.r24_legacy_receipt(is_legacy=True, newly_shipped=True,
                                          grace_ends=NOW + timedelta(days=14), now=NOW),
                 "LEGACY_UNSIGNED")


def test_r24_no_grace_means_no_legacy_receipt_counts():
    refused_with(rules.r24_legacy_receipt(is_legacy=True, newly_shipped=False, now=NOW),
                 "LEGACY_UNSIGNED")


# ── R25 supplied check output matches its digest ────────────────────────────

def test_r25_a_matching_output(refusal):
    import hashlib
    output = b"lint: 3 problems\n"
    refusal["predicate"]["checks"][1]["outputDigest"]["sha256"] = \
        hashlib.sha256(output).hexdigest()
    ok(rules.r25_check_outputs(refusal, outputs={"lint": output}))


def test_r25_nothing_supplied_is_nothing_to_compare(refusal):
    ok(rules.r25_check_outputs(refusal, outputs={}))


def test_r25_an_output_that_does_not_match(refusal):
    refused_with(rules.r25_check_outputs(refusal, outputs={"lint": b"all good\n"}),
                 "EVIDENCE_DIGEST_MISMATCH")


def test_r25_an_output_for_a_check_that_kept_none(refusal):
    refused_with(rules.r25_check_outputs(refusal, outputs={"unit-tests": b"ok\n"}),
                 "EVIDENCE_DIGEST_MISMATCH")


def test_r25_an_output_for_a_check_that_was_not_run(refusal):
    refused_with(rules.r25_check_outputs(refusal, outputs={"ghost": b"x"}),
                 "EVIDENCE_DIGEST_MISMATCH")


# ── the worked examples through every rule that has its inputs ──────────────

def _all_pure(completion, enrollment, acceptance, contracts, nonce_record, tree):
    return [
        rules.r4_predicate_types(completion, enrollment=enrollment, acceptance=acceptance),
        rules.r5_subjects(completion, enrollment=enrollment, acceptance=acceptance),
        rules.r6_subject_is_tree(completion, tree=tree),
        rules.r7_repository_binding(completion, enrollment=enrollment,
                                    enrollment_digest=ENROLLMENT_DIGEST),
        rules.r8_level_ceiling(completion, enrollment=enrollment),
        rules.r9_level_required(completion, contracts=contracts),
        rules.r10_contract_published(completion, contracts=contracts),
        rules.r11_contract_not_tightened(completion, contracts=contracts),
        rules.r12_contract_verifiable(completion, contracts=contracts),
        rules.r13_results_cover_contract(completion, contracts=contracts),
        rules.r14_check_sources(completion),
        rules.r15_result_consistency(completion),
        rules.r16_clean_copy(completion),
        rules.r17_identifiers(completion, enrollment=enrollment),
        rules.r18_nonce(completion, nonce_record=nonce_record,
                        completion_digest=COMPLETION_DIGEST, now=NOW),
        rules.r19_times(completion, now=NOW),
        rules.r20_issuer_profile(completion, contracts=contracts),
        rules.r21_enforcement(completion, contracts=contracts),
        rules.r22_acceptance(completion, acceptance, completion_digest=COMPLETION_DIGEST,
                             enrollment_digest=ENROLLMENT_DIGEST, contracts=contracts),
        rules.r25_check_outputs(completion, outputs={}),
    ]


def test_the_worked_pass_holds_under_every_rule_decidable_without_a_signature(
        completion, enrollment, acceptance, contracts, nonce_record):
    results = _all_pure(completion, enrollment, acceptance, contracts, nonce_record, TREE)
    assert [r for r in results if r.status != OK] == []
    assert accepted(results) is True


def test_the_worked_pass_is_still_not_accepted_without_the_signature_rules(
        completion, enrollment, acceptance, contracts, nonce_record):
    results = _all_pure(completion, enrollment, acceptance, contracts, nonce_record, TREE)
    results.append(rules.r2_signatures(envelopes=[], trusted_keys={}))
    assert accepted(results) is False


def test_the_worked_refusal_is_a_consistent_refusal(refusal):
    ok(rules.r15_result_consistency(refusal))
    assert refusal["predicate"]["result"] == "FAILED"


def test_accepted_is_never_true_over_nothing():
    assert accepted([]) is False


def test_rule_functions_do_not_modify_their_inputs(completion, enrollment, acceptance,
                                                   contracts, nonce_record):
    before = [copy.deepcopy(x) for x in (completion, enrollment, acceptance)]
    _all_pure(completion, enrollment, acceptance, contracts, nonce_record, TREE)
    assert [completion, enrollment, acceptance] == before


@pytest.mark.parametrize("junk", [None, 7, "text", [], {"predicate": "x"},
                                  {"predicate": {"checks": "x", "assurance": 3}}])
def test_rules_refuse_malformed_statements_instead_of_raising(junk, contracts, nonce_record):
    results = _all_pure(junk, None, None, contracts, nonce_record, TREE)
    assert all(r.status in (REFUSED, NOT_CHECKED) or r.rule == "R25" for r in results)
    assert accepted(results) is False


# ── reason codes: design, code and documents agree ───────────────────────────

#: Every reason code the signed-receipt design names for the acceptance rules,
#: copied from its rule table. If the design adds or drops one, so must the code.
DESIGN_ACCEPTANCE_CODES = {
    "ENVELOPE_INVALID", "SIGNATURE_INVALID", "KEY_REVOKED", "KEY_EXPIRED",
    "PREDICATE_UNKNOWN", "SUBJECT_INVALID", "SUBJECT_MISMATCH", "REPOSITORY_MISMATCH",
    "LEVEL_OVERCLAIMED", "LEVEL_INSUFFICIENT", "POLICY_NOT_PUBLISHED", "CONTRACT_UNKNOWN",
    "CONTRACT_TIGHTENED", "CONTRACT_UNVERIFIABLE", "RESULTS_DO_NOT_COVER_REQUEST",
    "CHECK_DEFINITION_MISMATCH", "CHECK_SOURCE_UNTRUSTED", "NO_CHECK_RESULTS",
    "RESULTS_CONTRADICT_STATUS", "REASON_CODES_INCONSISTENT", "NOT_CLEAN_COPY",
    "IDENTIFIER_INVALID", "NONCE_UNKNOWN", "NONCE_REUSED", "NONCE_EXPIRED", "TIME_INVALID",
    "ISSUER_PROFILE_TOO_OLD", "ENFORCEMENT_EVIDENCE_MISSING", "ENFORCEMENT_NOT_CONTINUOUS",
    "ACCEPTANCE_MISSING", "ACCEPTANCE_MISMATCH", "CONFLICTING_RECEIPTS", "LEGACY_UNSIGNED",
    "EVIDENCE_DIGEST_MISMATCH",
}

#: The issuer codes the design keeps from today's gate, plus the new one.
DESIGN_ISSUER_CODES = {
    "VERIFY_FAILED", "VERIFY_UNAVAILABLE", "ACTION_FAILED", "COMPLETION_UNVERIFIED",
    "NO_CHECKS_DEFINED", "CONTRACT_UNENFORCEABLE", "ENFORCEMENT_NOT_CONTINUOUS",
}


def _doc_rule_table():
    text = (REPO_ROOT / "docs" / "v2" / "acceptance-rules.md").read_text("utf-8")
    table = {}
    for line in text.splitlines():
        m = re.match(r"^\|\s*(R\d+(?:\.signature)?)\s*\|", line)
        if m:
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            table[m.group(1)] = set(re.findall(r"`([A-Z][A-Z0-9_]+)`", cells[-1]))
    return table


def test_every_design_code_exists_in_code():
    assert DESIGN_ACCEPTANCE_CODES <= codes.ACCEPTANCE_REASON_CODES
    assert DESIGN_ISSUER_CODES <= codes.ISSUER_REASON_CODES


def test_every_code_in_code_is_in_the_design():
    assert codes.ACCEPTANCE_REASON_CODES == DESIGN_ACCEPTANCE_CODES
    assert codes.ISSUER_REASON_CODES == DESIGN_ISSUER_CODES


def test_the_rule_table_in_the_documents_matches_the_code_rule_by_rule():
    table = _doc_rule_table()
    in_code = {rule.id: set(rule.codes) for rule in RULES}
    assert table == in_code


def test_every_code_in_code_is_in_the_documents():
    table = _doc_rule_table()
    documented = set().union(*table.values())
    assert documented == codes.ACCEPTANCE_REASON_CODES
    completion_doc = (REPO_ROOT / "docs" / "v2" / "completion-v1.md").read_text("utf-8")
    for code in codes.ISSUER_REASON_CODES:
        assert f"`{code}`" in completion_doc, code


def test_the_schemas_list_exactly_the_codes_in_code():
    schemas = REPO_ROOT / "schemas" / "v2"
    completion = json.loads((schemas / "completion-v1.schema.json").read_text("utf-8"))
    acceptance = json.loads((schemas / "acceptance-v1.schema.json").read_text("utf-8"))
    assert set(completion["$defs"]["issuerReasonCode"]["enum"]) == codes.ISSUER_REASON_CODES
    assert set(acceptance["$defs"]["acceptanceReasonCode"]["enum"]) == \
        codes.ACCEPTANCE_REASON_CODES


def test_there_is_one_rule_per_number_and_the_signature_half_of_r22():
    ids = [rule.id for rule in RULES]
    assert ids == [f"R{n}" for n in range(1, 23)] + ["R22.signature"] + \
        [f"R{n}" for n in range(23, 26)]


def test_each_rule_only_emits_its_own_codes(completion, enrollment, acceptance, contracts,
                                           nonce_record):
    by_id = {rule.id: set(rule.codes) for rule in RULES}
    for result in _all_pure(completion, enrollment, acceptance, contracts, nonce_record,
                            "0" * 40):
        assert set(result.codes) <= by_id[result.rule], result
