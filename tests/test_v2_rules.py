"""ZTIP 2.0 acceptance rules R0 to R31, as pure functions over parsed statements.

One passing and at least one failing case per rule. The rules that need a
signature verifier are declared, take their inputs, and refuse until that
verifier exists: an unverified signature never counts as a valid one.

Inputs are explicit: the repository being judged, the expected plane, the tree
in hand, the contract versions, the enrollment, the nonce and session records
and the plane's times are arguments, never ambient state.

The verdict over all rules together is tests/test_v2_verdict.py.
"""

import copy
import hashlib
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
    JudgedRepository,
    NonceRecord,
    SessionRecord,
)
from ztip.v2.receipt import parse  # noqa: E402
from ztip.v2.rules import NOT_CHECKED, OK, REFUSED, RULES  # noqa: E402

EXAMPLES = REPO_ROOT / "examples" / "v2"
ZTIP = "https://zerotrustintelligence.io/ztip/"

TREE = "1813be90555ebce12f8c98e4d189f43fb0fdd99d"
PLANE = "urn:uuid:6f1c2a9e-3b7d-4e55-9a01-2c8d5e7f9b14"
OTHER_PLANE = "urn:uuid:00000000-0000-4000-8000-000000000000"
REPO = JudgedRepository("example-org/example-repo", "https://github.com/example-org/example-repo", "100001")
CONTRACT_BYTES = (EXAMPLES / "contracts" / "contract-terms-v7.json").read_bytes()
CONTRACT_V7 = hashlib.sha256(CONTRACT_BYTES).hexdigest()
_RECEIPT = parse((EXAMPLES / "receipt-level-1-pass.intoto.jsonl").read_bytes())
ENROLLMENT_DIGEST = _RECEIPT.digest("enrollment")
COMPLETION_DIGEST = _RECEIPT.digest("completion")
NONCE_ISSUED = datetime(2026, 12, 3, 15, 1, 0, tzinfo=timezone.utc)
TIME_VERIFIED = datetime(2026, 12, 3, 15, 4, 43, tzinfo=timezone.utc)
SESSION_START = datetime(2026, 12, 3, 14, 31, 2, tzinfo=timezone.utc)
NOW = TIME_VERIFIED


def load(name):
    return json.loads((EXAMPLES / name).read_text("utf-8"))


def terms_doc():
    return json.loads(CONTRACT_BYTES)


def render(doc):
    return (json.dumps(doc, indent=2) + "\n").encode()


def version(doc=None, number=None, label="v7"):
    """A contract version built from exact bytes, as a verifier receives it."""
    data = CONTRACT_BYTES if doc is None else render(doc)
    return ContractVersion.from_bytes(data, number=number, version=label)


def history(*versions, current=None):
    return ContractHistory(tuple(versions), current_digest=current)


def v7(doc=None):
    return version(doc, number=7)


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
def refusal_acceptance():
    return copy.deepcopy(load("acceptance-level-1-refusal.json"))


@pytest.fixture()
def contracts():
    return history(v7())


@pytest.fixture()
def nonce_record(completion):
    return NonceRecord(
        nonce=completion["predicate"]["nonce"],
        plane_id=PLANE,
        repository="example-org/example-repo",
        tree=TREE,
        issued_at=NONCE_ISSUED,
        lifetime=timedelta(minutes=60),
        consumed_by=None,
    )


@pytest.fixture()
def session_record():
    return SessionRecord("sess-0193", PLANE, "example-org/example-repo", SESSION_START)


def refused_with(result, code):
    assert result.status == REFUSED, result
    assert code in result.codes, result
    return result


def ok(result):
    assert result.status == OK, result
    assert result.codes == (), result
    return result


def r7(completion, **kwargs):
    kwargs.setdefault("repository", REPO)
    kwargs.setdefault("plane_id", PLANE)
    return rules.r7_repository_binding(completion, **kwargs)


def r22(completion, acceptance, **kwargs):
    kwargs.setdefault("completion_digest", COMPLETION_DIGEST)
    kwargs.setdefault("enrollment_digest", ENROLLMENT_DIGEST)
    kwargs.setdefault("repository", REPO)
    kwargs.setdefault("plane_id", PLANE)
    return rules.r22_acceptance(completion, acceptance, **kwargs)


# -- R0 structure ----------------------------------------------------------------

@pytest.mark.requirement("R0")
def test_r0_the_worked_statements_and_contract_are_valid(completion, enrollment, acceptance,
                                                         contracts):
    ok(rules.r0_statements(completion=completion, enrollment=enrollment,
                           acceptance=acceptance, contracts=contracts))
    ok(rules.r0_statements(receipt=_RECEIPT, contracts=contracts))


@pytest.mark.requirement("R0")
@pytest.mark.parametrize("label,path,value", [
    ("empty nonce", ["nonce"], ""),
    ("boolean evidence digest", ["enforcement", "evidenceDigest"], True),
    ("full-width digits in a time", ["issuedOn"],
     "2026-12-03T15:04:\uff14\uff11Z"),
    ("hostile contract version", ["contract", "version"], "v7$(id)"),
    ("profile written with a fraction", ["issuer", "profile"], 1.0),
    ("a seventh fraction digit", ["finishedOn"], "2026-12-03T15:04:40.1234567Z"),
    ("a leap second", ["finishedOn"], "2016-12-31T23:59:60Z"),
])
def test_r0_refuses_what_the_rules_used_to_take_on_trust(completion, label, path, value):
    node = completion["predicate"]
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    refused_with(rules.r0_statements(completion=completion), "STATEMENT_INVALID")


@pytest.mark.requirement("R0")
def test_r0_without_a_completion_is_refused():
    refused_with(rules.r0_statements(), "STATEMENT_INVALID")


@pytest.mark.requirement("R0")
def test_r0_refuses_a_contract_text_that_is_not_valid_contract_terms(completion):
    doc = terms_doc()
    doc["checks"] = "unit-tests"
    contracts = history(version(doc, number=7))
    refused_with(rules.r0_statements(completion=completion, contracts=contracts),
                 "CONTRACT_INVALID")


# -- R1 envelope shape -------------------------------------------------------------

def _envelope():
    return {"payloadType": "application/vnd.in-toto+json",
            "payload": "eyJfdHlwZSI6ICJ4In0=",
            "signatures": [{"keyid": "SHA256:ab", "sig": "c2lnbmF0dXJl"}]}


@pytest.mark.requirement("R1")
def test_r1_a_dsse_envelope_with_the_in_toto_payload_type_passes():
    ok(rules.r1_envelope(_envelope()))
    ok(rules.r1_receipt(_RECEIPT))


@pytest.mark.parametrize("mutate", [
    lambda e: e.update(payloadType="application/json"),
    lambda e: e.update(payload="not base64!"),
    lambda e: e.update(payload=7),
    lambda e: e.update(signatures=[]),
    lambda e: e.update(signatures=[{"keyid": "x"}]),
    lambda e: e.update(signatures=[{"sig": ""}]),
    lambda e: e.update(signatures=[{"sig": "c2ln", "keyid": ["x"]}]),
    lambda e: e.pop("payload"),
    lambda e: e.clear(),
])
@pytest.mark.requirement("R1")
def test_r1_anything_else_is_envelope_invalid(mutate):
    env = _envelope()
    mutate(env)
    refused_with(rules.r1_envelope(env), "ENVELOPE_INVALID")


@pytest.mark.requirement("R1")
def test_r1_a_non_object_is_envelope_invalid():
    refused_with(rules.r1_envelope(["payload"]), "ENVELOPE_INVALID")


# -- R2, R3 and the signature half of R22 verify signatures ----------------------------
# Their full tests are in tests/test_v2_signatures.py; here: they fail closed.

@pytest.mark.requirement("R2", "R22.signature")
@pytest.mark.parametrize("rule_id", ["R2", "R22.signature"])
def test_signature_rules_refuse_without_trust_anchors(rule_id):
    rule = next(r for r in RULES if r.id == rule_id)
    assert rule.needs_signature_verifier is True
    result = rule.check()
    assert result.status == REFUSED
    assert result.codes == ("SIGNATURE_INVALID",)


def test_signature_rules_refuse_what_no_trusted_key_signed(enrollment):
    refused_with(rules.r2_signatures(receipt=None, anchors=None), "SIGNATURE_INVALID")
    refused_with(rules.r22_acceptance_signature(acceptance_envelope=_envelope(),
                                                anchors=None), "SIGNATURE_INVALID")


@pytest.mark.requirement("R3")
def test_r3_without_a_revocation_list_is_not_checked_never_ok(enrollment):
    result = rules.r3_key_status(enrollment=enrollment, time_verified=TIME_VERIFIED)
    assert result.status == rules.NOT_CHECKED
    assert result.needs == rules.NEEDS_REVOCATION_LIST
    assert result.detail.startswith("revocation not checked")


def test_only_the_signature_rules_are_marked_as_needing_the_verifier():
    needing = {r.id for r in RULES if r.needs_signature_verifier}
    assert needing == {"R2", "R3", "R22.signature"}


@pytest.mark.requirement("R3")
@pytest.mark.parametrize("label,field,value", [
    ("expired in 2020", "validUntil", "2020-01-01T00:00:00Z"),
    ("not yet valid", "validFrom", "2027-01-01T00:00:00Z"),
    ("enrolled after the plane verified", "issuedOn", "2026-12-03T16:00:00Z"),
])
def test_r3_the_key_is_judged_at_the_planes_time_verified(enrollment, label, field, value):
    enrollment["predicate"][field] = value
    result = refused_with(rules.r3_key_status(enrollment=enrollment,
                                              time_verified=TIME_VERIFIED), "KEY_EXPIRED")
    assert result.needs is None


@pytest.mark.requirement("R3")
def test_r3_never_uses_a_time_the_gate_wrote(enrollment, completion):
    """An issuedOn inside the window does not rescue an enrollment that had
    expired when the plane verified the completion."""
    enrollment["predicate"]["validUntil"] = "2026-12-03T15:04:42Z"
    assert completion["predicate"]["issuedOn"] == "2026-12-03T15:04:41Z"
    refused_with(rules.r3_key_status(enrollment=enrollment, time_verified=TIME_VERIFIED),
                 "KEY_EXPIRED")


# -- R4 statement and predicate types -------------------------------------------------

@pytest.mark.requirement("R4")
def test_r4_known_types_pass(completion, enrollment, acceptance):
    ok(rules.r4_predicate_types(completion, enrollment=enrollment, acceptance=acceptance))


@pytest.mark.requirement("R4")
@pytest.mark.parametrize("field,value", [
    ("_type", "https://in-toto.io/Statement/v0.1"),
    ("predicateType", "https://zerotrustintelligence.io/ztip/completion/v2"),
    ("predicateType", "https://zerotrustintelligence.io/ztip/gate-key/v1"),
])
def test_r4_unknown_types_are_refused(completion, field, value):
    completion[field] = value
    refused_with(rules.r4_predicate_types(completion), "PREDICATE_UNKNOWN")


@pytest.mark.requirement("R4")
def test_r4_an_enrollment_line_with_the_completion_type_is_refused(completion, enrollment):
    enrollment["predicateType"] = completion["predicateType"]
    refused_with(rules.r4_predicate_types(completion, enrollment=enrollment),
                 "PREDICATE_UNKNOWN")


# -- R5 subjects ------------------------------------------------------------------------

@pytest.mark.requirement("R5")
def test_r5_one_sha1_tree_with_object_format_sha1_passes(completion, enrollment, acceptance):
    ok(rules.r5_subjects(completion, enrollment=enrollment, acceptance=acceptance))


@pytest.mark.requirement("R5")
def test_r5_a_sha256_tree_with_object_format_sha256_passes(completion):
    completion["subject"] = [{"digest": {"gitTree": "ab" * 32}}]
    completion["predicate"]["objectFormat"] = "sha256"
    ok(rules.r5_subjects(completion))


@pytest.mark.requirement("R5")
def test_r5_extra_digest_algorithms_are_ignored_as_in_toto_says(completion, enrollment):
    completion["subject"][0]["digest"]["sha256"] = "cd" * 32
    enrollment["subject"][0]["digest"]["sha512"] = "ef" * 64
    ok(rules.r5_subjects(completion, enrollment=enrollment))


@pytest.mark.parametrize("subject,fmt", [
    ([{"digest": {"gitTree": "ab" * 32}}], "sha1"),
    ([{"digest": {"gitTree": TREE}}], "sha256"),
    ([{"digest": {"gitTree": TREE}}, {"digest": {"gitTree": TREE}}], "sha1"),
    ([], "sha1"),
    ([{"digest": {"sha256": "ab" * 32}}], "sha1"),
    ([{"digest": {"gitTree": TREE.upper()}}], "sha1"),
    ([{"digest": {"gitTree": TREE}}], "sha512"),
    ([{"digest": {"gitTree": TREE}}], ["sha1"]),
    ("not a list", "sha1"),
])
@pytest.mark.requirement("R5")
def test_r5_a_subject_that_disagrees_with_its_format_is_refused(completion, subject, fmt):
    completion["subject"] = subject
    completion["predicate"]["objectFormat"] = fmt
    refused_with(rules.r5_subjects(completion), "SUBJECT_INVALID")


@pytest.mark.requirement("R5")
def test_r5_an_enrollment_whose_subject_is_not_its_key_is_refused(completion, enrollment):
    enrollment["subject"] = [{"digest": {"sha256": "0" * 64}}]
    refused_with(rules.r5_subjects(completion, enrollment=enrollment), "SUBJECT_INVALID")


@pytest.mark.requirement("R5")
def test_r5_an_enrollment_whose_key_id_is_not_its_key_is_refused(completion, enrollment):
    enrollment["predicate"]["key"]["keyId"] = "ed25519:SHA256:" + "0" * 64
    refused_with(rules.r5_subjects(completion, enrollment=enrollment), "SUBJECT_INVALID")


@pytest.mark.requirement("R5")
def test_r5_an_acceptance_with_two_subjects_is_refused(completion, acceptance):
    acceptance["subject"] = acceptance["subject"] * 2
    refused_with(rules.r5_subjects(completion, acceptance=acceptance), "SUBJECT_INVALID")


# -- R6 the subject is the tree in hand ---------------------------------------------

@pytest.mark.requirement("R6")
def test_r6_the_tree_in_hand_matches(completion):
    ok(rules.r6_subject_is_tree(completion, tree=TREE))


@pytest.mark.requirement("R6")
def test_r6_another_tree_is_a_mismatch(completion):
    refused_with(rules.r6_subject_is_tree(completion, tree="0" * 40), "SUBJECT_MISMATCH")


@pytest.mark.requirement("R6")
def test_r6_case_does_not_launder_a_tree(completion):
    refused_with(rules.r6_subject_is_tree(completion, tree=TREE.upper()), "SUBJECT_MISMATCH")


@pytest.mark.requirement("R6")
def test_r6_without_a_tree_in_hand_nothing_is_claimed(completion):
    assert rules.r6_subject_is_tree(completion, tree=None).status == NOT_CHECKED


# -- R7 the repository is the judged one, from the binding ------------------------------

@pytest.mark.requirement("R7")
def test_r7_enrolled_repository_and_gate_pass(completion, enrollment, contracts):
    ok(r7(completion, enrollment=enrollment, enrollment_digest=ENROLLMENT_DIGEST,
          contracts=contracts))


@pytest.mark.requirement("R7")
@pytest.mark.parametrize("label", [
    "repository not enrolled", "binding digest not this enrollment", "gate not enrolled",
    "no enrollment", "level-1 with a certificate binding", "enrollment from another plane",
    "enrollment plane missing", "no expected plane given", "no judged repository",
])
def test_r7_a_repository_the_binding_does_not_give_is_refused(completion, enrollment, label):
    kwargs = {"enrollment": enrollment, "enrollment_digest": ENROLLMENT_DIGEST}
    if label == "repository not enrolled":
        enrollment["predicate"]["repositories"] = ["example-org/other"]
    elif label == "binding digest not this enrollment":
        kwargs["enrollment_digest"] = "0" * 64
    elif label == "gate not enrolled":
        completion["predicate"]["issuer"]["id"] = "zti-gate:another-gate"
    elif label == "no enrollment":
        kwargs = {}
    elif label == "level-1 with a certificate binding":
        completion["predicate"]["repository"]["binding"] = {"type": "oidc-certificate"}
    elif label == "enrollment from another plane":
        enrollment["predicate"]["plane"]["id"] = OTHER_PLANE
    elif label == "enrollment plane missing":
        del enrollment["predicate"]["plane"]
    elif label == "no expected plane given":
        kwargs["plane_id"] = None
    elif label == "no judged repository":
        kwargs["repository"] = None
    refused_with(r7(completion, **kwargs), "REPOSITORY_MISMATCH")


@pytest.mark.requirement("R7")
def test_r7_a_gate_enrolled_for_two_repositories_cannot_borrow_the_other_contract(
        completion, enrollment):
    """The gate is enrolled for both; its completion names one; the verifier is
    judging the other, under the other's contract: refused."""
    enrollment["predicate"]["repositories"] = ["example-org/example-repo", "example-org/other-repo"]
    ledger = JudgedRepository("example-org/other-repo", "https://github.com/example-org/other-repo")
    doc = terms_doc()
    doc["repository"] = {"name": "example-org/other-repo", "uri": "https://github.com/example-org/other-repo"}
    result = r7(completion, repository=ledger, enrollment=enrollment,
                enrollment_digest=ENROLLMENT_DIGEST, contracts=history(version(doc)))
    refused_with(result, "REPOSITORY_MISMATCH")
    assert "another repository" in result.detail


@pytest.mark.requirement("R7")
def test_r7_a_contract_for_another_repository_is_refused(completion, enrollment):
    doc = terms_doc()
    doc["repository"]["uri"] = "https://github.com/example-org/other"
    refused_with(r7(completion, enrollment=enrollment, enrollment_digest=ENROLLMENT_DIGEST,
                    contracts=history(version(doc))), "REPOSITORY_MISMATCH")


WORKFLOW = "https://github.com/example-org/example-repo/.github/workflows/z.yml@refs/heads/main"


def _level2(completion):
    p = completion["predicate"]
    p["assurance"]["level"] = "level-2"
    p["issuer"]["id"] = WORKFLOW
    p["repository"]["binding"] = {"type": "oidc-certificate"}
    return completion


def _with_owner():
    doc = terms_doc()
    doc["repository"]["ownerId"] = "200002"
    return history(version(doc))


@pytest.mark.requirement("R7")
def test_r7_level_2_repository_from_the_certificate_passes(completion):
    cert = CertificateIdentity("https://github.com/example-org/example-repo", "100001", WORKFLOW,
                               repository_owner_id="200002")
    ok(r7(_level2(completion), certificate=cert, contracts=_with_owner()))


@pytest.mark.requirement("R7")
def test_r7_level_2_needs_the_owner_id_in_the_contract(completion, contracts):
    cert = CertificateIdentity("https://github.com/example-org/example-repo", "100001", WORKFLOW,
                               repository_owner_id="200002")
    refused_with(r7(_level2(completion), certificate=cert, contracts=contracts),
                 "REPOSITORY_MISMATCH")


@pytest.mark.requirement("R7")
@pytest.mark.parametrize("cert", [
    CertificateIdentity("https://github.com/example-org/other", "100001", WORKFLOW),
    CertificateIdentity("https://github.com/example-org/example-repo", "999", WORKFLOW),
    CertificateIdentity("https://github.com/example-org/example-repo", None, WORKFLOW),
    CertificateIdentity("https://github.com/example-org/example-repo", "100001",
                        "https://github.com/example-org/example-repo/.github/workflows/y.yml@refs/heads/x"),
    CertificateIdentity("https://github.com/example-org/example-repo", "100001", None),
])
def test_r7_level_2_certificate_for_another_repository_or_signer_is_refused(
        completion, contracts, cert):
    refused_with(r7(_level2(completion), certificate=cert, contracts=contracts),
                 "REPOSITORY_MISMATCH")


@pytest.mark.requirement("R7")
def test_r7_level_2_issuer_id_is_bound_to_the_certificate_identity(completion, contracts):
    cert = CertificateIdentity("https://github.com/example-org/example-repo", "100001", WORKFLOW)
    _level2(completion)["predicate"]["issuer"]["id"] = "https://example.org/someone-else"
    refused_with(r7(completion, certificate=cert, contracts=contracts), "REPOSITORY_MISMATCH")


@pytest.mark.requirement("R7")
def test_r7_level_2_without_certificate_claims_needs_the_verifier(completion):
    result = r7(_level2(completion), contracts=_with_owner())
    assert result.status == REFUSED
    assert result.needs == rules.NEEDS_SIGNATURE_VERIFIER


# -- R8 level within the key's ceiling ------------------------------------------------

@pytest.mark.requirement("R8")
def test_r8_level_1_under_a_level_1_ceiling_passes(completion, enrollment):
    ok(rules.r8_level_ceiling(completion, enrollment=enrollment))


@pytest.mark.requirement("R8")
def test_r8_early_warning_under_a_level_1_ceiling_passes(completion, enrollment):
    completion["predicate"]["assurance"]["level"] = "early-warning"
    ok(rules.r8_level_ceiling(completion, enrollment=enrollment))


@pytest.mark.requirement("R8")
def test_r8_level_1_signed_by_an_early_warning_key_is_overclaimed(completion, enrollment):
    enrollment["predicate"]["ceiling"] = "early-warning"
    refused_with(rules.r8_level_ceiling(completion, enrollment=enrollment), "LEVEL_OVERCLAIMED")


@pytest.mark.requirement("R8")
def test_r8_a_failed_posture_drops_the_ceiling_to_early_warning(completion, enrollment):
    enrollment["predicate"]["posture"]["result"] = "FAILED"
    refused_with(rules.r8_level_ceiling(completion, enrollment=enrollment), "LEVEL_OVERCLAIMED")


@pytest.mark.requirement("R8")
def test_r8_a_level_1_ceiling_without_posture_is_early_warning(completion, enrollment):
    del enrollment["predicate"]["posture"]
    refused_with(rules.r8_level_ceiling(completion, enrollment=enrollment), "LEVEL_OVERCLAIMED")


@pytest.mark.requirement("R8")
def test_r8_an_enrolled_key_can_never_claim_level_2(completion, enrollment):
    completion["predicate"]["assurance"]["level"] = "level-2"
    refused_with(rules.r8_level_ceiling(completion, enrollment=enrollment), "LEVEL_OVERCLAIMED")


@pytest.mark.requirement("R8")
def test_r8_level_2_with_a_certificate_binding_passes(completion):
    ok(rules.r8_level_ceiling(_level2(completion)))


@pytest.mark.requirement("R8")
@pytest.mark.parametrize("level", ["level-9", ["level-1"], {"x": 1}])
def test_r8_an_unknown_level_is_overclaimed(completion, enrollment, level):
    completion["predicate"]["assurance"]["level"] = level
    refused_with(rules.r8_level_ceiling(completion, enrollment=enrollment), "LEVEL_OVERCLAIMED")


# -- R9 level at least what the current contract requires ------------------------------

@pytest.mark.requirement("R9")
def test_r9_level_1_meets_the_default(completion):
    doc = terms_doc()
    doc.pop("requiredLevel", None)
    ok(rules.r9_level_required(completion, contracts=history(v7(doc))))


@pytest.mark.requirement("R9")
def test_r9_new_contracts_default_to_level_1(completion):
    doc = terms_doc()
    doc.pop("requiredLevel", None)
    assert ContractTerms.from_document(doc).required_level == "level-1"
    completion["predicate"]["assurance"]["level"] = "early-warning"
    refused_with(rules.r9_level_required(completion, contracts=history(v7(doc))),
                 "LEVEL_INSUFFICIENT")


@pytest.mark.requirement("R9")
def test_r9_early_warning_merges_only_when_the_contract_says_so(completion):
    doc = terms_doc()
    doc["requiredLevel"] = "early-warning"
    completion["predicate"]["assurance"]["level"] = "early-warning"
    ok(rules.r9_level_required(completion, contracts=history(v7(doc))))


@pytest.mark.requirement("R9")
def test_r9_level_1_is_insufficient_when_level_2_is_required(completion):
    doc = terms_doc()
    doc["requiredLevel"] = "level-2"
    refused_with(rules.r9_level_required(completion, contracts=history(v7(doc))),
                 "LEVEL_INSUFFICIENT")


@pytest.mark.requirement("R9")
def test_r9_uses_the_current_contract_not_the_one_the_gate_named(completion):
    old = terms_doc()
    old["requiredLevel"] = "early-warning"
    new = terms_doc()
    new["requiredLevel"] = "level-2"
    contracts = history(version(None, number=7), version(new, number=8, label="v8"))
    refused_with(rules.r9_level_required(completion, contracts=contracts), "LEVEL_INSUFFICIENT")


@pytest.mark.requirement("R9")
def test_r9_without_the_planes_word_on_which_version_is_current_is_not_checked(completion):
    """Offline, the holder supplying files proves nothing about which is current."""
    assert rules.r9_level_required(completion, contracts=history(version())).status == \
        NOT_CHECKED


# -- R10 published contract and known digest ------------------------------------------

@pytest.mark.requirement("R10")
def test_r10_a_published_digest_passes(completion, contracts):
    ok(rules.r10_contract_published(completion, contracts=contracts))


@pytest.mark.requirement("R10")
def test_r10_no_published_contract(completion):
    refused_with(rules.r10_contract_published(completion, contracts=history()),
                 "POLICY_NOT_PUBLISHED")


@pytest.mark.requirement("R10")
@pytest.mark.parametrize("digest", ["0" * 64, ["x"], None])
def test_r10_an_unknown_digest(completion, contracts, digest):
    completion["predicate"]["contract"]["digest"]["sha256"] = digest
    refused_with(rules.r10_contract_published(completion, contracts=contracts),
                 "CONTRACT_UNKNOWN")


# -- R11 and R12: the named version against the current one ----------------------------

def _older_and_current(mutate_current):
    new = terms_doc()
    mutate_current(new)
    return history(version(None, number=6, label="v6"),
                   version(new, number=7, label="v7"))


@pytest.mark.requirement("R11")
def test_r11_the_current_contract_needs_no_comparison(completion, contracts):
    ok(rules.r11_contract_not_tightened(completion, contracts=contracts))


@pytest.mark.requirement("R11")
@pytest.mark.parametrize("label,mutate", [
    ("dropped check", lambda d: d["checks"].pop()),
    ("dropped forbidden path", lambda d: d["forbiddenPaths"].pop()),
    ("added allowed path", lambda d: d["allowedPaths"].append("docs/**")),
    ("session rule switched off", lambda d: d.update(requireEnforcement=False)),
    ("reformatted only", lambda d: d.update(nonceLifetimeMinutes=60)),
])
def test_r11_loosening_or_no_change_keeps_an_older_receipt(completion, label, mutate):
    contracts = _older_and_current(mutate)
    if label == "reformatted only":
        contracts = history(version(None, number=6),
                            ContractVersion.from_bytes(CONTRACT_BYTES + b"\n", number=7))
    ok(rules.r11_contract_not_tightened(completion, contracts=contracts))


@pytest.mark.parametrize("label,mutate", [
    ("added check", lambda d: d["checks"].append(
        {"id": "typecheck", "definition": {"sha256": "1" * 64}})),
    ("changed check definition", lambda d: d["checks"][0]["definition"].update(
        sha256="2" * 64)),
    ("added forbidden path", lambda d: d["forbiddenPaths"].append("secrets/**")),
    ("removed allowed path", lambda d: d["allowedPaths"].pop()),
    ("reworded allowed path", lambda d: d["allowedPaths"].__setitem__(0, "src/**/*")),
    ("repository id changed", lambda d: d["repository"].update(id="999")),
])
@pytest.mark.requirement("R11")
def test_r11_tightening_turns_an_older_receipt_red(completion, label, mutate):
    refused_with(rules.r11_contract_not_tightened(completion,
                                                  contracts=_older_and_current(mutate)),
                 "CONTRACT_TIGHTENED")


@pytest.mark.parametrize("label,mutate", [
    ("unknown key", lambda d: d.update(maxDiffLines=200)),
    ("look-alike key", lambda d: d.update(forbiddenPath=["docs/**"])),
    ("unknown key inside a check", lambda d: d["checks"][0].update(timeoutSeconds=5)),
    ("unknown key inside a definition", lambda d: d["checks"][0]["definition"].update(
        sha512="3" * 128)),
    ("unknown key inside the repository", lambda d: d["repository"].update(
        branch="main")),
])
@pytest.mark.requirement("R0")
def test_r0_refuses_a_contract_member_the_schema_does_not_list(completion, label, mutate):
    """Present but unknown is refused, never read as absent (contract-terms-v1.md)."""
    doc = terms_doc()
    mutate(doc)
    result = rules.r0_statements(completion=completion, contracts=history(version(doc)))
    assert result.status == REFUSED and result.codes == ("CONTRACT_INVALID",), result


@pytest.mark.requirement("R11")
def test_r11_session_rule_switched_on_is_tightening(completion):
    old = terms_doc()
    old["requireEnforcement"] = False
    contracts = history(version(old, number=6), version(None, number=7))
    completion["predicate"]["contract"]["digest"]["sha256"] = contracts.versions[0].digest
    refused_with(rules.r11_contract_not_tightened(completion, contracts=contracts),
                 "CONTRACT_TIGHTENED")


@pytest.mark.requirement("R11")
def test_r11_and_r12_are_not_checked_when_only_the_named_version_is_supplied(completion):
    contracts = history(version(None))
    assert rules.r11_contract_not_tightened(completion, contracts=contracts).status == \
        NOT_CHECKED
    assert rules.r12_contract_verifiable(completion, contracts=contracts).status == \
        NOT_CHECKED


@pytest.mark.requirement("AR-10", "R11")
def test_r11_the_order_the_caller_lists_versions_in_does_not_decide(completion):
    """A tightened current version listed first is still the current one."""
    tight = terms_doc()
    tight["forbiddenPaths"].append("secrets/**")
    contracts = history(version(tight, number=8, label="v8"), version(None, number=7))
    refused_with(rules.r11_contract_not_tightened(completion, contracts=contracts),
                 "CONTRACT_TIGHTENED")
    offline = history(version(tight, label="v8"), version(None),
                      current=version(tight).digest)
    refused_with(rules.r11_contract_not_tightened(completion, contracts=offline),
                 "CONTRACT_TIGHTENED")


@pytest.mark.requirement("R11")
def test_r11_repeated_sequence_numbers_leave_the_current_version_unknown(completion):
    contracts = history(version(None, number=7), version(terms_doc() | {"x": 1}, number=7))
    assert rules.r11_contract_not_tightened(completion, contracts=contracts).status == \
        NOT_CHECKED


@pytest.mark.requirement("R12")
def test_r12_the_current_contract_is_verifiable(completion, contracts):
    ok(rules.r12_contract_verifiable(completion, contracts=contracts))


@pytest.mark.requirement("R12")
def test_r12_an_older_contract_with_its_text_is_verifiable(completion):
    ok(rules.r12_contract_verifiable(completion, contracts=_older_and_current(lambda d: None)))


@pytest.mark.requirement("R12")
def test_r12_an_older_contract_without_its_text_fails_closed(completion):
    contracts = history(ContractVersion._without_text(CONTRACT_V7, number=6, version="v6"),
                        version(terms_doc() | {"x": 1}, number=7))
    refused_with(rules.r12_contract_verifiable(completion, contracts=contracts),
                 "CONTRACT_UNVERIFIABLE")
    refused_with(rules.r11_contract_not_tightened(completion, contracts=contracts),
                 "CONTRACT_UNVERIFIABLE")


@pytest.mark.requirement("R12")
def test_r12_without_the_current_text_fails_closed(completion):
    contracts = history(version(None, number=6), ContractVersion._without_text(
        "7" * 64, number=7, version="v7"))
    refused_with(rules.r12_contract_verifiable(completion, contracts=contracts),
                 "CONTRACT_UNVERIFIABLE")


# -- R13 the results answer exactly the named contract's checks -----------------------

def _extra_check(check_id="format"):
    return {"id": check_id, "definition": {"digest": {"sha256": "3" * 64},
                                           "annotations": {"source": "contract"}},
            "result": "PASSED"}


@pytest.mark.requirement("R13")
def test_r13_every_required_check_answered_once(completion, contracts):
    ok(rules.r13_results_cover_contract(completion, contracts=contracts))


@pytest.mark.requirement("R13")
def test_r13_an_undeclared_extra_result_is_refused(completion, contracts):
    completion["predicate"]["checks"].append(_extra_check())
    refused_with(rules.r13_results_cover_contract(completion, contracts=contracts),
                 "CHECK_NOT_IN_CONTRACT")


@pytest.mark.requirement("R13")
def test_r13_a_pass_under_a_contract_with_no_checks_is_refused(completion):
    doc = terms_doc()
    doc["checks"] = []
    completion["predicate"]["checks"] = [_extra_check("made-up")]
    contracts = history(version(doc))
    completion["predicate"]["contract"]["digest"]["sha256"] = contracts.versions[0].digest
    result = rules.r13_results_cover_contract(completion, contracts=contracts)
    refused_with(result, "NO_CHECK_RESULTS")
    refused_with(result, "CHECK_NOT_IN_CONTRACT")


@pytest.mark.requirement("R13")
def test_r13_a_required_check_with_no_result(completion, contracts):
    completion["predicate"]["checks"].pop()
    refused_with(rules.r13_results_cover_contract(completion, contracts=contracts),
                 "RESULTS_DO_NOT_COVER_REQUEST")


@pytest.mark.requirement("R13")
def test_r13_a_required_check_answered_twice(completion, contracts):
    completion["predicate"]["checks"].append(copy.deepcopy(completion["predicate"]["checks"][0]))
    refused_with(rules.r13_results_cover_contract(completion, contracts=contracts),
                 "RESULTS_DO_NOT_COVER_REQUEST")


@pytest.mark.requirement("R13")
def test_r13_only_an_unrelated_check_answered(completion, contracts):
    completion["predicate"]["checks"] = [_extra_check("unrelated")]
    result = rules.r13_results_cover_contract(completion, contracts=contracts)
    refused_with(result, "RESULTS_DO_NOT_COVER_REQUEST")
    refused_with(result, "CHECK_NOT_IN_CONTRACT")


@pytest.mark.requirement("R13")
def test_r13_same_id_different_definition(completion, contracts):
    completion["predicate"]["checks"][0]["definition"]["digest"]["sha256"] = "4" * 64
    refused_with(rules.r13_results_cover_contract(completion, contracts=contracts),
                 "CHECK_DEFINITION_MISMATCH")


@pytest.mark.requirement("R13")
def test_r13_without_the_named_contract_text_nothing_is_claimed(completion):
    result = rules.r13_results_cover_contract(
        completion, contracts=history(ContractVersion._without_text(CONTRACT_V7, version="v7")))
    assert result.status == NOT_CHECKED


# -- R14 no check definition from the tree under test ------------------------------------

@pytest.mark.requirement("R14")
def test_r14_definitions_from_the_contract_pass(completion):
    ok(rules.r14_check_sources(completion))


@pytest.mark.requirement("R14")
def test_r14_a_definition_from_the_base_revision_passes(completion):
    ann = completion["predicate"]["checks"][0]["definition"]["annotations"]
    ann["source"] = "base-revision"
    ok(rules.r14_check_sources(completion))


@pytest.mark.requirement("R14")
@pytest.mark.parametrize("source", ["tree", "working-copy", None, ""])
def test_r14_a_definition_from_anywhere_else_is_untrusted(completion, source):
    ann = completion["predicate"]["checks"][1]["definition"]["annotations"]
    if source is None:
        del ann["source"]
    else:
        ann["source"] = source
    refused_with(rules.r14_check_sources(completion), "CHECK_SOURCE_UNTRUSTED")


# -- R15 result, checks and reason codes agree -------------------------------------------

@pytest.mark.requirement("R15")
def test_r15_a_consistent_pass(completion):
    ok(rules.r15_result_consistency(completion))


@pytest.mark.requirement("R15")
def test_r15_a_consistent_failure(refusal):
    ok(rules.r15_result_consistency(refusal))


@pytest.mark.requirement("R15")
def test_r15_a_pass_with_no_checks(completion):
    completion["predicate"]["checks"] = []
    refused_with(rules.r15_result_consistency(completion), "NO_CHECK_RESULTS")


@pytest.mark.requirement("R15")
@pytest.mark.parametrize("outcome", ["FAILED", "UNAVAILABLE"])
def test_r15_a_pass_with_a_check_that_did_not_pass(completion, outcome):
    completion["predicate"]["checks"][1]["result"] = outcome
    refused_with(rules.r15_result_consistency(completion), "RESULTS_CONTRADICT_STATUS")


@pytest.mark.requirement("R15")
def test_r15_a_pass_with_a_reason_code(completion):
    completion["predicate"]["reasonCodes"] = ["VERIFY_FAILED"]
    refused_with(rules.r15_result_consistency(completion), "REASON_CODES_INCONSISTENT")


@pytest.mark.requirement("R15")
def test_r15_a_failure_without_a_reason_code(refusal):
    refusal["predicate"]["reasonCodes"] = []
    refused_with(rules.r15_result_consistency(refusal), "REASON_CODES_INCONSISTENT")


@pytest.mark.requirement("R15")
def test_r15_an_unknown_result(completion):
    completion["predicate"]["result"] = "WARNED"
    refused_with(rules.r15_result_consistency(completion), "RESULTS_CONTRADICT_STATUS")


# -- R16 clean copy at level 1 and 2 -----------------------------------------------------

@pytest.mark.requirement("R16")
def test_r16_level_1_on_a_clean_copy(completion):
    ok(rules.r16_clean_copy(completion))


@pytest.mark.requirement("R16")
def test_r16_early_warning_may_run_in_the_working_folder(completion):
    completion["predicate"]["assurance"].update(level="early-warning", cleanCopy=False)
    ok(rules.r16_clean_copy(completion))


@pytest.mark.requirement("R16")
@pytest.mark.parametrize("level", ["level-1", "level-2"])
@pytest.mark.parametrize("clean", [False, None, "true", 1])
def test_r16_level_1_and_2_need_clean_copy_true(completion, level, clean):
    completion["predicate"]["assurance"].update(level=level, cleanCopy=clean)
    refused_with(rules.r16_clean_copy(completion), "NOT_CLEAN_COPY")


@pytest.mark.requirement("R15")
def test_r15_reason_codes_must_be_issuer_codes(refusal):
    refusal["predicate"]["reasonCodes"] = ["NONCE_REUSED"]
    refused_with(rules.r15_result_consistency(refusal), "REASON_CODES_INCONSISTENT")
    refusal["predicate"]["reasonCodes"] = [["VERIFY_FAILED"]]
    refused_with(rules.r15_result_consistency(refusal), "REASON_CODES_INCONSISTENT")


# -- R17 identifiers in the restricted character set ------------------------------------

@pytest.mark.requirement("R17")
def test_r17_the_example_identifiers_pass(completion, enrollment, acceptance, contracts):
    ok(rules.r17_identifiers(completion, enrollment=enrollment, acceptance=acceptance,
                             contracts=contracts))


@pytest.mark.parametrize("label,path,value", [
    ("repository with a quote", ["repository", "name"], "example-org/pay\"ments"),
    ("gate with $(", ["issuer", "id"], "zti-gate:g$(id)"),
    ("gate with a newline", ["issuer", "id"], "zti-gate:gate\n"),
    ("check with a backtick", ["checks", 0, "id"], "unit`id`"),
    ("check with RLO", ["checks", 1, "id"], "li\u202ent"),
    ("session with a zero-width space", ["enforcement", "session"], "sess\u200b1"),
    ("level-2 issuer with a space", ["issuer", "id"], "https://example.org/a b"),
    ("level-2 issuer with $(", ["issuer", "id"], "https://example.org/$(id)"),
    ("level-2 issuer with ;", ["issuer", "id"], "https://example.org/a;b"),
    ("contract version with $", ["contract", "version"], "v7$x"),
    ("software version with a quote", ["issuer", "software", "example-gate"], "1'2"),
])
@pytest.mark.requirement("R17")
def test_r17_an_identifier_outside_the_rule_is_refused(completion, label, path, value):
    node = completion["predicate"]
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    refused_with(rules.r17_identifiers(completion), "IDENTIFIER_INVALID")


@pytest.mark.requirement("R17")
def test_r17_an_enrolled_repository_outside_the_rule_is_refused(completion, enrollment):
    enrollment["predicate"]["repositories"].append("example-org/;rm -rf ~")
    refused_with(rules.r17_identifiers(completion, enrollment=enrollment), "IDENTIFIER_INVALID")


# -- R18 nonce -------------------------------------------------------------------------

def r18(completion, **kwargs):
    kwargs.setdefault("plane_id", PLANE)
    kwargs.setdefault("completion_digest", COMPLETION_DIGEST)
    kwargs.setdefault("time_verified", TIME_VERIFIED)
    return rules.r18_nonce(completion, **kwargs)


@pytest.mark.requirement("R18")
def test_r18_a_fresh_nonce_issued_for_this_repository_and_tree(completion, nonce_record):
    ok(r18(completion, nonce_record=nonce_record))


@pytest.mark.requirement("R18")
def test_r18_resubmitting_the_same_completion_is_not_reuse(completion, nonce_record):
    ok(r18(completion, nonce_record=nonce_record._replace(consumed_by=COMPLETION_DIGEST)))


@pytest.mark.requirement("R18")
@pytest.mark.parametrize("field,value", [
    ("nonce", "A" * 43), ("plane_id", OTHER_PLANE),
    ("repository", "example-org/other"), ("tree", "0" * 40),
])
def test_r18_a_nonce_not_issued_for_this_receipt_is_unknown(completion, nonce_record,
                                                            field, value):
    refused_with(r18(completion, nonce_record=nonce_record._replace(**{field: value})),
                 "NONCE_UNKNOWN")


@pytest.mark.requirement("R18")
def test_r18_a_nonce_from_another_plane_is_unknown_even_offline(completion, acceptance,
                                                                contracts):
    completion["predicate"]["plane"]["id"] = OTHER_PLANE
    refused_with(r18(completion, acceptance=acceptance, contracts=contracts), "NONCE_UNKNOWN")
    refused_with(r18(completion, acceptance=acceptance, contracts=contracts, plane_id=None),
                 "NONCE_UNKNOWN")


@pytest.mark.requirement("R18")
def test_r18_no_record_and_no_acceptance_is_not_checked(completion):
    # Never ok: the verdict refuses a receipt without an acceptance through R22.
    assert r18(completion).status == NOT_CHECKED


@pytest.mark.requirement("R18")
def test_r18_a_nonce_used_by_another_completion_is_reused(completion, nonce_record):
    refused_with(r18(completion, nonce_record=nonce_record._replace(consumed_by="e" * 64)),
                 "NONCE_REUSED")


@pytest.mark.requirement("R18")
def test_r18_a_nonce_past_its_lifetime_is_expired(completion, nonce_record):
    refused_with(r18(completion, nonce_record=nonce_record,
                     time_verified=TIME_VERIFIED + timedelta(hours=1)), "NONCE_EXPIRED")


@pytest.mark.requirement("R18")
def test_r18_reused_and_expired_reports_both(completion, nonce_record):
    result = r18(completion, nonce_record=nonce_record._replace(consumed_by="e" * 64),
                 time_verified=TIME_VERIFIED + timedelta(hours=1))
    assert set(result.codes) == {"NONCE_REUSED", "NONCE_EXPIRED"}


@pytest.mark.requirement("R18")
def test_r18_the_lifetime_may_be_raised_up_to_a_day(completion, nonce_record):
    ok(r18(completion, nonce_record=nonce_record._replace(lifetime=timedelta(hours=24)),
           time_verified=TIME_VERIFIED + timedelta(hours=20)))


@pytest.mark.requirement("R18")
def test_r18_a_lifetime_beyond_a_day_is_capped(completion, nonce_record):
    refused_with(r18(completion, nonce_record=nonce_record._replace(lifetime=timedelta(days=30)),
                     time_verified=TIME_VERIFIED + timedelta(hours=25)), "NONCE_EXPIRED")


@pytest.mark.requirement("R18")
def test_r18_offline_the_nonce_must_equal_the_acceptance_nonce(completion, acceptance,
                                                               contracts):
    ok(r18(completion, acceptance=acceptance, contracts=contracts))
    acceptance["predicate"][ZTIP + "nonce"] = "B" * 43
    refused_with(r18(completion, acceptance=acceptance, contracts=contracts), "NONCE_UNKNOWN")


@pytest.mark.requirement("R18")
def test_r18_offline_the_plane_accepted_within_the_nonce_lifetime(completion, acceptance,
                                                                  contracts):
    acceptance["predicate"][ZTIP + "nonceIssuedOn"] = "2026-12-03T13:00:00Z"
    refused_with(r18(completion, acceptance=acceptance, contracts=contracts), "NONCE_EXPIRED")


@pytest.mark.requirement("R18")
def test_r18_offline_without_the_named_contract_the_lifetime_is_not_checked(completion,
                                                                           acceptance):
    assert r18(completion, acceptance=acceptance).status == NOT_CHECKED


# -- R19 times ---------------------------------------------------------------------------

def r19(completion, **kwargs):
    kwargs.setdefault("nonce_issued_at", NONCE_ISSUED)
    kwargs.setdefault("time_verified", TIME_VERIFIED)
    kwargs.setdefault("now", NOW)
    return rules.r19_times(completion, **kwargs)


@pytest.mark.requirement("R19")
def test_r19_ordered_times_between_the_nonce_and_the_acceptance(completion):
    ok(r19(completion, now=NOW))


@pytest.mark.requirement("R19")
def test_r19_within_five_minutes_of_skew_is_allowed(completion):
    ok(r19(completion, time_verified=TIME_VERIFIED - timedelta(minutes=4)))
    ok(r19(completion, nonce_issued_at=datetime(2026, 12, 3, 15, 9, 0, tzinfo=timezone.utc)))


@pytest.mark.requirement("R19")
@pytest.mark.parametrize("label", [
    "started after finished", "finished after issued", "issued after the plane verified",
    "issued before the nonce", "issued in 1999", "not a time", "offset not UTC",
    "full-width digits", "more than microseconds", "a leap second",
    "plane verified in the future",
])
def test_r19_times_out_of_order_or_outside_the_planes_times(completion, label):
    p = completion["predicate"]
    kwargs = {}
    if label == "started after finished":
        p["startedOn"] = "2026-12-03T15:05:00Z"
    elif label == "finished after issued":
        p["finishedOn"] = "2026-12-03T15:04:42Z"
    elif label == "issued after the plane verified":
        kwargs["time_verified"] = TIME_VERIFIED - timedelta(minutes=6)
    elif label == "issued before the nonce":
        kwargs["nonce_issued_at"] = TIME_VERIFIED + timedelta(minutes=6)
    elif label == "issued in 1999":
        p.update(startedOn="1999-01-01T00:00:00Z", finishedOn="1999-01-01T00:00:01Z",
                 issuedOn="1999-01-01T00:00:02Z")
    elif label == "not a time":
        p["issuedOn"] = "soon"
    elif label == "offset not UTC":
        p["issuedOn"] = "2026-12-03T16:04:41+01:00"
    elif label == "full-width digits":
        p["issuedOn"] = "2026-12-03T15:04:\uff14\uff11Z"
    elif label == "more than microseconds":
        p["issuedOn"] = "2026-12-03T15:04:41.0000001Z"
    elif label == "a leap second":
        p["issuedOn"] = "2026-12-03T15:04:60Z"
    elif label == "plane verified in the future":
        kwargs["now"] = TIME_VERIFIED - timedelta(minutes=6)
    refused_with(r19(completion, **kwargs), "TIME_INVALID")


@pytest.mark.requirement("R19")
def test_r19_without_the_planes_times_only_the_order_is_checked(completion):
    assert rules.r19_times(completion, nonce_issued_at=None, time_verified=None).status == \
        NOT_CHECKED


def test_parse_time_refuses_rather_than_truncates():
    assert rules.parse_time("2026-12-03T15:04:41.123456Z").microsecond == 123456
    for text in ("2026-12-03T15:04:41.1234567Z", "2026-12-03T23:59:60Z",
                 "0000-01-01T00:00:00Z", "2026-02-30T00:00:00Z", "2026-12-03t15:04:41z",
                 "\u0662026-12-03T15:04:41Z"):
        assert rules.parse_time(text) is None, text


# -- R20 issuer profile at least the contract minimum ----------------------------------

@pytest.mark.requirement("R20")
def test_r20_profile_meets_the_minimum(completion, contracts):
    ok(rules.r20_issuer_profile(completion, contracts=contracts))


@pytest.mark.requirement("R20")
def test_r20_profile_below_the_minimum(completion):
    doc = terms_doc()
    doc["minIssuerProfile"] = 2
    refused_with(rules.r20_issuer_profile(completion, contracts=history(v7(doc))),
                 "ISSUER_PROFILE_TOO_OLD")


@pytest.mark.requirement("R20")
@pytest.mark.parametrize("profile", [1.0, True, "1", None])
def test_r20_a_profile_that_is_not_a_json_integer_is_refused(completion, contracts, profile):
    completion["predicate"]["issuer"]["profile"] = profile
    refused_with(rules.r20_issuer_profile(completion, contracts=contracts),
                 "ISSUER_PROFILE_TOO_OLD")


# -- R21 runtime enforcement over the plane-minted work session -------------------------

def r21(completion, **kwargs):
    kwargs.setdefault("contracts", history(v7()))
    kwargs.setdefault("repository", REPO)
    kwargs.setdefault("plane_id", PLANE)
    return rules.r21_enforcement(completion, **kwargs)


@pytest.mark.requirement("R21")
def test_r21_the_worked_contract_requires_enforcement():
    assert v7().terms.require_enforcement is True


@pytest.mark.requirement("R21")
def test_r21_continuous_enforcement_over_the_session_online(completion, session_record):
    ok(r21(completion, session_record=session_record))


@pytest.mark.requirement("R21")
def test_r21_continuous_enforcement_over_the_session_offline(completion, acceptance):
    ok(r21(completion, acceptance=acceptance))


@pytest.mark.requirement("R21")
def test_r21_not_required_and_absent_passes(completion):
    doc = terms_doc()
    doc["requireEnforcement"] = False
    loose = version(doc)
    completion["predicate"]["contract"]["digest"]["sha256"] = loose.digest
    del completion["predicate"]["enforcement"]
    ok(r21(completion, contracts=history(loose), acceptance=None))


@pytest.mark.requirement("R21")
def test_r21_required_and_missing(completion, session_record):
    del completion["predicate"]["enforcement"]
    refused_with(r21(completion, session_record=session_record),
                 "ENFORCEMENT_EVIDENCE_MISSING")


@pytest.mark.requirement("R21")
def test_r21_the_plane_named_no_session(completion, acceptance):
    del acceptance["predicate"][ZTIP + "session"]
    refused_with(r21(completion, acceptance=acceptance), "ENFORCEMENT_EVIDENCE_MISSING")


@pytest.mark.requirement("R21")
def test_r21_evidence_for_another_session(completion, session_record):
    refused_with(r21(completion, session_record=session_record._replace(session_id="other")),
                 "ENFORCEMENT_EVIDENCE_MISSING")


@pytest.mark.requirement("R21")
def test_r21_without_any_plane_record_of_the_session_is_not_checked(completion):
    assert r21(completion).status == NOT_CHECKED


@pytest.mark.requirement("R21")
@pytest.mark.parametrize("label", [
    "a gap", "starts after the session started", "starts after the check run",
    "ends before the check run", "issuer says not continuous", "gaps written as 0.0",
])
def test_r21_evidence_that_does_not_cover_the_session(completion, session_record, label):
    p = completion["predicate"]
    if label == "a gap":
        p["enforcement"]["gaps"] = 1
    elif label == "starts after the session started":
        p["enforcement"]["coveredFrom"] = "2026-12-03T14:31:03Z"
    elif label == "starts after the check run":
        p["enforcement"]["coveredFrom"] = "2026-12-03T15:02:12Z"
    elif label == "ends before the check run":
        p["enforcement"]["coveredTo"] = "2026-12-03T15:04:39Z"
    elif label == "issuer says not continuous":
        p["result"] = "FAILED"
        p["reasonCodes"] = ["ENFORCEMENT_NOT_CONTINUOUS"]
    elif label == "gaps written as 0.0":
        p["enforcement"]["gaps"] = 0.0
    refused_with(r21(completion, session_record=session_record), "ENFORCEMENT_NOT_CONTINUOUS")


@pytest.mark.requirement("R21")
def test_r21_work_before_the_session_started_is_not_covered(completion, session_record):
    """The plane minted the session later than the gate claims coverage from: the
    block covers the session, so it passes; the earlier work is outside it, as the
    documents say."""
    later = session_record._replace(started_at=SESSION_START + timedelta(minutes=10))
    ok(r21(completion, session_record=later))


# -- R22 the acceptance line agrees ------------------------------------------------------

@pytest.mark.requirement("R22")
def test_r22_an_acceptance_that_names_lines_1_and_2(completion, acceptance, contracts,
                                                    nonce_record, session_record):
    ok(r22(completion, acceptance, contracts=contracts, nonce_record=nonce_record,
           session_record=session_record))


@pytest.mark.requirement("R22")
def test_r22_no_acceptance(completion):
    refused_with(r22(completion, None), "ACCEPTANCE_MISSING")


@pytest.mark.requirement("R22")
def test_r22_no_completion_is_refused(acceptance):
    refused_with(r22(None, acceptance), "ACCEPTANCE_MISMATCH")


@pytest.mark.requirement("R22")
def test_r22_without_the_completion_digest_it_is_not_checked(completion, acceptance):
    assert r22(completion, acceptance, completion_digest=None).status == NOT_CHECKED


@pytest.mark.requirement("R22")
@pytest.mark.parametrize("label", [
    "another subject", "another completion", "enrollment not named", "another policy",
    "another plane", "not the expected plane", "passed over a failed completion",
    "level not the claimed one", "passed with reason codes", "another nonce",
    "another repository address", "no repository address", "not a summary",
    "unknown reason code", "current contract not the planes", "another session",
    "nonce issue time not the planes",
])
def test_r22_an_acceptance_that_does_not_match(completion, acceptance, contracts,
                                               nonce_record, label):
    p = acceptance["predicate"]
    kwargs = {"contracts": contracts, "nonce_record": nonce_record}
    if label == "another subject":
        acceptance["subject"] = [{"digest": {"gitTree": "0" * 40}}]
    elif label == "another completion":
        p["inputAttestations"][1]["digest"]["sha256"] = "0" * 64
    elif label == "enrollment not named":
        p["inputAttestations"] = [p["inputAttestations"][1]]
    elif label == "another policy":
        p["policy"]["digest"]["sha256"] = "0" * 64
    elif label == "another plane":
        p["verifier"]["id"] = OTHER_PLANE
    elif label == "not the expected plane":
        kwargs["plane_id"] = OTHER_PLANE
    elif label == "passed over a failed completion":
        completion["predicate"]["result"] = "FAILED"
        completion["predicate"]["reasonCodes"] = ["VERIFY_FAILED"]
    elif label == "level not the claimed one":
        p["verifiedLevels"] = ["ZTIP_COMPLETION_LEVEL_2"]
    elif label == "passed with reason codes":
        p[ZTIP + "reasonCodes"] = ["NONCE_REUSED"]
    elif label == "another nonce":
        p[ZTIP + "nonce"] = "B" * 43
    elif label == "another repository address":
        p["resourceUri"] = "https://github.com/example-org/other"
    elif label == "no repository address":
        del p["resourceUri"]
    elif label == "not a summary":
        acceptance["predicateType"] = "https://in-toto.io/attestation/svr/v0.1"
    elif label == "unknown reason code":
        p["verificationResult"] = "FAILED"
        p["verifiedLevels"] = ["FAILED"]
        p[ZTIP + "reasonCodes"] = ["MADE_UP"]
    elif label == "current contract not the planes":
        p[ZTIP + "currentContract"]["number"] = 6
    elif label == "another session":
        p[ZTIP + "session"]["id"] = "sess-other"
    elif label == "nonce issue time not the planes":
        p[ZTIP + "nonceIssuedOn"] = "2026-12-03T15:00:00Z"
    refused_with(r22(completion, acceptance, **kwargs), "ACCEPTANCE_MISMATCH")


@pytest.mark.requirement("R22")
def test_r22_the_refusal_example_is_a_matching_failed_summary(refusal, refusal_acceptance):
    receipt = parse((EXAMPLES / "receipt-level-1-refusal.intoto.jsonl").read_bytes())
    ok(r22(refusal, refusal_acceptance, completion_digest=receipt.digest("completion"),
           enrollment_digest=receipt.digest("enrollment"), contracts=history(v7())))


@pytest.mark.requirement("R22")
def test_r22_a_failed_completion_needs_completion_failed_in_the_summary(
        refusal, refusal_acceptance):
    receipt = parse((EXAMPLES / "receipt-level-1-refusal.intoto.jsonl").read_bytes())
    refusal_acceptance["predicate"][ZTIP + "reasonCodes"] = ["RESULTS_CONTRADICT_STATUS"]
    refused_with(r22(refusal, refusal_acceptance,
                     completion_digest=receipt.digest("completion")), "ACCEPTANCE_MISMATCH")


# -- R23 several receipts for one tree -------------------------------------------------

def _at_seq(acceptance, seq):
    """``acceptance`` placed at chain ``seq`` (R23 orders by it, never by time)."""
    acceptance["predicate"][ZTIP + "chain"]["seq"] = seq
    acceptance["predicate"][ZTIP + "chain"]["previousDigest"] = {
        "sha256": "0" * 64 if seq == 0
        else hashlib.sha256(b"ztip test only: the acceptance at seq %d" % (seq - 1)).hexdigest()}
    return acceptance


def _summary(acceptance, when, result, seq=None):
    a = copy.deepcopy(acceptance)
    a["predicate"]["timeVerified"] = when
    a["predicate"]["verificationResult"] = result
    return a if seq is None else _at_seq(a, seq)


_R23_NOW = datetime(2026, 12, 3, 17, 0, 0, tzinfo=timezone.utc)


@pytest.mark.requirement("R23")
def test_r23_the_newest_acceptance_decides_and_failures_are_counted(acceptance):
    others = [_summary(acceptance, "2026-12-03T14:00:00Z", "FAILED", 0),
              _summary(acceptance, "2026-12-03T14:30:00Z", "FAILED", 1)]
    _at_seq(acceptance, 2)
    result = ok(rules.r23_receipt_history(acceptance, others=others, now=_R23_NOW))
    assert result.facts == {"decided": "PASSED", "failuresBefore": 2, "receipts": 3}
    assert "passed after 2 failures" in result.detail


@pytest.mark.requirement("R23")
def test_r23_a_newer_failure_overrides_an_older_pass(acceptance):
    others = [_summary(acceptance, "2026-12-03T16:00:00Z", "FAILED", 1)]
    result = refused_with(rules.r23_receipt_history(acceptance, others=others),
                          "TREE_DECIDED_FAILED")
    assert result.facts["decided"] == "FAILED"


@pytest.mark.requirement("R23")
def test_r23_a_receipt_whose_own_acceptance_failed_is_decided_failed(refusal_acceptance):
    # The receipt's own FAILED acceptance decides: the rule says so in its facts and
    # the verdict refuses with the plane's codes (tests/test_v2_verdict.py).
    result = ok(rules.r23_receipt_history(refusal_acceptance))
    assert result.facts["decided"] == "FAILED"


@pytest.mark.requirement("R23")
def test_r23_a_newer_failed_acceptance_decides_the_tree_failed(acceptance):
    others = [_summary(acceptance, "2026-12-03T15:30:00Z", "FAILED", 1)]
    refused_with(rules.r23_receipt_history(acceptance, others=others), "TREE_DECIDED_FAILED")


@pytest.mark.requirement("R23")
def test_r23_two_newest_with_different_results_conflict(acceptance):
    others = [_summary(acceptance, "2026-12-03T15:04:43Z", "FAILED")]
    refused_with(rules.r23_receipt_history(acceptance, others=others), "CONFLICTING_RECEIPTS")


@pytest.mark.requirement("R23")
def test_r23_an_unreadable_time_conflicts(acceptance):
    others = [_summary(acceptance, "later", "PASSED")]
    refused_with(rules.r23_receipt_history(acceptance, others=others), "CONFLICTING_RECEIPTS")


@pytest.mark.requirement("R23")
def test_r23_an_acceptance_for_another_tree_is_not_history(acceptance):
    other = _summary(acceptance, "2026-12-03T16:00:00Z", "PASSED")
    other["subject"] = [{"digest": {"gitTree": "0" * 40}}]
    refused_with(rules.r23_receipt_history(acceptance, others=[other]), "CONFLICTING_RECEIPTS")


@pytest.mark.requirement("R23", "AR-14")
def test_r23_without_an_acceptance_nothing_is_decided(acceptance):
    assert rules.r23_receipt_history(None).status == NOT_CHECKED
    other = _summary(acceptance, "2026-12-03T16:00:00Z", "FAILED")
    assert rules.r23_receipt_history(None, others=[other], now=_R23_NOW).status == NOT_CHECKED


@pytest.mark.requirement("AR-18")
def test_r23_without_a_clock_a_history_that_would_hold_is_not_checked(acceptance):
    others = [_summary(acceptance, "2026-12-03T14:00:00Z", "PASSED", 0)]
    _at_seq(acceptance, 1)
    assert rules.r23_receipt_history(acceptance, others=others).status == NOT_CHECKED
    ok(rules.r23_receipt_history(acceptance, others=others, now=_R23_NOW))
    assert rules.r23_receipt_history(acceptance).status != NOT_CHECKED


# -- R24 legacy unsigned receipts --------------------------------------------------------

@pytest.mark.requirement("R24")
def test_r24_a_signed_receipt_is_not_legacy():
    ok(rules.r24_legacy_receipt(is_legacy=False, newly_shipped=True, now=NOW))


@pytest.mark.requirement("R24")
def test_r24_a_stored_legacy_pass_counts_during_the_grace():
    ok(rules.r24_legacy_receipt(is_legacy=True, newly_shipped=False,
                                grace_ends=NOW + timedelta(days=14), now=NOW))


@pytest.mark.requirement("R24")
def test_r24_a_stored_legacy_pass_stops_counting_after_the_grace():
    refused_with(rules.r24_legacy_receipt(is_legacy=True, newly_shipped=False,
                                          grace_ends=NOW, now=NOW), "LEGACY_UNSIGNED")


@pytest.mark.requirement("R24")
def test_r24_a_newly_shipped_legacy_receipt_is_refused_even_in_the_grace():
    refused_with(rules.r24_legacy_receipt(is_legacy=True, newly_shipped=True,
                                          grace_ends=NOW + timedelta(days=14), now=NOW),
                 "LEGACY_UNSIGNED")


@pytest.mark.requirement("R24")
def test_r24_no_grace_means_no_legacy_receipt_counts():
    refused_with(rules.r24_legacy_receipt(is_legacy=True, newly_shipped=False, now=NOW),
                 "LEGACY_UNSIGNED")


# -- R25 kept check outputs match their digests ------------------------------------------

LINT_OUTPUT = (EXAMPLES / "material" / "lint-output-refusal.txt").read_bytes()


@pytest.mark.requirement("R25")
def test_r25_a_matching_output(refusal):
    ok(rules.r25_check_outputs(refusal, outputs={"lint": LINT_OUTPUT}))


@pytest.mark.requirement("R25")
@pytest.mark.parametrize("outputs", [None, {}])
def test_r25_a_kept_output_not_supplied_is_not_checked(refusal, outputs):
    assert rules.r25_check_outputs(refusal, outputs=outputs).status == NOT_CHECKED


@pytest.mark.requirement("R25")
def test_r25_when_no_check_kept_an_output_it_says_so(completion):
    result = ok(rules.r25_check_outputs(completion, outputs=None))
    assert "nothing could be compared" in result.detail


@pytest.mark.requirement("R25")
def test_r25_an_output_that_does_not_match(refusal):
    refused_with(rules.r25_check_outputs(refusal, outputs={"lint": b"all good\n"}),
                 "EVIDENCE_DIGEST_MISMATCH")


@pytest.mark.requirement("R25")
def test_r25_an_output_for_a_check_that_kept_none(refusal):
    refused_with(rules.r25_check_outputs(refusal, outputs={"lint": LINT_OUTPUT,
                                                           "unit-tests": b"ok\n"}),
                 "EVIDENCE_DIGEST_MISMATCH")


@pytest.mark.requirement("R25")
def test_r25_an_output_for_a_check_that_was_not_run(refusal):
    refused_with(rules.r25_check_outputs(refusal, outputs={"lint": LINT_OUTPUT, "ghost": b"x"}),
                 "EVIDENCE_DIGEST_MISMATCH")


# -- the rules do not touch their inputs ------------------------------------------------

def test_rule_functions_do_not_modify_their_inputs(completion, enrollment, acceptance,
                                                   contracts, nonce_record, session_record):
    before = [copy.deepcopy(x) for x in (completion, enrollment, acceptance)]
    rules.r7_repository_binding(completion, repository=REPO, plane_id=PLANE,
                                enrollment=enrollment, enrollment_digest=ENROLLMENT_DIGEST,
                                contracts=contracts)
    rules.r17_identifiers(completion, enrollment=enrollment, acceptance=acceptance,
                          contracts=contracts)
    r18(completion, nonce_record=nonce_record)
    r21(completion, session_record=session_record)
    r22(completion, acceptance, contracts=contracts)
    rules.r23_receipt_history(acceptance, others=[acceptance])
    assert [completion, enrollment, acceptance] == before


# -- reason codes: design, code and documents agree ------------------------------------

#: Every reason code the signed-receipt design names for the acceptance rules,
#: copied from its rule table, plus the four this package added after it
#: (STATEMENT_INVALID, CHECK_NOT_IN_CONTRACT, COMPLETION_FAILED, TREE_DECIDED_FAILED),
#: and KEY_INVALID, for small-order and non-canonical keys.
DESIGN_ACCEPTANCE_CODES = {"KEY_INVALID", "ROUTE_NOT_ALLOWED",
    "ENVELOPE_INVALID", "SIGNATURE_INVALID", "KEY_REVOKED", "KEY_EXPIRED",
    "PREDICATE_UNKNOWN", "SUBJECT_INVALID", "SUBJECT_MISMATCH", "REPOSITORY_MISMATCH",
    "LEVEL_OVERCLAIMED", "LEVEL_INSUFFICIENT", "POLICY_NOT_PUBLISHED", "CONTRACT_UNKNOWN",
    "CONTRACT_INVALID",
    "CONTRACT_TIGHTENED", "CONTRACT_UNVERIFIABLE", "RESULTS_DO_NOT_COVER_REQUEST",
    "CHECK_DEFINITION_MISMATCH", "CHECK_SOURCE_UNTRUSTED", "NO_CHECK_RESULTS",
    "RESULTS_CONTRADICT_STATUS", "REASON_CODES_INCONSISTENT", "NOT_CLEAN_COPY",
    "IDENTIFIER_INVALID", "NONCE_UNKNOWN", "NONCE_REUSED", "NONCE_EXPIRED", "TIME_INVALID",
    "ISSUER_PROFILE_TOO_OLD", "ENFORCEMENT_EVIDENCE_MISSING", "ENFORCEMENT_NOT_CONTINUOUS",
    "ACCEPTANCE_MISSING", "ACCEPTANCE_MISMATCH", "CONFLICTING_RECEIPTS", "LEGACY_UNSIGNED",
    "EVIDENCE_DIGEST_MISMATCH", "CHAIN_LINK_MISMATCH", "CHAIN_GAP", "CHAIN_BREAK",
    "CHAIN_BREAK_UNTRUSTED",
    "STATEMENT_INVALID", "CHECK_NOT_IN_CONTRACT", "COMPLETION_FAILED", "TREE_DECIDED_FAILED",
    "RECEIPT_TOO_LARGE",
    "SIGNER_NOT_ALLOWED", "RUNNER_NOT_HOSTED", "TRIGGER_NOT_ALLOWED", "RUN_MISMATCH",
    "SIGNING_ROUTE_NOT_ALLOWED", "WITNESS_MISMATCH",
}

#: The issuer codes the design keeps from today's gate, plus the new one.
DESIGN_ISSUER_CODES = {
    "VERIFY_FAILED", "VERIFY_UNAVAILABLE", "ACTION_FAILED", "COMPLETION_UNVERIFIED",
    "NO_CHECKS_DEFINED", "CONTRACT_UNENFORCEABLE", "ENFORCEMENT_NOT_CONTINUOUS",
    "LEFTOVERS_REMAIN", "SERVICE_MANAGER_REACHABLE", "TOO_MANY_ENTRIES",
}


def _doc_rule_table():
    text = (REPO_ROOT / "docs" / "v2" / "acceptance-rules.md").read_text("utf-8")
    table = {}
    for line in text.splitlines():
        m = re.match(r"^\|\s*(R\d+(?:\.signature)?)\s*\|", line)
        if m:
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            table[m.group(1)] = set(re.findall(r"`([A-Z][A-Z0-9_]+)`", cells[2]))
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
    documented = set().union(*table.values()) | {"COMPLETION_FAILED"}
    assert documented == codes.ACCEPTANCE_REASON_CODES
    rules_doc = (REPO_ROOT / "docs" / "v2" / "acceptance-rules.md").read_text("utf-8")
    assert "`COMPLETION_FAILED`" in rules_doc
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
    assert ids == [f"R{n}" for n in range(0, 23)] + ["R22.signature"] + \
        [f"R{n}" for n in range(23, 33)]
    assert set(ids) == rules.RULE_IDS


def test_each_rule_only_emits_its_own_codes(completion, enrollment, acceptance, contracts,
                                           nonce_record):
    by_id = {rule.id: set(rule.codes) for rule in RULES}
    completion["subject"] = [{"digest": {"gitTree": "0" * 40}}]
    completion["predicate"]["checks"].append(_extra_check())
    results = [
        rules.r5_subjects(completion | {"predicate": completion["predicate"] | {
            "objectFormat": "sha256"}}, acceptance=acceptance),
        rules.r6_subject_is_tree(completion, tree=TREE),
        r7(completion, enrollment=enrollment, enrollment_digest="0" * 64),
        rules.r13_results_cover_contract(completion, contracts=contracts),
        r18(completion, nonce_record=nonce_record._replace(consumed_by="e" * 64),
            time_verified=TIME_VERIFIED + timedelta(days=2)),
        r22(completion, acceptance, contracts=contracts),
        rules.r23_receipt_history(acceptance, others=[_summary(acceptance,
                                                               "2027-01-01T00:00:00Z",
                                                               "FAILED")]),
    ]
    for result in results:
        assert result.status == REFUSED, result
        assert set(result.codes) <= by_id[result.rule], result


# -- every identifier field, one rule --------------------------------------------------

from ztip.v2.identifiers import IDENTIFIER_FIELDS  # noqa: E402

REFUSED_CHARACTERS = ["$", "(", ")", ";", "&", "'"]


def _documents():
    """The level-1 statements and contract, with the level-2 fields added from the
    level-2 examples, and the witness statement, so every identifier field exists."""
    completion = load("completion-level-1-pass.json")
    completion["predicate"]["source"] = load("completion-level-2-plane-witnessed.json")[
        "predicate"]["source"]
    contract = terms_doc()
    contract["level2"] = json.loads((EXAMPLES / "contracts" / "contract-terms-level-2.json")
                                    .read_text("utf-8"))["level2"]
    return {"completion": completion,
            "enrollment": load("gate-key-level-1.json"),
            "acceptance": load("acceptance-level-1-pass.json"),
            "witness": load("witness-level-2-plane-witnessed.json"),
            "contract": contract}


def _poison(doc, path, char):
    """Insert ``char`` into the first value at ``path``."""
    node = doc
    for key in path[:-1]:
        if key == "*":
            node = node[0]
        else:
            node = node[key]
    last = path[-1]
    if last == "*":
        node[0] = node[0][:1] + char + node[0][1:]
    elif last == "<key>":
        key = next(iter(node))
        node[key[:1] + char + key[1:]] = node.pop(key)
    elif last == "<value>":
        key = next(iter(node))
        node[key] = node[key][:1] + char + node[key][1:]
    else:
        node[last] = node[last][:1] + char + node[last][1:]


@pytest.mark.parametrize("char", REFUSED_CHARACTERS)
@pytest.mark.parametrize("statement,path,kind,required", IDENTIFIER_FIELDS,
                         ids=[f"{s}:{'.'.join(p)}" for s, p, _, _ in IDENTIFIER_FIELDS])
def test_every_identifier_field_refuses_shell_characters(statement, path, kind, required, char):
    docs = _documents()
    _poison(docs[statement], path, char)
    contracts = history(version(docs["contract"]))
    r17 = rules.r17_identifiers(docs["completion"], enrollment=docs["enrollment"],
                                acceptance=docs["acceptance"], contracts=contracts,
                                witness=docs["witness"])
    refused_with(r17, "IDENTIFIER_INVALID")
    r0 = rules.r0_statements(completion=docs["completion"], enrollment=docs["enrollment"],
                             acceptance=docs["acceptance"], contracts=contracts,
                             witness=docs["witness"])
    refused_with(r0, "CONTRACT_INVALID" if statement == "contract" else "STATEMENT_INVALID")


def _identifier_paths(schema_doc, schemas):
    """Every path in a schema whose value is checked by an identifier definition."""
    found = set()

    def resolve(node, base):
        ref = node.get("$ref", "") if isinstance(node, dict) else ""
        if ref.startswith("common.schema.json#/$defs/"):
            common = schemas["common"]
            return resolve(common["$defs"][ref.rsplit("/", 1)[1]], common)
        if ref.startswith("#/$defs/"):
            return resolve(base["$defs"][ref.rsplit("/", 1)[1]], base)
        return node, base

    def walk(node, base, path):
        node, base = resolve(node, base)
        if not isinstance(node, dict):
            return
        refs = [node.get("$ref", "")] + [resolve(s, base)[0].get("$ref", "")
                                         for s in node.get("anyOf", [])]
        if any(r.startswith("identifiers.schema.json") for r in refs):
            found.add(path)
        for name, sub in node.get("properties", {}).items():
            walk(sub, base, path + (name,))
        for key, step in (("items", "*"), ("propertyNames", "<key>"),
                          ("additionalProperties", "<value>")):
            if isinstance(node.get(key), dict):
                walk(node[key], base, path + (step,))

    walk(schema_doc, schema_doc, ())
    return found


def test_the_identifier_field_table_lists_every_identifier_in_the_schemas():
    folder = REPO_ROOT / "schemas" / "v2"
    schemas = {"common": json.loads((folder / "common.schema.json").read_text("utf-8"))}
    files = {"completion": "completion-v1.schema.json", "enrollment": "gate-key-v1.schema.json",
             "acceptance": "acceptance-v1.schema.json",
             "contract": "contract-terms-v1.schema.json", "witness": "witness-v1.schema.json"}
    for statement, name in files.items():
        in_schema = _identifier_paths(json.loads((folder / name).read_text("utf-8")), schemas)
        in_table = {path for s, path, _, _ in IDENTIFIER_FIELDS if s == statement}
        assert in_schema == in_table, (statement, in_schema ^ in_table)
