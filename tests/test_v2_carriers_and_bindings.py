"""Carriers, bindings, enforcement evidence and the level-2 commit, each pinned by
a test.

* R21 refuses an enforcement block from an issuer that is not a gate: only a
  completion bound by plane enrollment can carry one. A contract that requires
  runtime enforcement is therefore unsatisfiable at level 2 for now, and the
  documents say so.
* The receipt reader recognises every carrier a standard in-toto or Sigstore
  reader would, and counts the statements inside, whatever the wrapper: a
  known-kind statement in a look-alike carrier is refused, never ignored, and
  counts toward "two of one kind". Only lines that cannot be decoded into any
  in-toto statement are ignored.
* Known-kind lines the binding does not use are refused.
* A session that starts after the check run began (a negative window) is refused.
* Level 2: the commit the certificate names is recorded by the acceptance, so an
  auditor can verify without the platform's test-merge commit.
"""

import base64
import copy
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from _v2_receipts import (  # noqa: E402
    EXAMPLES, PLANE, REPO, contracts, load, receipt, statements,
)
from ztip.v2 import rules, schema  # noqa: E402
from ztip.v2.model import (  # noqa: E402
    CertificateIdentity, ContractHistory, ContractVersion, JudgedRepository,
)
from ztip.v2.receipt import parse  # noqa: E402
from ztip.v2.statements import RUN_EXTENSION, SESSION_EXTENSION  # noqa: E402
from ztip.v2.verdict import ACCEPTED, REFUSED, Inputs, evaluate  # noqa: E402

DOCS = REPO_ROOT / "docs" / "v2"
PASS = (EXAMPLES / "receipt-level-1-pass.intoto.jsonl").read_bytes()
NOW = datetime(2026, 12, 3, 15, 5, 0, tzinfo=timezone.utc)
NOW_L2 = datetime(2026, 12, 3, 19, 0, 0, tzinfo=timezone.utc)
REPO_L2 = JudgedRepository("example-org/example-repo",
                           "https://github.com/example-org/example-repo", "100001")
BUNDLE_V03 = "application/vnd.dev.sigstore.bundle.v0.3+json"


@pytest.fixture()
def signatures_verified(monkeypatch):
    def holds(rule):
        return lambda **_: rules.RuleResult(rule, rules.OK)
    monkeypatch.setattr(rules, "r2_signatures", holds("R2"))
    monkeypatch.setattr(rules, "r3_key_status", holds("R3"))
    monkeypatch.setattr(rules, "r22_acceptance_signature", holds("R22.signature"))


def level1_inputs(data, **kwargs):
    kwargs.setdefault("repository", REPO)
    kwargs.setdefault("plane_id", PLANE)
    kwargs.setdefault("contracts", contracts())
    kwargs.setdefault("tree", "1813be90555ebce12f8c98e4d189f43fb0fdd99d")
    kwargs.setdefault("now", NOW)
    return Inputs(receipt=data, **kwargs)


def level2_receipt(case):
    return (EXAMPLES / f"receipt-level-2-{case}.intoto.jsonl").read_bytes()


def level2_contracts(case):
    name = ("contract-terms-level-2-public-good.json" if case == "public-good"
            else "contract-terms-level-2.json")
    data = (EXAMPLES / "contracts" / name).read_bytes()
    return ContractHistory((ContractVersion.from_bytes(data, number=1),))


def level2_certificate(case):
    if case == "plane-witnessed":
        return None
    return CertificateIdentity.from_document(
        load(f"certificates/certificate-level-2-{case}.json"))


def level2_inputs(case, data=None, **kwargs):
    parsed = parse(level2_receipt(case))
    kwargs.setdefault("repository", REPO_L2)
    kwargs.setdefault("plane_id", PLANE)
    kwargs.setdefault("contracts", level2_contracts(case))
    kwargs.setdefault("tree", parsed.statement("completion")["subject"][0]["digest"]["gitTree"])
    kwargs.setdefault("certificate", level2_certificate(case))
    kwargs.setdefault("now", NOW_L2)
    return Inputs(receipt=data if data is not None else level2_receipt(case), **kwargs)


def b64(statement) -> str:
    return base64.b64encode(json.dumps(statement).encode()).decode()


def envelope_line(statement, payload_type="application/vnd.in-toto+json", **extra):
    envelope = {"payloadType": payload_type, "payload": b64(statement),
                "signatures": [{"keyid": "test-only", "sig": "dGVzdC1vbmx5"}]}
    envelope.update(extra)
    return json.dumps(envelope, separators=(",", ":")).encode()


def bundle_line(statement, media_type, payload_type="application/vnd.in-toto+json"):
    bundle = {"mediaType": media_type,
              "verificationMaterial": {"certificate": {"rawBytes": "dGVzdC1vbmx5"}},
              "dsseEnvelope": json.loads(envelope_line(statement, payload_type))}
    return json.dumps(bundle, separators=(",", ":")).encode()


def failed_completion():
    _, completion, _ = statements()
    forged = copy.deepcopy(completion)
    forged["predicate"]["result"] = "FAILED"
    forged["predicate"]["reasonCodes"] = ["VERIFY_FAILED"]
    return forged


# -- R21: enforcement evidence only from a gate ------------------------------------------

def enforcement_block():
    _, completion, _ = statements()
    return copy.deepcopy(completion["predicate"]["enforcement"])


def requiring(route, enforce):
    name = ("contract-terms-level-2-public-good.json" if route == "public-good"
            else "contract-terms-level-2.json")
    doc = json.loads((EXAMPLES / "contracts" / name).read_text("utf-8"))
    doc["requireEnforcement"] = enforce
    data = (json.dumps(doc, indent=2) + "\n").encode()
    return ContractHistory((ContractVersion.from_bytes(data, number=1),)), \
        ContractVersion.from_bytes(data).digest


@pytest.mark.parametrize("case", ["github", "public-good", "plane-witnessed"])
@pytest.mark.parametrize("enforce", [True, False])
def test_r21_refuses_an_enforcement_block_from_an_issuer_that_is_not_a_gate(case, enforce):
    history, digest = requiring(case, enforce)
    completion = copy.deepcopy(parse(level2_receipt(case)).statement("completion"))
    completion["predicate"]["contract"]["digest"]["sha256"] = digest
    completion["predicate"]["enforcement"] = enforcement_block()
    acceptance = copy.deepcopy(parse(level2_receipt(case)).statement("acceptance"))
    acceptance["predicate"][SESSION_EXTENSION] = {"id": "sess-0193",
                                                  "startedOn": "2026-12-03T14:31:02Z"}
    result = rules.r21_enforcement(completion, contracts=history, acceptance=acceptance,
                                   repository=REPO_L2, plane_id=PLANE)
    assert result.status == rules.REFUSED, result
    assert result.codes == ("ENFORCEMENT_EVIDENCE_MISSING",)
    assert "gate" in result.detail


def test_r21_refuses_a_non_gate_block_even_without_the_contract_text():
    completion = copy.deepcopy(parse(level2_receipt("github")).statement("completion"))
    completion["predicate"]["enforcement"] = enforcement_block()
    result = rules.r21_enforcement(completion, contracts=ContractHistory(),
                                   repository=REPO_L2, plane_id=PLANE)
    assert result.status == rules.REFUSED and result.codes == ("ENFORCEMENT_EVIDENCE_MISSING",)


@pytest.mark.parametrize("case", ["github", "public-good", "plane-witnessed"])
def test_require_enforcement_is_unsatisfiable_at_level_2(case):
    history, digest = requiring(case, True)
    completion = copy.deepcopy(parse(level2_receipt(case)).statement("completion"))
    completion["predicate"]["contract"]["digest"]["sha256"] = digest
    result = rules.r21_enforcement(completion, contracts=history,
                                   acceptance=parse(level2_receipt(case)).statement("acceptance"),
                                   repository=REPO_L2, plane_id=PLANE)
    assert result.status == rules.REFUSED
    assert result.codes == ("ENFORCEMENT_EVIDENCE_MISSING",)


def test_r21_still_accepts_the_gates_own_block_at_level_1():
    _, completion, acceptance = statements()
    result = rules.r21_enforcement(completion, contracts=contracts(), acceptance=acceptance,
                                   repository=REPO, plane_id=PLANE)
    assert result.status == rules.OK, result


def test_the_documents_say_require_enforcement_is_unsatisfiable_at_level_2():
    rules_doc = (DOCS / "acceptance-rules.md").read_text("utf-8")
    terms_doc = (DOCS / "contract-terms-v1.md").read_text("utf-8")
    for text in (rules_doc, terms_doc):
        assert "unsatisfiable at level 2" in text
    assert "Future work: enforcement at level 2" in rules_doc
    for problem in ("merge queue", "never stronger than the gate's own level",
                    "fork"):
        assert problem in rules_doc, problem


# -- every carrier a standard reader recognises is read and counted --------------------------

PAYLOAD_TYPE_LOOKALIKES = [
    "application/vnd.in-toto+JSON",
    "Application/vnd.in-toto+json",
    "APPLICATION/VND.IN-TOTO+JSON",
    "application/vnd.in-toto+json; charset=utf-8",
    " application/vnd.in-toto+json",
    "application/vnd.in-toto+json ",
    "application/vnd.in-toto+json\t",
    "application/vnd.in-toto.completion+json",
    "application/vnd.in-toto.completion-v1+json",
    "application/vnd.in-toto.provenance+json",
    "application/json",
    "text/plain",
    "application/octet-stream",
]

BUNDLE_LOOKALIKES = [
    "application/vnd.dev.sigstore.bundle+json;version=0.1",
    "application/vnd.dev.sigstore.bundle+json;version=0.2",
    "application/vnd.dev.sigstore.bundle+json;version=0.3",
    "application/vnd.dev.sigstore.bundle.v0.3+JSON",
    "APPLICATION/VND.DEV.SIGSTORE.BUNDLE.V0.3+JSON",
    " application/vnd.dev.sigstore.bundle.v0.3+json",
    "application/vnd.dev.sigstore.bundle+json; version=0.3",
    "application/vnd.example+json",
]


@pytest.mark.parametrize("payload_type", PAYLOAD_TYPE_LOOKALIKES)
def test_a_second_completion_under_any_payload_type_is_counted_and_refused(
        signatures_verified, payload_type):
    data = PASS + envelope_line(failed_completion(), payload_type) + b"\n"
    parsed = parse(data)
    assert "2 completion lines: at most one is allowed" in parsed.kind_problems
    result = evaluate(level1_inputs(data))
    assert result.outcome == REFUSED
    assert {"STATEMENT_INVALID", "ENVELOPE_INVALID"} <= set(result.codes)


@pytest.mark.parametrize("media_type", BUNDLE_LOOKALIKES)
def test_a_second_completion_in_any_bundle_spelling_is_counted_and_refused(
        signatures_verified, media_type):
    data = PASS + bundle_line(failed_completion(), media_type) + b"\n"
    parsed = parse(data)
    assert "2 completion lines: at most one is allowed" in parsed.kind_problems
    result = evaluate(level1_inputs(data))
    assert result.outcome == REFUSED and "STATEMENT_INVALID" in result.codes


@pytest.mark.parametrize("media_type", BUNDLE_LOOKALIKES[:4])
def test_a_bundle_in_another_spelling_is_refused_even_alone(media_type):
    data = level2_receipt("github")
    outer = json.loads(parse(data).line("completion").raw)
    outer["mediaType"] = media_type
    rest = [line.raw for line in parse(data).lines if line.kind != "completion"]
    rebuilt = b"".join(line + b"\n" for line in
                       [json.dumps(outer, separators=(",", ":")).encode()] + rest)
    result = evaluate(level2_inputs("github", rebuilt))
    assert result.outcome == REFUSED and "ENVELOPE_INVALID" in result.codes


def test_a_line_with_a_foreign_payload_type_and_a_bare_statement_is_counted(signatures_verified):
    forged = failed_completion()
    line = dict(forged)
    line["payloadType"] = "text/plain"
    line["payload"] = base64.b64encode(b"hello").decode()
    line["signatures"] = [{"sig": "dGVzdC1vbmx5"}]
    data = PASS + json.dumps(line).encode() + b"\n"
    parsed = parse(data)
    assert "2 completion lines: at most one is allowed" in parsed.kind_problems
    result = evaluate(level1_inputs(data))
    assert result.outcome == REFUSED and "STATEMENT_INVALID" in result.codes


def test_a_bare_statement_line_is_counted(signatures_verified):
    data = PASS + json.dumps(failed_completion()).encode() + b"\n"
    assert "2 completion lines: at most one is allowed" in parse(data).kind_problems
    assert evaluate(level1_inputs(data)).outcome == REFUSED


def test_an_envelope_and_a_bundle_in_one_line_are_both_read(signatures_verified):
    outer = json.loads(bundle_line(failed_completion(), BUNDLE_V03))
    outer.update(json.loads(envelope_line({"note": "other"}, "application/json")))
    data = PASS + json.dumps(outer).encode() + b"\n"
    parsed = parse(data)
    assert "2 completion lines: at most one is allowed" in parsed.kind_problems
    result = evaluate(level1_inputs(data))
    assert {"STATEMENT_INVALID", "ENVELOPE_INVALID"} <= set(result.codes)


@pytest.mark.parametrize("label,encode_payload", [
    ("url-safe without padding", lambda raw: base64.urlsafe_b64encode(raw).decode().rstrip("=")),
    ("standard with line breaks", lambda raw: "\n".join(
        base64.b64encode(raw).decode()[i:i + 60] for i in range(0, len(base64.b64encode(raw)), 60))),
    ("standard with spaces", lambda raw: " ".join(base64.b64encode(raw).decode())),
])
def test_a_loosely_encoded_payload_is_still_counted(signatures_verified, label, encode_payload):
    raw = json.dumps(failed_completion()).encode()
    envelope = {"payloadType": "application/vnd.in-toto+json", "payload": encode_payload(raw),
                "signatures": [{"sig": "dGVzdC1vbmx5"}]}
    data = PASS + json.dumps(envelope).encode() + b"\n"
    assert "2 completion lines: at most one is allowed" in parse(data).kind_problems, label
    assert evaluate(level1_inputs(data)).outcome == REFUSED


@pytest.mark.parametrize("predicate_type", [
    "HTTPS://zerotrustintelligence.io/ztip/completion/v1",
    "https://ZeroTrustIntelligence.io/ztip/completion/v1",
    "https://zerotrustintelligence.io/ztip/completion/v1 ",
])
def test_a_look_alike_predicate_type_counts_as_its_kind(signatures_verified, predicate_type):
    forged = failed_completion()
    forged["predicateType"] = predicate_type
    data = PASS + envelope_line(forged) + b"\n"
    assert "2 completion lines: at most one is allowed" in parse(data).kind_problems
    assert evaluate(level1_inputs(data)).outcome == REFUSED


def test_a_completion_only_in_a_look_alike_carrier_is_refused(signatures_verified):
    enrollment, completion, acceptance = statements()
    good = receipt(enrollment, completion, acceptance).split(b"\n")
    lines = [good[0], envelope_line(completion, "application/json"), good[2]]
    data = b"".join(line + b"\n" for line in lines)
    assert parse(data).statement("completion") is not None
    result = evaluate(level1_inputs(data))
    assert result.outcome == REFUSED and "ENVELOPE_INVALID" in result.codes


@pytest.mark.parametrize("payload_type", ["application/json", "text/plain",
                                          "application/vnd.example+json"])
def test_a_line_that_decodes_to_no_statement_is_still_ignored(signatures_verified,
                                                              payload_type):
    data = PASS + envelope_line({"note": "an attestation of another kind"}, payload_type) \
        + b"\n"
    parsed = parse(data)
    assert parsed.lines[-1].kind is None and parsed.lines[-1].foreign
    assert parsed.kind_problems == ()
    assert evaluate(level1_inputs(data)).outcome == ACCEPTED


def test_a_bundle_that_holds_no_statement_is_still_ignored(signatures_verified):
    bundle = {"mediaType": "application/vnd.example+json",
              "dsseEnvelope": json.loads(envelope_line({"note": "x"}, "text/plain"))}
    data = PASS + json.dumps(bundle).encode() + b"\n"
    assert parse(data).lines[-1].foreign
    assert evaluate(level1_inputs(data)).outcome == ACCEPTED


def test_an_unknown_in_toto_statement_in_the_exact_carrier_is_still_ignored(signatures_verified):
    other = {"_type": "https://in-toto.io/Statement/v1",
             "subject": [{"digest": {"sha256": "ab" * 32}}],
             "predicateType": "https://example.org/other/v1", "predicate": {}}
    data = PASS + envelope_line(other) + b"\n"
    assert parse(data).lines[-1].kind is None
    assert evaluate(level1_inputs(data)).outcome == ACCEPTED


def test_an_unknown_in_toto_statement_in_a_look_alike_carrier_is_refused(signatures_verified):
    other = {"_type": "https://in-toto.io/Statement/v1",
             "subject": [{"digest": {"sha256": "ab" * 32}}],
             "predicateType": "https://example.org/other/v1", "predicate": {}}
    data = PASS + envelope_line(other, "application/json") + b"\n"
    result = evaluate(level1_inputs(data))
    assert result.outcome == REFUSED and "ENVELOPE_INVALID" in result.codes


def test_the_document_lists_every_carrier():
    text = (DOCS / "receipt-file.md").read_text("utf-8")
    assert "## Carriers a verifier recognises" in text
    for carrier in ("application/vnd.in-toto.<predicate>+json",
                    "application/vnd.dev.sigstore.bundle+json;version=0.1",
                    "application/vnd.dev.sigstore.bundle+json;version=0.2",
                    "application/vnd.dev.sigstore.bundle+json;version=0.3",
                    "application/vnd.dev.sigstore.bundle.v0.3+json",
                    "bare statement", "URL-safe", "letter case"):
        assert carrier in text, carrier


# -- known-kind lines the binding does not use are refused ----------------------------------

def test_a_witness_line_on_a_level_1_receipt_is_refused(signatures_verified):
    witness = parse(level2_receipt("plane-witnessed")).line("witness").raw
    data = PASS + witness + b"\n"
    result = evaluate(level1_inputs(data))
    assert result.outcome == REFUSED and "STATEMENT_INVALID" in result.codes
    assert any("witness" in r.detail for r in result.results if r.rule == "R0")


@pytest.mark.parametrize("case", ["github", "public-good"])
@pytest.mark.parametrize("stray", ["enrollment", "witness"])
def test_a_stray_line_on_a_certificate_route_receipt_is_refused(signatures_verified, case,
                                                                stray):
    line = (parse(PASS).line("enrollment").raw if stray == "enrollment"
            else parse(level2_receipt("plane-witnessed")).line("witness").raw)
    data = level2_receipt(case) + line + b"\n"
    result = evaluate(level2_inputs(case, data))
    assert result.outcome == REFUSED and "STATEMENT_INVALID" in result.codes
    assert any(stray in r.detail for r in result.results if r.rule == "R0")


def test_an_enrollment_line_on_a_plane_witnessed_receipt_is_refused(signatures_verified):
    data = level2_receipt("plane-witnessed") + parse(PASS).line("enrollment").raw + b"\n"
    result = evaluate(level2_inputs("plane-witnessed", data))
    assert result.outcome == REFUSED and "STATEMENT_INVALID" in result.codes


@pytest.mark.parametrize("case", ["github", "public-good", "plane-witnessed"])
def test_each_level_2_pass_is_still_accepted(signatures_verified, case):
    assert evaluate(level2_inputs(case)).outcome == ACCEPTED


# -- a negative window --------------------------------------------------------------------

@pytest.mark.parametrize("start,ok", [
    ("2026-12-03T14:31:02Z", True),     # before the work and the checks
    ("2026-12-03T15:02:11Z", True),     # exactly when the check run started
    ("2026-12-03T15:02:12Z", False),    # after the check run started
    ("2026-12-03T15:04:40Z", False),    # when it finished: an empty window
    ("2026-12-03T15:04:41Z", False),    # after it finished: a negative window
])
def test_r21_a_session_that_starts_after_the_check_run_began_is_refused(start, ok):
    _, completion, acceptance = statements()
    completion = copy.deepcopy(completion)
    completion["predicate"]["enforcement"]["coveredFrom"] = "2026-12-03T14:00:00Z"
    acceptance = copy.deepcopy(acceptance)
    acceptance["predicate"][SESSION_EXTENSION]["startedOn"] = start
    result = rules.r21_enforcement(completion, contracts=contracts(), acceptance=acceptance,
                                   repository=REPO, plane_id=PLANE)
    if ok:
        assert result.status == rules.OK, result
        start_at, end_at = result.facts["window"]
        assert start_at <= end_at
    else:
        assert result.status == rules.REFUSED, result
        assert result.codes == ("ENFORCEMENT_NOT_CONTINUOUS",)


# -- level 2: the commit as the acceptance recorded it ------------------------------------

def r29(case="github", acceptance=None, **kwargs):
    parsed = parse(level2_receipt(case))
    kwargs.setdefault("certificate", level2_certificate(case))
    return rules.r29_run(parsed.statement("completion"),
                         acceptance=acceptance or parsed.statement("acceptance"), **kwargs)


@pytest.mark.parametrize("case", ["github", "public-good"])
def test_every_level_2_acceptance_records_the_certificates_commit(case):
    parsed = parse(level2_receipt(case))
    completion, acceptance = parsed.statement("completion"), parsed.statement("acceptance")
    assert acceptance["predicate"][RUN_EXTENSION]["commit"] == \
        completion["predicate"]["source"]["commit"]


def test_the_acceptance_schema_requires_the_commit_with_the_run():
    acceptance = copy.deepcopy(parse(level2_receipt("github")).statement("acceptance"))
    assert schema.validate("acceptance", acceptance) == []
    del acceptance["predicate"][RUN_EXTENSION]["commit"]
    assert schema.validate("acceptance", acceptance)


@pytest.mark.parametrize("case", ["github", "public-good"])
def test_r29_holds_offline_without_the_auditors_commit(case):
    result = r29(case, commit=None)
    assert result.status == rules.OK, result


def test_r29_the_acceptances_commit_must_be_the_certificates():
    acceptance = copy.deepcopy(parse(level2_receipt("github")).statement("acceptance"))
    acceptance["predicate"][RUN_EXTENSION]["commit"] = "0" * 40
    result = r29(acceptance=acceptance, commit=None)
    assert result.status == rules.REFUSED and "SUBJECT_MISMATCH" in result.codes


def test_r29_an_acceptance_without_the_commit_is_refused():
    acceptance = copy.deepcopy(parse(level2_receipt("github")).statement("acceptance"))
    del acceptance["predicate"][RUN_EXTENSION]["commit"]
    result = r29(acceptance=acceptance, commit=None)
    assert result.status == rules.REFUSED and "SUBJECT_MISMATCH" in result.codes


def test_r29_a_commit_the_auditor_supplies_is_still_compared():
    assert r29(commit="0" * 40).codes == ("SUBJECT_MISMATCH",)
    commit = parse(level2_receipt("github")).statement("completion")["predicate"]["source"][
        "commit"]
    assert r29(commit=commit).status == rules.OK


@pytest.mark.parametrize("case", ["github", "public-good", "plane-witnessed"])
def test_a_level_2_pass_is_accepted_from_the_receipt_contract_and_anchors_alone(
        signatures_verified, case):
    result = evaluate(level2_inputs(case, commit=None))
    assert result.outcome == ACCEPTED, [(r.rule, r.status, r.detail) for r in result.results
                                        if r.status != rules.OK]


def test_the_documents_say_which_commit_a_pull_request_needs():
    text = (DOCS / "acceptance-rules.md").read_text("utf-8")
    assert "test-merge commit" in text
    assert "What this gives up" in text


def test_a_bundle_carries_only_a_certificate_route_completion(signatures_verified):
    enrollment, completion, acceptance = statements()
    good = receipt(enrollment, completion, acceptance).split(b"\n")
    lines = [good[0], bundle_line(completion, BUNDLE_V03), good[2]]
    data = b"".join(line + b"\n" for line in lines)
    result = evaluate(level1_inputs(data))
    assert result.outcome == REFUSED and "ENVELOPE_INVALID" in result.codes
    assert any("certificate route" in r.detail for r in result.results if r.rule == "R1")


def test_a_completion_hidden_in_a_line_that_is_not_strict_json_still_counts(signatures_verified):
    # Duplicate member names make the line fail the strict reader, but a lenient
    # reader still finds the completion in it: it counts, and the line is refused.
    hidden = envelope_line(failed_completion())
    line = hidden.replace(b'{"payloadType":', b'{"payloadType":"text/plain","payloadType":', 1)
    data = PASS + line + b"\n"
    parsed = parse(data)
    assert parsed.lines[-1].kind is None and parsed.lines[-1].kinds == ("completion",)
    assert "2 completion lines: at most one is allowed" in parsed.kind_problems
    result = evaluate(level1_inputs(data))
    assert {"STATEMENT_INVALID", "ENVELOPE_INVALID"} <= set(result.codes)


def test_two_completions_in_one_line_both_count(signatures_verified):
    outer = json.loads(bundle_line(failed_completion(), BUNDLE_V03))
    outer.update(failed_completion())
    data = PASS + json.dumps(outer).encode() + b"\n"
    parsed = parse(data)
    assert parsed.lines[-1].kinds == ("completion", "completion")
    assert "3 completion lines: at most one is allowed" in parsed.kind_problems
    assert evaluate(level1_inputs(data)).outcome == REFUSED
