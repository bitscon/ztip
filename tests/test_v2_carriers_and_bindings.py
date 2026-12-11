"""Carriers, bindings, enforcement evidence and the level-2 commit, each pinned by
a test.

* R21 refuses an enforcement block from an issuer that is not a gate: only a
  completion bound by plane enrollment can carry one. A contract that requires
  runtime enforcement is therefore unsatisfiable at level 2 for now, and the
  documents say so.
* The receipt reader reads only the two exact carriers (RF-10): every other
  line a standard in-toto or Sigstore reader would take is refused, never
  ignored, and nothing in it is read or counted. Only an unknown statement in
  the exact envelope is ignored; a statement in a payload only a lenient base64
  reader decodes still counts (RF-2).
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
from ztip.v2 import certificates, rules, schema  # noqa: E402
from ztip.v2.model import (  # noqa: E402
    CertificateIdentity, ContractHistory, ContractVersion, JudgedRepository,
)
from ztip.v2.receipt import parse  # noqa: E402
from ztip.v2.statements import RUN_EXTENSION, SESSION_EXTENSION  # noqa: E402
from ztip.v2.verdict import ACCEPTED, REFUSED, Inputs, evaluate  # noqa: E402


@pytest.fixture(autouse=True)
def placeholder_leaf_read(monkeypatch):
    """The examples carry a test-only placeholder where the certificate goes
    (receipt-file.md), and a verifier refuses it at stage 2 (VF-10). These tests judge what
    the level 2 rules make of the certificate claims given beside it, so the stage 2 leaf
    check is left out here; test_v2_bundle_profile holds the placeholder refused."""
    monkeypatch.setattr(certificates, "stage_two_check", lambda bundle, **_: None)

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


#: Verification material in the bundle profile (RF-13, the timestamp form): test-only
#: values, never verified here.
MATERIAL = {"certificate": {"rawBytes": "dGVzdC1vbmx5"},
            "timestampVerificationData": {"rfc3161Timestamps": [
                {"signedTimestamp": "dGVzdC1vbmx5"}]}}


def bundle_line(statement, media_type, payload_type="application/vnd.in-toto+json"):
    bundle = {"mediaType": media_type,
              "verificationMaterial": MATERIAL,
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


# -- only the two exact carriers are read (RF-10) ------------------------------------------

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


def refused_unread(data, codes=("ENVELOPE_INVALID",)):
    """The last line is refused, nothing in it is read or counted, and the rest of the
    receipt is judged as it stands (RF-10, RF-11)."""
    parsed = parse(data)
    last = parsed.lines[-1]
    assert last.envelope_problems, "the line is not refused"
    assert last.statement is None and last.kind is None and last.kinds == ()
    assert parsed.kind_problems == ()
    result = evaluate(level1_inputs(data))
    assert result.outcome == REFUSED
    assert tuple(result.codes) == codes, result.codes


@pytest.mark.parametrize("payload_type", PAYLOAD_TYPE_LOOKALIKES)
def test_a_completion_under_any_other_payload_type_is_refused_unread(signatures_verified,
                                                                    payload_type):
    refused_unread(PASS + envelope_line(failed_completion(), payload_type) + b"\n")


@pytest.mark.parametrize("media_type", BUNDLE_LOOKALIKES)
def test_a_completion_in_any_other_bundle_spelling_is_refused_unread(signatures_verified,
                                                                    media_type):
    refused_unread(PASS + bundle_line(failed_completion(), media_type) + b"\n")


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


def test_envelope_members_beside_a_bare_statement_are_refused_unread(signatures_verified):
    line = dict(failed_completion())
    line["payloadType"] = "text/plain"
    line["payload"] = base64.b64encode(b"hello").decode()
    line["signatures"] = [{"sig": "dGVzdC1vbmx5"}]
    refused_unread(PASS + json.dumps(line).encode() + b"\n")


def test_a_bare_statement_line_is_refused_unread(signatures_verified):
    refused_unread(PASS + json.dumps(failed_completion()).encode() + b"\n")


def test_an_envelope_and_a_bundle_in_one_line_are_refused_unread(signatures_verified):
    outer = json.loads(bundle_line(failed_completion(), BUNDLE_V03))
    outer.update(json.loads(envelope_line({"note": "other"}, "application/json")))
    refused_unread(PASS + json.dumps(outer).encode() + b"\n")


@pytest.mark.parametrize("label,extra", [
    ("a dsse_envelope beside an envelope", {"dsse_envelope": {"payload": "AA=="}}),
    ("one more envelope member", {"note": 1}),
    ("a predicate_type beside an envelope", {"predicate_type": "x"}),
])
def test_an_envelope_with_a_member_of_its_own_and_another_is_refused(signatures_verified,
                                                                     label, extra):
    other = {"_type": "https://in-toto.io/Statement/v1",
             "subject": [{"digest": {"sha256": "ab" * 32}}],
             "predicateType": "https://example.org/other/v1", "predicate": {}}
    obj = json.loads(envelope_line(other))
    obj.update(extra)
    refused_unread(PASS + json.dumps(obj).encode() + b"\n")


def test_a_signature_entry_with_a_member_of_its_own_and_another_is_refused(
        signatures_verified):
    obj = json.loads(envelope_line({"_type": "https://in-toto.io/Statement/v1",
                                    "predicateType": "https://example.org/other/v1"}))
    obj["signatures"][0]["note"] = 1
    refused_unread(PASS + json.dumps(obj).encode() + b"\n")


@pytest.mark.parametrize("extra", [{"predicate_type": "x"}, {"note": 1},
                                   {"Predicate_Type": "x"}])
def test_a_statement_with_a_member_outside_the_in_toto_four_is_refused(signatures_verified,
                                                                      extra):
    statement = dict(failed_completion(), **extra)
    refused_unread(PASS + envelope_line(statement) + b"\n")


@pytest.mark.parametrize("text", ['{"payload":"AA=="}', '{"payload":5}', '{"payload":null}',
                                  '{"payload":"!!"}', '{"signatures":[]}',
                                  '{"signatures":null}', '{"dsseEnvelope":{}}',
                                  '{"payloadType":"application/vnd.in-toto+json"}'])
def test_half_an_envelope_is_refused_unread(signatures_verified, text):
    refused_unread(PASS + text.encode() + b"\n")


@pytest.mark.parametrize("payload", [b"{}", b"[1]", b"not json", b'{"predicate-Type":"x"}'])
def test_an_exact_bundle_whose_envelope_holds_no_statement_is_refused(signatures_verified,
                                                                      payload):
    envelope = {"payloadType": "application/vnd.in-toto+json",
                "payload": base64.b64encode(payload).decode(),
                "signatures": [{"sig": "dGVzdC1vbmx5"}]}
    data = PASS + json.dumps({"mediaType": BUNDLE_V03, "dsseEnvelope": envelope,
                              "verificationMaterial": MATERIAL}).encode() + b"\n"
    parsed = parse(data)
    assert parsed.lines[-1].kinds == () and parsed.lines[-1].statement is None
    code = "ENVELOPE_INVALID" if b"-" in payload else "STATEMENT_INVALID"
    assert tuple(evaluate(level1_inputs(data)).codes) == (code,)


@pytest.mark.parametrize("label,encode_payload", [
    ("url-safe without padding", lambda raw: base64.urlsafe_b64encode(raw).decode().rstrip("=")),
    ("standard with line breaks", lambda raw: "\n".join(
        base64.b64encode(raw).decode()[i:i + 60] for i in range(0, len(base64.b64encode(raw)), 60))),
    ("standard with spaces", lambda raw: " ".join(base64.b64encode(raw).decode())),
])
def test_a_loosely_encoded_payload_is_refused_unread(signatures_verified, label, encode_payload):
    # RF-2: only padded, canonical base64 is read. Any other form refuses the line at stage 2,
    # and the FAILED completion in it is not counted (AR-12).
    raw = json.dumps(failed_completion()).encode()
    if len(raw) % 3 == 0:   # so that its base64 is padded, and the loose form differs
        raw += b" "
    assert encode_payload(raw) != base64.b64encode(raw).decode(), label
    envelope = {"payloadType": "application/vnd.in-toto+json", "payload": encode_payload(raw),
                "signatures": [{"sig": "dGVzdC1vbmx5"}]}
    data = PASS + json.dumps(envelope).encode() + b"\n"
    parsed = parse(data)
    assert parsed.kind_problems == () and parsed.lines[-1].statement is None, label
    assert tuple(evaluate(level1_inputs(data)).codes) == ("ENVELOPE_INVALID",)


COMPLETION_TYPE = "https://zerotrustintelligence.io/ztip/completion/v1"


@pytest.mark.parametrize("predicate_type", [
    "HTTPS://zerotrustintelligence.io/ztip/completion/v1",
    "https://ZeroTrustIntelligence.io/ztip/completion/v1",
    COMPLETION_TYPE + " ",
    " " + COMPLETION_TYPE,
    COMPLETION_TYPE + "\x1f",
    COMPLETION_TYPE + "\x1c",
    COMPLETION_TYPE + "\x00",
    COMPLETION_TYPE + "\x7f",
    COMPLETION_TYPE + "\u200b",
    COMPLETION_TYPE.replace("zerotrust", "zerotru\ufb06"),
    COMPLETION_TYPE.replace("intelligence", "\u0130ntelligence"),
    COMPLETION_TYPE.replace("intelligence", "\u0131ntelligence"),
    "\uff48" + COMPLETION_TYPE[1:],
    "https://zerotrustintelligence.io/ztip/revocations/v1",
])
def test_a_predicate_type_not_exactly_known_is_refused_and_not_counted(signatures_verified,
                                                                       predicate_type):
    # RF-12: compared byte for byte, no folding, no trimming; the line is refused and the
    # FAILED completion in it counts for nothing.
    forged = failed_completion()
    forged["predicateType"] = predicate_type
    data = PASS + envelope_line(forged) + b"\n"
    parsed = parse(data)
    assert parsed.kind_problems == ()
    assert parsed.lines[-1].kind is None and parsed.lines[-1].statement is None
    assert any("RF-12" in p for p in parsed.lines[-1].envelope_problems)
    result = evaluate(level1_inputs(data))
    assert result.outcome == REFUSED and tuple(result.codes) == ("ENVELOPE_INVALID",)


def test_a_completion_only_in_another_carrier_is_not_read(signatures_verified):
    enrollment, completion, acceptance = statements()
    good = receipt(enrollment, completion, acceptance).split(b"\n")
    lines = [good[0], envelope_line(completion, "application/json"), good[2]]
    data = b"".join(line + b"\n" for line in lines)
    assert parse(data).statement("completion") is None
    result = evaluate(level1_inputs(data))
    assert result.outcome == REFUSED
    # The refused line is a stage 3 fault; the missing completion (stage 4) is not reported.
    assert tuple(result.codes) == ("ENVELOPE_INVALID",)


@pytest.mark.parametrize("payload_type", ["application/json", "text/plain",
                                          "application/vnd.example+json"])
def test_a_line_of_another_payload_type_is_refused_never_ignored(signatures_verified,
                                                                 payload_type):
    refused_unread(PASS + envelope_line({"note": "an attestation of another kind"},
                                        payload_type) + b"\n")


def test_a_bundle_of_another_media_type_that_holds_no_statement_is_refused(
        signatures_verified):
    bundle = {"mediaType": "application/vnd.example+json",
              "dsseEnvelope": json.loads(envelope_line({"note": "x"}, "text/plain"))}
    refused_unread(PASS + json.dumps(bundle).encode() + b"\n")


def test_an_unknown_in_toto_statement_in_the_exact_carrier_is_refused(signatures_verified):
    # RF-12: a receipt holds only the line kinds the documents list.
    other = {"_type": "https://in-toto.io/Statement/v1",
             "subject": [{"digest": {"sha256": "ab" * 32}}],
             "predicateType": "https://example.org/other/v1", "predicate": {}}
    data = PASS + envelope_line(other) + b"\n"
    assert parse(data).lines[-1].kind is None and parse(data).lines[-1].statement is None
    result = evaluate(level1_inputs(data))
    assert result.outcome == REFUSED and tuple(result.codes) == ("ENVELOPE_INVALID",)


def test_a_payload_type_with_a_control_character_is_refused(signatures_verified):
    data = PASS + envelope_line(failed_completion(),
                                "application/vnd.in-toto+json\x1f") + b"\n"
    parsed = parse(data)
    assert parsed.kind_problems == () and parsed.lines[-1].statement is None
    assert "outside 0x21 to 0x7E" in parsed.lines[-1].envelope_problems[0]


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
    assert result.outcome == REFUSED and tuple(result.codes) == ("ENVELOPE_INVALID",)
    assert any("oidc-certificate" in r.detail for r in result.results if r.rule == "R1")


def test_a_line_that_is_not_strict_json_is_refused_unread(signatures_verified):
    # Duplicate member names make the line fail the strict reader; nothing a lenient
    # reader would find in it is read or counted (RF-10).
    hidden = envelope_line(failed_completion())
    line = hidden.replace(b'{"payloadType":', b'{"payloadType":"text/plain","payloadType":', 1)
    refused_unread(PASS + line + b"\n")


def test_two_carriers_in_one_line_are_refused_unread(signatures_verified):
    outer = json.loads(bundle_line(failed_completion(), BUNDLE_V03))
    outer.update(failed_completion())
    refused_unread(PASS + json.dumps(outer).encode() + b"\n")
