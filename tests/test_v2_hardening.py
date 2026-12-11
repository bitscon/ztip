"""Hardening of the verifier: each test pins one property.

* The plane's session record must name the judged repository and the expected
  plane (R21).
* R19 without the verifier's clock is "not checked", never ok, so the verdict
  cannot be ACCEPTED without it.
* The judged repository's numeric id is compared wherever a contract carries
  one, at every level.
* Strict JSON: a number that does not round-trip to a finite value is refused;
  the depth limit is exact on both sides; member names equal after case folding
  are refused.
* A DSSE line whose payload type is not in-toto is ignored: it can never count
  as an enrollment, a completion or an acceptance, and a near-miss spelling of
  the in-toto type is refused, so no reader can count it either.
* A ContractVersion can only be built from the exact bytes its digest names.
* The verdict carries the covered work window, from the plane-recorded session
  start to the end of the check run.
"""

import base64
import dataclasses
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from _v2_receipts import (  # noqa: E402
    CONTRACT_BYTES, EXAMPLES, OTHER_PLANE, PLANE, REPO, TREE, ZTIP, contracts, encode,
    receipt, statements,
)
from ztip.v2 import jsonio, rules, schema  # noqa: E402
from ztip.v2.model import (  # noqa: E402
    ContractHistory, ContractVersion, JudgedRepository, SessionRecord,
)
from ztip.v2.receipt import parse  # noqa: E402
from ztip.v2.verdict import (  # noqa: E402
    ACCEPTED, INCOMPLETE, PARTIAL, REFUSED, Inputs, evaluate,
)

SESSION_START = datetime(2026, 12, 3, 14, 31, 2, tzinfo=timezone.utc)
FINISHED = datetime(2026, 12, 3, 15, 4, 40, tzinfo=timezone.utc)
NOW = datetime(2026, 12, 3, 15, 5, 0, tzinfo=timezone.utc)
PASS = (EXAMPLES / "receipt-level-1-pass.intoto.jsonl").read_bytes()


@pytest.fixture()
def signatures_verified(monkeypatch):
    def holds(rule):
        return lambda **_: rules.RuleResult(rule, rules.OK)
    monkeypatch.setattr(rules, "r2_signatures", holds("R2"))
    monkeypatch.setattr(rules, "r3_key_status", holds("R3"))
    monkeypatch.setattr(rules, "r22_acceptance_signature", holds("R22.signature"))


def inputs(data=PASS, **kwargs):
    kwargs.setdefault("repository", REPO)
    kwargs.setdefault("plane_id", PLANE)
    kwargs.setdefault("contracts", contracts())
    kwargs.setdefault("tree", TREE)
    kwargs.setdefault("now", NOW)
    return Inputs(receipt=data, **kwargs)


def session(**changes):
    session_id = statements()[1]["predicate"]["enforcement"]["session"]
    record = SessionRecord(session_id, PLANE, REPO.name, SESSION_START)
    return record._replace(**changes)


# -- the session record names the judged repository and the expected plane ----------

def _completion():
    return statements()[1]


def test_r21_a_session_record_for_the_judged_repository_and_plane_holds():
    result = rules.r21_enforcement(_completion(), contracts=contracts(),
                                   session_record=session(), repository=REPO,
                                   plane_id=PLANE)
    assert result.ok, result


@pytest.mark.parametrize("label,record,repository,plane", [
    ("record for another repository", {"repository": "other/repo"}, REPO, PLANE),
    ("record from another plane", {"plane_id": OTHER_PLANE}, REPO, PLANE),
    ("no judged repository given", {}, None, PLANE),
    ("no expected plane given", {}, REPO, None),
])
def test_r21_a_session_record_for_anything_else_is_refused(label, record, repository, plane):
    result = rules.r21_enforcement(_completion(), contracts=contracts(),
                                   session_record=session(**record), repository=repository,
                                   plane_id=plane)
    assert result.status == rules.REFUSED, label
    assert result.codes == ("ENFORCEMENT_EVIDENCE_MISSING",)


def test_the_verdict_refuses_a_session_record_for_another_repository(signatures_verified):
    result = evaluate(inputs(session_record=session(repository="other/repo")))
    assert result.outcome == REFUSED
    assert "ENFORCEMENT_EVIDENCE_MISSING" in result.codes


# -- R19 without the verifier's clock -------------------------------------------------

def test_r19_without_the_verifiers_clock_is_not_checked():
    t = datetime(2026, 12, 3, 15, 4, 43, tzinfo=timezone.utc)
    nonce = datetime(2026, 12, 3, 15, 1, 0, tzinfo=timezone.utc)
    result = rules.r19_times(_completion(), nonce_issued_at=nonce, time_verified=t)
    assert result.status == rules.NOT_CHECKED
    assert rules.r19_times(_completion(), nonce_issued_at=nonce, time_verified=t,
                           now=NOW).ok
    unreadable = rules.r19_times(_completion(), nonce_issued_at=nonce, time_verified=t,
                                 now=datetime(2026, 12, 3, 15, 5))
    assert unreadable.status == rules.NOT_CHECKED


def test_without_the_verifiers_clock_the_verdict_is_never_accepted(signatures_verified):
    result = evaluate(inputs(now=None))
    assert result.outcome == INCOMPLETE and "R19" in result.not_checked
    assert evaluate(inputs(now=None), partial=True).outcome == PARTIAL
    assert evaluate(inputs()).outcome == ACCEPTED


# -- the judged repository's numeric id at every level --------------------------------

def _r7(repository, contract_doc=None):
    history = contracts(contract_doc) if contract_doc else contracts()
    receipt_ = parse(PASS)
    return rules.r7_repository_binding(
        receipt_.statement("completion"), repository=repository, plane_id=PLANE,
        enrollment=receipt_.statement("enrollment"),
        enrollment_digest=receipt_.digest("enrollment"), contracts=history)


def test_r7_level_1_with_the_contracts_id_holds():
    assert _r7(REPO).ok


def test_r7_level_1_refuses_an_id_other_than_the_contracts():
    result = _r7(REPO._replace(id="999999"))
    assert result.status == rules.REFUSED
    assert result.codes == ("REPOSITORY_MISMATCH",)
    assert "id" in result.detail


def test_r7_level_1_without_a_judged_id_does_not_compare_the_contracts():
    """Below level 2 the judged id is optional: without it the contract's id is not
    compared, and the report says the repository was not checked by its id."""
    assert _r7(REPO._replace(id=None)).ok


def test_r7_level_1_a_contract_without_an_id_compares_none():
    doc = json.loads(CONTRACT_BYTES)
    del doc["repository"]["id"]
    assert _r7(REPO._replace(id="999999"), doc).ok


def test_the_documents_say_which_levels_carry_a_repository_id():
    text = (REPO_ROOT / "docs" / "v2" / "contract-terms-v1.md").read_text("utf-8")
    assert "Which statements carry a repository id" in text


# -- strict JSON: numbers, depth, case-folded member names ----------------------------

@pytest.mark.requirement("RF-5")
@pytest.mark.parametrize("text", [
    "1e400", "-1e400", "1E400", "1.5e309", "1e-400", "-1e-400", "0.1e-999",
    "9007199254740992", "-9007199254740992", "123456789012345678901234567890",
])
def test_a_number_that_does_not_round_trip_to_a_finite_value_is_refused(text):
    with pytest.raises(jsonio.JSONFormatError, match="number"):
        jsonio.loads('{"x": %s}' % text)


@pytest.mark.parametrize("text,value", [
    ("1e308", 1e308), ("0", 0), ("0.0", 0.0), ("0e5", 0.0), ("2.5e-3", 0.0025),
    ("9007199254740991", 9007199254740991), ("-9007199254740991", -9007199254740991),
    ("5e-324", 5e-324),
])
def test_finite_numbers_are_read(text, value):
    assert jsonio.loads('{"x": %s}' % text)["x"] == value


@pytest.mark.requirement("RF-5")
@pytest.mark.parametrize("text", ["-0", "-0.0", "-0e5", "-0.000", "-0E-3"])
def test_a_zero_written_with_a_minus_sign_is_refused(text):
    with pytest.raises(jsonio.JSONFormatError, match="minus sign"):
        jsonio.loads('{"x": %s}' % text)


def _nested(depth, opener="[", closer="]"):
    return opener * depth + closer * depth


#: The depth limit the documents state, written here and not read from the code under
#: test: a test that reads the constant it checks cannot fail when the constant is wrong.
DEPTH_LIMIT = 64


@pytest.mark.requirement("RF-6")
@pytest.mark.parametrize("opener,closer,leaf", [("[", "]", ""), ("[", "]", "1"),
                                                ('{"a":', "}", None)])
def test_the_depth_limit_is_exact_on_both_sides(opener, closer, leaf):
    def doc(depth):
        if leaf is None:
            return '{"a":' * (depth - 1) + "{}" + "}" * (depth - 1)
        return opener * depth + leaf + closer * depth
    jsonio.loads(doc(DEPTH_LIMIT))
    with pytest.raises(jsonio.JSONFormatError, match="nested"):
        jsonio.loads(doc(DEPTH_LIMIT + 1))


def test_the_schema_validator_uses_the_same_exact_depth_limit():
    assert schema.MAX_DEPTH == DEPTH_LIMIT
    _, completion, _ = statements()

    def with_extra(depth):
        value = []
        for _ in range(depth - 3):
            value = [value]
        completion["predicate"]["extra"] = value   # root, predicate, then depth - 2 arrays
        return completion
    assert jsonio.nesting(with_extra(DEPTH_LIMIT)) == DEPTH_LIMIT
    assert schema.validate("completion", with_extra(DEPTH_LIMIT)) == []
    assert any("nested" in p for p in schema.validate("completion",
                                                      with_extra(DEPTH_LIMIT + 1)))


@pytest.mark.requirement("RF-4")
@pytest.mark.parametrize("text", [
    '{"result": "PASSED", "Result": "FAILED"}',
    '{"a": {"sha256": "x", "SHA256": "y"}}',
    '{"strasse": 1, "STRASSE": 2}',
])
def test_member_names_equal_after_case_folding_are_refused(text):
    with pytest.raises(jsonio.JSONFormatError, match="case"):
        jsonio.loads(text)


@pytest.mark.requirement("RF-4")
@pytest.mark.parametrize("text", [
    '{"k": 1, "\\u212a": 2}',
    '{"ss": 1, "\\u00df": 2}',
    '{"s": 1, "\\u017f": 2}',
    '{"stra\\u00dfe": 1, "STRASSE": 2}',
])
def test_names_equal_only_under_unicode_folding_are_two_names(text):
    # RF-4 ignores ASCII letter case only; a name outside printable ASCII is RF-9's to
    # refuse (ENVELOPE_INVALID), not a duplicate here.
    assert len(jsonio.loads(text)) == 2


def test_distinct_member_names_are_read():
    assert jsonio.loads('{"a": 1, "b": 2, "ab": 3}') == {"a": 1, "b": 2, "ab": 3}


def test_the_documents_say_a_verifier_must_refuse_case_folded_names_and_odd_numbers():
    text = (REPO_ROOT / "docs" / "v2" / "receipt-file.md").read_text("utf-8")
    assert "equal when ASCII letter\n  case is ignored" in text
    assert "MUST refuse" in text
    assert "does not round-trip to a finite" in text


# -- a DSSE line that is not in-toto is ignored ---------------------------------------

def _line(statement, payload_type):
    envelope = {"payloadType": payload_type,
                "payload": base64.b64encode(json.dumps(statement).encode()).decode(),
                "signatures": [{"keyid": "test-only", "sig": "dGVzdC1vbmx5"}]}
    return json.dumps(envelope, separators=(",", ":")).encode()


@pytest.mark.parametrize("payload_type", ["application/json", "text/plain",
                                          "application/vnd.example+json"])
def test_a_line_with_another_payload_type_is_refused(signatures_verified, payload_type):
    extra = _line({"note": "an attestation of another kind"}, payload_type)
    data = PASS + extra + b"\n"
    parsed = parse(data)
    assert [line.kind for line in parsed.lines] == ["enrollment", "completion", "acceptance",
                                                    None]
    assert parsed.framing_problems == () and parsed.kind_problems == ()
    assert parsed.lines[-1].envelope_problems
    result = evaluate(inputs(data))
    assert result.outcome == REFUSED and tuple(result.codes) == ("ENVELOPE_INVALID",)


def test_a_second_completion_cannot_be_smuggled_in_under_another_payload_type(
        signatures_verified):
    # The line is not the exact carrier: it is refused and nothing in it is read, so
    # the receipt is refused and never judged on the hidden completion (RF-10).
    _, completion, _ = statements()
    forged = json.loads(json.dumps(completion))
    forged["predicate"]["result"] = "FAILED"
    forged["predicate"]["reasonCodes"] = ["VERIFY_FAILED"]
    data = PASS + _line(forged, "application/json") + b"\n"
    parsed = parse(data)
    assert parsed.statement("completion")["predicate"]["result"] == "PASSED"
    result = evaluate(inputs(data))
    assert result.outcome == REFUSED and tuple(result.codes) == ("ENVELOPE_INVALID",)


def test_a_completion_under_another_payload_type_is_refused(signatures_verified):
    enrollment, completion, acceptance = statements()
    lines = [encode(json.dumps(enrollment).encode()),
             _line(completion, "application/json"),
             encode(json.dumps(acceptance).encode())]
    data = b"".join(line + b"\n" for line in lines)
    assert parse(data).line("completion") is None
    assert parse(data).lines[1].envelope_problems
    result = evaluate(inputs(data))
    assert result.outcome == REFUSED and "ENVELOPE_INVALID" in result.codes


@pytest.mark.parametrize("payload_type", [
    "application/vnd.in-toto+JSON", "Application/vnd.in-toto+json",
    "application/vnd.in-toto+json; charset=utf-8", " application/vnd.in-toto+json",
    "application/vnd.in-toto+json ",
])
def test_a_near_miss_of_the_in_toto_type_is_refused_not_ignored(signatures_verified,
                                                               payload_type):
    _, completion, _ = statements()
    data = PASS + _line(completion, payload_type) + b"\n"
    result = evaluate(inputs(data))
    assert result.outcome == REFUSED and "ENVELOPE_INVALID" in result.codes


@pytest.mark.parametrize("envelope", [
    {"payload": "e30=", "signatures": [{"sig": "eA=="}]},
    {"payloadType": 7, "payload": "e30=", "signatures": [{"sig": "eA=="}]},
])
def test_a_line_with_no_payload_type_string_is_still_refused(envelope):
    data = PASS + json.dumps(envelope).encode() + b"\n"
    assert "ENVELOPE_INVALID" in evaluate(inputs(data)).codes


# -- ContractVersion only from its bytes ------------------------------------------------

def test_a_contract_version_cannot_be_built_by_hand():
    terms = ContractVersion.from_bytes(CONTRACT_BYTES).terms
    with pytest.raises(TypeError):
        ContractVersion("v7", "0" * 64, terms)
    with pytest.raises(TypeError):
        ContractVersion(version="v7", digest="0" * 64, terms=terms)


def test_a_contract_version_cannot_be_rebuilt_with_other_terms():
    one = ContractVersion.from_bytes(CONTRACT_BYTES)
    doc = json.loads(CONTRACT_BYTES)
    doc["checks"] = []
    other = ContractVersion.from_bytes(json.dumps(doc).encode())
    with pytest.raises((TypeError, AttributeError, dataclasses.FrozenInstanceError)):
        dataclasses.replace(one, terms=other.terms)
    with pytest.raises((AttributeError, dataclasses.FrozenInstanceError)):
        one.terms = other.terms
    with pytest.raises((AttributeError, dataclasses.FrozenInstanceError)):
        one.digest = other.digest


def test_from_bytes_derives_the_digest_and_terms_from_the_same_bytes():
    import hashlib
    version = ContractVersion.from_bytes(CONTRACT_BYTES, number=7, version="v7")
    assert version.digest == hashlib.sha256(CONTRACT_BYTES).hexdigest()
    assert version.terms.repository_name == json.loads(CONTRACT_BYTES)["repository"]["name"]
    assert (version.number, version.version) == (7, "v7")
    assert version == ContractVersion.from_bytes(CONTRACT_BYTES, number=7, version="v7")


def test_the_only_public_constructor_is_from_bytes():
    public = [name for name in vars(ContractVersion)
              if not name.startswith("_") and isinstance(
                  vars(ContractVersion)[name], (classmethod, staticmethod))]
    assert public == ["from_bytes"]


# -- the verdict carries the covered work window --------------------------------------

def test_the_verdict_carries_the_covered_window(signatures_verified):
    result = evaluate(inputs())
    assert result.outcome == ACCEPTED
    assert result.window == (SESSION_START, FINISHED)
    assert "2026-12-03T14:31:02Z to 2026-12-03T15:04:40Z" in result.summary()
    assert "33 min 38 s" in result.summary()


def test_a_partial_verdict_carries_the_window_too(signatures_verified):
    result = evaluate(inputs(now=None), partial=True)
    assert result.window == (SESSION_START, FINISHED)
    assert "33 min 38 s" in result.summary()


def test_no_window_when_the_contract_does_not_require_enforcement(signatures_verified):
    doc = json.loads(CONTRACT_BYTES)
    doc["requireEnforcement"] = False
    loose = ContractVersion.from_bytes((json.dumps(doc, indent=2) + "\n").encode())
    enrollment, completion, acceptance = statements()
    completion["predicate"]["contract"]["digest"]["sha256"] = loose.digest
    acceptance["predicate"]["policy"]["digest"]["sha256"] = loose.digest
    acceptance["predicate"][ZTIP + "currentContract"]["digest"]["sha256"] = loose.digest
    result = evaluate(inputs(receipt(enrollment, completion, acceptance),
                             contracts=ContractHistory((loose,))))
    assert result.window is None
    assert "no runtime enforcement" in result.summary()


def test_the_documents_say_a_short_window_proves_little():
    for name in ("acceptance-rules.md", "completion-v1.md"):
        text = (REPO_ROOT / "docs" / "v2" / name).read_text("utf-8")
        assert "a short window proves little" in text, name
    assert timedelta  # the window is printed as a duration
    assert JudgedRepository
