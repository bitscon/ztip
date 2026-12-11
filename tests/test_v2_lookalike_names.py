"""Encoding and member names (RF-9) and the two exact carriers (RF-10).

Every line and every payload is UTF-8 JSON with no byte order mark and no NUL byte (every
UTF-16 and UTF-32 form of a JSON text holds one); every member name, at every depth, is
printable ASCII and is compared exactly, with no case folding and no Unicode normalisation.
A line that breaks this, or that is not one of the two exact carriers holding a statement
with exactly the in-toto members, is refused ENVELOPE_INVALID and nothing in it is read or
counted: no statement can hide under another encoding or another spelling of a name.
"""
from __future__ import annotations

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
from _v2_receipts import EXAMPLES, PLANE, REPO, contracts, statements  # noqa: E402
from ztip.v2 import rules  # noqa: E402
from ztip.v2.receipt import encoding_problem, non_ascii_name, parse  # noqa: E402
from ztip.v2.verdict import REFUSED, Inputs, evaluate  # noqa: E402

DOCS = REPO_ROOT / "docs" / "v2"
PASS = (EXAMPLES / "receipt-level-1-pass.intoto.jsonl").read_bytes()
NOW = datetime(2026, 12, 3, 15, 5, 0, tzinfo=timezone.utc)
IN_TOTO = "application/vnd.in-toto+json"
BUNDLE_V03 = "application/vnd.dev.sigstore.bundle.v0.3+json"
FOREIGN = {"_type": "https://in-toto.io/Statement/v1",
           "subject": [{"digest": {"sha256": "ab" * 32}}],
           "predicateType": "https://example.org/other/v1", "predicate": {"result": "PASSED"}}


@pytest.fixture()
def signatures_verified(monkeypatch):
    def holds(rule):
        return lambda **_: rules.RuleResult(rule, rules.OK)
    monkeypatch.setattr(rules, "r2_signatures", holds("R2"))
    monkeypatch.setattr(rules, "r3_key_status", holds("R3"))
    monkeypatch.setattr(rules, "r22_acceptance_signature", holds("R22.signature"))


def verdict(data):
    return evaluate(Inputs(receipt=data, repository=REPO, plane_id=PLANE,
                           contracts=contracts(),
                           tree="1813be90555ebce12f8c98e4d189f43fb0fdd99d", now=NOW))


def failed_completion(predicate_type_name="predicateType"):
    _, completion, _ = statements()
    forged = copy.deepcopy(completion)
    forged["predicate"]["result"] = "FAILED"
    forged["predicate"]["reasonCodes"] = ["VERIFY_FAILED"]
    if predicate_type_name != "predicateType":
        forged = {(predicate_type_name if k == "predicateType" else k): v
                  for k, v in forged.items()}
    return forged


def envelope(payload, payload_type=IN_TOTO, names=("payloadType", "payload", "signatures")):
    data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    values = (payload_type, base64.b64encode(data).decode(),
              [{"keyid": "test-only", "sig": "dGVzdC1vbmx5"}])
    return dict(zip(names, values))


def line(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode() + b"\n"


def refused_unread(data, codes=("ENVELOPE_INVALID",)):
    """The last line is refused, nothing in it is read or counted, and the rest of the
    receipt is judged as it stands."""
    parsed = parse(data)
    last = parsed.lines[-1]
    assert last.envelope_problems, "the line is not refused"
    assert last.statement is None and last.kind is None and last.kinds == ()
    assert parsed.kind_problems == ()
    result = verdict(data)
    assert result.outcome == REFUSED
    assert tuple(result.codes) == codes, result.codes


# -- encodings: UTF-8 only, no byte order mark --------------------------------------------

ENCODINGS = [(encoding, bom) for encoding in ("utf-16-le", "utf-16-be", "utf-32-le",
                                              "utf-32-be") for bom in (True, False)]


def encoded(statement, encoding, bom) -> bytes:
    return (("\ufeff" if bom else "") + json.dumps(statement)).encode(encoding)


@pytest.mark.parametrize("encoding,bom", ENCODINGS + [("utf-8", True)])
def test_a_common_reader_finds_the_statement_in_each_encoding(encoding, bom):
    # The hiding place is real: Python's json.loads on bytes detects all of them.
    payload = encoded(failed_completion(), encoding, bom)
    assert json.loads(payload)["predicate"]["result"] == "FAILED"


@pytest.mark.parametrize("form", ["envelope", "other-payload-type", "bundle"])
@pytest.mark.parametrize("encoding,bom", ENCODINGS + [("utf-8", True)])
def test_a_payload_in_another_encoding_is_refused_unread(signatures_verified, encoding, bom,
                                                         form):
    payload = encoded(failed_completion(), encoding, bom)
    obj = envelope(payload, "application/json" if form == "other-payload-type" else IN_TOTO)
    if form == "bundle":
        obj = {"mediaType": BUNDLE_V03, "dsseEnvelope": obj}
    refused_unread(PASS + line(obj))


def test_a_payload_that_is_not_utf8_is_refused_unread(signatures_verified):
    payload = json.dumps(failed_completion()).encode().replace(b"FAILED", b"FAIL\xffED", 1)
    refused_unread(PASS + line(envelope(payload)))


def test_a_line_in_another_encoding_is_refused():
    for data in (b"\xef\xbb\xbf" + PASS.split(b"\n")[0], PASS.split(b"\n")[0].decode()
                 .encode("utf-16-le")):
        parsed = parse(PASS + data + b"\n")
        assert parsed.lines[-1].envelope_problems and parsed.lines[-1].kinds == ()


@pytest.mark.parametrize("data,problem", [
    (b"\xef\xbb\xbf{}", "byte order mark"),
    (b"{\x00}", "NUL byte"),
    ("{}".encode("utf-16-le"), "NUL byte"),
    ("\ufeff{}".encode("utf-16-be"), "NUL byte"),
    (b"\xff\xfe{}", "not UTF-8"),
    (b'{"a":"\xc3"}', "not UTF-8"),
    (b'{"a":"caf\xc3\xa9"}', None),
    (b'{"a":"\\u0000"}', None),
])
def test_the_encoding_rule(data, problem):
    found = encoding_problem(data)
    assert (found is None) if problem is None else (problem in found), found


# -- member names: printable ASCII, compared exactly --------------------------------------

NON_ASCII = {
    "long s": "\u017f", "sharp s": "\u00df", "Kelvin sign": "\u212a",
    "Turkic dotless i": "\u0131", "Turkic dotted capital I": "\u0130",
    "full-width p": "\uff50", "full-width low line": "\uff3f",
    "combining acute accent": "\u0301", "zero-width space": "\u200b",
    "zero-width joiner": "\u200d", "no-break space": "\u00a0", "delete": "\u007f",
    "line feed": "\n", "tab": "\t",
}


@pytest.mark.parametrize("label", sorted(NON_ASCII))
@pytest.mark.parametrize("where", ["envelope", "bundle", "statement", "predicate", "deep"])
def test_a_member_name_outside_printable_ascii_is_refused(signatures_verified, label, where):
    char = NON_ASCII[label]
    if where == "envelope":
        obj = envelope(failed_completion(), names=("payloadType", "payload",
                                                    "signatures" + char))
    elif where == "bundle":
        obj = {"mediaType": BUNDLE_V03, "dsse" + char + "Envelope": envelope(
            failed_completion())}
    elif where == "statement":
        obj = envelope(failed_completion("pred" + char + "cateType"))
    elif where == "predicate":
        statement = dict(FOREIGN, predicate={"result" + char: "PASSED"})
        obj = envelope(statement)
    else:
        statement = dict(FOREIGN, predicate={"a": [{"b": {"c" + char: 1}}]})
        obj = envelope(statement)
    refused_unread(PASS + line(obj))


ASCII_LOOKALIKES = ["PayloadType", "PAYLOAD_TYPE", "payload_type", "payload__type",
                    "payloadtype", "Payload_Type"]


@pytest.mark.parametrize("name", ASCII_LOOKALIKES)
def test_an_envelope_member_in_another_spelling_is_not_that_member(signatures_verified, name):
    refused_unread(PASS + line(envelope(failed_completion(), names=(name, "payload",
                                                                    "signatures"))))


@pytest.mark.parametrize("name", ["DsseEnvelope", "dsse_envelope", "DSSEENVELOPE",
                                  "dsse_Envelope"])
def test_a_bundle_member_in_another_spelling_is_not_that_member(signatures_verified, name):
    refused_unread(PASS + line({"mediaType": BUNDLE_V03, name: envelope(failed_completion())}))


@pytest.mark.parametrize("name", ["predicate_type", "PREDICATETYPE", "PredicateType",
                                  "predicate__type", "PREDICATE_TYPE", "predicate-Type"])
@pytest.mark.parametrize("form", ["envelope", "bundle", "other-payload-type"])
def test_a_statement_spelling_its_predicate_type_otherwise_is_refused(signatures_verified,
                                                                      name, form):
    obj = envelope(failed_completion(name),
                   "application/json" if form == "other-payload-type" else IN_TOTO)
    if form == "bundle":
        obj = {"mediaType": BUNDLE_V03, "dsseEnvelope": obj}
    refused_unread(PASS + line(obj))


def test_a_bare_statement_is_refused_unread(signatures_verified):
    refused_unread(PASS + line(failed_completion("PredicateType")))
    refused_unread(PASS + line(failed_completion()))


def test_names_are_never_folded():
    assert non_ascii_name({"a": {"b": [{"c\u0131": 1}]}}) == "c\u0131"
    assert non_ascii_name({"payloadType": 1, "x y~": [1, {"!": 2}]}) is None
    text = (REPO_ROOT / "ztip" / "v2" / "receipt.py").read_text("utf-8")
    # Names and type values alike are compared byte for byte (RF-9, RF-12).
    for folding in ("casefold()", ".lower()", ".upper()", ".strip()", "unicodedata", "NFKC"):
        assert folding not in text, folding


def test_a_value_outside_ascii_is_read(signatures_verified):
    statement = dict(FOREIGN, predicateType="https://slsa.dev/verification_summary/v1",
                     predicate={"note": "caf\u00e9 \u0131 \u200b"})
    parsed = parse(line(envelope(statement)))
    assert parsed.lines[-1].envelope_problems == () and parsed.lines[-1].kind == "acceptance"
    assert parsed.lines[-1].statement["predicate"]["note"] == "caf\u00e9 \u0131 \u200b"


def test_the_first_fault_decides_the_code(signatures_verified):
    # Strict JSON comes before the names: a payload with a duplicate member and a name
    # outside ASCII is not one strict JSON statement.
    payload = b'{"predicateType":"x","predicateType":"y","\xc3\xa9":1}'
    parsed = parse(PASS + line(envelope(payload)))
    assert parsed.lines[-1].statement_problems and not parsed.lines[-1].envelope_problems
    # The names come before the object test: an array holding such a name is refused for
    # its name.
    parsed = parse(PASS + line(envelope([{"\u00e9": 1}])))
    assert parsed.lines[-1].envelope_problems and not parsed.lines[-1].statement_problems
    # The statement's members come before its predicate type.
    parsed = parse(PASS + line(envelope({"hello": 1})))
    assert parsed.lines[-1].envelope_problems
    parsed = parse(PASS + line(envelope({})))
    assert parsed.lines[-1].statement_problems and not parsed.lines[-1].envelope_problems


def test_the_documents_state_the_rule():
    text = (DOCS / "receipt-file.md").read_text("utf-8")
    for phrase in ("### Encoding and member names", "printable ASCII", "byte order mark",
                   "NUL byte", "compare member names exactly, byte", "[RF-9]", "[RF-10]",
                   "The order is fixed"):
        assert phrase in text, phrase
    assert "NFKC" not in text and "look-alike member name" not in text
