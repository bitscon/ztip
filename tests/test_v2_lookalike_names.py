"""Look-alike member names (RF-9): a statement is recognised by its member names
after Unicode case folding and compatibility normalisation (NFKC), with
underscores set aside. A name that comes out as dsseEnvelope, payload,
payloadType, signatures or predicateType but is not spelled so is a look-alike:
the line is refused ENVELOPE_INVALID, whatever carrier holds it (a bundle, an
envelope of any payload type, the line itself, or the statement decoded from a
payload), and every statement a reader of such names finds in it counts toward
"two of one kind".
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
from ztip.v2.receipt import parse  # noqa: E402
from ztip.v2.verdict import ACCEPTED, REFUSED, Inputs, evaluate  # noqa: E402

PASS = (EXAMPLES / "receipt-level-1-pass.intoto.jsonl").read_bytes()
NOW = datetime(2026, 12, 3, 15, 5, 0, tzinfo=timezone.utc)
IN_TOTO = "application/vnd.in-toto+json"
BUNDLE_V03 = "application/vnd.dev.sigstore.bundle.v0.3+json"
LONG_S = "\u017f"
KELVIN = "\u212a"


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


def b64(statement) -> str:
    return base64.b64encode(json.dumps(statement).encode()).decode()


def envelope(statement, payload_type=IN_TOTO, names=("payloadType", "payload", "signatures")):
    values = (payload_type, b64(statement), [{"keyid": "test-only", "sig": "dGVzdC1vbmx5"}])
    return dict(zip(names, values))


def line(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode() + b"\n"


def refused_and_counted(data, kind="completion"):
    parsed = parse(data)
    assert f"2 {kind} lines: at most one is allowed" in parsed.kind_problems
    assert parsed.lines[-1].envelope_problems, "the look-alike line is not refused"
    result = verdict(data)
    assert result.outcome == REFUSED
    assert {"ENVELOPE_INVALID", "STATEMENT_INVALID"} <= set(result.codes)


# -- a look-alike predicateType in a decoded statement, in any carrier --------------------

DECODED_NAMES = ["predicate_type", "PREDICATETYPE", "PredicateType", "predicate__type",
                 "PREDICATE_TYPE", "pRedIcatEtYpe",
                 "\uff50\uff52\uff45\uff44\uff49\uff43\uff41\uff54\uff45\uff34\uff59\uff50\uff45"]


@pytest.mark.parametrize("name", DECODED_NAMES)
def test_a_decoded_statement_in_a_bundle_with_a_look_alike_predicate_type_counts(
        signatures_verified, name):
    bundle = {"mediaType": BUNDLE_V03, "dsseEnvelope": envelope(failed_completion(name))}
    refused_and_counted(PASS + line(bundle))


@pytest.mark.parametrize("payload_type", ["application/json", "text/plain", IN_TOTO])
@pytest.mark.parametrize("name", ["PredicateType", "predicate_type"])
def test_a_decoded_statement_in_any_envelope_with_a_look_alike_predicate_type_counts(
        signatures_verified, payload_type, name):
    refused_and_counted(PASS + line(envelope(failed_completion(name), payload_type)))


def test_a_decoded_statement_in_an_old_bundle_with_a_look_alike_name_counts(
        signatures_verified):
    bundle = {"mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.1",
              "dsseEnvelope": envelope(failed_completion("predicate_type"), "text/plain")}
    refused_and_counted(PASS + line(bundle))


# -- Unicode case folding and compatibility normalisation --------------------------------

@pytest.mark.parametrize("name", [
    "d" + LONG_S + LONG_S + "eEnvelope",          # long s, which folds to s
    "d\u00dfeEnvelope",                           # sharp s, which folds to ss
    "DSSE\uff3fENVELOPE",                         # full-width low line
    "\uff44\uff53\uff53\uff45\uff25\uff4e\uff56\uff45\uff4c\uff4f\uff50\uff45",  # full width
])
def test_a_bundle_member_folded_or_normalised_to_dsse_envelope_is_a_look_alike(
        signatures_verified, name):
    bundle = {"mediaType": BUNDLE_V03, name: envelope(failed_completion())}
    refused_and_counted(PASS + line(bundle))


@pytest.mark.parametrize("names", [
    ("payloadType", "payload", LONG_S + "ignatures"),
    ("PAYLOAD_TYPE", "PAYLOAD", "SIGNATURES"),
    ("payload__type", "payload", "signatures"),
    ("\uff50\uff41\uff59\uff4c\uff4f\uff41\uff44\uff34\uff59\uff50\uff45", "payload",
     "signatures"),
])
def test_envelope_members_folded_or_normalised_are_look_alikes(signatures_verified, names):
    refused_and_counted(PASS + line(envelope(failed_completion(), names=names)))


def test_a_bare_statement_under_a_look_alike_predicate_type_counts(signatures_verified):
    refused_and_counted(PASS + line(failed_completion("PredicateType")))


def test_the_kelvin_sign_folds_but_makes_no_carrier_name(signatures_verified):
    """The Kelvin sign folds to k, and no carrier name has a k: a statement of a kind
    ZTIP does not know, in the exact envelope, with a member spelled with it, is still
    an unknown line, ignored."""
    other = {"_type": "https://in-toto.io/Statement/v1",
             "subject": [{"digest": {"sha256": "ab" * 32}}],
             "predicateType": "https://example.org/other/v1", "predicate": {},
             KELVIN + "ind": "k"}
    data = PASS + line(envelope(other))
    assert parse(data).lines[-1].kind is None
    assert verdict(data).outcome == ACCEPTED


def test_names_that_differ_by_more_than_case_width_or_underscores_are_not_look_alikes():
    from ztip.v2.receipt import _looks_like
    for name in ("payload-type", "payload type", "payload.type", "payloadType ",
                 "dsse-envelope", "predicate-type", KELVIN + "ind", "payloads"):
        assert _looks_like(name) is None, name
    for name in ("d" + LONG_S + LONG_S + "eEnvelope", "\uff30ayload", "PAYLOAD_TYPE",
                 "d\u00dfeEnvelope"):
        assert _looks_like(name) is not None, name
