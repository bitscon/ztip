"""No rule raises on any JSON value.

An attacker chooses the shape of everything that reaches a verifier. Every field
of every statement and of the contract text is set, in turn, to every JSON type:
null, true, false, integers, a fraction, strings, arrays, objects and a deeply
nested value. For each mutant:

* the verdict is computed without an exception;
* when the mutant does not match its schema (judged by the reference
  ``jsonschema`` implementation), the verdict is REFUSED with STATEMENT_INVALID;
* in every case the verdict is REFUSED with at least one code, or, when the
  mutant is still a valid statement, whatever the rules say: never an exception;
* every rule function called directly on the mutant returns a result, and a
  refusal carries codes from that rule's own list.
"""

import copy
import json
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, validators
from referencing import Registry, Resource

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from _v2_receipts import (  # noqa: E402
    PLANE, REPO, TREE, ZTIP, contracts, receipt, statements,
)
from ztip.v2 import rules  # noqa: E402
from ztip.v2.model import ContractHistory, ContractVersion  # noqa: E402
from ztip.v2.verdict import ACCEPTED, REFUSED, Inputs, evaluate  # noqa: E402

SCHEMAS = REPO_ROOT / "schemas" / "v2"
CONTRACT_PATH = REPO_ROOT / "examples" / "v2" / "contracts" / "contract-terms-v7.json"


def _deep(depth=200):
    value = "x"
    for _ in range(depth):
        value = [value]
    return value


VALUES = [None, True, False, 0, -1, 7, 1.5, "", "x", "$(id)", [], [1], ["x", "x"], {},
          {"a": 1}, {"sha256": "0" * 64}, _deep()]


def strict_validator(name):
    """The reference validator, with ZTIP's integer rule: 1.0 is not an integer."""
    resources = []
    for path in sorted(SCHEMAS.glob("*.schema.json")):
        doc = json.loads(path.read_text("utf-8"))
        resources.append((doc["$id"], Resource.from_contents(doc)))
    checker = Draft202012Validator.TYPE_CHECKER.redefine(
        "integer", lambda _, v: isinstance(v, int) and not isinstance(v, bool))
    cls = validators.extend(Draft202012Validator, type_checker=checker)
    schema = json.loads((SCHEMAS / name).read_text("utf-8"))
    return cls(schema, registry=Registry().with_resources(resources),
               format_checker=Draft202012Validator.FORMAT_CHECKER)


VALIDATORS = {
    "enrollment": strict_validator("gate-key-v1.schema.json"),
    "completion": strict_validator("completion-v1.schema.json"),
    "acceptance": strict_validator("acceptance-v1.schema.json"),
    "contract": strict_validator("contract-terms-v1.schema.json"),
    "witness": strict_validator("witness-v1.schema.json"),
    "revocations": strict_validator("revocations-v1.schema.json"),
}


def paths(node, prefix=()):
    """Every path to every member and element, objects and arrays included."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield prefix + (key,)
            yield from paths(value, prefix + (key,))
    elif isinstance(node, list):
        for i, value in enumerate(node):
            yield prefix + (i,)
            yield from paths(value, prefix + (i,))


def mutate(doc, path, value):
    out = copy.deepcopy(doc)
    node = out
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = copy.deepcopy(value)
    return out


def _cases():
    base = dict(zip(("enrollment", "completion", "acceptance"), statements()))
    for kind, doc in base.items():
        for path in paths(doc):
            yield kind, path
    for path in paths(json.loads(CONTRACT_PATH.read_bytes())):
        yield "contract", path


CASES = list(_cases())


def _verdict(kind, mutant):
    enrollment, completion, acceptance = statements()
    history = contracts()
    if kind == "contract":
        version = ContractVersion.from_bytes((json.dumps(mutant, indent=2) + "\n").encode())
        history = ContractHistory((version,))
        completion["predicate"]["contract"]["digest"]["sha256"] = version.digest
        acceptance["predicate"]["policy"]["digest"]["sha256"] = version.digest
        acceptance["predicate"][ZTIP + "currentContract"]["digest"]["sha256"] = version.digest
    else:
        enrollment, completion, acceptance = (mutant if k == kind else d for k, d in (
            ("enrollment", enrollment), ("completion", completion),
            ("acceptance", acceptance)))
    data = receipt(enrollment, completion, acceptance, link=False)
    return evaluate(Inputs(receipt=data, repository=REPO, plane_id=PLANE, contracts=history,
                           tree=TREE)), (enrollment, completion, acceptance, history)


def _call_every_rule(enrollment, completion, acceptance, history):
    from datetime import datetime, timezone
    t = datetime(2026, 12, 3, 15, 4, 43, tzinfo=timezone.utc)
    calls = {
        "R0": lambda: rules.r0_statements(completion=completion, enrollment=enrollment,
                                          acceptance=acceptance, contracts=history),
        "R3": lambda: rules.r3_key_status(enrollment=enrollment, time_verified=t),
        "R4": lambda: rules.r4_predicate_types(completion, enrollment=enrollment,
                                               acceptance=acceptance),
        "R5": lambda: rules.r5_subjects(completion, enrollment=enrollment, acceptance=acceptance),
        "R6": lambda: rules.r6_subject_is_tree(completion, tree=TREE),
        "R7": lambda: rules.r7_repository_binding(completion, repository=REPO, plane_id=PLANE,
                                                  enrollment=enrollment,
                                                  enrollment_digest="0" * 64,
                                                  contracts=history),
        "R8": lambda: rules.r8_level_ceiling(completion, enrollment=enrollment),
        "R9": lambda: rules.r9_level_required(completion, contracts=history),
        "R10": lambda: rules.r10_contract_published(completion, contracts=history),
        "R11": lambda: rules.r11_contract_not_tightened(completion, contracts=history),
        "R12": lambda: rules.r12_contract_verifiable(completion, contracts=history),
        "R13": lambda: rules.r13_results_cover_contract(completion, contracts=history),
        "R14": lambda: rules.r14_check_sources(completion),
        "R15": lambda: rules.r15_result_consistency(completion),
        "R16": lambda: rules.r16_clean_copy(completion),
        "R17": lambda: rules.r17_identifiers(completion, enrollment=enrollment,
                                             acceptance=acceptance, contracts=history),
        "R18": lambda: rules.r18_nonce(completion, plane_id=PLANE, acceptance=acceptance,
                                       contracts=history, time_verified=t),
        "R19": lambda: rules.r19_times(completion, nonce_issued_at=t, time_verified=t),
        "R20": lambda: rules.r20_issuer_profile(completion, contracts=history),
        "R21": lambda: rules.r21_enforcement(completion, contracts=history,
                                             acceptance=acceptance),
        "R22": lambda: rules.r22_acceptance(completion, acceptance, completion_digest="0" * 64,
                                            repository=REPO, plane_id=PLANE,
                                            enrollment_digest="0" * 64, contracts=history),
        "R23": lambda: rules.r23_receipt_history(acceptance, others=[acceptance]),
        "R25": lambda: rules.r25_check_outputs(completion, outputs={"lint": b"x"}),
    }
    own = {rule.id: set(rule.codes) for rule in rules.RULES}
    for rule_id, call in calls.items():
        result = call()
        assert result.rule == rule_id
        assert result.status in (rules.OK, rules.REFUSED, rules.NOT_CHECKED)
        if result.status == rules.REFUSED:
            assert result.codes and set(result.codes) <= own[rule_id], result


@pytest.mark.parametrize("kind,path", CASES, ids=[f"{k}:{'.'.join(map(str, p))}"
                                                  for k, p in CASES])
def test_every_field_set_to_every_json_type_is_refused_never_raised_on(kind, path):
    base = {"contract": json.loads(CONTRACT_PATH.read_bytes())}
    base.update(dict(zip(("enrollment", "completion", "acceptance"), statements())))
    for value in VALUES:
        mutant = mutate(base[kind], path, value)
        result, parts = _verdict(kind, mutant)
        schema_valid = not list(VALIDATORS[kind].iter_errors(mutant)) \
            if value is not VALUES[-1] else False
        becomes_unknown_line = path == ("predicateType",) and isinstance(value, str)
        if not schema_valid:
            assert result.outcome == REFUSED, (value, result.summary())
            if becomes_unknown_line:
                # Another predicate type makes the line refused at stage 3 (RF-12,
                # ENVELOPE_INVALID), before any schema is read (AR-12).
                assert result.codes
            else:
                # A contract outside its schema is CONTRACT_INVALID (R12), a statement
                # STATEMENT_INVALID.
                code = "CONTRACT_INVALID" if kind == "contract" else "STATEMENT_INVALID"
                assert code in result.codes, (value, result.codes)
        assert result.outcome in (REFUSED, ACCEPTED) or result.not_checked
        if result.outcome == REFUSED:
            assert result.codes
        if kind != "contract":
            _call_every_rule(*parts)
        else:
            _call_every_rule(*statements(), parts[3])


def test_the_property_test_covers_every_statement_and_the_contract():
    kinds = {kind for kind, _ in CASES}
    assert kinds == {"enrollment", "completion", "acceptance", "contract"}
    assert len(CASES) >= 140


@pytest.mark.parametrize("junk", [None, 7, "text", [], [[]], {"predicate": "x"},
                                  {"predicate": {"checks": "x", "assurance": 3}},
                                  {"predicate": {"checks": [["x"]], "reasonCodes": [[1]]}}])
def test_rules_given_junk_statements_return_results(junk):
    _call_every_rule(junk, junk, junk, contracts())
    _call_every_rule(None, junk, None, ContractHistory())
