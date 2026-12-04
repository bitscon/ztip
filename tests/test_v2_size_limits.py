"""Size limits: nothing a receipt or a contract carries can make a verifier slow.

Everything here runs before any signature is checked, so an attacker who can
hand a verifier a file chooses its size and shape.

* Every array in every v2 schema has a ``maxItems`` and every string a
  ``maxLength`` (a walk over the schemas, below).
* Uniqueness is checked in linear time.
* The receipt reader enforces a byte cap per line, a byte cap per file and a cap
  on the number of lines, each refused with ``RECEIPT_TOO_LARGE`` before any
  JSON is parsed; a contract text has its own byte cap.
* Hostile documents at the caps (the largest arrays of distinct items that fit a
  line, a file of the largest lines, nesting at the depth limit) are judged
  within a fixed time budget.
"""

import base64
import json
import signal
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from _v2_receipts import (  # noqa: E402
    PLANE, REPO, TREE, ZTIP, contracts, encode, receipt, statements,
)
from ztip.v2 import jsonio, limits, schema  # noqa: E402
from ztip.v2 import receipt as receipt_module  # noqa: E402
from ztip.v2.model import ContractHistory, ContractVersion  # noqa: E402
from ztip.v2.receipt import parse  # noqa: E402
from ztip.v2.verdict import REFUSED, Inputs, evaluate  # noqa: E402

SCHEMAS = REPO_ROOT / "schemas" / "v2"

#: Seconds allowed for one hostile document. A linear verifier needs well under
#: a second for any of them; the quadratic check this replaces needed minutes.
BUDGET = 5.0


@contextmanager
def within_budget(seconds=BUDGET):
    """Fail (rather than hang) when the body takes longer than ``seconds``."""
    def expired(signum, frame):
        raise TimeoutError(f"took longer than {seconds} s")
    previous = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    start = time.monotonic()
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
    assert time.monotonic() - start < seconds


# -- every array and string in every schema is bounded -----------------------------

def _subschemas(node, where):
    """Every schema object inside ``node``, with a readable location."""
    if isinstance(node, dict):
        yield where, node
        for key, value in node.items():
            if key in ("properties", "$defs"):
                for name, sub in value.items():
                    yield from _subschemas(sub, f"{where}/{key}/{name}")
            elif key in ("items", "additionalProperties", "propertyNames", "contains", "not",
                         "if", "then"):
                yield from _subschemas(value, f"{where}/{key}")
            elif key == "anyOf":
                for i, sub in enumerate(value):
                    yield from _subschemas(sub, f"{where}/anyOf/{i}")


def _all_subschemas():
    for path in sorted(SCHEMAS.glob("*.schema.json")):
        yield from _subschemas(json.loads(path.read_text("utf-8")), path.name)


def test_no_schema_array_or_string_is_unbounded():
    unbounded = []
    for where, node in _all_subschemas():
        kind = node.get("type")
        if kind == "string" and "maxLength" not in node:
            unbounded.append(where + " (string without maxLength)")
        if (kind == "array" or "items" in node) and "maxItems" not in node:
            unbounded.append(where + " (array without maxItems)")
        if "uniqueItems" in node and "maxItems" not in node:
            unbounded.append(where + " (uniqueItems without maxItems)")
    assert unbounded == []


def test_the_walk_sees_every_kind_of_schema_node():
    """The test above would pass vacuously if the walk missed nodes."""
    kinds = {node.get("type") for _, node in _all_subschemas()}
    assert {"string", "array", "object", "integer", "boolean"} <= kinds
    assert sum(1 for _, n in _all_subschemas() if n.get("type") == "array") >= 8


@pytest.mark.parametrize("schema_name,pointer,cap", [
    ("completion-v1.schema.json", ("$defs", "completion", "properties", "checks"),
     "MAX_CHECKS"),
    ("completion-v1.schema.json", ("$defs", "completion", "properties", "reasonCodes"),
     "MAX_ISSUER_CODES"),
    ("contract-terms-v1.schema.json", ("properties", "checks"), "MAX_CHECKS"),
    ("contract-terms-v1.schema.json", ("properties", "forbiddenPaths"), "MAX_PATH_PATTERNS"),
    ("contract-terms-v1.schema.json", ("properties", "allowedPaths"), "MAX_PATH_PATTERNS"),
    ("gate-key-v1.schema.json", ("$defs", "gateKey", "properties", "repositories"),
     "MAX_REPOSITORIES"),
    ("acceptance-v1.schema.json",
     ("$defs", "summary", "properties", "https://zerotrustintelligence.io/ztip/reasonCodes"),
     "MAX_ACCEPTANCE_CODES"),
    ("contract-terms-v1.schema.json", ("properties", "level2", "properties", "signers"),
     "MAX_SIGNERS"),
    ("contract-terms-v1.schema.json", ("properties", "level2", "properties", "signers", "items",
                                       "properties", "digests"), "MAX_SIGNER_DIGESTS"),
    ("revocations-v1.schema.json", ("$defs", "revocations", "properties", "revoked"),
     "MAX_REVOKED_KEYS"),
])
def test_the_schema_caps_are_the_package_limits(schema_name, pointer, cap):
    node = json.loads((SCHEMAS / schema_name).read_text("utf-8"))
    for key in pointer:
        node = node[key]
    assert node["maxItems"] == getattr(limits, cap)


def test_the_documents_state_every_limit():
    text = (REPO_ROOT / "docs" / "v2" / "receipt-file.md").read_text("utf-8")
    for name in ("MAX_RECEIPT_BYTES", "MAX_LINE_BYTES", "MAX_LINES", "MAX_SIGNATURES",
                 "MAX_CONTRACT_BYTES", "MAX_CHECKS", "MAX_PATH_PATTERNS", "MAX_REPOSITORIES",
                 "MAX_ISSUER_CODES", "MAX_ACCEPTANCE_CODES", "MAX_SIGNERS",
                 "MAX_SIGNER_DIGESTS"):
        assert f"| `{name}` | {getattr(limits, name):,} |".replace(",", " ") in text, name


def test_the_issuer_code_cap_is_the_size_of_the_vocabulary():
    from ztip.v2 import codes
    assert limits.MAX_ISSUER_CODES == len(codes.ISSUER_REASON_CODES)
    assert limits.MAX_ACCEPTANCE_CODES >= len(codes.ACCEPTANCE_REASON_CODES)


# -- uniqueness in linear time, with JSON equality ---------------------------------

@pytest.mark.parametrize("items,unique", [
    ([1, 1.0], False),
    ([1, True], True),
    ([0, False], True),
    ([None, False], True),
    (["a", "A"], True),
    ([{"a": 1, "b": [1, 2]}, {"b": [1.0, 2], "a": 1}], False),
    ([[1, 2], [2, 1]], True),
    ([{"a": 1}, {"a": 1, "b": 1}], True),
    ([[], {}], True),
    ([1e300, 1e300], False),
    (["x", ["x"]], True),
])
def test_uniqueness_is_json_equality(items, unique):
    assert schema.all_unique(items) is unique
    pairwise = not any(schema.json_equal(a, b) for i, a in enumerate(items)
                       for b in items[:i])
    assert pairwise is unique


def test_uniqueness_of_a_large_array_is_linear():
    items = [{"k": i, "v": [str(i)]} for i in range(100_000)]
    with within_budget(2.0):
        assert schema.all_unique(items)
    with within_budget(2.0):
        assert not schema.all_unique(items + [{"v": ["7"], "k": 7}])


# -- the receipt reader's caps, before parsing -------------------------------------

def _line_of_size(size):
    """An envelope line of exactly ``size`` bytes with an unknown predicate type:
    the payload is padded close to the size and the keyid makes up the rest."""
    statement = {"_type": "https://in-toto.io/Statement/v1", "subject": [],
                 "predicateType": "https://example.test/padding/v1", "predicate": {"pad": ""}}

    def line(pad, keyid):
        statement["predicate"]["pad"] = "x" * pad
        envelope = {"payloadType": "application/vnd.in-toto+json",
                    "payload": base64.b64encode(json.dumps(statement).encode()).decode(),
                    "signatures": [{"keyid": keyid, "sig": "dGVzdC1vbmx5"}]}
        return json.dumps(envelope, separators=(",", ":")).encode()

    pad = max(0, (size - len(line(0, ""))) * 3 // 4 - 8)
    shortfall = size - len(line(pad, ""))
    assert 0 <= shortfall < 64, shortfall
    result = line(pad, "k" * shortfall)
    assert len(result) == size
    return result


def _codes_for(data):
    return evaluate(Inputs(receipt=data, repository=REPO, plane_id=PLANE,
                           contracts=contracts(), tree=TREE)).codes


@pytest.mark.parametrize("over", [0, 1])
def test_a_line_over_the_line_cap_is_refused_without_parsing(monkeypatch, over):
    pass_lines = receipt(*statements())
    line = _line_of_size(limits.MAX_LINE_BYTES - 3 + over * 4)
    calls = []
    real = jsonio.loads
    monkeypatch.setattr(receipt_module.jsonio, "loads",
                        lambda data: calls.append(len(data)) or real(data))
    parsed = parse(pass_lines + line + b"\n")
    too_large = any("RECEIPT_TOO_LARGE" in p or "bytes" in p for p in parsed.size_problems)
    assert too_large is bool(over)
    if over:
        assert max(calls) < limits.MAX_LINE_BYTES
        assert "RECEIPT_TOO_LARGE" in _codes_for(pass_lines + line + b"\n")


def test_a_line_exactly_at_the_cap_is_read():
    line = _line_of_size(limits.MAX_LINE_BYTES)
    parsed = parse(receipt(*statements()) + line + b"\n")
    assert parsed.size_problems == ()
    assert len(parsed.lines) == 4


def test_a_file_over_the_file_cap_is_refused_without_parsing(monkeypatch):
    calls = []
    monkeypatch.setattr(receipt_module.jsonio, "loads", lambda data: calls.append(1))
    data = b"x" * limits.MAX_RECEIPT_BYTES + b"\n"
    parsed = parse(data)
    assert parsed.size_problems and calls == []
    assert "RECEIPT_TOO_LARGE" in _codes_for(data)


def test_too_many_lines_are_refused_without_parsing(monkeypatch):
    calls = []
    monkeypatch.setattr(receipt_module.jsonio, "loads", lambda data: calls.append(1))
    data = b"{}\n" * (limits.MAX_LINES + 1)
    parsed = parse(data)
    assert parsed.size_problems and calls == []
    assert "RECEIPT_TOO_LARGE" in _codes_for(data)


def test_the_largest_number_of_lines_is_read():
    lines = receipt(*statements())
    filler = _line_of_size(400) + b"\n"
    data = lines + filler * (limits.MAX_LINES - 3)
    assert parse(data).size_problems == ()
    assert len(parse(data).lines) == limits.MAX_LINES


def test_too_many_signatures_on_a_line_are_refused():
    from ztip.v2 import rules
    envelope = {"payloadType": "application/vnd.in-toto+json", "payload": "e30=",
                "signatures": [{"sig": "dGVzdA=="}] * (limits.MAX_SIGNATURES + 1)}
    result = rules.r1_envelope(envelope)
    assert result.status == rules.REFUSED and result.codes == ("RECEIPT_TOO_LARGE",)
    envelope["signatures"] = envelope["signatures"][:limits.MAX_SIGNATURES]
    assert rules.r1_envelope(envelope).ok


def test_a_contract_text_over_its_cap_is_refused_unread(monkeypatch):
    calls = []
    real = jsonio.loads
    monkeypatch.setattr("ztip.v2.model.jsonio.loads",
                        lambda data: calls.append(1) or real(data))
    version = ContractVersion.from_bytes(b" " * limits.MAX_CONTRACT_BYTES + b"{}")
    assert version.terms is None and version.problems and calls == []
    assert any("bytes" in p for p in version.problems)


# -- hostile documents at the caps, within the budget ------------------------------

def _fill(make_doc, make_item, cap=limits.MAX_LINE_BYTES):
    """The largest list of distinct items that keeps the line within ``cap``."""
    def line_for(n):
        return encode(json.dumps(make_doc([make_item(i) for i in range(n)])).encode())
    per_item = max(1, (len(line_for(64)) - len(line_for(0))) // 64)
    n = (cap - len(line_for(0))) // per_item
    while len(line_for(n)) > cap:
        n -= max(1, n // 200)
    return line_for(n), n


def _with(statement, path, value):
    node = statement
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    return statement


def _hostile_receipt(kind, path, make_item):
    enrollment, completion, acceptance = statements()
    docs = {"enrollment": enrollment, "completion": completion, "acceptance": acceptance}

    def make_doc(items):
        return _with(json.loads(json.dumps(docs[kind])), path, items)

    line, n = _fill(make_doc, make_item)
    others = {k: encode(json.dumps(v).encode()) for k, v in docs.items() if k != kind}
    others[kind] = line
    data = b"".join(others[k] + b"\n" for k in ("enrollment", "completion", "acceptance"))
    return data, n


HOSTILE = {
    "completion reasonCodes, distinct strings": (
        "completion", ("predicate", "reasonCodes"), lambda i: f"C{i}"),
    "completion checks, distinct objects": (
        "completion", ("predicate", "checks"),
        lambda i: {"id": f"c{i}", "definition": {"digest": {"sha256": "0" * 64},
                                                  "annotations": {"source": "contract"}},
                   "result": "PASSED"}),
    "acceptance reasonCodes, distinct objects": (
        "acceptance", ("predicate", ZTIP + "reasonCodes"), lambda i: {"k": [i, {"v": i}]}),
    "enrollment repositories, distinct names": (
        "enrollment", ("predicate", "repositories"), lambda i: f"org/repo-{i}"),
    "acceptance inputAttestations, distinct objects": (
        "acceptance", ("predicate", "inputAttestations"),
        lambda i: {"name": "completion", "digest": {"sha256": f"{i:064x}"}}),
    "completion unknown member, nested at the depth limit": (
        "completion", ("predicate", "extra"),
        lambda i: json.loads("[" * 60 + str(i) + "]" * 60)),
}


@pytest.mark.parametrize("label", sorted(HOSTILE))
def test_a_hostile_line_at_the_cap_is_judged_within_the_budget(label):
    kind, path, make_item = HOSTILE[label]
    data, n = _hostile_receipt(kind, path, make_item)
    assert n > 1000
    assert max(len(x) for x in data.split(b"\n")) <= limits.MAX_LINE_BYTES
    with within_budget():
        result = evaluate(Inputs(receipt=data, repository=REPO, plane_id=PLANE,
                                 contracts=contracts(), tree=TREE))
    assert result.outcome == REFUSED
    assert result.codes


def test_a_file_of_the_largest_lines_is_judged_within_the_budget():
    _, completion, _ = statements()

    def make_doc(items):
        return _with(json.loads(json.dumps(completion)), ("predicate", "reasonCodes"), items)

    per_line = min(limits.MAX_LINE_BYTES, limits.MAX_RECEIPT_BYTES // limits.MAX_LINES - 1)
    lines = []
    for k in range(limits.MAX_LINES):
        line, _ = _fill(make_doc, lambda i, k=k: f"L{k}C{i}", cap=per_line)
        lines.append(line)
    data = b"".join(line + b"\n" for line in lines)
    assert len(data) <= limits.MAX_RECEIPT_BYTES
    with within_budget():
        result = evaluate(Inputs(receipt=data, repository=REPO, plane_id=PLANE,
                                 contracts=contracts(), tree=TREE))
    assert result.outcome == REFUSED


@pytest.mark.parametrize("member", ["forbiddenPaths", "allowedPaths", "checks"])
def test_a_hostile_contract_at_its_cap_is_judged_within_the_budget(member):
    doc = json.loads(json.dumps(contracts().versions[0].document))
    if member == "checks":
        def item(i):
            return {"id": f"c{i}", "definition": {"sha256": f"{i:064x}"}}
    else:
        def item(i):
            return f"p{i}/**"
    per_item = len(json.dumps(item(10 ** 6))) + 2
    doc[member] = [item(i) for i in range(limits.MAX_CONTRACT_BYTES // per_item - 50)]
    data = json.dumps(doc).encode()
    assert len(data) <= limits.MAX_CONTRACT_BYTES and len(doc[member]) > 1000
    with within_budget():
        version = ContractVersion.from_bytes(data)
        enrollment, completion, acceptance = statements()
        completion["predicate"]["contract"]["digest"]["sha256"] = version.digest
        result = evaluate(Inputs(receipt=receipt(enrollment, completion, acceptance),
                                 repository=REPO, plane_id=PLANE,
                                 contracts=ContractHistory((version,)), tree=TREE))
    assert result.outcome == REFUSED and "STATEMENT_INVALID" in result.codes


def test_a_long_string_is_refused_on_its_length_before_its_pattern():
    _, completion, _ = statements()
    completion["predicate"]["repository"]["name"] = "a/" + "b" * 300_000
    with within_budget(2.0):
        problems = schema.validate("completion", completion)
    assert any("too long" in p for p in problems)
    assert not any("pattern" in p and "repository" in p and "name" in p for p in problems)


def test_the_hostile_inputs_are_really_at_the_caps():
    """Guard against a test that quietly shrinks: each hostile line is within a
    few percent of the line cap."""
    for label, (kind, path, make_item) in HOSTILE.items():
        data, _ = _hostile_receipt(kind, path, make_item)
        line = {"enrollment": 0, "completion": 1, "acceptance": 2}[kind]
        size = len(data.split(b"\n")[line])
        assert size > 0.97 * limits.MAX_LINE_BYTES, (label, size)
    assert base64  # the envelope payload is base64: the cap counts encoded bytes
