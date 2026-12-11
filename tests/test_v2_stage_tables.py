"""The stage tables of the documents are held to the code: the stage order of
acceptance-rules.md (AR-12) to ``rules.RULE_STAGE``, and the reading order of
receipt-file.md to ``receipt.READING_ORDER`` and to the reader itself, step by step: a line
faulty at each step gives that step's code and stage."""
from __future__ import annotations

import base64
import contextlib
import io
import json
import re
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import v2_test_signing as S  # noqa: E402

from ztip.v2 import codes as C  # noqa: E402
from ztip.v2 import command, conformance, receipt, rules  # noqa: E402

DOCS = REPO_ROOT / "docs" / "v2"


def _table(path: Path, heading: str) -> list[list[str]]:
    """The rows of the first table after ``heading``, each a list of cells."""
    text = path.read_text("utf-8")
    start = text.index(heading)
    rows = []
    for line in text[start:].split("\n")[1:]:
        if line.startswith("|"):
            rows.append([cell.strip() for cell in line.strip().strip("|").split(" | ")])
        elif rows:
            break
    return rows[2:]


def _rules_in(cell: str) -> list[str]:
    """The rules a cell of the stage table names, ranges ("R8 to R16") written out."""
    found = []
    for first, last in re.findall(r"\b(R\d+(?:\.signature)?)(?: to (R\d+))?", cell):
        if last:
            found += [f"R{n}" for n in range(int(first[1:]), int(last[1:]) + 1)]
        else:
            found.append(first)
    return found


def test_the_stage_order_table_is_the_code_s():
    rows = _table(DOCS / "acceptance-rules.md", "## The stage order")
    assert [int(re.match(r"Stage (\d)", r[0]).group(1)) for r in rows] == list(rules.STAGES)
    listed: dict[str, list[int]] = {}
    for row in rows:
        stage = int(re.match(r"Stage (\d)", row[0]).group(1))
        for rule in _rules_in(row[2]):
            listed.setdefault(rule, []).append(stage)
    assert set(listed) == set(rules.RULE_STAGE), "every rule is in the table once at least"
    for rule, stage in rules.RULE_STAGE.items():
        # R0 and R1 span the reading stages (their findings carry their own stage); every
        # other rule stands in exactly one stage, its own.
        if rule in ("R0", "R1"):
            assert stage in listed[rule], rule
        else:
            assert listed[rule] == [stage], rule


def test_the_reading_order_table_is_the_reader_s():
    rows = _table(DOCS / "receipt-file.md", "## Reading order")
    wanted = [(text, f"`{code}`", f"stage {stage}") for _, text, code, stage
              in receipt.READING_ORDER]
    assert [tuple(r) for r in rows] == wanted


def _line(doc) -> bytes:
    return doc if isinstance(doc, bytes) else S.compact(doc)


def _envelope(data: bytes, **changes) -> dict:
    envelope = S.envelope(data, S.GATE)
    envelope.update(changes)
    return envelope


_STATEMENT = S.passing("level-1", "sha1")["completion"]
_PAYLOAD = S.render(_STATEMENT)
_BUNDLE = json.loads(S.assemble(S.passing("public-good", "sha1")).split(b"\n")[0])


def _bundle(**changes) -> dict:
    bundle = json.loads(json.dumps(_BUNDLE))
    for path, value in changes.items():
        node = bundle
        steps = path.split(".")
        for step in steps[:-1]:
            node = node[int(step)] if step.isdigit() else node[step]
        node[steps[-1]] = value
    return bundle


def _raw_payload(data: bytes) -> dict:
    envelope = S.envelope(_PAYLOAD, S.GATE)
    envelope["payload"] = base64.b64encode(data).decode()
    return envelope


#: One line faulty at each step of the reading order, and at no step before it.
FAULTY = {
    "line-bytes": b"\xef\xbb\xbf{}",
    "line-json": b'{"a": 1, "a": 1}',
    "line-object": b"[]",
    "line-names": b'{"\\u00e9": 1}',
    "bundle-members": {"mediaType": "x", "dsseEnvelope": 1},
    "envelope-members": dict(_envelope(_PAYLOAD), extra=1),
    "envelope-shape": _envelope(_PAYLOAD, signatures=[]),
    "bundle-material": _bundle(**{"verificationMaterial.certificate.raw_bytes": "AAAA"}),
    "type-values": _envelope(_PAYLOAD, payloadType="application/json"),
    "payload-bytes": _raw_payload(b"\xef\xbb\xbf" + _PAYLOAD),
    "payload-json": _raw_payload(b'{"a": 1, "a": 1}'),
    "payload-names": _raw_payload(b'{"\\u00e9": 1}'),
    "payload-object": _raw_payload(b"[]"),
    "statement-members": _raw_payload(b'{"extra": 1}'),
    "predicate-type-string": _raw_payload(b'{"predicateType": 1}'),
    "predicate-type-value": _raw_payload(b'{"predicateType": "x"}'),
    "bundle-binding": {"mediaType": _BUNDLE["mediaType"],
                       "verificationMaterial": _BUNDLE["verificationMaterial"],
                       "dsseEnvelope": _envelope(_PAYLOAD)},
}


def test_every_step_has_a_faulty_line():
    assert list(FAULTY) == [step for step, _, _, _ in receipt.READING_ORDER]


@pytest.mark.parametrize("step,text,code,stage", receipt.READING_ORDER,
                         ids=[s for s, _, _, _ in receipt.READING_ORDER])
def test_the_reader_gives_each_step_its_code_and_stage(step, text, code, stage):
    line = receipt._read_line(1, _line(FAULTY[step]))
    assert (line.code, line.stage) == (code, stage), (step, line.envelope_problems,
                                                      line.statement_problems)
    assert line.kind is None


_VECTORS = REPO_ROOT / "vectors" / "v2"
#: A line whose payload is [1]: a stage 2 fault (STATEMENT_INVALID).
_ARRAY_LINE = _line(_envelope(b"[1]"))


def _codes(tmp_path: Path, data: bytes) -> tuple:
    """The codes the verifier gives ``data`` judged as the passing level-1 vector."""
    vector = next(v for v in conformance.load_manifest(_VECTORS)
                  if v["id"] == "pass-level-1-sha1")
    path = tmp_path / "receipt.intoto.jsonl"
    path.write_bytes(data)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        command.main([str(path)] + conformance.text_args(vector, _VECTORS)[1:] + ["--json"])
    return tuple(json.loads(out.getvalue())["codes"])


@pytest.mark.parametrize("step,text,code,stage", receipt.READING_ORDER,
                         ids=[s for s, _, _, _ in receipt.READING_ORDER])
def test_each_reading_step_beside_a_stage_2_fault_reports_only_the_first_stage(
        tmp_path, step, text, code, stage):
    """Each reading step's fault on one more line, beside one more line whose payload is
    [1] (stage 2): only the earlier stage's codes are reported, both when the stages are
    the same (AR-12). A step judged at the wrong stage gives other codes."""
    passing = (_VECTORS / next(v for v in conformance.load_manifest(_VECTORS)
                               if v["id"] == "pass-level-1-sha1")["receipt"]).read_bytes()
    data = passing + _line(FAULTY[step]) + b"\n" + _ARRAY_LINE + b"\n"
    wanted = {1: {code}, 2: {code, C.STATEMENT_INVALID}}.get(stage, {C.STATEMENT_INVALID})
    assert _codes(tmp_path, data) == tuple(sorted(wanted)), step


def test_the_codes_are_the_reader_s_only():
    assert {code for _, _, code, _ in receipt.READING_ORDER} == {C.ENVELOPE_INVALID,
                                                                 C.STATEMENT_INVALID}
