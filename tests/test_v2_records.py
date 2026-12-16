"""The records of ztip/v2/constants.json hold the documents still.

verifier.md's command-line table (VF-15) and the rules above it, the value table's rule
column (VF-14), and the text of every identified statement are recorded in
``constants.json``. A change to any of them is a problem for
``scripts/build-conformance-index.py --check`` until the record is changed with it, even when
the index is written again: each edit below is one that passed silently before the records
held it. Every statement shown by vectors also has a normative vector in each direction.
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import conformance_index as CI  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCS = REPO_ROOT / "docs" / "v2"
VERIFIER = DOCS / "verifier.md"


def _docs_after(tmp_path: Path, name: str, edit) -> Path:
    docs = tmp_path / "docs"
    if not docs.exists():
        shutil.copytree(DOCS, docs)
    path = docs / name
    before = path.read_text("utf-8")
    after = edit(before)
    assert after != before, "the edit changed nothing"
    path.write_text(after, "utf-8")
    return docs


def _row(text: str, start: str) -> str:
    """The first line that begins with ``start``, in the command-line table when it is one of
    its rows (the inputs table names the same flags first)."""
    table = text[text.index(CI.COMMAND_LINE):]
    for part in (table, text):
        found = [line for line in part.splitlines() if line.startswith(start)]
        if found:
            return found[0]
    raise AssertionError(f"no row {start}")


def _in_row(start: str, old: str, new: str):
    def edit(text):
        row = _row(text, start)
        assert old in row
        return text.replace(row, row.replace(old, new, 1))
    return edit


def test_the_records_hold_the_documents_as_they_are():
    assert CI.command_line_problems() == []
    assert CI.value_table_problems() == []
    statements, _ = CI.extract(CI.DOCS, CI.vocabulary())
    assert CI.statement_digest_problems(statements) == []
    assert CI.restatement_problems() == []


#: Rows and plain sentences that name a code, a flag, a field, a rule or a stage, edited: each
#: passed the check before these records held them, and fails it now.
RESTATEMENT_EDITS = {
    "key-change seq row": ("acceptance-v1.md", "the first seq of that chain the new key signs",
                           "the last seq of that chain the old key signs"),
    "anchoring row reading": ("verifier.md", "Each is read as another receipt is (AR-19, AR-25)",
                              "Each is read as another receipt is (AR-19)"),
    "anchoring row verdict": ("verifier.md", "is AR-20's and AR-26's", "is AR-26's"),
    "history row limit": ("verifier.md", "is in `limits` whatever the seq (AC-5)",
                          "is in `limits` above the genesis seq (AC-5)"),
    "retired-key fork": ("acceptance-v1.md",
                         "refuses it all the same (`CONFLICTING_RECEIPTS`, the safe side)",
                         "accepts it (the safe side)"),
    "no acceptance, no history": ("acceptance-v1.md", "(`ACCEPTANCE_MISSING`, R22.signature)",
                                  "(`KEY_INVALID`, R22.signature)"),
}


@pytest.mark.parametrize("name", sorted(RESTATEMENT_EDITS))
def test_a_sentence_that_restates_a_rule_changed_fails(tmp_path, name):
    document, old, new = RESTATEMENT_EDITS[name]
    docs = _docs_after(tmp_path, document, lambda t: t.replace(old, new, 1) if old in t else t)
    assert CI.restatement_problems(docs), name


@pytest.mark.requirement("AC-8")
def test_the_enrollment_code_of_ac8_is_under_a_key_word(tmp_path):
    docs = _docs_after(tmp_path, "acceptance-v1.md", lambda t: t.replace(
        "(`SIGNATURE_INVALID`, R2), MUST judge", "(`KEY_INVALID`, R2), MUST judge", 1))
    statements, _ = CI.extract(docs, CI.vocabulary())
    assert [p.where for p in CI.statement_digest_problems(statements)] == ["AC-8"]


VALUE_TABLE_EDITS = {
    "issuer name compared ignoring case": _in_row(
        "| issuer name |", "byte for byte", "case-insensitively"),
    "serial number any integer": _in_row(
        "| serial number | the leaf |",
        "zero or positive, at most `LEAF_SERIAL_MAX_BYTES` bytes, shortest form", "any integer"),
}


@pytest.mark.requirement("VF-14")
@pytest.mark.parametrize("name", sorted(VALUE_TABLE_EDITS))
def test_a_value_tables_rule_reworded_fails(tmp_path, name):
    docs = _docs_after(tmp_path, "verifier.md", VALUE_TABLE_EDITS[name])
    assert CI.value_table_problems(docs)


COMMAND_LINE_EDITS = {
    "the tree row deleted": lambda t: t.replace(_row(t, "| `--tree` |") + "\n", ""),
    "the missing witness key refused": _in_row(
        "| `--witness-key`, `--witness-key-id` |",
        "the witness line not checked, at best `INCOMPLETE`",
        "the witness line not checked: `SIGNATURE_INVALID`"),
    "the missing contract's code changed": _in_row(
        "| `--contract` |", "`POLICY_NOT_PUBLISHED`", "`CONTRACT_UNKNOWN`"),
    "the rule on values that begin with - dropped": lambda t: t.replace(
        ", or a next argument that begins with `-`,", ","),
    "another tree's other receipt decided failed": _in_row(
        "| `--other-receipt` |", "`CONFLICTING_RECEIPTS` (R23, stage 7), never left out",
        "`TREE_DECIDED_FAILED` (R23, stage 7)"),
    "another tree's other receipt left out": _in_row(
        "| `--other-receipt` |", "`CONFLICTING_RECEIPTS` (R23, stage 7), never left out",
        "left out"),
    "the history's stage moved": _in_row(
        "| `--other-receipt` |", "(R23, stage 7), never", "(R23, stage 6), never"),
    "--check-output no longer repeats": _in_row(
        "| `--check-output` |", "; repeats, once per id", ""),
    "the plane key's id clause removed": _in_row(
        "| `--plane-key`, `--plane-key-id` |",
        ", and so is a key that is not the one its id names", ""),
}


@pytest.mark.requirement("VF-15")
@pytest.mark.parametrize("name", sorted(COMMAND_LINE_EDITS))
def test_a_command_line_cell_or_rule_changed_fails(tmp_path, name):
    docs = _docs_after(tmp_path, "verifier.md", COMMAND_LINE_EDITS[name])
    assert CI.command_line_problems(docs)


def test_a_cell_naming_a_vector_of_another_outcome_fails(tmp_path):
    record = json.loads(CI.CONSTANTS.read_text("utf-8"))
    tree = next(r for r in record["commandLine"] if r["input"] == "`--tree`")
    tree["outcomes"]["missing"][0]["vectors"] = ["settled-cli-tree-twice"]
    tree["holds"] = ["settled-cli-tree-twice"]
    table = tmp_path / "constants.json"
    table.write_text(json.dumps(record), "utf-8")
    problems = [p.what for p in CI.command_line_problems(table=table)]
    assert any("does not give the missing cell's" in m for m in problems)
    assert any("is not a normative vector that is accepted" in m for m in problems)


R23_EDITS = {
    "a receipt that cannot count may count": lambda t: t.replace(
        "A verifier MUST first report every other receipt it was given that cannot count",
        "A verifier MAY count every other receipt it was given that cannot count"),
    "another tree's acceptance is left out": lambda t: t.replace(
        "`CONFLICTING_RECEIPTS` and never left out. [AR-15]",
        "`CONFLICTING_RECEIPTS` or left out. [AR-15]"),
    "the over-cap code changed": lambda t: t.replace(
        "or its lines) is\n`RECEIPT_TOO_LARGE`", "or its lines) is\n`SIGNATURE_INVALID`"),
}


@pytest.mark.requirement("AR-13", "AR-15")
@pytest.mark.parametrize("name", sorted(R23_EDITS))
def test_a_reworded_statement_fails_even_when_the_index_is_written_again(tmp_path, name):
    docs = _docs_after(tmp_path, "acceptance-rules.md", R23_EDITS[name])
    statements, _ = CI.extract(docs, CI.vocabulary())
    assert CI.statement_digest_problems(statements)


def test_a_statement_with_vectors_in_one_direction_only_fails(tmp_path):
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"vectors": [
        {"id": "a", "expect": {"verdict": "ACCEPTED", "codes": [], "exitCode": 0}},
        {"id": "b", "expect": {"verdict": "REFUSED", "codes": ["X"], "exitCode": 1}},
        {"id": "c-github-sha1", "expect": {"verdict": "INCOMPLETE", "codes": [],
                                           "exitCode": 3}},
    ]}), "utf-8")
    entries = [{"id": "R7", "shownBy": "vectors", "vectors": ["a", "b"]},
               {"id": "R6", "shownBy": "vectors", "vectors": ["b"]},
               {"id": "R5", "shownBy": "vectors", "vectors": ["a"]},
               {"id": "VF-12", "shownBy": "vectors", "vectors": ["b", "c-github-sha1"]},
               {"id": "R4", "shownBy": "not testable", "vectors": ["b"]}]
    problems = CI.direction_problems(entries, manifest)
    assert sorted(p.where for p in problems) == ["R5", "R6"]
    assert entries[3]["holds"] == ["c-github-sha1"]


def test_every_statement_shown_by_vectors_has_both_directions():
    index = json.loads(CI.INDEX.read_text("utf-8"))
    for entry in index["statements"]:
        if entry["shownBy"] == "vectors":
            assert entry["holds"] and entry["breaks"], entry["id"]


# -- R16: stage numbers in prose, and one outcome for each rule of a cell -----------------

#: Stage numbers changed in prose: each fails the check (finding: 34 changes passed before).
STAGE_EDITS = {
    "a stage 4 fault": ("acceptance-rules.md", "is a stage 4 fault", "is a stage 5 fault"),
    "a stage 6 fault": ("acceptance-rules.md", "is a stage 6 fault", "is a stage 7 fault"),
    "receipt file stage": ("receipt-file.md", "stage 1", "stage 2"),
    "verifier stage": ("verifier.md", "stage 2", "stage 3"),
}


@pytest.mark.parametrize("name", sorted(STAGE_EDITS))
def test_a_stage_number_changed_in_prose_fails(tmp_path, name):
    document, old, new = STAGE_EDITS[name]
    text = (CI.DOCS / document).read_text("utf-8")
    assert old in text, name
    docs = tmp_path / "docs"
    shutil.copytree(CI.DOCS, docs)
    (docs / document).write_text(text.replace(old, new, 1), "utf-8")
    assert CI.stage_problems(docs)


def test_the_stages_in_prose_are_the_record():
    assert CI.stage_problems() == []


def test_a_stage_beside_a_rule_is_the_stage_table_s(tmp_path):
    docs = tmp_path / "docs"
    shutil.copytree(CI.DOCS, docs)
    path = docs / "verifier.md"
    text = path.read_text("utf-8")
    assert "(R23, stage 7)" in text
    path.write_text(text.replace("(R23, stage 7)", "(R23, stage 4)", 1), "utf-8")
    assert any("which the stage table puts" in p.what for p in CI.stage_problems(docs))


@pytest.mark.requirement("VF-15")
def test_each_rule_of_a_cell_has_its_own_outcome(tmp_path):
    record = json.loads(CI.CONSTANTS.read_text("utf-8"))
    contract = next(r for r in record["commandLine"] if r["input"] == "`--contract`")
    contract["outcomes"]["malformed"] = contract["outcomes"]["malformed"][1:]
    table = tmp_path / "constants.json"
    table.write_text(json.dumps(record), "utf-8")
    problems = [p.what for p in CI.command_line_problems(table=table)]
    assert any("'over its cap' has no outcome of its own" in m for m in problems)


@pytest.mark.requirement("VF-15")
def test_each_command_line_rule_has_vectors_both_ways(tmp_path):
    record = json.loads(CI.CONSTANTS.read_text("utf-8"))
    record["commandLineRuleVectors"] = [r for r in record["commandLineRuleVectors"]
                                        if not r["rule"].startswith("`--` ends")]
    table = tmp_path / "constants.json"
    table.write_text(json.dumps(record), "utf-8")
    problems = [p.what for p in CI.command_line_problems(table=table)]
    assert any("has no record of vectors that keep and break it" in m for m in problems)
    record = json.loads(CI.CONSTANTS.read_text("utf-8"))
    record["commandLineRuleVectors"][0]["breaks"] = []
    table.write_text(json.dumps(record), "utf-8")
    problems = [p.what for p in CI.command_line_problems(table=table)]
    assert any("names no vector that break" in m for m in problems)
