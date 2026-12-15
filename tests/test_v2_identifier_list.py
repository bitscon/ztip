"""What a runner pass shows, identifier by identifier, and the checks that keep
CONFORMANCE.md honest about it.

* Every identifier carries exactly one label: shown by vectors (then a mutant the
  runner kills names it, and that mutant's proof vectors name it too), shown by
  the plane or issuer harness (then the harness cases are named), or not testable
  from outside (then the reason is given).
* CONFORMANCE.md holds that list exactly as the index gives it.
* The drift check fails when an identifier marked "vectors" has no mutant, or its
  mutants' proofs do not name it.
* Every document in docs/v2 carries identifiers, or says in its first lines that
  it is informative only.
* Every sentence with requirement language is listed in the index, identified or
  left out, so a reworded one fails the check until the index is written again.
"""
from __future__ import annotations

import importlib.util
import json
import shutil
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import conformance_index as CI  # noqa: E402

INDEX = json.loads(CI.INDEX.read_text("utf-8"))
LABELS = {"vectors", "harness", "not testable"}


def _mutants():
    spec = importlib.util.spec_from_file_location("v2_mutants_list",
                                                  REPO_ROOT / "scripts" / "v2-mutants.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_every_identifier_has_exactly_one_label_and_its_evidence():
    for s in INDEX["statements"]:
        label = s.get("shownBy")
        assert label in LABELS, s["id"]
        if label == "vectors":
            assert s["vectors"] and s["mutants"], s["id"]
        elif label == "harness":
            assert s["harness"], s["id"]
        else:
            assert s["reason"], s["id"]


def test_conformance_md_holds_the_list_the_index_gives():
    text = (REPO_ROOT / "CONFORMANCE.md").read_text("utf-8")
    assert CI.identifier_table(INDEX) in text


def test_the_drift_check_passes_with_the_mutants_as_they_are():
    assert [str(p) for p in CI.drift_problems(INDEX["statements"], _mutants().MUTANTS)] == []


def test_an_identifier_marked_vectors_without_a_mutant_is_drift():
    module = _mutants()
    target = next(s for s in INDEX["statements"] if s["shownBy"] == "vectors")
    left = [m for m in module.MUTANTS if target["id"] not in m.shows]
    problems = [str(p) for p in CI.drift_problems(INDEX["statements"], left)]
    assert any(target["id"] in p for p in problems)


def test_a_mutant_whose_proofs_do_not_name_its_identifier_is_drift():
    module = _mutants()
    mutant = module.MUTANTS[0]
    named = {v for s in INDEX["statements"] if s["id"] in mutant.shows for v in s["vectors"]}
    proof = next(v for s in INDEX["statements"] for v in s["vectors"] if v not in named)
    wrong = module.Mutant(mutant.name, mutant.what, mutant.file, mutant.old, mutant.new,
                          (proof,), mutant.shows)
    problems = [str(p) for p in CI.drift_problems(INDEX["statements"],
                                                  (wrong,) + tuple(module.MUTANTS[1:]))]
    assert any(mutant.name in p for p in problems)


@pytest.fixture
def docs(tmp_path):
    shutil.copytree(REPO_ROOT / "docs" / "v2", tmp_path / "v2")
    return tmp_path / "v2"


def test_every_document_has_identifiers_or_says_it_is_informative(docs):
    assert [str(p) for p in CI.document_problems(docs)] == []


def test_a_document_with_neither_fails_the_scan(docs):
    (docs / "notes.md").write_text("# Notes\n\nA plane keeps its records.\n", "utf-8")
    assert any("notes.md" in str(p) for p in CI.document_problems(docs))


def test_requirement_language_is_listed_identified_or_left_out():
    found = INDEX["requirementLanguage"]
    assert found["words"] and found["matched"] and found["leftOut"]
    assert any("Only then does it sign" in e["text"] for e in found["leftOut"] + found["matched"])


def test_a_reworded_requirement_sentence_changes_the_index(docs):
    path = docs / "witness-v1.md"
    text = path.read_text("utf-8")
    assert text.count("Only then does it sign") == 1
    path.write_text(text.replace("Only then does it sign", "Then it signs"), "utf-8")
    index, _ = CI.build(docs=docs)
    assert CI.render(index) != CI.INDEX.read_bytes()
    assert CI.changed_sentences(INDEX, index)
