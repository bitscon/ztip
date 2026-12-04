"""Rule R0's structural validation agrees with the JSON Schemas.

``ztip.v2.schema`` applies ``schemas/v2/`` with no dependency. This file runs a
large corpus of mutated statements and contract texts through it and through
the reference implementation (``jsonschema``, a test-only dependency) and
requires the same answer for every one. The reference runs with ZTIP's integer
rule (a number written with a fraction, such as 1.0, is not an integer), which
the documents state.
"""

import json
import random
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from test_v2_robustness import VALIDATORS, mutate, paths  # noqa: E402
from ztip.v2 import identifiers, schema  # noqa: E402

EXAMPLES = REPO_ROOT / "examples" / "v2"
BASES = {
    "completion": ["completion-level-1-pass.json", "completion-level-1-refusal.json",
                   "completion-level-2-github.json", "completion-level-2-plane-witnessed.json"],
    "enrollment": ["gate-key-level-1.json"],
    "acceptance": ["acceptance-level-1-pass.json", "acceptance-level-1-refusal.json",
                   "acceptance-level-2-plane-witnessed.json"],
    "contract": ["contracts/contract-terms-v7.json", "contracts/contract-terms-level-2.json"],
    "witness": ["witness-level-2-plane-witnessed.json"],
    "revocations": ["revocations-example.json"],
}

SCALARS = [None, True, False, 0, 1, -1, 1.0, 2.5, 2 ** 64, "", "x", [], ["x"], {}, {"x": 1}]


def string_variants(text):
    yield text + "\n"
    yield "-" + text
    yield "." + text
    yield text.upper()
    yield text + "\u202e"
    yield text[:1] + "\u200b" + text[1:]
    yield text + "\u00e9"
    yield text + " x"
    yield text * 40
    for ch in "$();&'`\"\\/~:@?#%[]":
        yield text[:1] + ch + text[1:]
    yield re.sub(r"[0-9]", lambda m: chr(0xFF10 + int(m.group())), text)
    yield re.sub(r"[0-9]", lambda m: chr(0x0660 + int(m.group())), text)
    if re.fullmatch(r"[0-9]{4}-.*Z", text):
        for time in ("2026-12-03T15:04:41.123456Z", "2026-12-03T15:04:41.1234567Z",
                     "2016-12-31T23:59:60Z", "2026-02-29T00:00:00Z", "2028-02-29T00:00:00Z",
                     "0000-01-01T00:00:00Z", "2026-12-03T24:00:00Z", "2026-12-03 15:04:41Z",
                     "2026-12-03T15:04:41z", "2026-12-03T15:04:41+00:00",
                     "2026-13-03T15:04:41Z", "2026-12-32T15:04:41Z"):
            yield time


def number_variants(value):
    yield value + 1
    yield value - 1
    yield float(value)
    yield -value
    yield True


def mutants(doc):
    for path in paths(doc):
        node = doc
        for key in path:
            node = node[key]
        for value in SCALARS:
            yield mutate(doc, path, value)
        if isinstance(node, str):
            for value in string_variants(node):
                yield mutate(doc, path, value)
        if isinstance(node, int) and not isinstance(node, bool):
            for value in number_variants(node):
                yield mutate(doc, path, value)
        if isinstance(node, list):
            yield mutate(doc, path, node + node[:1])
            yield mutate(doc, path, node + ["extra"])
            yield mutate(doc, path, node[1:])
        if isinstance(node, dict):
            yield mutate(doc, path, {**node, "unknownMember": 1})
            for key in node:
                yield mutate(doc, path, {k: v for k, v in node.items() if k != key})
    for key in doc:
        yield {k: v for k, v in doc.items() if k != key}


def corpus():
    rng = random.Random(20261203)
    for kind, names in BASES.items():
        for name in names:
            base = json.loads((EXAMPLES / name).read_text("utf-8"))
            single = list(mutants(base))
            for mutant in single:
                yield kind, mutant
            for _ in range(300):
                first = rng.choice(single)
                second_path = rng.choice(list(paths(first)) or [()])
                if second_path:
                    yield kind, mutate(first, second_path, rng.choice(SCALARS + ["", "x"]))


CORPUS = list(corpus())


def test_the_corpus_is_large_and_mixed():
    assert len(CORPUS) > 10000
    verdicts = [not list(VALIDATORS[k].iter_errors(d)) for k, d in CORPUS[:4000]]
    assert any(verdicts) and not all(verdicts)


@pytest.mark.parametrize("kind", sorted(BASES))
def test_the_package_validator_agrees_with_the_reference_on_every_mutant(kind):
    disagreements = []
    for k, doc in CORPUS:
        if k != kind:
            continue
        reference = not list(VALIDATORS[kind].iter_errors(doc))
        ours = schema.validate(kind, doc) == []
        if reference != ours:
            disagreements.append((reference, ours, json.dumps(doc)[:300]))
    assert disagreements == [], disagreements[:3]


@pytest.mark.parametrize("kind", sorted(BASES))
def test_the_worked_examples_are_valid(kind):
    for name in BASES[kind]:
        doc = json.loads((EXAMPLES / name).read_text("utf-8"))
        assert schema.validate(kind, doc) == []
        assert not list(VALIDATORS[kind].iter_errors(doc))


def test_a_schema_keyword_the_interpreter_does_not_know_is_refused():
    with pytest.raises(schema.SchemaError):
        schema._check_keywords({"type": "string", "patternProperties": {}}, "test")
    with pytest.raises(schema.SchemaError):
        schema._check_keywords({"format": "uri"}, "test")


def test_the_package_copy_of_the_schemas_is_current():
    proc = subprocess.run([sys.executable, str(REPO_ROOT / "scripts" / "sync-package-schemas.py"),
                           "--check"], capture_output=True, text=True, cwd=str(REPO_ROOT))
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_digit_classes_are_ascii_everywhere():
    r"""No pattern uses ``\d``, which matches non-ASCII digits in Python and in
    Unicode-mode ECMA-262: every schema pattern and every raw-string regex in the
    package spells digits ``[0-9]``."""
    def patterns(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "pattern":
                    yield value
                yield from patterns(value)
        elif isinstance(node, list):
            for value in node:
                yield from patterns(value)
    for path in (REPO_ROOT / "schemas" / "v2").glob("*.json"):
        for pattern in patterns(json.loads(path.read_text("utf-8"))):
            assert "\\d" not in pattern, (path, pattern)
    for path in (REPO_ROOT / "ztip" / "v2").glob("*.py"):
        for literal in re.findall(r'\br"([^"\n]*)"', path.read_text("utf-8")):
            assert "\\d" not in literal, (path, literal)


def test_a_deeply_nested_value_is_refused_without_recursing():
    deep = "x"
    for _ in range(5000):
        deep = [deep]
    doc = json.loads((EXAMPLES / "completion-level-1-pass.json").read_text("utf-8"))
    doc["predicate"]["extra"] = deep
    assert schema.validate("completion", doc)


def test_the_identifier_kinds_are_what_the_schemas_use():
    defs = json.loads((REPO_ROOT / "schemas" / "v2" / "identifiers.schema.json")
                      .read_text("utf-8"))["$defs"]
    assert set(defs) == {kind.name for kind in identifiers.KINDS.values()}
