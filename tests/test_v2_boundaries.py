"""R16: coverage is generated, not hand-picked.

Every number of ``ztip/v2/constants.json`` is either a limit held on both sides (a vector
exactly at it, not refused for it, and a vector one step past it, refused or bad input) at
every place it applies, or names why it is no limit. Every place a schema bounds a size has
its two generated vectors, measured exactly at the bound and one past it. A test here fails
when any limit or place lacks either side."""
from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import v2_boundaries as B  # noqa: E402

VECTORS = ROOT / "vectors" / "v2"
MANIFEST = json.loads((VECTORS / "manifest.json").read_text("utf-8"))["vectors"]
BY_ID = {v["id"]: v for v in MANIFEST if v["normative"]}
TABLE = json.loads((ROOT / "ztip" / "v2" / "constants.json").read_text("utf-8"))
NUMBERS = {e["name"]: e["value"] for e in TABLE["constants"] + TABLE["figures"]}


def _sizes(stem: str) -> list[dict]:
    return [BY_ID[n] for n in (f"{stem}-sha1", f"{stem}-sha256", stem) if n in BY_ID]


def test_every_number_is_a_limit_or_says_why_not():
    limits = set(B.CODE_LIMITS) | set(B.SCHEMA_LIMITS)
    assert not (limits & set(B.NOT_LIMITS)), "a number is both a limit and no limit"
    assert set(NUMBERS) - limits - set(B.NOT_LIMITS) == set(), "numbers with no ledger entry"
    assert (limits | set(B.NOT_LIMITS)) - set(NUMBERS) == set(), "ledger names no number"
    assert all(reason.strip() for reason in B.NOT_LIMITS.values())


@pytest.mark.parametrize("name", sorted(B.CODE_LIMITS))
def test_every_limit_the_code_reads_is_held_on_both_sides(name):
    pairs = B.CODE_LIMITS[name]["pairs"]
    assert pairs, name
    for at, past in pairs:
        at_side, past_side = _sizes(at), _sizes(past)
        assert at_side and past_side, (name, at, past)
        for a in at_side:
            for b in past_side:
                assert (a["expect"]["verdict"], a["expect"]["codes"]) != (
                    b["expect"]["verdict"], b["expect"]["codes"]), (name, a["id"], b["id"])
        assert all(b["expect"]["verdict"] in ("REFUSED", "BAD_INPUT", "PARTIAL")
                   for b in past_side), (name, past)


def test_every_function_that_reads_a_limit_names_its_vectors():
    reads = B.code_places()
    for name, sites in reads.items():
        sites = {s for s in sites if not s.endswith(":-")}
        if name in B.NOT_LIMITS:
            continue
        assert name in B.CODE_LIMITS or not sites, (name, sites)
        if name in B.CODE_LIMITS:
            assert sites <= set(B.CODE_LIMITS[name]["sites"]), (name, sites)
    for name, entry in B.CODE_LIMITS.items():
        assert set(entry["sites"]) <= set(reads.get(name, ())), (name, entry["sites"])


@pytest.mark.parametrize("name", sorted(B.SCHEMA_LIMITS))
def test_every_schema_limit_bounds_a_place(name):
    assert B.schema_limit_places(name, NUMBERS[name]), name


SPECS = B.schema_specs()


def test_every_schema_place_has_both_sides():
    sides: dict[str, set] = {}
    for spec in SPECS:
        sides.setdefault(spec.place.text, set()).add(spec.side)
        if spec.shadowed:
            assert spec.place.slug in B.SHADOWED and B.SHADOWED[spec.place.slug].strip()
        if spec.shadowed or spec.existing:
            assert _sizes(spec.id), spec.id
        else:
            assert spec.id in BY_ID, spec.id
    assert len(sides) == len(B.schema_places())
    assert all(len(s) == 2 and "at" in s for s in sides.values())


def test_the_generated_vectors_are_the_ones_written():
    written = {v for v in BY_ID if v.startswith("limit-")}
    generated = {s.id for s in SPECS if not (s.shadowed or s.existing)}
    assert written == generated


def _documents(entry: dict) -> dict:
    """The statements of a vector's receipt, its contract text and its revocation list."""
    found: dict = {}
    for line in (VECTORS / entry["receipt"]).read_bytes().split(b"\n"):
        if not line.strip():
            continue
        statement = json.loads(base64.b64decode(json.loads(line)["payload"]))
        kind = statement["predicateType"].rstrip("/").split("/")[-2]
        found[{"gate-key": "enrollment", "verification_summary": "acceptance"}.get(kind, kind)] = \
            statement
    contracts = entry["args"].get("--contract", [])
    contracts = contracts if isinstance(contracts, list) else [contracts]
    if contracts:
        found["contract"] = json.loads((VECTORS / contracts[0]).read_bytes())
    if "--revocations" in entry["args"]:
        line = json.loads((VECTORS / entry["args"]["--revocations"]).read_bytes()
                          .split(b"\n")[0])
        found["revocations"] = json.loads(base64.b64decode(line["payload"]))
    return found


@pytest.mark.parametrize("spec", [s for s in SPECS if not (s.shadowed or s.existing)],
                         ids=lambda s: s.id)
def test_each_generated_vector_sits_where_it_says(spec):
    docs = _documents(BY_ID[spec.id])
    measured = B.measure(spec.place, docs, docs.get("contract"), docs.get("revocations"))
    assert measured == spec.size, (spec.id, measured, spec.size)


@pytest.mark.parametrize("spec", [s for s in SPECS if s.place.slug in B.AT_VECTOR
                                  and s.side == "at"], ids=lambda s: s.id)
def test_a_bound_only_a_p256_key_reaches_is_held_by_its_vector(spec):
    docs = _documents(BY_ID[spec.id])
    measured = B.measure(spec.place, docs, docs.get("contract"), docs.get("revocations"))
    assert measured == spec.size, (spec.id, measured, spec.size)
    assert BY_ID[spec.id]["expect"]["verdict"] == "ACCEPTED"


# -- numbers inside patterns ---------------------------------------------------------------------

import ast  # noqa: E402
import re  # noqa: E402

_QUANTIFIER = re.compile(r"\{(\d+)(?:,(\d*))?\}")
#: The only numbers a pattern may write itself: the widths of fixed forms the documents name
#: whole. Every other count in a pattern is a constant of the table, held on both sides.
FIXED_QUANTIFIERS = {
    "{2}": "a two-digit field of a time (month, day, hour, minute, second) or a percent-"
           "encoded byte",
    "{4}": "a four-digit year, or a group of a UUID",
    "{8}": "the first group of a UUID",
    "{12}": "the last group of a UUID",
    "{0,2}": "the padding of base64",
    "{42}": "base64 of a fixed 32 bytes: 42 characters, then the last character's form",
    "{121}": "base64 of a fixed 91 bytes (a P-256 key): 121 characters, then the last "
             "character's form and its padding",
}


def _regex_literals():
    """Every string or bytes literal of ``ztip/v2`` that reads as a pattern, with where."""
    for path in sorted((ROOT / "ztip" / "v2").glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
                text = node.value if isinstance(node.value, str) else node.value.decode("latin-1")
                if re.search(r"[\[\]\\(]", text):
                    yield f"{path.name}:{node.lineno}", text


def test_no_code_pattern_writes_a_count_of_its_own():
    found = [(where, m.group()) for where, text in _regex_literals()
             for m in _QUANTIFIER.finditer(text) if m.group() not in FIXED_QUANTIFIERS]
    assert not found, ("counts written in code patterns, not read from constants.json: "
                       + ", ".join(f"{w} {q}" for w, q in found))


def _schema_patterns():
    def walk(node, where):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "pattern" and isinstance(value, str):
                    yield where, value
                yield from walk(value, f"{where}/{key}")
        elif isinstance(node, list):
            for i, value in enumerate(node):
                yield from walk(value, f"{where}/{i}")
    for path in sorted((ROOT / "ztip" / "v2" / "schemas").glob("*.json")):
        yield from walk(json.loads(path.read_text("utf-8")), path.name)


def test_every_count_in_a_schema_pattern_is_a_held_limit():
    """A count in a schema pattern is a held limit (a constant of the ledger, read as it is,
    or less the one or two characters the pattern writes before it) or a fixed form."""
    held = {NUMBERS[name] for name in set(B.CODE_LIMITS) | set(B.SCHEMA_LIMITS)}
    loose = []
    for where, pattern in _schema_patterns():
        for m in _QUANTIFIER.finditer(pattern):
            if m.group() in FIXED_QUANTIFIERS:
                continue
            top = int(m.group(2) or m.group(1))
            if not {top, top + 1, top + 2} & held:
                loose.append(f"{where} {m.group()}")
    assert not loose, "counts in schema patterns that no held limit names: " + ", ".join(loose)
