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
