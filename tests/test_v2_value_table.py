"""The table of every value that can change the verdict (verifier.md, VF-14).

Each row of the table names vectors in both directions: at least one in which the value is in
its form and read (ACCEPTED, or INCOMPLETE with no code on the github route) and at least one
in which it is refused (REFUSED, or bad input for a file the auditor supplied). This test fails
when a row lacks either direction, names a vector the suite does not hold, or names one whose
expected outcome is not that direction. It also holds the table to the leaf profile: every
extension of the profile's table, and every one of Fulcio's extensions, has a row.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import conformance_index as CI  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]
VERIFIER = REPO_ROOT / "docs" / "v2" / "verifier.md"
MANIFEST = REPO_ROOT / "vectors" / "v2" / "manifest.json"
START, END = "## Every value that can change the verdict", "## Known limits"


def table_rows(text: str | None = None) -> list[dict]:
    """The rows of the VF-14 table: value, where, form, accepted and refused vector names."""
    text = VERIFIER.read_text("utf-8") if text is None else text
    part = text[text.index(START):text.index(END)]
    rows = []
    for line in part.splitlines():
        if not line.startswith("| ") or line.startswith("| Value |") or line.startswith("|---"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split(" | ")]
        if len(cells) != 5:
            raise AssertionError(f"a row of other than five cells: {line[:80]}")
        value, where, form, accepted, refused = cells
        rows.append({"value": value, "where": where, "form": form,
                     "accepted": re.findall(r"`([a-z0-9-]+)`", accepted),
                     "refused": re.findall(r"`([a-z0-9-]+)`", refused)})
    return rows


def _vectors() -> dict:
    return {v["id"]: v for v in json.loads(MANIFEST.read_text("utf-8"))["vectors"]}


def resolve(name: str, vectors: dict) -> list[dict]:
    """The vectors a name stands for: itself, or its -sha1 and -sha256 forms."""
    if name in vectors:
        return [vectors[name]]
    return [vectors[f"{name}-{f}"] for f in ("sha1", "sha256") if f"{name}-{f}" in vectors]


def accepted_problem(vector: dict) -> str | None:
    expect = vector["expect"]
    if expect["verdict"] == "ACCEPTED" and not expect["codes"] and vector["normative"]:
        return None
    if (expect["verdict"] == "INCOMPLETE" and not expect["codes"] and vector["route"] == "github"
            and vector["normative"]):
        return None
    return f"{vector['id']} expects {expect['verdict']} {expect['codes']}"


def refused_problem(vector: dict) -> str | None:
    expect = vector["expect"]
    if vector["normative"] and expect["verdict"] in ("REFUSED", "BAD_INPUT"):
        return None
    return f"{vector['id']} expects {expect['verdict']} (normative: {vector['normative']})"


def problems(rows: list[dict], vectors: dict) -> list[str]:
    found = []
    for row in rows:
        for direction, judge in (("accepted", accepted_problem), ("refused", refused_problem)):
            if not row[direction]:
                found.append(f"{row['value']}: no {direction} vector")
            for name in row[direction]:
                held = resolve(name, vectors)
                if not held:
                    found.append(f"{row['value']}: {direction} vector {name} is not in the suite")
                found.extend(f"{row['value']}: {direction} {p}" for p in map(judge, held) if p)
    return found


@pytest.mark.requirement("VF-14")
def test_every_value_has_a_vector_in_each_direction():
    rows = table_rows()
    assert len(rows) >= 50
    assert problems(rows, _vectors()) == []


@pytest.mark.requirement("VF-14", "VF-10")
def test_every_profile_extension_and_fulcio_extension_has_a_row():
    text = VERIFIER.read_text("utf-8")
    profile = text[text.index("## The leaf certificate profile"):text.index("**The validity window.**")]
    table = text[text.index(START):text.index(END)]
    for oid in re.findall(r"\| `(\d+(?:\.\d+){3,})` \|", profile):
        assert f"`{oid}`" in table, oid
    named = set()
    for row in table_rows():
        named.update(int(n) for n in re.findall(r"\.1\.(\d+)", row["where"]))
        for low, high in re.findall(r"\.1\.(\d+)` to `\.1\.(\d+)", row["where"]):
            named.update(range(int(low), int(high) + 1))
    assert named >= {*range(1, 7), *range(8, 23)}, sorted({*range(1, 7), *range(8, 23)} - named)


@pytest.mark.parametrize("cut", ["accepted", "refused"])
def test_a_row_without_a_vector_in_one_direction_fails(cut):
    rows = table_rows()
    rows[0] = dict(rows[0], **{cut: []})
    assert any(f"no {cut} vector" in p for p in problems(rows, _vectors()))


def test_a_vector_of_the_wrong_direction_or_missing_fails():
    vectors = _vectors()
    row = {"value": "x", "accepted": ["refuse-envelope-invalid"], "refused": ["pass-public-good"]}
    assert len(problems([row], vectors)) == 4
    row = {"value": "x", "accepted": ["no-such-vector"], "refused": ["pass-public-good"]}
    assert any("not in the suite" in p for p in problems([row], vectors))


@pytest.mark.requirement("VF-14")
def test_the_table_is_the_constants_rows():
    assert CI.value_table_problems() == []
    assert len(json.loads(CI.CONSTANTS.read_text("utf-8"))["valueTable"]) == len(table_rows())


def _problems_after(tmp_path, edit):
    docs = tmp_path / "docs"
    docs.mkdir(exist_ok=True)
    (docs / "verifier.md").write_text(edit(VERIFIER.read_text("utf-8")), "utf-8")
    return CI.value_table_problems(docs)


def test_a_row_deleted_or_citing_another_rows_vector_fails(tmp_path):
    serial = next(line for line in VERIFIER.read_text("utf-8").splitlines()
                  if line.startswith("| the token's serial number |"))
    assert _problems_after(tmp_path, lambda t: t.replace(serial + "\n", ""))
    assert _problems_after(tmp_path, lambda t: t.replace(
        "`settled-certificate-der-serial-22-bytes`", "`settled-certificate-der-version-1`"))
    assert _problems_after(tmp_path, lambda t: t.replace(
        "`settled-certificate-sct-version-1`", "`settled-certificate-sct-extensions`"))


def test_a_github_vector_counts_as_read_only_when_normative():
    vector = {"id": "x", "route": "github", "normative": False,
              "expect": {"verdict": "INCOMPLETE", "codes": []}}
    assert accepted_problem(vector)
    assert accepted_problem(dict(vector, normative=True)) is None
