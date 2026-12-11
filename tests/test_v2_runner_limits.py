"""A vector may name lines the report's ``limits`` list must hold (``expect.limits``):
the runner then fails an implementation whose report leaves one out, even when its
verdict, codes and exit code are right. The vector for a level-1 receipt judged
without the repository's numeric id names the line that says so (R7)."""
from __future__ import annotations

import json
import shlex
import sys
from pathlib import Path

import pytest

from ztip.v2 import conformance

REPO_ROOT = Path(__file__).resolve().parents[1]
VECTORS = REPO_ROOT / "vectors" / "v2"
VECTOR = "settled-level-1-no-repository-id-sha1"
LINE = "repository not checked by its numeric id"


def _fake(tmp_path: Path, limits: list) -> str:
    script = tmp_path / "fake.py"
    script.write_text("import json, sys\n"
                      f"print(json.dumps({{'verdict': 'ACCEPTED', 'codes': [], "
                      f"'limits': {limits!r}}}))\nsys.exit(0)\n")
    return " ".join(shlex.quote(p) for p in (sys.executable, str(script)))


def _run(capsys, template: str):
    capsys.readouterr()
    code = conformance.main(["--implementation", template, "--vectors", str(VECTORS),
                             "--only", VECTOR, "--json"])
    return code, json.loads(capsys.readouterr().out)["results"][0]


def test_the_vector_names_the_limits_line():
    manifest = json.loads((VECTORS / "manifest.json").read_text("utf-8"))
    vector = next(v for v in manifest["vectors"] if v["id"] == VECTOR)
    assert vector["expect"]["limits"] == [LINE]


@pytest.mark.requirement("R7")
def test_a_report_without_the_limits_line_differs(tmp_path, capsys):
    code, result = _run(capsys, _fake(tmp_path, ["something else"]))
    assert code == 1 and result["problem"] == "differs: limits"


def test_a_report_with_the_limits_line_passes(tmp_path, capsys):
    code, result = _run(capsys, _fake(tmp_path, [LINE + ": no --repository-id was given"]))
    assert code == 0 and result["result"] == "pass"


def test_limits_that_are_not_a_list_of_strings_differ(tmp_path, capsys):
    script = tmp_path / "fake.py"
    script.write_text("import json, sys\nprint(json.dumps({'verdict': 'ACCEPTED', "
                      "'codes': [], 'limits': 'repository not checked'}))\n")
    template = " ".join(shlex.quote(p) for p in (sys.executable, str(script)))
    code, result = _run(capsys, template)
    assert code == 1 and result["problem"] == "differs: limits"
