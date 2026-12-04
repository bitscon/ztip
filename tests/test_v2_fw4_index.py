"""Fix wave 4: the index tool's arguments, the offline wrapper and the workflow."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = REPO_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))


# ---------------------------------------------------------------- the index tool

def _index_tool(monkeypatch, tmp_path):
    """The index tool with its index file moved to a scratch folder and a cheap build."""
    spec = importlib.util.spec_from_file_location(
        "build_conformance_index_fw4", SCRIPTS / "build-conformance-index.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    target = tmp_path / "docs" / "v2" / "conformance-index.json"
    target.parent.mkdir(parents=True)
    calls = []

    def build():
        calls.append("build")
        return {"counts": {}, "statements": []}, []

    monkeypatch.setattr(tool.CI, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(tool.CI, "INDEX", target)
    monkeypatch.setattr(tool.CI, "build", build)
    monkeypatch.setattr(tool.CI, "render", lambda index: b"{}\n")
    return tool, target, calls


def _exit_status(tool, argv):
    try:
        return tool.main(argv)
    except SystemExit as stop:
        return stop.code


@pytest.mark.parametrize("argv", [
    ["--help"], ["-h"], ["--help", "--check"],
    ["--chek"], ["--che"], ["--check", "--verbose"], ["--check=1"], ["-c"],
    ["extra"], ["--check", "extra"],
    ["--junit"], ["--junit", "--check"], ["--junit", "report.xml"],
])
def test_index_tool_writes_nothing_on_help_or_a_bad_argument(argv, monkeypatch, tmp_path, capsys):
    tool, target, calls = _index_tool(monkeypatch, tmp_path)
    status = _exit_status(tool, argv)
    assert not target.exists(), argv
    assert not calls, argv  # nothing was read or built either
    if argv[0] in ("--help", "-h"):
        assert status == 0, argv
        assert "--check" in capsys.readouterr().out
    else:
        assert status == 2, argv


def test_index_tool_still_writes_and_checks(monkeypatch, tmp_path):
    tool, target, calls = _index_tool(monkeypatch, tmp_path)
    assert _exit_status(tool, ["--check"]) == 1  # there is no index yet
    assert not target.exists()
    assert _exit_status(tool, []) == 0
    assert target.read_bytes() == b"{}\n"
    assert _exit_status(tool, ["--check"]) == 0
    assert calls == ["build", "build", "build"]
