"""The index tool's arguments, the offline wrapper and the workflow."""

from __future__ import annotations

import importlib.util
import shutil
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
        "build_conformance_index_tool", SCRIPTS / "build-conformance-index.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    target = tmp_path / "docs" / "v2" / "conformance-index.json"
    target.parent.mkdir(parents=True)
    calls = []

    def build():
        calls.append("build")
        return {"counts": {}, "statements": []}, []

    conformance_md = tmp_path / "CONFORMANCE.md"
    shutil.copy(tool.CI.CONFORMANCE_MD, conformance_md)
    monkeypatch.setattr(tool.CI, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(tool.CI, "INDEX", target)
    # Writing the index also writes the generated parts of CONFORMANCE.md: a copy, never
    # the repository's own file.
    monkeypatch.setattr(tool.CI, "CONFORMANCE_MD", conformance_md)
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


# ------------------------------------------- the offline wrapper and the workflow

import os  # noqa: E402
import re  # noqa: E402
import subprocess  # noqa: E402

WRAPPER = SCRIPTS / "ci-offline.sh"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "validate.yml"
LOCK = REPO_ROOT / "requirements-lock.txt"
#: A datagram "connection" sends nothing: it only sets the peer. 192.0.2.1 is a
#: documentation address (RFC 5737), so even an unblocked run reaches nothing.
CONNECT = ("import socket, sys\n"
           "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
           "s.connect((sys.argv[1], int(sys.argv[2])))\n")
BLOCKED = "ci-offline: the network is blocked"


def _offline(*command, env=None):
    return subprocess.run([str(WRAPPER), *command], capture_output=True, text=True,
                          timeout=60, cwd=REPO_ROOT, env=env)


def test_no_script_or_workflow_asks_for_privilege():
    words = ["su" + "do", "do" + "as", "pk" + "exec", "un" + "share"]
    seen = 0
    for folder in (SCRIPTS, REPO_ROOT / ".github"):
        for path in sorted(folder.rglob("*")):
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            seen += 1
            text = path.read_text("utf-8", errors="replace")
            for word in words:
                assert not re.search(rf"\b{word}\b", text), (path.name, word)
    assert seen > 5


def test_offline_wrapper_blocks_the_network_inside_the_process():
    refused = _offline(sys.executable, "-c", CONNECT, "192.0.2.1", "9")
    assert refused.returncode != 0 and BLOCKED in refused.stderr, refused.stderr[-300:]
    lookup = _offline(sys.executable, "-c",
                      "import socket; socket.getaddrinfo('example.invalid', 443)")
    assert lookup.returncode != 0 and BLOCKED in lookup.stderr, lookup.stderr[-300:]


def test_offline_wrapper_leaves_the_loopback_for_in_test_servers():
    local = _offline(sys.executable, "-c", CONNECT, "127.0.0.1", "9")
    assert local.returncode == 0, local.stderr[-300:]


def test_offline_wrapper_holds_in_a_python_child_of_the_command():
    child = ("import subprocess, sys\n"
             "sys.exit(subprocess.call([sys.executable, '-c', sys.argv[1], '192.0.2.1', '9']))\n")
    refused = _offline(sys.executable, "-c", child, CONNECT)
    assert refused.returncode != 0 and BLOCKED in refused.stderr, refused.stderr[-300:]


def test_offline_wrapper_runs_nothing_when_the_block_is_not_in_force(tmp_path):
    # A stand-in interpreter that does not load the block (-S: no site module), so
    # the wrapper's proof fails.
    fake = tmp_path / "python3"
    fake.write_text(f"#!/bin/sh\nexec '{sys.executable}' -S \"$@\"\n", "utf-8")
    fake.chmod(0o755)
    env = dict(os.environ, PATH=f"{tmp_path}{os.pathsep}{os.environ.get('PATH', '')}")
    marker = tmp_path / "ran"
    done = _offline("/bin/sh", "-c", f"echo ran > '{marker}'", env=env)
    assert done.returncode == 1 and not marker.exists(), done.stderr[-300:]
    assert "not running" in done.stderr
    usage = _offline()
    assert usage.returncode == 2


def _lock_entries():
    entries = {}
    logical = LOCK.read_text("utf-8").replace("\\\n", " ")
    for line in logical.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        requirement, *options = line.split()
        name, pin, version = requirement.partition("==")
        assert pin and version, line
        hashes = [option for option in options if option.startswith("--hash=")]
        assert hashes and len(hashes) == len(options), line
        for value in hashes:
            assert re.fullmatch(r"--hash=sha256:[0-9a-f]{64}", value), line
        assert name not in entries, name
        entries[name.lower().replace("_", "-")] = version
    return entries


def test_workflow_installs_only_pinned_dependencies_with_hashes():
    entries = _lock_entries()
    for line in (REPO_ROOT / "requirements-dev.txt").read_text("utf-8").splitlines():
        name = re.match(r"[A-Za-z0-9_.-]+", line)
        if name:
            assert name.group(0).lower() in entries, name.group(0)
    for build_requirement in ("setuptools", "wheel"):
        assert build_requirement in entries
    installs = [line.strip() for line in WORKFLOW.read_text("utf-8").splitlines()
                if re.search(r"\bpip\b.*\binstall\b", line) and not line.lstrip().startswith("#")]
    assert len(installs) == 2, installs
    locked, package = installs
    assert "--require-hashes" in locked and "--no-deps" in locked
    assert "-r requirements-lock.txt" in locked and "--upgrade" not in locked
    assert package.endswith(" .") and "--no-index" in package and "--no-deps" in package
    assert "--no-build-isolation" in package


# ------------------------------------------------- every refusal is registered

import shutil  # noqa: E402

import conformance_index as CI  # noqa: E402

PACKAGE_V2 = REPO_ROOT / "ztip" / "v2"


def _planted_package(tmp_path, module, old, new):
    copy = tmp_path / "v2"
    copy.mkdir()
    for path in PACKAGE_V2.glob("*.py"):
        shutil.copy(path, copy / path.name)
    target = copy / module
    text = target.read_text("utf-8")
    assert old in text, old
    target.write_text(text.replace(old, new, 1), "utf-8")
    return copy


def test_every_refusal_the_package_can_raise_is_registered():
    assert [str(problem) for problem in CI.refusal_problems()] == []


@pytest.mark.parametrize("module, old, new, expected", [
    # a rule refuses with a code its entry in RULES does not carry
    ("rules.py", "return _refuse(rule, [C.PREDICATE_UNKNOWN],",
     "return _refuse(rule, [C.PREDICATE_UNKNOWN, C.KEY_REVOKED],",
     ["R4", "KEY_REVOKED", "does not register"]),
    # a refusal whose code is written as text, outside the vocabulary
    ("rules.py", "return _refuse(rule, [C.SUBJECT_MISMATCH],",
     "return _refuse(rule, ['SUBJECT_WRONG'],", ["SUBJECT_WRONG", "written as text"]),
    # a rule's registration is taken away: its code is now registered by no rule
    ("rules.py", 'Rule("R4", (C.PREDICATE_UNKNOWN,), r4_predicate_types),',
     'Rule("R4", (), r4_predicate_types),', ["R4", "PREDICATE_UNKNOWN", "does not register"]),
    # the verdict's own code is no rule's code: naming it is allowed
    ("verify.py", "\n\ndef ", "\n\ndef _planted():\n    return C.COMPLETION_FAILED\n\n\ndef ",
     None),
])
def test_an_unregistered_refusal_fails_the_check(module, old, new, expected, tmp_path):
    copy = _planted_package(tmp_path, module, old, new)
    problems = [str(problem) for problem in CI.refusal_problems(copy)]
    if expected is None:
        assert problems == []
        return
    assert problems, (module, new)
    assert any(all(word in problem for word in expected) for problem in problems), problems


def test_the_refusal_check_is_part_of_the_index_check(monkeypatch):
    monkeypatch.setattr(CI, "refusal_problems",
                        lambda *a, **k: [CI.Problem("ztip/v2/rules.py", "planted refusal")])
    index, problems = CI.build()
    assert any("planted refusal" in str(problem) for problem in problems)


# ------------------------------- the scan reads every file under the documents

def test_the_scan_reads_every_file_under_the_documents_whatever_its_name(tmp_path):
    docs = tmp_path / "docs-v2"
    shutil.copytree(REPO_ROOT / "docs" / "v2", docs)
    statements, problems = CI.extract(docs)
    assert [str(problem) for problem in problems] == []
    (docs / "extra.txt").write_text("A verifier MUST refuse a planted thing.\n", "utf-8")
    (docs / "deeper").mkdir()
    (docs / "deeper" / "more.md").write_text(
        "# More\n\nA plane MUST NOT do the planted thing.\n", "utf-8")
    (docs / "deeper" / "notes").write_text("An issuer SHALL do a third thing.\n", "utf-8")
    (docs / "picture.bin").write_bytes(b"\xff\xfe\x00\x80")
    again, problems = CI.extract(docs)
    text = [str(problem) for problem in problems]
    for name in ("docs/v2/extra.txt", "docs/v2/deeper/more.md", "docs/v2/deeper/notes",
                 "docs/v2/picture.bin"):
        assert any(name in problem for problem in text), (name, text)
    # the index itself is the tool's own data, not a document
    assert not any("conformance-index.json" in problem for problem in text), text
    assert [s.id for s in again] == [s.id for s in statements]
