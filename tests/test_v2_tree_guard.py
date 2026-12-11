"""The suite fails when it leaves the repository's files other than it found them.

The per-test guard in conftest.py compares a few generated files around each test
body; a module-scoped fixture runs before that comparison starts, and a test that
empties a committed vector touches no generated file. The session guard compares
the whole working tree (tracked changes, untracked files and their contents) at the
start and at the end of the run, on the controlling process only. Each case here runs
pytest on a small git repository that carries this suite's conftest.py.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

CONFTEST = Path(__file__).resolve().parent / "conftest.py"

MODULE_FIXTURE = '''
import pytest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def appended():
    with open(ROOT / "CONFORMANCE.md", "a") as f:
        f.write("one more row\\n")


def test_uses_it(appended):
    assert True
'''

EMPTIES_A_VECTOR = '''
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_empties_a_vector():
    (ROOT / "vectors" / "v2" / "receipts" / "a.intoto.jsonl").write_bytes(b"")
'''

LEAVES_A_FILE = '''
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_leaves_a_file():
    (ROOT / "vectors" / "v2" / "receipts" / "b.intoto.jsonl").write_bytes(b"{}\\n")
'''

HARMLESS = '''
def test_reads_only(tmp_path):
    (tmp_path / "scratch.txt").write_text("copy")
'''


def _git(repo: Path, *args: str) -> None:
    env = dict(os.environ, GIT_AUTHOR_NAME="test", GIT_AUTHOR_EMAIL="test@example.invalid",
               GIT_COMMITTER_NAME="test", GIT_COMMITTER_EMAIL="test@example.invalid",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True,
                   timeout=60)


def _run(tmp_path: Path, body: str) -> subprocess.CompletedProcess:
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "vectors" / "v2" / "receipts").mkdir(parents=True)
    shutil.copy(CONFTEST, repo / "tests" / "conftest.py")
    (repo / "CONFORMANCE.md").write_text("# table\n")
    (repo / "vectors" / "v2" / "receipts" / "a.intoto.jsonl").write_text("{}\n")
    (repo / ".gitignore").write_text("__pycache__/\n")
    (repo / "tests" / "test_case.py").write_text(body)
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "start")
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                           "-p", "no:xdist", "tests"], cwd=repo, capture_output=True,
                          timeout=120, check=False)


@pytest.mark.parametrize("body", [MODULE_FIXTURE, EMPTIES_A_VECTOR, LEAVES_A_FILE],
                         ids=["module-fixture-appends", "test-empties-a-vector",
                              "test-leaves-a-file"])
def test_a_run_that_changes_the_tree_fails(tmp_path, body):
    done = _run(tmp_path, body)
    out = done.stdout.decode()
    assert done.returncode == 1, out[-2000:]
    assert "left the working tree other than it found it" in out, out[-2000:]


def test_a_run_that_changes_nothing_passes(tmp_path):
    done = _run(tmp_path, HARMLESS)
    assert done.returncode == 0, done.stdout.decode()[-2000:]
