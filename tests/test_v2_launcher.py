"""The reference's launcher, ``bin/ztip-verify-receipt`` (docs/v2/verifier.md, VF-16).

It starts Python isolated from the environment and keeps the verifier's own status apart
from the interpreter's: the verifier's 0 to 6 pass through, and every status the verifier
did not give (Python that cannot start exits 1, a failed flush at exit 120, a signal) is 2,
the status that is never a verdict and never bad input."""
from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from ztip.v2 import conformance
from ztip.v2.launched import STATUS_OFFSET

REPO_ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = REPO_ROOT / "bin" / "ztip-verify-receipt"
VECTORS = REPO_ROOT / "vectors" / "v2"
TIMEOUT = 120


def _environment(**extra: str) -> dict:
    env = dict(os.environ)
    env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env.get("PATH", "")
    env.update(extra)
    return env


def _first(verdict: str) -> dict:
    for vector in conformance.load_manifest(VECTORS):
        if vector.get("normative", True) and "argv" not in vector and not vector.get(
                "plainText") and vector["expect"]["verdict"] == verdict:
            return vector
    raise AssertionError(verdict)


def _launch(args: list[str], env: dict, launcher: Path = LAUNCHER) -> subprocess.CompletedProcess:
    return subprocess.run([str(launcher)] + args, cwd=VECTORS, env=env, capture_output=True,
                          timeout=TIMEOUT, check=False)


def test_the_launcher_is_executable_and_names_no_interpreter_path():
    assert os.access(LAUNCHER, os.X_OK)
    text = LAUNCHER.read_text(encoding="ascii")
    assert text.startswith("#!/bin/sh\n")
    assert '"$python" -I -m ztip.v2.launched "$@"' in text


@pytest.mark.parametrize("verdict,status", [("ACCEPTED", 0), ("REFUSED", 1)])
def test_the_verifier_s_own_status_passes_through(verdict, status):
    vector = _first(verdict)
    done = _launch(conformance.vector_args(vector, VECTORS), _environment())
    assert done.returncode == status, done.stderr[-400:]
    assert json.loads(done.stdout)["verdict"] == verdict


def test_bad_input_is_six_through_the_launcher():
    done = _launch(["--no-such-flag"], _environment())
    assert done.returncode == 6, done.stderr[-400:]


def test_an_unreadable_python_variable_is_ignored():
    # Python reading PYTHONHASHSEED=bad would exit 1 before the verifier starts; isolated
    # (-I), it never reads it, and the verdict is the verifier's.
    vector = _first("ACCEPTED")
    done = _launch(conformance.vector_args(vector, VECTORS),
                   _environment(PYTHONHASHSEED="bad", PYTHONPATH="/nonexistent"))
    assert done.returncode == 0, done.stderr[-400:]


def _fake(tmp_path: Path, body: str) -> Path:
    folder = tmp_path / "bin"
    folder.mkdir()
    launcher = folder / LAUNCHER.name
    shutil.copy(LAUNCHER, launcher)
    launcher.chmod(0o755)
    python = folder / "python3"
    python.write_text("#!/bin/sh\n" + body + "\n", encoding="ascii")
    python.chmod(0o755)
    return launcher


@pytest.mark.parametrize("given,status", [
    (STATUS_OFFSET + 0, 0), (STATUS_OFFSET + 1, 1), (STATUS_OFFSET + 3, 3),
    (STATUS_OFFSET + 4, 4), (STATUS_OFFSET + 5, 5), (STATUS_OFFSET + 6, 6),
    (STATUS_OFFSET + 2, 2), (STATUS_OFFSET + 7, 2), (STATUS_OFFSET - 1, 2),
    (0, 2), (1, 2), (6, 2), (120, 2), (255, 2)])
def test_a_status_the_verifier_did_not_give_is_two(tmp_path, given, status):
    launcher = _fake(tmp_path, f"exit {given}")
    done = _launch([], _environment(), launcher)
    assert done.returncode == status


def test_an_interpreter_killed_by_a_signal_is_two(tmp_path):
    launcher = _fake(tmp_path, f"kill -{int(signal.SIGTERM)} $$")
    done = _launch([], _environment(), launcher)
    assert done.returncode == 2


def test_the_interpreter_beside_the_launcher_comes_first(tmp_path):
    launcher = _fake(tmp_path, 'printf "%s\\n" "$@"; exit 16')
    done = _launch(["--help", "a b"], _environment(), launcher)
    assert done.returncode == 0
    assert done.stdout.decode().splitlines() == ["-I", "-m", "ztip.v2.launched", "--help", "a b"]
