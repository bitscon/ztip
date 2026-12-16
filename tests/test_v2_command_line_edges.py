"""The command line's edges (docs/v2/verifier.md, the command line and exit codes): the
clock at the last second the command accepts, and a standard output closed at start."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from ztip.v2 import conformance

REPO_ROOT = Path(__file__).resolve().parents[1]
VECTORS = REPO_ROOT / "vectors" / "v2"
#: Days from the vectors' revocation list to 9999-12-31T23:59:59Z, in whole days.
AGE_AT_LAST_CLOCK = 2912106


def _command(*args: str) -> list[str]:
    return [sys.executable, "-m", "ztip.cli", "verify-receipt", *args]


@pytest.mark.requirement("VF-15")
def test_the_clock_at_the_last_second_gives_the_list_its_true_age():
    """No overflow and no saturation: the age is the true number of whole days."""
    vector = next(v for v in conformance.load_manifest(VECTORS)
                  if v["id"] == "settled-cli-now-last-second-level-1-sha1")
    done = subprocess.run(_command(*conformance.vector_args(vector, VECTORS)),
                          cwd=REPO_ROOT, capture_output=True, timeout=120)
    report = json.loads(done.stdout)
    assert done.returncode == 4 and report["verdict"] == "PARTIAL", done.stderr[-300:]
    assert report["revocationList"]["ageDays"] == AGE_AT_LAST_CLOCK


@pytest.mark.requirement("VF-2")
@pytest.mark.parametrize("args", [("--no-such-flag",), ()])
def test_a_standard_output_closed_at_start_is_exit_5_before_any_input_is_read(args):
    """Bad input or none at all: with standard output closed the exit is 5, never 2."""
    done = subprocess.run(["sh", "-c", 'exec "$@" >&-', "sh", *_command(*args)],
                          cwd=REPO_ROOT, capture_output=True, timeout=120)
    assert done.returncode == 5, done.stderr[-300:]


def _passing_args() -> list[str]:
    vector = next(v for v in conformance.load_manifest(VECTORS)
                  if v["id"] == "pass-level-1-sha1")
    return conformance.vector_args(vector, VECTORS)


@pytest.mark.requirement("VF-2")
def test_the_null_device_opened_for_reading_and_writing_is_a_closed_standard_output():
    """Some runtimes put exactly this on a closed descriptor, so every verifier takes it as
    closed: exit 5 on a passing receipt, never 0."""
    with open(os.devnull, "r+b") as null:
        done = subprocess.run(_command(*_passing_args()), cwd=REPO_ROOT, stdout=null,
                              stderr=subprocess.PIPE, timeout=120)
    assert done.returncode == 5, done.stderr[-300:]


@pytest.mark.requirement("VF-2")
def test_the_null_device_opened_for_writing_only_takes_the_report():
    """Write-only, as a shell redirection opens it: the verdict's exit code."""
    with open(os.devnull, "wb") as null:
        done = subprocess.run(_command(*_passing_args()), cwd=REPO_ROOT, stdout=null,
                              stderr=subprocess.PIPE, timeout=120)
    assert done.returncode == 0, done.stderr[-300:]
