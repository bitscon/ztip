"""A runtime short of memory gives no verdict (docs/v2/verifier.md, VF-16 and known limits).

Under an address-space cap the Sigstore library may fail to load, or fail inside a
verification. That is the runtime's own failure: the reference must then exit with the
internal-error status (5), or the launcher's status for an interpreter that failed (2). It
must never turn the failure into a verdict: not INCOMPLETE ("the library cannot be used")
for a receipt that is accepted, and nothing but its refusal for one that is refused
(review 20, finding 3). Each run is bounded by its cap and a timeout."""
from __future__ import annotations

import importlib.util
import os
import resource
import subprocess
import sys
from pathlib import Path

import pytest

from ztip.v2 import conformance

REPO_ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = REPO_ROOT / "bin" / "ztip-verify-receipt"
VECTORS = REPO_ROOT / "vectors" / "v2"
HAVE_SIGSTORE = importlib.util.find_spec("sigstore") is not None
#: Address-space caps in MiB, from below the interpreter's start to above a whole run.
CAPS = tuple(range(36, 101, 4))
NO_VERDICT = (2, 5)


def _vector(vid: str) -> dict:
    return next(v for v in conformance.load_manifest(VECTORS) if v["id"] == vid)


def _capped(mib: int):
    def limit():
        resource.setrlimit(resource.RLIMIT_AS, (mib << 20, mib << 20))
    return limit


@pytest.mark.skipif(not HAVE_SIGSTORE, reason="the Sigstore library is not installed")
@pytest.mark.parametrize("vid", ["pass-public-good-sha1",
                                 "settled-bundle-about-payload-hash-other-sha1"])
def test_short_of_memory_the_verdict_is_the_true_one_or_none(vid):
    vector = _vector(vid)
    wanted = vector["expect"]["exitCode"]
    env = dict(os.environ)
    env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env.get("PATH", "")
    seen = {}
    for mib in CAPS:
        done = subprocess.run([str(LAUNCHER)] + conformance.vector_args(vector, VECTORS),
                              cwd=VECTORS, env=env, capture_output=True, timeout=120,
                              check=False, preexec_fn=_capped(mib))
        seen[mib] = done.returncode
        assert done.returncode in (wanted,) + NO_VERDICT, (
            f"{vid} under {mib} MiB gave exit {done.returncode}: "
            f"{done.stdout[-300:]!r}")
    assert wanted in seen.values(), f"no cap was large enough for a whole run: {seen}"
