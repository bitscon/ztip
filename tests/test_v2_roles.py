"""The plane and issuer modes of the conformance runner, run against the test
doubles in scripts/role-doubles/ (marked TEST DOUBLE: they are not a plane or a
gate, only what shows that the harness tells a conforming role from a faulty
one). Each double passes every case of its mode; each fault it can be told to
have fails the cases that show that duty, and no others are required to fail.
"""
from __future__ import annotations

import json
import shlex
import sys
from pathlib import Path

import pytest

from ztip.v2 import conformance

REPO_ROOT = Path(__file__).resolve().parents[1]
DOUBLES = REPO_ROOT / "scripts" / "role-doubles"
VECTORS = REPO_ROOT / "vectors" / "v2"


def _template(role: str, fault: str | None = None) -> str:
    parts = [sys.executable, str(DOUBLES / f"{role}.py")]
    if fault:
        parts += ["--fault", fault]
    return " ".join(shlex.quote(p) for p in parts)


def _run(capsys, mode: str, template: str, *extra: str):
    capsys.readouterr()
    code = conformance.main(["--implementation", template, "--mode", mode, "--vectors",
                             str(VECTORS), "--json", "--jobs", "2", *extra])
    out = capsys.readouterr().out
    return code, json.loads(out)["results"] if out else []


@pytest.mark.requirement("CF-4", "CF-5", "GK-1", "GK-3", "GK-4", "GK-6")
@pytest.mark.parametrize("mode", ["plane", "issuer"])
def test_the_double_passes_every_case_of_its_mode(capsys, mode):
    code, results = _run(capsys, mode, _template(mode))
    assert code == 0, [r for r in results if r["result"] != "pass"]
    assert results and all(r["result"] == "pass" for r in results)


PLANE_CASES = {"accept-level-1-sha1", "accept-early-warning-sha256", "nonce-twice-sha1",
               "nonce-expired-sha1", "key-revoked-sha1", "enroll-valid",
               "enroll-small-order", "enroll-non-canonical", "enroll-mixed-order",
               "enroll-no-proof", "enroll-bad-proof", "current-contract-sha1",
               "refuse-level-overclaimed-sha1", "refuse-completion-failed-sha1",
               "accept-chain-linked-sha1", "accept-chain-stale-link-sha256",
               "enroll-p256-valid", "enroll-p256-no-proof", "enroll-p256-bad-proof",
               "enroll-p256-high-s-proof", "enroll-p256-off-curve", "enroll-p256-hybrid",
               "enroll-p256-y-at-prime", "accept-p256-level-1-sha1"}
ISSUER_CASES = {"sign-level-1-sha1", "sign-early-warning-sha256", "sign-failed-check-sha1",
                "refuse-over-ceiling-sha1", "refuse-not-clean-copy-sha1",
                "refuse-definition-from-tree-sha1"}


@pytest.mark.parametrize("mode,cases", [("plane", PLANE_CASES), ("issuer", ISSUER_CASES)])
def test_each_mode_has_the_cases_its_contract_names(capsys, mode, cases):
    code, results = _run(capsys, mode, _template(mode), "--list")
    assert code == 0
    assert cases <= {r["case"] for r in results}


FAULTS = [
    ("plane", "sign-everything-passed", {"refuse-level-overclaimed-sha1"}),
    ("plane", "nonce-reusable", {"nonce-twice-sha1"}),
    ("plane", "enroll-any-key", {"enroll-small-order", "enroll-non-canonical",
                                 "enroll-mixed-order", "enroll-p256-hybrid"}),
    ("plane", "no-proof-check", {"enroll-no-proof", "enroll-bad-proof", "enroll-p256-no-proof",
                                 "enroll-p256-bad-proof", "enroll-p256-high-s-proof"}),
    ("plane", "enroll-p256-high-s-proof", {"enroll-p256-high-s-proof"}),
    ("plane", "accept-high-s", {"accept-p256-level-1-sha1"}),
    # A plane that skips the curve check, or reads a coordinate modulo p, refuses those
    # keys for their proof only: the refusal's code tells it from one that checks the key.
    ("plane", "enroll-p256-no-curve-check", {"enroll-p256-off-curve"}),
    ("plane", "enroll-p256-coordinates-mod-p", {"enroll-p256-y-at-prime"}),
    ("plane", "enroll-high-s", {"enroll-p256-by-p256-plane"}),
    ("plane", "current-contract-last", {"current-contract-sha1"}),
    ("plane", "no-own-completion-failed", {"refuse-completion-failed-sha1"}),
    ("plane", "enroll-widened", {"enroll-valid", "enroll-p256-valid"}),
    ("plane", "enroll-longer-validity", {"enroll-valid"}),
    ("plane", "enroll-posture-forged", {"enroll-valid"}),
    ("plane", "enroll-issued-on-moved", {"enroll-valid"}),
    ("plane", "enroll-extra-envelope-member", {"enroll-valid"}),
    ("plane", "enroll-second-bad-signature", {"enroll-valid"}),
    ("plane", "enroll-lookalike-member", {"enroll-valid"}),
    ("plane", "enroll-crlf", {"enroll-valid"}),
    ("plane", "accept-crlf", {"accept-level-1-sha1", "accept-early-warning-sha256"}),
    ("plane", "enroll-no-lf", {"enroll-valid"}),
    ("plane", "accept-no-lf", {"accept-level-1-sha1", "accept-early-warning-sha256"}),
    ("plane", "accept-genesis-always", {"accept-chain-linked-sha1"}),
    ("issuer", "ignore-ceiling", {"refuse-over-ceiling-sha1"}),
    ("issuer", "ignore-clean-copy", {"refuse-not-clean-copy-sha1"}),
    ("issuer", "trust-tree-definitions", {"refuse-definition-from-tree-sha1"}),
    ("issuer", "wrong-binding", {"sign-level-1-sha1"}),
    ("issuer", "issue-crlf", {"sign-level-1-sha1", "sign-early-warning-sha256"}),
    ("issuer", "issue-no-lf", {"sign-level-1-sha1", "sign-early-warning-sha256"}),
]


@pytest.mark.requirement("CF-4", "CF-5", "GK-1", "GK-3", "GK-4", "GK-6")
@pytest.mark.parametrize("mode,fault,must_fail", FAULTS)
def test_a_faulty_double_fails_the_cases_of_its_fault(capsys, mode, fault, must_fail):
    code, results = _run(capsys, mode, _template(mode, fault))
    failed = {r["case"] for r in results if r["result"] != "pass"}
    assert code == 1
    assert must_fail <= failed, f"{fault}: still passing {sorted(must_fail - failed)}"
