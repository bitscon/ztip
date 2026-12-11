"""The differential sweep (``scripts/v2_sweep.py``, ``scripts/v2-differential.py``): every
single-field fault of the level-1 and plane-witnessed passing receipts, judged by this
package's verifier and by a second one. Under the stage order (acceptance-rules.md, AR-12)
one fault gives the same verdict and codes in every conforming verifier.

The comparison runs only when ``ZTIP_SECOND_CHECKER`` names the second verifier's
executable; the shape of the sweep is checked always."""
from __future__ import annotations

import collections
import importlib.util
import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import v2_sweep as W  # noqa: E402


def _differential():
    spec = importlib.util.spec_from_file_location(
        "v2_differential", REPO_ROOT / "scripts" / "v2-differential.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


#: Cases of the sweep, by route and statement kind. A change here is a change of the sweep.
CASES = {
    "level-1": {"enrollment": 235, "completion": 502, "acceptance": 353},
    "plane-witnessed": {"completion": 487, "witness": 278, "acceptance": 359},
}


def test_the_sweep_covers_every_field_of_every_statement():
    for route, kinds in CASES.items():
        found = list(W.cases(route))
        assert dict(collections.Counter(c["kind"] for c in found)) == kinds, route
        assert len({c["id"] for c in found}) == len(found), route
        for kind in kinds:
            ids = {c["id"] for c in found if c["kind"] == kind}
            assert f"{route}/{kind}/line-left-out" in ids
            for fault in W.LINE_FAULTS:
                assert f"{route}/{kind}/line/{fault}" in ids
            for fault in W.STRING_FAULTS:
                assert any(i.endswith(f"/{fault}") for i in ids), (kind, fault)
            for fault in W.MEMBER_FAULTS:
                assert any(i.endswith(f"/{fault}") for i in ids), (kind, fault)


@pytest.mark.skipif(not os.environ.get("ZTIP_SECOND_CHECKER"),
                    reason="ZTIP_SECOND_CHECKER names no second verifier")
def test_a_second_verifier_gives_the_same_verdict_and_codes_for_every_case(tmp_path):
    D = _differential()
    result = D.sweep([os.environ["ZTIP_SECOND_CHECKER"]], list(W.ROUTES), tmp_path, jobs=2)
    assert result["cases"] == sum(sum(k.values()) for k in CASES.values())
    assert result["differences"] == []
