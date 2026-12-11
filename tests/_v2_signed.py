"""Test helpers: judge receipts signed with the published test keys.

Signing lives in ``scripts/v2_test_signing.py`` (test-only, never part of the
package); this module turns a case into the verifier's inputs.
"""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT))

import v2_test_signing as S  # noqa: E402
from ztip.v2.model import ContractHistory, ContractVersion, JudgedRepository, TrustAnchors  # noqa: E402,E501
from ztip.v2.rules import parse_time  # noqa: E402
from ztip.v2.verdict import Inputs, evaluate  # noqa: E402

REPO = JudgedRepository(S.REPO_NAME, S.REPO_URI, S.REPO_ID)
ANCHORS = TrustAnchors(plane_key=S.public(S.PLANE), witness_key=S.public(S.WITNESS),
                       sigstore_roots={"public-good": S.trusted_root("public-good")},
                       sigstore_test_instance=True)
REVOCATIONS = S.revocation_list()


def inputs(case, data=None, **kwargs):
    kwargs.setdefault("repository", REPO)
    kwargs.setdefault("plane_id", S.PLANE_ID)
    kwargs.setdefault("contracts", ContractHistory(tuple(
        ContractVersion.from_bytes(c) for c in case["contracts"])))
    kwargs.setdefault("tree", case["tree"])
    kwargs.setdefault("now", parse_time(case["now"]))
    kwargs.setdefault("anchors", ANCHORS)
    kwargs.setdefault("revocations", REVOCATIONS)
    return Inputs(receipt=S.assemble(case) if data is None else data, **kwargs)


def judge(case, data=None, *, partial=False, **kwargs):
    return evaluate(inputs(case, data, **kwargs), partial=partial)


def problems(verdict):
    return [(r.rule, r.status, r.codes, r.detail) for r in verdict.results if r.status != "ok"]
