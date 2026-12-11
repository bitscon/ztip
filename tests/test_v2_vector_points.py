"""Vectors that pin single points of the documents, each in both tree formats.

* A public-good bundle whose payload is URL-safe base64: the Sigstore library
  reads base64 leniently and verifies other bytes than the ones the rules read,
  so only the comparison of the two payloads refuses it (VF-3).
* An acceptance whose first signature is the plane's and whose second is not:
  accepted, the mirror of ``settled-second-signature`` (R2, RF-7).
* ``--partial`` with every input given: still accepted (AR-11).
* A completion line that writes a character of its keyid as a JSON escape:
  accepted, because every digest is over the exact bytes (RF-1).
* Member names equal only after case folding (``k`` and the Kelvin sign), neither
  a carrier name: refused (RF-4).
* A statement hidden under a look-alike carrier member (another letter case or
  snake_case of ``dsseEnvelope``, ``payload``, ``payloadType``, ``signatures`` or
  ``predicateType``): counted and refused, never ignored (RF-9).
* No ``--repository-id`` below level 2: accepted, with the repository id not
  compared; at level 2 still refused (R7).
* A number that is not finite (``1e400``): refused (RF-5).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
MANIFEST = json.loads((REPO_ROOT / "vectors" / "v2" / "manifest.json").read_text("utf-8"))
BY_ID = {v["id"]: v for v in MANIFEST["vectors"]}

#: name: (verdict, identifiers the vector must prove)
POINTS = {
    "certificate-payload-other": ("REFUSED", {"VF-3"}),
    "first-signature": ("ACCEPTED", {"R2", "RF-7"}),
    "partial-full-pass": ("ACCEPTED", {"AR-11"}),
    "lookalike-envelope-members": ("REFUSED", {"RF-9", "RF-10", "R1"}),
    "lookalike-bundle-member": ("REFUSED", {"RF-9", "RF-10", "R1"}),
    "lookalike-hidden-bundle": ("REFUSED", {"RF-9", "RF-10", "R1"}),
    "lookalike-hidden-predicate-type": ("REFUSED", {"RF-9", "RF-10", "R1"}),
    "level-1-no-repository-id": ("ACCEPTED", {"R7"}),
    "level-2-no-repository-id": ("REFUSED", {"R7"}),
    "number-not-finite": ("REFUSED", {"RF-5"}),
    "line-escape-kept": ("ACCEPTED", {"RF-1"}),
    "member-case-folded-kelvin": ("REFUSED", {"RF-4"}),
    "encoding-utf16le-bom": ("REFUSED", {"RF-9", "R1"}),
    "non-ascii-name-dotless-i": ("REFUSED", {"RF-9", "R1"}),
    "lookalike-full-width-low-line": ("REFUSED", {"RF-9", "R1"}),
    "carrier-half-envelope-payload": ("REFUSED", {"RF-10", "R1"}),
    "no-completion": ("REFUSED", {"RF-11", "R0"}),
}


@pytest.mark.parametrize("fmt", ["sha1", "sha256"])
@pytest.mark.parametrize("name", sorted(POINTS))
def test_each_point_has_a_normative_vector_in_both_formats(name, fmt):
    vector = BY_ID.get(f"settled-{name}-{fmt}")
    assert vector is not None, f"no vector settled-{name}-{fmt}"
    verdict, proves = POINTS[name]
    assert vector["normative"] is True
    assert vector["expect"]["verdict"] == verdict
    assert proves <= set(vector["requirements"])


def test_the_partial_vector_gives_every_input_and_asks_for_partial():
    for fmt in ("sha1", "sha256"):
        args = BY_ID[f"settled-partial-full-pass-{fmt}"]["args"]
        passing = BY_ID[f"pass-level-1-{fmt}"]["args"]
        assert args.get("--partial") is True
        assert {k: v for k, v in args.items() if k != "--partial"} == passing


def test_the_no_id_vectors_leave_out_only_the_repository_id():
    for level, base in (("level-1", "pass-level-1"), ("level-2", "pass-public-good")):
        for fmt in ("sha1", "sha256"):
            args = BY_ID[f"settled-{level}-no-repository-id-{fmt}"]["args"]
            passing = dict(BY_ID[f"{base}-{fmt}"]["args"])
            passing.pop("--repository-id")
            assert args == passing


def test_the_current_contract_vectors_prove_that_order_never_decides():
    for fmt in ("sha1", "sha256"):
        assert "AR-10" in BY_ID[f"settled-current-contract-listed-first-{fmt}"]["requirements"]


def test_the_hidden_lookalike_vectors_hide_a_failed_acceptance():
    """Each hidden vector's extra line is an ignored foreign envelope that also holds
    a FAILED acceptance under a look-alike member: without the rule it is accepted."""
    for name in ("lookalike-hidden-bundle", "lookalike-hidden-predicate-type"):
        receipt = REPO_ROOT / "vectors" / "v2" / BY_ID[f"settled-{name}-sha1"]["receipt"]
        last = [line for line in receipt.read_bytes().split(b"\n") if line][-1]
        obj = json.loads(last)
        assert {"payloadType", "payload", "signatures"} <= set(obj)
        assert {"dsse_envelope", "predicate_type"} & set(obj)
