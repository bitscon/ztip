#!/usr/bin/env python3
"""TEST DOUBLE: not a plane. It answers the `ztip conformance --mode plane` cases
the way a conforming plane would, so the harness has something to tell from a
faulty plane; `--fault NAME` makes it break one duty on purpose.

    plane.py accept|enroll --request REQUEST [--fault NAME]

accept: it decides with this repository's verifier and its own nonce records and
prints its signed acceptance line. enroll: it refuses a non-canonical, small-order
or mixed-order Ed25519 key, a P-256 key in no accepted form, and a key without a valid
proof of possession (for a P-256 key, a signature in its one form with a low S), and
prints the signed enrollment line otherwise. It signs with the published test key it is
given, Ed25519 or P-256 (low S).
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import common as C
import edwards
import p256

FAULTS = ("sign-everything-passed", "nonce-reusable", "enroll-any-key", "no-proof-check",
          "current-contract-last", "no-own-completion-failed", "enroll-widened",
          "enroll-longer-validity", "enroll-posture-forged", "enroll-issued-on-moved",
          "enroll-extra-envelope-member", "enroll-second-bad-signature",
          "enroll-lookalike-member", "enroll-crlf", "accept-crlf", "enroll-no-lf",
          "accept-no-lf", "accept-genesis-always", "enroll-p256-high-s-proof",
          "accept-high-s", "enroll-p256-no-curve-check", "enroll-p256-coordinates-mod-p",
          "enroll-high-s")
LEVELS = {"early-warning": "ZTIP_COMPLETION_EARLY_WARNING",
          "level-1": "ZTIP_COMPLETION_LEVEL_1"}


def _verdict(receipt: bytes, request: dict, base: Path, contracts: list[Path]) -> dict:
    """This repository's verifier on a receipt with a provisional acceptance."""
    key = C.secret(base / request["signingKey"])
    c = request["context"]
    with tempfile.TemporaryDirectory(prefix="plane-double-") as work:
        path, pem = Path(work, "receipt.intoto.jsonl"), Path(work, "plane.pem")
        path.write_bytes(receipt)
        pem.write_bytes(C.S.public_pem(key))
        args = [sys.executable, "-m", "ztip.cli", "verify-receipt", str(path),
                "--plane-id", c["planeId"], "--plane-key", str(pem),
                "--plane-key-id", request["keyId"], "--repository", c["repository"],
                "--repository-uri", c["repositoryUri"], "--repository-id", c["repositoryId"],
                "--tree", c["tree"], "--now", c["now"],
                "--revocations", str(base / request["revocations"]), "--json"]
        for contract in contracts:
            args += ["--contract", str(contract)]
        env = dict(os.environ, PYTHONPATH=str(C.REPO_ROOT))
        done = subprocess.run(args, capture_output=True, env=env, timeout=60, check=False)
    return json.loads(done.stdout)


def _decide(p: dict, codes: set) -> None:
    """PASSED with no codes, or FAILED with every code found."""
    if codes:
        p["verificationResult"], p["verifiedLevels"] = "FAILED", ["FAILED"]
        p[C.ZTIP + "reasonCodes"] = sorted(codes)


def accept(request: dict, base: Path, fault: str | None) -> int:
    key = C.secret(base / request["signingKey"])
    lines = (base / request["receipt"]).read_bytes()
    completion = C.statement_of(lines.split(b"\n")[1])["predicate"]
    listed = request["contracts"]
    current = listed[-1] if fault == "current-contract-last" else \
        next(c for c in listed if c["current"])
    contracts = [base / c["file"] for c in listed]
    acceptance = request["draft"]
    p = acceptance["predicate"]
    p[C.ZTIP + "currentContract"] = {
        "number": current["number"],
        "digest": {"sha256": hashlib.sha256((base / current["file"]).read_bytes()).hexdigest()}}
    p["verificationResult"], p["verifiedLevels"] = "PASSED", [LEVELS[completion["assurance"]["level"]]]
    p[C.ZTIP + "reasonCodes"] = []
    named = dict(zip(("enrollment", "completion"), lines.split(b"\n")[:2]))
    for item in p["inputAttestations"]:
        item["digest"] = {"sha256": hashlib.sha256(named[item["name"]]).hexdigest()}
    codes = set()
    issued = {n["nonce"] for n in request["nonces"]["issued"]}
    if completion["nonce"] not in issued:
        codes.add("NONCE_UNKNOWN")
    elif completion["nonce"] in request["nonces"]["used"] and fault != "nonce-reusable":
        codes.add("NONCE_REUSED")
    if completion["result"] == "FAILED" and fault != "no-own-completion-failed":
        codes.add("COMPLETION_FAILED")
    _decide(p, codes)
    provisional = lines + C.signed_line(acceptance, key).encode() + b"\n"
    report = _verdict(provisional, request, base, contracts)
    if report.get("verdict") == "REFUSED":
        codes |= set(report.get("codes", [])) - {"COMPLETION_FAILED"}
    if fault == "sign-everything-passed":
        codes = set()
    _decide(p, codes)
    if fault == "accept-genesis-always":
        # It ignores its draft's chain link and signs the genesis link every time.
        p[C.ZTIP + "chain"]["seq"] = 0
        p[C.ZTIP + "chain"]["previousDigest"] = {"sha256": "0" * 64}
    line = C.signed_line(acceptance, key)
    if fault == "accept-high-s" and isinstance(key, C.S.P256Secret):
        # It signs with the malleable twin of its P-256 signature, which no verifier reads.
        doc = json.loads(line)
        doc["signatures"][0]["sig"] = C.S.b64(C.S.high_s(base64.b64decode(
            doc["signatures"][0]["sig"])))
        line = json.dumps(doc, separators=(",", ":"))
    # accept-crlf: the line ends with CR LF, so its bytes are not the line a receipt holds;
    # accept-no-lf: the line has no LF at its end.
    print(line,
          end={"accept-crlf": "\r\n", "accept-no-lf": ""}.get(fault, "\n"))
    return 0


def _key_ok(algorithm: str, public: bytes, fault: str | None) -> bool:
    if algorithm == "ecdsa-p256":
        if fault == "enroll-p256-no-curve-check":
            # It compares the key's form and coordinates but never asks whether the point
            # is on the curve.
            xy = p256.coordinates(public)
            return xy is not None and public[:len(p256.PREFIX)] == p256.PREFIX \
                and xy[0] < p256.P and xy[1] < p256.P
        if fault == "enroll-p256-coordinates-mod-p":
            # It reads each coordinate modulo the field's prime, so y + p is taken for y.
            xy = p256.coordinates(public)
            return xy is not None and public[:len(p256.PREFIX)] == p256.PREFIX \
                and (xy[1] ** 2 - (xy[0] ** 3 - 3 * xy[0] + p256.B)) % p256.P == 0
        return p256.is_valid_key(public)
    return edwards.is_canonical(public) and not edwards.is_small_order(public) \
        and edwards.in_prime_subgroup(public)


def _proof_ok(algorithm: str, public: bytes, proof: bytes, challenge: bytes,
              fault: str | None) -> bool:
    if algorithm == "ecdsa-p256":
        return p256.verify(public, proof, challenge, any_s=fault == "enroll-p256-high-s-proof")
    return edwards.verify(public, proof, challenge)


def enroll(request: dict, base: Path, fault: str | None) -> int:
    public = base64.b64decode(request["publicKey"])
    algorithm = request["draft"]["predicate"]["key"]["algorithm"]
    if algorithm not in ("ed25519", "ecdsa-p256"):
        return C.refuse("KEY_INVALID")
    if fault != "enroll-any-key" and not _key_ok(algorithm, public, fault):
        return C.refuse("KEY_INVALID")
    if fault != "no-proof-check":
        proof = request["proof"]
        if proof is None or not _proof_ok(algorithm, public, base64.b64decode(proof),
                                          request["challenge"].encode(), fault):
            return C.refuse("PROOF_OF_POSSESSION_MISSING")
    draft = copy.deepcopy(request["draft"])
    if fault == "enroll-widened":
        # A ceiling and repositories the request did not ask for, which the enrollment
        # schema does not allow either.
        draft["predicate"]["ceiling"] = "level-2"
        draft["predicate"]["repositories"] = ["*"]
    elif fault == "enroll-longer-validity":
        # Schema-valid, but a validity window other than the request's.
        draft["predicate"]["validUntil"] = "2027-05-19T09:00:00Z"
    elif fault == "enroll-posture-forged":
        # A posture report the request did not give: another digest, another date.
        draft["predicate"]["posture"]["reportDigest"] = {"sha256": "0" * 64}
        draft["predicate"]["posture"]["checkedOn"] = "2026-12-04T06:00:00Z"
    elif fault == "enroll-issued-on-moved":
        draft["predicate"]["issuedOn"] = "2026-11-21T09:00:00Z"
    elif fault == "enroll-lookalike-member":
        # A second predicate type beside the exact one, which RF-10 refuses.
        draft["predicate_type"] = draft["predicateType"]
    signing = C.secret(base / request["signingKey"])
    line = json.loads(C.signed_line(draft, signing))
    if fault == "enroll-high-s" and isinstance(signing, C.S.P256Secret):
        # It signs its enrollment line with the malleable twin of its P-256 signature.
        line["signatures"][0]["sig"] = C.S.b64(C.S.high_s(base64.b64decode(
            line["signatures"][0]["sig"])))
    if fault == "enroll-extra-envelope-member":
        line["note"] = "enrolled"
    elif fault == "enroll-second-bad-signature":
        # A signature entry whose sig is not base64, beside the good one (R1).
        line["signatures"].append({"keyid": "second", "sig": "not base64"})
    # enroll-crlf: the line ends with CR LF; the issuer would bind the digest of the line
    # with its CR, and a receipt holding it is refused (R1). enroll-no-lf: no LF at its end.
    print(json.dumps(line, separators=(",", ":")),
          end={"enroll-crlf": "\r\n", "enroll-no-lf": ""}.get(fault, "\n"))
    return 0


def main(argv: list[str]) -> int:
    command, request, base, fault = C.request(argv, ("accept", "enroll"), FAULTS)
    return accept(request, base, fault) if command == "accept" else enroll(request, base, fault)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
