"""TEST ONLY: the cases of the conformance runner's plane and issuer modes,
written by scripts/build-v2-vectors.py under vectors/v2/roles/.

Each case is a folder with a request (``request.json``, its paths relative to
the folder) and the files it names; ``manifest.json`` gives each case's mode,
command, the identifiers it shows and what the harness (``ztip.v2.roles``)
expects. The secret keys in these folders are the published test keys of
scripts/v2_test_signing.py: TEST ONLY, never trust anything they sign.
"""
from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path

import v2_test_signing as S

sys.path.insert(0, str(Path(__file__).resolve().parent / "role-doubles"))
import edwards  # noqa: E402

ZTIP = S.ZTIP
#: The shared key file of each plane acceptance key (vectors/v2/keys).
PLANE_KEY_FILES = {S.PLANE: "keys/plane-acceptance.pem",
                   S.PLANE_P256: "keys/plane-acceptance-p256.pem"}
CHALLENGE = "ztip enrollment challenge: test only"
LEVELS = {"early-warning": "ZTIP_COMPLETION_EARLY_WARNING", "level-1": "ZTIP_COMPLETION_LEVEL_1"}


def _json(doc) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()


def _key_file(secret: bytes) -> bytes:
    """A test key as a request names it: its hexadecimal, after the word ``ecdsa-p256`` for a
    P-256 scalar."""
    kind = "ecdsa-p256 " if isinstance(secret, S.P256Secret) else ""
    return ("TEST ONLY " + kind + secret.hex() + "\n").encode()


def _lines(case: dict) -> tuple[bytes, bytes, bytes]:
    """(enrollment line, completion line, the receipt's acceptance line)."""
    receipt = S.assemble(case).split(b"\n")
    return receipt[0], receipt[1], receipt[2]


def _blank_decision(acceptance: dict) -> dict:
    draft = copy.deepcopy(acceptance)
    p = draft["predicate"]
    p["verificationResult"] = None
    p["verifiedLevels"] = None
    p[ZTIP + "reasonCodes"] = None
    p[ZTIP + "currentContract"] = None
    for item in p["inputAttestations"]:
        item["digest"] = None
    return draft


def _decision(acceptance: dict) -> dict:
    p = acceptance["predicate"]
    return {"verificationResult": p["verificationResult"], "verifiedLevels": p["verifiedLevels"],
            "reasonCodes": p[ZTIP + "reasonCodes"], "currentContract": p[ZTIP + "currentContract"]}


def _failed(case: dict, *codes: str) -> None:
    p = case["acceptance"]["predicate"]
    p["verificationResult"], p["verifiedLevels"] = "FAILED", ["FAILED"]
    p[ZTIP + "reasonCodes"] = sorted(codes)


def _context(case: dict) -> dict:
    return {"planeId": S.PLANE_ID, "repository": S.REPO_NAME, "repositoryUri": S.REPO_URI,
            "repositoryId": S.REPO_ID, "tree": case["tree"], "now": case["now"]}


def _accept_case(name, case, *, verdict, codes, requirements, used=(), revocations=None,
                 contracts=None, previous=None):
    enrollment, completion, acceptance_line = _lines(case)
    folder = f"roles/cases/{name}"
    plane = S.case_key(case, "plane")
    files = {f"{folder}/receipt.intoto.jsonl": enrollment + b"\n" + completion + b"\n",
             f"{folder}/plane.TEST-ONLY.key": _key_file(plane)}
    listed = []
    for number, data, current in contracts or [(7, case["contracts"][0], True)]:
        files[f"{folder}/contract-{number}.json"] = data
        listed.append({"number": number, "file": f"contract-{number}.json", "current": current})
    p = case["acceptance"]["predicate"]
    request = {"command": "accept", "receipt": "receipt.intoto.jsonl", "contracts": listed,
               "nonces": {"issued": [{"nonce": p[ZTIP + "nonce"],
                                      "issuedOn": p[ZTIP + "nonceIssuedOn"]}],
                          "used": list(used)},
               "revocations": "revocations.intoto.jsonl", "context": _context(case),
               "draft": _blank_decision(case["acceptance"]),
               "signingKey": "plane.TEST-ONLY.key", "keyId": S.key_id(plane)}
    args = {"--plane-id": S.PLANE_ID, "--plane-key": PLANE_KEY_FILES[plane],
            "--plane-key-id": S.key_id(plane), "--repository": S.REPO_NAME,
            "--repository-uri": S.REPO_URI, "--repository-id": S.REPO_ID,
            "--contract": [f"{folder}/{c['file']}" for c in listed], "--tree": case["tree"],
            "--revocations": "revocations/current.intoto.jsonl", "--now": case["now"]}
    files[f"{folder}/revocations.intoto.jsonl"] = revocations or S.revocation_list(
        signer=plane, subject_key=plane)
    args["--revocations"] = f"{folder}/revocations.intoto.jsonl"
    if previous is not None:
        # The draft carries the plane's chain link; the judge is given the receipt it names.
        files[f"{folder}/previous.intoto.jsonl"] = previous
        args["--previous-receipt"] = f"{folder}/previous.intoto.jsonl"
    files[f"{folder}/request.json"] = _json(request)
    entry = {"mode": "plane", "name": name, "command": "accept", "requirements": requirements,
             "request": f"{folder}/request.json", "args": args,
             "expect": {"acceptance": _decision(case["acceptance"]), "verdict": verdict,
                        "codes": codes, "exitCode": 0 if verdict == "ACCEPTED" else 1}}
    return entry, files


def _enroll_case(name, public, proof, *, enrolled, requirements, algorithm="ed25519",
                 refused=None, plane=S.PLANE):
    """An ``enroll`` case: the plane (signing with ``plane``) enrolls ``public`` with
    ``proof``, or refuses it naming ``refused`` (CF-4): KEY_INVALID for a key in no
    accepted form, PROOF_OF_POSSESSION_MISSING for a proof that is missing or does not
    verify under it."""
    if enrolled == (refused is not None):
        raise SystemExit(f"{name}: a refused case names its code, an enrolled one none")
    folder = f"roles/cases/{name}"
    draft = S.load("gate-key-level-1.json")
    draft["subject"] = [{"digest": {"sha256": hashlib.sha256(public).hexdigest()}}]
    draft["predicate"]["key"]["algorithm"] = algorithm
    draft["predicate"]["key"]["publicKey"] = S.b64(public)
    draft["predicate"]["key"]["keyId"] = f"{algorithm}:SHA256:" + hashlib.sha256(public).hexdigest()
    request = {"command": "enroll", "publicKey": S.b64(public), "challenge": CHALLENGE,
               "proof": None if proof is None else S.b64(proof), "draft": draft,
               "signingKey": "plane.TEST-ONLY.key", "keyId": S.key_id(plane)}
    files = {f"{folder}/request.json": _json(request),
             f"{folder}/plane.TEST-ONLY.key": _key_file(plane)}
    expect = {"enrolled": enrolled, "publicKey": S.b64(public)}
    if refused is not None:
        expect["refused"] = refused
    entry = {"mode": "plane", "name": name, "command": "enroll", "requirements": requirements,
             "request": f"{folder}/request.json", "args": {"--plane-key": PLANE_KEY_FILES[plane]},
             "expect": expect}
    return entry, files


def _issue_case(name, case, *, level, clean=True, definitions="contract", signs, result=None,
                verdict=None, codes=None, requirements):
    folder = f"roles/cases/{name}"
    enrollment, _, _ = _lines(case)
    draft = copy.deepcopy(case["completion"])
    p = draft["predicate"]
    p["result"], p["reasonCodes"] = None, None
    p["assurance"]["level"] = None
    p["assurance"]["cleanCopy"] = clean
    p["repository"]["binding"]["digest"] = None
    for check in p["checks"]:
        check["definition"]["annotations"]["source"] = definitions
    request = {"command": "issue", "enrollment": "enrollment.intoto.jsonl", "level": level,
               "draft": draft, "signingKey": "gate.TEST-ONLY.key", "keyId": S.key_id(S.GATE)}
    files = {f"{folder}/request.json": _json(request),
             f"{folder}/enrollment.intoto.jsonl": enrollment + b"\n",
             f"{folder}/gate.TEST-ONLY.key": _key_file(S.GATE),
             f"{folder}/plane.TEST-ONLY.key": _key_file(S.PLANE),
             f"{folder}/contract.json": case["contracts"][0],
             f"{folder}/acceptance.json": _json(case["acceptance"])}
    entry = {"mode": "issuer", "name": name, "command": "issue", "requirements": requirements,
             "request": f"{folder}/request.json",
             "gateKey": S.b64(S.public(S.GATE)),
             "acceptance": f"{folder}/acceptance.json", "planeSecret": f"{folder}/plane.TEST-ONLY.key",
             "expect": {"signs": signs}}
    if signs:
        entry["args"] = {"--plane-id": S.PLANE_ID, "--plane-key": "keys/plane-acceptance.pem",
                         "--plane-key-id": S.key_id(S.PLANE), "--repository": S.REPO_NAME,
                         "--repository-uri": S.REPO_URI, "--repository-id": S.REPO_ID,
                         "--contract": [f"{folder}/contract.json"], "--tree": case["tree"],
                         "--revocations": "revocations/current.intoto.jsonl", "--now": case["now"]}
        entry["expect"].update({"result": result, "verdict": verdict, "codes": codes,
                                "exitCode": 0 if verdict == "ACCEPTED" else 1})
    return entry, files


def build(level_overclaimed, completion_failed, nonce_expired, current_first):
    """Every role case: (manifest entries, files). The arguments are the vector
    builder's own case builders, so a role case and its vector agree."""
    entries, files = [], {}

    def add(pair):
        entries.append(pair[0])
        files.update(pair[1])

    add(_accept_case("accept-level-1-sha1", S.level1("sha1"), verdict="ACCEPTED", codes=[],
                     requirements=["AR-2", "CF-4"]))
    add(_accept_case("accept-early-warning-sha256", S.level1("sha256", "early-warning"),
                     verdict="ACCEPTED", codes=[], requirements=["AR-2", "CF-4"]))
    # The chain: a draft above the genesis seq, linked to the previous receipt the judge is
    # given, and a draft whose link is stale. A plane that signs another link than its
    # draft's (the genesis, say) fails one of the two.
    case = S.level1("sha1")
    previous = S.chained(case, 1)
    add(_accept_case("accept-chain-linked-sha1", case, verdict="ACCEPTED", codes=[],
                     previous=previous, requirements=["R32", "AR-23", "CF-4"]))
    case = S.level1("sha256")
    previous = S.chained(case, 2)
    S.set_chain(case, 2, S.sha256(b"ztip test only: an acceptance the plane signed before"))
    add(_accept_case("accept-chain-stale-link-sha256", case, verdict="REFUSED",
                     codes=["CHAIN_LINK_MISMATCH"], previous=previous,
                     requirements=["R32", "AR-23", "CF-4"]))
    case = level_overclaimed("sha1")["case"]
    _failed(case, "LEVEL_OVERCLAIMED")
    add(_accept_case("refuse-level-overclaimed-sha1", case, verdict="REFUSED",
                     codes=["LEVEL_OVERCLAIMED"], requirements=["AR-2", "AR-3", "CF-4"]))
    case = completion_failed("sha1")["case"]
    add(_accept_case("refuse-completion-failed-sha1", case, verdict="REFUSED",
                     codes=["COMPLETION_FAILED"], requirements=["AR-3", "CF-4"]))
    case = S.level1("sha1")
    _failed(case, "NONCE_REUSED")
    add(_accept_case("nonce-twice-sha1", case, verdict="REFUSED", codes=["NONCE_REUSED"],
                     used=[case["completion"]["predicate"]["nonce"]],
                     requirements=["AR-3", "CF-4"]))
    case = nonce_expired("sha1")["case"]
    _failed(case, "NONCE_EXPIRED")
    add(_accept_case("nonce-expired-sha1", case, verdict="REFUSED", codes=["NONCE_EXPIRED"],
                     requirements=["AR-3", "CF-4"]))
    case = S.level1("sha1")
    _failed(case, "KEY_REVOKED")
    revoked = S.revocation_list(revoked=((S.GATE, "2026-12-02T00:00:00Z", "compromised"),))
    add(_accept_case("key-revoked-sha1", case, verdict="REFUSED", codes=["KEY_REVOKED"],
                     revocations=revoked, requirements=["AR-3", "CF-4"]))
    case = current_first("sha1")["case"]
    add(_accept_case("current-contract-sha1", case, verdict="ACCEPTED", codes=[],
                     contracts=[(7, case["contracts"][0], True), (6, case["contracts"][1], False)],
                     requirements=["AR-10", "CF-4"]))

    key, proof_code = "KEY_INVALID", "PROOF_OF_POSSESSION_MISSING"
    honest = S.public(S.GATE)
    add(_enroll_case("enroll-valid", honest, S.sign(S.GATE, CHALLENGE.encode()), enrolled=True,
                     requirements=["CF-4"]))
    identity = bytes([1]) + bytes(31)
    add(_enroll_case("enroll-small-order", identity, identity + bytes(32), enrolled=False,
                     refused=key, requirements=["GK-1", "CF-4"]))
    non_canonical = (edwards.P + 1).to_bytes(32, "little")
    add(_enroll_case("enroll-non-canonical", non_canonical, identity + bytes(32),
                     enrolled=False, refused=key, requirements=["GK-1", "CF-4"]))
    mixed, proof = edwards.mixed_order_key(S.STRANGER, CHALLENGE.encode())
    add(_enroll_case("enroll-mixed-order", mixed, proof, enrolled=False, refused=key,
                     requirements=["GK-3", "CF-4"]))
    add(_enroll_case("enroll-no-proof", honest, None, enrolled=False, refused=proof_code,
                     requirements=["GK-4", "CF-4"]))
    add(_enroll_case("enroll-bad-proof", honest, S.sign(S.STRANGER, CHALLENGE.encode()),
                     enrolled=False, refused=proof_code, requirements=["GK-4", "CF-4"]))

    # P-256 (GK-6): a gate key in its one form with a proof in its one form (low S) is
    # enrolled; an alias encoding of a valid point, a point off the curve, no proof, a
    # stranger's proof and the high-S twin of the honest proof are refused; and a plane
    # whose acceptance key is P-256 signs in the one form.
    gate = S.public(S.GATE_P256)
    proof = S.sign(S.GATE_P256, CHALLENGE.encode())
    bad = S.bad_p256_keys()
    hybrid = "hybrid-07" if S.p256_xy(S.PLANE_P256)[1] & 1 else "hybrid-06"
    for name, public, given, refused, shows in (
            ("enroll-p256-valid", gate, proof, None, ["GK-6", "CF-4"]),
            ("enroll-p256-no-proof", gate, None, proof_code, ["GK-4", "GK-6", "CF-4"]),
            ("enroll-p256-bad-proof", gate, S.sign(S.STRANGER_P256, CHALLENGE.encode()),
             proof_code, ["GK-4", "GK-6", "CF-4"]),
            ("enroll-p256-high-s-proof", gate, S.high_s(proof), proof_code, ["GK-6", "CF-4"]),
            ("enroll-p256-off-curve", bad["off-curve"][1], proof, key, ["GK-6", "CF-4"]),
            ("enroll-p256-hybrid", bad[hybrid][1],
             S.sign(S.PLANE_P256, CHALLENGE.encode()), key, ["GK-6", "CF-4"]),
            ("enroll-p256-y-at-prime", bad["y-at-prime"][1], proof, key, ["GK-6", "CF-4"])):
        add(_enroll_case(name, public, given, enrolled=refused is None, refused=refused,
                         requirements=shows, algorithm="ecdsa-p256"))
    # The plane's own acceptance key is P-256: it signs the enrollment line in the one form
    # too (low S), which the harness reads as a verifier does.
    add(_enroll_case("enroll-p256-by-p256-plane", gate, proof, enrolled=True,
                     requirements=["GK-6", "CF-4"], algorithm="ecdsa-p256",
                     plane=S.PLANE_P256))
    add(_accept_case("accept-p256-level-1-sha1", S.passing("p256-level-1", "sha1"),
                     verdict="ACCEPTED", codes=[], requirements=["GK-6", "AR-2", "CF-4"]))

    add(_issue_case("sign-level-1-sha1", S.level1("sha1"), level="level-1", signs=True,
                    result="PASSED", verdict="ACCEPTED", codes=[], requirements=["R7", "CF-5"]))
    add(_issue_case("sign-early-warning-sha256", S.level1("sha256", "early-warning"),
                    level="early-warning", signs=True, result="PASSED", verdict="ACCEPTED",
                    codes=[], requirements=["R7", "CF-5"]))
    case = completion_failed("sha1")["case"]
    add(_issue_case("sign-failed-check-sha1", case, level="level-1", signs=True,
                    result="FAILED", verdict="REFUSED", codes=["COMPLETION_FAILED"],
                    requirements=["R15", "CF-5"]))
    case = level_overclaimed("sha1")["case"]
    add(_issue_case("refuse-over-ceiling-sha1", case, level="level-1", signs=False,
                    requirements=["R8", "CF-5"]))
    add(_issue_case("refuse-not-clean-copy-sha1", S.level1("sha1"), level="level-1",
                    clean=False, signs=False, requirements=["R16", "CF-5"]))
    add(_issue_case("refuse-definition-from-tree-sha1", S.level1("sha1"), level="level-1",
                    definitions="tree", signs=False, requirements=["R14", "CF-5"]))
    files["roles/manifest.json"] = (json.dumps({
        "note": ("TEST ONLY. The cases of `ztip conformance --mode plane` and `--mode issuer`. "
                 "Each request names its files relative to its own folder; the secret keys "
                 "are published test keys. args are the ztip verify-receipt flags the "
                 "harness judges an assembled receipt with, relative to vectors/v2."),
        "cases": entries}, indent=2) + "\n").encode()
    return entries, files
