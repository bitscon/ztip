#!/usr/bin/env python3
"""Write the ZTIP 2.0 worked examples, with every digest computed.

    build-v2-examples.py           write examples/v2/
    build-v2-examples.py --check   exit 1 if any file differs from what it would write

The examples are built here so that no digest in them is illustrative: the
check definitions, outputs, enforcement evidence and posture report are small
files under ``examples/v2/material/``; the contract text is
``examples/v2/contracts/contract-terms-v7.json``; each statement is written to
``examples/v2/*.json`` and is, byte for byte, the payload of its line in a
receipt file ``examples/v2/receipt-*.intoto.jsonl``. Line digests are SHA-256 of
each line's exact bytes, without the LF.

Signatures are real Ed25519 signatures (deterministic, RFC 8032) made with the
two published test-vector keys of RFC 8032 section 7.1: TEST 1 is the example
gate key and TEST 2 the example plane acceptance key. Their secret halves are in
the RFC itself. They are test-only values: never enroll or trust them anywhere.
The Ed25519 code below is the RFC's reference algorithm, for these examples
only; it is not part of the ``ztip`` package and is not constant-time.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = REPO_ROOT / "examples" / "v2"
MATERIAL = EXAMPLES / "material"

# RFC 8032 section 7.1, TEST 1 and TEST 2 secret keys: published test vectors.
GATE_SECRET = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
PLANE_SECRET = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")

PAYLOAD_TYPE = "application/vnd.in-toto+json"
STATEMENT = "https://in-toto.io/Statement/v1"
ZTIP = "https://zerotrustintelligence.io/ztip/"
PLANE_ID = "urn:uuid:6f1c2a9e-3b7d-4e55-9a01-2c8d5e7f9b14"
PLANE_URI = "https://plane.example"
REPO_URI = "https://github.com/acme/payments"


# -- Ed25519, RFC 8032 section 6 (reference algorithm) --------------------------

_P = 2 ** 255 - 19
_Q = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _add(a, b):
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    aa = (y1 - x1) * (y2 - x2) % _P
    bb = (y1 + x1) * (y2 + x2) % _P
    cc = 2 * t1 * t2 * _D % _P
    dd = 2 * z1 * z2 % _P
    e, f, g, h = bb - aa, dd - cc, dd + cc, bb + aa
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(s, point):
    result = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            result = _add(result, point)
        point = _add(point, point)
        s >>= 1
    return result


def _recover_x(y, sign):
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_GY = 4 * pow(5, _P - 2, _P) % _P
_GX = _recover_x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)


def _compress(point):
    zinv = pow(point[2], _P - 2, _P)
    x = point[0] * zinv % _P
    y = point[1] * zinv % _P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decompress(data):
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _P)


def _equal(a, b):
    return (a[0] * b[2] - b[0] * a[2]) % _P == 0 and (a[1] * b[2] - b[1] * a[2]) % _P == 0


def _expand(secret):
    h = hashlib.sha512(secret).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def _hint(data):
    return int.from_bytes(hashlib.sha512(data).digest(), "little") % _Q


def public_key(secret: bytes) -> bytes:
    return _compress(_mul(_expand(secret)[0], _G))


def sign(secret: bytes, message: bytes) -> bytes:
    a, prefix = _expand(secret)
    pub = _compress(_mul(a, _G))
    r = _hint(prefix + message)
    rs = _compress(_mul(r, _G))
    s = (r + _hint(rs + pub + message) * a) % _Q
    return rs + int.to_bytes(s, 32, "little")


def verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    a = _decompress(public)
    r = _decompress(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if a is None or r is None or s >= _Q:
        return False
    h = _hint(signature[:32] + public + message)
    return _equal(_mul(s, _G), _add(r, _mul(h, a)))


# -- DSSE ------------------------------------------------------------------------

def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE v1 pre-authentication encoding."""
    kind = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)


def key_id(public: bytes) -> str:
    return "SHA256:" + hashlib.sha256(public).hexdigest()


def envelope_line(payload: bytes, secret: bytes) -> bytes:
    public = public_key(secret)
    envelope = {
        "payloadType": PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [{
            "keyid": key_id(public),
            "sig": base64.b64encode(sign(secret, pae(PAYLOAD_TYPE, payload))).decode("ascii"),
        }],
    }
    return json.dumps(envelope, separators=(",", ":")).encode("ascii")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def render(doc: dict) -> bytes:
    return (json.dumps(doc, indent=2, ensure_ascii=True) + "\n").encode("ascii")


# -- the examples ------------------------------------------------------------------

MATERIAL_FILES = {
    "unit-tests.check.json": b'{"run": ["python", "-m", "pytest", "-q"]}\n',
    "lint.check.json": b'{"run": ["python", "-m", "pyflakes", "src", "tests"]}\n',
    "lint-output-refusal.txt": b"src/payments/ledger.py:12:1: 'os' imported but unused\n",
    "posture-report.json": b'{"developerAccountIsAdministrator": false, "gateAccountSeparate": true}\n',
    "enforcement-evidence-pass.jsonl":
        b'{"beat": 1, "at": "2026-12-03T14:31:02Z"}\n{"beat": 68, "at": "2026-12-03T15:04:41Z"}\n',
    "enforcement-evidence-refusal.jsonl":
        b'{"beat": 1, "at": "2026-12-03T15:20:09Z"}\n{"beat": 44, "at": "2026-12-03T15:41:37Z"}\n',
}


def contract(defs: dict) -> dict:
    return {
        "repository": {"name": "acme/payments", "uri": REPO_URI, "id": "123456"},
        "requiredLevel": "level-1",
        "checks": [
            {"id": "unit-tests", "definition": {"sha256": defs["unit-tests"]}},
            {"id": "lint", "definition": {"sha256": defs["lint"]}},
        ],
        "forbiddenPaths": [".github/workflows/**", "ci/**"],
        "allowedPaths": ["src/**", "tests/**"],
        "requireEnforcement": True,
        "minIssuerProfile": 1,
        "nonceLifetimeMinutes": 60,
    }


def enrollment(material: dict) -> dict:
    gate_public = public_key(GATE_SECRET)
    return {
        "_type": STATEMENT,
        "subject": [{"digest": {"sha256": sha256(gate_public)}}],
        "predicateType": ZTIP + "gate-key/v1",
        "predicate": {
            "gate": {"id": "ws07-payments"},
            "key": {
                "algorithm": "ed25519",
                "publicKey": base64.b64encode(gate_public).decode("ascii"),
                "keyId": key_id(gate_public),
            },
            "repositories": ["acme/payments"],
            "ceiling": "level-1",
            "posture": {
                "result": "PASSED",
                "checkedOn": "2026-12-03T06:00:00Z",
                "reportDigest": {"sha256": material["posture-report.json"]},
            },
            "plane": {"id": PLANE_ID},
            "validFrom": "2026-11-20T09:00:00Z",
            "validUntil": "2027-02-18T09:00:00Z",
            "issuedOn": "2026-11-20T09:00:00Z",
        },
    }


def check(check_id: str, defs: dict, result: str, output: str | None = None) -> dict:
    entry = {
        "id": check_id,
        "definition": {
            "digest": {"sha256": defs[check_id]},
            "annotations": {"source": "contract"},
        },
        "result": result,
    }
    if output is not None:
        entry["outputDigest"] = {"sha256": output}
    return entry


def completion(case: dict, defs: dict, contract_digest: str, enrollment_digest: str,
               material: dict) -> dict:
    return {
        "_type": STATEMENT,
        "subject": [{"digest": {"gitTree": case["tree"]}}],
        "predicateType": ZTIP + "completion/v1",
        "predicate": {
            "result": case["result"],
            "reasonCodes": case["issuerCodes"],
            "assurance": {"level": "level-1", "cleanCopy": True},
            "issuer": {
                "id": "zti-gate:ws07-payments",
                "profile": 1,
                "software": {"example-gate": "1.4.2"},
            },
            "repository": {
                "name": "acme/payments",
                "binding": {"type": "plane-enrollment",
                            "digest": {"sha256": enrollment_digest}},
            },
            "objectFormat": "sha1",
            "contract": {"version": "v7", "digest": {"sha256": contract_digest}},
            "checks": [check("unit-tests", defs, "PASSED"),
                       check("lint", defs, case["lint"],
                             material.get(case.get("lintOutput") or ""))],
            "nonce": case["nonce"],
            "plane": {"id": PLANE_ID},
            "enforcement": {
                "session": case["session"],
                "coveredFrom": case["sessionStart"],
                "coveredTo": case["issuedOn"],
                "gaps": 0,
                "evidenceDigest": {"sha256": material[case["evidence"]]},
            },
            "executorClaim": "succeeded",
            "startedOn": case["startedOn"],
            "finishedOn": case["finishedOn"],
            "issuedOn": case["issuedOn"],
        },
    }


def acceptance(case: dict, contract_digest: str, enrollment_digest: str,
               completion_digest: str) -> dict:
    tree = case["tree"]
    passed = case["result"] == "PASSED"
    return {
        "_type": STATEMENT,
        "subject": [{"digest": {"gitTree": tree}}],
        "predicateType": "https://slsa.dev/verification_summary/v1",
        "predicate": {
            "verifier": {"id": PLANE_ID, "version": {"example-plane": "3.1.0"}},
            "timeVerified": case["timeVerified"],
            "resourceUri": REPO_URI,
            "policy": {
                "uri": PLANE_URI + "/contracts/acme/payments/v7",
                "digest": {"sha256": contract_digest},
            },
            "inputAttestations": [
                {"name": "enrollment", "digest": {"sha256": enrollment_digest},
                 "uri": f"{PLANE_URI}/receipts/{tree}/enrollment"},
                {"name": "completion", "digest": {"sha256": completion_digest},
                 "uri": f"{PLANE_URI}/receipts/{tree}/completion"},
            ],
            "verificationResult": "PASSED" if passed else "FAILED",
            "verifiedLevels": ["ZTIP_COMPLETION_LEVEL_1" if passed else "FAILED"],
            ZTIP + "reasonCodes": [] if passed else ["COMPLETION_FAILED"],
            ZTIP + "nonce": case["nonce"],
            ZTIP + "nonceIssuedOn": case["nonceIssuedOn"],
            ZTIP + "currentContract": {"number": 7, "digest": {"sha256": contract_digest}},
            ZTIP + "session": {"id": case["session"], "startedOn": case["sessionStart"]},
        },
    }


CASES = {
    "pass": {
        "tree": "1813be90555ebce12f8c98e4d189f43fb0fdd99d",
        "result": "PASSED", "issuerCodes": [], "lint": "PASSED", "lintOutput": None,
        "nonce": "QSFdLRM0jDF_Q9JD0XWRUiwV9uOXk-ap3FRpvp_SE7I",
        "session": "sess-ws07-0193", "sessionStart": "2026-12-03T14:31:02Z",
        "evidence": "enforcement-evidence-pass.jsonl",
        "nonceIssuedOn": "2026-12-03T15:01:00Z",
        "startedOn": "2026-12-03T15:02:11Z", "finishedOn": "2026-12-03T15:04:40Z",
        "issuedOn": "2026-12-03T15:04:41Z", "timeVerified": "2026-12-03T15:04:43Z",
    },
    "refusal": {
        "tree": "5c30a8704c24ff843918d5405d7c3bf0c1d0818e",
        "result": "FAILED", "issuerCodes": ["VERIFY_FAILED"], "lint": "FAILED",
        "lintOutput": "lint-output-refusal.txt",
        "nonce": "XQOXU3Cfr_sTuRHvI0YI4FJL2xL3UCr0oi0_LYEKqpI",
        "session": "sess-ws07-0194", "sessionStart": "2026-12-03T15:20:09Z",
        "evidence": "enforcement-evidence-refusal.jsonl",
        "nonceIssuedOn": "2026-12-03T15:38:30Z",
        "startedOn": "2026-12-03T15:39:02Z", "finishedOn": "2026-12-03T15:41:36Z",
        "issuedOn": "2026-12-03T15:41:37Z", "timeVerified": "2026-12-03T15:41:39Z",
    },
}


def build() -> dict[Path, bytes]:
    files: dict[Path, bytes] = {}
    material = {}
    for name, data in MATERIAL_FILES.items():
        files[MATERIAL / name] = data
        material[name] = sha256(data)
    defs = {"unit-tests": material["unit-tests.check.json"], "lint": material["lint.check.json"]}
    contract_bytes = render(contract(defs))
    files[EXAMPLES / "contracts" / "contract-terms-v7.json"] = contract_bytes
    contract_digest = sha256(contract_bytes)
    enrollment_bytes = render(enrollment(material))
    files[EXAMPLES / "gate-key-level-1.json"] = enrollment_bytes
    enrollment_line = envelope_line(enrollment_bytes, PLANE_SECRET)
    for name, case in CASES.items():
        enrollment_digest = sha256(enrollment_line)
        completion_bytes = render(completion(case, defs, contract_digest, enrollment_digest,
                                             material))
        completion_line = envelope_line(completion_bytes, GATE_SECRET)
        acceptance_bytes = render(acceptance(case, contract_digest, enrollment_digest,
                                             sha256(completion_line)))
        acceptance_line = envelope_line(acceptance_bytes, PLANE_SECRET)
        files[EXAMPLES / f"completion-level-1-{name}.json"] = completion_bytes
        files[EXAMPLES / f"acceptance-level-1-{name}.json"] = acceptance_bytes
        files[EXAMPLES / f"receipt-level-1-{name}.intoto.jsonl"] = (
            enrollment_line + b"\n" + completion_line + b"\n" + acceptance_line + b"\n")
    return files


def main(argv: list[str]) -> int:
    files = build()
    if "--check" in argv:
        stale = [p for p, data in files.items() if not p.exists() or p.read_bytes() != data]
        for path in stale:
            print(f"{path.relative_to(REPO_ROOT)} is not current: run "
                  "scripts/build-v2-examples.py")
        return 1 if stale else 0
    for path, data in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    print(f"wrote {len(files)} files under examples/v2/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
