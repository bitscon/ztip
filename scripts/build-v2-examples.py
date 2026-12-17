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
published test-vector keys of RFC 8032 section 7.1: TEST 1 is the example gate
key, TEST 2 the example plane acceptance key, TEST 3 the example plane level-2
witness key, and TEST 1024 stands in for the short-lived key a level-2
certificate would certify. Their secret halves are in the RFC itself. They are
test-only values: never enroll or trust them anywhere. The Ed25519 code below is
the RFC's reference algorithm, for these examples only; it is not part of the
``ztip`` package and is not constant-time.

The level-2 examples on a certificate route (``github``, ``public-good``) carry
their completion as a Sigstore bundle whose certificate is a test-only
placeholder, not a certificate: no certificate authority exists for examples.
What a signature verifier would read from the certificate is in
``examples/v2/certificates/``, the explicit input the level-2 rules take.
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
# RFC 8032 section 7.1, TEST 3 and TEST 1024 secret keys: published test vectors.
WITNESS_SECRET = bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
EPHEMERAL_SECRET = bytes.fromhex(
    "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5")

PAYLOAD_TYPE = "application/vnd.in-toto+json"
STATEMENT = "https://in-toto.io/Statement/v1"
ZTIP = "https://zerotrustintelligence.io/ztip/"
PLANE_ID = "urn:uuid:6f1c2a9e-3b7d-4e55-9a01-2c8d5e7f9b14"
PLANE_URI = "https://plane.example"
REPO_URI = "https://github.com/example-org/example-repo"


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
    """The id of an Ed25519 key, which names its algorithm (VF-20)."""
    return "ed25519:SHA256:" + hashlib.sha256(public).hexdigest()


def envelope(payload: bytes, secret: bytes, *, with_keyid: bool = True) -> dict:
    public = public_key(secret)
    signature = {"sig": base64.b64encode(sign(secret, pae(PAYLOAD_TYPE, payload))).decode("ascii")}
    if with_keyid:
        signature = {"keyid": key_id(public), **signature}
    return {
        "payloadType": PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [signature],
    }


def envelope_line(payload: bytes, secret: bytes) -> bytes:
    return json.dumps(envelope(payload, secret), separators=(",", ":")).encode("ascii")


SIGSTORE_BUNDLE = "application/vnd.dev.sigstore.bundle.v0.3+json"


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _test_only(what: str, size: int | None = None) -> bytes:
    """Test-only placeholder bytes: ``size`` bytes when given (a hash's length), else a
    sentence saying what they stand for."""
    text = f"TEST ONLY: not {what}.".encode("ascii")
    return hashlib.sha256(text).digest()[:size] if size else text


def _pem(der: bytes) -> bytes:
    """``der`` written in PEM as RF-14 allows: lines of 64 characters, each ending in LF."""
    text = _b64(der)
    lines = [text[i:i + 64] for i in range(0, len(text), 64)]
    return ("-----BEGIN CERTIFICATE-----\n" + "".join(line + "\n" for line in lines)
            + "-----END CERTIFICATE-----\n").encode("ascii")


#: The examples' log entry: when it was written (2026-12-03T15:04:51Z) and its place.
EXAMPLE_INTEGRATED_TIME = "1796310291"
EXAMPLE_LOG_INDEX = "1"


def _log_entry(dsse: dict, certificate: bytes) -> dict:
    """A log entry in the bundle profile (RF-13 to RF-15) whose body is about ``dsse``; its
    log id, promise, proof and checkpoint signature are test-only placeholders."""
    body = {"apiVersion": "0.0.1", "kind": "dsse", "spec": {
        "envelopeHash": {"algorithm": "sha256", "value": sha256(_test_only("an envelope"))},
        "payloadHash": {"algorithm": "sha256",
                        "value": sha256(base64.b64decode(dsse["payload"]))},
        "signatures": [{"signature": dsse["signatures"][0]["sig"],
                        "verifier": _b64(_pem(certificate))}]}}
    root = _b64(_test_only("a root hash", 32))
    note = ("TEST ONLY log - 1\n2\n" + root + "\n\n\u2014 test-only-log "
            + _b64(_test_only("a key hint and a signature")) + "\n")
    return {
        "logIndex": EXAMPLE_LOG_INDEX,
        "logId": {"keyId": _b64(_test_only("a log id", 32))},
        "kindVersion": {"kind": "dsse", "version": "0.0.1"},
        "integratedTime": EXAMPLE_INTEGRATED_TIME,
        "inclusionPromise": {"signedEntryTimestamp": _b64(_test_only("a signed entry timestamp"))},
        "inclusionProof": {"logIndex": EXAMPLE_LOG_INDEX, "rootHash": root, "treeSize": "2",
                           "hashes": [_b64(_test_only("a proof hash", 32))],
                           "checkpoint": {"envelope": note}},
        "canonicalizedBody": _b64(json.dumps(body, sort_keys=True,
                                             separators=(",", ":")).encode("ascii")),
    }


def bundle_line(payload: bytes, case_name: str) -> bytes:
    """A Sigstore bundle line holding the completion's envelope, in the bundle profile: the
    log form on the public-good route, the timestamp form on the github route. The
    certificate, the log entry's signatures and the signed timestamp are test-only
    placeholders: the examples have no certificate authority, log or timestamp authority."""
    placeholder = ("TEST ONLY: not a certificate. What a verifier would read from the "
                   f"certificate is in examples/v2/certificates/certificate-level-2-{case_name}"
                   ".json.").encode("ascii")
    dsse = envelope(payload, EPHEMERAL_SECRET, with_keyid=False)
    material = {"certificate": {"rawBytes": _b64(placeholder)}}
    if json.loads(payload)["predicate"]["issuer"]["signingRoute"] == "public-good":
        material["tlogEntries"] = [_log_entry(dsse, placeholder)]
    else:
        material["timestampVerificationData"] = {"rfc3161Timestamps": [
            {"signedTimestamp": _b64(_test_only("a signed timestamp"))}]}
    bundle = {
        "mediaType": SIGSTORE_BUNDLE,
        "verificationMaterial": material,
        "dsseEnvelope": dsse,
    }
    return json.dumps(bundle, separators=(",", ":")).encode("ascii")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def render(doc: dict) -> bytes:
    return (json.dumps(doc, indent=2, ensure_ascii=True) + "\n").encode("ascii")


# -- the examples ------------------------------------------------------------------

MATERIAL_FILES = {
    "unit-tests.check.json": b'{"run": ["python", "-m", "pytest", "-q"]}\n',
    "lint.check.json": b'{"run": ["python", "-m", "pyflakes", "src", "tests"]}\n',
    "lint-output-refusal.txt": b"src/example/ledger.py:12:1: 'os' imported but unused\n",
    "posture-report.json": b'{"developerAccountIsAdministrator": false, "gateAccountSeparate": true}\n',
    "enforcement-evidence-pass.jsonl":
        b'{"beat": 1, "at": "2026-12-03T14:31:02Z"}\n{"beat": 68, "at": "2026-12-03T15:04:41Z"}\n',
    "enforcement-evidence-refusal.jsonl":
        b'{"beat": 1, "at": "2026-12-03T15:20:09Z"}\n{"beat": 44, "at": "2026-12-03T15:41:37Z"}\n',
}


def contract(defs: dict) -> dict:
    return {
        "repository": {"name": "example-org/example-repo", "uri": REPO_URI, "id": "100001"},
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
            "gate": {"id": "gate-01"},
            "key": {
                "algorithm": "ed25519",
                "publicKey": base64.b64encode(gate_public).decode("ascii"),
                "keyId": key_id(gate_public),
            },
            "repositories": ["example-org/example-repo"],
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
            "assurance": {"level": "level-1", "cleanCopy": True, "checkCopy": "per-check"},
            "issuer": {
                "id": "zti-gate:gate-01",
                "profile": 1,
                "software": {"example-gate": "1.4.2"},
            },
            "repository": {
                "name": "example-org/example-repo",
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
                "uri": PLANE_URI + "/contracts/example-org/example-repo/v7",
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
            ZTIP + "chain": GENESIS_LINK,
            ZTIP + "session": {"id": case["session"], "startedOn": case["sessionStart"]},
        },
    }


CASES = {
    "pass": {
        "tree": "1813be90555ebce12f8c98e4d189f43fb0fdd99d",
        "result": "PASSED", "issuerCodes": [], "lint": "PASSED", "lintOutput": None,
        "nonce": "QSFdLRM0jDF_Q9JD0XWRUiwV9uOXk-ap3FRpvp_SE7I",
        "session": "sess-0193", "sessionStart": "2026-12-03T14:31:02Z",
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
        "session": "sess-0194", "sessionStart": "2026-12-03T15:20:09Z",
        "evidence": "enforcement-evidence-refusal.jsonl",
        "nonceIssuedOn": "2026-12-03T15:38:30Z",
        "startedOn": "2026-12-03T15:39:02Z", "finishedOn": "2026-12-03T15:41:36Z",
        "issuedOn": "2026-12-03T15:41:37Z", "timeVerified": "2026-12-03T15:41:39Z",
    },
}


# -- level 2 ---------------------------------------------------------------------------

GITHUB_ISSUER = "https://token.actions.githubusercontent.com"
SIGNER = "https://github.com/example-org/build-workflows/.github/workflows/level2.yml@refs/tags/v1"
SIGNER_DIGEST = "3f2a9c0b5d7e1f4a6c8b0d2e4f6a8c0b1d3e5f7a"
REPO_ID, OWNER_ID = "100001", "200002"
#: Each example acceptance is the first its repository's chain holds: era 0, seq 0, the genesis.
GENESIS_LINK = {"era": 0, "seq": 0, "previousDigest": {"sha256": "0" * 64},
                "repositoryId": REPO_ID}
TOKEN_FILE = "level-2-token-plane-witnessed.txt"
LEVEL2_MATERIAL = {
    TOKEN_FILE: (b"TEST ONLY: stands in for the GitHub Actions sign-in token the plane checked "
                 b"on the plane-witnessed route; not a token\n"),
}


def nonce_for(label: str) -> str:
    """A well-formed example nonce (32 bytes, base64url, no padding), derived from a
    label so that it is reproducible; a real nonce is 32 random bytes."""
    digest = hashlib.sha256(b"ZTIP example nonce: " + label.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def contract_level2(defs: dict, routes: list | None) -> dict:
    level2 = {
        "signers": [{"uri": SIGNER, "digests": [SIGNER_DIGEST]}],
        "triggers": ["pull_request", "merge_group"],
        "runnerEnvironment": "github-hosted",
    }
    if routes is not None:
        level2["allowedSigningRoutes"] = routes
    return {
        "repository": {"name": "example-org/example-repo", "uri": REPO_URI, "id": REPO_ID,
                       "ownerId": OWNER_ID},
        "requiredLevel": "level-2",
        "checks": [
            {"id": "unit-tests", "definition": {"sha256": defs["unit-tests"]}},
            {"id": "lint", "definition": {"sha256": defs["lint"]}},
        ],
        "nonceLifetimeMinutes": 60,
        "level2": level2,
    }


LEVEL2_CASES = {
    "github": {
        "route": "github", "tree": "6a0b3f9e2c4d8a1b7e5f0c3d9a2b4e6f8a0c1d3e",
        "commit": "4e1a0c2b9d8f7e6a5b4c3d2e1f0a9b8c7d6e5f4a", "ref": "refs/pull/7/merge",
        "trigger": "pull_request", "run": "300003", "hour": "17:0",
    },
    "public-good": {
        "route": "public-good", "tree": "7b1c4a0f3d5e9b2c8f6a1d4e0b3c5f7a9b1d2e4f",
        "commit": "5f2b1d3c0e9a8f7b6c5d4e3f2a1b0c9d8e7f6a5b",
        "ref": "refs/heads/gh-readonly-queue/main/pr-8-5f2b1d3c", "trigger": "merge_group",
        "run": "300004", "hour": "17:1",
    },
    "plane-witnessed": {
        "route": "plane-witnessed", "tree": "8c2d5b1a4e6f0c3d9b7a2e5f1c4d6a8b0c2e3f5a",
        "commit": "6a3c2e4d1f0b9a8c7d6e5f4a3b2c1d0e9f8a7b6c", "ref": "refs/pull/9/merge",
        "trigger": "pull_request", "run": "300005", "hour": "17:3",
    },
    "refusal": {
        "route": "public-good", "tree": "9d3e6c2b5f7a1d4e0c8b3f6a2d5e7b9c1d3f4a6b",
        "commit": "7b4d3f5e2a1c0b9d8e7f6a5b4c3d2e1f0a9b8c7d", "ref": "refs/pull/11/merge",
        "trigger": "pull_request", "run": "300006", "hour": "17:4",
    },
}


def _t(case: dict, rest: str) -> str:
    return f"2026-12-03T{case['hour']}{rest}Z"


def claims(case: dict) -> dict:
    return {
        "buildSignerUri": SIGNER,
        "buildSignerDigest": SIGNER_DIGEST,
        "runnerEnvironment": "github-hosted",
        "sourceRepositoryUri": REPO_URI,
        "sourceRepositoryDigest": case["commit"],
        "sourceRepositoryRef": case["ref"],
        "sourceRepositoryIdentifier": REPO_ID,
        "sourceRepositoryOwnerIdentifier": OWNER_ID,
        "buildTrigger": case["trigger"],
        "runInvocationUri": f"{REPO_URI}/actions/runs/{case['run']}/attempts/1",
    }


def completion_level2(name: str, case: dict, defs: dict, contract_digest: str) -> dict:
    witnessed = case["route"] == "plane-witnessed"
    return {
        "_type": STATEMENT,
        "subject": [{"digest": {"gitTree": case["tree"]}}],
        "predicateType": ZTIP + "completion/v1",
        "predicate": {
            "result": "PASSED",
            "reasonCodes": [],
            "assurance": {"level": "level-2", "cleanCopy": True, "checkCopy": "per-check"},
            "issuer": {"id": SIGNER, "profile": 1, "software": {"example-signer": "2.0.1"},
                       "signingRoute": case["route"]},
            "repository": {"name": "example-org/example-repo",
                           "binding": {"type": "plane-witnessed" if witnessed
                                       else "oidc-certificate"}},
            "objectFormat": "sha1",
            "contract": {"version": "v1", "digest": {"sha256": contract_digest}},
            "checks": [check("unit-tests", defs, "PASSED"), check("lint", defs, "PASSED")],
            "nonce": nonce_for("level-2 " + name),
            "plane": {"id": PLANE_ID},
            "source": {"commit": case["commit"], "ref": case["ref"],
                       "run": {"id": case["run"], "attempt": 1}},
            "executorClaim": "none",
            "startedOn": _t(case, "1:10"),
            "finishedOn": _t(case, "3:55"),
            "issuedOn": _t(case, "4:20"),
        },
    }


def witness_level2(case: dict, completion_payload: bytes, token_digest: str) -> dict:
    statement_digest = sha256(completion_payload)
    return {
        "_type": STATEMENT,
        "subject": [{"digest": {"sha256": statement_digest}}],
        "predicateType": ZTIP + "witness/v1",
        "predicate": {
            "witness": {"id": PLANE_ID, "keyId": key_id(public_key(WITNESS_SECRET))},
            "token": {
                "issuer": GITHUB_ISSUER,
                "audience": "sha256:" + statement_digest,
                "digest": {"sha256": token_digest},
                "issuedAt": _t(case, "4:25"),
                "expiresAt": _t(case, "9:25"),
            },
            "claims": claims(case),
            "witnessedOn": _t(case, "4:30"),
        },
    }


def acceptance_level2(name: str, case: dict, contract_digest: str, completion_digest: str,
                      witness_digest: str | None) -> dict:
    passed = name != "refusal"
    inputs = [{"name": "completion", "digest": {"sha256": completion_digest},
               "uri": f"{PLANE_URI}/receipts/{case['tree']}/completion"}]
    if witness_digest is not None:
        inputs.append({"name": "witness", "digest": {"sha256": witness_digest},
                       "uri": f"{PLANE_URI}/receipts/{case['tree']}/witness"})
    return {
        "_type": STATEMENT,
        "subject": [{"digest": {"gitTree": case["tree"]}}],
        "predicateType": "https://slsa.dev/verification_summary/v1",
        "predicate": {
            "verifier": {"id": PLANE_ID, "version": {"example-plane": "3.1.0"}},
            "timeVerified": _t(case, "4:40"),
            "resourceUri": REPO_URI,
            "policy": {
                "uri": PLANE_URI + "/contracts/example-org/example-repo/v1",
                "digest": {"sha256": contract_digest},
            },
            "inputAttestations": inputs,
            "verificationResult": "PASSED" if passed else "FAILED",
            "verifiedLevels": ["ZTIP_COMPLETION_LEVEL_2" if passed else "FAILED"],
            ZTIP + "reasonCodes": [] if passed else ["ROUTE_NOT_ALLOWED"],
            ZTIP + "nonce": nonce_for("level-2 " + name),
            ZTIP + "nonceIssuedOn": _t(case, "0:00"),
            ZTIP + "currentContract": {"number": 1, "digest": {"sha256": contract_digest}},
            ZTIP + "chain": GENESIS_LINK,
            ZTIP + "run": {"id": case["run"], "attempt": 1, "commit": case["commit"]},
        },
    }


def certificate_document(name: str, case: dict) -> dict:
    return {
        "note": ("TEST ONLY: the claims a signature verifier would read from this example's "
                 "certificate after verifying it to the route's trust root; the explicit "
                 "input of the level-2 rules (CertificateIdentity.from_document)."),
        "route": case["route"],
        "issuer": GITHUB_ISSUER,
        "subjectAlternativeName": SIGNER,
        "claims": claims(case),
    }


def build_level2(files: dict, material: dict, defs: dict) -> None:
    for file_name, data in LEVEL2_MATERIAL.items():
        files[MATERIAL / file_name] = data
        material[file_name] = sha256(data)
    contracts = {}
    for label, routes in (("default", ["github", "plane-witnessed"]),
                          ("public-good", ["public-good"])):
        suffix = "" if label == "default" else "-public-good"
        data = render(contract_level2(defs, routes))
        files[EXAMPLES / "contracts" / f"contract-terms-level-2{suffix}.json"] = data
        contracts[label] = sha256(data)
    for name, case in LEVEL2_CASES.items():
        contract_digest = contracts["public-good" if name == "public-good" else "default"]
        completion_bytes = render(completion_level2(name, case, defs, contract_digest))
        files[EXAMPLES / f"completion-level-2-{name}.json"] = completion_bytes
        witness_digest, witness_line = None, None
        if case["route"] == "plane-witnessed":
            completion_line = envelope_line(completion_bytes, WITNESS_SECRET)
            witness_bytes = render(witness_level2(case, completion_bytes, material[TOKEN_FILE]))
            files[EXAMPLES / f"witness-level-2-{name}.json"] = witness_bytes
            witness_line = envelope_line(witness_bytes, WITNESS_SECRET)
            witness_digest = sha256(witness_line)
        else:
            completion_line = bundle_line(completion_bytes, name)
            files[EXAMPLES / "certificates" / f"certificate-level-2-{name}.json"] = render(
                certificate_document(name, case))
        acceptance_bytes = render(acceptance_level2(name, case, contract_digest,
                                                    sha256(completion_line), witness_digest))
        files[EXAMPLES / f"acceptance-level-2-{name}.json"] = acceptance_bytes
        lines = [completion_line] + ([witness_line] if witness_line else []) + [
            envelope_line(acceptance_bytes, PLANE_SECRET)]
        files[EXAMPLES / f"receipt-level-2-{name}.intoto.jsonl"] = b"".join(
            line + b"\n" for line in lines)


def revocations_example() -> dict:
    """The plane's signed revocation list: one retired gate key (TEST 1024)."""
    return {
        "_type": STATEMENT,
        "subject": [{"digest": {"sha256": sha256(public_key(PLANE_SECRET))}}],
        "predicateType": ZTIP + "revocations/v1",
        "predicate": {
            "plane": {"id": PLANE_ID},
            "issuedOn": "2026-12-03T18:00:00Z",
            "revoked": [{"keyId": key_id(public_key(EPHEMERAL_SECRET)),
                         "revokedOn": "2026-11-30T12:00:00Z", "reason": "retired"}],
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
    build_level2(files, material, defs)
    revocations_bytes = render(revocations_example())
    files[EXAMPLES / "revocations-example.json"] = revocations_bytes
    files[EXAMPLES / "revocations-example.intoto.jsonl"] = \
        envelope_line(revocations_bytes, PLANE_SECRET) + b"\n"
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
