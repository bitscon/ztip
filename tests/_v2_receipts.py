"""Test helpers: build ZTIP 2.0 receipt files from statements.

The lines carry a placeholder signature: nothing in the package verifies one
yet. Cross-references (the binding digest, ``inputAttestations``) are filled
from the computed line digests unless the caller says otherwise, so a test can
change one statement and still have a receipt that is consistent everywhere
else.
"""

import base64
import copy
import hashlib
import json
from pathlib import Path

from ztip.v2.model import ContractHistory, ContractVersion, JudgedRepository

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = REPO_ROOT / "examples" / "v2"
ZTIP = "https://zerotrustintelligence.io/ztip/"
PLANE = "urn:uuid:6f1c2a9e-3b7d-4e55-9a01-2c8d5e7f9b14"
OTHER_PLANE = "urn:uuid:00000000-0000-4000-8000-000000000000"
TREE = "1813be90555ebce12f8c98e4d189f43fb0fdd99d"
REFUSAL_TREE = "5c30a8704c24ff843918d5405d7c3bf0c1d0818e"
REPO = JudgedRepository("example-org/example-repo", "https://github.com/example-org/example-repo", "100001")
CONTRACT_BYTES = (EXAMPLES / "contracts" / "contract-terms-v7.json").read_bytes()


def load(name):
    return copy.deepcopy(json.loads((EXAMPLES / name).read_text("utf-8")))


def statements(case="pass"):
    return (load("gate-key-level-1.json"), load(f"completion-level-1-{case}.json"),
            load(f"acceptance-level-1-{case}.json"))


def encode(payload: bytes) -> bytes:
    envelope = {"payloadType": "application/vnd.in-toto+json",
                "payload": base64.b64encode(payload).decode(),
                "signatures": [{"keyid": "test-only", "sig": "dGVzdC1vbmx5"}]}
    return json.dumps(envelope, separators=(",", ":")).encode()


def payload(statement) -> bytes:
    return statement if isinstance(statement, bytes) else json.dumps(statement).encode()


def receipt(enrollment, completion, acceptance, *, link=True, extra=(), order=None) -> bytes:
    """A receipt file. With ``link``, the completion's binding digest and the
    acceptance's ``inputAttestations`` are set to the computed line digests."""
    lines = {}
    if enrollment is not None:
        lines["enrollment"] = encode(payload(enrollment))
    if completion is not None:
        if link and isinstance(completion, dict) and "enrollment" in lines:
            completion = copy.deepcopy(completion)
            completion["predicate"]["repository"]["binding"]["digest"]["sha256"] = \
                hashlib.sha256(lines["enrollment"]).hexdigest()
        lines["completion"] = encode(payload(completion))
    if acceptance is not None:
        if link and isinstance(acceptance, dict):
            acceptance = copy.deepcopy(acceptance)
            for item in acceptance["predicate"]["inputAttestations"]:
                if item["name"] in lines:
                    item["digest"]["sha256"] = hashlib.sha256(lines[item["name"]]).hexdigest()
        lines["acceptance"] = encode(payload(acceptance))
    ordered = [lines[k] for k in (order or ("enrollment", "completion", "acceptance"))
               if k in lines]
    ordered.extend(extra)
    return b"".join(line + b"\n" for line in ordered)


def contracts(*docs_or_bytes, numbers=None):
    versions = []
    for i, item in enumerate(docs_or_bytes or (CONTRACT_BYTES,)):
        data = item if isinstance(item, bytes) else (json.dumps(item, indent=2) + "\n").encode()
        number = numbers[i] if numbers else None
        versions.append(ContractVersion.from_bytes(data, number=number))
    return ContractHistory(tuple(versions))
