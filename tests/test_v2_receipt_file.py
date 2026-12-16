"""The receipt file and the worked examples.

* The strict JSON reader refuses duplicate member names and other ambiguities.
* A receipt file is lines ending in a single LF; a line's digest is SHA-256 of
  its exact bytes without the LF; lines are found by predicate type.
* Every digest in the worked examples is recomputed here from the bytes it
  names; nothing in them is illustrative except the git trees and nonces.
* The example receipts carry real Ed25519 signatures made with the RFC 8032
  test-vector keys; they verify (with the reference algorithm in the example
  builder, a test-only check).
"""

import base64
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from ztip.v2 import jsonio  # noqa: E402
from ztip.v2.receipt import line_digest, parse  # noqa: E402

EXAMPLES = REPO_ROOT / "examples" / "v2"
MATERIAL = EXAMPLES / "material"
ZTIP = "https://zerotrustintelligence.io/ztip/"


def _builder():
    spec = importlib.util.spec_from_file_location(
        "build_v2_examples", REPO_ROOT / "scripts" / "build-v2-examples.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha256(data):
    return hashlib.sha256(data).hexdigest()


# -- strict JSON -------------------------------------------------------------------

@pytest.mark.requirement("RF-3")
@pytest.mark.parametrize("text", [
    b'{"result": "FAILED", "result": "PASSED"}',
    b'{"a": {"b": 1, "b": 1}}',
    b'[{"x": 1, "x": 2}]',
])
def test_duplicate_member_names_are_refused(text):
    with pytest.raises(jsonio.JSONFormatError, match="duplicate"):
        jsonio.loads(text)


@pytest.mark.parametrize("data", [
    b'{"x": NaN}', b'{"x": Infinity}', b'{"x": -Infinity}',
    b'\xef\xbb\xbf{"x": 1}', b'{"x": "\xff"}', b'{"x": "\\ud800"}',
    b'{"x": 1} {"y": 2}', b"", b"[" * 100 + b"]" * 100, b"[" * 100000,
])
def test_other_ambiguities_are_refused(data):
    with pytest.raises(jsonio.JSONFormatError):
        jsonio.loads(data)


def test_numbers_keep_their_written_form():
    value = jsonio.loads(b'{"a": 1, "b": 1.0}')
    assert type(value["a"]) is int and type(value["b"]) is float


# -- the receipt file --------------------------------------------------------------

PASS = (EXAMPLES / "receipt-level-1-pass.intoto.jsonl").read_bytes()


def test_the_example_receipt_reads_cleanly():
    receipt = parse(PASS)
    assert receipt.framing_problems == () and receipt.kind_problems == ()
    assert [line.kind for line in receipt.lines] == ["enrollment", "completion", "acceptance"]


@pytest.mark.requirement("RF-1")
def test_a_line_digest_is_sha256_of_its_exact_bytes_without_the_lf():
    receipt = parse(PASS)
    raw_lines = PASS.split(b"\n")[:-1]
    for line, raw in zip(receipt.lines, raw_lines):
        assert line.raw == raw
        assert line.digest == sha256(raw) == line_digest(raw)


@pytest.mark.parametrize("label,data", [
    ("CRLF", PASS.replace(b"\n", b"\r\n")),
    ("no final LF", PASS[:-1]),
    ("blank line", PASS.replace(b"\n", b"\n\n", 1)),
])
def test_line_framing_is_strict(label, data):
    assert parse(data).framing_problems


def test_an_empty_file_has_no_line_to_refuse():
    # RF-11: no line is refused, so R1 holds; R0 refuses it (no completion).
    parsed = parse(b"")
    assert parsed.lines == () and parsed.framing_problems == ()
    assert parsed.kind_problems == ("no completion line",)


def test_two_lines_of_one_kind_and_a_missing_completion_are_recorded():
    lines = PASS.split(b"\n")[:-1]
    assert parse(PASS + lines[1] + b"\n").kind_problems == ("2 completion lines: at most one "
                                                           "is allowed",)
    assert "no completion line" in parse(lines[0] + b"\n" + lines[2] + b"\n").kind_problems


def test_parse_never_raises():
    for data in (None, "text", b"\x00\n", b"[]\n", b'{"payload": "@@"}\n',
                 b'{"payload": "e30="}\n', b'{"payload": "WzFd"}\n'):
        parse(data)


# -- every digest in the examples is computed -------------------------------------------

def _load(name):
    return json.loads((EXAMPLES / name).read_text("utf-8"))


def _material(name):
    return sha256((MATERIAL / name).read_bytes())


@pytest.mark.parametrize("case", ["pass", "refusal"])
def test_every_digest_in_the_worked_receipts_is_recomputed(case):
    data = (EXAMPLES / f"receipt-level-1-{case}.intoto.jsonl").read_bytes()
    receipt = parse(data)
    enrollment = _load("gate-key-level-1.json")
    completion = _load(f"completion-level-1-{case}.json")
    acceptance = _load(f"acceptance-level-1-{case}.json")
    contract = sha256((EXAMPLES / "contracts" / "contract-terms-v7.json").read_bytes())
    contract_doc = _load("contracts/contract-terms-v7.json")
    p, a, e = completion["predicate"], acceptance["predicate"], enrollment["predicate"]

    assert receipt.statement("enrollment") == enrollment
    assert receipt.statement("completion") == completion
    assert receipt.statement("acceptance") == acceptance
    for kind, name in (("enrollment", "gate-key-level-1.json"),
                       ("completion", f"completion-level-1-{case}.json"),
                       ("acceptance", f"acceptance-level-1-{case}.json")):
        payload = base64.b64decode(receipt.line(kind).envelope["payload"])
        assert payload == (EXAMPLES / name).read_bytes()

    assert p["repository"]["binding"]["digest"]["sha256"] == receipt.digest("enrollment")
    named = {i["name"]: i["digest"]["sha256"] for i in a["inputAttestations"]}
    assert named == {"enrollment": receipt.digest("enrollment"),
                     "completion": receipt.digest("completion")}
    assert p["contract"]["digest"]["sha256"] == contract
    assert a["policy"]["digest"]["sha256"] == contract
    assert a[ZTIP + "currentContract"]["digest"]["sha256"] == contract
    defs = {"unit-tests": _material("unit-tests.check.json"),
            "lint": _material("lint.check.json")}
    for check in p["checks"]:
        assert check["definition"]["digest"]["sha256"] == defs[check["id"]]
    for check in contract_doc["checks"]:
        assert check["definition"]["sha256"] == defs[check["id"]]
    outputs = [c["outputDigest"]["sha256"] for c in p["checks"] if "outputDigest" in c]
    assert outputs == ([_material("lint-output-refusal.txt")] if case == "refusal" else [])
    assert p["enforcement"]["evidenceDigest"]["sha256"] == \
        _material(f"enforcement-evidence-{case}.jsonl")
    assert e["posture"]["reportDigest"]["sha256"] == _material("posture-report.json")
    public = base64.b64decode(e["key"]["publicKey"])
    assert enrollment["subject"][0]["digest"]["sha256"] == sha256(public)
    assert e["key"]["keyId"] == "ed25519:SHA256:" + sha256(public)


def test_no_sha256_value_in_the_examples_is_unaccounted_for():
    """Every 64-hex value in an example file is one of the digests computed above."""
    known = {sha256(p.read_bytes()) for p in MATERIAL.iterdir()}
    known.update(sha256(p.read_bytes()) for p in (EXAMPLES / "contracts").glob("*.json"))
    for path in EXAMPLES.glob("receipt-*.intoto.jsonl"):
        receipt = parse(path.read_bytes())
        known.update(line.digest for line in receipt.lines)
        known.update(sha256(base64.b64decode(line.envelope["payload"]))
                     for line in receipt.lines)
    enrollment = _load("gate-key-level-1.json")
    known.add(enrollment["subject"][0]["digest"]["sha256"])
    b = _builder()
    known.add(b.GENESIS_LINK["previousDigest"]["sha256"])   # the chain's genesis value
    known.update(sha256(b.public_key(secret)) for secret in (
        b.GATE_SECRET, b.PLANE_SECRET, b.WITNESS_SECRET, b.EPHEMERAL_SECRET))
    for path in list(EXAMPLES.glob("*.json")) + list((EXAMPLES / "contracts").glob("*.json")):
        found = set(re.findall(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])", path.read_text()))
        assert found <= known, (path.name, found - known)


def test_the_examples_are_exactly_what_the_builder_writes():
    proc = subprocess.run([sys.executable, str(REPO_ROOT / "scripts" / "build-v2-examples.py"),
                           "--check"], capture_output=True, text=True, cwd=str(REPO_ROOT))
    assert proc.returncode == 0, proc.stdout + proc.stderr


# -- the example signatures -------------------------------------------------------

def test_the_reference_ed25519_matches_rfc_8032_test_vectors():
    b = _builder()
    assert b.public_key(b.GATE_SECRET).hex() == \
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    assert b.sign(b.GATE_SECRET, b"").hex() == (
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e3970"
        "1cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert b.public_key(b.PLANE_SECRET).hex() == \
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
    assert b.sign(b.PLANE_SECRET, bytes([0x72])).hex() == (
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613"
        "d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")


@pytest.mark.parametrize("case", ["pass", "refusal"])
def test_the_example_signatures_verify_under_the_right_role(case):
    b = _builder()
    receipt = parse((EXAMPLES / f"receipt-level-1-{case}.intoto.jsonl").read_bytes())
    gate, plane = b.public_key(b.GATE_SECRET), b.public_key(b.PLANE_SECRET)
    for line, key in ((receipt.line("enrollment"), plane), (receipt.line("completion"), gate),
                      (receipt.line("acceptance"), plane)):
        payload = base64.b64decode(line.envelope["payload"])
        (signature,) = line.envelope["signatures"]
        assert signature["keyid"] == b.key_id(key)
        message = b.pae("application/vnd.in-toto+json", payload)
        assert b.verify(key, message, base64.b64decode(signature["sig"]))
        assert not b.verify(gate if key == plane else plane, message,
                            base64.b64decode(signature["sig"]))
