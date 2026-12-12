"""The three signature rules: R2, R3 and the signature half of R22.

Ed25519 over the DSSE pre-authentication encoding, verified with the
``cryptography`` package; roles mapped per line (which key may sign which
statement kind); multi-signature envelopes (one valid signature by the role's
key is enough, others are ignored, the ``keyid`` decides nothing); the plane's
signed revocation list; and at level 2 the certificate routes through the
optional Sigstore library, or "not checked" where the route cannot be verified.
"""

import base64
import copy
import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tests"))

from _v2_signed import S, judge, problems  # noqa: E402
from ztip.v2 import certificates, revocations, rules, signatures  # noqa: E402
from ztip.v2.model import TrustAnchors  # noqa: E402
from ztip.v2.receipt import parse  # noqa: E402
from ztip.v2.verdict import ACCEPTED, INCOMPLETE, PARTIAL, REFUSED  # noqa: E402

PASSING = [(name, fmt) for name in ("early-warning", "level-1", "plane-witnessed", "public-good")
           for fmt in S.FORMATS]


def refused_only(verdict, *codes):
    assert verdict.outcome == REFUSED, problems(verdict)
    assert set(verdict.codes) == set(codes), problems(verdict)


# -- the primitives ------------------------------------------------------------------------

def test_pae_is_dsse_v1():
    # The DSSE protocol's own example.
    assert signatures.pae("http://example.com/HelloWorld", b"hello world") == \
        b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
    assert signatures.pae("", b"") == b"DSSEv1 0  0 "


def test_rfc_8032_test_1_verifies():
    key = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert signatures.verify(key, sig, b"")
    assert not signatures.verify(key, sig, b"\x00")
    assert not signatures.verify(key, sig[:-1] + bytes([sig[-1] ^ 1]), b"")


@pytest.mark.parametrize("key,sig", [
    (b"\x00" * 31, b"\x00" * 64), (b"\x00" * 32, b"\x00" * 63), ("key", b"\x00" * 64),
    (None, None), (b"\xff" * 32, b"\xff" * 64),
])
def test_verify_never_raises_on_wrong_shapes(key, sig):
    assert signatures.verify(key, sig, b"x") is False


def test_key_files_are_read_as_pem_or_base64_of_32_bytes():
    raw = S.public(S.PLANE)
    assert signatures.load_public_key(S.public_pem(S.PLANE)) == raw
    assert signatures.load_public_key(base64.b64encode(raw) + b"\n") == raw
    assert signatures.key_id(raw) == S.key_id(S.PLANE)


@pytest.mark.parametrize("data", [
    b"", b"not a key", base64.b64encode(b"\x00" * 31), base64.b64encode(b"\x00" * 33),
    b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", b"\x00" * 5000,
])
def test_anything_else_is_not_a_key(data):
    with pytest.raises(signatures.KeyFormatError):
        signatures.load_public_key(data)


def test_a_pem_key_of_another_type_is_refused():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    pem = ec.derive_private_key(7, ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    with pytest.raises(signatures.KeyFormatError, match="not an Ed25519"):
        signatures.load_public_key(pem)


def test_trust_anchors_keep_the_roles_apart():
    with pytest.raises(ValueError):
        TrustAnchors(plane_key=S.public(S.PLANE), witness_key=S.public(S.PLANE))
    with pytest.raises(ValueError):
        TrustAnchors(plane_key=b"short")


# -- multi-signature envelopes and key ids ----------------------------------------------------

def _envelope(*secrets, keyids=None):
    env = S.envelope(b'{"predicateType": "x"}', *secrets)
    if keyids is not None:
        for entry, keyid in zip(env["signatures"], keyids):
            entry["keyid"] = keyid
    return env


def test_one_valid_signature_by_the_role_is_enough_others_are_ignored():
    keys = {"gate": S.public(S.GATE)}
    assert signatures.signed_by(_envelope(S.STRANGER, S.GATE), keys) == ["gate"]
    assert signatures.signed_by(_envelope(S.GATE, S.STRANGER), keys) == ["gate"]
    assert signatures.signed_by(_envelope(S.STRANGER), keys) == []


def test_a_garbage_signature_beside_a_good_one_is_ignored():
    env = _envelope(S.GATE)
    env["signatures"].insert(0, {"keyid": "x", "sig": base64.b64encode(b"\x01" * 64).decode()})
    assert signatures.signed_by(env, {"gate": S.public(S.GATE)}) == ["gate"]


@pytest.mark.requirement("RF-7")
def test_the_keyid_decides_nothing():
    keys = {"gate": S.public(S.GATE)}
    # A wrong key id on a good signature still verifies...
    assert signatures.signed_by(_envelope(S.GATE, keyids=["SHA256:" + "0" * 64]), keys) == \
        ["gate"]
    # ...and a key id naming the trusted key does not make a stranger's signature good.
    assert signatures.signed_by(_envelope(S.STRANGER, keyids=[S.key_id(S.GATE)]), keys) == []


@pytest.mark.requirement("RF-7")
def test_only_the_first_signature_entries_up_to_the_cap_are_tried():
    env = _envelope(*([S.STRANGER] * signatures.MAX_SIGNATURES + [S.GATE]))
    assert signatures.signed_by(env, {"gate": S.public(S.GATE)}) == []


def test_zero_signatures_is_invalid():
    env = _envelope()
    assert env["signatures"] == []
    assert signatures.signed_by(env, {"gate": S.public(S.GATE)}) == []


def test_the_signature_covers_the_payload_type():
    env = _envelope(S.GATE)
    env["payloadType"] = "application/vnd.in-toto+jsoN"
    assert signatures.signed_by(env, {"gate": S.public(S.GATE)}) == []


# -- every passing level and route, both tree sizes ------------------------------------------

@pytest.mark.parametrize("name,fmt", PASSING)
def test_each_signed_pass_is_accepted(name, fmt):
    verdict = judge(S.passing(name, fmt))
    assert verdict.outcome == ACCEPTED, problems(verdict)


@pytest.mark.parametrize("fmt", S.FORMATS)
def test_the_github_route_is_incomplete_and_says_why(fmt):
    verdict = judge(S.passing("github", fmt))
    assert verdict.outcome == INCOMPLETE, problems(verdict)
    r2 = next(r for r in verdict.results if r.rule == "R2")
    assert r2.status == rules.NOT_CHECKED
    assert r2.needs == rules.NEEDS_TIMESTAMP_HELPER
    assert "needs the timestamp-capable helper" in r2.detail


@pytest.mark.requirement("AR-9")
def test_the_github_route_stays_incomplete_when_a_partial_verdict_is_asked_for():
    assert judge(S.passing("github", "sha1"), partial=True).outcome == INCOMPLETE


def test_the_worked_example_receipt_verifies_under_the_test_keys():
    data = (S.EXAMPLES / "receipt-level-1-pass.intoto.jsonl").read_bytes()
    assert judge(S.passing("level-1", "sha1"), data).outcome == ACCEPTED


# -- roles: a valid signature by the wrong role is refused ------------------------------------

@pytest.mark.parametrize("line,signer,rule_ids", [
    ("completion", S.PLANE, {"R2"}),
    ("completion", S.WITNESS, {"R2"}),
    ("completion", S.STRANGER, {"R2"}),
    ("enrollment", S.GATE, {"R2"}),
    ("enrollment", S.WITNESS, {"R2"}),
    ("acceptance", S.GATE, {"R2", "R22.signature"}),
    ("acceptance", S.WITNESS, {"R2", "R22.signature"}),
    ("acceptance", S.STRANGER, {"R2", "R22.signature"}),
])
@pytest.mark.requirement("R2", "R22.signature")
def test_level_1_wrong_role_is_refused(line, signer, rule_ids):
    verdict = judge(S.level1(), S.assemble(S.level1(), signers={line: (signer,)}))
    refused_only(verdict, "SIGNATURE_INVALID")
    assert {r.rule for r in verdict.results if r.status == rules.REFUSED} == rule_ids


def test_a_wrong_role_detail_names_the_role_that_did_sign():
    verdict = judge(S.level1(), S.assemble(S.level1(), signers={"completion": (S.PLANE,)}))
    r2 = next(r for r in verdict.results if r.rule == "R2")
    assert "signed by the plane's acceptance key, which may not sign a completion" in r2.detail


def test_a_stranger_beside_the_role_is_ignored():
    case = S.level1()
    data = S.assemble(case, signers={"completion": (S.STRANGER, S.GATE),
                                     "acceptance": (S.GATE, S.PLANE)})
    assert judge(case, data).outcome == ACCEPTED


def test_an_enrollment_the_plane_did_not_sign_gives_no_gate_key():
    case = S.level1()
    verdict = judge(case, S.assemble(case, signers={"enrollment": (S.STRANGER,)}))
    refused_only(verdict, "SIGNATURE_INVALID")
    r2 = next(r for r in verdict.results if r.rule == "R2")
    assert "no gate key" in r2.detail


def test_an_enrollment_of_one_of_the_planes_own_keys_is_refused():
    case = S.level1()
    key = case["enrollment"]["predicate"]["key"]
    raw = S.public(S.PLANE)
    key["publicKey"] = base64.b64encode(raw).decode()
    key["keyId"] = S.key_id(S.PLANE)
    case["enrollment"]["subject"] = [{"digest": {"sha256": S.sha256(raw)}}]
    verdict = judge(case, S.assemble(case, signers={"completion": (S.PLANE,)}))
    assert verdict.outcome == REFUSED and "SIGNATURE_INVALID" in verdict.codes


@pytest.mark.requirement("R2")
@pytest.mark.parametrize("line,signer", [
    ("completion", S.PLANE), ("completion", S.GATE), ("witness", S.PLANE),
    ("witness", S.STRANGER), ("acceptance", S.WITNESS),
])
def test_plane_witnessed_wrong_role_is_refused(line, signer):
    case = S.level2("plane-witnessed")
    refused_only(judge(case, S.assemble(case, signers={line: (signer,)})), "SIGNATURE_INVALID")


def test_plane_witnessed_without_the_witness_key_is_not_checked():
    """verifier.md, the command line (VF-15): both witness flags left out leave the witness
    line unchecked, never a refusal."""
    anchors = TrustAnchors(plane_key=S.public(S.PLANE))
    verdict = judge(S.level2("plane-witnessed"), anchors=anchors)
    assert verdict.outcome == INCOMPLETE and "SIGNATURE_INVALID" not in verdict.codes


def test_without_trust_anchors_nothing_verifies():
    verdict = judge(S.level1(), anchors=None)
    refused_only(verdict, "SIGNATURE_INVALID")


def test_another_plane_key_verifies_nothing():
    anchors = TrustAnchors(plane_key=S.public(S.STRANGER), witness_key=S.public(S.WITNESS))
    refused_only(judge(S.level1(), anchors=anchors, revocations=None), "SIGNATURE_INVALID")


def _flip_clean_copy(payload: bytes) -> bytes:
    """``payload`` with ``cleanCopy`` true written false: still valid under the schema."""
    assert payload.count(b'"cleanCopy": true') == 1
    return payload.replace(b'"cleanCopy": true', b'"cleanCopy": false')


@pytest.mark.requirement("RF-1", "R2")
def test_a_changed_byte_in_a_signed_payload_is_refused():
    case = S.level1()
    data = S.assemble(case)
    lines = data.split(b"\n")
    env = json.loads(lines[1])
    # A change that keeps the statement valid under its schema, so the signature stage
    # (5) is the first that refuses (AR-12).
    payload = _flip_clean_copy(base64.b64decode(env["payload"]))
    env["payload"] = base64.b64encode(payload).decode()
    lines[1] = json.dumps(env, separators=(",", ":")).encode()
    verdict = judge(case, b"\n".join(lines))
    assert verdict.outcome == REFUSED and "SIGNATURE_INVALID" in verdict.codes


# -- the certificate routes -----------------------------------------------------------------

def _bundle_case(route="public-good"):
    case = S.level2(route)
    data = S.assemble(case)
    return case, data, parse(data)


def _replace_completion(data, bundle):
    parsed = parse(data)
    out = [json.dumps(bundle, separators=(",", ":")).encode() if line.kind == "completion"
           else line.raw for line in parsed.lines]
    return b"".join(line + b"\n" for line in out)


def test_public_good_a_changed_payload_is_refused_by_the_library():
    case, data, parsed = _bundle_case()
    bundle = copy.deepcopy(parsed.line("completion").bundle)
    payload = _flip_clean_copy(base64.b64decode(bundle["dsseEnvelope"]["payload"]))
    bundle["dsseEnvelope"]["payload"] = base64.b64encode(payload).decode()
    verdict = judge(case, _replace_completion(data, bundle))
    assert verdict.outcome == REFUSED and "SIGNATURE_INVALID" in verdict.codes


def test_public_good_a_certificate_from_another_authority_is_refused():
    case = S.level2("public-good")
    other = S.MockInstance("github")
    certificate = case["certificate"]
    claims = dict(certificate["claims"], issuer=certificate["issuer"])
    payload = S.render(case["completion"])
    # The leaf is in its profile (an SCT whose log id is the pinned log's), so the stage 2
    # check passes it and the refusal is the library's: the chain is another authority's.
    pinned_log = S.MockInstance("public-good").ct_key
    bundle = other.sign(payload, identity=certificate["identity"], claims=claims,
                        signed_at=S.parse_time(case["completion"]["predicate"]["issuedOn"]),
                        serial=4242,
                        leaf={"scts": lambda make: [make(ct_key=pinned_log)]})
    bundle["verificationMaterial"].pop("timestampVerificationData")
    good = S.assemble(case)
    bundle["verificationMaterial"]["tlogEntries"] = \
        parse(good).line("completion").bundle["verificationMaterial"]["tlogEntries"]
    verdict = judge(case, _replace_completion(good, bundle))
    assert verdict.outcome == REFUSED and "SIGNATURE_INVALID" in verdict.codes


@pytest.mark.requirement("AR-9")
def test_public_good_without_a_trust_root_is_incomplete():
    # The test-only pinned log is trusted only with the switch (VF-9, VF-11); without a
    # trusted root the leaf is read and nothing is verified.
    anchors = TrustAnchors(plane_key=S.public(S.PLANE), witness_key=S.public(S.WITNESS),
                           sigstore_test_instance=True)
    verdict = judge(S.level2("public-good"), anchors=anchors, partial=True)
    assert verdict.outcome == INCOMPLETE
    assert next(r for r in verdict.results if r.rule == "R2").needs == rules.NEEDS_TRUST_ROOT


def test_public_good_without_the_sigstore_library_is_incomplete(monkeypatch):
    import builtins
    # Import the real modules first: a refused import must not leave a
    # half-initialised module behind for other tests in the same worker.
    for name in ("sigstore.models", "sigstore.verify", "sigstore.verify.policy",
                 "sigstore_models.trustroot"):
        pytest.importorskip(name)
    real_import = builtins.__import__

    def no_sigstore(name, *args, **kwargs):
        if name.startswith("sigstore"):
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_sigstore)
    verdict = judge(S.level2("public-good"), partial=True)
    assert verdict.outcome == INCOMPLETE
    r2 = next(r for r in verdict.results if r.rule == "R2")
    assert r2.needs == rules.NEEDS_SIGSTORE_LIBRARY
    # Installed but not importable: the version found and the one needed are named.
    assert "cannot be used" in r2.detail and ">=4.6,<5" in r2.detail
    monkeypatch.setattr(certificates, "_installed_sigstore", lambda: None)
    verdict = judge(S.level2("public-good"), partial=True)
    r2 = next(r for r in verdict.results if r.rule == "R2")
    assert verdict.outcome == INCOMPLETE and "ztip[sigstore]" in r2.detail


def test_a_certificate_route_completion_must_travel_as_a_bundle():
    case = S.level2("public-good")
    verdict = judge(case, S.assemble(case, signers={"completion": (S.WITNESS,)}))
    assert verdict.outcome == REFUSED and "SIGNATURE_INVALID" in verdict.codes


def test_the_certificate_claims_are_read_from_the_bundle_and_judged():
    case = S.level2("public-good")
    case["certificate"]["claims"]["runnerEnvironment"] = "self-hosted"
    verdict = judge(case)
    refused_only(verdict, "RUNNER_NOT_HOSTED")


def test_a_github_route_bundle_is_still_judged_on_its_claims():
    case = S.level2("github")
    case["certificate"]["claims"]["buildTrigger"] = "pull_request_target"
    verdict = judge(case)
    assert verdict.outcome == REFUSED and verdict.codes == ("TRIGGER_NOT_ALLOWED",)


# -- R3: revocation ---------------------------------------------------------------------------

@pytest.mark.requirement("AR-8")
def test_without_a_revocation_list_the_verdict_is_partial_never_accepted():
    for name in ("level-1", "plane-witnessed", "public-good"):
        verdict = judge(S.passing(name, "sha1"), revocations=None)
        assert verdict.outcome == PARTIAL, (name, problems(verdict))
        assert verdict.not_checked == ("R3",)
        r3 = next(r for r in verdict.results if r.rule == "R3")
        assert r3.detail.startswith("revocation not checked")


@pytest.mark.requirement("AR-8")
def test_partial_for_revocation_alone_and_incomplete_when_more_is_missing():
    assert judge(S.level1(), revocations=None, tree=None).outcome == INCOMPLETE
    assert judge(S.level1(), revocations=None, tree=None, partial=True).outcome == PARTIAL


@pytest.mark.parametrize("when,refused", [
    ("2026-12-03T15:04:43Z", True),    # exactly at timeVerified
    ("2026-12-01T00:00:00Z", True),    # before
    ("2026-12-03T15:04:44Z", False),   # a second after: the receipt was accepted before
])
def test_a_revoked_gate_key(when, refused):
    revocations = S.revocation_list(revoked=((S.GATE, when, "compromised"),))
    verdict = judge(S.level1(), revocations=revocations)
    if refused:
        refused_only(verdict, "KEY_REVOKED")
    else:
        assert verdict.outcome == ACCEPTED, problems(verdict)


def test_a_revoked_witness_key():
    revocations = S.revocation_list(revoked=((S.WITNESS, "2026-12-01T00:00:00Z", "retired"),))
    refused_only(judge(S.level2("plane-witnessed"), revocations=revocations), "KEY_REVOKED")


def test_another_key_revoked_does_not_matter():
    revocations = S.revocation_list(revoked=((S.STRANGER, "2026-12-01T00:00:00Z", "retired"),))
    assert judge(S.level1(), revocations=revocations).outcome == ACCEPTED


def test_a_list_issued_before_the_acceptance_leaves_revocation_unchecked():
    verdict = judge(S.level1(), revocations=S.revocation_list(issued_on="2026-12-03T15:00:00Z"))
    assert verdict.outcome == PARTIAL
    assert "before the plane accepted" in next(r for r in verdict.results
                                                if r.rule == "R3").detail


@pytest.mark.parametrize("label,data", [
    ("signed by a stranger", S.revocation_list(signer=S.STRANGER)),
    ("signed by the gate", S.revocation_list(signer=S.GATE)),
    ("another plane", S.revocation_list(plane_id="urn:uuid:00000000-0000-4000-8000-000000000000")),
    ("about another key", S.revocation_list(subject_key=S.WITNESS)),
    ("not one line", S.revocation_list() * 2),
    ("no LF", S.revocation_list()[:-1]),
    ("garbage", b"{]\n"),
    ("a key listed twice", S.revocation_list(revoked=((S.STRANGER, "2026-12-01T00:00:00Z",
                                                       "retired"),) * 2)),
    ("revoked after its issue", S.revocation_list(revoked=((S.STRANGER, "2026-12-05T00:00:00Z",
                                                            "retired"),))),
])
def test_an_unusable_revocation_list_is_refused(label, data):
    verdict = judge(S.level1(), revocations=data)
    refused_only(verdict, "KEY_REVOKED")
    assert "cannot be used" in next(r for r in verdict.results if r.rule == "R3").detail, label


def test_an_expired_enrollment_is_still_key_expired():
    case = S.level1()
    case["enrollment"]["predicate"]["validUntil"] = "2026-12-01T00:00:00Z"
    refused_only(judge(case), "KEY_EXPIRED")


# -- the anchors are never taken from the receipt ------------------------------------------------

def test_the_package_holds_no_ed25519_implementation_of_its_own():
    sources = "\n".join(p.read_text("utf-8") for p in (REPO_ROOT / "ztip").rglob("*.py"))
    for marker in ("2**255 - 19", "2 ** 255 - 19", "def _point_add", "def point_add",
                   "def recover_x", "edwards"):
        assert marker not in sources, marker
    assert "import v2_test_signing" not in sources and "build-v2-examples" not in sources


def test_the_package_imports_only_the_standard_library_and_cryptography():
    import ast
    allowed_third_party = {"cryptography"}
    lazy_only = {"sigstore", "sigstore_models"}
    stdlib = set(sys.stdlib_module_names)
    for path in (REPO_ROOT / "ztip").rglob("*.py"):
        tree = ast.parse(path.read_text("utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                if isinstance(node, ast.ImportFrom) and node.level:
                    continue
                names = [a.name for a in node.names] if isinstance(node, ast.Import) \
                    else [node.module]
                for name in names:
                    top = name.split(".")[0]
                    if top in stdlib or top in allowed_third_party or top == "ztip":
                        continue
                    assert top in lazy_only and path.name == "certificates.py", (path, name)
                    assert node.col_offset > 0, "the Sigstore library is imported lazily only"


def test_the_worked_revocation_list_reads_and_revokes_its_key():
    data = (S.EXAMPLES / "revocations-example.intoto.jsonl").read_bytes()
    listed, why = revocations.read(data, plane_key=S.public(S.PLANE), plane_id=S.PLANE_ID)
    assert why == "" and set(listed.revoked) == {S.key_id(S.STRANGER)}
    assert judge(S.level1(), revocations=data).outcome == ACCEPTED


def test_a_revocation_list_at_its_cap_is_read_quickly_and_one_more_is_refused():
    import time
    from ztip.v2.limits import MAX_REVOKED_KEYS, MAX_REVOCATION_BYTES
    ids = ["SHA256:%064x" % i for i in range(MAX_REVOKED_KEYS + 1)]
    entries = tuple((i, "2026-11-01T00:00:00Z", "retired") for i in ids)
    at_cap = S.revocation_list(revoked=entries[:MAX_REVOKED_KEYS])
    assert len(at_cap) <= MAX_REVOCATION_BYTES
    started = time.monotonic()
    listed, why = revocations.read(at_cap, plane_key=S.public(S.PLANE), plane_id=S.PLANE_ID)
    assert why == "" and len(listed.revoked) == MAX_REVOKED_KEYS
    assert time.monotonic() - started < 5
    over = S.revocation_list(revoked=entries)
    listed, why = revocations.read(over, plane_key=S.public(S.PLANE), plane_id=S.PLANE_ID)
    assert listed is None and "schema" in why
    assert revocations.read(b"x" * (MAX_REVOCATION_BYTES + 1), plane_key=S.public(S.PLANE),
                            plane_id=S.PLANE_ID)[0] is None


# -- fail closed where the vectors found a gap -------------------------------------------------

def test_an_older_contract_named_while_the_current_text_is_missing_is_unverifiable():
    from ztip.v2.model import ContractHistory, ContractVersion
    named = ContractVersion.from_bytes(S.contract_bytes("level-1"))
    current = ContractVersion.from_bytes(S.contract_bytes("level-1", nonceLifetimeMinutes=90))
    completion = S.level1()["completion"]
    offline = ContractHistory((named,), current_digest=current.digest)
    for rule in (rules.r11_contract_not_tightened, rules.r12_contract_verifiable):
        result = rule(completion, contracts=offline)
        assert result.status == rules.REFUSED and result.codes == ("CONTRACT_UNVERIFIABLE",)
    same = ContractHistory((named,), current_digest=named.digest)
    assert rules.r11_contract_not_tightened(completion, contracts=same).ok
    unknown = ContractHistory((named,))
    assert rules.r12_contract_verifiable(completion, contracts=unknown).status == \
        rules.NOT_CHECKED


def test_a_missing_acceptance_is_reported_once():
    case = S.level1()
    data = b"".join(line + b"\n" for line in S.assemble(case).split(b"\n")[:2])
    verdict = judge(case, data)
    refused_only(verdict, "ACCEPTANCE_MISSING")


def test_the_library_must_have_verified_the_payload_the_rules_read():
    case = S.level2("public-good")
    line = parse(S.assemble(case)).line("completion")
    root = S.trusted_root("public-good")
    payload = base64.b64decode(line.bundle["dsseEnvelope"]["payload"])
    from ztip.v2 import certificates
    good = certificates.verify_bundle(line.bundle, route="public-good", trusted_root=root,
                                      test_instance=True,
                                      payload_type="application/vnd.in-toto+json",
                                      payload=payload)
    assert good.status == "verified", good
    for payload_type, other in (("application/vnd.in-toto+json", payload + b" "),
                                ("application/json", payload)):
        check = certificates.verify_bundle(line.bundle, route="public-good", trusted_root=root,
                                           test_instance=True,
                                           payload_type=payload_type, payload=other)
        # A payload other than the bundle's is refused by the verifier's own check that
        # the log entry is about this envelope (VF-4); a payload type other than the
        # bundle's, by the library's verified payload type.
        assert check.status == "refused" and ("not the one the rules read" in check.detail
                                              or "(VF-4)" in check.detail), check
