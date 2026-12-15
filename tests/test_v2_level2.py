"""Level 2: completions issued by the build server.

A level-2 completion is signed by a platform identity: a short-lived
certificate (GitHub's own signing instance, or the public-good instance when the
contract says so in words), or the plane's level-2 witness key after the plane
checked the build's sign-in token itself (plane-witnessed). Each repository's
contract names the signing workflows it allows, the repository's numeric ids,
the triggers, hosted runners only, and the signing route; every receipt names
its route.

The certificate rules (R26 to R31) are pure rules over an explicit
``CertificateIdentity`` input. Verifying the certificate chain, its log entry or
timestamp, and the witness key's signature is the signature verifier's job (rule
R2, a declared stub until then). A level-2 receipt is never ACCEPTED without
every certificate rule holding.
"""

import base64
import copy
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from _v2_receipts import PLANE, OTHER_PLANE, ZTIP  # noqa: E402
from ztip.v2 import certificates, codes, rules, schema  # noqa: E402
from ztip.v2.model import (  # noqa: E402
    CertificateIdentity, ContractHistory, ContractTerms, ContractVersion, JudgedRepository,
    NonceRecord,
)
from ztip.v2.receipt import parse  # noqa: E402
from ztip.v2.statements import (  # noqa: E402
    BINDING_WITNESSED, DEFAULT_SIGNING_ROUTES, GITHUB_TOKEN_ISSUER, LEVEL2_TRIGGERS,
    RUN_EXTENSION, SIGNING_ROUTES, WITNESS_PREDICATE,
)
from ztip.v2.verdict import ACCEPTED, REFUSED, Inputs, evaluate  # noqa: E402


@pytest.fixture(autouse=True)
def placeholder_leaf_read(monkeypatch):
    """The examples carry a test-only placeholder where the certificate goes
    (receipt-file.md), and a verifier refuses it at stage 2 (VF-10). These tests judge what
    the level 2 rules make of the certificate claims given beside it, so the stage 2 leaf
    check is left out here; test_v2_bundle_profile holds the placeholder refused."""
    monkeypatch.setattr(certificates, "stage_two_check", lambda bundle, **_: None)

EXAMPLES = REPO_ROOT / "examples" / "v2"
DOCS = REPO_ROOT / "docs" / "v2"
ROUTES = ("github", "public-good", "plane-witnessed")
REPO = JudgedRepository("example-org/example-repo", "https://github.com/example-org/example-repo",
                        "100001")
SIGNER = "https://github.com/example-org/build-workflows/.github/workflows/level2.yml@refs/tags/v1"
NOW = datetime(2026, 12, 3, 19, 0, 0, tzinfo=timezone.utc)
CERTIFICATE_RULES = ("R26", "R27", "R28", "R29", "R30", "R31")


def load(name):
    return copy.deepcopy(json.loads((EXAMPLES / name).read_text("utf-8")))


def contract_bytes(route):
    name = ("contract-terms-level-2-public-good.json" if route == "public-good"
            else "contract-terms-level-2.json")
    return (EXAMPLES / "contracts" / name).read_bytes()


def history(route):
    return ContractHistory((ContractVersion.from_bytes(contract_bytes(route), number=1),))


def receipt_bytes(case):
    return (EXAMPLES / f"receipt-level-2-{case}.intoto.jsonl").read_bytes()


def certificate(case):
    if case == "plane-witnessed":
        return None
    return CertificateIdentity.from_document(load(f"certificates/certificate-level-2-{case}.json"))


def statements(case):
    data = parse(receipt_bytes(case))
    return (data.statement("completion"), data.statement("acceptance"),
            data.statement("witness"), data)


def commit_of(case):
    return statements(case)[0]["predicate"]["source"]["commit"]


def tree_of(case):
    return statements(case)[0]["subject"][0]["digest"]["gitTree"]


def inputs(case, **kwargs):
    route = "github" if case == "refusal" else case
    kwargs.setdefault("repository", REPO)
    kwargs.setdefault("plane_id", PLANE)
    kwargs.setdefault("contracts", history(route))
    kwargs.setdefault("tree", tree_of(case))
    kwargs.setdefault("commit", commit_of(case))
    kwargs.setdefault("certificate", certificate(case))
    kwargs.setdefault("now", NOW)
    return Inputs(receipt=receipt_bytes(case), **kwargs)


@pytest.fixture()
def signatures_verified(monkeypatch):
    def holds(rule):
        return lambda **_: rules.RuleResult(rule, rules.OK)
    monkeypatch.setattr(rules, "r2_signatures", holds("R2"))
    monkeypatch.setattr(rules, "r3_key_status", holds("R3"))
    monkeypatch.setattr(rules, "r22_acceptance_signature", holds("R22.signature"))


def refused_with(result, code):
    assert result.status == rules.REFUSED, result
    assert code in result.codes, result
    return result


def ok(result):
    assert result.status == rules.OK, result
    return result


# -- names and vocabulary -------------------------------------------------------------

def test_the_level_2_names():
    assert SIGNING_ROUTES == ("github", "plane-witnessed", "public-good")
    assert DEFAULT_SIGNING_ROUTES == frozenset(SIGNING_ROUTES)
    assert LEVEL2_TRIGGERS == ("pull_request", "merge_group", "push", "workflow_dispatch")
    assert GITHUB_TOKEN_ISSUER == "https://token.actions.githubusercontent.com"
    assert BINDING_WITNESSED == "plane-witnessed"
    assert WITNESS_PREDICATE == "https://zerotrustintelligence.io/ztip/witness/v1"
    assert RUN_EXTENSION == "https://zerotrustintelligence.io/ztip/run"


def test_the_level_2_reason_codes_exist():
    new = {"SIGNER_NOT_ALLOWED", "RUNNER_NOT_HOSTED", "TRIGGER_NOT_ALLOWED", "RUN_MISMATCH",
           "SIGNING_ROUTE_NOT_ALLOWED", "ROUTE_NOT_ALLOWED", "WITNESS_MISMATCH"}
    assert new <= codes.ACCEPTANCE_REASON_CODES


def test_the_certificate_rules_are_in_the_rule_table():
    ids = [rule.id for rule in rules.RULES]
    assert ids[ids.index("R26"):ids.index("R31") + 1] == list(CERTIFICATE_RULES)
    assert set(CERTIFICATE_RULES) <= rules.RULE_IDS


# -- contract terms for level 2 ---------------------------------------------------------

def test_the_level_2_contract_examples_are_valid_and_read():
    for route in ("github", "public-good"):
        version = ContractVersion.from_bytes(contract_bytes(route))
        assert version.problems == () and version.terms is not None
        level2 = version.terms.level2
        assert version.terms.repository_id == "100001"
        assert version.terms.repository_owner_id == "200002"
        assert dict(level2.signers) == {SIGNER: frozenset(level2.signers[0][1])}
        assert level2.runner_environment == "github-hosted"
    assert ContractVersion.from_bytes(contract_bytes("github")).terms.level2.signing_routes \
        == frozenset({"github", "plane-witnessed"})
    assert ContractVersion.from_bytes(contract_bytes("public-good")).terms.level2.signing_routes \
        == frozenset({"public-good"})


def test_level_2_contract_defaults():
    doc = json.loads(contract_bytes("github"))
    del doc["level2"]["triggers"]
    terms = ContractTerms.from_document(doc)
    assert terms.level2.triggers == frozenset(LEVEL2_TRIGGERS)
    assert terms.level2.allowed_routes == frozenset({"github", "plane-witnessed"})
    del doc["level2"]["allowedSigningRoutes"]
    terms = ContractTerms.from_document(doc)
    assert terms.level2.signing_routes is None
    assert terms.level2.allowed_routes == DEFAULT_SIGNING_ROUTES == frozenset(SIGNING_ROUTES)
    doc["level2"]["allowedSigningRoutes"] = ["public-good"]
    assert ContractTerms.from_document(doc).level2.allowed_routes == frozenset({"public-good"})


@pytest.mark.parametrize("label,path,value", [
    ("a trigger that runs base-branch context", ["level2", "triggers"], ["pull_request_target"]),
    ("workflow_run", ["level2", "triggers"], ["workflow_run"]),
    ("a self-hosted runner", ["level2", "runnerEnvironment"], "self-hosted"),
    ("an unknown route", ["level2", "allowedSigningRoutes"], ["buyer-run"]),
    ("no route", ["level2", "allowedSigningRoutes"], []),
    ("a route listed twice", ["level2", "allowedSigningRoutes"], ["github", "github"]),
    ("a route list that is not a list", ["level2", "allowedSigningRoutes"], "github"),
    ("no signers", ["level2", "signers"], []),
    ("a signer without digests", ["level2", "signers", 0, "digests"], []),
    ("a signer digest that is not a commit id", ["level2", "signers", 0, "digests"], ["v1"]),
    ("a signer that is not https", ["level2", "signers", 0, "uri"], "http://github.com/x"),
    ("an owner id that is not digits", ["repository", "ownerId"], "example-org"),
    ("a repeated trigger", ["level2", "triggers"], ["push", "push"]),
    # R12: a member the contract schema does not list is refused, never read as absent.
    ("an unknown member in the level 2 block", ["level2", "extra"], 1),
    ("an unknown member in a signer", ["level2", "signers", 0, "extra"], 1),
])
def test_the_contract_schema_refuses(label, path, value):
    doc = json.loads(contract_bytes("github"))
    node = doc
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    assert schema.validate("contract", doc), label


@pytest.mark.parametrize("label,change,tightened", [
    ("a signer digest removed", lambda d: d["level2"]["signers"][0]["digests"].pop(), True),
    ("a signer digest added", lambda d: d["level2"]["signers"][0]["digests"].append("e" * 40),
     False),
    ("a signer removed", lambda d: d["level2"]["signers"].clear() or d["level2"]["signers"]
     .append({"uri": SIGNER + "x", "digests": ["e" * 40]}), True),
    ("a trigger removed", lambda d: d["level2"]["triggers"].pop(), True),
    ("a trigger added", lambda d: d["level2"]["triggers"].append("push"), False),
    ("a route removed", lambda d: d["level2"].update(allowedSigningRoutes=["github"]), True),
    ("a route added", lambda d: d["level2"].update(
        allowedSigningRoutes=["github", "plane-witnessed", "public-good"]), False),
    ("the routes changed to public-good", lambda d: d["level2"].update(
        allowedSigningRoutes=["public-good"]), True),
    ("the route list removed (all three)",
     lambda d: d["level2"].pop("allowedSigningRoutes"), False),
    ("the level 2 block removed", lambda d: d.pop("level2"), True),
    ("the owner id changed", lambda d: d["repository"].update(ownerId="999"), True),
])
def test_tightening_sees_the_level_2_terms(label, change, tightened):
    older = ContractTerms.from_document(json.loads(contract_bytes("github")))
    doc = json.loads(contract_bytes("github"))
    change(doc)
    current = ContractTerms.from_document(doc)
    assert bool(current.tightenings(older)) is tightened, label


def test_introducing_level_2_terms_is_not_a_tightening():
    doc = json.loads(contract_bytes("github"))
    older_doc = copy.deepcopy(doc)
    del older_doc["level2"]
    older = ContractTerms.from_document(older_doc)
    assert ContractTerms.from_document(doc).tightenings(older) == []


# -- the completion's level 2 fields and the witness statement --------------------------

def test_every_level_2_statement_example_is_valid():
    for case in ROUTES + ("refusal",):
        completion, acceptance, witness, data = statements(case)
        assert schema.validate("completion", completion) == [], case
        assert schema.validate("acceptance", acceptance) == [], case
        if case == "plane-witnessed":
            assert schema.validate("witness", witness) == []
        else:
            assert witness is None


@pytest.mark.parametrize("label,change", [
    ("no source", lambda p: p.pop("source")),
    ("no signing route", lambda p: p["issuer"].pop("signingRoute")),
    ("a run attempt of 0", lambda p: p["source"]["run"].update(attempt=0)),
    ("a run attempt written as text", lambda p: p["source"]["run"].update(attempt="1")),
    ("a run id that is not digits", lambda p: p["source"]["run"].update(id="300003a")),
    ("a ref outside refs/", lambda p: p["source"].update(ref="main")),
    ("a ref with a shell character", lambda p: p["source"].update(ref="refs/heads/$(id)")),
    ("a commit that is not hex", lambda p: p["source"].update(commit="HEAD")),
    ("an unknown route", lambda p: p["issuer"].update(signingRoute="buyer-run")),
])
def test_the_completion_schema_refuses_bad_level_2_fields(label, change):
    completion = statements("github")[0]
    change(completion["predicate"])
    assert schema.validate("completion", completion), label


def test_level_1_completions_need_no_level_2_fields():
    completion = json.loads((EXAMPLES / "completion-level-1-pass.json").read_text())
    assert "source" not in completion["predicate"]
    assert schema.validate("completion", completion) == []


def test_every_receipt_names_its_route():
    for case in ROUTES:
        completion = statements(case)[0]
        assert completion["predicate"]["issuer"]["signingRoute"] == case
    assert statements("plane-witnessed")[0]["predicate"]["repository"]["binding"]["type"] == \
        "plane-witnessed"
    for case in ("github", "public-good"):
        assert statements(case)[0]["predicate"]["repository"]["binding"]["type"] == \
            "oidc-certificate"


@pytest.mark.parametrize("label,change", [
    ("an audience that is not a digest", lambda w: w["predicate"]["token"].update(
        audience="urn:uuid:6f1c2a9e-3b7d-4e55-9a01-2c8d5e7f9b14")),
    ("no claims", lambda w: w["predicate"].pop("claims")),
    ("a token digest that is not sha256", lambda w: w["predicate"]["token"]["digest"].update(
        sha256="x")),
    ("two subjects", lambda w: w["subject"].append(w["subject"][0])),
])
def test_the_witness_schema_refuses(label, change):
    witness = statements("plane-witnessed")[2]
    change(witness)
    assert schema.validate("witness", witness), label


# -- the receipt file at level 2 ---------------------------------------------------------

def test_a_certificate_route_line_is_a_sigstore_bundle_holding_the_envelope():
    data = receipt_bytes("github")
    receipt = parse(data)
    line = receipt.line("completion")
    outer = json.loads(line.raw)
    assert outer["mediaType"] == "application/vnd.dev.sigstore.bundle.v0.3+json"
    assert line.envelope == outer["dsseEnvelope"]
    assert line.bundle == outer
    assert line.digest == hashlib.sha256(line.raw).hexdigest()
    assert receipt.framing_problems == () and receipt.kind_problems == ()


def test_a_plane_witnessed_receipt_has_a_witness_line():
    receipt = parse(receipt_bytes("plane-witnessed"))
    assert sorted(line.kind for line in receipt.lines) == ["acceptance", "completion", "witness"]
    assert receipt.line("completion").bundle is None


def test_two_witness_lines_are_refused():
    data = receipt_bytes("plane-witnessed")
    witness_line = parse(data).line("witness").raw
    assert "2 witness lines: at most one is allowed" in parse(data + witness_line + b"\n") \
        .kind_problems


@pytest.mark.parametrize("media_type", ["application/vnd.dev.sigstore.bundle+json;version=0.2",
                                        "application/vnd.example+json"])
def test_a_bundle_of_another_media_type_holding_a_completion_is_refused_unread(media_type):
    # Only the exact v0.3 bundle is read (RF-10): a second completion in a bundle of
    # another media type is refused, never ignored, and nothing in it is read.
    data = receipt_bytes("github")
    outer = json.loads(parse(data).line("completion").raw)
    outer["mediaType"] = media_type
    extra = json.dumps(outer, separators=(",", ":")).encode()
    receipt = parse(data + extra + b"\n")
    assert receipt.lines[-1].envelope_problems and receipt.lines[-1].kinds == ()
    assert receipt.kind_problems == ()


# -- the certificate rules, one by one ----------------------------------------------------

def _github():
    completion, acceptance, _, data = statements("github")
    return completion, acceptance, data


def r26(completion, cert, route="github"):
    return rules.r26_signer(completion, certificate=cert, contracts=history(route))


def test_r26_an_allowed_signer_holds():
    completion, _, _ = _github()
    ok(r26(completion, certificate("github")))


@pytest.mark.parametrize("label,change", [
    ("another issuer", dict(issuer="https://token.example.test")),
    ("another signing workflow", dict(signer=SIGNER.replace("level2.yml", "mine.yml"),
                                      build_signer_uri=SIGNER.replace("level2.yml", "mine.yml"))),
    ("a workflow commit the operator did not approve", dict(signer_digest="e" * 40)),
    ("a SAN that is not the build signer", dict(signer=SIGNER + "x")),
    ("the same workflow at another ref", dict(signer=SIGNER.replace("v1", "v2"),
                                              build_signer_uri=SIGNER.replace("v1", "v2"))),
])
def test_r26_a_signer_the_contract_does_not_allow_is_refused(label, change):
    completion, _, _ = _github()
    refused_with(r26(completion, certificate("github")._replace(**change)), "SIGNER_NOT_ALLOWED")


def test_r26_the_issuer_id_must_be_the_certificates_identity():
    completion, _, _ = _github()
    completion["predicate"]["issuer"]["id"] = SIGNER.replace("v1", "v9")
    refused_with(r26(completion, certificate("github")), "SIGNER_NOT_ALLOWED")


def test_r26_a_contract_without_level_2_terms_allows_no_signer():
    completion, _, _ = _github()
    doc = json.loads(contract_bytes("github"))
    del doc["level2"]
    version = ContractVersion.from_bytes(json.dumps(doc).encode())
    completion["predicate"]["contract"]["digest"]["sha256"] = version.digest
    refused_with(rules.r26_signer(completion, certificate=certificate("github"),
                                  contracts=ContractHistory((version,))), "SIGNER_NOT_ALLOWED")


def test_r27_a_hosted_runner_holds_and_a_self_hosted_one_is_refused():
    completion, _, _ = _github()
    ok(rules.r27_runner(completion, certificate=certificate("github"), contracts=history("github")))
    for value in ("self-hosted", None, ""):
        refused_with(rules.r27_runner(completion,
                                      certificate=certificate("github")._replace(
                                          runner_environment=value),
                                      contracts=history("github")), "RUNNER_NOT_HOSTED")


def test_r28_an_allowed_trigger_holds():
    completion, _, _ = _github()
    ok(rules.r28_trigger(completion, certificate=certificate("github"), contracts=history("github")))


@pytest.mark.parametrize("trigger", ["push", "pull_request_target", "workflow_run", "schedule",
                                     None])
def test_r28_a_trigger_the_contract_does_not_allow_is_refused(trigger):
    completion, _, _ = _github()
    refused_with(rules.r28_trigger(completion, certificate=certificate("github")._replace(
        trigger=trigger), contracts=history("github")), "TRIGGER_NOT_ALLOWED")


def test_r28_without_a_trigger_list_the_four_defaults_hold():
    completion, _, _ = _github()
    doc = json.loads(contract_bytes("github"))
    del doc["level2"]["triggers"]
    version = ContractVersion.from_bytes(json.dumps(doc).encode())
    completion["predicate"]["contract"]["digest"]["sha256"] = version.digest
    for trigger in LEVEL2_TRIGGERS:
        ok(rules.r28_trigger(completion, certificate=certificate("github")._replace(
            trigger=trigger), contracts=ContractHistory((version,))))


def r29(case="github", **kwargs):
    completion, acceptance, _, _ = statements(case)
    kwargs.setdefault("certificate", certificate(case))
    kwargs.setdefault("acceptance", acceptance)
    kwargs.setdefault("commit", commit_of(case))
    return rules.r29_run(completion, **kwargs)


def test_r29_the_run_and_source_agree():
    ok(r29())


@pytest.mark.parametrize("label,change,code", [
    ("a re-run of some jobs", dict(run_invocation_uri=(
        "https://github.com/example-org/example-repo/actions/runs/300003/attempts/2")),
     "RUN_MISMATCH"),
    ("another run", dict(run_invocation_uri=(
        "https://github.com/example-org/example-repo/actions/runs/999/attempts/1")),
     "RUN_MISMATCH"),
    ("a run in another repository", dict(run_invocation_uri=(
        "https://github.com/example-org/other-repo/actions/runs/300003/attempts/1")),
     "RUN_MISMATCH"),
    ("a run address that is not a run", dict(run_invocation_uri="https://github.com/x"),
     "RUN_MISMATCH"),
    ("another ref", dict(source_ref="refs/heads/main"), "RUN_MISMATCH"),
    ("another commit", dict(source_digest="a" * 40), "SUBJECT_MISMATCH"),
])
def test_r29_a_run_or_source_that_does_not_agree_is_refused(label, change, code):
    refused_with(r29(certificate=certificate("github")._replace(**change)), code)


def test_r29_the_verifiers_commit_must_be_the_certificates():
    refused_with(r29(commit="b" * 40), "SUBJECT_MISMATCH")
    # Offline the acceptance records the certificate's commit, so the auditor's own
    # commit is not needed; with neither, the commit is not checked.
    ok(r29(commit=None))
    assert r29(commit=None, acceptance=None).status == rules.NOT_CHECKED


def test_r29_the_run_must_be_the_one_the_nonce_was_bound_to():
    completion, acceptance, _, _ = statements("github")
    acceptance["predicate"][RUN_EXTENSION]["attempt"] = 2
    refused_with(r29(acceptance=acceptance), "RUN_MISMATCH")
    del acceptance["predicate"][RUN_EXTENSION]
    refused_with(r29(acceptance=acceptance), "RUN_MISMATCH")


def test_r29_online_the_nonce_record_binds_the_run():
    completion = statements("github")[0]
    p = completion["predicate"]
    record = NonceRecord(p["nonce"], PLANE, REPO.name, tree_of("github"),
                         datetime(2026, 12, 3, 17, 0, tzinfo=timezone.utc),
                         __import__("datetime").timedelta(minutes=60), None,
                         run_id=p["source"]["run"]["id"], run_attempt=1)
    ok(r29(nonce_record=record, acceptance=None))
    refused_with(r29(nonce_record=record._replace(run_attempt=2), acceptance=None),
                 "RUN_MISMATCH")


def test_r30_the_route_policy():
    """The licensee chooses: a contract without allowedSigningRoutes accepts all three
    routes, and a list accepts exactly the routes it names."""
    allowed = {
        None: set(SIGNING_ROUTES),
        ("github",): {"github"},
        ("plane-witnessed",): {"plane-witnessed"},
        ("public-good",): {"public-good"},
        ("github", "public-good"): {"github", "public-good"},
        ("github", "plane-witnessed", "public-good"): set(SIGNING_ROUTES),
    }
    for contract_route, expected in allowed.items():
        doc = json.loads(contract_bytes("github"))
        doc["level2"].pop("allowedSigningRoutes", None)
        if contract_route:
            doc["level2"]["allowedSigningRoutes"] = list(contract_route)
        version = ContractVersion.from_bytes(json.dumps(doc).encode())
        for route in SIGNING_ROUTES:
            case = route
            completion, _, witness, _ = statements(case)
            completion["predicate"]["contract"]["digest"]["sha256"] = version.digest
            cert = certificate(case) or CertificateIdentity.from_witness(witness)
            result = rules.r30_signing_route(completion, certificate=cert,
                                             contracts=ContractHistory((version,)))
            assert result.ok is (route in expected), (contract_route, route, result)
            if not result.ok:
                assert result.codes == ("ROUTE_NOT_ALLOWED",)


@pytest.mark.parametrize("label,case,change", [
    ("route and binding disagree", "github",
     lambda c, cert: (c["predicate"]["repository"]["binding"].update(type="plane-witnessed"),
                      cert)),
    ("the certificate came from another route's trust root", "github",
     lambda c, cert: (None, cert._replace(route="public-good"))),
    ("the verifier did not say which trust root", "github",
     lambda c, cert: (None, cert._replace(route=None))),
])
def test_r30_a_route_that_does_not_agree_is_refused(label, case, change):
    completion = statements(case)[0]
    cert = certificate(case)
    _, cert2 = change(completion, cert)
    refused_with(rules.r30_signing_route(completion, certificate=cert2 or cert,
                                         contracts=history("github")), "SIGNING_ROUTE_NOT_ALLOWED")


def r31(**kwargs):
    completion, acceptance, witness, data = statements("plane-witnessed")
    kwargs.setdefault("witness", witness)
    kwargs.setdefault("completion_payload_digest", hashlib.sha256(base64.b64decode(
        data.line("completion").envelope["payload"])).hexdigest())
    kwargs.setdefault("plane_id", PLANE)
    kwargs.setdefault("acceptance", acceptance)
    return rules.r31_witness(completion, **kwargs)


def test_r31_the_witness_line_names_this_completion():
    ok(r31())


def test_r31_holds_trivially_on_other_routes():
    completion = statements("github")[0]
    ok(rules.r31_witness(completion, witness=None, completion_payload_digest=None,
                         plane_id=PLANE))


@pytest.mark.parametrize("label,change", [
    ("another completion", lambda w: w["subject"][0]["digest"].update(sha256="0" * 64)),
    ("a token for another statement", lambda w: w["predicate"]["token"].update(
        audience="sha256:" + "0" * 64)),
    ("a token from another issuer", lambda w: w["predicate"]["token"].update(
        issuer="https://token.example.test")),
    ("another plane", lambda w: w["predicate"]["witness"].update(id=OTHER_PLANE)),
    ("witnessed after the plane accepted", lambda w: w["predicate"].update(
        witnessedOn="2026-12-04T00:00:00Z")),
    ("witnessed with an expired token", lambda w: w["predicate"]["token"].update(
        expiresAt="2026-12-03T17:00:00Z")),
])
def test_r31_a_witness_that_does_not_agree_is_refused(label, change):
    witness = statements("plane-witnessed")[2]
    change(witness)
    refused_with(r31(witness=witness), "WITNESS_MISMATCH")


def test_r31_a_plane_witnessed_completion_without_a_witness_is_refused():
    refused_with(r31(witness=None), "WITNESS_MISMATCH")


@pytest.mark.parametrize("rule_id", CERTIFICATE_RULES[:5])
def test_without_certificate_claims_every_certificate_rule_refuses(rule_id):
    completion, acceptance, _, _ = statements("github")
    call = {
        "R26": lambda: rules.r26_signer(completion, certificate=None, contracts=history("github")),
        "R27": lambda: rules.r27_runner(completion, certificate=None, contracts=history("github")),
        "R28": lambda: rules.r28_trigger(completion, certificate=None,
                                         contracts=history("github")),
        "R29": lambda: rules.r29_run(completion, certificate=None, acceptance=acceptance,
                                     commit=commit_of("github")),
        "R30": lambda: rules.r30_signing_route(completion, certificate=None,
                                               contracts=history("github")),
    }[rule_id]
    result = call()
    assert result.status == rules.REFUSED
    assert result.needs == rules.NEEDS_SIGNATURE_VERIFIER


@pytest.mark.parametrize("rule_id", CERTIFICATE_RULES)
def test_below_level_2_the_certificate_rules_hold_and_say_so(rule_id):
    completion = json.loads((EXAMPLES / "completion-level-1-pass.json").read_text())
    fn = {"R26": rules.r26_signer, "R27": rules.r27_runner, "R28": rules.r28_trigger,
          "R29": rules.r29_run, "R30": rules.r30_signing_route, "R31": rules.r31_witness}[rule_id]
    result = fn(completion)
    assert result.ok and "level-2" in result.detail


# -- R7 and R22 at level 2 ---------------------------------------------------------------

def test_r7_level_2_compares_the_owner_id():
    completion, _, data = _github()
    common = dict(repository=REPO, plane_id=PLANE, contracts=history("github"))
    ok(rules.r7_repository_binding(completion, certificate=certificate("github"), **common))
    refused_with(rules.r7_repository_binding(
        completion, certificate=certificate("github")._replace(repository_owner_id="9"),
        **common), "REPOSITORY_MISMATCH")
    doc = json.loads(contract_bytes("github"))
    del doc["repository"]["ownerId"]
    version = ContractVersion.from_bytes(json.dumps(doc).encode())
    refused_with(rules.r7_repository_binding(
        completion, certificate=certificate("github"), repository=REPO, plane_id=PLANE,
        contracts=ContractHistory((version,))), "REPOSITORY_MISMATCH")


def test_r7_a_plane_witnessed_binding_is_level_2_only():
    completion, _, witness, _ = statements("plane-witnessed")
    cert = CertificateIdentity.from_witness(witness)
    ok(rules.r7_repository_binding(completion, certificate=cert, repository=REPO,
                                   plane_id=PLANE, contracts=history("plane-witnessed")))
    completion["predicate"]["assurance"]["level"] = "level-1"
    refused_with(rules.r7_repository_binding(completion, certificate=cert, repository=REPO,
                                             plane_id=PLANE,
                                             contracts=history("plane-witnessed")),
                 "REPOSITORY_MISMATCH")


def test_r22_level_2_the_acceptance_carries_the_run_and_names_the_witness():
    for case in ROUTES:
        completion, acceptance, witness, data = statements(case)
        kwargs = dict(completion_digest=data.digest("completion"), repository=REPO,
                      plane_id=PLANE, witness_digest=data.digest("witness"))
        ok(rules.r22_acceptance(completion, acceptance, **kwargs))
        other = copy.deepcopy(acceptance)
        other["predicate"][RUN_EXTENSION]["id"] = "1"
        refused_with(rules.r22_acceptance(completion, other, **kwargs), "ACCEPTANCE_MISMATCH")
    completion, acceptance, witness, data = statements("plane-witnessed")
    acceptance["predicate"]["inputAttestations"] = [
        i for i in acceptance["predicate"]["inputAttestations"] if i["name"] != "witness"]
    refused_with(rules.r22_acceptance(completion, acceptance,
                                      completion_digest=data.digest("completion"),
                                      repository=REPO, plane_id=PLANE,
                                      witness_digest=data.digest("witness")),
                 "ACCEPTANCE_MISMATCH")


# -- the single verdict ---------------------------------------------------------------------

@pytest.mark.parametrize("case", ROUTES)
def test_each_level_2_pass_is_accepted_once_signatures_hold(signatures_verified, case):
    result = evaluate(inputs(case))
    assert result.outcome == ACCEPTED, [(r.rule, r.status, r.codes, r.detail)
                                        for r in result.results if r.status != rules.OK]


@pytest.mark.parametrize("case", ROUTES)
def test_each_level_2_pass_is_refused_while_signatures_are_unverified(case):
    result = evaluate(inputs(case))
    assert result.outcome == REFUSED
    assert "SIGNATURE_INVALID" in result.codes


@pytest.mark.parametrize("case", ["github", "public-good"])
def test_a_level_2_receipt_is_never_accepted_without_the_certificate_claims(
        signatures_verified, case):
    result = evaluate(inputs(case, certificate=None))
    assert result.outcome == REFUSED
    # Without the claims R7 cannot bind the identity: a stage 6 fault, so the certificate
    # rules of stage 7 are not run, and none of them holds (AR-12).
    refusing = {r.rule for r in result.results if r.status == rules.REFUSED}
    assert "R7" in refusing
    assert not any(r.status == rules.OK for r in result.results
                   if r.rule in {"R26", "R27", "R28", "R29", "R30"})


@pytest.mark.parametrize("rule_id", CERTIFICATE_RULES)
def test_a_level_2_receipt_is_never_accepted_without_each_certificate_rule(
        signatures_verified, monkeypatch, rule_id):
    name = {"R26": "r26_signer", "R27": "r27_runner", "R28": "r28_trigger", "R29": "r29_run",
            "R30": "r30_signing_route", "R31": "r31_witness"}[rule_id]
    monkeypatch.setattr(rules, name, lambda *a, **k: rules.RuleResult(
        rule_id, rules.NOT_CHECKED, (), "left out"))
    case = "plane-witnessed" if rule_id == "R31" else "github"
    assert evaluate(inputs(case)).outcome != ACCEPTED


def test_the_level_2_refusal_is_refused(signatures_verified):
    result = evaluate(inputs("refusal"))
    assert result.outcome == REFUSED
    assert result.codes == ("ROUTE_NOT_ALLOWED",)
    acceptance = statements("refusal")[1]
    assert acceptance["predicate"]["verificationResult"] == "FAILED"
    assert acceptance["predicate"][ZTIP + "reasonCodes"] == ["ROUTE_NOT_ALLOWED"]


def test_a_level_2_pass_judged_as_another_repository_is_refused(signatures_verified):
    other = REPO._replace(id="100002")
    result = evaluate(inputs("github", repository=other))
    assert result.outcome == REFUSED and "REPOSITORY_MISMATCH" in result.codes


def test_a_plane_witnessed_identity_comes_from_the_witness_line(signatures_verified):
    witness = statements("plane-witnessed")[2]
    identity = CertificateIdentity.from_witness(witness)
    assert identity.route == "plane-witnessed"
    assert identity.signer == SIGNER == identity.build_signer_uri
    assert identity.issuer == GITHUB_TOKEN_ISSUER
    assert CertificateIdentity.from_witness({"predicate": "junk"}) is None


# -- examples: every digest computed ------------------------------------------------------

@pytest.mark.parametrize("case", ROUTES + ("refusal",))
def test_every_digest_in_the_level_2_receipts_is_recomputed(case):
    completion, acceptance, witness, data = statements(case)
    route = "github" if case == "refusal" else case
    contract = hashlib.sha256(contract_bytes(route)).hexdigest()
    p, a = completion["predicate"], acceptance["predicate"]
    assert p["contract"]["digest"]["sha256"] == contract == a["policy"]["digest"]["sha256"]
    assert a[ZTIP + "currentContract"]["digest"]["sha256"] == contract
    named = {i["name"]: i["digest"]["sha256"] for i in a["inputAttestations"]}
    expected = {"completion": data.digest("completion")}
    if case == "plane-witnessed":
        expected["witness"] = data.digest("witness")
        payload = base64.b64decode(data.line("completion").envelope["payload"])
        assert witness["subject"][0]["digest"]["sha256"] == hashlib.sha256(payload).hexdigest()
        assert witness["predicate"]["token"]["audience"] == \
            "sha256:" + hashlib.sha256(payload).hexdigest()
        token = (EXAMPLES / "material" / "level-2-token-plane-witnessed.txt").read_bytes()
        assert witness["predicate"]["token"]["digest"]["sha256"] == \
            hashlib.sha256(token).hexdigest()
    assert named == expected
    for name, kind in ((f"completion-level-2-{case}.json", "completion"),
                       (f"acceptance-level-2-{case}.json", "acceptance")):
        payload = base64.b64decode(data.line(kind).envelope["payload"])
        assert payload == (EXAMPLES / name).read_bytes()


def test_the_level_2_examples_use_neutral_names():
    for path in list(EXAMPLES.rglob("*level-2*")):
        text = path.read_text("utf-8")
        for word in re.findall(r"github\.com/([A-Za-z0-9_.-]+)/", text):
            assert word == "example-org", (path.name, word)


# -- documents ----------------------------------------------------------------------------

def test_the_documents_carry_the_known_limits_for_implementers():
    text = (DOCS / "receipt-file.md").read_text("utf-8")
    assert "publish by default" in text
    assert "do not check the subject or the payload type" in text
    assert "signed timestamp and no log entry" in text


def test_the_documents_explain_the_routes_and_say_every_receipt_names_its_route():
    text = (DOCS / "contract-terms-v1.md").read_text("utf-8")
    for route in SIGNING_ROUTES:
        assert f"`{route}`" in text
    assert "the contract accepts all three routes; the licensee narrows" in text
    assert "that by listing the routes it accepts" in text
    assert "every receipt names its route" in (DOCS / "completion-v1.md").read_text("utf-8")


def test_the_witness_document_exists_and_the_spec_points_at_it():
    assert (DOCS / "witness-v1.md").exists()
    assert "docs/v2/witness-v1.md" in (REPO_ROOT / "SPEC.md").read_text("utf-8")


# -- no level-2 rule raises on any JSON value ----------------------------------------------

from test_v2_robustness import VALUES, VALIDATORS, mutate, paths  # noqa: E402


def _level2_cases():
    completion, acceptance, witness, _ = statements("plane-witnessed")
    docs = {"completion": completion, "acceptance": acceptance, "witness": witness,
            "contract": json.loads(contract_bytes("github")),
            "certificate": load("certificates/certificate-level-2-github.json")}
    for kind, doc in docs.items():
        for path in paths(doc):
            yield kind, path


LEVEL2_CASES = list(_level2_cases())


def _witnessed_receipt(completion, witness, acceptance):
    from _v2_receipts import encode
    lines = [encode(json.dumps(completion).encode())]
    if witness is not None:
        lines.append(encode(json.dumps(witness).encode()))
    lines.append(encode(json.dumps(acceptance).encode()))
    return b"".join(line + b"\n" for line in lines)


@pytest.mark.parametrize("kind,path", LEVEL2_CASES,
                         ids=[f"{k}:{'.'.join(map(str, p))}" for k, p in LEVEL2_CASES])
def test_every_level_2_field_set_to_every_json_type_is_refused_never_raised_on(kind, path):
    base_completion, base_acceptance, base_witness, _ = statements("plane-witnessed")
    base = {"completion": base_completion, "acceptance": base_acceptance,
            "witness": base_witness, "contract": json.loads(contract_bytes("github")),
            "certificate": load("certificates/certificate-level-2-github.json")}
    own = {rule.id: set(rule.codes) for rule in rules.RULES}
    for value in VALUES:
        mutant = mutate(base[kind], path, value)
        completion, acceptance, witness = (mutant if kind == k else base[k] for k in (
            "completion", "acceptance", "witness"))
        history_ = history("plane-witnessed")
        cert = CertificateIdentity.from_document(base["certificate"])
        if kind == "contract":
            version = ContractVersion.from_bytes(json.dumps(mutant).encode())
            history_ = ContractHistory((version,))
        if kind == "certificate":
            cert = CertificateIdentity.from_document(mutant)
        result = evaluate(Inputs(receipt=_witnessed_receipt(completion, witness, acceptance),
                                 repository=REPO, plane_id=PLANE, contracts=history_,
                                 tree=tree_of("plane-witnessed"),
                                 commit=commit_of("plane-witnessed"), now=NOW))
        if kind in VALIDATORS and value is not VALUES[-1] and \
                list(VALIDATORS[kind].iter_errors(mutant)):
            assert result.outcome == REFUSED and result.codes, (value, result.summary())
        for fn, kwargs in (
                (rules.r26_signer, dict(certificate=cert, contracts=history_)),
                (rules.r27_runner, dict(certificate=cert, contracts=history_)),
                (rules.r28_trigger, dict(certificate=cert, contracts=history_)),
                (rules.r29_run, dict(certificate=cert, acceptance=acceptance,
                                     commit=commit_of("plane-witnessed"))),
                (rules.r30_signing_route, dict(certificate=cert, contracts=history_)),
                (rules.r31_witness, dict(witness=witness, completion_payload_digest="0" * 64,
                                         plane_id=PLANE, acceptance=acceptance))):
            outcome = fn(completion, **kwargs)
            assert outcome.status in (rules.OK, rules.REFUSED, rules.NOT_CHECKED)
            if outcome.status == rules.REFUSED:
                assert outcome.codes and set(outcome.codes) <= own[outcome.rule], outcome
        assert CertificateIdentity.from_witness(witness) is None or \
            isinstance(CertificateIdentity.from_witness(witness), CertificateIdentity)


def test_the_level_2_property_test_covers_every_statement():
    assert {kind for kind, _ in LEVEL2_CASES} == {"completion", "acceptance", "witness",
                                                  "contract", "certificate"}
    assert len(LEVEL2_CASES) >= 100
