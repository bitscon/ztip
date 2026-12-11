"""ZTIP 2.0 statements: predicate types, JSON Schemas, worked examples, identifier rule.

A receipt in ZTIP 2.0 is up to three in-toto statements, each in a DSSE envelope:
the gate-key enrollment, the completion and the acceptance (a SLSA verification
summary). These tests hold the shapes of the three statements, the one shared
identifier rule, and the worked examples the documents teach.

Signatures are out of scope here: nothing in this file verifies one.
"""

import copy
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from ztip.v2 import identifiers  # noqa: E402
from ztip.v2.statements import (  # noqa: E402
    ACCEPTANCE_PREDICATE,
    COMPLETION_PREDICATE,
    GATE_KEY_PREDICATE,
    STATEMENT_TYPE,
    WITNESS_PREDICATE,
    REVOCATIONS_PREDICATE,
    ZTIP_BASE,
)

SCHEMAS = REPO_ROOT / "schemas" / "v2"
EXAMPLES = REPO_ROOT / "examples" / "v2"
DOCS = REPO_ROOT / "docs" / "v2"

SCHEMA_FOR = {
    COMPLETION_PREDICATE: "completion-v1.schema.json",
    GATE_KEY_PREDICATE: "gate-key-v1.schema.json",
    ACCEPTANCE_PREDICATE: "acceptance-v1.schema.json",
    WITNESS_PREDICATE: "witness-v1.schema.json",
    REVOCATIONS_PREDICATE: "revocations-v1.schema.json",
}


def registry():
    resources = []
    for path in sorted(SCHEMAS.glob("*.schema.json")):
        doc = json.loads(path.read_text("utf-8"))
        resources.append((doc["$id"], Resource.from_contents(doc)))
    return Registry().with_resources(resources)


def validator(name):
    schema = json.loads((SCHEMAS / name).read_text("utf-8"))
    return Draft202012Validator(
        schema, registry=registry(), format_checker=Draft202012Validator.FORMAT_CHECKER)


def errors(name, instance):
    return list(validator(name).iter_errors(instance))


def load(name):
    return json.loads((EXAMPLES / name).read_text("utf-8"))


# ── the schemas themselves ──────────────────────────────────────────────────

def test_every_v2_schema_is_a_valid_draft_2020_12_schema():
    paths = sorted(SCHEMAS.glob("*.schema.json"))
    assert len(paths) >= 6, [p.name for p in paths]
    for path in paths:
        doc = json.loads(path.read_text("utf-8"))
        Draft202012Validator.check_schema(doc)
        assert doc["$id"] == path.name, f"{path.name}: $id must be the file name"


def test_every_v2_schema_reference_resolves():
    reg = registry()
    resolver = reg.resolver()
    unresolved = []
    for path in sorted(SCHEMAS.glob("*.schema.json")):
        doc = json.loads(path.read_text("utf-8"))
        base = resolver.lookup(path.name).resolver
        for ref in _refs(doc):
            try:
                base.lookup(ref)
            except Exception:  # noqa: BLE001
                unresolved.append(f"{path.name} -> {ref}")
    assert unresolved == []


def _refs(node):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "$ref" and isinstance(value, str):
                yield value
            else:
                yield from _refs(value)
    elif isinstance(node, list):
        for item in node:
            yield from _refs(item)


def test_predicate_types_live_under_the_permanent_base():
    assert ZTIP_BASE == "https://zerotrustintelligence.io/ztip/"
    assert COMPLETION_PREDICATE == "https://zerotrustintelligence.io/ztip/completion/v1"
    assert GATE_KEY_PREDICATE == "https://zerotrustintelligence.io/ztip/gate-key/v1"
    assert ACCEPTANCE_PREDICATE == "https://slsa.dev/verification_summary/v1"
    assert STATEMENT_TYPE == "https://in-toto.io/Statement/v1"


def test_each_schema_pins_its_statement_and_predicate_type():
    for predicate, name in SCHEMA_FOR.items():
        doc = json.loads((SCHEMAS / name).read_text("utf-8"))
        props = doc["properties"]
        assert props["_type"]["const"] == STATEMENT_TYPE, name
        assert props["predicateType"]["const"] == predicate, name


# ── the worked examples ─────────────────────────────────────────────────────

def test_examples_exist_for_every_statement_and_the_two_from_the_design():
    names = {p.name for p in EXAMPLES.glob("*.json")}
    assert {"completion-level-1-pass.json", "completion-level-1-refusal.json",
            "gate-key-level-1.json", "acceptance-level-1-pass.json"} <= names


@pytest.mark.parametrize("path", sorted(EXAMPLES.glob("*.json")), ids=lambda p: p.name)
def test_every_v2_example_is_valid_against_the_schema_for_its_predicate(path):
    doc = json.loads(path.read_text("utf-8"))
    name = SCHEMA_FOR[doc["predicateType"]]
    found = errors(name, doc)
    assert found == [], f"{path.name}: " + "; ".join(e.message for e in found)


def test_the_worked_examples_say_what_the_design_says():
    passed = load("completion-level-1-pass.json")
    refused = load("completion-level-1-refusal.json")
    assert passed["subject"] == [
        {"digest": {"gitTree": "1813be90555ebce12f8c98e4d189f43fb0fdd99d"}}]
    assert passed["predicate"]["result"] == "PASSED"
    assert passed["predicate"]["reasonCodes"] == []
    assert passed["predicate"]["assurance"] == {"level": "level-1", "cleanCopy": True,
                                                   "checkCopy": "per-check"}
    assert refused["subject"] == [
        {"digest": {"gitTree": "5c30a8704c24ff843918d5405d7c3bf0c1d0818e"}}]
    assert refused["predicate"]["result"] == "FAILED"
    assert refused["predicate"]["reasonCodes"] == ["VERIFY_FAILED"]
    assert [c["result"] for c in refused["predicate"]["checks"]] == ["PASSED", "FAILED"]


# ── the completion schema refuses what it must ──────────────────────────────

def _completion():
    return copy.deepcopy(load("completion-level-1-pass.json"))


def _mutations():
    def setp(path, value):
        def apply(doc):
            node = doc
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = value
        return apply

    def delp(path):
        def apply(doc):
            node = doc
            for key in path[:-1]:
                node = node[key]
            del node[path[-1]]
        return apply

    p = "predicate"
    return {
        "wrong statement type": setp(["_type"], "https://in-toto.io/Statement/v0.1"),
        "wrong predicate type": setp(["predicateType"], "https://example.org/other/v1"),
        "two subjects": setp(["subject"], [
            {"digest": {"gitTree": "1813be90555ebce12f8c98e4d189f43fb0fdd99d"}},
            {"digest": {"gitTree": "5c30a8704c24ff843918d5405d7c3bf0c1d0818e"}}]),
        "no subject": setp(["subject"], []),
        "sha256 subject instead of gitTree": setp(["subject"], [
            {"digest": {"sha256": "a" * 64}}]),
        "subject with a second digest that is not a string": setp(["subject"], [
            {"digest": {"gitTree": "1813be90555ebce12f8c98e4d189f43fb0fdd99d",
                        "sha256": 7}}]),
        "subject with a name": setp(["subject"], [
            {"name": "example-org/example-repo",
             "digest": {"gitTree": "1813be90555ebce12f8c98e4d189f43fb0fdd99d"}}]),
        "uppercase tree hex": setp(["subject"], [
            {"digest": {"gitTree": "1813BE90555EBCE12F8C98E4D189F43FB0FDD99D"}}]),
        "short tree hex": setp(["subject"], [{"digest": {"gitTree": "1813be90"}}]),
        "tree hex with trailing newline": setp(["subject"], [
            {"digest": {"gitTree": "1813be90555ebce12f8c98e4d189f43fb0fdd99d\n"}}]),
        "WARNED result": setp([p, "result"], "WARNED"),
        "unknown level": setp([p, "assurance", "level"], "level-3"),
        "cleanCopy as string": setp([p, "assurance", "cleanCopy"], "true"),
        "unknown issuer reason code": setp([p, "reasonCodes"], ["EVERYTHING_FINE"]),
        "issuer profile zero": setp([p, "issuer", "profile"], 0),
        "issuer id not a gate or URI": setp([p, "issuer", "id"], "my laptop"),
        "gate id with a quote": setp([p, "issuer", "id"], "zti-gate:g\"2"),
        "repository with ..": setp([p, "repository", "name"], "example-org/.."),
        "repository with a space": setp([p, "repository", "name"], "example-org/pay ments"),
        "repository with trailing newline": setp([p, "repository", "name"], "example-org/example-repo\n"),
        "repository with RLO": setp([p, "repository", "name"], "example-org/\u202erepo"),
        "unknown binding type": setp([p, "repository", "binding", "type"], "gate-says-so"),
        "enrollment binding without digest": delp([p, "repository", "binding", "digest"]),
        "unknown object format": setp([p, "objectFormat"], "sha512"),
        "contract digest not hex": setp([p, "contract", "digest", "sha256"], "z" * 64),
        "check id leading dash": setp([p, "checks", 0, "id"], "-rf"),
        "check id with $(": setp([p, "checks", 0, "id"], "a$(id)"),
        "check source from the tree": setp(
            [p, "checks", 0, "definition", "annotations", "source"], "tree"),
        "check result SKIPPED": setp([p, "checks", 0, "result"], "SKIPPED"),
        "nonce too short": setp([p, "nonce"], "QSFdLRM0jDF"),
        "nonce padded": setp([p, "nonce"], "QSFdLRM0jDF_Q9JD0XWRUiwV9uOXk-ap3FRpvp_SE7I="),
        "plane id not a uuid urn": setp([p, "plane", "id"], "https://plane.example"),
        "session id with a space": setp([p, "enforcement", "session"], "sess 1"),
        "negative gaps": setp([p, "enforcement", "gaps"], -1),
        "executor claim invented": setp([p, "executorClaim"], "verified"),
        "time with an offset": setp([p, "issuedOn"], "2026-12-03T15:04:41+01:00"),
        "time not a time": setp([p, "issuedOn"], "yesterday"),
        "time with full-width digits": setp([p, "issuedOn"], "2026-12-03T15:04:\uff14\uff11Z"),
        "time with seven fraction digits": setp([p, "issuedOn"],
                                                "2026-12-03T15:04:41.1234567Z"),
        "time on a leap second": setp([p, "issuedOn"], "2016-12-31T23:59:60Z"),
        "contract version with $(": setp([p, "contract", "version"], "v7$(id)"),
        "contract version with a space": setp([p, "contract", "version"], "v 7"),
        "software version with a quote": setp([p, "issuer", "software", "example-gate"], "1'"),
        "empty nonce": setp([p, "nonce"], ""),
        "boolean evidence digest": setp([p, "enforcement", "evidenceDigest"], True),
        "level-2 issuer URI with $(": setp([p, "issuer", "id"], "https://example.org/$(id)"),
        "missing nonce": delp([p, "nonce"]),
        "missing contract": delp([p, "contract"]),
        "missing executorClaim": delp([p, "executorClaim"]),
        "missing cleanCopy": delp([p, "assurance", "cleanCopy"]),
    }


@pytest.mark.parametrize("label", sorted(_mutations()))
def test_the_completion_schema_refuses(label):
    doc = _completion()
    _mutations()[label](doc)
    assert errors("completion-v1.schema.json", doc), f"schema accepted: {label}"


def test_a_base_revision_check_must_name_its_blob_and_base_commit():
    doc = _completion()
    check = doc["predicate"]["checks"][0]
    check["definition"]["annotations"]["source"] = "base-revision"
    assert errors("completion-v1.schema.json", doc)
    check["definition"]["digest"]["gitBlob"] = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
    check["definition"]["annotations"]["baseCommit"] = "4e1a0c2" + "0" * 33
    assert errors("completion-v1.schema.json", doc) == []


def test_a_level_2_completion_shape_is_accepted():
    doc = _completion()
    doc["predicate"]["assurance"]["level"] = "level-2"
    doc["predicate"]["issuer"]["id"] = (
        "https://github.com/example-org/example-repo/.github/workflows/ztip.yml@refs/heads/main")
    doc["predicate"]["repository"]["binding"] = {"type": "oidc-certificate"}
    assert errors("completion-v1.schema.json", doc), "level 2 needs source and signingRoute"
    doc["predicate"]["issuer"]["signingRoute"] = "github"
    doc["predicate"]["source"] = {"commit": "4e1a0c2b9d8f7e6a5b4c3d2e1f0a9b8c7d6e5f4a",
                                  "ref": "refs/pull/7/merge",
                                  "run": {"id": "300003", "attempt": 1}}
    assert errors("completion-v1.schema.json", doc) == []


def test_a_sha256_repository_tree_is_accepted():
    doc = _completion()
    doc["subject"] = [{"digest": {"gitTree": "ab" * 32}}]
    doc["predicate"]["objectFormat"] = "sha256"
    assert errors("completion-v1.schema.json", doc) == []


def test_extra_subject_digest_algorithms_are_ignored_as_in_toto_requires():
    doc = _completion()
    doc["subject"][0]["digest"]["sha256"] = "a" * 64
    assert errors("completion-v1.schema.json", doc) == []


def test_unknown_fields_are_ignored_as_in_toto_requires():
    doc = _completion()
    doc["predicate"]["futureField"] = {"x": 1}
    doc["futureTopLevel"] = True
    assert errors("completion-v1.schema.json", doc) == []


# ── gate-key and acceptance schemas ─────────────────────────────────────────

@pytest.mark.parametrize("label,path,value", [
    ("ceiling level-2", ["predicate", "ceiling"], "level-2"),
    ("no repositories", ["predicate", "repositories"], []),
    ("repository with a quote", ["predicate", "repositories"], ["example-org/pay'ments"]),
    ("gate id with a space", ["predicate", "gate", "id"], "ws 07"),
    ("algorithm rsa", ["predicate", "key", "algorithm"], "rsa"),
    ("key id lower prefix", ["predicate", "key", "keyId"], "sha256:" + "a" * 64),
    ("public key wrong length", ["predicate", "key", "publicKey"], "AAAA"),
    ("subject gitTree", ["subject"], [{"digest": {"gitTree": "a" * 40}}]),
    ("posture WARNED", ["predicate", "posture", "result"], "WARNED"),
])
def test_the_gate_key_schema_refuses(label, path, value):
    doc = copy.deepcopy(load("gate-key-level-1.json"))
    node = doc
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    assert errors("gate-key-v1.schema.json", doc), label


@pytest.mark.parametrize("label,path,value", [
    ("verifier id not a urn", ["predicate", "verifier", "id"], "the plane"),
    ("result WARNED", ["predicate", "verificationResult"], "WARNED"),
    ("a SLSA build level", ["predicate", "verifiedLevels"], ["SLSA_BUILD_LEVEL_3"]),
    ("two levels", ["predicate", "verifiedLevels"],
     ["ZTIP_COMPLETION_LEVEL_1", "ZTIP_COMPLETION_LEVEL_2"]),
    ("policy without digest", ["predicate", "policy"], {"uri": "https://example.org/c"}),
    ("input attestation unnamed", ["predicate", "inputAttestations"],
     [{"digest": {"sha256": "a" * 64}}]),
    ("no input attestations", ["predicate", "inputAttestations"], []),
    ("unknown acceptance code",
     ["predicate", "https://zerotrustintelligence.io/ztip/reasonCodes"], ["LOOKS_FINE"]),
    ("subject sha256", ["subject"], [{"digest": {"sha256": "a" * 64}}]),
])
def test_the_acceptance_schema_refuses(label, path, value):
    doc = copy.deepcopy(load("acceptance-level-1-pass.json"))
    node = doc
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    assert errors("acceptance-v1.schema.json", doc), label


def test_the_contract_terms_schema_accepts_the_example_and_refuses_bad_levels():
    terms = json.loads((EXAMPLES / "contracts" / "contract-terms-v7.json").read_text("utf-8"))
    assert errors("contract-terms-v1.schema.json", terms) == []
    bad = copy.deepcopy(terms)
    bad["requiredLevel"] = "proof"
    assert errors("contract-terms-v1.schema.json", bad)
    bad = copy.deepcopy(terms)
    bad["checks"][0]["id"] = "unit tests"
    assert errors("contract-terms-v1.schema.json", bad)


# ── one identifier rule, shared ─────────────────────────────────────────────

IDENTIFIER_TABLE = [
    # (kind, value, allowed)
    ("name_part", "unit-tests", True),
    ("name_part", "a", True),
    ("name_part", "A.b_c-9", True),
    ("name_part", "x" * 128, True),
    ("name_part", "x" * 129, False),
    ("name_part", "", False),
    ("name_part", "-rf", False),
    ("name_part", ".hidden", False),
    ("name_part", "_x", False),
    ("name_part", "unit tests", False),
    ("name_part", "a\"b", False),
    ("name_part", "a'b", False),
    ("name_part", "a\\b", False),
    ("name_part", "a$b", False),
    ("name_part", "a`b`", False),
    ("name_part", "a\nb", False),
    ("name_part", "ab\n", False),
    ("name_part", "a\tb", False),
    ("name_part", "a\u200bb", False),
    ("name_part", "a\u202eb", False),
    ("name_part", "caf\u00e9", False),
    ("name_part", "a/b", False),
    ("name_part", "a~b", False),
    ("name_part", "a:b", False),
    ("gate_id", "gate-01", True),
    ("gate_id", "gate~slug~3f9a", True),
    ("gate_id", "x" * 128, True),
    ("gate_id", "x" * 129, False),
    ("gate_id", "~slug", False),
    ("gate_id", "-gate", False),
    ("gate_id", "g\"2'$(x)", False),
    ("gate_id", "g;rm", False),
    ("repository", "example-org/example-repo", True),
    ("repository", "example-repo", True),
    ("repository", "group/sub.group/repo-1", True),
    ("repository", "a/" * 127 + "b", True),
    ("repository", "a/" * 128 + "b", False),
    ("repository", "example-org/..", False),
    ("repository", "example-org/.", False),
    ("repository", "../example-org", False),
    ("repository", "example-org//repo", False),
    ("repository", "/example-org", False),
    ("repository", "example-org/", False),
    ("repository", "example-org/-x", False),
    ("repository", "example-org/pay ments", False),
    ("repository", "example-org/example-repo\n", False),
    ("repository", "example-org;rm -rf ~", False),
    ("repository", "example-org/~x", False),
    ("repository", "org/.github", True),
    ("repository", ".github", True),
    ("repository", "user/.dotfiles", True),
    ("repository", "a/..b", True),
    ("repository", "a/...", False),
    ("repository", "./a", False),
    ("repository", "example-org/_x", False),
    ("repository", "example-org/pay$ments", False),
    ("repository", "example-org/pay(ments)", False),
    ("label", "v7", True),
    ("label", "1.4.2+build.7~rc1", True),
    ("label", "x" * 64, True),
    ("label", "x" * 65, False),
    ("label", "v7$(id)", False),
    ("label", "v7;", False),
    ("label", "v7&", False),
    ("label", "'v7'", False),
    ("label", "-v7", False),
    ("label", "v 7", False),
    ("https_uri", "https://github.com/example-org/example-repo", True),
    ("https_uri", "https://github.com/example-org/example-repo/.github/workflows/z.yml@refs/heads/main",
     True),
    ("https_uri", "https://plane.example:8443/c/v7?x=1#top", True),
    ("https_uri", "https://a.example/%2Fx", True),
    ("https_uri", "http://github.com/example-org", False),
    ("https_uri", "https://a.example/$(id)", False),
    ("https_uri", "https://a.example/a;b", False),
    ("https_uri", "https://a.example/a&b", False),
    ("https_uri", "https://a.example/a'b", False),
    ("https_uri", "https://a.example/(x)", False),
    ("https_uri", "https://a.example/[x]", False),
    ("https_uri", "https://a.example/a b", False),
    ("https_uri", "https://a.example/%2", False),
    ("https_uri", "https://a.example/\u00e9", False),
    ("https_uri", "https://", False),
    ("path_pattern", ".github/workflows/**", True),
    ("path_pattern", "src/*.py", True),
    ("path_pattern", "**", True),
    ("path_pattern", "/etc/passwd", False),
    ("path_pattern", "src/../secrets", False),
    ("path_pattern", "-rf", False),
    ("path_pattern", "a b", False),
    ("path_pattern", "a/$(x)", False),
    ("event_kind", "gate_start", True),
    ("event_kind", "x" * 64, True),
    ("event_kind", "x" * 65, False),
    ("event_kind", "Gate_start", False),
    ("event_kind", "gate-start", False),
    ("event_kind", "gate.start", False),
    ("event_kind", "", False),
]

SCHEMA_DEF_FOR_KIND = {
    "name_part": "namePart",
    "gate_id": "gateId",
    "repository": "repositoryName",
    "event_kind": "eventKind",
    "label": "label",
    "https_uri": "httpsUri",
    "path_pattern": "pathPattern",
}


@pytest.mark.parametrize("kind,value,allowed", IDENTIFIER_TABLE)
def test_the_identifier_rule_in_code(kind, value, allowed):
    assert identifiers.is_valid(kind, value) is allowed


@pytest.mark.parametrize("kind,value,allowed", IDENTIFIER_TABLE)
def test_the_identifier_rule_in_the_schema_agrees_with_code(kind, value, allowed):
    schema = {"$ref": "identifiers.schema.json#/$defs/" + SCHEMA_DEF_FOR_KIND[kind]}
    v = Draft202012Validator(schema, registry=registry())
    assert (list(v.iter_errors(value)) == []) is allowed


def test_check_session_and_agent_ids_use_the_name_part_rule():
    assert identifiers.KINDS["check_id"] == identifiers.KINDS["name_part"]
    assert identifiers.KINDS["session_id"] == identifiers.KINDS["name_part"]
    assert identifiers.KINDS["agent_name"] == identifiers.KINDS["name_part"]


def test_non_strings_are_never_valid_identifiers():
    for value in (None, 7, ["a"], {"a": 1}, b"a"):
        assert identifiers.is_valid("name_part", value) is False


def test_the_identifier_schema_is_generated_from_the_one_definition():
    """identifiers.schema.json is written by scripts/, never by hand: the Python
    module is the one definition, and the schema must be exactly its projection."""
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "generate-identifier-schema.py"),
         "--check"],
        capture_output=True, text=True, cwd=str(REPO_ROOT))
    assert proc.returncode == 0, proc.stdout + proc.stderr


# ── the documents describe every field ──────────────────────────────────────

def _resolve(root, node):
    """Follow a local ``#/...`` reference inside one schema document."""
    while isinstance(node, dict) and str(node.get("$ref", "")).startswith("#/"):
        target = root
        for part in node["$ref"][2:].split("/"):
            target = target[part]
        node = target
    return node


def _field_paths(root, node, prefix=""):
    """Every property path a schema names below ``node``, following local refs."""
    paths = set()
    node = _resolve(root, node)
    for key, sub in node.get("properties", {}).items():
        path = f"{prefix}.{key}" if prefix else key
        paths.add(path)
        sub = _resolve(root, sub)
        if "properties" in sub:
            paths |= _field_paths(root, sub, path)
        items = _resolve(root, sub.get("items", {}))
        if isinstance(items, dict) and "properties" in items:
            paths |= _field_paths(root, items, path + "[]")
    return paths


@pytest.mark.parametrize("schema_name,doc_name", [
    ("completion-v1.schema.json", "completion-v1.md"),
    ("gate-key-v1.schema.json", "gate-key-v1.md"),
    ("acceptance-v1.schema.json", "acceptance-v1.md"),
    ("contract-terms-v1.schema.json", "contract-terms-v1.md"),
    ("witness-v1.schema.json", "witness-v1.md"),
    ("revocations-v1.schema.json", "revocations-v1.md"),
])
def test_every_field_the_schema_defines_is_explained_in_its_document(schema_name, doc_name):
    root = json.loads((SCHEMAS / schema_name).read_text("utf-8"))
    target = root["properties"].get("predicate", root)
    fields = _field_paths(root, target)
    text = (DOCS / doc_name).read_text("utf-8")
    documented = set(re.findall(r"`([^`\n]+)`", text))
    missing = sorted(f for f in fields if f not in documented)
    assert len(fields) >= 5, f"{schema_name}: too few fields found, the check is vacuous"
    assert missing == [], f"{doc_name} does not explain: {missing}"


def test_spec_has_the_signed_receipt_section_and_points_at_each_document():
    spec = (REPO_ROOT / "SPEC.md").read_text("utf-8")
    assert "## Signed Completion Receipts (ZTIP 2.0)" in spec
    for name in ("completion-v1.md", "gate-key-v1.md", "acceptance-v1.md",
                 "acceptance-rules.md", "identifiers.md", "contract-terms-v1.md",
                 "receipt-file.md", "witness-v1.md", "revocations-v1.md", "verifier.md"):
        assert f"docs/v2/{name}" in spec, name
        assert (DOCS / name).exists(), name
