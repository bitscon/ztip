"""The ZTIP 2.0 conformance suite (docs/v2/conformance.md).

* The index: every normative statement in docs/v2 has an identifier and a test
  or vector that proves it; the index is current; and each check fails when it
  should, shown on altered copies of the documents, tests and manifest.
* The runner: ``ztip conformance`` passes the reference verifier on every
  normative vector, and catches a copy of the reference with one rule broken,
  an implementation that prints no JSON, and one that exits with the wrong code.
* The statements nothing proved before: the keys the reference's own tooling
  enrolls (GK-1, GK-3), the payload the Sigstore library verified (VF-3), and the
  two duties no receipt can show (GK-4, GK-5).
"""

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "tests"))

import conformance_index as CI  # noqa: E402
from _v2_signed import S, judge  # noqa: E402
from ztip.v2 import codes as C  # noqa: E402
from ztip.v2 import conformance, keys  # noqa: E402

DOCS = REPO_ROOT / "docs" / "v2"
VECTORS = REPO_ROOT / "vectors" / "v2"
HAVE_SIGSTORE = importlib.util.find_spec("sigstore") is not None
ROUTES_HERE = ["gate-key", "plane-witnessed"] + (["public-good"] if HAVE_SIGSTORE else [])


def _builder():
    spec = importlib.util.spec_from_file_location(
        "build_conformance_index", REPO_ROOT / "scripts" / "build-conformance-index.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# -- the index --------------------------------------------------------------------------------

def test_the_index_is_current_and_every_check_holds():
    index, problems = CI.build()
    assert [str(p) for p in problems] == []
    assert CI.INDEX.read_bytes() == CI.render(index), \
        "docs/v2/conformance-index.json is not current: run scripts/build-conformance-index.py"
    assert _builder().main(["--check"]) == 0


def test_every_statement_names_its_proof_and_every_named_vector_is_normative():
    index = json.loads(CI.INDEX.read_text("utf-8"))
    manifest = {v["id"]: v for v in json.loads((VECTORS / "manifest.json").read_text())["vectors"]}
    markers = CI.test_markers()
    assert index["counts"]["statements"] == len(index["statements"])
    for entry in index["statements"]:
        assert entry["tests"] or entry["vectors"], entry["id"]
        for vid in entry["vectors"]:
            assert manifest[vid]["normative"] is True and entry["id"] in \
                manifest[vid]["requirements"], (entry["id"], vid)
        for test in entry["tests"]:
            assert entry["id"] in markers[test], (entry["id"], test)
            path, _, name = test.partition("::")
            assert re.search(rf"^def {re.escape(name.split('::')[-1])}\(",
                             (REPO_ROOT / path).read_text("utf-8"), re.M), test


def test_every_rule_and_every_code_is_in_the_index():
    from ztip.v2 import rules
    index = json.loads(CI.INDEX.read_text("utf-8"))
    ids = {e["id"] for e in index["statements"]}
    assert {r.id for r in rules.RULES} <= ids
    named = {c for e in index["statements"] for c in e["codes"]}
    assert set(C.ACCEPTANCE_REASON_CODES) - {C.COMPLETION_FAILED} <= named


def _copy(tmp_path: Path) -> tuple[Path, Path, Path]:
    docs = tmp_path / "docs"
    shutil.copytree(DOCS, docs)
    tests = tmp_path / "tests"
    tests.mkdir()
    for path in (REPO_ROOT / "tests").glob("test_*.py"):
        shutil.copy(path, tests / path.name)
    manifest = tmp_path / "manifest.json"
    shutil.copy(VECTORS / "manifest.json", manifest)
    return docs, tests, manifest


def _problems(tmp_path, change_docs=None, change_tests=None, change_manifest=None):
    docs, tests, manifest = _copy(tmp_path)
    if change_docs:
        change_docs(docs)
    if change_tests:
        change_tests(tests)
    if change_manifest:
        data = json.loads(manifest.read_text())
        change_manifest(data)
        manifest.write_text(json.dumps(data))
    _, problems = CI.build(docs, tests, manifest)
    return [str(p) for p in problems]


def _append(docs: Path, name: str, text: str) -> None:
    path = docs / name
    path.write_text(path.read_text("utf-8") + "\n" + text + "\n", "utf-8")


def test_a_copy_with_nothing_changed_has_no_problem(tmp_path):
    assert _problems(tmp_path) == []


@pytest.mark.parametrize("text, expected", [
    ("A verifier MUST refuse a receipt that is blue.", "without an identifier"),
    ("A verifier SHOULD NOT print colours.", "without an identifier"),
    ("A verifier refuses a receipt that is blue. [VF-90]", "on a sentence without a key word"),
    ("A verifier must refuse a receipt that is blue.", "in lower case"),
    ("A plane should sign twice.", "in lower case"),
    ("A verifier MUST refuse blue. [VF-1]", "is used twice"),
    ("A verifier MUST refuse blue. [RF-90]", "does not use this document's prefix"),
    ("A verifier MUST refuse blue. [VF-91] [VF-92]", "several identifiers"),
    ("A verifier MUST refuse blue. [VF-93]", "VF-93: no test or vector proves it"),
    ("## A heading that MUST NOT be", "a key word in a heading"),
])
def test_each_marking_fault_in_a_document_is_found(tmp_path, text, expected):
    problems = _problems(tmp_path, change_docs=lambda d: _append(d, "verifier.md", text))
    assert any(expected in p for p in problems), problems


def test_a_quotation_of_another_specification_is_not_a_statement(tmp_path):
    problems = _problems(tmp_path, change_docs=lambda d: _append(
        d, "verifier.md", 'DSSE says verifiers "MUST accept either" alphabet.'))
    assert problems == []


def test_a_test_naming_an_identifier_that_does_not_exist_is_found(tmp_path):
    def change(tests):
        (tests / "test_extra.py").write_text(
            "import pytest\n\n@pytest.mark.requirement('RF-999')\ndef test_x():\n    pass\n")
    problems = _problems(tmp_path, change_tests=change)
    assert any("tests/test_extra.py::test_x" in p and "RF-999" in p for p in problems)


def test_a_vector_naming_an_identifier_that_does_not_exist_is_found(tmp_path):
    def change(data):
        data["vectors"][0]["requirements"].append("AR-999")
    problems = _problems(tmp_path, change_manifest=change)
    assert any("AR-999" in p and "does not exist" in p for p in problems)


def test_a_non_normative_vector_cannot_prove_anything(tmp_path):
    def change(data):
        github = next(v for v in data["vectors"] if v["route"] == "github")
        github["normative"] = False
        github["requirements"] = ["AR-2"]
    problems = _problems(tmp_path, change_manifest=change)
    assert any("is not normative" in p for p in problems)


def test_an_identifier_whose_only_proof_is_removed_is_found(tmp_path):
    def change(tests):
        path = tests / "test_v2_roles.py"
        marker = '@pytest.mark.requirement("CF-4", "CF-5", "GK-1", "GK-3", "GK-4", "GK-6")\n'
        assert marker in path.read_text()
        path.write_text(path.read_text().replace(marker, ""))
    problems = _problems(tmp_path, change_tests=change)
    assert any(p.startswith("CF-4: no test or vector proves it") for p in problems)


def _edit(docs: Path, name: str, old: str, new: str) -> None:
    path = docs / name
    text = path.read_text("utf-8")
    assert old in text
    path.write_text(text.replace(old, new, 1), "utf-8")


@pytest.mark.parametrize("name, old, new, expected", [
    ("acceptance-rules.md", "| `LEVEL_OVERCLAIMED` |", "| |", "rule R8: codes in the table"),
    ("acceptance-rules.md", "| R24 |", "| R99 |", "rule R99 is in the rule table and not in"),
    ("acceptance-rules.md", "| `WITNESS_MISMATCH` |", "| `WITNESS_MISMATCHED` |",
     "acceptance code WITNESS_MISMATCHED is in the table and not in the code"),
    ("completion-v1.md", "| `ACTION_FAILED` |", "| `ACTION_FAILURE` |",
     "issuer code ACTION_FAILED is only in the code"),
    ("acceptance-rules.md", "`COMPLETION_FAILED` is not a rule's code",
     "`COMPLETION_FAILED` is only the verdict's", "COMPLETION_FAILED is the verdict's own code"),
])
def test_a_rule_or_code_in_one_of_code_and_documents_only_is_found(tmp_path, name, old, new,
                                                                     expected):
    problems = _problems(tmp_path, change_docs=lambda d: _edit(d, name, old, new))
    assert any(expected in p for p in problems), problems


def test_a_rule_in_the_code_and_not_in_the_documents_is_found(tmp_path):
    problems = _problems(tmp_path, change_docs=lambda d: _edit(
        d, "acceptance-rules.md", "| R31 |", "| R31x |"))
    assert any("rule R31 is in the code and not in the rule table" in p for p in problems)


def test_a_changed_normative_sentence_fails_until_the_index_is_written_again(tmp_path):
    docs, tests, manifest = _copy(tmp_path)
    before, _ = CI.build(docs, tests, manifest)
    _edit(docs, "gate-key-v1.md", "MUST NOT enroll a small-order",
          "MUST NOT enroll a tiny-order")
    after, problems = CI.build(docs, tests, manifest)
    # The statement's digest is a record of its own (constants.json): it fails until the
    # record is changed too, however often the index is written.
    assert [p.where for p in problems] == ["GK-1"] and "statementDigests" in problems[0].what
    assert CI.changed_sentences(before, after) == ["GK-1"]
    assert CI.render(before) != CI.render(after)


def test_the_junit_check_names_a_test_that_did_not_pass(tmp_path):
    index = json.loads(CI.INDEX.read_text("utf-8"))
    named = sorted({t for e in index["statements"] for t in e["tests"]})
    cases = []
    for i, test in enumerate(named):
        path, _, name = test.partition("::")
        module = "tests." + Path(path).stem
        if i == 0:
            cases.append(f'<testcase classname="{module}" name="{name}[a]"><skipped/></testcase>')
        elif i == 1:
            cases.append(f'<testcase classname="{module}" name="{name}"><failure/></testcase>')
        elif i == 2:
            continue
        else:
            cases.append(f'<testcase classname="{module}" name="{name}"/>')
    report = tmp_path / "report.xml"
    report.write_text("<testsuites><testsuite>" + "".join(cases) + "</testsuite></testsuites>")
    problems = _builder().junit_problems(index, report)
    joined = "\n".join(problems)
    assert f"{named[0]} did not pass (skipped)" in joined
    assert f"{named[1]} did not pass (failed)" in joined
    assert f"{named[2]} did not run" in joined
    assert len({p.split(": ", 1)[1] for p in problems}) == 3


def test_the_lower_case_words_never_appear_in_docs_v2():
    for path in DOCS.glob("*.md"):
        visible = CI._visible(path.read_text("utf-8"))
        assert not CI.LOWER.search(visible), path.name


# -- the runner -------------------------------------------------------------------------------

def _python_template(package_root: Path) -> list[str]:
    """Run ``ztip`` from ``package_root``, wherever the current folder is."""
    code = (f"import sys; sys.path.insert(0, {str(package_root)!r}); "
            "from ztip import cli; sys.exit(cli.main())")
    return [sys.executable, "-c", code, "verify-receipt"]


def _run_runner(*args, env=None):
    code = (f"import sys; sys.path.insert(0, {str(REPO_ROOT)!r}); "
            "from ztip import cli; sys.exit(cli.main())")
    return subprocess.run([sys.executable, "-c", code, "conformance", *args],
                          cwd=REPO_ROOT, capture_output=True, text=True, timeout=900, env=env)


def _routes():
    out = []
    for route in ROUTES_HERE:
        out += ["--route", route]
    return out


@pytest.mark.requirement("CF-1", "CF-2", "CF-3")
def test_the_reference_is_the_first_implementation_and_passes_every_normative_vector():
    template = " ".join(_quote(p) for p in _python_template(REPO_ROOT))
    done = _run_runner("--implementation", template, "--vectors", str(VECTORS), "--jobs", "4",
                       "--json", *_routes())
    assert done.returncode == 0, done.stdout[-3000:] + done.stderr[-2000:]
    report = json.loads(done.stdout)
    manifest = json.loads((VECTORS / "manifest.json").read_text())["vectors"]
    wanted = [v for v in manifest if v["normative"] and v["route"] in ROUTES_HERE]
    assert report["ran"] == report["passed"] == len(wanted) > 100
    assert {r["route"] for r in report["results"]} == set(ROUTES_HERE)


def _quote(part: str) -> str:
    import shlex
    return shlex.quote(part)


@pytest.mark.requirement("CF-1", "CF-2", "CF-3")
def test_a_copy_with_one_rule_broken_is_caught(tmp_path):
    copy = tmp_path / "broken"
    shutil.copytree(REPO_ROOT / "ztip", copy / "ztip",
                    ignore=shutil.ignore_patterns("__pycache__"))
    rules = copy / "ztip" / "v2" / "rules.py"
    text = rules.read_text("utf-8")
    start = text.index("def r16_clean_copy(")
    body = text.index('    rule = "R16"', start)
    rules.write_text(text[:body] + '    return _ok("R16")\n' + text[body:], "utf-8")
    template = " ".join(_quote(p) for p in _python_template(copy))
    done = _run_runner("--implementation", template, "--vectors", str(VECTORS), "--jobs", "4",
                       "--route", "gate-key")
    assert done.returncode == 1, done.stdout[-2000:] + done.stderr[-2000:]
    differ = sorted(line.split()[1] for line in done.stdout.splitlines()
                    if line.startswith("DIFF"))
    assert differ == ["refuse-not-clean-copy-sha1", "refuse-not-clean-copy-sha256",
                      "settled-check-copy-per-run-not-clean-sha1",
                      "settled-check-copy-per-run-not-clean-sha256"]
    assert "got      ACCEPTED [] exit 0" in done.stdout
    assert done.stdout.rstrip().splitlines()[-1].startswith("summary: ")


FAKES = {
    "no json": "print('ACCEPTED')",
    "wrong exit": ("import json, sys; print(json.dumps({'verdict': 'REFUSED', 'codes': []})); "
                   "sys.exit(0)"),
    "codes not a list": "import json; print(json.dumps({'verdict': 'ACCEPTED', 'codes': 'x'}))",
    "a hostile verdict": ("import json; print(json.dumps({'verdict': ['ACCEPTED'], "
                          "'codes': []}))"),
    "two objects": "print('{}'); print('{}')",
    "crashes": "raise SystemExit(70)",
}


@pytest.mark.requirement("CF-2", "CF-3")
@pytest.mark.parametrize("fake", sorted(FAKES))
def test_an_implementation_that_breaks_the_contract_differs(tmp_path, fake):
    script = tmp_path / "fake.py"
    script.write_text(FAKES[fake])
    done = _run_runner("--implementation", f"{_quote(sys.executable)} {_quote(str(script))}",
                       "--vectors", str(VECTORS), "--jobs", "4", "--route", "plane-witnessed")
    assert done.returncode == 1, done.stdout[-1000:] + done.stderr
    assert "DIFF" in done.stdout and "pass  " not in done.stdout.split("summary")[0]
    assert all(line.isascii() for line in done.stdout.splitlines())


def test_the_args_placeholder_places_the_vector_arguments(tmp_path):
    vector = json.loads((VECTORS / "manifest.json").read_text())["vectors"][0]
    args = conformance.vector_args(vector, VECTORS)
    assert args[0] == str(VECTORS / vector["receipt"]) and args[-1] == "--json"
    assert conformance.command_for(["impl", "{args}", "--x"], args) == ["impl", *args, "--x"]
    assert conformance.command_for(["impl"], args) == ["impl", *args]
    switch = dict(vector, args={"--partial": True, "--tree": "ab"})
    assert conformance.vector_args(switch, VECTORS)[1:] == ["--partial", "--tree", "ab", "--json"]


@pytest.mark.parametrize("args", [
    [],
    ["--implementation", ""],
    ["--implementation", "x", "--vectors", "/nonexistent/folder"],
    ["--implementation", "x", "--route", "no-such-route"],
    ["--implementation", "x", "--jobs", "0"],
    ["--implementation", "x", "--timeout", "-1"],
    ["--implementation", "x", "--unknown"],
    ["--impl", "x"],
])
def test_bad_input_to_the_runner_exits_6(args):
    done = _run_runner(*args)
    assert done.returncode == 6, done.stdout + done.stderr


def test_every_github_vector_is_normative_and_none_waits_on_live_claims():
    # Every github vector is normative. Each is settled before the signed timestamp's
    # signature is read: refused at stage 2 (the bundle's own form, the leaf profile, the
    # identity form, the token's form, imprint or time: VF-8, VF-10 to VF-13), by the
    # route's form (RF-13) or by a rule, or INCOMPLETE with no code, which is what the
    # documents give for this route until the timestamp-capable helper exists.
    manifest = json.loads((VECTORS / "manifest.json").read_text())["vectors"]
    github = [v for v in manifest if v["route"] == "github"]
    normative = [v for v in github if v["normative"] is True]
    assert github and len(normative) == len(github)
    for v in normative:
        settled = (v["expect"]["verdict"] in ("REFUSED", "BAD_INPUT")
                   or (v["expect"]["verdict"] == "INCOMPLETE" and not v["expect"]["codes"])
                   or v["expect"]["codes"] == ["ENVELOPE_INVALID"]
                   or (v["id"].startswith("settled-bundle-route-form-github-")
                       and v["expect"]["codes"] == ["SIGNATURE_INVALID"])
                   or (v["id"].startswith("settled-route-default-github-")
                       and v["expect"]["verdict"] == "INCOMPLETE"))
        assert settled, v["id"]


# -- statements nothing proved before -----------------------------------------------------------

def _examples():
    spec = importlib.util.spec_from_file_location(
        "build_v2_examples", REPO_ROOT / "scripts" / "build-v2-examples.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _enrolled_keys() -> dict[str, bytes]:
    """Every gate key the reference's own issuer tooling (the vector and example
    builders) enrolls, and the plane's own keys."""
    found = {"vector gate key": S.public(S.GATE), "plane acceptance key": S.public(S.PLANE),
             "plane witness key": S.public(S.WITNESS)}
    import base64
    for path in sorted((REPO_ROOT / "examples" / "v2").glob("gate-key-*.json")):
        statement = json.loads(path.read_text("utf-8"))
        found[path.name] = base64.b64decode(statement["predicate"]["key"]["publicKey"])
    return found


@pytest.mark.requirement("GK-1")
def test_the_reference_tooling_never_enrolls_a_small_order_or_non_canonical_key():
    enrolled = _enrolled_keys()
    assert len(enrolled) >= 4
    for name, key in enrolled.items():
        assert not keys.is_unsafe_key(key), name


@pytest.mark.requirement("GK-3")
def test_every_key_the_reference_tooling_enrolls_is_in_the_prime_order_subgroup():
    ex = _examples()
    identity = (0, 1, 1, 0)
    for name, key in _enrolled_keys().items():
        point = ex._decompress(key)
        assert point is not None, name
        assert ex._equal(ex._mul(ex._Q, point), identity), name          # order divides L
        assert not ex._equal(point, identity), name
    # and a mixed-order key fails the same test: an honest key plus a point of order 2
    honest = ex._decompress(S.public(S.GATE))
    order_two = (0, ex._P - 1, 1, 0)
    mixed = ex._add(honest, order_two)
    assert not ex._equal(ex._mul(ex._Q, mixed), identity)
    assert not keys.is_unsafe_key(ex._compress(mixed))   # the table cannot see it (GK-5)


@pytest.mark.requirement("GK-4")
def test_proof_of_possession_is_a_plane_duty_no_receipt_shows():
    gate = " ".join((DOCS / "gate-key-v1.md").read_text("utf-8").split())
    assert "MUST require proof of possession at enrollment" in gate
    schema = json.loads((REPO_ROOT / "schemas" / "v2" / "gate-key-v1.schema.json").read_text())
    # No member of the enrollment statement carries it: the verifier cannot check it, so
    # the documents name it as the plane's duty and the reference's limits say so.
    assert "possession" not in json.dumps(schema).lower()
    limits = " ".join((DOCS / "verifier.md").read_text("utf-8").split())
    assert "requires proof of possession at enrollment (GK-3, GK-4)" in limits


@pytest.mark.requirement("VF-3")
@pytest.mark.skipif(not HAVE_SIGSTORE, reason="the optional Sigstore library is not installed")
def test_the_rules_judge_only_the_payload_the_sigstore_library_verified(monkeypatch):
    import sigstore.verify  # imported before patching, so later tests see the real class
    case = S.passing("public-good", "sha1")
    assert judge(case).outcome == "ACCEPTED"
    real = sigstore.verify.Verifier.verify_dsse

    def other_payload(self, bundle, policy):
        payload_type, payload = real(self, bundle, policy)
        return payload_type, payload + b" "
    monkeypatch.setattr(sigstore.verify.Verifier, "verify_dsse", other_payload)
    verdict = judge(case)
    assert verdict.outcome == "REFUSED"
    r2 = next(r for r in verdict.results if r.rule == "R2")
    assert r2.codes == (C.SIGNATURE_INVALID,)
    assert "is not the one the rules read" in r2.detail

    def other_type(self, bundle, policy):
        _, payload = real(self, bundle, policy)
        return "application/json", payload
    monkeypatch.setattr(sigstore.verify.Verifier, "verify_dsse", other_type)
    assert judge(case).outcome == "REFUSED"


@pytest.mark.requirement("AR-2")
def test_a_receipt_is_accepted_on_every_offline_route_when_everything_holds():
    for name in ("early-warning", "level-1", "plane-witnessed") + \
            (("public-good",) if HAVE_SIGSTORE else ()):
        assert judge(S.passing(name, "sha1")).outcome == "ACCEPTED", name


def test_the_conformance_documents_exist_and_point_at_each_other():
    conformance_md = (DOCS / "conformance.md").read_text("utf-8")
    root = (REPO_ROOT / "CONFORMANCE.md").read_text("utf-8")
    assert "conformance-index.json" in conformance_md and "CONFORMANCE.md" in conformance_md
    assert "docs/v2/conformance.md" in root and "Legacy" in root
    assert os.path.exists(CI.INDEX)


# -- the repository's workflow -------------------------------------------------------------------

def test_the_workflow_pins_its_actions_runs_offline_and_runs_every_check():
    text = (REPO_ROOT / ".github" / "workflows" / "validate.yml").read_text("utf-8")
    uses = re.findall(r"^\s*uses:\s*(\S+)", text, re.M)
    assert len(uses) == 2
    for action in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", action), action
    assert "permissions:\n  contents: read" in text
    after = text.split("- name: Install dependencies", 1)[1].split("\n      - name:", 1)[1]
    commands = []
    for block in re.split(r"\n      - name:", after):
        if "run:" not in block:
            continue
        run = block.split("run:", 1)[1]
        style = run.strip()[:1]
        lines = [line.strip() for line in run.strip().lstrip("|>").splitlines() if line.strip()]
        commands += [" ".join(lines)] if style == ">" else lines
    offline = [c for c in commands if c and not c.startswith(("set ", "for ", "do", "done", "#"))
               and not c.startswith("then")]
    for command in offline:
        assert "scripts/ci-offline.sh " in command, command
    joined = "\n".join(offline)
    for needed in ("pyflakes", "build-v2-examples.py --check", "build-v2-vectors.py --check",
                   "generate-identifier-schema.py --check", "sync-package-schemas.py --check",
                   "validate-examples.py", "pytest tests/", "--junitxml=suite.xml",
                   "build-conformance-index.py --check --junit suite.xml",
                   "python -OO -m pytest", "ztip conformance"):
        assert needed in joined, needed
