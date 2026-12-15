"""The ZTIP 2.0 test vectors (``vectors/v2/``).

A signed passing receipt for each level and route that can be produced offline,
and one receipt for every acceptance reason code, each for a SHA-1 and a SHA-256
repository; every vector judged by ``ztip verify-receipt`` with the flags its
manifest gives, and each refusal vector gives exactly its one code. The files
are written by ``scripts/build-v2-vectors.py``; a test fails if they differ.
"""

import importlib.util
import io
import json
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
VECTORS = REPO_ROOT / "vectors" / "v2"
sys.path.insert(0, str(REPO_ROOT))

from ztip import cli  # noqa: E402
from ztip.v2 import codes  # noqa: E402

MANIFEST = json.loads((VECTORS / "manifest.json").read_text("utf-8"))
ALL = MANIFEST["vectors"]
PATH_FLAGS = {"--plane-key", "--witness-key", "--sigstore-root", "--revocations",
              "--other-receipt", "--contract"}
HAVE_SIGSTORE = importlib.util.find_spec("sigstore") is not None


def _builder():
    spec = importlib.util.spec_from_file_location(
        "build_v2_vectors", REPO_ROOT / "scripts" / "build-v2-vectors.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def argv_of(vector):
    """The command line of ``vector``, run in the vectors folder: its own (``argv``) when it
    needs one a flag list cannot carry, else built from its receipt and flags."""
    if "argv" in vector:
        return ["verify-receipt", "--json", *vector["argv"]]
    argv = ["verify-receipt", str(VECTORS / vector["receipt"]), "--json"]
    for flag, value in vector["args"].items():
        if value is True:   # a switch
            argv.append(flag)
            continue
        for item in value if isinstance(value, list) else [value]:
            if flag in PATH_FLAGS:
                item = str(VECTORS / item)
            elif flag == "--check-output":
                check_id, _, path = item.partition("=")
                item = f"{check_id}={VECTORS / path}"
            argv += [flag, item]
    return argv


def test_the_vectors_are_what_the_generator_writes():
    out = io.StringIO()
    with redirect_stdout(out):
        assert _builder().main(["--check"]) == 0, out.getvalue()


def test_every_reason_code_has_an_exact_vector_for_both_tree_sizes():
    exact = {(v["code"], v["format"]) for v in ALL
             if v["code"] is not None and v["expect"]["codes"] == [v["code"]]}
    missing = sorted((code, fmt) for code in codes.ACCEPTANCE_REASON_CODES
                     for fmt in ("sha1", "sha256") if (code, fmt) not in exact)
    assert missing == []
    assert {v["code"] for v in ALL if v["code"]} <= codes.ACCEPTANCE_REASON_CODES


def test_a_passing_vector_for_each_level_and_route_and_both_tree_sizes():
    passing = {(v["id"].rsplit("-", 1)[0], v["format"]) for v in ALL if v["code"] is None}
    for name in ("pass-early-warning", "pass-level-1", "pass-plane-witnessed",
                 "pass-public-good", "incomplete-github"):
        for fmt in ("sha1", "sha256"):
            assert (name, fmt) in passing, (name, fmt)


def test_the_tree_sizes_are_what_they_say():
    for v in ALL:
        tree = v["args"].get("--tree")
        if v["code"] != "SUBJECT_MISMATCH" and tree is not None:
            assert len(tree) == (40 if v["format"] == "sha1" else 64), v["id"]


@pytest.mark.parametrize("vector", ALL, ids=[v["id"] for v in ALL])
def test_each_vector_gives_exactly_its_verdict_and_codes(vector, monkeypatch):
    if vector["args"].get("--sigstore-root") and "public-good" in vector["id"] \
            and not HAVE_SIGSTORE:
        pytest.skip("the optional Sigstore library is not installed")
    monkeypatch.chdir(VECTORS)
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(argv_of(vector))
    if vector.get("plainText"):
        # help and version: the exit code alone, and text that is not one JSON object
        assert code == vector["expect"]["exitCode"]
        assert out.getvalue().strip()
        with pytest.raises(ValueError):
            json.loads(out.getvalue())
        return
    report = json.loads(out.getvalue())
    # A bad-input result carries no codes and no rules (conformance.md, CF-2).
    assert report["verdict"] == vector["expect"]["verdict"], (report.get("rules"),
                                                              err.getvalue())
    assert report.get("codes", []) == vector["expect"]["codes"], report.get("rules")
    assert code == vector["expect"]["exitCode"]


def test_the_readme_maps_every_code_to_its_vectors():
    text = (VECTORS / "README.md").read_text("utf-8")
    for code in codes.ACCEPTANCE_REASON_CODES:
        assert f"| `{code}` |" in text, code
    for v in ALL:
        assert f"`{v['id']}`" in text, v["id"]
    assert text.startswith("# ZTIP 2.0 test vectors\n\nTEST ONLY.")


def test_the_vectors_are_signed_only_with_published_test_keys():
    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    import v2_test_signing as S
    assert (VECTORS / "keys" / "plane-acceptance.pem").read_bytes() == S.public_pem(S.PLANE)
    assert (VECTORS / "keys" / "witness.pem").read_bytes() == S.public_pem(S.WITNESS)
    assert S.public(S.PLANE).hex() == \
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"  # RFC 8032 TEST 2
    assert MANIFEST["note"].startswith("TEST ONLY.")


def test_git_never_converts_the_signed_files():
    text = (REPO_ROOT / ".gitattributes").read_text("utf-8")
    assert "vectors/** -text" in text and "examples/v2/** -text" in text
    assert b"\r\n" in (VECTORS / "receipts" / "refuse-envelope-invalid-sha1.intoto.jsonl").read_bytes()


@pytest.mark.requirement("VF-3")
@pytest.mark.skipif(not HAVE_SIGSTORE, reason="the optional Sigstore library is not installed")
def test_the_library_is_handed_no_identity_policy_and_says_nothing_of_it(caplog):
    """The library confirms signatures only (VF-3, VF-14); the policy it is handed asks
    nothing, and nothing is logged claiming that no verification was performed."""
    import logging
    vector = next(v for v in ALL if v["id"] == "pass-public-good-sha256")
    out, err = io.StringIO(), io.StringIO()
    with caplog.at_level(logging.WARNING), redirect_stdout(out), redirect_stderr(err):
        assert cli.main(argv_of(vector)) == 0
    said = " ".join(r.getMessage() for r in caplog.records) + err.getvalue()
    assert "no verification performed" not in said and "unsafe" not in said


PASSING = [v for v in ALL if v["how"] == "all rules"]


@pytest.mark.parametrize("vector", PASSING, ids=[v["id"] for v in PASSING])
def test_a_passing_vector_holds_every_rule_it_names(vector):
    """A passing vector names the rules it holds in (conformance.md: every statement has a
    vector in each direction): the reference reports each one "ok" with something judged,
    never a rule the route does not judge."""
    if "public-good" in vector["id"] and not HAVE_SIGSTORE:
        pytest.skip("the optional Sigstore library is not installed")
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        cli.main(argv_of(vector))
    results = {r["id"]: r for r in json.loads(out.getvalue())["rules"]}
    named = [i for i in vector["requirements"] if i in results]
    assert named or vector["id"].startswith("incomplete-github")
    for rule in named:
        assert results[rule]["result"] == "ok", (rule, results[rule])
        assert not results[rule]["detail"].startswith(("not a ", "no check kept")), rule
