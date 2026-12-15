"""The mutant suite (``scripts/v2-mutants.py``): the conformance runner must FAIL on
every named breakage of the reference, on the vectors named as that breakage's proof.
Mutants run one at a time, each on a temporary copy of the package; nothing here
touches the package itself. Every run is bounded by the runner's own timeouts."""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load():
    spec = importlib.util.spec_from_file_location("v2_mutants", ROOT / "scripts" / "v2-mutants.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


M = _load()


@pytest.fixture(scope="module")
def scratch(tmp_path_factory):
    given = os.environ.get("ZTIP_MUTANT_SCRATCH")
    return Path(given) if given else tmp_path_factory.mktemp("mutants")


def test_the_runner_fails_on_every_mutant_and_passes_the_unbroken_copy(scratch):
    assert M.check(scratch) == []


def test_every_named_proof_is_a_normative_vector_and_every_mutant_has_one():
    known = {v["id"] for v in M.conformance.select(M.VECTORS)}
    assert set(M.proofs()) <= known
    assert all(m.killed_by for m in M.MUTANTS)
    assert len({m.name for m in M.MUTANTS}) == len(M.MUTANTS)


def test_a_mutant_whose_text_is_gone_is_an_error_not_a_silent_pass():
    gone = M.Mutant("gone", "nothing", "ztip/v2/jsonio.py",
                    "this text is not in the file\n", "x\n", ())
    with pytest.raises(M.BadMutant):
        M.mutate((M.PACKAGE / "v2" / "jsonio.py").read_text(encoding="utf-8"), gone)


def test_a_breakage_the_vectors_cannot_see_is_reported_as_a_survivor(scratch):
    harmless = M.Mutant("harmless", "changes the wording of a message only", "ztip/v2/jsonio.py",
                        'raise JSONFormatError(f"nested deeper than {MAX_DEPTH} levels")',
                        'raise JSONFormatError(f"nested deeper than {MAX_DEPTH} levels.")',
                        ("settled-depth-at-limit-sha1",))
    problems = M.check(scratch, (harmless,))
    assert len(problems) == 1 and "harmless survives" in problems[0]


def test_no_named_breakage_is_open():
    assert M.OPEN == ()


#: The breakages of the reference that CONFORMANCE.md names: each must be a mutant.
NAMED = ("keep-duplicate-members", "no-case-folding", "depth-limit-65",
         "first-signature-only", "last-signature-only", "unescaped-display",
         "current-contract-last-listed", "unsorted-codes", "non-finite-numbers-read",
         "partial-turns-pass-into-partial", "small-order-keys-loaded",
         "exit-zero-on-refused", "judged-id-ignored-below-level-2", "limits-line-dropped",
         "no-carrier-line-ignored", "encoding-check-off", "non-ascii-names-read",
         "names-checked-top-level-only", "extra-carrier-members-allowed",
         "extra-statement-members-allowed", "no-completion-not-a-kind-problem",
         "every-rule-runs-without-one-reading", "predicate-type-folded",
         "predicate-type-ascii-case", "predicate-type-trimmed", "unknown-line-ignored",
         "bundle-any-kind", "names-allow-controls", "names-allow-del", "utf8-surrogatepass",
         "verification-material-names-free", "stage-order-off", "verdict-codes-always",
         "r2-missing-enrollment-refuses", "rf4-unicode-fold", "r5-judges-schema-invalid",
         "bundle-any-binding", "media-type-folded", "predicate-type-trailing-slash",
         "predicate-type-http-scheme", "plane-codes-not-copied", "name-stage-2",
         "not-object-stage-1", "predicate-type-stage-2", "envelope-shape-stage-3",
         "bundle-binding-stage-4", "r3-stage-4", "r2-stage-6", "r6-stage-6", "r19-stage-6",
         "framing-stage-2", "oversize-stage-2", "media-type-prefix", "ascii-fold-misses-z",
         "bundle-base64-unchecked", "material-members-free", "bundle-numbers-free",
         "kind-version-unchecked", "plane-id-unchecked", "negative-zero-read",
         "payload-type-stage-2", "media-type-stage-2", "payload-bytes-stage-2",
         "payload-name-stage-2", "line-bytes-stage-2", "line-json-stage-2",
         "statement-members-stage-3", "predicate-type-string-stage-3",
         "signed-entry-timestamp-free", "signed-timestamp-free", "first-item-only",
         "second-log-entry-read", "second-signature-read", "timestamp-beside-log-entry",
         "hex-any-case", "pem-crlf-read", "body-canonical-free",
         "checkpoint-extra-lines-free", "checkpoint-any-dash", "identity-free",
         "trust-root-free", "retired-root-entries-used", "key-file-extra-read",
         "route-not-allowed-unchecked", "default-routes-plane-witnessed-only",
         "plane-id-trimmed", "negative-zero-integer-only", "check-copy-free",
         "body-json-lenient", "gate-codes-unknown", "window-end-exclusive",
         "window-not-before-only", "window-integrated-only", "window-start-unchecked",
         "root-end-before-start-allowed", "root-strings-any", "root-fraction-12",
         "identity-path-any", "identity-host-any", "key-name-plus-allowed",
         "origin-any-character", "tree-size-any-digits", "root-hash-any-length",
         "empty-line-unchecked", "note-signature-short", "pem-line-length-free",
         "route-codes-one", "route-added-tightens", "route-removed-free",
         "root-not-pinned-used", "pin-stage-5", "test-instance-always",
         "window-widening-read", "root-years-any", "leaf-any-key", "leaf-key-usage-free",
         "leaf-any-purposes", "github-log-form-read", "plane-witnessed-bundle-read",
         "no-level2-triggers-none", "key-file-ascii-space-any", "key-file-unicode-space",
         "key-file-cr-alone-read", "checkpoint-size-unchecked")


def test_every_named_breakage_is_a_mutant_with_a_proof():
    names = {m.name for m in M.MUTANTS}
    assert len(NAMED) == 124
    assert [n for n in NAMED if n not in names] == []
    assert set(NAMED) == set(M.NAMED)


def test_every_mutant_says_which_identifiers_it_shows():
    known = {s["id"] for s in M.index_statements()}
    for mutant in M.MUTANTS:
        assert mutant.shows, mutant.name
        assert set(mutant.shows) <= known, mutant.name


def test_every_limit_is_moved_both_ways_and_each_unrun_mutant_says_why():
    # wave 17, R16: each limit the code reads and each schema bound is moved by one both ways;
    # a move no input can see is listed with its reason, never dropped silently
    generated = {m.name for m in M.ALL_GENERATED}
    assert set(M.EQUIVALENT) <= generated
    assert set(M.EQUIVALENT.values()) <= set(M.EQUIVALENT_REASONS)
    assert not {m.name for m in M.GENERATED} & set(M.EQUIVALENT)
    assert {m.name for m in M.GENERATED} <= {m.name for m in M.MUTANTS}
    bounds = M._boundaries()
    for name in bounds.CODE_LIMITS:
        slug = name.lower().replace("_", "-")
        assert {f"limit-{slug}-plus-one", f"limit-{slug}-minus-one"} <= generated, name
