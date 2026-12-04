# Change Record

- **Date:** 2026-12-04
- **Type:** conformance suite + documents + test vectors + workflow
- **Scope:** ZTIP 2.0 development; nothing released

## Why

ZTIP 2.0's documents, code, tests and vectors agreed by review, not by a check: nothing
said which sentence was a requirement, which test proved it, or failed when a rule or a
reason code was in the code and not in the documents. Another implementation had no way
to be tested against the vectors.

## What changed

- `docs/v2` follows BCP 14: key words in capitals only, and the words "must", "should" and
  "shall" in lower case no longer appear. Every sentence with a key word carries an
  identifier (`[GK-2]`); every numbered rule (`R0` to `R31`, `R22.signature`) is a statement
  under its rule id. Sentences that restated a rule in lower case now say what the rule
  refuses; requirements that no rule held are written as key-word statements: the verdict
  (AR-1 to AR-10), strict JSON and base64 (RF-1 to RF-8), keys (GK-1 to GK-5), the verifier
  (VF-1 to VF-3) and the runner's contract (CF-1 to CF-3). A heading anchor changed:
  `gate-key-v1.md#keys-never-to-be-enrolled`.
- `docs/v2/conformance.md`: the conventions, the index and its check, and the runner's input
  and output contract. `docs/v2/conformance-index.json`: one entry per statement (location,
  kind, rules, codes, text, SHA-256, vectors, tests), written by
  `scripts/build-conformance-index.py` from the documents, the tests' `requirement` markers
  and the vector manifest; `--check` fails on an unmarked statement, an identifier without
  proof, a marker or vector naming an unknown identifier, a rule or code in only one of code
  and documents, or a changed sentence; `--junit` also fails on a named test that did not
  pass.
- `ztip conformance`: runs an implementation under test (a command template) over every
  normative vector, compares verdict, sorted codes and exit code, prints a pass table, exits
  0 only when every vector passed.
- Vectors: every manifest entry names its `route` and the identifiers it proves
  (`requirements`); ten new `settled-*` vectors for the outcomes no normative vector showed
  (no tree: INCOMPLETE; a partial verdict asked for: PARTIAL; no revocation list: PARTIAL;
  public-good without its trusted root, with and without `--partial`: INCOMPLETE).
- `CONFORMANCE.md`: what it means to conform to ZTIP 2.0 as an issuer, a plane and a
  verifier, which vectors are normative, how to run the runner; the 1.0-draft text stays,
  marked legacy.
- `.github/workflows/validate.yml`: actions pinned by commit, read-only permissions, every
  step after installing dependencies run without network (`scripts/ci-offline.sh`), the
  suite with a JUnit report, the conformance check against it, the verifier's tests under
  `python -OO`, the generators in `--check` mode, a lint, and the runner against the
  reference.

## Validation

- `tests/test_v2_conformance.py`: the index is current and every check holds; each check
  fails on an altered copy (an unmarked statement, a lower-case key word, a tag on a plain
  sentence, a duplicate or foreign identifier, an identifier without proof, a marker or
  vector naming an unknown identifier, a non-normative vector as proof, a rule or code in
  only one place, a changed sentence, a named test skipped, failed or not run); the runner
  passes the reference on every normative vector and catches a copy with R16 broken (only
  the two `refuse-not-clean-copy` vectors differ) and six implementations that break the
  contract; the statements nothing proved before (GK-1, GK-3, GK-4, VF-3); the workflow.
- Full suite offline, every generator in `--check` mode, pyflakes.
