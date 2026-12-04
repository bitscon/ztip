# Change Record

- **Date:** 2026-12-04
- **Type:** spec + code (rules, receipt reader, acceptance schema, examples)
- **Scope:** ZTIP 2.0 development; nothing released

## Why

A third review of the signed-receipt rules found that an enforcement block was accepted
from an issuer that is not a gate, that statements in look-alike carriers were ignored
instead of refused, that stray known-kind lines were tolerated, that a session starting
after the check run gave a negative window, and that the level-2 commit check could not be
made by a later auditor for a pull request, whose certificate names the platform's
test-merge commit.

## What changed

**R21.** An enforcement block is refused unless the completion is bound by plane enrollment
(a gate). A contract with `requireEnforcement` true is therefore unsatisfiable at level 2
for now; the acceptance rules and the contract terms say so, and record the target design
(a gate-signed enforcement statement for the same tree, named by the level-2 acceptance)
with its known problems as future work. A plane-recorded session start after `startedOn`
is refused (`ENFORCEMENT_NOT_CONTINUOUS`).

**Receipt reader.** Every carrier a standard in-toto or Sigstore reader recognises is read
and the statements inside are counted: any DSSE payload type, the predicate-specific in-toto
type, older and look-alike bundle media types, bare statements, loosely encoded payloads,
look-alike predicate types, several carriers in one line. A known-kind statement counts
toward "two of one kind" whatever its wrapper; a statement in anything but the exact carrier
is refused (`ENVELOPE_INVALID`); only lines that decode to no in-toto statement are ignored.
A Sigstore bundle carries only a certificate-route completion. The carriers are listed in
`docs/v2/receipt-file.md`.

**R0.** An enrollment line without a `plane-enrollment` binding, or a witness line without a
`plane-witnessed` one, is refused (`STATEMENT_INVALID`).

**R29 and the acceptance.** The acceptance's `.../ztip/run` now carries `commit`, the
certificate's commit, whose tree the plane resolved and found equal to the subject. R29
requires the completion, the certificate and that record to name one commit, so a verifier
needs only the receipt, the contract and the trust anchors; a commit the auditor holds is
still compared. The acceptance rules say what this gives up and why it is sound.

## Validation

- `python -m pytest tests/` green; new tests in `tests/test_v2_review3.py` (red on the
  previous commit), and tests that pinned the old ignore-the-look-alike behaviour updated.
- `scripts/build-v2-examples.py --check`, `scripts/sync-package-schemas.py --check`,
  `scripts/generate-identifier-schema.py --check`, `scripts/validate-examples.py` current.
- `pyflakes` clean on `ztip/`, `tests/` and `scripts/`.
