# Change Record

- **Date:** 2026-12-04
- **Type:** verifier hardening + documents + test vectors
- **Scope:** ZTIP 2.0 development; nothing released

## Why

A fifth review of `ztip verify-receipt` found that a receipt could still reach the
internal-error path: R2 looked up the completion's `repository.binding.type` in a table
without checking that it was a string, so a list or an object raised `TypeError` (exit 5)
from a few hundred bytes of unsigned receipt. It also found that the command failed under
`python -OO` (it read its own docstring), that space padding could place a verdict word at
the start of a wrapped terminal row, and that an output failure exited 120 or 5. Two rulings
came with it: a future-dated acceptance must never decide which result is newest, and
mixed-order Ed25519 keys are a stated limit and an issuer duty.

## What changed

- `ztip/v2/guard.py`: `member` and `lookup`, which never hash anything but a string. R2's
  role lookup goes through it. `tests/_lookup_guard.py` finds every dictionary or set
  lookup in the package whose key is not a literal, a module constant, a loop over
  constants, or checked to be a string where it is used; the test holds a reviewed register
  of the rest, each with its reason, and fails on any new one.
- No behaviour depends on a docstring or an assert: the parser's description is a constant;
  the package holds no `assert` and reads no `__doc__` (tested).
- Output: in a run of two or more spaces every space is shown `\x20`; every value is cut at
  64 characters, the mark (`...[cut]`) included; every line of the text report is folded
  within 79 columns, going on in lines that begin `  ... `. Input values quoted in a rule's
  detail are cut at 64 characters.
- Every failure to write or flush standard output (a full device, a closed pipe, a closed
  or missing stream) exits 5 with one line on standard error, never 0 and never 120; a
  failure on standard error never changes the exit code.
- R23 takes the verifier's clock: an acceptance, this receipt's or another, dated later than
  the clock plus the five-minute skew is refused `TIME_INVALID` and never decides; without
  the clock, a history of more than one acceptance is not checked.
- Documents: `verifier.md` (output, exit 5 for output failures, `python -OO`, known limits:
  mixed-order keys, narrow terminals), `gate-key-v1.md` (an enrolling plane MUST accept only
  prime-order-subgroup keys and MUST require proof of possession; a verifier that can test
  subgroup membership SHOULD refuse a mixed-order key), `acceptance-rules.md` (R23).
- Vectors: `settled-binding-type-list-*`, `settled-binding-type-object-*`,
  `settled-other-receipt-future-*`.

## Validation

- `tests/test_v2_review5.py`: the binding type as every non-string on every route and in a
  small unsigned receipt; every node of every statement, contract, revocation list and other
  acceptance set to another type never raises; the structural lookup test and its own
  positive and negative cases; every normative vector, help and version, and the command's
  tests under `python -OO`; space runs, the cut and the fold under simulated terminal widths
  80 to 200 with padding in every field; every output failure, in process and in real
  processes (`/dev/full`, a closed pipe, a closed descriptor); future-dated acceptances at
  their boundary; the documents.
- Full suite, every generator in `--check` mode, pyflakes.
