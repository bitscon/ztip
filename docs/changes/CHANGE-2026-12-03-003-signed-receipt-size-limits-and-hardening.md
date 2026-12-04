# Change Record

- **Date:** 2026-12-03
- **Type:** spec + code (reader, rules, verdict, schemas)
- **Scope:** ZTIP 2.0 development; nothing released

## Why

A second independent review of the ZTIP 2.0 statements and rules found one way to make a
verifier slow before any signature is checked (a quadratic uniqueness check with no size
bound) and seven smaller gaps: an unread session record, a time rule that held without the
verifier's clock, a repository id ignored at level 1, three strict-JSON gaps, non-in-toto
lines refusing a whole receipt, a contract version that could pair a digest with unrelated
terms, and a work window that was short without saying so.

## What changed

**Size limits.** `ztip/v2/limits.py` holds every cap. The receipt reader refuses a file
over 2 MiB, more than 16 lines or a line over 512 KiB before parsing any JSON, with the new
acceptance code `RECEIPT_TOO_LARGE` (rule R1); an envelope with more than 16 signature
entries is refused the same way; a contract text over 1 MiB is refused unread (R0). Every
array in every v2 schema has a `maxItems` (checks 256, path patterns 256, enrolled
repositories 256, completion reason codes 7, acceptance reason codes 64) and every string a
`maxLength`; version maps and digest sets have a `maxProperties`. Uniqueness is checked in
linear time (`schema.all_unique`), a pattern is never run over a string longer than its
`maxLength`, and rules R13 and R25 index results once.

**Rules.** R21 refuses a plane session record that is not for the judged repository and the
expected plane. R19 is not checked without the verifier's clock, so the verdict cannot be
accepted without it. R7 compares the judged repository's numeric id wherever a contract
carries one, at every level.

**Strict JSON.** A number that does not round-trip to a finite value is refused (`1e400`,
an underflow to zero, an integer outside +-(2^53 - 1)); the depth limit counts arrays and
objects exactly (64 read, 65 refused) in the reader and the schema validator alike; two
member names equal after case folding are refused.

**Lines of other media types.** A line whose envelope payload type is not in-toto's is
ignored and its payload never read, so it cannot count as any ZTIP statement; a payload
type that spells the in-toto type another way is refused.

**Contract versions.** `ContractVersion.from_bytes` is the only public constructor; the
digest and the terms always come from the same bytes; instances are read-only.

**Work window.** The verdict carries the covered window, from the plane-recorded session
start to the end of the check run, and prints it with its length; the documents say a
short window proves little.

## Validation

- `python -m pytest tests/` green; new tests in `tests/test_v2_size_limits.py` (including
  hostile documents at the caps judged within a time budget) and `tests/test_v2_hardening.py`.
- `python3 scripts/validate-examples.py` green.
- `scripts/generate-identifier-schema.py --check`, `scripts/sync-package-schemas.py --check`
  and `scripts/build-v2-examples.py --check` current.
- `pyflakes` clean on `ztip/`, `tests/` and `scripts/`.
