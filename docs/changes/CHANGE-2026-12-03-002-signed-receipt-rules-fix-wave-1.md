# Change Record

- **Date:** 2026-12-03
- **Type:** spec + code (rules, verdict, schemas, examples)
- **Scope:** ZTIP 2.0 development; nothing released

## Why

An independent review of the ZTIP 2.0 statements and rules found that results over a
refused receipt could still be called accepted, that a subset of rules could be called
accepted, that some rules raised on attacker-chosen types, and that several inputs were
taken on the receipt's own word (the repository, the plane, the gate's times, which
contract version is current). This change fixes each at the root.

## What changed

**One verdict.** `ztip/v2/verdict.py`: `evaluate()` runs every rule in the rule table
against one input bundle, requires exactly one result per rule id, and returns ACCEPTED only
when every rule held, the completion and the acceptance both say `PASSED` and the newest
acceptance for the tree passed. A rule not checked gives "not accepted" or, when the caller
asks, "partial"; never accepted. `rules.accepted()` is removed. The three signature rules
still refuse, so no receipt is accepted until the signature verifier exists.

**Required inputs.** The repository being judged and the expected plane id are required.
Every statement and contract text must name that repository and that plane.

**Rule R0 and strict reading.** `ztip/v2/schema.py` applies the schemas (shipped in the
package as `ztip/v2/schemas/`, kept equal to `schemas/v2/` by `scripts/sync-package-schemas.py`
and a test) with no dependency; a corpus test proves it agrees with `jsonschema`.
`ztip/v2/jsonio.py` refuses duplicate member names and other ambiguous JSON.
`ztip/v2/receipt.py` reads receipt files: lines end with one LF, a line digest is SHA-256
of the line without the LF, lines are found by predicate type.

**Rules.** Times are judged against the plane's nonce issue time and `timeVerified`; keys
at `timeVerified`. R13 refuses results for checks the contract does not have and a pass
under a contract with none. R21 covers the work session the plane minted. R11 and R12 take
the current version from the plane. Tightening sees unknown members at every level. The
identifier rule admits `org/.github` and refuses `$ ( ) ; & '` in every identifier field,
URIs and version labels included. No rule raises on any JSON value (property test).

**Schemas and documents.** Acceptance codes `STATEMENT_INVALID`, `CHECK_NOT_IN_CONTRACT`,
`COMPLETION_FAILED`, `TREE_DECIDED_FAILED`; acceptance extensions `nonceIssuedOn`,
`currentContract`, `session`; `inputAttestations[].uri`; contract `repository.uri`
required; stricter times; new `docs/v2/receipt-file.md` (line format, strict JSON,
signatures, contract bytes, known limits with common tools); path pattern syntax in
`docs/v2/contract-terms-v1.md`.

**Examples.** `scripts/build-v2-examples.py` writes every v2 example with computed
digests, plus two receipt files signed with the RFC 8032 test-vector keys (test-only).
Example software names are neutral.

## Validation

- `python -m pytest tests/` green.
- `python3 scripts/validate-examples.py` green (1.0-draft examples unchanged).
- `scripts/generate-identifier-schema.py --check`, `scripts/sync-package-schemas.py --check`
  and `scripts/build-v2-examples.py --check` current.
- `pyflakes` clean on `ztip/`, `tests/` and `scripts/`.
