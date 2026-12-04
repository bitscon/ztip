# Change Record

- **Date:** 2026-12-04
- **Type:** code + spec (signature rules, offline verifier command, revocation list)
- **Scope:** ZTIP 2.0 development; nothing released

## Why

The acceptance rules could not accept any receipt: the three signature rules were refusing
stubs. A holder of a receipt needs a verifier that checks the signatures under trust anchors
obtained apart from the plane, says plainly what it could not check, and never needs the
network.

## What changed

**Signatures.** `ztip/v2/signatures.py`: Ed25519 over the DSSE pre-authentication encoding,
verified with the `cryptography` package, the package's one runtime dependency (justified in
`pyproject.toml`). Key files are PEM or base64 of 32 bytes; a key's id is `SHA256:<hex>`.
Every signature entry is tried against the role's key; the `keyid` is never read. No
Ed25519 implementation of its own is in the package; the published RFC 8032 test keys sign
only in `scripts/`.

**R2, R3, R22.signature** are real. Roles per line: the enrollment and the acceptance by the
plane's acceptance key; the completion by the gate key the verified enrollment names, by the
plane's witness key (`plane-witnessed`), or by a certificate (`oidc-certificate`); the
witness line by the witness key. A valid signature by the wrong role is refused. R3 judges the
gate key's window and, with the plane's signed revocation list, the gate key's or witness
key's revocation at `timeVerified`.

**Revocation list.** New predicate `https://zerotrustintelligence.io/ztip/revocations/v1`,
its schema, document, limits and a worked example. Without a list the verdict says
"revocation not checked" and is `PARTIAL`, never `ACCEPTED`.

**Level 2 certificate routes.** `ztip/v2/certificates.py` reads the certificate's claims from
the completion's Sigstore bundle, and on the `public-good` route has the bundle verified by
the Sigstore library (optional extra `ztip[sigstore]`): chain, certificate timestamp, log
entry, signature. ZTIP's own rules then judge payload type, statement, subject and the
certificate's claims. The `github` route (timestamp-only bundles) is reported "not checked:
needs the timestamp-capable helper", and the verdict is `INCOMPLETE` even when a partial
verdict is asked for.

**The verdict** takes `TrustAnchors` (the plane's acceptance key, its witness key, Sigstore
trust roots by route) and the revocation list's bytes.

**Command.** `ztip verify-receipt`: inputs as files and flags, the acceptance key pinned by
its id; output in plain words or `--json` with the verdict, level, route, signers, covered
window, every rule's result and everything not checked; exit codes 0 accepted, 1 refused, 2
bad input, 3 incomplete, 4 partial. It never uses the network and writes nothing but its
report. `ztip verify` is unchanged. `docs/v2/verifier.md`; the README says how to install the
verifier from the public index pinned by hash.

**Test support** (in `scripts/`, never in the package): an in-process stand-in for a Sigstore
instance that opens no socket, and a receipt builder signing with the published test keys.
The suite blocks the network for every test.

## Validation

- `python -m pytest tests/` green; new tests in `tests/test_v2_signatures.py` and
  `tests/test_v2_verify_receipt.py` (red on the previous commit: the modules do not exist).
- The two real bundles of the public proof run were checked offline outside the
  repository (`ZTIP_REAL_BUNDLES`): the public-good one verifies through the Sigstore library
  and is refused with one payload byte changed; the GitHub-instance one is read and reported
  as needing the timestamp-capable helper. They name a test repository and account, so they
  are not committed.
- Example generators in `--check` mode, `scripts/validate-examples.py` and `pyflakes` clean.
