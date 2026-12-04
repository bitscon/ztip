# Change Record

- **Date:** 2026-12-03
- **Type:** spec + code (statements, rules, verdict, schemas, examples)
- **Scope:** ZTIP 2.0 development; nothing released

## Why

Level 2 receipts are issued by the build server: a trusted reusable workflow, pinned by
commit, on GitHub's hosted runners, signing with a short-lived platform identity. The
protocol needed the contract terms that say which signing identity a repository accepts,
the completion fields that name the run and the signing route, a record for the route on
which the plane itself checks the build's sign-in token, and rules over the signing
identity that a level-2 receipt cannot be accepted without.

## What changed

**Contract terms.** `repository.ownerId`, and a `level2` block: `signers` (each signing
workflow's identity URI and the workflow commits the operator approved), `triggers`
(default `pull_request`, `merge_group`, `push`, `workflow_dispatch`),
`runnerEnvironment` (always `github-hosted`) and `signingRoute`. The route is per
repository: `github` (GitHub's own signing instance), `plane-witnessed` (the plane's
level-2 witness key) or `public-good` (the public Sigstore instance). With no route named,
`github` or `plane-witnessed` is accepted; `public-good` only when the contract says so.
Removing an approved signer or commit, removing a trigger, changing the route or removing
the block tightens the contract (R11).

**Completion.** At level 2: `issuer.signingRoute` (every receipt names its route) and
`source` (`commit`, `ref`, `run` with `id` and `attempt`); binding type `plane-witnessed`
beside `oidc-certificate`. A new identifier kind for git refs.

**Witness statement** (`https://zerotrustintelligence.io/ztip/witness/v1`): on the
`plane-witnessed` route, signed by the plane's witness key, it records the token the plane
checked (issuer, audience bound to the completion's payload digest, token digest, times)
and the claims it checked, under the names of the Fulcio certificate extensions.

**Acceptance.** `.../ztip/run` (the run the plane bound the nonce to); `witness` as an input
attestation name.

**Receipt file.** A level-2 completion on a certificate route travels as a Sigstore bundle
(v0.3) holding its envelope; the reader unwraps it. A witness line is a fourth known kind.

**Rules.** `CertificateIdentity` carries the certificate claims (or is read from the witness
line). R7 compares the owner id at level 2. New rules R26 (signer, `SIGNER_NOT_ALLOWED`),
R27 (hosted runner, `RUNNER_NOT_HOSTED`), R28 (trigger, `TRIGGER_NOT_ALLOWED`), R29 (run and
source, `RUN_MISMATCH`, `SUBJECT_MISMATCH`), R30 (signing route, `SIGNING_ROUTE_NOT_ALLOWED`)
and R31 (witness line, `WITNESS_MISMATCH`), part of the one verdict: without the
certificate's claims they refuse, so a level-2 receipt is never accepted without them. The
certificate chain and witness signature checks stay in R2, a declared stub.

**Documents and examples.** `docs/v2/witness-v1.md`; level-2 sections in the contract terms,
completion, acceptance, receipt-file and rule documents, with known limits for implementers
from a private test of the Sigstore libraries. Worked examples: one level-2 pass per route
and one refusal, every digest computed, neutral names (`example-org/example-repo`).

## Validation

- `python -m pytest tests/` green; new tests in `tests/test_v2_level2.py`.
- `python3 scripts/validate-examples.py` green.
- `scripts/generate-identifier-schema.py --check`, `scripts/sync-package-schemas.py --check`
  and `scripts/build-v2-examples.py --check` current.
- `pyflakes` clean on `ztip/`, `tests/` and `scripts/`.
