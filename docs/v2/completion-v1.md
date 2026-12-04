# Predicate: ZTIP completion v1

Predicate type: `https://zerotrustintelligence.io/ztip/completion/v1`
Version: 1.0.0. Additions that old readers can ignore keep `/v1`, under the in-toto
rules; any breaking change is `/v2`.
Schema: [`schemas/v2/completion-v1.schema.json`](../../schemas/v2/completion-v1.schema.json).
Status: ZTIP 2.0 development draft.

## Purpose

The completion statement is line 2 of a receipt. It says: these checks, with these
definition digests, ran on exactly this git tree, under this contract version, with this
result, at this assurance level. It is signed by the party that ran the checks, never by
the agent whose work is being checked:

| Level | Signed by |
|---|---|
| `early-warning` | the gate key, held in the developer's own account (so readable by the agent: not proof) |
| `level-1` | the gate key, held by a gate service under a separate account the agent cannot read |
| `level-2` | a short-lived platform identity issued to a build workflow (Sigstore keyless) |

The statement travels base64-encoded inside a DSSE envelope with payload type
`application/vnd.in-toto+json`. Verifiers sign and hash exact bytes; nothing is
re-canonicalized.

## Subject

Exactly one subject: `{"digest": {"gitTree": "<hex>"}}`, with no `name`. A SHA-1
repository gives 40 lowercase hex characters, a SHA-256 repository 64, under the same
`gitTree` key, as the in-toto digest-set specification defines. `objectFormat` says which.
The two must agree and neither wins: a verifier refuses a length that disagrees with
`objectFormat` (rule R5). Other digest algorithms in the subject's digest set are ignored,
as in-toto requires of consumers; `gitTree` must be present and valid. The repository
lives in one place only, the predicate's `repository.name`.

**Known limit with common tools.** The in-toto Go library validates a `gitTree` digest as
20 bytes (40 hex, SHA-1), so its `Validate` fails on a SHA-256 tree subject although the
specification allows it; and some Sigstore clients accept only SHA-2 or SHA-3 digest names
in a subject, so they refuse one named only by `gitTree`. A verifier built on those tools
must read the subject itself. Details: [receipt file](receipt-file.md#known-limits-with-common-tools).

## Fields

| Field | Required | Meaning |
|---|---|---|
| `result` | yes | `PASSED` or `FAILED`. No `WARNED`: a completion either verified or did not. |
| `reasonCodes` | yes | Empty exactly when `PASSED`; otherwise one or more issuer codes (below). Every condition that is true is recorded. |
| `assurance` | yes | The level claimed and how the checks ran. |
| `assurance.level` | yes | `early-warning`, `level-1` or `level-2`. Never above the signing key's ceiling (R8). |
| `assurance.cleanCopy` | yes | True only if every check ran on a fresh copy of exactly the subject tree. Must be true at `level-1` and `level-2` (R16). |
| `issuer` | yes | Who ran the checks and signed. |
| `issuer.id` | yes | `zti-gate:<gate id>` for a key-signed issuer (early warning, level 1), or the workflow identity URI (level 2), which must be the identity the signing certificate was issued to (R7). |
| `issuer.profile` | yes | Integer version of the ZTIP issuer rules this issuer implements, starting at 1. A contract can set a minimum (R20). |
| `issuer.software` | yes | Map of component name to version label, for example `{"example-gate": "1.4.2"}`. Informational; names and labels use the restricted characters. |
| `repository` | yes | The repository the work belongs to. |
| `repository.name` | yes | Restricted characters ([identifiers](identifiers.md)). Copied from the binding, never typed by the issuer. |
| `repository.binding` | yes | Where the name came from. |
| `repository.binding.type` | yes | `plane-enrollment` (the name is one the gate-key enrollment lists) or `oidc-certificate` (the name comes from the platform certificate). |
| `repository.binding.digest` | with `plane-enrollment` | `{"sha256": ...}` of the exact envelope bytes of line 1, the enrollment this gate signed under. |
| `objectFormat` | yes | `sha1` or `sha256`: the repository's git object format. |
| `contract` | yes | The contract version the checks were run under. |
| `contract.version` | yes | The plane's label for that version, for display, in the version-label characters of [identifiers](identifiers.md). The digest is authoritative. |
| `contract.digest` | yes | `{"sha256": ...}` of the exact bytes of that contract version as the plane serves it ([receipt file](receipt-file.md#the-contract-text)). |
| `checks` | yes | One entry per check run. One or more when `PASSED` (R15). |
| `checks[].id` | yes | The check's id, restricted characters. |
| `checks[].definition` | yes | An in-toto resource descriptor for the exact bytes of the check's definition. |
| `checks[].definition.digest` | yes | Digests of the definition. |
| `checks[].definition.digest.sha256` | yes | SHA-256 of the exact definition bytes. Must equal the contract's digest for this check id; every check must be one of the named contract's (R13). |
| `checks[].definition.digest.gitBlob` | with `base-revision` | The git blob id of the definition in the base revision. |
| `checks[].definition.annotations` | yes | Where the definition came from. |
| `checks[].definition.annotations.source` | yes | `contract` or `base-revision`. Never the tree under test (R14). |
| `checks[].definition.annotations.baseCommit` | with `base-revision` | The base commit the definition was read from. |
| `checks[].result` | yes | `PASSED`, `FAILED` or `UNAVAILABLE`. |
| `checks[].outputDigest` | no | `{"sha256": ...}` of the captured output, if it was kept. A verifier given the output checks it (R25). |
| `nonce` | yes | 32 random bytes, base64url without padding, issued by the plane for this repository and tree, single use (R18). |
| `plane` | yes | The plane that issued the nonce and the contract. |
| `plane.id` | yes | The plane's stable id, `urn:uuid:...`. Survives key rotation and address changes. Must be the plane the verifier trusts (R18). |
| `enforcement` | when the contract requires runtime enforcement | Liveness evidence written by the enforcement point itself, which is the issuing gate (R21). |
| `enforcement.session` | yes, in the block | The id of the agent's work session, restricted characters. The plane mints the session when the work starts and records the start on its own clock; the acceptance repeats the id and that start. |
| `enforcement.coveredFrom` | yes, in the block | Start of the window the enforcement point was live for. Must be at or before the plane-recorded session start and at or before `startedOn`. |
| `enforcement.coveredTo` | yes, in the block | End of that window. Must be at or after `finishedOn`, so the session is covered to the end of the check run. |
| `enforcement.gaps` | yes, in the block | How many gaps in liveness were seen, a JSON integer. Must be 0. |
| `enforcement.evidenceDigest` | yes, in the block | `{"sha256": ...}` of the liveness evidence. |
| `executorClaim` | yes | What the agent said about its own work: `succeeded`, `failed` or `none`. Recorded, never evidence. |
| `startedOn` | yes | When the first check started. RFC 3339, UTC, `Z` suffix. |
| `finishedOn` | yes | When the last check finished. |
| `issuedOn` | yes | When the statement was signed. `startedOn` <= `finishedOn` <= `issuedOn`, and `issuedOn` lies between the plane's nonce issue time and the plane's `timeVerified`, with five minutes of skew (R19). The gate's clock is never trusted on its own. |

Unknown fields are ignored, as the in-toto framework requires.

Times are RFC 3339 in UTC with a `Z` suffix and ASCII digits; at most six fraction digits
(more is refused, never truncated); no leap second. Integers (`issuer.profile`,
`enforcement.gaps`) are JSON numbers written without a fraction: `1.0` is refused.

**The work window and its limit.** When the contract requires runtime enforcement, the
receipt covers the agent's work session from the moment the plane minted it to the end of
the check run. Work done before the session started is not covered by any receipt: the
plane cannot speak for a time before it knew of the session. Nothing sets a shortest
session: a session opened a second before the checks ran is accepted. The verdict therefore
prints the covered window, from the plane-recorded session start to `finishedOn`, so a
reader sees how long enforcement was shown to be in place; a short window proves little
about how the change was made.

## Issuer reason codes

Written by the issuer into a `FAILED` completion:

| Code | Meaning |
|---|---|
| `VERIFY_FAILED` | A required check ran and did not pass. |
| `VERIFY_UNAVAILABLE` | A required check could not be run at all. |
| `ACTION_FAILED` | The work itself failed before verification. |
| `COMPLETION_UNVERIFIED` | A required check was satisfied only by the executor's word. |
| `NO_CHECKS_DEFINED` | The contract defines no check, so nothing can be verified. |
| `CONTRACT_UNENFORCEABLE` | The contract asks for something this issuer cannot enforce. |
| `ENFORCEMENT_NOT_CONTINUOUS` | The enforcement point was not live for the whole work window. |

The acceptance codes a verifier writes are in [acceptance-rules.md](acceptance-rules.md).

## Worked examples

- [`examples/v2/completion-level-1-pass.json`](../../examples/v2/completion-level-1-pass.json):
  a level-1 pass.
- [`examples/v2/completion-level-1-refusal.json`](../../examples/v2/completion-level-1-refusal.json):
  the lint check failed; the gate signs the failure and the plane files it with a `FAILED`
  summary.

Every digest in them is computed from bytes in `examples/v2/`, and each is the payload of
a line in a worked receipt file ([receipt file](receipt-file.md#worked-examples)). Only
the git trees and nonces are made up. A test validates both against the schema.
