# Predicate: ZTIP completion v1

Predicate type: `https://zerotrustintelligence.io/ztip/completion/v1`
Version: 1.0.0. Additions that old readers can ignore keep `/v1`, under the in-toto
rules; any breaking change is `/v2`.
Schema: [`schemas/v2/completion-v1.schema.json`](../../schemas/v2/completion-v1.schema.json).
Status: ZTIP 2.0 development draft.
Informative only: this document carries no identifiers of its own. What it requires is
held by the numbered rules of [acceptance rules](acceptance-rules.md#the-rules) and the
statements of [the receipt file](receipt-file.md), which name what it defines.

## Purpose

The completion statement is line 2 of a receipt. It says: these checks, with these
definition digests, ran on exactly this git tree, under this contract version, with this
result, at this assurance level. It is signed by the party that ran the checks, never by
the agent whose work is being checked:

| Level | Signed by |
|---|---|
| `early-warning` | the gate key, held in the developer's own account (so readable by the agent: not proof) |
| `level-1` | the gate key, held by a gate service under a separate account the agent cannot read |
| `level-2` | a short-lived platform identity issued to a build workflow (Sigstore keyless, on the `github` or `public-good` route), or the plane's level-2 witness key after the plane checked the build's sign-in token itself (the `plane-witnessed` route) |

The statement travels base64-encoded inside a DSSE envelope with payload type
`application/vnd.in-toto+json`. Verifiers sign and hash exact bytes; nothing is
re-canonicalized.

## Subject

Exactly one subject: `{"digest": {"gitTree": "<hex>"}}`, with no `name`. A SHA-1
repository gives 40 lowercase hex characters, a SHA-256 repository 64, under the same
`gitTree` key, as the in-toto digest-set specification defines. `objectFormat` says which.
The two agree, and neither wins: a verifier refuses a length that disagrees with
`objectFormat` (rule R5). Other digest algorithms in the subject's digest set are ignored,
as in-toto requires of consumers; a subject without a valid `gitTree` is refused. The repository
lives in one place only, the predicate's `repository.name`.

**Known limit with common tools.** The in-toto Go library validates a `gitTree` digest as
20 bytes (40 hex, SHA-1), so its `Validate` fails on a SHA-256 tree subject although the
specification allows it; and some Sigstore clients accept only SHA-2 or SHA-3 digest names
in a subject, so they refuse one named only by `gitTree`. A verifier built on those tools
reads the subject itself (RF-8). Details: [receipt file](receipt-file.md#known-limits-with-common-tools).

## Fields

| Field | Required | Meaning |
|---|---|---|
| `result` | yes | `PASSED` or `FAILED`. No `WARNED`: a completion either verified or did not. |
| `reasonCodes` | yes | Empty exactly when `PASSED`; otherwise one or more issuer codes (below). Every condition that is true is recorded. |
| `assurance` | yes | The level claimed and how the checks ran. |
| `assurance.level` | yes | `early-warning`, `level-1` or `level-2`. Never above the signing key's ceiling (R8). |
| `assurance.cleanCopy` | yes | True only if every check ran on a fresh copy of exactly the subject tree. At `level-1` and `level-2` it is true, or R16 refuses. |
| `assurance.checkCopy` | yes | How the copies the checks ran on were made: `per-check` (each check ran on its own fresh copy of the subject tree) or `per-run` (the checks of one run shared one copy, so a check could change what a later check saw). Only `per-check` may carry `cleanCopy` true: a completion with `cleanCopy` true and `checkCopy` `per-run` does not match the schema (`STATEMENT_INVALID`, R0). |
| `issuer` | yes | Who ran the checks and signed. |
| `issuer.id` | yes | `zti-gate:<gate id>` for a key-signed issuer (early warning, level 1), or the workflow identity URI (level 2), the identity the signing certificate was issued to; R7 refuses any other. |
| `issuer.profile` | yes | Integer version of the ZTIP issuer rules this issuer implements, starting at 1. A contract can set a minimum (R20). |
| `issuer.software` | yes | Map of component name to version label, for example `{"example-gate": "1.4.2"}`. Informational; names and labels use the restricted characters. |
| `issuer.signingRoute` | at `level-2` | Who stamped the build server's signature: `github` (GitHub's own signing instance), `plane-witnessed` (the plane's level-2 witness key) or `public-good` (the public Sigstore instance). R30 refuses a route the contract does not allow, and one other than the route whose trust root verified the identity. |
| `repository` | yes | The repository the work belongs to. |
| `repository.name` | yes | Restricted characters ([identifiers](identifiers.md)). Copied from the binding, never typed by the issuer. |
| `repository.binding` | yes | Where the name came from. |
| `repository.binding.type` | yes | `plane-enrollment` (the name is one the gate-key enrollment lists), `oidc-certificate` (level 2: the name comes from the platform certificate) or `plane-witnessed` (level 2: the name comes from the build's sign-in token, which the plane checked and recorded in the [witness statement](witness-v1.md)). |
| `repository.binding.digest` | with `plane-enrollment` | `{"sha256": ...}` of the exact envelope bytes of line 1, the enrollment this gate signed under. |
| `objectFormat` | yes | `sha1` or `sha256`: the repository's git object format. |
| `contract` | yes | The contract version the checks were run under. |
| `contract.version` | yes | The plane's label for that version, for display, in the version-label characters of [identifiers](identifiers.md). The digest is authoritative. |
| `contract.digest` | yes | `{"sha256": ...}` of the exact bytes of that contract version as the plane serves it ([receipt file](receipt-file.md#the-contract-text)). |
| `checks` | yes | One entry per check run. One or more when `PASSED` (R15). |
| `checks[].id` | yes | The check's id, restricted characters. |
| `checks[].definition` | yes | An in-toto resource descriptor for the exact bytes of the check's definition. |
| `checks[].definition.digest` | yes | Digests of the definition. |
| `checks[].definition.digest.sha256` | yes | SHA-256 of the exact definition bytes. R13 refuses a digest other than the contract's for this check id, and a check the named contract does not have. |
| `checks[].definition.digest.gitBlob` | with `base-revision` | The git blob id of the definition in the base revision. |
| `checks[].definition.annotations` | yes | Where the definition came from. |
| `checks[].definition.annotations.source` | yes | `contract` or `base-revision`. Never the tree under test (R14). |
| `checks[].definition.annotations.baseCommit` | with `base-revision` | The base commit the definition was read from. |
| `checks[].result` | yes | `PASSED`, `FAILED` or `UNAVAILABLE`. |
| `checks[].outputDigest` | no | `{"sha256": ...}` of the captured output, if it was kept. A verifier given the output checks it (R25). |
| `nonce` | yes | 32 random bytes, base64url without padding, issued by the plane for this repository and tree, single use (R18). |
| `plane` | yes | The plane that issued the nonce and the contract. |
| `plane.id` | yes | The plane's stable id, `urn:uuid:...`. Survives key rotation and address changes. The plane the verifier trusts; R18 refuses any other. |
| `enforcement` | when the contract requires runtime enforcement | Liveness evidence written by the enforcement point itself, which is the issuing gate (R21). |
| `enforcement.session` | yes, in the block | The id of the agent's work session, restricted characters. The plane mints the session when the work starts and records the start on its own clock; the acceptance repeats the id and that start. |
| `enforcement.coveredFrom` | yes, in the block | Start of the window the enforcement point was live for: at or before the plane-recorded session start and at or before `startedOn`, or R21 refuses. |
| `enforcement.coveredTo` | yes, in the block | End of that window: at or after `finishedOn`, so the session is covered to the end of the check run, or R21 refuses. |
| `enforcement.gaps` | yes, in the block | How many gaps in liveness were seen, a JSON integer: 0, or R21 refuses. |
| `enforcement.evidenceDigest` | yes, in the block | `{"sha256": ...}` of the liveness evidence. |
| `source` | at `level-2` | The commit the build server checked out and the run that signed. Absent below level 2. |
| `source.commit` | at `level-2` | The commit id of the event that started the run, which the certificate names (Source Repository Digest); the subject is its tree (R29). |
| `source.ref` | at `level-2` | The git ref of that event, for example `refs/pull/7/merge`; R29 refuses any ref but the certificate's Source Repository Ref. |
| `source.run` | at `level-2` | The run: `{"id": "<digits>", "attempt": <integer>}`, the platform's run id and attempt. R29 refuses any run but the one the certificate names and the plane bound the nonce to, and a partial re-run. |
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

## Level 2: completions the build server issues

A level-2 completion is issued by a trusted reusable workflow on GitHub's hosted runners,
never by the agent or a developer's machine. It names its signing route in
`issuer.signingRoute`, so every receipt names its route, and carries `source`: the commit
and ref the run was for, and the run's id and attempt. Its `repository.binding.type` is
`oidc-certificate` on the `github` and `public-good` routes and `plane-witnessed` on the
`plane-witnessed` route; there is no enrollment line. `assurance.cleanCopy` is true and
`assurance.checkCopy` is `per-check` (each check ran on a fresh runner holding exactly the tree). The rules that judge the signing
identity are R7 and R26 to R31 ([acceptance rules](acceptance-rules.md)); which routes a
repository accepts is its contract's `level2.allowedSigningRoutes`
([contract terms](contract-terms-v1.md#level-2)).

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
| `LEFTOVERS_REMAIN` | Something a check left behind (a process, or a file outside its copy) was still there after the check ended, so it could reach a later check or the result. |
| `SERVICE_MANAGER_REACHABLE` | A check could reach the host's service manager, through which it could start work that outlives the check. |
| `TOO_MANY_ENTRIES` | Something the issuer has to read whole to decide held more entries than the issuer's cap, so it was not read and the result is not trusted. |

The acceptance codes a verifier writes are in [acceptance-rules.md](acceptance-rules.md).

## Worked examples

- [`examples/v2/completion-level-1-pass.json`](../../examples/v2/completion-level-1-pass.json):
  a level-1 pass.
- [`examples/v2/completion-level-1-refusal.json`](../../examples/v2/completion-level-1-refusal.json):
  the lint check failed; the gate signs the failure and the plane files it with a `FAILED`
  summary.
- `examples/v2/completion-level-2-github.json`, `-public-good.json` and
  `-plane-witnessed.json`: one level-2 pass per signing route.
- `examples/v2/completion-level-2-refusal.json`: a level-2 completion signed on the
  `public-good` route under a contract that does not list it; the plane refused it
  (`ROUTE_NOT_ALLOWED`).

Every digest in them is computed from bytes in `examples/v2/`, and each is the payload of
a line in a worked receipt file ([receipt file](receipt-file.md#worked-examples)). Only
the git trees and nonces are made up. A test validates both against the schema.
