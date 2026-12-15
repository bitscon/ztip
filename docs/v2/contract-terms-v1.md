# ZTIP contract terms v1

Status: ZTIP 2.0 development draft.
Informative only: this document carries no identifiers of its own. What it requires is
held by the numbered rules of [acceptance rules](acceptance-rules.md#the-rules) and the
statements of [the receipt file](receipt-file.md), which name what it defines.
Schema: [`schemas/v2/contract-terms-v1.schema.json`](../../schemas/v2/contract-terms-v1.schema.json).
Code: `ContractTerms` in [`ztip/v2/model.py`](../../ztip/v2/model.py).

A repository's contract says which checks a completion answers, and at which level, before a
change may merge. A plane
publishes it in versions, numbered 1, 2, ...; a completion names the version it ran under by
the SHA-256 of the exact bytes the plane serves (`contract.digest`). These are the members
the acceptance rules read.

**The bytes.** The contract is a UTF-8 JSON document exactly as the plane serves it, read
with the strict JSON reader (no duplicate member names). Its digest is the SHA-256 of those
bytes; nothing is re-canonicalized. It is not part of the signed receipt. An offline
verifier is given the contract file as an input and compares its digest with the one the
completion names; the holder carries the file beside the receipt or fetches it from the
plane at the acceptance's `policy.uri` ([receipt file](receipt-file.md#the-contract-text)).
An offline verifier needs the text of the named version, and of the current version (the
one the acceptance's `currentContract` names) when they differ (R11, R12).

| Member | Required | Default | Meaning |
|---|---|---|---|
| `repository` | yes | | The repository this contract governs. |
| `repository.name` | yes | | Repository name, restricted characters ([identifiers](identifiers.md)). |
| `repository.uri` | yes | | The repository address the operator set when publishing: the address of the repository being judged, which the acceptance summary's `resourceUri` and, at level 2, the certificate's repository address equal; R7 and R22 refuse otherwise. |
| `repository.id` | no | | The hosting platform's fixed numeric repository id, as a string of 1 to 20 digits. Whenever it is present, at any level, R7 refuses a judged repository with another id. Required for level 2: R7 refuses a certificate whose repository id differs. |
| `repository.ownerId` | no | | The hosting platform's fixed numeric id of the repository's owner (organisation or user), as a string of 1 to 20 digits. Required for level 2: R7 refuses a certificate whose Source Repository Owner Identifier differs. |
| `requiredLevel` | no | `level-1` | The lowest level that lets a change merge: `early-warning`, `level-1` or `level-2` (R9). An early-warning receipt lets a change merge only when the contract says `early-warning` here, in so many words. Every screen and merge message that shows such a receipt says "Early warning: not proof". |
| `checks` | yes | | The checks a completion answers, each exactly once (R13). At most 256 (`MAX_CHECKS`). |
| `checks[].id` | yes | | Check id, restricted characters. |
| `checks[].definition` | yes | | `{"sha256": ...}` of the exact bytes of the check's definition. |
| `checks[].definition.sha256` | yes | | The lowercase hex SHA-256 of those bytes; the only member `definition` holds. |
| `forbiddenPaths` | no | none | Path patterns (below) the change may not touch, at most 256. Adding one tightens the contract (R11). |
| `allowedPaths` | no | no allow-list | When present, the only path patterns (below) the change may touch, at most 256. Removing or rewording one, or introducing the list, tightens the contract (R11). |
| `requireEnforcement` | no | `false` | When true, R21 refuses a completion without continuous runtime-enforcement evidence, which only a gate can write: a contract that sets it is unsatisfiable at level 2 for now, since a level-2 completion comes from the build server, not a gate, and R21 refuses any enforcement block from an issuer that is not a gate ([acceptance rules](acceptance-rules.md#runtime-enforcement-and-level-2)). Switching it on tightens the contract (R11). |
| `minIssuerProfile` | no | 1 | The lowest `issuer.profile` accepted (R20). |
| `nonceLifetimeMinutes` | no | 60 | How long a nonce stays valid, up to 1440 (24 hours) for long check runs (R18). |
| `level2` | for level 2 | no level-2 completion is allowed | Which signing identities a level-2 completion may have ([below](#level-2)). Without the block R26 allows no signer, and R28 and R30 read its members' defaults. |
| `level2.signers` | yes, in the block | | The signing workflows the operator approved, 1 to 8 (R26). |
| `level2.signers[].uri` | yes, in the block | | The workflow's identity exactly as the certificate's Build Signer URI gives it: `https://github.com/<workflow repository>/<path>@<ref>`. |
| `level2.signers[].digests` | yes, in the block | | The commit ids of that workflow the operator approved, 1 to 64 (`MAX_SIGNER_DIGESTS`). R26 refuses a certificate whose Build Signer Digest is not one of them. |
| `level2.triggers` | no | all four | The events a level-2 run may be triggered by: any of `pull_request`, `merge_group`, `push`, `workflow_dispatch` (R28). `pull_request_target` and `workflow_run` can never be listed. |
| `level2.runnerEnvironment` | no | `github-hosted` | Always `github-hosted`: self-hosted runners cannot reach level 2 (R27). |
| `level2.allowedSigningRoutes` | no | all three routes | The signing routes the licensee accepts for this repository: one to three of `plane-witnessed`, `github` and `public-good`, each at most once (R30). Absent, all three are accepted; the licensee narrows it by listing fewer. See below. |

**Closed, and failing closed.** The members of this table are the only ones a contract text
may hold, at every level: the top level, the `repository` block, each check, each check's
`definition`, the `level2` block and each signer. A member the table does not name (a
misspelt or look-alike name such as `allowedSigningRoute`, `allowedsigningroutes`, a name
with a Cyrillic letter, a trailing space or a zero-width space, or the member of an earlier
draft) and a value the table does not list (an unknown route, trigger or level, a number out
of its range, a value of another type, `null`) are refused: R0 refuses a contract text in hand
that does not match its schema with `CONTRACT_INVALID`, and a member that is there is never
read as absent. A member that is absent takes its default. The same holds for the text's
bytes: a contract that is not UTF-8 JSON as the receipt's lines are (RF-3 to RF-6, RF-9:
no byte order mark, no duplicate member names, printable ASCII member names) is refused with
`CONTRACT_INVALID`. Every fault of a contract text, in its bytes, its JSON or its schema, is
`CONTRACT_INVALID` and no other code, at stage 4 of the [stage
order](acceptance-rules.md#the-stages), beside any other code of that stage (a statement
outside its schema in the same receipt adds `STATEMENT_INVALID`). Each check's `id` appears
once in a contract: a contract listing one id twice, with the same definition or another, is
refused with `CONTRACT_INVALID`. Changing the repository's name, address or id counts as
tightening.

Integers (`minIssuerProfile`, `nonceLifetimeMinutes`) are JSON numbers written without a
fraction: `1.0` is refused.

A contract text is at most 1 MiB (`MAX_CONTRACT_BYTES`); a longer one is refused unread
(R0, `CONTRACT_INVALID`). The largest contract the schema allows is under 600 KiB.

## Which statements carry a repository id

The hosting platform's numeric repository id survives renames, so where it is known it is
compared, at every level.

| Where | Early warning and level 1 | Level 2 |
|---|---|---|
| Contract terms `repository.id` | optional; when present, R7 refuses a judged repository with another id | required (R7) |
| Gate-key enrollment | carries none: it lists repository names only | not used (no enrollment line) |
| Completion | carries none: it names the repository by name | carries none itself; the signing certificate carries it, and R7 refuses one other than the judged id |
| Acceptance | carries none: `resourceUri` is the address | the same |

A judged repository given without an id does not match a contract that has one: R7 refuses
it, so an auditor gives the id whenever the contract carries one.

## Level 2

A level-2 completion is issued by the build server: a trusted reusable workflow, pinned by
commit, on GitHub's hosted runners. The contract's `level2` block says which workflow, at
which commits, triggered by which events, may sign for this repository, and which signing
routes the licensee accepts. With no `level2` block, no level-2 completion is accepted for the repository
(R26, `SIGNER_NOT_ALLOWED`). The missing block is read as a block whose optional members are
absent: R28 allows the default triggers and R30 the default routes, so the missing block gives
that one code and no other. The repository's numeric id and owner id (`repository.id`, `repository.ownerId`)
are required at level 2: they survive renames, and R7 refuses a certificate that carries
other ones.

**Signing routes.** All three routes stay, and the licensee chooses which of them a
contract accepts; every receipt names its route (`issuer.signingRoute` in the completion):

| Route | Who stamps the signature | What it reveals publicly |
|---|---|---|
| `github` | GitHub's own signing instance (a certificate from GitHub's own certificate authority, with a signed timestamp; no public log) | nothing |
| `plane-witnessed` | the plane's level-2 witness key, after the plane checked the build's GitHub sign-in token itself and recorded it in a [witness statement](witness-v1.md) | nothing; the plane operator is trusted for the identity step, and the verdict says so |
| `public-good` | the public Sigstore instance (a Fulcio certificate and an entry in its public log) | forever: the organisation and repository names, both numeric ids, the workflow paths, the branch name, the commit id and a run link; nothing can remove a log entry |

The contract lists the routes it accepts in `level2.allowedSigningRoutes`. When the member is
absent (or the `level2` block is), the contract accepts all three routes; the licensee narrows
that by listing the routes it accepts. A licensee who does not want the repository's names and
commit ids published forever lists the routes without `public-good`. R30 refuses a completion
whose route the named contract does not list (`ROUTE_NOT_ALLOWED`). A list that is empty, names
a route twice or names any other value does not match the schema (R0, `CONTRACT_INVALID`). Removing a route from
the routes accepted (so listing fewer than all three where the member was absent), removing an
approved workflow or workflow commit, removing a trigger or removing the `level2` block
tightens the contract (R11); adding a route (or removing the member, which accepts all three),
a workflow commit or a trigger loosens it. `level2.signingRoute`, the one-route
member of earlier drafts, is refused like any member the table does not name (`CONTRACT_INVALID`).

## Path patterns

`forbiddenPaths` and `allowedPaths` hold path patterns, matched against a changed file's
path relative to the repository root, with `/` between segments:

- A pattern is one or more segments joined by `/`: no leading `/`, no empty segment, no
  segment made of dots only (`.`, `..`), no leading `-`. A segment uses ASCII letters,
  digits, `.`, `_`, `-`, `*` and `?` only (the `pathPattern` rule of
  [identifiers](identifiers.md)), and is at most 255 characters long.
- `*` matches any run of characters within one segment (never `/`); `?` matches exactly
  one character other than `/`; a segment that is exactly `**` matches zero or more whole
  segments. Every other character matches itself, case-sensitively. There are no character
  classes, braces or negations.
- A path is allowed when there is no allow-list or it matches at least one allowed
  pattern, and it matches no forbidden pattern.

No acceptance rule proves that a change honoured these lists: the completion does not
list the paths a change touched, so a verifier cannot check them from a receipt. The lists
are enforced, if at all, by the gate at run time and by the hosting platform's own branch
rules. In the acceptance rules they matter only when the contract changes (R11).

Examples: [`examples/v2/contracts/contract-terms-v7.json`](../../examples/v2/contracts/contract-terms-v7.json)
(level 1); `examples/v2/contracts/contract-terms-level-2.json` (level 2, `github` and `plane-witnessed`
listed) and `contract-terms-level-2-public-good.json` (level 2, `public-good` listed).
