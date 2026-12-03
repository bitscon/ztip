# ZTIP contract terms v1

Status: ZTIP 2.0 development draft.
Schema: [`schemas/v2/contract-terms-v1.schema.json`](../../schemas/v2/contract-terms-v1.schema.json).
Code: `ContractTerms` in [`ztip/v2/model.py`](../../ztip/v2/model.py).

A repository's contract says what a completion must show before a change may merge. A plane
publishes it in versions; a completion names the version it ran under by the SHA-256 of the
exact bytes the plane serves (`contract.digest`). These are the members the acceptance
rules read. An offline verifier needs the text of the named version, and of the current
version when they differ (R12).

| Member | Required | Default | Meaning |
|---|---|---|---|
| `repository` | yes | | The repository this contract governs. |
| `repository.name` | yes | | Repository name, restricted characters ([identifiers](identifiers.md)). |
| `repository.uri` | no | | The repository address the operator set when publishing. The acceptance summary's `resourceUri` must equal it, and at level 2 so must the certificate's repository address (R7, R22). |
| `repository.id` | no | | The hosting platform's fixed numeric repository id. Required for level 2: the certificate's repository id must equal it (R7). |
| `requiredLevel` | no | `level-1` | The lowest level that lets a change merge: `early-warning`, `level-1` or `level-2` (R9). An early-warning receipt lets a change merge only when the contract says `early-warning` here, in so many words. Every screen and merge message that shows such a receipt says "Early warning: not proof". |
| `checks` | yes | | The checks a completion must answer, each exactly once (R13). |
| `checks[].id` | yes | | Check id, restricted characters. |
| `checks[].definition` | yes | | `{"sha256": ...}` of the exact bytes of the check's definition. |
| `forbiddenPaths` | no | none | Path patterns the change may not touch. Adding one tightens the contract (R11). |
| `allowedPaths` | no | no allow-list | When present, the only path patterns the change may touch. Removing or rewording one, or introducing the list, tightens the contract (R11). |
| `requireEnforcement` | no | `false` | When true, the completion must carry continuous runtime-enforcement evidence (R21). Switching it on tightens the contract (R11). |
| `minIssuerProfile` | no | 1 | The lowest `issuer.profile` accepted (R20). |
| `nonceLifetimeMinutes` | no | 60 | How long a nonce stays valid, up to 1440 (24 hours) for long check runs (R18). |

Any other member is allowed in the document, but a current version that carries one counts
as tightening every older version: a rule that does not know what a member means cannot tell
whether it loosens or tightens, so it fails closed.

Example: [`examples/v2/contracts/contract-terms-v7.json`](../../examples/v2/contracts/contract-terms-v7.json).
