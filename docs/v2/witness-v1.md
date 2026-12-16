# Predicate: ZTIP witness v1

Predicate type: `https://zerotrustintelligence.io/ztip/witness/v1`
Version: 1.0.0. Additions that old readers can ignore keep `/v1`; any breaking change is
`/v2`.
Schema: [`schemas/v2/witness-v1.schema.json`](../../schemas/v2/witness-v1.schema.json).
Status: ZTIP 2.0 development draft.
Informative only: this document carries no identifiers of its own. What it requires is
held by the numbered rules of [acceptance rules](acceptance-rules.md#the-rules) and the
statements of [the receipt file](receipt-file.md), which name what it defines.

## Purpose

On the level-2 `plane-witnessed` signing route there is no certificate. The build's signing
job composes the completion statement, asks GitHub for a sign-in token whose audience is
that statement's digest, and sends both to the plane. The plane checks the token itself:
its signature against GitHub's published keys, its issuer and expiry, and the claims a
certificate would carry (which repository, which signing workflow at which commit, which
runner, which trigger, which run). Only then does it sign the completion with its separate
level-2 witness key, and it records what it checked in this witness statement, signed with
the same key. The witness line travels in the receipt beside the completion
([receipt file](receipt-file.md#lines)), and the acceptance names it by digest.

What this route gives up is independence from the plane operator for the identity step:
the operator's plane vouches that the token was GitHub's. The completion says
`repository.binding.type` `plane-witnessed` and `issuer.signingRoute` `plane-witnessed`,
and a verifier prints the route. Neither the agent nor a developer can get such a token
without running the pinned workflow honestly, so the route still holds against level 2's
adversary.

## Subject

Exactly one subject: `{"digest": {"sha256": "<hex>"}}`, the SHA-256 of the completion
statement's exact payload bytes (the bytes inside the completion's envelope, not the line).

## Fields

| Field | Required | Meaning |
|---|---|---|
| `witness` | yes | Who witnessed. |
| `witness.id` | yes | The plane id, `urn:uuid:...`: the plane the verifier trusts (R31). |
| `witness.keyId` | yes | The id of the plane's level-2 witness public key ([key algorithms](verifier.md#key-algorithms)), which signs this line and the completion line. A verifier is given that key apart from the plane, like the acceptance key, and refuses a line whose `witness.keyId` is not exactly that key's id, its algorithm included (R31, `WITNESS_MISMATCH`); whether the key signed is the signature verifier's job (R2). |
| `token` | yes | The GitHub sign-in token the plane checked. The token itself is not kept in the receipt. |
| `token.issuer` | yes | `https://token.actions.githubusercontent.com` (R31). |
| `token.audience` | yes | `sha256:` and the SHA-256 of the completion statement's exact payload bytes: the token was issued for exactly this statement (R31). |
| `token.digest` | yes | `{"sha256": ...}` of the token's exact bytes, so the plane's record of it can be matched later. |
| `token.issuedAt` | yes | The token's issue time. |
| `token.expiresAt` | yes | The token's expiry. The plane witnessed it in between (R31). |
| `claims` | yes | The claims the plane checked in the token, under the names of the Fulcio certificate extensions that carry the same values. A verifier reads the level-2 signing identity from here (`CertificateIdentity.from_witness`) and judges it with the same rules as a certificate (R7, R26 to R30). |
| `claims.buildSignerUri` | yes | The signing workflow, `https://github.com/<workflow repository>/<path>@<ref>` (the token's `job_workflow_ref`). |
| `claims.buildSignerDigest` | yes | The commit of that workflow (`job_workflow_sha`). |
| `claims.runnerEnvironment` | yes | `github-hosted` or `self-hosted`; only `github-hosted` is accepted (R27). |
| `claims.sourceRepositoryUri` | yes | The repository's address. |
| `claims.sourceRepositoryDigest` | yes | The commit the run was for (`sha`). |
| `claims.sourceRepositoryRef` | yes | The ref the run was for (`ref`). |
| `claims.sourceRepositoryIdentifier` | yes | The repository's numeric id (`repository_id`). |
| `claims.sourceRepositoryOwnerIdentifier` | yes | The owner's numeric id (`repository_owner_id`). |
| `claims.buildTrigger` | yes | The event that started the run (`event_name`). |
| `claims.runInvocationUri` | yes | `<repository address>/actions/runs/<run id>/attempts/<attempt>`. |
| `witnessedOn` | yes | When the plane checked the token and signed, on its clock: within the token's lifetime, not before the completion's `issuedOn` and not after the acceptance's `timeVerified`, each with five minutes of skew (R31). |

Unknown fields are ignored, as the in-toto framework requires. Times and identifiers follow
the same rules as the other statements ([identifiers](identifiers.md)).

## Worked example

`examples/v2/witness-level-2-plane-witnessed.json`, the witness line of
`examples/v2/receipt-level-2-plane-witnessed.intoto.jsonl`. Its subject and audience are
computed from the completion's payload, and its token digest from a test-only stand-in for a
token in `examples/v2/material/`.
