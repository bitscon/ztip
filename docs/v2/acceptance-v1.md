# Acceptance: ZTIP profile v1 of the SLSA verification summary

Predicate type: `https://slsa.dev/verification_summary/v1` (SLSA v1.2), filled as this
profile says. No new predicate type.
Schema: [`schemas/v2/acceptance-v1.schema.json`](../../schemas/v2/acceptance-v1.schema.json).
Status: ZTIP 2.0 development draft.

## Purpose

The acceptance statement is line 3 of a receipt. The plane signs it with its acceptance key
after running the [acceptance rules](acceptance-rules.md). It names the completion (and the
enrollment, when there is one) by digest, so removing or swapping a line shows. This is the
SLSA pattern: the issuer signs evidence, and the verifier signs a summary that names the
evidence in `inputAttestations`.

The SLSA verification summary was chosen over the in-toto Simple Verification Result because
it is in an approved, tagged SLSA release.

As SLSA requires, a consumer accepts only specific signer and verifier pairs: here, the
plane's acceptance key and the plane id in `verifier.id`.

## Subject

The same single `gitTree` subject as the completion.

## Fields

| Field | Required | ZTIP value |
|---|---|---|
| `verifier` | yes | The plane that accepted. |
| `verifier.id` | yes | The plane id, `urn:uuid:...`: the completion's `plane.id`. |
| `verifier.version` | yes | Map of component to version, for example `{"zti-core": "2.0.0"}`. |
| `timeVerified` | yes | When the plane accepted. RFC 3339, UTC. The newest acceptance for a tree decides (R23). |
| `resourceUri` | yes | The repository address the operator set when publishing the contract. Never the gate's word. |
| `policy` | yes | The contract version the completion names. |
| `policy.uri` | yes | Where the plane serves that contract version. |
| `policy.digest` | yes | `{"sha256": ...}`: the completion's `contract.digest` (R22). |
| `inputAttestations` | yes | The lines this summary is about, each by the SHA-256 of its exact envelope bytes. |
| `inputAttestations[].name` | yes | `enrollment` (line 1, present at early warning and level 1) or `completion` (line 2, always). |
| `inputAttestations[].digest` | yes | `{"sha256": ...}` of that line's exact envelope bytes. |
| `verificationResult` | yes | `PASSED` only if every acceptance rule held and the completion said `PASSED`; otherwise `FAILED`. |
| `verifiedLevels` | yes | Exactly one value: `ZTIP_COMPLETION_EARLY_WARNING`, `ZTIP_COMPLETION_LEVEL_1` or `ZTIP_COMPLETION_LEVEL_2` (the completion's level) when `PASSED`; `FAILED` when refused. |
| `https://zerotrustintelligence.io/ztip/reasonCodes` | yes | The acceptance reason codes of every rule that refused. Empty exactly when `PASSED`. |
| `https://zerotrustintelligence.io/ztip/nonce` | yes | The completion's nonce. Lets an offline verifier check the nonce without the plane's records (R18). |

The two extension fields are named by URI, as the SLSA verification summary allows. Unknown
fields are ignored.

Wherever a screen shows a `ZTIP_COMPLETION_EARLY_WARNING` summary, it says
"Early warning: not proof".

## Worked example

[`examples/v2/acceptance-level-1-pass.json`](../../examples/v2/acceptance-level-1-pass.json),
the plane's summary for the level-1 pass example. Its digests are illustrative.
