# Acceptance: ZTIP profile v1 of the SLSA verification summary

Predicate type: `https://slsa.dev/verification_summary/v1` (SLSA v1.2), filled as this
profile says. No new predicate type.
Schema: [`schemas/v2/acceptance-v1.schema.json`](../../schemas/v2/acceptance-v1.schema.json).
Status: ZTIP 2.0 development draft.
Informative only: this document carries no identifiers of its own. What it requires is
held by the numbered rules of [acceptance rules](acceptance-rules.md#the-rules) and the
statements of [the receipt file](receipt-file.md), which name what it defines.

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
| `verifier.id` | yes | The plane id, `urn:uuid:...`: the completion's `plane.id`, and the plane the verifier trusts (R22). |
| `verifier.version` | yes | Map of component to version label, for example `{"example-plane": "3.1.0"}`. |
| `timeVerified` | yes | When the plane accepted, on the plane's clock. RFC 3339, UTC. The newest acceptance for a tree decides (R23); the key's enrollment is judged at this time (R3); the completion's `issuedOn` may not be later, beyond the skew (R19). |
| `resourceUri` | yes | The repository address the operator set when publishing the contract, which is the address of the repository being judged (R22). Never the gate's word. |
| `policy` | yes | The contract version the completion names. |
| `policy.uri` | yes | Where the plane serves that contract version. |
| `policy.digest` | yes | `{"sha256": ...}`: the completion's `contract.digest` (R22). |
| `inputAttestations` | yes | The lines this summary is about, each by the SHA-256 of its exact envelope bytes. |
| `inputAttestations[].name` | yes | `enrollment` (line 1, present at early warning and level 1), `completion` (line 2, always) or `witness` (the witness line, on the level-2 `plane-witnessed` route). |
| `inputAttestations[].digest` | yes | `{"sha256": ...}` of that line's exact bytes, without the LF ([receipt file](receipt-file.md#lines)). |
| `inputAttestations[].uri` | no | Where the plane serves that statement, as SLSA recommends. Informational: the digest decides. |
| `verificationResult` | yes | `PASSED` only if every acceptance rule held and the completion said `PASSED`; otherwise `FAILED`. |
| `verifiedLevels` | yes | Exactly one value: `ZTIP_COMPLETION_EARLY_WARNING`, `ZTIP_COMPLETION_LEVEL_1` or `ZTIP_COMPLETION_LEVEL_2` (the completion's level) when `PASSED`; `FAILED` when refused. |
| `https://zerotrustintelligence.io/ztip/reasonCodes` | yes | The acceptance reason codes of every rule that refused, from the acceptance vocabulary only. Empty exactly when `PASSED`. `COMPLETION_FAILED` is listed exactly when the completion said `FAILED` (R22). |
| `https://zerotrustintelligence.io/ztip/nonce` | yes | The completion's nonce. Lets an offline verifier check the nonce without the plane's records (R18). |
| `https://zerotrustintelligence.io/ztip/nonceIssuedOn` | yes | When the plane issued that nonce, on its own clock. Offline, R19 refuses a completion whose `issuedOn` is earlier, beyond the skew, and R18 one whose `timeVerified` is not within the nonce's lifetime after it. |
| `https://zerotrustintelligence.io/ztip/currentContract` | yes | The contract version current at `timeVerified`. |
| `https://zerotrustintelligence.io/ztip/currentContract.number` | yes, in the block | The plane's sequence number for that version (1, 2, ...). |
| `https://zerotrustintelligence.io/ztip/currentContract.digest` | yes, in the block | `{"sha256": ...}` of its exact bytes. Offline, this says which version is current (R9, R11, R12, R20). |
| `https://zerotrustintelligence.io/ztip/run` | at level 2 | The build run the plane bound the nonce to, and the commit the certificate names: `{"id": "<digits>", "attempt": <integer>, "commit": "<hex>"}`. R22 refuses a run other than the completion's `source.run`; offline it stands for the plane's nonce record (R29). `commit` is the certificate's Source Repository Digest (.1.13); the plane resolved that commit's tree through its GitHub App and found it equal to the subject before it signed, so an offline verifier does not need the commit in its own clone (R29). For a pull request it is the platform's test-merge commit. |
| `https://zerotrustintelligence.io/ztip/run.commit` | yes, in the block | The certificate's commit (Source Repository Digest, .1.13), 40 or 64 lowercase hex, as the plane read it from the verified certificate. R29 refuses it unless it equals the completion's `source.commit` and the certificate's. |
| `https://zerotrustintelligence.io/ztip/session` | when the completion has an enforcement block | The work session the plane minted. |
| `https://zerotrustintelligence.io/ztip/session.id` | yes, in the block | The session id; equal to the completion's `enforcement.session`. |
| `https://zerotrustintelligence.io/ztip/session.startedOn` | yes, in the block | When the plane minted the session, on its clock. Offline, R21 refuses an enforcement block that does not cover from here. |

The extension fields are named by URI, as the SLSA verification summary allows. Unknown
fields are ignored.

Wherever a screen shows a `ZTIP_COMPLETION_EARLY_WARNING` summary, it says
"Early warning: not proof".

## Worked example

[`examples/v2/acceptance-level-1-pass.json`](../../examples/v2/acceptance-level-1-pass.json),
the plane's summary for the level-1 pass example, and
[`examples/v2/acceptance-level-1-refusal.json`](../../examples/v2/acceptance-level-1-refusal.json),
its `FAILED` summary for the refusal. Their digests are computed: each is line 3 of a worked
receipt file ([receipt file](receipt-file.md#worked-examples)). At level 2:
`examples/v2/acceptance-level-2-github.json`, `-public-good.json`, `-plane-witnessed.json`
(passes) and `-refusal.json` (`FAILED` with `SIGNING_ROUTE_NOT_ALLOWED`).
