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
| `timeVerified` | yes | When the plane accepted, on the plane's clock. RFC 3339, UTC. The key's enrollment is judged at this time (R3); the completion's `issuedOn` may not be later, beyond the skew (R19). It does not order acceptances: the chain does (R23). |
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
| `https://zerotrustintelligence.io/ztip/chain` | yes | The link to the previous acceptance the plane signed for the same repository ([the chain](#the-chain)). Closed: these members and no other. |
| `https://zerotrustintelligence.io/ztip/chain.seq` | yes, in the block | This acceptance's place in the repository's chain: 0 for the first (the genesis), then one more for each acceptance the plane signs for the repository. An integer, never negative. |
| `https://zerotrustintelligence.io/ztip/chain.previousDigest` | yes, in the block | `{"sha256": ...}`, closed: the line digest of the repository's previous acceptance (seq one less), the SHA-256 of its exact envelope bytes without the LF, signatures included, as `inputAttestations[].digest` names a line. At seq 0 it is the genesis value, 64 hex digits that are all `0`, and at any other seq it is not. |
| `https://zerotrustintelligence.io/ztip/chain.previousDigest.sha256` | yes, in the block | That digest in lowercase hex: the genesis value at the genesis seq and only there. |
| `https://zerotrustintelligence.io/ztip/chain.repositoryId` | yes, in the block | The repository's numeric id, the contract's `repository.id` ([contract terms](contract-terms-v1.md)), at every level. |

The extension fields are named by URI, as the SLSA verification summary allows. Unknown
fields are ignored; the chain block is closed, and a member it does not name is refused.

## The chain

Each acceptance carries the link to the previous acceptance the plane signed for the same
repository (`https://zerotrustintelligence.io/ztip/chain`), so the order of a repository's
acceptances, and that none was taken out, can be checked offline from the receipts alone.

- The plane numbers a repository's acceptances from seq 0 up, one more for each in the order
  it signs them, no number skipped or used twice, and writes into each the line digest of
  the one before (at seq 0 the genesis value). One plane signs a repository's chain.
- The block is required at every level. An acceptance without it, or with a member it does
  not name, is refused at stage 4 (`STATEMENT_INVALID`, R0). Absence never means the
  genesis: an acceptance without the block is refused, never taken as the first.
- The chain order is the order of a repository's acceptances: R23 decides which acceptance
  for a tree is the newest by `seq`, never by `timeVerified`. R32 checks the link against the
  previous receipt when the verifier is given it, and R22 compares `repositoryId` with the
  judged repository's id.
- After a key change the plane signs from the seq the change names with its new key. A key
  history lets a verifier follow the chain across the change offline ([key changes](#key-changes)).

### Why a hash chain

- **A hash chain, a signature on each link, and heads held outside the plane.** Each
  acceptance names the one before it by the digest of its exact bytes, and the plane signs
  it, so an acceptance cannot be taken out of a repository's history, put into it or moved
  without a link that fails. What a chain cannot show alone is a plane that forks it: signs
  different acceptances at one seq and shows each to a different reader. A reader who keeps the
  newest acceptance it has seen for a repository outside the plane (an auditor's own record,
  the receipts kept beside the code) and compares it with what it is shown finds the fork:
  different acceptances at one seq are a conflict (R23, R32).
- **No consensus.** One plane signs a repository's chain: there is one writer, so there is
  nothing to agree on. The chain makes that writer's history checkable; it does not replace
  trusting the plane, which stays a trust root ([acceptance rules](acceptance-rules.md#stated-limits)).
  This is the shape of a transparency log's signed head and of a key rotation that each old
  key signs, kept to what one writer needs.

### Key changes

The plane's acceptance key may change. A key change is its own statement, a key-change
entry, signed by the old key: it names the new key and the seq from which the new key signs
the repository's acceptances. The plane serves the entries of a repository, oldest first, as
its key history; a verifier given the history (`--key-history`) and the key it pinned follows
the chain across every change offline (R2, R22.signature).

A key history file is lines, each ending in LF, each one key-change entry in the exact DSSE
envelope of a receipt line ([receipt file](receipt-file.md#lines)): payload type
`application/vnd.in-toto+json`, and a statement whose predicate type is
`https://zerotrustintelligence.io/ztip/key-change/v1`. Schema:
[`schemas/v2/key-change-v1.schema.json`](../../schemas/v2/key-change-v1.schema.json), closed at
every depth.

| Field | Required | ZTIP value |
|---|---|---|
| `subject` | yes | Exactly one subject, `{"digest": {"sha256": ...}}`: the SHA-256 of the new key's raw 32 bytes. |
| `predicate.plane.id` | yes | The plane id, `urn:uuid:...`: the plane the verifier trusts. |
| `predicate.repositoryId` | yes | The repository whose chain changes key: its numeric id, as in the chain block. |
| `predicate.seq` | yes | The first seq of that chain the new key signs, above the genesis seq. Below it the key before signs. |
| `predicate.previousKeyId` | yes | The id of the key that signs this entry, `SHA256:` and the hex SHA-256 of its raw 32 bytes. |
| `predicate.newKey.keyId` | yes | The new key's id, in the same form. |
| `predicate.newKey.publicKey` | yes | The new key's raw 32 bytes, standard base64 with padding. |

Wherever a screen shows a `ZTIP_COMPLETION_EARLY_WARNING` summary, it says
"Early warning: not proof".

## Worked example

[`examples/v2/acceptance-level-1-pass.json`](../../examples/v2/acceptance-level-1-pass.json),
the plane's summary for the level-1 pass example, and
[`examples/v2/acceptance-level-1-refusal.json`](../../examples/v2/acceptance-level-1-refusal.json),
its `FAILED` summary for the refusal. Their digests are computed: each is line 3 of a worked
receipt file ([receipt file](receipt-file.md#worked-examples)). At level 2:
`examples/v2/acceptance-level-2-github.json`, `-public-good.json`, `-plane-witnessed.json`
(passes) and `-refusal.json` (`FAILED` with `ROUTE_NOT_ALLOWED`).
