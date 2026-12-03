# ZTIP 2.0 acceptance rules

Status: ZTIP 2.0 development draft. Code: [`ztip/v2/rules.py`](../../ztip/v2/rules.py).
Tests: [`tests/test_v2_rules.py`](../../tests/test_v2_rules.py), one passing and at least one
failing case per rule, and a table test that holds this page, the code and the schemas to
the same codes.

The plane runs every rule before it signs an acceptance summary. An offline verifier runs
every rule it has the inputs for and lists the rest as not checked. A rule has three
outcomes: it held; it refused, with reason codes (every condition that was true is
recorded); or it was not checked because an input was not supplied. Only a set of results
in which every rule held is accepted.

Each rule is a pure function over parsed statements and explicit inputs: the tree in hand,
the contract versions, the enrollment, the nonce record, the current time. None reads a
clock, a file or the network.

Signature verification is not part of this release of the package. The rules marked
"needs the signature verifier" are declared with their inputs and refuse until it exists: a
signature nobody checked counts as invalid. The other rules assume their statements came
out of envelopes whose signatures were verified; alone, they show consistency, not
authenticity.

| Rule | Testable statement | Inputs | Decided | Reason codes |
|---|---|---|---|---|
| R1 | Each line is a DSSE envelope with payload type `application/vnd.in-toto+json`, a non-empty base64 payload and at least one non-empty signature | the envelope | here (shape only) | `ENVELOPE_INVALID` |
| R2 | Each signature verifies under a trusted key for its role; the `keyid` only narrows the search | every envelope; trusted keys by role | needs the signature verifier | `SIGNATURE_INVALID` |
| R3 | The signing key was enrolled and not revoked at `issuedOn` | the enrollment; the completion; a plane-signed revocation list | needs the signature verifier | `KEY_REVOKED`, `KEY_EXPIRED` |
| R4 | Statement type and predicate type are the known v1 values, line by line | the statements | here | `PREDICATE_UNKNOWN` |
| R5 | Exactly one subject, a `gitTree` whose length matches `objectFormat`; the enrollment's subject is the SHA-256 of its own key and its `keyId` matches | the statements | here | `SUBJECT_INVALID` |
| R6 | The subject equals the tree being judged, computed by the verifier | the completion; the tree in hand | here | `SUBJECT_MISMATCH` |
| R7 | The repository equals the binding: at early warning and level 1, line 1 (by digest), its repository list and its gate id; at level 2, the certificate's repository address and numeric id as published with the contract | the completion; the enrollment and its envelope digest, or the certificate's claims and the contract | here; the level-2 claims come from the signature verifier | `REPOSITORY_MISMATCH` |
| R8 | The level claimed is not above the key's ceiling; a ceiling of `level-1` holds only with a `PASSED` posture; an enrolled key never reaches `level-2` | the completion; the enrollment | here | `LEVEL_OVERCLAIMED` |
| R9 | The level is at least what the current contract requires for a merge; a contract that does not say requires `level-1`; `early-warning` is enough only when the contract says so itself | the completion; the contract versions | here | `LEVEL_INSUFFICIENT` |
| R10 | The repository has a published contract, and the completion's contract digest names one of its versions | the completion; the contract versions | here | `POLICY_NOT_PUBLISHED`, `CONTRACT_UNKNOWN` |
| R11 | An older contract version passes only if the current one does not tighten it: a check added or redefined, a forbidden path added, an allowed path removed or reworded, an allow-list introduced, runtime enforcement switched on, or a member the rule does not know | the completion; the contract versions with texts | here | `CONTRACT_TIGHTENED`, `CONTRACT_UNVERIFIABLE` |
| R12 | When an older version is named and its text or the current text is not in hand, R11 cannot be decided and fails closed | the completion; the contract versions | here | `CONTRACT_UNVERIFIABLE` |
| R13 | Every check of the named contract version has exactly one result, matched by id and definition digest | the completion; the named contract text | here | `RESULTS_DO_NOT_COVER_REQUEST`, `CHECK_DEFINITION_MISMATCH` |
| R14 | No check definition comes from the tree under test: its source is `contract` or `base-revision` | the completion | here | `CHECK_SOURCE_UNTRUSTED` |
| R15 | `PASSED` needs at least one check, every check `PASSED` and no reason code; `FAILED` needs a reason code | the completion | here | `NO_CHECK_RESULTS`, `RESULTS_CONTRADICT_STATUS`, `REASON_CODES_INCONSISTENT` |
| R16 | Level 1 and level 2 need `cleanCopy` true | the completion | here | `NOT_CLEAN_COPY` |
| R17 | Every identifier (repository, gate, check, session) uses the restricted characters of [identifiers.md](identifiers.md); identifiers are never placed inside a command | the completion; the enrollment | here (the second half binds implementations) | `IDENTIFIER_INVALID` |
| R18 | The nonce was issued by this plane for this repository and tree, used once, within its lifetime (60 minutes unless the contract raises it, never above 24 hours); offline, it equals the nonce in the acceptance line | the completion and its envelope digest; the nonce record; the current time; or, offline, the acceptance line | here | `NONCE_UNKNOWN`, `NONCE_REUSED`, `NONCE_EXPIRED` |
| R19 | `startedOn` <= `finishedOn` <= `issuedOn`, all RFC 3339 UTC, none more than 5 minutes in the future | the completion; the current time | here | `TIME_INVALID` |
| R20 | `issuer.profile` is at least the current contract's minimum | the completion; the contract versions | here | `ISSUER_PROFILE_TOO_OLD` |
| R21 | If the named contract version requires runtime enforcement, the enforcement block is present, inside the issuer's own statement, and covers `startedOn` to `finishedOn` with no gap | the completion; the named contract text | here | `ENFORCEMENT_EVIDENCE_MISSING`, `ENFORCEMENT_NOT_CONTINUOUS` |
| R22 | The acceptance line names the same subject, names lines 1 and 2 by digest, and its policy digest equals the completion's contract digest; its verifier, result, level, reason codes, nonce and repository address agree with the completion and the contract | the completion; the acceptance line; the envelope digests; the contract versions | here | `ACCEPTANCE_MISSING`, `ACCEPTANCE_MISMATCH` |
| R22.signature | The acceptance line is signed by the plane acceptance key | line 3's envelope; the plane's public key | needs the signature verifier | `SIGNATURE_INVALID` |
| R23 | Two or more receipts for one tree and repository: all are kept; the newest acceptance decides and the answer says "passed after N failures"; two newest with the same time and different results fail | every acceptance for the tree | here | `CONFLICTING_RECEIPTS` |
| R24 | An unsigned receipt in the old format counts only during the changeover grace; a newly shipped one never counts | whether the receipt is legacy and newly shipped; the end of the grace; the current time | here | `LEGACY_UNSIGNED` |
| R25 | If a check output is supplied, its SHA-256 equals the check's `outputDigest` | the completion; the supplied outputs | here | `EVIDENCE_DIGEST_MISMATCH` |

## Which contract version a rule reads

| Rules | Version | Why |
|---|---|---|
| R9, R20 | the current one | What a merge needs is decided at merge time. |
| R13, R21 | the one the completion names | What the gate was asked to run. A current version that asks for more is caught by R11. |
| R11, R12 | both | They compare the two. |

## What the rules replace

The 1.0-draft reader (`ztip.chain`) checks that a bundle is internally consistent and was
never an acceptance verifier. Its known gaps, pinned as they are in
[`tests/test_legacy_acceptance_gaps.py`](../../tests/test_legacy_acceptance_gaps.py), are
closed here: a pass answering no required check (R13); a pass with a failed check (R15);
two different receipts for one tree (R23); evidence that does not match its digest (R25); a
receipt outside its time window (R18, R19); a receipt naming records that are not there or
actors other than the bound ones (R7, R22); members outside the seal (DSSE signs exact
bytes, R2). Authorization records leave the receipt: inside it, their job is done by R7, R18
and R19.
