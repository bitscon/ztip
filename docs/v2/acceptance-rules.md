# ZTIP 2.0 acceptance rules

Status: ZTIP 2.0 development draft. Code: [`ztip/v2/rules.py`](../../ztip/v2/rules.py) (the
rules) and [`ztip/v2/verdict.py`](../../ztip/v2/verdict.py) (the one verdict).
Tests: [`tests/test_v2_rules.py`](../../tests/test_v2_rules.py), one passing and at least one
failing case per rule, and table tests that hold this page, the code and the schemas to the
same rules and codes; [`tests/test_v2_verdict.py`](../../tests/test_v2_verdict.py) for the
verdict.

The plane runs every rule before it signs an acceptance summary. A verifier holding a
receipt runs the rules in the fixed [stage order](#the-stage-order): the rules of a stage
after the first one that refused are reported not run. On a receipt with no single reading
(no completion, or two statements of one known kind) only R0 and R1 run, and the others are
reported not run ([receipt file](receipt-file.md#lines)). Each rule is a pure function over parsed statements and
explicit inputs; none reads a clock, a file or the network. No rule raises on any JSON
value: an attacker chooses the shape of what reaches a verifier. A verifier MUST refuse a
malformed statement, contract text or revocation list with a reason code and MUST NOT fail
on any input. [AR-1]

## The verdict

One function, `evaluate`, runs every rule in the table below against one input bundle and
decides. It needs exactly one result for every rule id. A verifier MUST report a receipt as
**accepted** only when every rule held, the completion's `result` is `PASSED`, the
acceptance's `verificationResult` is `PASSED`, and R23 decided `PASSED` (the newest
acceptance for the tree passed). [AR-2]

Every verdict also carries the **covered window**: from the session start the plane
recorded to the end of the check run (`finishedOn`), printed with its length, when the
contract requires runtime enforcement and R21 held. It is how long enforcement was shown
to be in place. A session opened one second before the checks is accepted (see the stated
limits below), and the window makes that visible instead of silent: a short window proves
little.

Otherwise the verdict is **refused**, with the reason codes of the first stage that
refused ([stage order](#the-stage-order)). When the completion itself says `FAILED` and no
stage before the verdict rules refused, the verdict MUST carry `COMPLETION_FAILED`, which is
also the code the plane writes into a `FAILED` acceptance for a failed completion. [AR-3]
When the acceptance says `FAILED` and no stage before the verdict rules refused, a verifier
MUST copy its own reason codes (those in the acceptance vocabulary) into the verdict, beside
the codes of every verdict rule the verifier itself saw refuse. [AR-4] A plane-only finding such as `NONCE_REUSED` reaches the auditor that way.
The verdict's codes MUST be a set, each code once, given **sorted** in code point order.
[AR-5] Every rule's own codes are sorted the same way. The vector
`settled-failed-codes-sorted-*` shows both.

When nothing refused but some rule could not be checked because an input was not given,
the verdict MUST be **not accepted: not checked** (`INCOMPLETE`), with the rules listed.
[AR-6] A caller that asks for an offline partial verdict MUST get **partial: not checked
...** (`PARTIAL`) instead: a different, named outcome, never the word accepted. [AR-7]
Asking for a partial verdict changes only how an otherwise incomplete verdict is reported:
when nothing refused and nothing was left unchecked, the verdict MUST stay **accepted**, also
when a partial verdict was asked for. [AR-11] The
per-rule functions stay available as building blocks; there is no other public way to turn
results into "accepted".

The signature rules (R2, R3 and the signature part of R22) verify every signature under
the trust anchors the verifier was given ([verifier](verifier.md#signatures-and-roles)); the
other rules rely on them for authenticity and, alone, show consistency. Two kinds of "not
checked" are special. Revocation without the plane's revocation list is not checked. When
revocation is the only thing not checked, the verdict MUST be **partial** without being
asked for, never accepted. [AR-8] A level-2 certificate route whose signature could not be
verified (the `github` route, which needs a timestamp-capable helper this package does not
have yet; the `public-good` route without the Sigstore library or its trust root) MUST leave
the verdict **not accepted: not checked** even when a partial verdict was asked for: fail
closed. [AR-9] The chain link of a seq above 0 without the previous receipt is not checked
either, and an acceptance signed by a retired key without its anchoring path is not
anchored ([anchoring](acceptance-v1.md#anchoring-what-a-retired-key-signed), AC-7), and
an acceptance below a chain break is never anchored ([chain
breaks](acceptance-v1.md#chain-breaks), AC-13), and a signature in an era whose key history
was not given is not checked ([one key history per era](acceptance-v1.md#one-key-history-per-era),
AC-18). A verifier MUST then list `link not checked`, `signed by a retired key, not anchored
to its key change`, `signed before a chain break, not anchored across it`, or `key history
before era F not given, signatures in it not checked`, in the report's limits for each, MUST
NOT report the receipt accepted, and, when the link, the anchoring, an era's key history and
revocation, one or more of them, are all that was not checked, MUST make the verdict
**partial** without being asked for; a partial verdict says nothing of who signed what was
not checked (a receipt in an era whose key history was not given is partial whoever signed
its lines, a stranger included, and only `notChecked` tells it from a receipt checked in
full before a break), so a relying party whose policy takes a partial receipt MUST also
require that R2 and R22.signature are not in the report's `notChecked`. [AR-20]

## The stage order

A verifier judges a receipt stage by stage, in this order:

| Stage | What it judges | Rules |
|---|---|---|
| Stage 1: bytes and encoding | the size caps of the file and of a line; lines ending in a single LF, no CR, no empty line; UTF-8 with no byte order mark and no NUL; one strict JSON value, no duplicate member names; printable ASCII member names (RF-1 to RF-9) | R1; R0 for a payload that is not one strict JSON value |
| Stage 2: envelope and carrier shape | the members of the envelope, of the bundle and of each signature entry; every base64 value in its one form, the bundle's included; the bundle profile: its members at every depth, its whole numbers and hex, its log entry's body and its checkpoint; the leaf certificate's profile and identity form, its signed certificate timestamp, the signed timestamp, and their times against the leaf's validity; a trusted root that is not the pinned one; at least one signature and no more than the cap; a payload that is a JSON object with only the statement members RF-10 allows and a string `predicateType` (RF-2, RF-10, RF-13 to RF-15, VF-8 to VF-12) | R1; R0 for a payload that is not an object or a `predicateType` that is not a string |
| Stage 3: type values | the `payloadType`, the bundle's `mediaType` and the `predicateType`, each compared exactly (RF-12); a bundle holding anything but a completion bound by `oidc-certificate` (RF-10) | R1 |
| Stage 4: statement schema | one completion and at most one statement of each kind; the line kinds the binding uses; every statement against its schema; every contract text against its closed schema (`CONTRACT_INVALID`); statement types, the subject, identifiers | R0, R4, R5, R17 |
| Stage 5: signatures and keys | every signature under the role's key; the enrollment and revocation at the plane's time | R2, R3, R22.signature |
| Stage 6: bindings between lines | the repository, the acceptance and the witness against the completion; a required line (enrollment, witness, acceptance) that is missing or was refused | R7, R22, R31 |
| Stage 7: the verdict rules | everything else, and the codes the verdict adds (`COMPLETION_FAILED`, a `FAILED` acceptance's own codes) | R6, R8 to R16, R18 to R21, R23 to R30, R32 |

Each line is read in the fixed order of the [receipt file](receipt-file.md#reading-order):
its first fault decides that line's stage and code, a refused line is read no further, and
nothing in it is counted. The receipt's first failing stage is the lowest stage of any of
its faults. A verifier MUST report every reason code of that stage and no code of a later
stage; the rules of every later stage are reported not run. [AR-12] So one fault gives the
same codes in every conforming verifier, whatever else a later stage would have found. R0
and R1 span stages: each of their findings carries the stage of the check that made it.

Three consequences are part of the rule:

- R4, R5 and R17 judge only the statements and contract texts that match their schema; a
  statement that does not is R0's alone, at stage 4.
- A receipt with no single reading (no completion, or two statements of one known kind)
  is a stage 4 fault: only R0 and R1 run.
- A required line that is missing, or was refused, is a stage 6 fault: R2 gives no code
  for a completion whose enrollment line is missing, and the bindings that cannot hold
  refuse instead (no enrollment: `ACCEPTANCE_MISMATCH` and `REPOSITORY_MISMATCH`; no
  witness: those two and `WITNESS_MISMATCH`; no acceptance: `ACCEPTANCE_MISSING`).

The vectors `sweep-*` hold at least one fault of each stage for each kind of statement.
One fault cannot show where a check stands, so the vectors `settled-stage-*` each hold two
faults of neighbouring stages, and a verifier that moves either check to the other stage
gives other codes: a member name outside ASCII and a payload that is not strict JSON (stage
1, both reported); a line that is not an object and a payload that is not an object (stage
2, both); an empty line or a line over its byte cap beside a payload that is not an object
(stage 1 only); a bundle whose verificationMaterial has a member name outside ASCII beside
a payload that is not an object (stage 1 only, RF-9 before RF-13); a refused type value
beside a payload that is not an object (stage 2 only);
an unpadded envelope beside a payload that is not an object (stage 2, both); a bundle
holding a completion of another binding beside a completion that fails its schema (stage 3
only); a completion that fails its schema beside a revocation list of another plane (stage 4
only); a completion signed by a stranger beside another repository (stage 5 only); and
another repository beside another tree, or beside a completion issued after the
acceptance (stage 6 only). `scripts/v2-differential.py` runs every single-field fault of
the passing receipts of the level-1, plane-witnessed and public-good routes, every value of
the public-good completion's bundle, and pairs of those faults, against a second verifier,
and compares the verdict, the codes and the exit code.

## Required inputs

| Input | Why it is required |
|---|---|
| The receipt file's exact bytes | Line digests are computed by the verifier, never taken from anyone ([receipt file](receipt-file.md)). |
| The repository being judged: name, address, and numeric id at level 2 | The verifier says which repository it is asking about. R7 and R22 refuse unless the completion, the enrollment's repository list (or the certificate at level 2), every contract text in hand and the acceptance's `resourceUri` all name it. |
| The expected plane id | The verifier's trust anchor names it. R7, R18, R21 and R22 refuse unless the enrollment's `plane.id`, the completion's `plane.id` (the nonce's issuer), the acceptance's `verifier.id` and the plane's session record all equal it. |
| The verifier's own clock | Without it a `timeVerified` in the future cannot be ruled out, so R19 is not checked and the verdict cannot be accepted. |

Optional inputs: the tree computed from the repository (R6); the contract texts, each as
the exact bytes the plane serves (R0, R9 to R13, R17, R18, R20, R21, R26 to R30); the
plane's nonce and session records and its numbered contract history (online); at level 2,
the commit the tree was resolved from (R29, compared when given) and, on the `github` and `public-good` routes,
the certificate's claims (`CertificateIdentity`: R7, R26 to R30), read from the certificate
in the completion's Sigstore bundle unless the caller verified the certificate itself (on
the `plane-witnessed` route they are read from the witness line); kept check outputs (R25);
other acceptances for the same tree (R23); the receipt holding the previous acceptance of
the repository (R32); the receipts holding the anchoring path of an acceptance signed by a
retired key (R32); the plane's key history (R2, R22.signature); the trust anchors (the plane's acceptance key,
its level-2 witness key, Sigstore trust roots by route: R2, R3, R22.signature) and the
plane's signed revocation list (R3). A level-2 receipt without readable certificate claims
is refused by R26 to R30.

## Times

Every time is RFC 3339 in UTC with a `Z` suffix and ASCII digits, with at most six
fraction digits (microseconds): any further digit is refused, never truncated. A leap
second (`:60`) is refused. The gate's times are never taken on their own word: R19 refuses
a completion whose `issuedOn` falls outside the plane's nonce issue time and the plane's
`timeVerified`, each with five minutes of clock skew, and the signing key's
enrollment is judged at the plane's `timeVerified`, never at a time the gate wrote (R3).

## Numbers

Wherever a field is an integer (`issuer.profile`, `enforcement.gaps`,
`minIssuerProfile`, `nonceLifetimeMinutes`, `currentContract.number`), it is a JSON number
written without a fraction or exponent. `1.0` is refused, although JSON Schema 2020-12
alone would accept it; ZTIP verifiers read numbers as written. A zero written with a minus
sign is refused wherever it stands (RF-5), so `-0` is never read as `0`.

## The rules

"Offline" says what a verifier without the plane's own records does: it uses what the
plane wrote into its signed acceptance, or reports the rule not checked.

| Rule | Testable statement | Reason codes | Inputs | Offline |
|---|---|---|---|---|
| R0 | Every statement and every contract text in hand matches its JSON Schema; each line's payload is one strict JSON statement; a receipt holds one completion and at most one statement of each known kind, counted in the lines that are read ([receipt file](receipt-file.md#carriers-a-verifier-recognises)); a known-kind line the completion's binding does not use is refused (an enrollment line unless the binding is `plane-enrollment`, a witness line unless it is `plane-witnessed`); a payload that is not one strict JSON value is a stage 1 finding, one that is not an object or has a `predicateType` that is not a string a stage 2 finding, every other one stage 4 ([stage order](#the-stage-order)); a contract text in hand that does not match its schema, which is closed at every level ([contract terms](contract-terms-v1.md)), or is not UTF-8 JSON as a line is, or is over its cap, is `CONTRACT_INVALID` at stage 4: a member the schema does not name and a value it does not list are refused, never read as absent, and an absent member takes its default | `STATEMENT_INVALID`, `CONTRACT_INVALID` | the receipt; the contract texts | same |
| R1 | The file is within the size caps (bytes in the file, lines, bytes in a line, signatures on a line: [receipt file](receipt-file.md#size-limits)), checked before any JSON is read; it is lines ending in a single LF, no CR, no empty line; every line and payload is UTF-8 JSON with no byte order mark and no NUL byte, and every member name, at every depth, is printable ASCII, compared exactly ([encoding and member names, RF-9](receipt-file.md#encoding-and-member-names)); each line is the exact DSSE envelope (payload type `application/vnd.in-toto+json`, members `payloadType`, `payload` and `signatures` only, a non-empty base64 payload and at least one signature entry with a non-empty base64 `sig`) or, for a completion bound by `oidc-certificate`, the exact Sigstore bundle holding one, and its statement has no top-level member but the four of an in-toto statement; every other line is refused and nothing in it is read ([carriers, RF-10](receipt-file.md#lines)); no duplicate member names; a `payloadType` and a `predicateType` are compared byte for byte, and a line whose statement's predicate type is not exactly that of an enrollment, a completion, an acceptance or a witness is refused and nothing in it is counted ([line kinds, RF-12](receipt-file.md#lines)); each finding is of stage 1, 2 or 3 ([stage order](#the-stage-order)) | `ENVELOPE_INVALID`, `RECEIPT_TOO_LARGE` | the receipt | same |
| R2 | For each line, at least one signature verifies under the key of that line's role (acceptance: the plane's acceptance key in force at its seq, as R22.signature says; enrollment: a key of the plane's line of acceptance keys, AC-4 and AC-8; witness: the plane's witness key; completion: the gate key the verified enrollment names, the witness key, or on a certificate route the Sigstore bundle verified by the Sigstore library); a valid signature by another role is refused; other signatures on the line are ignored; the `keyid` is never read; a signature in another form than its key's algorithm takes never verifies (VF-19); a gate key that is not a key of the algorithm its enrollment names, in its one form ([key algorithms](verifier.md#key-algorithms): a small-order or non-canonical Ed25519 key, a P-256 point not on the curve, a key of another algorithm), is refused and never used | `SIGNATURE_INVALID`, `KEY_INVALID` | every line; the trust anchors; Sigstore trust roots by route | same; the `github` route is not checked (needs the timestamp-capable helper), and `public-good` is not checked without the library or its root: both keep the verdict not accepted |
| R3 | At the plane's `timeVerified`, the gate key's enrollment was valid (`validFrom` <= time <= `validUntil`, issued no later), and neither the gate key nor (on the `plane-witnessed` route) the witness key was revoked at or before it, by the plane-signed revocation list; the list is judged under the newest key of the plane's line of acceptance keys alone (AC-4); without the plane's `timeVerified` (a receipt with no acceptance line) there is no time to judge at, so no list is read and R3 gives no code; a list that cannot be used, one signed by no key of the line included, is refused (`KEY_REVOKED`), one signed by a retired key of the line, or naming a small-order or non-canonical key, too (`KEY_INVALID`), and one dated later than the verifier's clock plus the skew (`TIME_INVALID`) | `KEY_REVOKED`, `KEY_EXPIRED`, `KEY_INVALID`, `TIME_INVALID` | the enrollment; `timeVerified`; the revocation list; the trust anchors; the verifier's clock; the maximum age of a list (default 7 days) | without the list, without the clock, with one issued before `timeVerified`, or with one older than the maximum age at the verifier's clock, revocation is not checked and the verdict is at best partial; a revocation in any authentic list is final |
| R4 | Statement type and predicate type are the known v1 values, line by line, in every statement that matches its schema (stage 4: a refused type value never reaches it) | `PREDICATE_UNKNOWN` | the statements | same |
| R5 | In every statement that matches its schema: exactly one subject; its `gitTree` is 40 hex for `objectFormat` `sha1` and 64 for `sha256`, and the two agree (neither wins); other digest algorithms are ignored; the acceptance names a tree of the same format; the enrollment's subject is the SHA-256 of its own key's bytes and its `keyId` is its `key.algorithm`, `:SHA256:` and that digest (VF-20) | `SUBJECT_INVALID` | the statements | same |
| R6 | The subject equals the tree being judged, computed by the verifier | `SUBJECT_MISMATCH` | the completion; the tree in hand | not checked without the tree |
| R7 | The repository is the one being judged, and the binding's: the completion and every contract text name it with its address, and wherever a contract text carries a numeric repository id it equals the judged repository's, at every level (a level-2 contract without one is refused), except that below level 2 the judged repository's id is optional and, when it is not given, the contract's id is not compared; at early warning and level 1, line 1 (by digest) lists it, comes from the expected plane, and enrolled the issuing gate; at level 2 (binding `oidc-certificate` or `plane-witnessed`), the certificate's repository address and numeric id are the judged repository's, its owner id is the contract's `repository.ownerId` (a level-2 contract without it is refused), and `issuer.id` is the identity the certificate was issued to | `REPOSITORY_MISMATCH` | the completion; the repository being judged; the expected plane; the enrollment and its line digest, or the certificate's claims; the contract texts | same; level-2 claims come from the signature verifier or the witness line |
| R8 | The level claimed is not above the key's ceiling; a ceiling of `level-1` holds only with a `PASSED` posture; an enrolled key never reaches `level-2` | `LEVEL_OVERCLAIMED` | the completion; the enrollment | same |
| R9 | The level is at least what the current contract requires for a merge; a contract that does not say requires `level-1`; `early-warning` is enough only when the contract says so itself | `LEVEL_INSUFFICIENT` | the completion; the current contract text | current = the acceptance's `currentContract`; not checked without its text |
| R10 | The repository has a published contract, and the completion's contract digest names one of its versions | `POLICY_NOT_PUBLISHED`, `CONTRACT_UNKNOWN` | the completion; the contract versions | the supplied contract files |
| R11 | An older contract version passes only if the current one does not tighten it: a check added or redefined, a forbidden path added, an allowed path removed or reworded, an allow-list introduced, runtime enforcement switched on, the repository's address or id changed, at level 2 an approved workflow or workflow commit removed, a trigger removed, the runner environment changed, a signing route removed from those accepted (an absent `level2.allowedSigningRoutes` accepting all three) or the `level2` block removed. Adding a route, a workflow commit or a trigger loosens | `CONTRACT_TIGHTENED`, `CONTRACT_UNVERIFIABLE` | the completion; the contract versions with texts; which version is current | current = the acceptance's `currentContract`; an older version named while the current text is not in hand is refused (`CONTRACT_UNVERIFIABLE`); without `currentContract`, not checked |
| R12 | When an older version is named and its text or the current text is not in hand, R11 cannot be decided and fails closed | `CONTRACT_UNVERIFIABLE` | the completion; the contract versions; which version is current | as R11 |
| R13 | The results answer exactly the named contract's checks: each check exactly once, matched by id and definition digest; no result for a check the contract does not have; a `PASSED` completion under a contract with no checks is refused | `RESULTS_DO_NOT_COVER_REQUEST`, `CHECK_DEFINITION_MISMATCH`, `CHECK_NOT_IN_CONTRACT`, `NO_CHECK_RESULTS` | the completion; the named contract text | not checked without the text |
| R14 | No check definition comes from the tree under test: its source is `contract` or `base-revision` | `CHECK_SOURCE_UNTRUSTED` | the completion | same |
| R15 | `PASSED` needs at least one check, every check `PASSED` and no reason code; `FAILED` needs a reason code; every reason code is an issuer code, listed once | `NO_CHECK_RESULTS`, `RESULTS_CONTRADICT_STATUS`, `REASON_CODES_INCONSISTENT` | the completion | same |
| R16 | Level 1 and level 2 need `cleanCopy` true | `NOT_CLEAN_COPY` | the completion | same |
| R17 | Every identifier field (the table in [identifiers.md](identifiers.md)) of every statement and contract text that matches its schema uses the restricted characters, URIs and version labels included; identifiers are never placed inside a command | `IDENTIFIER_INVALID` | the statements; the contract texts | same (the second part binds implementations) |
| R18 | The nonce was issued by the expected plane for this repository and tree, used once, within its lifetime (60 minutes unless the contract raises it, never above 24 hours); reuse and expiry are both reported when both are true | `NONCE_UNKNOWN`, `NONCE_REUSED`, `NONCE_EXPIRED` | the completion and its line digest; the plane's nonce record and time | the nonce equals the acceptance's; the plane's `timeVerified` is within the named contract's lifetime after its `nonceIssuedOn`; not checked without the named contract text, or without both the acceptance and the plane's record (R22 refuses a missing acceptance) |
| R19 | `startedOn` <= `finishedOn` <= `issuedOn`; the plane's nonce issue time <= `issuedOn` <= the plane's `timeVerified`, with five minutes of skew; a `timeVerified` ahead of the verifier's own clock by more than the skew is refused; without the verifier's clock the rule is not checked, never ok | `TIME_INVALID` | the completion; the plane's nonce issue time and `timeVerified`; the verifier's clock | `nonceIssuedOn` and `timeVerified` from the acceptance |
| R20 | `issuer.profile` is at least the current contract's minimum | `ISSUER_PROFILE_TOO_OLD` | the completion; the current contract text | as R9 |
| R21 | An enforcement block comes only from a gate: a completion that carries one is refused unless its binding is `plane-enrollment`. If the named contract version requires runtime enforcement, the enforcement block names the work session the plane minted, starts at or before the plane-recorded session start and at or before `startedOn`, ends at or after `finishedOn`, and reports no gap, and the completion's own `reasonCodes` do not list `ENFORCEMENT_NOT_CONTINUOUS` (a gate's report that it was not live for the whole window is taken at its word); the session starts at or before `startedOn`, so a session that starts after the check run began (an empty or negative window) is refused; the plane's session record is the expected plane's and for the judged repository | `ENFORCEMENT_EVIDENCE_MISSING`, `ENFORCEMENT_NOT_CONTINUOUS` | the completion; the named contract text; the plane's session record; the repository being judged; the expected plane | the session id and start from the acceptance; refused if the plane named none |
| R22 | The acceptance agrees: same subject; names lines 1 and 2 by digest and no other (on the `plane-witnessed` route the completion and the witness line), judged by the acceptance's `inputAttestations` alone: the completion's own `repository.binding.digest` is R7's and R22 does not read it; at level 2 its `.../ztip/run` is the completion's run; its chain's `repositoryId` is the judged repository's id when that id is given; its policy digest is the completion's contract digest; its verifier is the expected plane; its `resourceUri` is the judged repository's address; its result, level and reason codes agree with the completion (only acceptance codes; `COMPLETION_FAILED` exactly when the completion failed); its nonce, nonce issue time, current contract and session agree with the completion and with the plane's records when given | `ACCEPTANCE_MISSING`, `ACCEPTANCE_MISMATCH` | the completion; the acceptance; the line digests; the repository being judged; the expected plane; the plane's records | same, without the plane's records |
| R22.signature | The acceptance line is signed by the plane acceptance key in force at its seq (AC-4, AC-5): without a usable key history the key the verifier pinned; with one that holds a second handover, the pinned key or any key the history names; given one, the new key of the last change whose position is at or below its position, or of the last break whose next era it is in, and, below the first change or break, the history's oldest key, while no key is in force at a seq at or above a break's in the era that break ends, nor in an era the line does not reach (AC-12, `SIGNATURE_INVALID`), and below the line's first era, whose key history was not given, the signature is not checked (AC-18); without an acceptance whose chain reads (a receipt with no acceptance line) the key history is not weighed: it gives no code, every line is judged under the pinned key alone, and the missing line decides at stage 6 (`ACCEPTANCE_MISSING`, R22); a valid signature by another role, or by a key the history retired at or below that seq, is refused. A key history is every file given, one for each era or the histories of more than one era in one (AC-16, AC-17). A key history that cannot be used is refused, and the pinned key alone is then in force: a file over its caps (bytes or lines), an era whose history holds more records than its cap over every file (AC-17), an entry that is not one exact envelope line holding a statement that matches its closed schema, or that is not signed by both its old and its new key, an old key that is not the new key of the change before it in the line's order (AC-5, never the file's), another plane or another repository than this acceptance's chain, an era that is not the line's era where the entry sits, a position below the change before it, or at its position naming another acceptance than the change before it (AC-10), an entry at seq 0 of era 0, a fork marker that is the genesis value, a break record ([chain breaks](acceptance-v1.md#chain-breaks)) that is not one exact envelope line matching its closed schema or is not signed by its new key, whose reason is not one its list names, whose last held acceptance is the genesis value, or that does not hold in the line as AC-12 says, an old or a new key that is not a key of the algorithm its id names in its one form (small-order, non-canonical, a P-256 point not on the curve, the other algorithm's key; VF-17, VF-20) or that is the witness key, a new key that is a key the line already holds (the old key, the oldest key or an earlier entry's new key), a key id that is not its key's or a subject that is not the new key's, or a line of keys without the pinned key. A break record whose new key no walk back from the pinned key reaches is untrusted (AC-14), wherever it sits in the file: it is read as if absent, never weighed for a fork, and refused `CHAIN_BREAK_UNTRUSTED` | `SIGNATURE_INVALID`, `KEY_INVALID`, `CHAIN_BREAK_UNTRUSTED` | line 3's envelope; the plane's public key; the key history | same |
| R23 | All receipts for one tree and repository are kept, and judged in the order of [its steps](#r23-step-by-step) (AR-13 to AR-15, AR-28, AR-16 to AR-18). Otherwise R23 holds, and the answer says "passed after N failures" | `CONFLICTING_RECEIPTS`, `TREE_DECIDED_FAILED`, `SIGNATURE_INVALID`, `RECEIPT_TOO_LARGE`, `TIME_INVALID`, `CHAIN_BREAK` | this receipt's acceptance; every other acceptance for the tree, or the other receipt files; the verifier's clock; the key history | the receipts the holder has |
| R24 | An unsigned receipt in the old format counts only during the changeover grace; a newly shipped one never counts | `LEGACY_UNSIGNED` | whether the receipt is legacy and newly shipped; the end of the grace; the current time | a ZTIP 2.0 receipt file is never legacy |
| R25 | Every kept check output (a check with `outputDigest`) that is supplied matches; a supplied output over its cap, or for a check that kept none, is refused; a kept output not supplied leaves the rule not checked; when no check kept an output the rule holds and says nothing could be compared | `EVIDENCE_DIGEST_MISMATCH` | the completion; the supplied outputs | same |
| R26 | Level 2: the token issuer (.1.8) is GitHub Actions'; the certificate's identity is its Build Signer URI (.1.9); that URI with its Build Signer Digest (.1.10) is a pair the named contract's `level2.signers` lists; the completion's `issuer.id` is that identity; no `level2` block allows no signer | `SIGNER_NOT_ALLOWED` | the completion; the certificate's claims; the named contract text | same; refused without the claims, not checked without the contract text |
| R27 | Level 2: the Runner Environment (.1.11) is `github-hosted` | `RUNNER_NOT_HOSTED` | the completion; the certificate's claims | same |
| R28 | Level 2: the Build Trigger (.1.20) is one the named contract's `level2.triggers` allows (by default, and when the contract has no `level2` block, `pull_request`, `merge_group`, `push`, `workflow_dispatch`; never `pull_request_target` or `workflow_run`) | `TRIGGER_NOT_ALLOWED` | the completion; the certificate's claims; the named contract text | same |
| R29 | Level 2: the completion's `source.run` is the run in the Run Invocation URI (.1.21), a run of the certificate's own repository, and the run the plane bound the nonce to; `source.ref` is the Source Repository Ref (.1.14); `source.commit` is the Source Repository Digest (.1.13), and so is the commit the acceptance records with the run (`.../ztip/run` `commit`); a commit the verifier resolved the tree in hand from, when given, is that commit too | `RUN_MISMATCH`, `SUBJECT_MISMATCH` | the completion; the certificate's claims; the acceptance; the plane's nonce record; optionally the commit the tree was resolved from | the acceptance's `.../ztip/run` stands for the nonce record and records the commit, so the auditor's own commit is not needed |
| R30 | Level 2: the completion names a known signing route, and the route agrees with the binding (`github` and `public-good` with `oidc-certificate`, `plane-witnessed` with `plane-witnessed`) and with the trust root that verified the identity (`SIGNING_ROUTE_NOT_ALLOWED`); and the named contract accepts the route: it is one of the contract's `level2.allowedSigningRoutes`, which when absent (or when the `level2` block is) is all three routes (`ROUTE_NOT_ALLOWED`). Both codes are reported when both hold. A completion that is a Sigstore bundle is verified at stage 5 under the route it names, never under its binding: a bundle naming `plane-witnessed`, or in the form another route takes (RF-13), is refused `SIGNATURE_INVALID` there (R2), so R30 is not reached for it | `SIGNING_ROUTE_NOT_ALLOWED`, `ROUTE_NOT_ALLOWED` | the completion; the certificate's claims and the route that verified them; the named contract text | same |
| R31 | Level 2, `plane-witnessed` route: the witness line's subject and the token's audience are the SHA-256 of the completion's exact payload; the token issuer is GitHub Actions'; the witness is the expected plane; its `witness.keyId` is exactly the id of the witness key the verifier is given, its algorithm included; it witnessed while the token was valid, after the completion was issued and no later than the acceptance (with skew) | `WITNESS_MISMATCH` | the completion and its payload digest; the witness line; the expected plane; the witness key; the acceptance | same |
| R32 | The acceptance's chain link holds ([the chain](acceptance-v1.md#the-chain)): at seq 0 of era 0 it is the genesis and holds with no previous receipt; at seq 0 of a later era it names the break record that started the era and holds with no previous receipt; above 0 the previous receipt's acceptance, in the same era, is the one the link names; an acceptance signed by a retired key is anchored to the newest key across every later key change of its era (AC-7); every era is a chain of its own, never linked or anchored across a break (AC-13); judged in the order of [its steps](#r32-step-by-step) (AR-24, AR-21, AR-27, AR-22, AR-23, AR-25, AR-26) | `CHAIN_LINK_MISMATCH`, `CHAIN_GAP`, `CHAIN_BREAK`, `CONFLICTING_RECEIPTS`, `SIGNATURE_INVALID`, `RECEIPT_TOO_LARGE` | this receipt's acceptance; the receipt holding the repository's previous acceptance; the receipts holding the anchoring path; the trust anchors and the key history | same; without the previous receipt the link is not checked, and without the anchoring path an acceptance signed by a retired key is not anchored (AR-20) |

`COMPLETION_FAILED` is not a rule's code: the verdict adds it whenever the completion
says `FAILED`, and the plane writes it into the acceptance it signs for such a completion.

### R23 step by step

R23 runs its steps in this order, and the first step that refuses ends it. Each step is a
statement of its own, so a change to one is a change to the record
(`ztip/v2/constants.json`, `statementDigests`).

A verifier MUST first report every other receipt it was given that cannot count, and then
judge nothing more of R23: one over a receipt's caps (its bytes or its lines) is
`RECEIPT_TOO_LARGE`, and one without an acceptance line signed by the plane's acceptance
key in force at that acceptance's seq is `SIGNATURE_INVALID`. [AR-13]

Without this receipt's own acceptance there is nothing to order, and a verifier MUST report
R23 as not checked. [AR-14]

An acceptance whose time, result or chain block does not read, or that is for another tree
or another repository (its `resourceUri`, or its chain's `repositoryId`), MUST be refused
`CONFLICTING_RECEIPTS` and never left out. [AR-15]

An other receipt's acceptance at seq 0 of a later era whose `previousDigest` is not the line
digest of the break record of the key history's line that started the era MUST be refused
`CHAIN_BREAK` ([chain breaks](acceptance-v1.md#chain-breaks), AC-13): it crosses a break,
and it is never weighed as a link of its era; without a key history whose line holds that
break there is nothing to compare it with, and it is weighed as any other. [AR-28]

An acceptance that could decide (AR-17), this receipt's or any other, whose `timeVerified` is
later than the verifier's clock plus the five minutes of skew MUST be refused `TIME_INVALID`,
and it never decides which result is newest. [AR-16]

Every acceptance the verifier holds for the repository MUST be weighed for a fork, whatever
its tree (this receipt's; the previous receipt's and every anchoring receipt's when it counts
and its chain reads and names this repository; and every other receipt's), and two that are
different acceptances at one seq by signed content ([the same acceptance](acceptance-v1.md#the-chain),
AC-2), or a fork the key history shows ([key changes](acceptance-v1.md#key-changes), AC-6),
are `CONFLICTING_RECEIPTS`; one given twice, in any envelope, counts once; then the
newest acceptance for this tree and repository among every one the verifier holds (this
receipt's, every other receipt's, and the previous receipt's and every anchoring receipt's
when it counts and is for this tree and repository) MUST decide, whatever input it arrived
through, and the newest is the one at the highest chain position (era, then seq), never the
latest `timeVerified`; when this receipt's own acceptance is the newest and `FAILED`, the verdict
refuses with that acceptance's codes and R23 adds none; a newer acceptance that is `FAILED` is
`TREE_DECIDED_FAILED`. [AR-17]

Without the verifier's clock, a verifier MUST report a history of more than one acceptance
that would hold as not checked. [AR-18]

Of another receipt, a verifier MUST read only the acceptance line signed by the plane's
acceptance key, and MUST NOT judge its other lines: a line that does not read beside that
acceptance leaves the receipt counting. [AR-19]

### R32 step by step

R32 runs its steps in this order, and the first step that refuses ends it. A step that
cannot be checked for want of an input does not end it. Without the previous receipt there
is nothing to compare: at seq 0 of era 0 R32 holds (the genesis has no previous acceptance),
at seq 0 of a later era it holds when the acceptance names its era's break (AR-27), and
above 0 it is not checked (AR-20), once the key history has been weighed (AR-24). Without
the anchoring path an acceptance signed by a retired key is not anchored (AR-26). When
nothing refused and either was not checked, R32 is not checked, with each limit listed. Of the previous receipt and of every anchoring receipt
only the acceptance line is read, as of another receipt (AR-19).

Whether or not the previous receipt was given, a fork the key history shows MUST first be
refused `CONFLICTING_RECEIPTS`: a second handover, or an acceptance held at a change's
position above seq 0 (this receipt's, the previous receipt's or an anchoring receipt's) whose
`previousDigest` is not the change's fork marker ([key changes](acceptance-v1.md#key-changes),
AC-6); an acceptance at seq 0 of a later era names the era's break, and AR-27 judges it.
[AR-24]

A verifier MUST refuse a previous receipt over a receipt's caps (its bytes or its lines)
`RECEIPT_TOO_LARGE`, and one without an acceptance line signed by the plane's acceptance key
in force at that acceptance's seq `SIGNATURE_INVALID`. [AR-21]

A verifier MUST then refuse `CHAIN_BREAK` ([chain breaks](acceptance-v1.md#chain-breaks),
AC-13) an acceptance at seq 0 of a later era (this receipt's, the previous receipt's or an
anchoring receipt's) whose `previousDigest` is not the line digest of the break record of the
key history's line that started that era, and a previous receipt in another era than this
acceptance: a path across a break is never continuous, while the first acceptance of a later
era that names its break holds its link without a previous receipt, as the genesis does, and
without a key history whose line holds that break, the first acceptance of a later era is a
link not checked (AR-20). [AR-27]

A previous acceptance whose chain block does not read, that is for another repository (its
chain's `repositoryId`), or whose seq is not below this acceptance's MUST be refused
`CHAIN_LINK_MISMATCH`, except that one at this acceptance's own seq that is another
acceptance by signed content ([the same acceptance](acceptance-v1.md#the-chain), AC-2) is a
fork, `CONFLICTING_RECEIPTS`. [AR-22]

A previous acceptance whose seq is more than one below this acceptance's MUST be refused
`CHAIN_GAP` (the acceptances between were not given, or the plane skipped a number), and one
exactly one below whose line digest is not the link's `previousDigest` MUST be refused
`CHAIN_LINK_MISMATCH` (the link is stale, names another acceptance at that seq, or the
previous receipt is not the plane's exact bytes, since an unsigned envelope member changed or
a signature added changes the line digest, and the report says so); times are not compared
along the chain. [AR-23]

A verifier MUST then refuse every anchoring receipt that cannot count: one over a receipt's
caps (its bytes or its lines) `RECEIPT_TOO_LARGE`, one without an acceptance line signed by
the plane's acceptance key in force at that acceptance's seq `SIGNATURE_INVALID`, one whose
chain block does not read or is another repository's `CHAIN_LINK_MISMATCH`, and one that is
another acceptance by signed content (AC-2) at the seq of this acceptance, of the previous
receipt's or of another anchoring receipt's `CONFLICTING_RECEIPTS`: an anchoring receipt is
never left out. [AR-25]

When this acceptance's key in force is a retired key of the line and it sits in the line's
last era (in an era before a break nothing is anchored, AC-13), a verifier MUST then check
its anchoring path ([anchoring](acceptance-v1.md#anchoring-what-a-retired-key-signed),
AC-7), which runs across every later key change up to the seq before the last one's, each
link whose two ends it holds: a `previousDigest` that is the line digest of no acceptance
held one seq below, or a seq before a change on the path at which no acceptance held has that
change's fork marker as its line digest, is `CHAIN_LINK_MISMATCH`, so a copy in other bytes
beside the line a link names (the same acceptance by signed content, AC-2) neither breaks the
path nor fills it; with no refusal, a path
with a seq that no anchoring receipt fills is not anchored, and `signed by a retired key, not
anchored to its key change` is listed in the report's limits, while an anchoring receipt
outside the path (a change's own seq included) is weighed for a fork and for the tree's
decision (AR-17, AR-25) and is no part of the path. [AR-26]

## Which contract version a rule reads

| Rules | Version | Why |
|---|---|---|
| R9, R20 | the current one | What a merge needs is decided at merge time. |
| R13, R18, R21, R26, R28, R30 | the one the completion names | What the gate or build server was asked to run, the nonce lifetime it ran under, and the signers, triggers and route it was allowed. A current version that asks for more, or allows less, is caught by R11. |
| R11, R12 | both | They compare the two. |

A verifier MUST NOT take which contract version is current from the order a caller lists
versions in. [AR-10]
Online, the plane numbers its versions 1, 2, ... and the highest is current. Offline, the
current one is the version whose digest the plane named in its signed acceptance
(`https://zerotrustintelligence.io/ztip/currentContract`), as it stood at `timeVerified`.
Without either, R9, R11, R12 and R20 are not checked, and the verdict cannot be accepted.

## Level 2: the signing identity

A level-2 completion is signed by a platform identity, not an enrolled key, so there is no
enrollment line and R8 does not apply its ceiling. Rules R26 to R31 hold trivially below
level 2 and judge the signing identity at level 2. They are pure rules over an explicit
input: the `CertificateIdentity` read from the certificate in the completion's Sigstore
bundle (on the `github` and `public-good` routes), or the claims the plane recorded in the
witness line (on the `plane-witnessed` route). Reading is not trusting: the claims count only
because the verdict is accepted only when R2 verified the same bundle (certificate chain to
the route's trust root, signed certificate timestamp, log entry, signature), or the witness
key's signatures on the completion and witness lines. On the `github` route R2 is
not checked until a timestamp-capable helper exists, so its receipts are judged on their
claims and never accepted. The numeric repository and owner ids are authoritative,
and the names are checked as well, because names are what people read.

## Runtime enforcement and level 2

Runtime enforcement evidence is written by a gate: the separate-account service that holds
the gate key watches the agent's session and records the covered window in the completion it
signs. Rule R21 refuses an enforcement block from any issuer that is not a gate, that is from
any completion whose binding is not `plane-enrollment`. A level-2 completion is issued by the
build server, so it never carries a block R21 accepts.

**A contract with `requireEnforcement` true is therefore unsatisfiable at level 2 for now:**
every level-2 completion under it is refused with `ENFORCEMENT_EVIDENCE_MISSING`. An operator
who wants both runtime enforcement and build-server receipts uses a contract for each or
chooses one.

**Future work: enforcement at level 2.** The target design is a gate-signed enforcement
statement for the same tree, with its enrollment line, named by the level-2 acceptance and
judged by R21. Its known problems, which keep it out of this version:

- Trees made by the platform for pull requests and merge queues (the test-merge commit's
  tree, a merge-queue tree) are never produced in an enforced session: no gate watched an
  agent make them, so no gate statement can be for that tree.
- Enforcement is never stronger than the gate's own level. A receipt would carry a level for
  each, the build server's for the checks and the gate's for the session, and every screen and
  verdict would have to show both, or an early-warning session could pass for a level-2 one.
- Human and fork commits cannot carry it: a person working without an agent session, or a
  contributor from a fork, has no gate the plane enrolled.

## The commit at level 2, and pull requests

The certificate names the commit the build ran on (Source Repository Digest, .1.13). For a
pull request that is the platform's test-merge commit (`refs/pull/N/merge`) and for a merge
queue the queue's own commit: commits the platform makes and later discards, which a later
auditor's clone does not hold. A verifier that had to resolve that commit itself could never
check a pull request's receipt after the fact.

So the plane records it. Before it signs, the plane reads the certificate's commit, resolves
its tree through its GitHub App, and requires that tree to equal the subject; the acceptance
then carries the commit with the run (`.../ztip/run` `commit`). R29 requires the completion's
`source.commit`, the certificate's commit and the acceptance's recorded commit to be one
commit, and R6 compares the subject with the tree in the auditor's hand. An auditor verifies
from the receipt, the contract and the trust anchors alone; a commit the auditor does hold
(`--commit`) is compared too.

**What this gives up.** Offline, the step "this commit's tree is the subject" is the plane's
word, signed in its acceptance, instead of a computation in the auditor's clone. It is still
sound: the commit and the tree are each signed by a party the verifier already trusts for
them (the platform's certificate names the commit, the build identity signed the subject),
and the link between them is checked online by the plane, which is a trust root for the
acceptance at every level. What the auditor needs to judge is the tree, and R6 still checks
that against the code in hand.

## Stated limits

- **Work before the session.** The work window is the session the plane minted. Work an
  agent did before that session started is outside every receipt: R21 covers the session
  from its plane-recorded start to the end of the check run, and nothing earlier.
- **A short window.** No rule sets a shortest session: a session opened one second before
  the checks ran is accepted, because the rules cannot tell a quick fix from work done
  elsewhere and brought in. The verdict prints the covered window and its length so a
  reader sees it; a short window proves little, and a policy that needs more asks for it
  outside these rules.
- **Paths.** No rule proves that a change touched only the allowed paths or none of the
  forbidden ones: the completion does not list changed paths. The path lists matter to the
  acceptance rules only when the contract changes (R11). See
  [contract terms](contract-terms-v1.md).
- **What the checks test.** No rule shows that a check tests anything useful.
- **Receipts never shown.** R23 orders the acceptances it is given, and R32 checks one link
  at a time; an acceptance newer than the newest a reader holds cannot be seen without a
  head kept outside the plane ([why a hash chain](acceptance-v1.md#why-a-hash-chain)); a failure that was
  never submitted, or that the holder does not have, cannot be seen.
- **A retired key.** What a verifier given the history does with a retired key is AC-4 to
  AC-8; what stays open is this. A verifier that pinned an older key and is not given the
  history cannot see that the key was retired: whoever holds the retired key can still sign
  for that verifier at any seq, the genesis included, and the report then says `key changes
  not followed` in its limits at every seq. Given the history, whoever holds a leaked retired
  key, or every retired key, can still make a receipt below a retirement seq that is partial,
  never accepted, with `signed by a retired key, not anchored to its key change`: anchoring
  is transitive (AC-7), so an anchor is as strong as the newest key, whose fork marker ends
  every path. Whoever holds the newest key and the one before it can write a history of their
  own, which shows as a second handover only to a verifier that also holds the real entry. A
  fork shows only between two signed contents the verifier holds: a forged acceptance it
  never compares with the real one at its seq is no fork, which is why an old receipt needs
  its anchoring path. The other way round, whoever holds a leaked retired key can sign
  another acceptance at a seq that key signed and hand it to a verifier beside an honest,
  anchored receipt: the verifier cannot tell that forgery from the plane's own fork, so the
  receipt is refused (`CONFLICTING_RECEIPTS`), on the safe side, and the reason says a retired
  key signs at that seq (AC-2).
- **A lost key.** A chain break (AC-11 to AC-15) starts a new era of a repository's chain
  under a key the verifier pins anew, written down apart from the plane: no key before the
  break vouches for it, so a verifier that pinned a key before the break is refused when
  given the history (`CHAIN_BREAK_UNTRUSTED`: the break is untrusted for it, AC-14) and,
  without it, sees only the break's new key fail to verify. Anyone can write a break record
  with a key of their own and put it anywhere in the history; it counts for no verifier whose
  pinned key does not reach its new key, wherever it sits, and only refuses, never accuses
  the plane. The receipts before the break stay
  partial for good, never accepted, since anchoring stops at a break, and whoever holds the
  lost key can still make such partial receipts below the break's seq in its era. A receipt
  signed by the lost key at or above the break's seq in that era is refused, an honest one
  whose record the plane lost included: the break's seq and last held acceptance are the
  plane's word, which the verifier compares with the acceptance it holds there but cannot
  check further. A verifier that is not given the history does not see the break: it judges
  the new era's first acceptance as a link it cannot check without the break record, and the
  old era's receipts as before.
- **An older era's key history.** A verifier given only the history of the current era
  (AC-16) cannot tell which key was in force in an era before it: it checks no signature
  there and says so (AC-18), and a receipt of that era is partial at best. Given that era's
  archived history, it judges the receipt under the key in force at its position, and the
  receipt is still partial at best, since anchoring stops at a break (AC-13). Whoever holds
  the keys of an ended era can write an archive of their own for it; what it vouches for is
  partial at best, whatever archive is given.
- **A restore.** A plane restored from a backup that does not break its chains (AC-19) signs
  positions a second time; only a verifier that holds both acceptances at one position sees
  it (`CONFLICTING_RECEIPTS`). A `PLANE_RESTORED` break is the plane's word that it was
  restored; a verifier cannot check it, and it changes nothing a verifier trusts (AC-14).
- **A key handed on unused.** An entry at the position of the entry before it (AC-10) is the
  plane's word that the key between them signed nothing in the chain, and a break's seq is
  its word that the lost key signed nothing it still holds at or above it (AC-15); the
  verifier cannot check either. An acceptance that such a key did sign is then signed by a
  key in force at no position: whoever holds it sees `SIGNATURE_INVALID`, never
  `CONFLICTING_RECEIPTS`, as with every acceptance a key signs at a position where the
  history does not put it in force.
- **The plane.** At early warning and level 1 the plane is a trust root by construction:
  the rules show that its statements agree, not that it is honest. At level 2 on the
  `plane-witnessed` route the plane also vouches for the build's identity.
- **Level 2 trusts GitHub and the signing instance.** The rules show that a certificate's
  claims match the contract; they cannot show that GitHub issued an honest token, and a
  trust root snapshot does not show revocations since it was taken. A merge that bypassed
  the plane's check is not visible in any receipt.
- **The default route.** Under a contract that lists no routes, a verifier accepts
  `plane-witnessed` only; `github` and `public-good` are accepted only where the licensee
  listed them in `level2.allowedSigningRoutes`.

## What the rules replace

The 1.0-draft reader (`ztip.chain`) checks that a bundle is internally consistent and was
never an acceptance verifier. Its known gaps, pinned as they are in
[`tests/test_legacy_acceptance_gaps.py`](../../tests/test_legacy_acceptance_gaps.py), are
closed here: a pass answering no required check (R13); a pass with a failed check (R15);
different receipts for one tree (R23); evidence that does not match its digest (R25); a
receipt outside its time window (R18, R19); a receipt naming records that are not there or
actors other than the bound ones (R7, R22); members outside the seal (DSSE signs exact
bytes, R2). Authorization records leave the receipt: inside it, their job is done by R7, R18
and R19.
