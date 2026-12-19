# Acceptance: ZTIP profile v1 of the SLSA verification summary

Predicate type: `https://slsa.dev/verification_summary/v1` (SLSA v1.2), filled as this
profile says. No new predicate type.
Schema: [`schemas/v2/acceptance-v1.schema.json`](../../schemas/v2/acceptance-v1.schema.json).
Status: ZTIP 2.0 development draft.
The chain and the key changes carry identifiers of their own (AC-1 to AC-8). The rest of
what this document requires is held by the numbered rules of
[acceptance rules](acceptance-rules.md#the-rules) and the statements of
[the receipt file](receipt-file.md), which name what it defines.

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
| `https://zerotrustintelligence.io/ztip/chain.era` | yes, in the block | This acceptance's era of the repository's chain: 0 until the chain first breaks, then one more for each chain break ([chain breaks](#chain-breaks)). An integer, never negative. |
| `https://zerotrustintelligence.io/ztip/chain.seq` | yes, in the block | This acceptance's place in its era of the repository's chain: 0 for the era's first acceptance (in era 0, the genesis), then one more for each acceptance the plane signs for the repository in that era. An integer, never negative. |
| `https://zerotrustintelligence.io/ztip/chain.previousDigest` | yes, in the block | `{"sha256": ...}`, closed: the line digest of the repository's previous acceptance in the same era (seq one less), the SHA-256 of its exact envelope bytes without the LF, signatures included, as `inputAttestations[].digest` names a line. At seq 0 of era 0 it is the genesis value, 64 hex digits that are all `0`; at seq 0 of a later era it is the line digest of the break record that started the era (AC-11); at any other place it is not the genesis value. |
| `https://zerotrustintelligence.io/ztip/chain.previousDigest.sha256` | yes, in the block | That digest in lowercase hex: the genesis value at the genesis (era 0, seq 0) and only there. |
| `https://zerotrustintelligence.io/ztip/chain.repositoryId` | yes, in the block | The repository's numeric id, the contract's `repository.id` ([contract terms](contract-terms-v1.md)), at every level. |

The extension fields are named by URI, as the SLSA verification summary allows. Unknown
fields are ignored; the chain block is closed, and a member it does not name is refused.

## The chain

Each acceptance carries the link to the previous acceptance the plane signed for the same
repository (`https://zerotrustintelligence.io/ztip/chain`), so the order of a repository's
acceptances, and that none was taken out, can be checked offline from the receipts alone.

- One plane signs a repository's chain. An acceptance's place in the chain, its position, is
  the pair of its era and its seq, and positions are ordered by era, then by seq. Wherever
  these documents compare seqs (an order, a fork at one seq, a link one seq below, the seq
  of a key change or a break), they compare positions, and two positions in different eras
  are never one seq apart: an acceptance in one era is never a link, an anchor or a fork
  against an acceptance in another era. A plane MUST number a repository's acceptances by
  era and seq: era 0 until the chain first breaks and one more at each chain break ([chain
  breaks](#chain-breaks)), and in each era from seq 0 up, one more for each in the order it
  signs them, no number skipped or used twice; MUST write into each acceptance above an
  era's seq 0 the line digest of the one before it in that era (the SHA-256 of its exact
  envelope bytes without the LF, signatures included) and into the first acceptance of a
  later era the line digest of the break record that started it (AC-11); and MUST write the
  genesis value, 64 hex digits that are all `0`, at the genesis, era 0 seq 0, and at no
  other place. [AC-1]
- A link and a fork each have their own test of when acceptance lines are the same
  acceptance. A link names exact bytes: a chain link (`previousDigest`), a key change's fork marker
  and an anchoring path hold only for the line whose exact envelope bytes, signatures
  included, have the digest they name, so the same statement in other bytes (a signature's
  unsigned `keyid` changed, a signature added, the envelope's members reordered or spaced) is
  never the line a link names. A fork is signed content: acceptance lines, each with a valid
  signature by the plane's acceptance key in force at its seq, are the same acceptance when
  their payload type and payload bytes are the same, whatever envelope bytes are around them,
  and lines at one position are a fork only when that signed content differs. A verifier MUST
  use the first test for every link (R32, a fork marker, an anchoring path) and the second
  wherever acceptances are counted or weighed for a fork (R23, R32), so that one given twice
  counts once in any envelope, and nobody without the plane's key can make a fork out of an
  honest acceptance. [AC-2] A fork at a seq that a retired key of the line signs may be the
  plane's own or a forgery made with that key once it leaked: the verifier cannot tell which,
  refuses it all the same (`CONFLICTING_RECEIPTS`, the safe side), and its reason says that a
  retired key signs at that seq ([stated limits](acceptance-rules.md#stated-limits)).
- A plane MUST sign every line it signs once (each enrollment, witness line, acceptance,
  key-change entry and revocation list), keep the exact line it signed, and serve exactly
  those bytes whenever it gives that line out again (in a receipt, as a previous or
  anchoring receipt, in a key history). [AC-9] Lines name each other by their exact bytes:
  the completion's binding names the enrollment line by its digest, the acceptance names the
  enrollment, completion and witness lines by theirs, and a chain link, a fork marker, an
  anchoring path and a key history name acceptances and entries. The same content signed
  again is other bytes. An acceptance or entry signed again is never a fork (AC-2), but never
  the line a link names either, so a receipt built on it is refused `CHAIN_LINK_MISMATCH`.
  An enrollment or witness line signed again changes the digests the acceptance names, so an
  acceptance over it is other content, and beside the acceptance over the first line at the
  same seq it is a fork (`CONFLICTING_RECEIPTS`). Ed25519 signatures, and P-256 signatures made with deterministic
  nonces (RFC 6979) and then given the low S, come out the same when made again; other
  P-256 signatures do not.
- The block is required at every level. An acceptance without it, or with a member it does
  not name, is refused at stage 4 (`STATEMENT_INVALID`, R0). Absence never means the
  genesis: an acceptance without the block is refused, never taken as the first.
- The chain order is the order of a repository's acceptances: R23 decides which acceptance
  for a tree is the newest by its position (`era`, then `seq`), never by `timeVerified`. R32
  checks the link against the previous receipt when the verifier is given it, and R22
  compares `repositoryId` with the judged repository's id.
- After a key change the plane signs from the seq the change names with its new key. A key
  history lets a verifier follow the chain across the change offline, from any key it pinned
  ([key changes](#key-changes)). After a chain break the plane signs a new era of the chain
  from seq 0, which no path joins to the era before it ([chain breaks](#chain-breaks)).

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
  This is the shape of a transparency log's signed head and of a key rotation that the old
  and the new key both sign, kept to what one writer needs.

### Key changes

The plane's acceptance key may change. A key change is its own statement, a key-change
entry: it names the old key, the new key, the seq from which the new key signs the
repository's acceptances, and the line digest of the last acceptance the old key signed (the
fork marker). The plane serves the entries of a repository, oldest first, as its key history,
one era at a time ([one key history per era](#one-key-history-per-era), AC-16),
though no verdict depends on that order (AC-5);
a verifier given the history (`--key-history`) and the key it pinned follows the chain across
every change offline (R2, R22.signature). This is the rotation pattern of TUF's root role:
each change is signed by the key it retires and by the key it brings in, so the history can
be walked from any key in it, and a leaked old key alone cannot hand the chain to a key of
its own choosing for a verifier that pinned a newer key.

- A plane MUST sign each key-change entry with both the old key and the new key, each in its
  own algorithm (a change may hand over from an Ed25519 key to a P-256 key or back), and MUST
  name in it the era of the chain it changes the key of and the seq in that era from which
  the new key signs, above the genesis seq in era 0 (in a later era seq 0 too), and, as
  `lastAcceptanceDigest`, the line digest of the last acceptance the old key signed (the
  acceptance at the seq before the entry's in its era; AC-10 says what an entry at the
  position of the entry before it names, and AC-12 what one at seq 0 of a later era names),
  which is never the genesis value; a verifier MUST NOT
  use an entry that a signature by either key does not verify, and a history holding one
  cannot be used
  (`KEY_INVALID`). [AC-3]
- The old key is retired at the entry's seq, for good, and never comes back into force: a
  history whose new key is a key its line already holds (the oldest key, or the new key of an
  entry before it) cannot be used (`KEY_INVALID`). A revocation list has no seq, and an
  enrollment has none either: a list signed by a retired key of the line is refused
  (`KEY_INVALID`, R3), since a retired key never signs a current list, and an enrollment
  signed by a retired key counts only when anchored (AC-8). A verifier MUST judge an
  acceptance at the entry's position or above under the new key and one below it under the
  old key, the retired key signing at or above its retirement position being
  `SIGNATURE_INVALID` (R2, R22.signature), MUST judge an acceptance whose position does not
  read under the newest key of
  the line alone (the step that reads its chain then refuses it, AR-15, AR-22, AR-25), MUST
  judge a revocation list under the newest key of the line alone, and
  MUST take an enrollment as signed by the plane only when a key of the line signs it.
  [AC-4]
- The first entry's old key is the oldest key of the line, and the newest key of the line is
  the last entry's new key. Without a key history, or with one that cannot be used, the line
  is the pinned key alone: it is the newest key, and no key is retired. Without an acceptance
  whose chain reads (a receipt with no acceptance line), a key history given is not weighed:
  the line is the pinned key alone, the history gives no code, and the missing line decides at
  stage 6 (`ACCEPTANCE_MISSING`, R22.signature). A history that holds
  a second handover (AC-6) makes no line: neither handover is in force, and no key is newest
  or retired. A verifier MAY pin any key of the history, the newest included, and MUST then
  walk the history from it (backwards to older keys through each entry's signature by its new
  key, forwards through each entry's signature by its old key), where each entry's old key
  MUST be the new key of the entry before it, at its position or above it (AC-10), and a history
  that does not hold this way, or whose line of keys does not hold the pinned key, cannot be used
  (`KEY_INVALID`), where "before it" is in the line's order, never the file's: a verifier MUST read
  every line of the history and check each record by itself before it judges any of them
  (which breaks count, AC-14, which records are a second handover, AC-6, and the line), MUST
  then put the records that count in the line's order, each after the record whose new key is
  its old key, from the record whose old key is no record's new key, MUST hold records that do
  not make one such line as a history that cannot be used, and MUST give the same verdict
  whatever the order of the history's lines in the file; with a second handover it MUST instead take a line signed by the pinned key
  or by any key the history names as signed by the plane's acceptance key wherever a rule
  asks for one (R2, R3, R22.signature), so that the fork is refused at stage 7 (R23, R32)
  whatever key was pinned and wherever the entries sit. [AC-5]
- Entries that hand over from the same old key with different signed content (payload type
  and payload bytes, as for an acceptance, AC-2) are a second handover, wherever they sit in
  the file and whatever their positions: a fork, and neither entry is in force (the same
  signed content counts once, in any envelope). An acceptance the verifier holds at an
  entry's position, above seq 0, whose `previousDigest` is not the entry's
  `lastAcceptanceDigest` is a fork as well, since the plane signed both (at seq 0 of a later
  era the acceptance names the era's break, AC-13). An acceptance at the seq before an
  entry's whose line digest is not
  the entry's marker is not by itself a fork, since its envelope may have been written again:
  it is not the acceptance the marker names, and a link or an anchoring path that needs it
  refuses it (AC-7, R32). A verifier MUST check each entry of a second handover as any entry
  (AC-3) and MUST report every such fork in R23 and R32, `CONFLICTING_RECEIPTS`. [AC-6]
- A chain's current key is the key that last signed an acceptance in it or the key a valid
  key-change entry in that chain handed it to, whichever is later, and the next key change
  comes from that key: a plane MUST sign each key-change entry of a chain with the chain's
  current key as its old key, so that a chain idle across any number of key changes is handed
  on from key to key without anyone keeping a retired private key; a plane MUST give each
  entry and break record the era of the line where it sits (0 until the history's first
  break, then one more after each break), MUST give an entry the position of the entry
  before it only when the key it hands over from signed no acceptance in the chain, and MUST
  then name the fork marker of the entry before it, since the last acceptance signed is the
  same one; and a verifier MUST take an entry at the position of the entry before it, whose
  old key is that entry's new key and whose fork marker is that entry's, as the next change
  of the line, so that a key handed the chain and handed it on at one position is in force
  at no position, and MUST hold a history holding an entry or break whose era is not the
  line's era where it sits, or at a position below the entry before it, or at its position
  with another fork marker, as one that cannot be used (`KEY_INVALID`). [AC-10]

### Anchoring what a retired key signed

A key change retires a key that may have leaked, and whoever holds a leaked key can sign what
it signed before its retirement seq. A change's fork marker is signed by its new key, and
each acceptance names the one before it by the digest of its exact bytes, so a path of links
from an acceptance up to the one a marker names carries that marker's key's vouching down to
it. Anchoring is transitive: a change's new key may itself be retired by a later change, and
whoever holds both keys of a change can write that change and its marker themselves, so the
path runs across every later change up to the last one, whose marker the newest key signs.
This is the consistency proof of a transparency log carried up to its newest signed head,
kept to one writer: the cost is that a verifier of an old receipt needs its stretch of the
chain, up to the last key change.

- An acceptance whose key in force at its position is a retired key of the line (any key but
  the newest) counts only when it is anchored to the newest key, across every key change
  above it, through its anchoring path, which runs within one era: the repository's
  acceptances at every seq of its era from the one above it up to the seq before the last
  change's (the change whose new key is the newest
  key), the last change's own seq never part of it (`--anchor-receipt`), each signed by the plane's
  acceptance key in force at its seq, each one's `previousDigest` the line digest of the one
  below it (this acceptance's for the first), the line digest of the one at the seq before
  each change on the way that change's `lastAcceptanceDigest`, and the line digest of the
  last one, or of this acceptance when it sits at the seq before the last change's, the last
  change's `lastAcceptanceDigest`. A path that stops at the change that retired this
  acceptance's key while a later change retired that change's new key is never enough: it
  ends at a key that is itself retired. A verifier MUST check each link of that path, a link
  that does not hold being `CHAIN_LINK_MISMATCH` (R32), and without the whole path MUST NOT
  report the receipt accepted, MUST list `signed by a retired key, not anchored to its key
  change` in the report's limits, and MUST make the verdict at most partial (AR-20, AR-26).
  [AC-7]
- The acceptance names the enrollment by the digest of its exact bytes (R22), so an
  enrollment signed by a retired key of the line is anchored when that acceptance counts,
  signed by the newest key or anchored itself (AC-7). A revocation list is never anchored,
  since only the newest key signs a current list (AC-4). A verifier MUST refuse an enrollment
  signed by no key of the line (`SIGNATURE_INVALID`, R2), MUST judge the acceptances of other
  receipts, of the previous receipt and of the anchoring path under the key in force at their
  seq, and MUST NOT ask a path of them: none of them makes a receipt accepted alone. [AC-8]

A key history file is lines, each ending in LF, each one key-change entry, or one break record
([chain breaks](#chain-breaks)), in the exact DSSE
envelope of a receipt line ([receipt file](receipt-file.md#lines)): the envelope's members and
each signature entry's are closed as a receipt line's are (RF-9, RF-10), the base64 forms are
RF-2's, other signatures beside the two are ignored as on a receipt line, payload type
`application/vnd.in-toto+json`, and a statement whose predicate type is
`https://zerotrustintelligence.io/ztip/key-change/v1` (a break record's is
`https://zerotrustintelligence.io/ztip/chain-break/v1`). Schema:
[`schemas/v2/key-change-v1.schema.json`](../../schemas/v2/key-change-v1.schema.json), closed at
every depth.

| Field | Required | ZTIP value |
|---|---|---|
| `subject` | yes | Exactly one subject, `{"digest": {"sha256": ...}}`: the SHA-256 of the new key's bytes. |
| `predicate.plane.id` | yes | The plane id, `urn:uuid:...`: the plane the verifier trusts. |
| `predicate.repositoryId` | yes | The repository whose chain changes key: its numeric id, as in the chain block. |
| `predicate.era` | yes | The era of that chain the entry changes the key of: the line's era where the entry sits, 0 until the history's first break, then one more after each break (AC-10). An integer, never negative. |
| `predicate.seq` | yes | The old key's retirement seq in that era: the first seq of the era the new key signs, above 0 in era 0, and from seq 0 up in a later era (AC-3, AC-4). |
| `predicate.lastAcceptanceDigest` | yes | `{"sha256": ...}`, closed: the fork marker (AC-3). |
| `predicate.previousKey.keyId` | yes | The old key's id: its algorithm, `:SHA256:` and the hex SHA-256 of its bytes ([key algorithms](verifier.md#key-algorithms)). The key is read in the algorithm its id names. |
| `predicate.previousKey.publicKey` | yes | The old key's bytes in the one form its algorithm takes, standard base64 with padding. |
| `predicate.newKey.keyId` | yes | The new key's id, in the same form. |
| `predicate.newKey.publicKey` | yes | The new key's bytes in the one form its algorithm takes, standard base64 with padding. |

### Chain breaks

A key change needs the old key's signature (AC-3). When the plane has lost the acceptance key
a repository's chain is in (the private key is gone, or it may be in other hands and the plane
will not sign with it again), nothing can sign that handover, and the plane breaks the chain
(it breaks it too when it was restored from a backup, AC-19)
instead: it ends the chain's era and starts the next one, from seq 0, under a new key. A chain
break is its own statement, a break record, signed by the new key alone: it names the
repository, the lost key, the new key, the era it ends and the seq in that era where the
plane stops holding acceptances, the line digest of the last acceptance the plane still holds
there, and the reason. It is the first record of the key history of the era it starts
(AC-16), and reaches the verifier through `--key-history`; no other input carries
it. Nothing before a break vouches for what comes after it, so a break is never a link: the
new key is trusted only because the verifier pins it, or a key after it, written down apart
from the plane, as at install, and a break counts only through that pinned key (AC-14).

- A plane that cannot sign a key change for a chain because the chain's current key (AC-10)
  is lost, or that was restored from a backup (AC-19), MUST instead sign a break record with the new key, naming as its previous key that
  current key; as its era the era it ends, the line's era where it sits; as its seq the first
  seq of that era the plane does not hold, one above the last acceptance it still holds in
  that era, or 0 when it holds none there (only in a later era than 0); as `lastHeldDigest`
  the line digest of that last acceptance, or, at seq 0, the line digest of the break record
  that started the era, never the genesis value; and its reason from the closed list of the
  field table below; it MUST NOT sign with the lost key again, and MUST start the next era,
  the break's era plus one, with the new key from seq 0, giving that era's first acceptance,
  as its `previousDigest`, the break record's line digest (the SHA-256 of its exact envelope
  bytes without the LF, signatures included), so that the new era names the exact break it
  starts from; and a verifier MUST NOT use a break record that a signature by its new key does
  not verify, MUST NOT ask for or read a signature by its previous key, and MUST hold a
  history holding a record it cannot use as one that cannot be used (`KEY_INVALID`). [AC-11]
- A key history holding breaks is one line of keys in which a break hands the chain on as an
  entry does: its previous key is the new key of the entry or break before it in the line's
  order (AC-5), at that record's position or above it in its era (AC-10), and a break from one key beside an entry,
  or another break, from the same key with other signed content is a second handover (AC-6).
  Every entry and every break at one position name the same acceptance, as fork marker or as
  `lastHeldDigest`, and an entry or break at seq 0 of a later era names the line digest of
  the break record that started the era (of any envelope of its signed content the history
  holds, AC-6). Without a key history, or with one that cannot be
  used, the pinned key is taken as in force at every position (AC-5). A break's new key is in force from seq 0 of the era
  the break starts, and every key of the era a break ends is in force there only below the
  break's seq: a verifier MUST judge an acceptance under the key in force at its position
  (AC-4), MUST take an acceptance at a seq at or above a break's in the era that break ends,
  or in an era the line does not reach, as signed by no key in force (`SIGNATURE_INVALID`,
  R2, R22.signature), and MUST hold a history that does not hold this way as one that cannot
  be used (`KEY_INVALID`). [AC-12]
- A verifier MUST hold every era as a chain of its own: an acceptance at seq 0 of a later era
  whose `previousDigest` is not the line digest of the break record that started the era (of
  any envelope of its signed content the history holds, AC-6), wherever the verifier holds it (this receipt's, the previous receipt's, an anchoring
  receipt's or another receipt's), and a previous receipt in another era than this
  acceptance, are `CHAIN_BREAK` (R32, R23, AR-27, AR-28), never a link, while the first
  acceptance of a later era that names its break holds its link without a previous receipt,
  as the genesis does; an anchoring receipt in another era is no part of any path; anchoring
  stops at a break, so an acceptance in an era before the line's last era is never anchored,
  whatever anchoring receipts are given (they are weighed for a fork and for the tree's
  decision alone, AR-17, AR-25), and the verdict on it is at most partial, with `signed
  before a chain break, not anchored across it` in the report's limits (AR-20); and whenever
  it weighs a key history holding a break that counts (AC-14), it MUST list `chain
  break at era E seq S (REASON)` in the report's limits for each such break, whatever the
  verdict; a history that makes no line of keys (one that cannot be used, or one holding a
  second handover) lists no break, and an untrusted break is never listed (its code says
  it). [AC-13]
- A break record is signed by its new key alone, which can be anybody's key, so a break counts
  only through the key the verifier pinned: a break counts (as a break, as a step of the line
  of keys, as one side of a second handover, or as anything else) only when its new key is
  the pinned key or a key anchored to it through the history, that is a key the line reaches
  walking back from the pinned key, each entry vouched for by its new key's signature and
  each break by its new key's: starting from the pinned key, a record whose new key is a key
  reached is vouched for, and its old key is reached in turn. Every other break is untrusted,
  wherever it sits in the file (before, between or after the records that count, or in
  another era), and so is every break of the history when no record hands the chain to the
  pinned key (when the pinned key is its oldest key, or no key of it at all), and a history
  whose records do not each read and verify by themselves (AC-11) cannot be used before any
  break of it is judged untrusted. A verifier MUST work out which breaks are trusted from the
  whole history before it judges any break or handover, MUST NOT weigh an untrusted break for
  anything, a fork included (it is never one side of a second handover),
  MUST read the rest of the history without it, and MUST refuse it with its own code,
  `CHAIN_BREAK_UNTRUSTED` (R22.signature, stage 5), never `CONFLICTING_RECEIPTS`: so nobody
  without a key of the plane can make fork evidence out of a break, and a verifier that
  pinned a key before a break the plane did make is told to pin the break's new key,
  written down apart from the plane. [AC-14]
- A break's last held acceptance is the plane's word, signed by the break's new key, of where
  the era the break ends stops: the keys of that era are in force there only below the
  break's seq (AC-12), so an acceptance of that era at or above it is refused, one the plane
  signed and then lost included. A verifier MUST compare `lastHeldDigest` with the
  acceptance it holds at the seq before the break's in the era the break ends, when it holds
  that acceptance as a line (this receipt's, the previous receipt's, an anchoring receipt's
  or another receipt's; when it holds more than one there, any of them), and MUST then begin that break's limit line with `chain break at
  era E seq S (REASON), last held acceptance held` when its line digest is
  `lastHeldDigest`, or with `chain break at era E seq S (REASON), last held acceptance not
  the one held` when it is not; one that is not is not by itself a fork, for the reason AC-6
  gives, and since no path crosses a break it changes no verdict. [AC-15]

A break record is one line of the key history file, in the envelope that file's entries take,
with payload type `application/vnd.in-toto+json` and a statement whose predicate type is
`https://zerotrustintelligence.io/ztip/chain-break/v1`. Schema:
[`schemas/v2/chain-break-v1.schema.json`](../../schemas/v2/chain-break-v1.schema.json), closed
at every depth.

| Field | Required | ZTIP value |
|---|---|---|
| `subject` | yes | Exactly one subject, `{"digest": {"sha256": ...}}`: the SHA-256 of the new key's bytes. |
| `predicate.plane.id` | yes | The plane id, `urn:uuid:...`: the plane the verifier trusts. |
| `predicate.repositoryId` | yes | The repository whose chain restarts: its numeric id, as in the chain block. |
| `predicate.era` | yes | The era the break ends: the line's era where it sits (AC-10). The next era, this one plus one, starts from seq 0 under the new key (AC-11). An integer, never negative, and below `MAX_EXACT_INTEGER`, so that the era it starts, one more, is an exact integer too. |
| `predicate.seq` | yes | The first seq of that era the plane does not hold: one above the last acceptance it still holds in the era, or 0 when it holds none there, which only a later era than 0 may (AC-11). The era's keys are in force below it only (AC-12, AC-15). |
| `predicate.lastHeldDigest` | yes | `{"sha256": ...}`, closed: the line digest of the last acceptance the plane still holds in that era, or at seq 0 the line digest of the break record that started the era; never the genesis value (AC-11). Compared with the acceptance the verifier holds there (AC-15). |
| `predicate.reason` | yes | Exactly `KEY_LOST` (the private key is gone), `KEY_COMPROMISED` (it may be in other hands, and the plane will not sign with it again) or `PLANE_RESTORED` (the plane was restored from a backup, and its chains continue in a new era, AC-19); any other value is refused, never read as absent. |
| `predicate.previousKey.keyId` | yes | The lost key's id: its algorithm, `:SHA256:` and the hex SHA-256 of its bytes ([key algorithms](verifier.md#key-algorithms)). It names the key; it never signs. |
| `predicate.previousKey.publicKey` | yes | The lost key's bytes in the one form its algorithm takes, standard base64 with padding. |
| `predicate.newKey.keyId` | yes | The new key's id, in the same form. |
| `predicate.newKey.publicKey` | yes | The new key's bytes in the one form its algorithm takes, standard base64 with padding. |

### One key history per era

A trusted break begins a fresh key history for the era it starts. Nothing before a break
vouches for what comes after it (AC-11), so the era it starts needs no record of the eras
before it, and a receipt of an older era is judged with that era's own history, archived as
it stood when the era ended. Each era's history has its own cap, so a break can always be
written, however many key changes the eras before it made: there is no point after which a
lost key can never be recovered.

- A plane keeps a repository's key history one era at a time: the history of era 0 holds
  the key-change entries of era 0, and the history of a later era holds, first, the break
  record that started that era and then the key-change entries of that era; a break record is
  in the history of the era it starts, never of the era it ends. Each era's history holds at
  most `MAX_KEY_CHANGES` records, the break that starts it included, so a plane can always
  sign a break, which is the first record of the next era's history. A plane MUST serve the
  history of every era of a repository, the current era's and each ended era's, each as a
  file of its own, MUST NOT change an ended era's history once the break that ends it is
  signed (that history is archived as it stood), and MUST NOT put more than
  `MAX_KEY_CHANGES` records in one era's history. [AC-16]
- A verifier obtains each era's history from the plane, which serves it (AC-16), or from
  whoever hands it the receipts, who keeps each era's history beside the receipts of that era
  as it keeps the receipts. `--key-history` repeats: one file for each era, in any order, or
  a file holding the histories of more than one era one after another, read the same way; an
  empty file is the history of era 0 with no key change. A verifier MUST take every file
  given with `--key-history` as part of one key history, MUST read every line of every file
  before it judges any of them (AC-5), MUST count a record that two files hold once (AC-6),
  and MUST hold as a history that cannot be used (`KEY_INVALID`) one with a file over
  `MAX_KEY_HISTORY_BYTES` bytes or `MAX_KEY_CHANGES` lines, or with an era whose history
  holds more than `MAX_KEY_CHANGES` records over every file given (the key-change entries of
  that era and the break records that start it, each signed content once), or with files
  that together, a file given twice counted twice, are over `MAX_KEY_HISTORY_TOTAL_BYTES`
  bytes or `MAX_KEY_HISTORY_TOTAL_LINES` lines, and MUST check each file's caps and the caps
  of the files together as it reads them, before it parses any line or checks any
  signature. [AC-17] The whole history a verifier is handed is so bounded, whoever chose it,
  and judging it takes time in proportion to its size. A plane still writes as many eras as
  it needs (AC-16): a verifier judging a receipt so many eras older than the key it would pin
  that their histories are over these caps pins a key of a nearer era instead (AC-18).
- The line of keys starts in its first era: era 0 when its first record in the line's order
  (AC-5) is a key-change entry, or when it has no record; when that record is a break, the
  era that break starts, or era 0 when that break ends era 0 and an empty file was given as
  era 0's history. The history of every era from the first era to the line's last era is
  given; the history of an era below the first era is not, and a verifier cannot know which
  key was in force there. To judge a receipt in full, a verifier is given the history of
  every era from the receipt's own era up to the era of the key it pins: histories that leave
  out an era between two eras they hold make no one line of keys, and cannot be used (AC-5,
  `KEY_INVALID`). In an era below the first era a verifier MUST still take an acceptance at
  or above the seq of a break of the line that ends that era as signed by no key in force
  (`SIGNATURE_INVALID`, AC-12), MUST NOT check any other signature there (the signature of
  this receipt's acceptance there is not checked, nor, when the first era is not era 0, that
  of an enrollment no key of the line verifies, the completion then being checked under the
  gate key that enrollment names; R2, R22.signature), MUST weigh an acceptance there that a
  previous, anchoring or other receipt holds for nothing, as if that receipt were not given,
  MUST list `key history before era F not given, signatures in it not checked` in the
  report's limits, F being the line's first era, MUST NOT report the receipt accepted, and,
  when that and AR-20's limits are all that was not checked, MUST make the verdict partial
  without being asked for (AR-20). [AC-18]

### A plane restored from a backup

A plane restored from a backup holds its chains as they stood when the backup was taken. The
acceptances, key changes and breaks it signed after that are gone from it, though others may
hold them, and every key in the backup may have been copied with it. Signing on from the
restored head would sign positions a second time; a break with the reason `PLANE_RESTORED`
is the plane's honest record that it was restored, and its chains continue in a new era.

- A `PLANE_RESTORED` break is a break like any other: it counts only through the pinned key
  (AC-14), and a verifier judges it, and the eras it ends and starts, as AC-11 to AC-18 say;
  its reason only says why, in its limit line (AC-13). A key-change entry the plane signed
  after the backup, from the key the break hands over from, is a second handover beside the
  break (AC-6) for a verifier that holds it, refused `CONFLICTING_RECEIPTS`: it is one. A
  plane restored from a backup MUST, before it signs anything again for a chained
  repository, break that repository's chain as AC-11 says, with the reason `PLANE_RESTORED`
  and a new key that no backup holds, ending the era it holds at the first seq above the last
  acceptance it holds there and naming that acceptance as `lastHeldDigest` (so an acceptance
  it signed above that before the restore is refused, AC-12, and the next era starts clean),
  and MUST NOT sign at a position of an era the restore gave back. [AC-19]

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
