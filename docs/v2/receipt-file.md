# ZTIP 2.0 receipt file

Status: ZTIP 2.0 development draft. Code: [`ztip/v2/receipt.py`](../../ztip/v2/receipt.py)
and [`ztip/v2/jsonio.py`](../../ztip/v2/jsonio.py). Tests:
[`tests/test_v2_receipt_file.py`](../../tests/test_v2_receipt_file.py).

A receipt is one file, `receipt-<tree>.intoto.jsonl`, of in-toto statements, each in a
[DSSE](https://github.com/secure-systems-lab/dsse) envelope, one envelope per line.

## Lines

- Every line ends with a single LF (`0x0A`), the last line included. A CR (`0x0D`)
  anywhere in the file is refused, and so is an empty line (R1).
- Each line is one JSON object: the DSSE envelope, with `payloadType`
  `application/vnd.in-toto+json`, a base64 `payload` and a `signatures` array.
- **Line digest.** A line's digest is the SHA-256 of the exact bytes of that line,
  excluding the LF. `repository.binding.digest` in the completion and
  `inputAttestations[].digest` in the acceptance are line digests. Nothing is
  re-serialized: a verifier MUST compute every line digest over the exact bytes it was
  given, and a holder MUST carry every line byte for byte. [RF-1]
- **Lines are found by predicate type, never by position.** Line 1, 2 and 3 in this
  document are names, not places: the enrollment is the line whose statement has predicate
  type `https://zerotrustintelligence.io/ztip/gate-key/v1`, the completion
  `.../ztip/completion/v1`, the acceptance `https://slsa.dev/verification_summary/v1`, and
  at level 2 on the `plane-witnessed` route the witness `.../ztip/witness/v1`
  ([witness](witness-v1.md)), signed by the plane's level-2 witness key.
- **Level 2 on a certificate route.** On the `github` and `public-good` routes the
  completion line is a Sigstore bundle, media type
  `application/vnd.dev.sigstore.bundle.v0.3+json`, whose `dsseEnvelope` member is the
  completion's DSSE envelope and whose `verificationMaterial` carries the short-lived
  certificate and its log entry or signed timestamp. A verifier reads the envelope inside
  as it reads any other line; the line digest is still the SHA-256 of the whole line. The
  in-toto bundle format says each line "SHOULD be an envelope"; ZTIP departs from that here
  because the certificate travels with the signature and the Sigstore bundle is the
  form Sigstore clients write and verify. A bundle carries only a completion bound by
  `oidc-certificate`: a bundle holding any other statement, or a completion with any other
  binding, is refused with `ENVELOPE_INVALID` (R1, stage 3), and nothing in it is counted.
  Vectors `settled-carrier-bundle-enrollment-bound-*`, `settled-carrier-bundle-witness-bound-*`
  (refused) and `settled-carrier-bundle-certificate-bound-*` (read).
- **A receipt holds only the line kinds this document lists.** A verifier MUST compare a
  type value, the envelope's `payloadType`, the bundle's `mediaType` or the statement's
  `predicateType`, byte for byte with the closed set of types the documents name: the value
  after JSON string decoding, compared as UTF-8 bytes, with no letter-case folding, no
  trimming and no normalisation (of text or of a URI), so that no value counts as the type it
  spells; MUST refuse with
  `ENVELOPE_INVALID` (R1) a line whose `payloadType` or whose statement's `predicateType`
  holds any character outside `0x21` to `0x7E`, and a line whose statement's `predicateType`
  is not exactly the type of the enrollment, the completion, the acceptance or the witness;
  and MUST NOT read or count anything in that statement. [RF-12] So a known type in upper case, with a space, a control
  character or an escaped NUL beside it, spelled with a ligature, a dotted or dotless i, a
  full-width letter or a zero-width space, is refused; so is one with a trailing slash or
  `http` for `https`, a bundle whose media type is in upper case, a revocation list (it is
  not a line of a receipt: [revocation list](revocations-v1.md)) and a statement of any type
  ZTIP does not know. A type written with JSON escapes (`\/` for a slash) is, after
  decoding, the exact type, and is read. No line is ignored. Vectors
  `settled-predicate-type-*`, `settled-media-type-upper-case-*`,
  `settled-payload-type-unit-separator-*`, `settled-unknown-line-refused-*`,
  `settled-revocation-line-*`, `settled-carrier-bundle-unknown-statement-*`.
- **Only the exact carriers are read.** A verifier reads a line only when it is one of the two
  exact carriers in [Carriers a verifier recognises](#carriers-a-verifier-recognises), with
  exactly the members listed there, holding one in-toto statement with exactly the members
  listed there. It MUST refuse every other line with `ENVELOPE_INVALID` (R1) and MUST NOT
  read anything inside it, so a statement in it counts for nothing: an envelope of any other
  payload type, a Sigstore bundle of any other media type, part of an envelope
  (`{"payload": "AA=="}`, `{"signatures": []}`), a bare statement, a JSON object that is no
  carrier (`{}`, `{"hello":1}`, `{"dsseEnvelope": {}}`), and a carrier or a statement with a
  member outside its own (`dsse_envelope` beside an envelope's members, `predicate_type` in a
  statement). [RF-10] A payload of the exact envelope
  that is not one strict JSON object with a `predicateType` string (`{}`, `[1]`, text that is
  not JSON) holds no statement: it is refused with `STATEMENT_INVALID` (R0), in a line and in
  a bundle alike. Vectors `settled-no-carrier-*`, `settled-carrier-*`, `settled-lookalike-*`.
- **Two statements of one known kind are refused** (`STATEMENT_INVALID`, R0), in one line or
  in two. A receipt holds at most one enrollment, exactly one completion, at most one witness
  and at most one acceptance; a verifier never chooses between two. A receipt that holds
  no completion, or two statements of one known kind, has no single reading to judge: a
  verifier MUST refuse it with the codes of R0 and R1 only, those of its first failing stage
  ([stage order](acceptance-rules.md#the-stage-order)), and MUST NOT run the other rules on
  it; they are reported not run. [RF-11] So two copies of a passing completion give
  `STATEMENT_INVALID` alone. An empty file holds no line, so no line is refused: it gives
  `STATEMENT_INVALID` alone; a file of one empty line gives `ENVELOPE_INVALID` alone (the
  empty line is a stage 1 fault, the missing completion a stage 4 one). A line refused under RF-9 or RF-10 is not read, so a
  statement hidden in it is not counted: one more such line beside a passing receipt gives
  `ENVELOPE_INVALID` alone; so is a line refused under RF-12. Vectors `settled-two-completions-*`, `settled-two-enrollments-*`,
  `settled-no-completion-*`, `settled-empty-file-*`, `settled-one-empty-line-*`.
- **Known-kind lines the binding does not use are refused** (`STATEMENT_INVALID`, R0): an
  enrollment line unless the completion's binding is `plane-enrollment`, a witness line
  unless it is `plane-witnessed`. So a level-2 receipt carries no enrollment line, a
  certificate-route receipt no witness line, and a level-1 or early-warning receipt no
  witness line.

## Carriers a verifier recognises

A verifier reads the two carriers below and no others, each with exactly these
members, and refuses every other line (RF-10):

| Carrier | Its members, and no others | Accepted for |
|---|---|---|
| A DSSE envelope whose `payloadType` is exactly `application/vnd.in-toto+json`, with a payload in the one base64 form RF-2 allows (below) holding one strict JSON statement | `payloadType`, `payload`, `signatures`; each signature entry `sig` and, if present, `keyid` | every line |
| A Sigstore bundle of media type exactly `application/vnd.dev.sigstore.bundle.v0.3+json` whose `dsseEnvelope` is such an envelope with one signature entry | `mediaType`, `dsseEnvelope` and `verificationMaterial`, in [the bundle profile](#the-bundle-profile) | a completion bound by `oidc-certificate` only |

The statement such an envelope holds is a JSON object whose members are among the four of an
in-toto Statement v1: `_type`, `subject`, `predicateType` and `predicate`. A statement with any
other member at its top level is refused with `ENVELOPE_INVALID` (R1), and nothing in it is
read (RF-10). Its `predicateType` is exactly the type of one of the line kinds above, or the
line is refused (RF-12). What the predicate holds is the predicate's own document's to say; unknown
fields there are ignored.

Standard in-toto and Sigstore readers take more than those two forms. Each form below is
refused, and nothing in it is read or counted, because another reader would read a
statement in it that this verifier would not judge:

| Refused carrier | Why a reader would read it |
|---|---|
| A DSSE envelope with the predicate-specific in-toto type `application/vnd.in-toto.<predicate>+json` | in-toto's envelope specification allows it beside `application/vnd.in-toto+json` |
| A DSSE envelope with the in-toto type in another letter case, with white space around it, or with a parameter (`; charset=utf-8`) | media types are compared case-insensitively, and many readers trim or drop parameters |
| A DSSE envelope with any other `payloadType` (`application/json`, `text/plain`, ...) | in-toto tells consumers to rely on `predicateType`, not on the media type |
| A base64 value (a `payload`, a `sig`, or one in a bundle's verification material) in the URL-safe alphabet, without its padding, with non-zero pad bits, with white space or line breaks in it, or with characters outside the alphabet (RF-2) | DSSE readers accept either alphabet; lenient decoders skip white space, missing padding and unknown characters, and ignore pad bits; and the two Sigstore libraries differ: one refuses the URL-safe alphabet and reads white space, the other the reverse |
| A bundle outside [the bundle profile](#the-bundle-profile): a member outside its own (`raw_bytes`, a certificate chain, a public key, a `timestampVerificationData` beside a log entry), a member missing, a second signature, log entry or timestamp, a whole number written in another form than a string of digits, hex in upper case (RF-13); a log entry body that is not exactly its canonical form (RF-14); a checkpoint with a second signature line or any other departure from its form (RF-15) | protobuf's JSON readers take the snake_case field names too; the libraries read numbers differently; one Sigstore library verifies every timestamp it is given and the other ignores them; one compares the body's hex text and whole signature list and the other only its decoded payload hash; and they read a checkpoint's extra signature lines differently |
| A payload in UTF-16 or UTF-32, or after a byte order mark (RF-9) | Python's `json.loads` on bytes, and other readers, detect all three encodings |
| A Sigstore bundle of an older or other spelling: `application/vnd.dev.sigstore.bundle+json;version=0.1`, `application/vnd.dev.sigstore.bundle+json;version=0.2`, `application/vnd.dev.sigstore.bundle+json;version=0.3`, the v0.3 type in another letter case, with spaces, or any other media type | Sigstore's bundle format requires clients to accept the three older spellings, and a reader that looks for `dsseEnvelope` reads any of them |
| A statement whose `predicateType` is a known type in another letter case, with white space or a control character beside it, or spelled with characters outside ASCII (a ligature, a dotted or dotless i, a full-width letter, a zero-width space) (RF-12) | readers that compare types as URIs without letter case, that trim, case fold or normalise them, or that stop at a NUL, read it as the known type |
| A bare statement: a line that is itself an in-toto statement, not an envelope | a reader that looks for `predicateType` reads it |
| A line with more than one of the above, or a carrier with a member outside its own (envelope members beside a `dsseEnvelope`, `dsse_envelope` beside an envelope's members) | a reader that looks for any one part reads it |
| A line that is not strict JSON (duplicate member names, a lone surrogate) | a lenient JSON reader reads it |
| A member name in another letter case, in snake_case, or with a character outside printable ASCII (`PayloadType`, `dsse_envelope`, `predicate_type`, the long s, the Kelvin sign, the Turkic dotless i, full-width letters) | readers that compare member names without letter case, that fold or normalise Unicode, or that also take snake_case names as protocol buffer readers do, read it as the member it looks like |

### Encoding and member names

Every receipt line, and every payload an envelope carries, is UTF-8 JSON with no byte order
mark, and every member name in it is printable ASCII. A verifier MUST refuse with
`ENVELOPE_INVALID` (R1), before reading anything in it, a line or a payload whose bytes are
not valid UTF-8, begin with a byte order mark (U+FEFF) or hold a NUL byte (every UTF-16 and
UTF-32 form of a JSON text holds one, with or without a byte order mark), and a line in which
any member name of any object, at any depth, in the line or in a payload, holds a character
outside printable ASCII (`0x20` to `0x7E`: a letter outside ASCII, a combining mark, a
zero-width or other invisible character); it MUST then compare member names exactly, byte
for byte, with no case folding, no Unicode normalisation and no underscore removed,
anywhere. [RF-9] So `PayloadType`, `dsse_envelope` and `predicate_type` are not the members
they look like, and a line or a statement spelled with them is refused (RF-10). Vectors
`settled-encoding-*`, `settled-non-ascii-name-*` and `settled-lookalike-*`;
`settled-non-ascii-value-read-*` holds characters outside ASCII in a value, not a name, and
is read.

The order in which a line is read is fixed: [reading order](#reading-order).

## Reading order

A verifier reads each line in this order, so that two verifiers give the same code. The
first fault found decides the line's code and its stage in the
[stage order](acceptance-rules.md#the-stage-order) (AR-12), and nothing after it is read.
The table is held to the reference's reader (`receipt.READING_ORDER`) by a test, and each
step that sits beside another stage has a vector of two faults that tells the two stages
apart (`settled-stage-*`, listed with the stage order).

| Check, in this order | Code | Stage |
|---|---|---|
| the line's bytes (RF-9) | `ENVELOPE_INVALID` | stage 1 |
| the line is strict JSON (RF-3 to RF-6) | `ENVELOPE_INVALID` | stage 1 |
| the line is a JSON object | `ENVELOPE_INVALID` | stage 2 |
| the line's member names (RF-9) | `ENVELOPE_INVALID` | stage 1 |
| the bundle's members, and its `dsseEnvelope` is an object (RF-10) | `ENVELOPE_INVALID` | stage 2 |
| the envelope's members and each signature entry's (RF-10) | `ENVELOPE_INVALID` | stage 2 |
| the envelope's shape: a canonical base64 `payload` (RF-2), at least one signature, no more than `MAX_SIGNATURES` (`RECEIPT_TOO_LARGE`), each `sig` canonical base64, a `keyid` that is a string | `ENVELOPE_INVALID` | stage 2 |
| the bundle profile: its members at every depth, one signature, one log entry or one timestamp, its base64 values, whole numbers and hex, the log entry's body and the checkpoint (RF-2, RF-13 to RF-15) | `ENVELOPE_INVALID` | stage 2 |
| the bundle's `mediaType`, then the envelope's `payloadType`, exactly (RF-12) | `ENVELOPE_INVALID` | stage 3 |
| the payload's bytes (RF-9) | `ENVELOPE_INVALID` | stage 1 |
| the payload is strict JSON (RF-3 to RF-6) | `STATEMENT_INVALID` | stage 1 |
| the payload's member names (RF-9) | `ENVELOPE_INVALID` | stage 1 |
| the payload is a JSON object | `STATEMENT_INVALID` | stage 2 |
| the statement's members (RF-10) | `ENVELOPE_INVALID` | stage 2 |
| the `predicateType` is a string | `STATEMENT_INVALID` | stage 2 |
| the `predicateType` value, exactly (RF-12) | `ENVELOPE_INVALID` | stage 3 |
| a bundle holds a completion bound by `oidc-certificate` (RF-10) | `ENVELOPE_INVALID` | stage 3 |

Before any line is read, the file itself: over its byte cap or its line cap, it is refused
with `RECEIPT_TOO_LARGE` and nothing is read; a CR, a last line without its LF and an empty
line are `ENVELOPE_INVALID`; a line over its byte cap is `RECEIPT_TOO_LARGE` and is not read.
All of these are stage 1, and the other lines are still read. A line refused at any step is
not counted (RF-10, RF-12). The statement of a line read to the end is judged by the rules,
from stage 4 on.

## Base64

Every base64 value in a receipt line has exactly one accepted form. The values are the
envelope's `payload` and each signature entry's `sig`, and in a Sigstore bundle every base64
value of its verification material: the certificate's `rawBytes`, and in each log entry
`logId.keyId`, `inclusionPromise.signedEntryTimestamp`, `inclusionProof.rootHash`, each item
of `inclusionProof.hashes` and `canonicalizedBody`, each `signedTimestamp` of
`timestampVerificationData.rfc3161Timestamps`; and inside the log entry's body its signature's
`signature` and `verifier` (RF-14). A value is accepted only when it is:

- a non-empty JSON string in the standard alphabet of RFC 4648 (`A-Z a-z 0-9 + /`), never the
  URL-safe one;
- padded with `=` to a multiple of four characters;
- canonical: decoding it and encoding its bytes again gives the same text, so the pad bits
  are zero (RFC 4648 section 3.5) and there is no white space or line break in it.

A verifier MUST refuse with `ENVELOPE_INVALID` (R1), at stage 2 (the carrier's shape), a
line holding a value at one of these places in any other form, or one that is not a string,
and MUST make this check itself, before any library reads the line or the bundle: nothing in
the line is read or counted, and no signature on it is judged. [RF-2] DSSE v1.0.2 says
verifiers "MUST accept either" alphabet; ZTIP departs from it, because the two Sigstore
libraries read the other forms differently (one refuses the URL-safe alphabet and skips white
space, the other the reverse), so one bundle would be accepted by one verifier and refused by
another, and because every writer of a ZTIP line (the gate, the plane, a Sigstore client)
writes the standard alphabet, padded. Values inside a statement are its schema's to define:
the acceptance's nonce is unpadded URL-safe base64 by its schema, and is read. Vectors:
`settled-base64-url-safe-*` (every envelope in URL-safe base64: refused),
`settled-base64-unpadded-*`, `settled-bundle-base64-*` (one value of the bundle in a refused
form each); every other vector is the standard alphabet, padded.

## The bundle profile

A Sigstore bundle in a receipt line has exactly one form, and a verifier checks every part of
it itself, at stage 2, before any library reads the bundle: no library decides first. The
media type is exactly `application/vnd.dev.sigstore.bundle.v0.3+json` (RF-12, stage 3); no
other version of the bundle format is read.

The bundle holds exactly the members below, at every depth: each one present, of the JSON type
named, and no others. "Base64" is a value in the one form of [Base64](#base64), and "of 32
bytes" one that decodes to exactly 32 bytes. "Whole number" is a JSON string of ASCII digits
with no sign, no white space and no leading zero unless the number is zero (protobuf's JSON
mapping of a 64-bit integer). "Hex" is lower-case hexadecimal (`0-9 a-f`) only.

| Object | Its members, each required, and no others |
|---|---|
| the bundle | `mediaType` (a string), `dsseEnvelope` (an object), `verificationMaterial` (an object) |
| `dsseEnvelope` | the envelope's members (RF-10), with exactly one signature entry |
| `verificationMaterial`, log form | `certificate` (an object) and `tlogEntries` (a list of exactly one object) |
| `verificationMaterial`, timestamp form | `certificate` (an object) and `timestampVerificationData` (an object) |
| `certificate` | `rawBytes` (base64) |
| the item of `tlogEntries` | `logIndex` (a whole number), `logId` (an object), `kindVersion` (an object), `integratedTime` (a whole number), `inclusionPromise` (an object), `inclusionProof` (an object), `canonicalizedBody` (base64: the body of RF-14) |
| `logId` | `keyId` (base64 of 32 bytes) |
| `kindVersion` | `kind` (exactly `dsse`) and `version` (exactly `0.0.1`) |
| `inclusionPromise` | `signedEntryTimestamp` (base64) |
| `inclusionProof` | `logIndex` (a whole number), `rootHash` (base64 of 32 bytes), `treeSize` (a whole number), `hashes` (a list, possibly empty, of base64 values of 32 bytes each), `checkpoint` (an object) |
| `checkpoint` | `envelope` (a string: the signed note of RF-15) |
| `timestampVerificationData` | `rfc3161Timestamps` (a list of exactly one object) |
| the item of `rfc3161Timestamps` | `signedTimestamp` (base64) |

The log form serves the `public-good` route, whose time comes from the log entry; the
timestamp form serves the `github` route, which keeps no log. A verifier MUST refuse with
`ENVELOPE_INVALID` (R1), at stage 2 and before any library reads the bundle, a bundle that
departs from this table in any way: a member missing, null or of another JSON type; a member
outside it (`timestampVerificationData` beside a log entry, `raw_bytes`, a certificate chain
or a public key in place of the certificate); a second signature entry on its envelope, a
second log entry or a second timestamp; a value in another form; hex in upper case. [RF-13]
Each certificate route takes one form: `public-good` the log form, `github` the timestamp form.
A bundle is verified under the route its completion names, never under its binding: on the
`public-good` route a bundle of the timestamp form, on the `github` route a bundle of the log
form, and a bundle whose completion names `plane-witnessed`, are not verified, and the
completion is refused with `SIGNATURE_INVALID` (R2) at stage 5, before R30 is reached.
Vectors `settled-bundle-member-*`, `settled-bundle-number-*`, `settled-bundle-profile-*`,
`settled-bundle-route-form-*`.

### The log entry's body

The log entry's `canonicalizedBody` decodes to the bytes of the entry the log signed. A
verifier reads them as one strict JSON object (RF-3 to RF-6) holding exactly:

| Object | Its members, each required, and no others |
|---|---|
| the body | `apiVersion` (exactly `0.0.1`), `kind` (exactly `dsse`), `spec` (an object) |
| `spec` | `envelopeHash` (an object), `payloadHash` (an object), `signatures` (a list of exactly one object) |
| `envelopeHash` and `payloadHash` | `algorithm` (exactly `sha256`) and `value` (64 hex characters) |
| the item of `signatures` | `signature` (base64) and `verifier` (base64 of one certificate in PEM, below) |

The certificate in PEM is the line `-----BEGIN CERTIFICATE-----`, then the certificate's DER
bytes in base64 (the one form of RF-2) in lines of 64 characters, the last one 64 or fewer,
then the line `-----END CERTIFICATE-----`, every line ending in one LF and nothing else: no
CR, no header, no white space, no other text. The body's bytes are exactly its canonical form
(RFC 8785, which for these members and values is: members sorted by name, no white space and
no escape in any string). So the body is exactly
`{"apiVersion":"0.0.1","kind":"dsse","spec":{"envelopeHash":{"algorithm":"sha256","value":"..."},"payloadHash":{"algorithm":"sha256","value":"..."},"signatures":[{"signature":"...","verifier":"..."}]}}`
with its four values written in. A verifier MUST refuse a body in any other form with
`ENVELOPE_INVALID` (R1), at stage 2 and before any library reads it. [RF-14] Whether the body is about this
envelope (its payload hash, its signature and its certificate) is the verifier's own check at
stage 5 ([verifier](verifier.md#the-certificates-claims), VF-4). Vectors
`settled-bundle-body-*`.

### The checkpoint

The inclusion proof's `checkpoint.envelope` is a signed note in exactly this form, each line
ending in one LF and nothing after the last:

1. the origin, in the form of a Rekor v1 log (which a `dsse` 0.0.1 entry implies): zero or more
   characters from `0x20` to `0x7E`, then a space, `-`, a space, and one or more ASCII digits
   (the log's tree id), and nothing after them;
2. the tree size: a whole number, as above, of the same value as the inclusion proof's
   `treeSize`;
3. the root hash: base64 of 32 bytes;
4. an empty line;
5. one signature line: the em dash (`U+2014`, the UTF-8 bytes `0xE2 0x80 0x94`), one space, the key
   name (one or more characters from `0x21` to `0x7E`, `+` excepted), one space, and base64 of
   more than 4 bytes (a 4-byte key hint, then the signature).

No other line, no CR, no extension line, and no second signature line, even by a key the
trusted root names: a verifier MUST refuse any other note with `ENVELOPE_INVALID` (R1), at
stage 2 and before any library reads it. [RF-15] So an origin without its ` - ` and tree id
(which one Sigstore library reads as a log of another version and the other does not), a
size other than the proof's, a size with a leading zero, a root hash one byte short or one byte long, a key
name holding `+`, and a signature line of no more than the key hint are each refused there.
The log entry's `logIndex` and its proof's `logIndex` are not compared: a sharded log numbers
its entries across shards and its proofs within one. Whether the note's root hash is the one
the proof leads to and its signature verifies under the log's key is the Sigstore library's
to judge (`SIGNATURE_INVALID`, R2). Vectors `settled-bundle-checkpoint-*`.

## Strict JSON

A verifier MUST refuse an envelope or a statement that declares the same member name
twice in any object. [RF-3] RFC 8259 leaves the meaning of a duplicate to each parser, so
one reader would see `"result": "FAILED"` and another `"PASSED"` in the same bytes. For the
same reason:

- A verifier MUST refuse two member names in one object that are equal when ASCII letter
  case is ignored (`A` to `Z` taken as `a` to `z`, and nothing else: `"result"` and
  `"Result"`). [RF-4] A reader that matches names without regard to case would see a
  duplicate. No other folding is done: `"k"` and the Kelvin sign, or `"ss"` and the sharp s,
  are two names, and a name outside printable ASCII is refused by RF-9 in any case (in a
  payload after the strict JSON check, so with `ENVELOPE_INVALID`). This is a refusal only:
  it never makes one name stand for another, and names are compared exactly (RF-9). Vectors
  `settled-member-case-folded-*`, `settled-member-kelvin-in-payload-*`,
  `settled-member-sharp-s-in-payload-*`.
- A verifier MUST refuse a number that does not round-trip to a finite value: `1e400`, which
  common parsers read as infinity; a non-zero number that underflows to zero, such as
  `1e-400`; and an integer outside -(2^53 - 1) to 2^53 - 1, which a reader holding numbers
  as IEEE 754 doubles cannot hold exactly (the I-JSON rule of RFC 7493); and a zero
  written with a minus sign (`-0`, `-0.0`), which a reader holding numbers as doubles keeps as
  a negative zero apart from `0`. [RF-5] Vector `settled-negative-zero-*`.
- A verifier MUST read a document of exactly 64 nested arrays and objects and MUST refuse
  one nested deeper (`[]` counts as one level). [RF-6]

The package's reader refuses all of these, and also a byte order mark, bytes that are not
UTF-8, `NaN` and `Infinity`, and strings holding a lone surrogate. A byte order mark, bytes
that are not UTF-8 and a NUL byte are RF-9's, and give `ENVELOPE_INVALID` wherever they
are. Any other such fault in a line is `ENVELOPE_INVALID` (R1); in a statement payload,
`STATEMENT_INVALID` (R0).

## Size limits

Everything a verifier reads before it checks a signature is chosen by whoever handed it
the file, so every count and length is bounded. The byte and line caps are applied before
any JSON is parsed: an oversized receipt is refused with `RECEIPT_TOO_LARGE` (R1) and a
line over the cap is never read, while the other lines are (stage 1); a line with more
signature entries than the cap is refused at stage 2 and not read. A contract text over its cap is refused unread (R0, `CONTRACT_INVALID`). The
item caps are `maxItems` in the schemas, every string in the schemas has a `maxLength`,
and uniqueness is checked in linear time. The values are in
[`ztip/v2/limits.py`](../../ztip/v2/limits.py); a test holds the schemas to them.

| Limit | Value | Why this value |
|---|---|---|
| `MAX_RECEIPT_BYTES` | 2 097 152 | 2 MiB: room for every line a receipt can hold at its largest, and for one more line refused with its own code |
| `MAX_LINE_BYTES` | 524 288 | 512 KiB per line, without its LF: the largest completion the schemas allow (256 checks, every string at its longest) is about 256 KiB as a line |
| `MAX_LINES` | 16 | a receipt holds at most 3 lines, and fewer on a certificate route; the room above lets extra lines be refused one by one with their own codes (RF-12) instead of leaving the whole file unread |
| `MAX_SIGNATURES` | 16 | signature entries on one envelope; each costs a verification |
| `MAX_CONTRACT_BYTES` | 1 048 576 | 1 MiB; the largest contract the schema allows is under 600 KiB |
| `MAX_CHECKS` | 256 | checks in a contract and results in a completion: GitHub Actions runs at most 256 jobs from one matrix, and level 2 runs one job per check |
| `MAX_PATH_PATTERNS` | 256 | each of `forbiddenPaths` and `allowedPaths`; real contracts list far fewer |
| `MAX_REPOSITORIES` | 256 | repositories one gate key is enrolled for; a gate serves one developer machine |
| `MAX_ISSUER_CODES` | 10 | reason codes in a completion: the issuer vocabulary has ten, each listed once |
| `MAX_ACCEPTANCE_CODES` | 64 | reason codes in an acceptance: each once, with room above the vocabulary |
| `MAX_SIGNERS` | 8 | level 2: signing workflows one contract allows |
| `MAX_SIGNER_DIGESTS` | 64 | level 2: approved commits of one signing workflow; years of releases, and retired ones can be removed |
| `MAX_REVOCATION_BYTES` | 1 048 576 | the revocation list file, one line; a list of `MAX_REVOKED_KEYS` entries is about 600 KiB |
| `MAX_REVOKED_KEYS` | 4096 | keys one revocation list names: one gate key per developer machine, replaced every 90 days, and retired keys may be dropped once their enrollments have expired |
| `MAX_KEY_FILE_BYTES` | 4096 | a public key file given to the verifier |
| `MAX_KEY_HISTORY_BYTES` | 65 536 | one key history file given to the verifier, one era's history, with room for `MAX_KEY_CHANGES` records at their largest |
| `MAX_KEY_CHANGES` | 16 | records in one era's key history, the break that starts it included, and lines in one key history file; a change of the plane's acceptance key is rare and planned, and each chain break starts a fresh history (AC-16) |
| `MAX_KEY_HISTORY_TOTAL_BYTES` | 4 194 304 | every key history file given to the verifier together, a file given twice counted twice: room for the histories of 64 eras at their largest |
| `MAX_KEY_HISTORY_TOTAL_LINES` | 1024 | lines in every key history file given to the verifier together, a file given twice counted twice: the histories of 64 eras, each at its cap; a receipt more eras back than that is judged by pinning a key of a nearer era (AC-18) |
| `MAX_TRUSTED_ROOT_BYTES` | 1 048 576 | a Sigstore trusted root given to the verifier; real ones are 7 to 32 KiB |
| `MAX_OUTPUT_BYTES` | 16 777 216 | a kept check output given to the verifier (R25) |

Also bounded: a software-version map holds at most 16 entries and a digest set at most 8
algorithms, each value at most 128 characters (SHA-512 in hex). Lengths of identifiers are
in [identifiers](identifiers.md); times are at most 27 characters.

## Signatures

DSSE signs the pre-authentication encoding of the payload type and the payload's exact
bytes. A line is valid for its role when **at least one** of its signatures verifies
under a key trusted for that role: the plane's acceptance key for the enrollment and the
acceptance; the gate key named by the enrollment, or at level 2 the platform identity,
for the completion. Other signatures on the line are ignored. A line with no signature is
invalid (R1). A `keyid` is an unauthenticated hint that DSSE does not sign. A ZTIP verifier
MUST NOT use the `keyid` to decide anything, and MUST try every signature entry, at most
`MAX_SIGNATURES`, against the role's key (R2); the `keyid` of a Sigstore bundle's signature
entry is never read either, and a verifier MUST remove it before a Sigstore library reads
the bundle, so that no library chooses a key or refuses by it. [RF-7] Vector
`settled-bundle-keyid-other-*`. Every signature ZTIP itself defines is
made over the pre-authentication encoding by an Ed25519 or an ECDSA P-256 key, each
signature in the one form of [key algorithms](verifier.md#key-algorithms); which key may sign
which line is in the [verifier](verifier.md#signatures-and-roles).

## The contract text

The contract is a UTF-8 JSON document, exactly as the plane serves it. Its digest is the
SHA-256 of those bytes; nothing is re-canonicalized. It is not part of the signed
receipt: the completion names it by digest (`contract.digest`) and the acceptance repeats
the digest (`policy.digest`). An offline verifier is given the contract file as an input
and compares the file's digest. The holder of a receipt obtains it in one of two ways:
it is carried beside the receipt file (for example in the same folder or archive, as
`contract-<digest>.json`), or it is fetched from the plane at the acceptance's
`policy.uri`. Either way the digest decides, so where the bytes came from does not matter.
The acceptance's `currentContract` names the version current when the plane accepted, so
a verifier that also has that text can check that the named version was not tightened
since (R11, R12).

## Git object formats

A git tree id is 40 hexadecimal characters in a SHA-1 repository and 64 in a SHA-256
repository; both sit under the in-toto digest name `gitTree`. The completion states
`objectFormat`, and a length that disagrees with `objectFormat` is refused: neither wins
(`SUBJECT_INVALID`, R5). Other digest algorithms in a subject's digest set are ignored, as
the in-toto digest-set specification tells consumers to do, but a subject without a valid
`gitTree` is refused (R5).

## Known limits with common tools

Two widely used tools do not yet read every ZTIP receipt, and an implementer choosing
libraries is better off knowing before they start. The in-toto Go library validates a `gitTree`
digest as a 20-byte (40 hex character) SHA-1 value, so the `Validate` step of a statement
whose subject is a SHA-256 tree (64 hex) fails there, although the in-toto specification
allows both lengths under `gitTree`. And some Sigstore clients accept only SHA-2 or SHA-3
digest names in a statement's subject, so they refuse a subject named only by `gitTree`.
Neither changes what a ZTIP verifier does. A ZTIP verifier built on those tools MUST read
and check the subject itself rather than rely on their validation (R5, R6). [RF-8] ZTIP
keeps `gitTree` because it is
the specification's own name for the object a receipt is about.

**Known limits for implementers at level 2.** A private test of the common Sigstore
libraries (signing a `gitTree` statement keylessly against a local test instance, then
verifying it) found three things the library leaves to the implementer:

- **Some client libraries publish by default when no service address is given.** A signing
  call that names no certificate authority or log address signs with the public-good
  instance and uploads an entry to its public log, and a GitHub attestation call also
  uploads the result to the repository's attestation store unless told not to. For a
  private repository that publishes its name, branch names and commit ids forever. A
  level-2 signer names every service address explicitly, turns uploads off, and uses the
  public-good addresses only when the contract's route is `public-good`. A signer that
  reads its sign-in token from the environment is best given the token explicitly: one
  library takes the first token source it finds, and another variable set by mistake would
  put another identity in the certificate (the identity rules then refuse it).
- **Some verifiers do not check the subject or the payload type.** One widely used
  verifier checks the signature, the certificate and its identity policy, then returns the
  payload type and payload unread, so a validly signed statement about another tree, or a
  payload that is not an in-toto statement, passes it. A ZTIP verifier checks the payload
  type, the statement type, exactly one subject equal to the expected `gitTree`, and the
  predicate type itself, whatever the library returned (R1, R4, R5, R6).
- **One cannot verify a bundle that has a signed timestamp and no log entry.** GitHub's own
  signing instance keeps no transparency log; its bundles carry a signed timestamp instead.
  A verifier library that requires exactly one log entry refuses every such bundle, so the
  `github` route needs a library that accepts a signed timestamp from a trusted timestamp
  authority in place of a log entry (one widely used library was shown to; another was
  not).

## Worked examples

- [`examples/v2/receipt-level-1-pass.intoto.jsonl`](../../examples/v2/receipt-level-1-pass.intoto.jsonl):
  a level-1 pass, three lines.
- [`examples/v2/receipt-level-1-refusal.intoto.jsonl`](../../examples/v2/receipt-level-1-refusal.intoto.jsonl):
  the lint check failed; the gate signed the failure and the plane filed it with a `FAILED`
  summary carrying `COMPLETION_FAILED`.

Level 2, one pass per signing route and one refusal:
`examples/v2/receipt-level-2-github.intoto.jsonl`, `...-public-good...`,
`...-plane-witnessed...` and `...-refusal...` (a `public-good` completion under a contract
that does not list that route, so the plane refused it with `ROUTE_NOT_ALLOWED`). On the
certificate routes the completion line is a Sigstore bundle whose certificate is a test-only
placeholder, since examples have no certificate authority: what a signature verifier would
read from the certificate is in `examples/v2/certificates/`, the explicit input the
level-2 rules take. A verifier refuses that placeholder at stage 2 by the leaf profile
([verifier](verifier.md), VF-10): these examples show the file's form and what the rules make
of the claims, not a bundle that verifies. The level-2 contracts are `examples/v2/contracts/contract-terms-level-2.json`
and `contract-terms-level-2-public-good.json`.

Every digest in them is computed, not illustrative: each line's payload is, byte for byte,
the statement file of the same name in `examples/v2/`; the binding and
`inputAttestations` digests are the line digests; the contract digest is the SHA-256 of
`examples/v2/contracts/contract-terms-v7.json`; and the check definitions, the kept lint
output, the enforcement evidence and the posture report are the small files in
`examples/v2/material/`; at level 2 the witness's subject and token audience are the
SHA-256 of the completion's payload. Only the git trees, commits, run ids, signing-workflow
commit and nonces are made up. The signatures are real Ed25519 signatures made with the
published test-vector keys of RFC 8032 section 7.1 (TEST 1 as the gate key, TEST 2 as the
plane's acceptance key, TEST 3 as the plane's level-2 witness key, TEST 1024 standing in for
a certificate's short-lived key): test-only values, never to be enrolled or trusted
anywhere. `scripts/build-v2-examples.py` writes all
of these files and a test fails if any of them differs from what it writes.
