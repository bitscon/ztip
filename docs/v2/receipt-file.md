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
  `oidc-certificate` (R1).
- **Unknown lines are ignored.** A line whose statement, in the exact envelope, has another
  predicate type is ignored, so that later profiles can add lines. R0 and R1 still refuse
  it unless it is a valid envelope whose payload is one strict JSON statement with a
  `predicateType` string.
- **Every carrier is read, and its statements counted.** A verifier recognises every carrier
  a standard in-toto or Sigstore reader would recognise (listed below) and counts the
  statements inside, whatever the wrapper: a statement whose predicate type is a known ZTIP
  kind counts toward "at most one of each kind", and an in-toto statement in any carrier but
  the one exact form is refused (`ENVELOPE_INVALID`, R1), never ignored, because another
  reader would count it. Only a line that holds a carrier but cannot be decoded into any
  in-toto statement, by any of those carriers, is ignored (an envelope of another kind, a
  bundle whose envelope holds no statement).
- **A line with no carrier is refused.** A line holds a carrier when it has a `payloadType`,
  `payload` or `signatures` member, a `dsseEnvelope` member whose value is an object, a
  `predicateType` member whose value is a string, or a look-alike member name (below). A
  verifier MUST refuse a line that is one strict JSON object and holds no carrier (`{}`,
  `{"hello":1}`, a `dsseEnvelope` that is not an object, or names no reader takes for carrier
  members, such as `dsse-envelope` or `predicate-type`) with `ENVELOPE_INVALID` (R1), as it
  refuses a line that is not one strict JSON object. [RF-10] Vectors `settled-no-carrier-*`.
- **Two statements of one known kind are refused** (`STATEMENT_INVALID`, R0), in one line or
  in two. A receipt holds at most one enrollment, exactly one completion, at most one witness
  and at most one acceptance; a verifier never chooses between two. A receipt that holds
  no completion, or two statements of one known kind, has no single reading to judge: a
  verifier MUST refuse it with the codes of R0 and R1 only (`STATEMENT_INVALID`, and
  `ENVELOPE_INVALID` when a line is refused), and MUST NOT run the other rules on it; they
  are reported not run. [RF-11] So two copies of a passing completion give
  `STATEMENT_INVALID` alone, and a hidden statement under a look-alike name gives
  `ENVELOPE_INVALID` and `STATEMENT_INVALID`. Vectors `settled-two-completions-*`,
  `settled-two-enrollments-*` and `settled-lookalike-*`.
- **Known-kind lines the binding does not use are refused** (`STATEMENT_INVALID`, R0): an
  enrollment line unless the completion's binding is `plane-enrollment`, a witness line
  unless it is `plane-witnessed`. So a level-2 receipt carries no enrollment line, a
  certificate-route receipt no witness line, and a level-1 or early-warning receipt no
  witness line.

## Carriers a verifier recognises

The exact forms ZTIP writes, and the only ones it accepts:

| Carrier | Accepted for |
|---|---|
| A DSSE envelope whose `payloadType` is exactly `application/vnd.in-toto+json`, with a payload in base64 as DSSE allows it (below) holding one strict JSON statement | every line |
| A Sigstore bundle of media type exactly `application/vnd.dev.sigstore.bundle.v0.3+json` whose `dsseEnvelope` is such an envelope | a completion bound by `oidc-certificate` only |

Everything else below is recognised, read and counted, and refused when it holds an in-toto
statement. "An in-toto statement" here is any JSON object with a `predicateType` string,
since in-toto tells consumers to rely on `predicateType` and not on media types; a predicate
type in another letter case, or with white space around it, counts as the kind it spells.

| Carrier a standard reader recognises | Why a reader would read it |
|---|---|
| A DSSE envelope with the predicate-specific in-toto type `application/vnd.in-toto.<predicate>+json` | in-toto's envelope specification allows it beside `application/vnd.in-toto+json` |
| A DSSE envelope with the in-toto type in another letter case, with white space around it, or with a parameter (`; charset=utf-8`) | media types are compared case-insensitively, and many readers trim or drop parameters |
| A DSSE envelope with any other `payloadType` (`application/json`, `text/plain`, ...) whose payload decodes to a statement | in-toto tells consumers to rely on `predicateType`, not on the media type |
| A payload in base64 without its padding, with non-zero pad bits, mixing the two alphabets, or with white space or line breaks in it | lenient decoders skip white space and missing padding and ignore pad bits |
| A payload that is JSON a lenient reader takes (a byte order mark, duplicate member names) | most JSON readers accept both |
| A Sigstore bundle of an older or other spelling: `application/vnd.dev.sigstore.bundle+json;version=0.1`, `application/vnd.dev.sigstore.bundle+json;version=0.2`, `application/vnd.dev.sigstore.bundle+json;version=0.3`, the v0.3 type in another letter case, with spaces, or any other media type, whenever it has a `dsseEnvelope` | Sigstore's bundle format requires clients to accept the three older spellings, and a reader that looks for `dsseEnvelope` reads any of them |
| A bare statement: a line that is itself an in-toto statement, not an envelope | a reader that looks for `predicateType` reads it |
| A line with more than one of the above (envelope members beside a `dsseEnvelope`, or beside statement members) | each part is read: the line is refused, and every statement in it counts |
| A line that is not strict JSON (duplicate member names, a lone surrogate) but that a lenient JSON reader reads | the line is refused (R1), and a statement a lenient reader would find in it still counts |
| A line, a bundle's envelope or a decoded statement with a look-alike member name (below) | readers that compare member names without letter case, or that also take snake_case names as protocol buffer readers do, read it as the member it looks like |

A member name is compared with `dsseEnvelope`, `payload`, `payloadType`, `signatures` and
`predicateType` after compatibility normalisation (Unicode NFKC), full Unicode case folding
(as for RF-4), compatibility normalisation again, and with every underscore removed. A name
that then equals one of those names but is not spelled exactly so is a look-alike:
`PayloadType`, `DsseEnvelope`, `PREDICATETYPE`, `dsse_envelope`, `payload__type`,
`PAYLOAD_TYPE`, `predicate_type`, a name with the long s (U+017F) or the sharp s (U+00DF) for
`s` or `ss`, or one written in full-width letters. Hyphens, spaces and dots are not set
aside: `dsse-envelope` is not a look-alike, and a line holding only such names has no
carrier (RF-10). The Kelvin sign folds to `k`, which no carrier name has. A verifier MUST
refuse a line that holds a look-alike member name, in the line itself, in a bundle's
envelope or in a statement decoded from any envelope's payload (whatever the payload type
or the bundle's media type, and whether or not that statement also has an exact
`predicateType`), with `ENVELOPE_INVALID` whatever else the line holds, and MUST count every
statement a reader of look-alike names would find in it toward "two of one kind" (R0, R1).
[RF-9] So no statement can hide under another spelling: vectors `settled-lookalike-*`, and
`settled-lookalike-kelvin-sign-not-a-carrier-*` for a name that folds but makes no carrier
name.

## Base64

DSSE v1.0.2 says: "Either standard or URL-safe base64 encodings are allowed. Signers may use
either, and verifiers MUST accept either." Its Base64 is RFC 4648, whose section 3.2 requires
the `=` padding unless the referring specification says otherwise, and DSSE does not. So a
`payload` or `sig` value, and a certificate's `rawBytes` in a bundle, is accepted when it is:

- in one alphabet, standard (`A-Z a-z 0-9 + /`) or URL-safe (`A-Z a-z 0-9 - _`), never both;
- padded with `=` to a multiple of four characters;
- canonical: exactly what encoding its bytes in that alphabet gives, so the pad bits are zero
  (RFC 4648 section 3.5), and there is no white space.

A verifier MUST accept a `payload`, a `sig` and a `rawBytes` value in either alphabet when
it meets all three, and MUST refuse every other form (R1, `ENVELOPE_INVALID`). [RF-2] A `sig`
in such a form verifies nothing, so R2 refuses it too, and a statement found in one still
counts. Vectors:
`settled-base64-url-safe-*` (every envelope in URL-safe base64: accepted) and
`settled-base64-unpadded-*` (every envelope without padding: refused); every other vector is
the standard alphabet, padded.

## Strict JSON

A verifier MUST refuse an envelope or a statement that declares the same member name
twice in any object. [RF-3] RFC 8259 leaves the meaning of a duplicate to each parser, so
one reader would see `"result": "FAILED"` and another `"PASSED"` in the same bytes. For the
same reason:

- A verifier MUST refuse two member names in one object that are equal after case folding
  (`"result"` and `"Result"`, `"k"` and the Kelvin sign). [RF-4] A reader that matches names
  without regard to case would see a duplicate.
- A verifier MUST refuse a number that does not round-trip to a finite value: `1e400`, which
  common parsers read as infinity; a non-zero number that underflows to zero, such as
  `1e-400`; and an integer outside -(2^53 - 1) to 2^53 - 1, which a reader holding numbers
  as IEEE 754 doubles cannot hold exactly (the I-JSON rule of RFC 7493). [RF-5]
- A verifier MUST read a document of exactly 64 nested arrays and objects and MUST refuse
  one nested deeper (`[]` counts as one level). [RF-6]

The package's reader refuses all of these, and also a byte order mark, bytes that are not
UTF-8, `NaN` and `Infinity`, and strings holding a lone surrogate. Such a fault in an
envelope is `ENVELOPE_INVALID` (R1); in a statement payload, `STATEMENT_INVALID` (R0).

## Size limits

Everything a verifier reads before it checks a signature is chosen by whoever handed it
the file, so every count and length is bounded. The byte and line caps are applied before
any JSON is parsed: an oversized receipt is refused with `RECEIPT_TOO_LARGE` (R1) and a
line over the cap is never read. A contract text over its cap is refused unread (R0). The
item caps are `maxItems` in the schemas, every string in the schemas has a `maxLength`,
and uniqueness is checked in linear time. The values are in
[`ztip/v2/limits.py`](../../ztip/v2/limits.py); a test holds the schemas to them.

| Limit | Value | Why this value |
|---|---|---|
| `MAX_RECEIPT_BYTES` | 2 097 152 | 2 MiB: the three lines at their largest and room for lines of other kinds |
| `MAX_LINE_BYTES` | 524 288 | 512 KiB per line, without its LF: the largest completion the schemas allow (256 checks, every string at its longest) is about 256 KiB as a line |
| `MAX_LINES` | 16 | three ZTIP lines and room for lines of other kinds |
| `MAX_SIGNATURES` | 16 | signature entries on one envelope; each costs a verification |
| `MAX_CONTRACT_BYTES` | 1 048 576 | 1 MiB; the largest contract the schema allows is under 600 KiB |
| `MAX_CHECKS` | 256 | checks in a contract and results in a completion: GitHub Actions runs at most 256 jobs from one matrix, and level 2 runs one job per check |
| `MAX_PATH_PATTERNS` | 256 | each of `forbiddenPaths` and `allowedPaths`; real contracts list a few |
| `MAX_REPOSITORIES` | 256 | repositories one gate key is enrolled for; a gate serves one developer machine |
| `MAX_ISSUER_CODES` | 7 | reason codes in a completion: the issuer vocabulary has seven, each listed once |
| `MAX_ACCEPTANCE_CODES` | 64 | reason codes in an acceptance: each once, with room above the vocabulary |
| `MAX_SIGNERS` | 8 | level 2: signing workflows one contract allows |
| `MAX_SIGNER_DIGESTS` | 64 | level 2: approved commits of one signing workflow; years of releases, and retired ones can be removed |
| `MAX_REVOCATION_BYTES` | 1 048 576 | the revocation list file, one line; a list of `MAX_REVOKED_KEYS` entries is about 600 KiB |
| `MAX_REVOKED_KEYS` | 4096 | keys one revocation list names: one gate key per developer machine, replaced every 90 days, and retired keys may be dropped once their enrollments have expired |
| `MAX_KEY_FILE_BYTES` | 4096 | a public key file given to the verifier |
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
`MAX_SIGNATURES`, against the role's key (R2). [RF-7] Every signature ZTIP itself defines is
Ed25519 over the pre-authentication encoding; which key may sign which line is in the
[verifier](verifier.md#signatures-and-roles).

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
that names no route, so the plane refused it with `SIGNING_ROUTE_NOT_ALLOWED`). On the
certificate routes the completion line is a Sigstore bundle whose certificate is a test-only
placeholder, since examples have no certificate authority: what a signature verifier would
read from the certificate is in `examples/v2/certificates/`, the explicit input the
level-2 rules take. The level-2 contracts are `examples/v2/contracts/contract-terms-level-2.json`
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
