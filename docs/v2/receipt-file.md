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
  re-serialized: a verifier hashes the bytes it was given, and lines must travel byte for
  byte.
- **Lines are found by predicate type, never by position.** Line 1, 2 and 3 in this
  document are names, not places: the enrollment is the line whose statement has predicate
  type `https://zerotrustintelligence.io/ztip/gate-key/v1`, the completion
  `.../ztip/completion/v1`, the acceptance `https://slsa.dev/verification_summary/v1`.
- **Unknown lines are ignored.** A line whose statement has another predicate type is
  ignored, so that later profiles can add lines. It must still be a valid envelope whose
  payload is one strict JSON statement with a `predicateType` string (R0, R1).
- **Two lines of one known type are refused** (`STATEMENT_INVALID`, R0). A receipt holds
  at most one enrollment, exactly one completion and at most one acceptance; a verifier
  never chooses between two.

## Strict JSON

A verifier MUST refuse an envelope or a statement that declares the same member name
twice in any object: RFC 8259 leaves the meaning of a duplicate to each parser, so one
reader would see `"result": "FAILED"` and another `"PASSED"` in the same bytes. The
package's reader refuses duplicates, a byte order mark, bytes that are not UTF-8, `NaN`
and `Infinity`, strings holding a lone surrogate, and nesting deeper than 64 levels. A
duplicate in an envelope is `ENVELOPE_INVALID` (R1); in a statement payload,
`STATEMENT_INVALID` (R0).

## Signatures

DSSE signs the pre-authentication encoding of the payload type and the payload's exact
bytes. A line is valid for its role when **at least one** of its signatures verifies
under a key trusted for that role: the plane's acceptance key for the enrollment and the
acceptance; the gate key named by the enrollment, or at level 2 the platform identity,
for the completion. Other signatures on the line are ignored. A line with no signature is
invalid (R1). A `keyid` only narrows the search for a key; it never decides (R2).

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
`objectFormat`, and the length and `objectFormat` must agree. Neither wins: a
disagreement is refused (`SUBJECT_INVALID`, R5). Other digest algorithms in a subject's
digest set are ignored, as the in-toto digest-set specification tells consumers to do,
but `gitTree` must be present and valid.

## Known limits with common tools

Two widely used tools do not yet read every ZTIP receipt, and an implementer choosing
libraries should know before they start. The in-toto Go library validates a `gitTree`
digest as a 20-byte (40 hex character) SHA-1 value, so the `Validate` step of a statement
whose subject is a SHA-256 tree (64 hex) fails there, although the in-toto specification
allows both lengths under `gitTree`. And some Sigstore clients accept only SHA-2 or SHA-3
digest names in a statement's subject, so they refuse a subject named only by `gitTree`.
Neither changes what a ZTIP verifier does; a ZTIP verifier built on those tools must read
the subject itself rather than rely on their validation. ZTIP keeps `gitTree` because it is
the specification's own name for the object a receipt is about.

## Worked examples

- [`examples/v2/receipt-level-1-pass.intoto.jsonl`](../../examples/v2/receipt-level-1-pass.intoto.jsonl):
  a level-1 pass, three lines.
- [`examples/v2/receipt-level-1-refusal.intoto.jsonl`](../../examples/v2/receipt-level-1-refusal.intoto.jsonl):
  the lint check failed; the gate signed the failure and the plane filed it with a `FAILED`
  summary carrying `COMPLETION_FAILED`.

Every digest in them is computed, not illustrative: each line's payload is, byte for byte,
the statement file of the same name in `examples/v2/`; the binding and
`inputAttestations` digests are the line digests; the contract digest is the SHA-256 of
`examples/v2/contracts/contract-terms-v7.json`; and the check definitions, the kept lint
output, the enforcement evidence and the posture report are the small files in
`examples/v2/material/`. Only the git trees and nonces are made up. The signatures are
real Ed25519 signatures made with the two published test-vector keys of RFC 8032
section 7.1 (TEST 1 as the gate key, TEST 2 as the plane's acceptance key): test-only
values, never to be enrolled or trusted anywhere. `scripts/build-v2-examples.py` writes all
of these files and a test fails if any of them differs from what it writes.
