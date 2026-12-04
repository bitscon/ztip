# Change Record

- **Date:** 2026-12-04
- **Type:** verifier hardening + documents + test vectors
- **Scope:** ZTIP 2.0 development; nothing released

## Why

A fourth review of `ztip verify-receipt` found three stated properties that did not hold:
a receipt could forge lines of the text report (a level holding a newline, the word
ACCEPTED and terminal escapes was printed raw); a hostile leaf certificate (a duplicate
extension, an `x400Address` or `ediPartyName` alternative name) crashed the command with a
traceback, exit 1 and no JSON; and exit 0 could come without a verdict (`-h` after a full set
of arguments, flag prefixes, a second `--plane-key` silently replacing the first). It also
found lower-severity gaps and ambiguities in the documents.

## What changed

- One output function (`ztip/v2/display.py`) escapes every value a receipt, contract, list,
  certificate or file name controls, on both streams; a level outside the three is printed
  as unknown; the verdict is the last line, alone, one of the four words.
- Certificate reading turns any library exception into "no readable certificate", which the
  level-2 rules refuse with codes; the alternative name must hold exactly one name, a URI;
  UTF8String lengths must be DER-minimal. A key file of an unsupported algorithm is bad
  input, not a crash. The command has one guard: any unexpected error is the fixed internal
  error result (exit 5, `INTERNAL ERROR`, JSON under `--json`, traceback only with `--debug`).
- The command has its own parser: no abbreviations, a single-valued flag given twice is bad
  input, help and version exit 2, `ztip -h verify-receipt` exits 2. Under `--json` every exit
  prints one JSON object.
- Input paths must be regular files after following links, checked before and after a
  non-blocking open, and read only up to their cap plus one byte.
- Small-order and non-canonical Ed25519 keys (`ztip/v2/keys.py`, a fixed table with its
  sources) are refused wherever a key is loaded or named: anchor files and `TrustAnchors`
  (bad input), the enrollment's gate key and a revocation list naming one (`KEY_INVALID`,
  a new acceptance code).
- The revocation list: one dated later than the verifier's clock plus the skew is refused
  (`TIME_INVALID`); one older than `--revocation-max-age` (default 7 days) leaves revocation
  not checked (`PARTIAL`); a revocation in any authentic list is final; the report always
  prints the list's age.
- On a certificate route whose certificate was not verified, R7 and R26 to R30 print "claims
  read, certificate NOT verified" (JSON `claims-read-not-verified`), never "ok" or "signed".
- An older or newer major version of the optional Sigstore library is named with the version
  needed.
- DSSE base64 exactly as DSSE v1.0.2 says: either alphabet, padded, canonical.
- Bad input is what the auditor supplies about themselves; everything about the receipt,
  contract, revocation list, check outputs and other receipts, sizes included, is judged
  (another receipt that cannot count, or an over-cap check output, now refuses).
- Reason codes are sorted, in the verdict and in every rule; a `FAILED` acceptance's codes
  are copied into the verdict (documented).
- Documents: `verifier.md` (output, exit codes 0 to 5, flags, bad input against REFUSED,
  the certificate's claims extension by extension, known limits), `receipt-file.md`
  (base64), `acceptance-rules.md`, `gate-key-v1.md` (keys that must never be enrolled),
  `revocations-v1.md` (freshness, and why a later list is better evidence).
- Vectors: `refuse-key-invalid-*`, seven `settled-*` pairs (URL-safe and unpadded base64, an
  unsigned other receipt, FAILED codes sorted, two URIs in the alternative name, a list
  from the future, a stale list); the GitHub-route vectors are marked structure only and
  non-normative. The shared revocation list is now issued an hour before the vectors' clock.

## Validation

- `tests/test_v2_review4.py`: property tests (every statement, contract, revocation-list and
  certificate string set to hostile text never forges a line, never emits a control byte,
  JSON stays valid), a certificate fuzz test (every general-name type, duplicate and unknown
  critical extensions, malformed DER, huge fields), every flag for abbreviation, repetition
  and help, every path flag against a FIFO, a socket, a directory, a device and broken links,
  the small-order table against test-only curve arithmetic, revocation freshness at its
  boundaries, base64 forms, the bad-input line, sorted codes, the documents.
- Full suite, every generator in `--check` mode, pyflakes, and a mutation check of the
  output, certificate and argument code.
