# Changelog

## 2.0.0.dev0 - Unreleased (development pre-release)

ZTIP 2.0 re-bases the receipt on signed statements. Breaking for receipts; the 1.0-draft
reader stays, unchanged, for legacy receipts. Package version `2.0.0.dev0` until release.

- **One stage order (AR-12).** A verifier judges a receipt in seven stages, in a fixed
  order: bytes and encoding, envelope and carrier shape, type values, statement schema,
  signatures and keys, bindings between lines, the verdict rules. Each line's first fault,
  in the fixed reading order of the receipt file, gives its stage and code; the verdict
  reports every code of the first failing stage and none of a later one, and the later
  rules are reported not run. This replaces "every reason code that applies". R4, R5 and
  R17 judge only statements and contract texts that match their schema; a missing or
  refused enrollment, witness or acceptance line is a stage 6 fault. The lenient base64
  reading of RF-2 is gone: any other form refuses its line at stage 2. RF-4 ignores ASCII
  letter case only, no Unicode folding. A Sigstore bundle carries only a completion bound
  by `oidc-certificate`, and its `mediaType` is a type value compared exactly (RF-12).
  New: `scripts/v2-differential.py` runs every single-field fault of two passing receipts
  against a second verifier; pinned cases of it are the `sweep-*` vectors.
- **Encoding and member names: an allow-list.** Every line and every payload is UTF-8
  JSON with no byte order mark; UTF-16, UTF-32, a byte order mark, a NUL byte or invalid
  UTF-8 is refused (`ENVELOPE_INVALID`) before anything in it is read. Every member name,
  at every depth, is printable ASCII, and names are compared exactly, byte for byte, with
  no folding or normalisation (RF-9); the look-alike folding below is withdrawn. Only the
  two exact carriers are read, with exactly their members, and a statement has only the
  four in-toto members; every other line is refused, and a line is read in one fixed order
  so that the first fault decides its code (RF-10). An empty file gives
  `STATEMENT_INVALID` alone (RF-11). The lenient base64 reading of RF-2 is one written
  rule. In plane mode the runner reads an enrollment line with the verifier's own line
  reader and requires the signed statement to be the request's draft, whole. The number
  check of the documents refuses digits mixed with letters, an underscore or superscripts
  and periods written as phrases, and the test suite fails when it leaves the working tree
  other than it found it.
- **Look-alike names, lines with no carrier, one reading.** Member names are compared
  after compatibility normalisation (NFKC) and full Unicode case folding, without
  underscores, wherever they are: in the line, in a bundle's envelope, and in a statement
  decoded from any envelope, whether or not it also has an exact `predicateType` (RF-9). A
  strict JSON object with no carrier is refused (RF-10). A receipt with no completion, or
  two statements of one known kind, is refused by R0 and R1 alone; no other rule runs on it
  (RF-11). The conformance runner checks the `limits` lines a vector names, judges a
  plane's enrollment against the schema and the request's draft, and is itself a child
  subreaper, so a process survives neither its vector nor a killed watcher.
- **Conformance suite.** Every normative statement in `docs/v2` has an identifier (BCP 14
  key words in capitals only; the numbered rules under their rule ids), and
  `docs/v2/conformance-index.json` maps each to its location, rules, reason codes, the
  SHA-256 of its text, and the vectors and tests that prove it; a check fails on any
  statement without an identifier or proof, any marker naming an unknown identifier, any
  rule or code in only one of code and documents, and any changed sentence. `ztip
  conformance` runs another implementation over every normative vector. `CONFORMANCE.md`
  says what it means to conform as an issuer, a plane and a verifier (the 1.0-draft part
  stays, marked legacy). The workflow pins its actions by commit and runs offline.
- **Verifier: no internal error from a receipt.** No receipt reaches the internal-error path: every lookup
  keyed by a value read from an input goes through one guard, and a structural test finds
  any that does not; no behaviour depends on a docstring or an assert (`python -OO` runs
  the command's tests and every vector); runs of spaces are shown, every printed value is
  cut at 64 characters and the report is folded within 79 columns; every output failure
  exits 5; an acceptance dated after the verifier's clock plus the skew is refused
  (`TIME_INVALID`, R23) and never decides; mixed-order keys are a stated limit and an
  issuer duty (prime-order keys, proof of possession at enrollment).
- **Verifier: hostile input and exit codes.** Nothing a receipt, contract, list, certificate or file
  name controls reaches the terminal unescaped (one output function; the verdict is the
  last line, alone); a hostile certificate is a coded refusal, and any unexpected error is
  the fixed internal-error result (exit 5, JSON under `--json`, traceback only with
  `--debug`); exit 0 means ACCEPTED and nothing else (help and version exit 2, no
  abbreviations, no repeated single-valued flags); input paths must be regular files,
  read without blocking; small-order and non-canonical Ed25519 keys refused
  (`KEY_INVALID`); the revocation list has a freshness bound (`--revocation-max-age`,
  default 7 days) and its age is always printed; an unverified certificate's claims are
  never printed as "ok"; DSSE base64 exactly as DSSE v1.0.2 says (padded, canonical,
  standard or URL-safe); another receipt that cannot count refuses instead of being bad
  input; reason codes sorted.
- **Test vectors.** `vectors/v2/`, written by `scripts/build-v2-vectors.py` (`--check`):
  a signed passing receipt for early warning, level 1 and the plane-witnessed and
  public-good routes, the GitHub route as INCOMPLETE (structure only, non-normative), one
  receipt for each of the 46 reason codes, and vectors for each settled ambiguity, each
  for SHA-1 and SHA-256 trees, with the exact `ztip verify-receipt` flags
  and the verdict, codes and exit code each must give. Published test keys only;
  certificate routes from an in-process stand-in, never a public service.
- **Offline verifier.** `ztip verify-receipt` judges a signed receipt offline under
  explicit trust anchors (the plane's acceptance key pinned by its id, the plane id, the
  judged repository, the contracts, the revocation list) and prints the verdict, level,
  route, covered window, every rule and everything not checked, or JSON; exit codes 0 to 4
  (0 to 5 once the internal-error exit was added).
  The signature rules R2, R3 and R22.signature are real: Ed25519 over DSSE with the
  `cryptography` package (the one runtime dependency), roles per line, multi-signature
  envelopes; a plane-signed revocation list (`.../ztip/revocations/v1`); the level-2
  public-good route verified by the optional Sigstore library (`ztip[sigstore]`); the
  GitHub route reported as not checked until a timestamp-capable helper exists.
- **Carriers, bindings and enforcement.** R21 refuses an enforcement block from an issuer that is not a gate,
  so a contract requiring runtime enforcement is unsatisfiable at level 2 for now (target
  design recorded as future work); every carrier a standard in-toto or Sigstore reader
  recognises is read and its statements counted, and a statement in anything but the exact
  carrier is refused; known-kind lines the binding does not use are refused; a session
  starting after the check run began is refused; the level-2 acceptance records the
  certificate's commit, so a pull request's receipt verifies without the test-merge commit.
- **Level 2 protocol.** Contract terms for build-server receipts (`repository.ownerId`;
  `level2` with allowed signing workflows and commits, triggers, hosted runners only and
  the signing route `github`, `plane-witnessed` or `public-good`, the last only when the
  contract says so); completion `issuer.signingRoute` and `source` (commit, ref, run);
  binding `plane-witnessed` with a witness statement
  (`https://zerotrustintelligence.io/ztip/witness/v1`); acceptance `.../ztip/run`; rules
  R26 to R31 over the signing identity with codes `SIGNER_NOT_ALLOWED`,
  `RUNNER_NOT_HOSTED`, `TRIGGER_NOT_ALLOWED`, `RUN_MISMATCH`, `SIGNING_ROUTE_NOT_ALLOWED`,
  `WITNESS_MISMATCH`; worked examples for each route.
- **Size limits.** Every count and length a verifier reads is bounded (`ztip/v2/limits.py`):
  a receipt over 2 MiB, 16 lines or 512 KiB in a line is refused before parsing with the
  new code `RECEIPT_TOO_LARGE`; every schema array has a `maxItems` and every string a
  `maxLength`; uniqueness is checked in linear time.
- **Hardening.** Session records must name the judged repository and the expected plane;
  R19 needs the verifier's clock; repository ids are compared at every level; numbers
  that do not round-trip to a finite value and member names equal after case folding are
  refused; the depth limit is exact; lines of other media types are ignored; a contract
  version is built only from its bytes; the verdict prints the covered work window.
- **One verdict.** `ztip.v2.verdict.evaluate` runs every rule against one input bundle
  and is the only way to call a receipt accepted: every rule held exactly once, the
  completion and the acceptance both `PASSED`, and the newest acceptance for the tree
  `PASSED`. Anything not checked is "not accepted", or "partial" when asked for, never
  accepted. The repository being judged and the expected plane are required inputs.
- **Rule R0 and strict reading.** Structural validation against the schemas is rule R0
  (`STATEMENT_INVALID`), done by the package with no dependency and proven to agree with
  the reference JSON Schema implementation on a corpus of mutants. JSON with duplicate
  member names is refused. The receipt-file reader (`ztip/v2/receipt.py`) fixes the line
  format and the line digest and finds lines by predicate type.
- **Rules tightened.** The repository and the plane are tied to the verifier's inputs; the
  results must answer exactly the contract's checks; the work window is the session the
  plane minted; times are judged against the plane's clock; the current contract version
  comes from the plane; no rule raises on any JSON value. New acceptance codes
  `STATEMENT_INVALID`, `CHECK_NOT_IN_CONTRACT`, `COMPLETION_FAILED`,
  `TREE_DECIDED_FAILED`; new acceptance extension fields `nonceIssuedOn`,
  `currentContract` and `session`.
- **Examples with computed digests.** `scripts/build-v2-examples.py` writes the worked
  statements and two receipt files whose every digest is computed, signed with the RFC 8032
  test-vector keys (test-only).
- **Statements.** Predicate documents and JSON Schemas for the completion statement
  (`https://zerotrustintelligence.io/ztip/completion/v1`), the gate-key enrollment
  (`https://zerotrustintelligence.io/ztip/gate-key/v1`) and the ZTIP profile of the SLSA
  verification summary used for acceptance (`docs/v2/`, `schemas/v2/`). Three assurance
  levels: `early-warning`, `level-1`, `level-2`. A contract-terms schema defines the members
  the rules read, including `requiredLevel` (default `level-1`; `early-warning` only when the
  contract says so).
- **One identifier rule** (`ztip/v2/identifiers.py`), with its JSON Schema form generated by
  `scripts/generate-identifier-schema.py` and checked by a test.
- **Acceptance rules R0 to R25** as pure functions over parsed statements and explicit inputs
  (`ztip/v2/rules.py`), each with its reason codes. The rules that need signature
  verification (R2, R3 and the signature half of R22) are declared and refuse until a
  signature verifier exists.
- **Worked examples** (`examples/v2/`): the level-1 pass and refusal from the design, a
  gate-key enrollment and an acceptance summary, validated by tests against the schemas.
- **Legacy reader pinned.** `ztip.chain` is unchanged; its known acceptance gaps are pinned by
  `tests/test_legacy_acceptance_gaps.py`, each naming the 2.0 rule that replaces it.
- **Documents.** `SPEC.md` gains the section "Signed Completion Receipts (ZTIP 2.0)". Text in
  `SPEC.md`, `SCHEMA.md`, `CONFORMANCE.md` and `WHITEPAPER.md` that says the executor produces
  the receipt, or lists receipt terminal states, is marked as 1.0-draft legacy.

## 1.0-draft — Unreleased

- **Verification cannot report success over nothing.** `ztip verify` now reports how many
  envelopes it verified and how many references it resolved, discloses any content a bundle
  wrapper carries beside its envelopes, and fails closed on: an empty
  bundle; a `request_hash` that resolves to no transaction request carrying the same
  `transaction_id`; a duplicate `transaction_request` for one transaction (which previously
  shadowed the honest request silently); an authorization decision whose
  `human_approval_ref.approval_scope` binds a human approval to a transaction not present in
  the bundle; receipts for one transaction disagreeing on the terminal state; content that does not satisfy the envelope contract (protocol version,
  envelope type, transaction id, declared integrity metadata, each type's required fields); an
  envelope declaring a canonicalization or hash algorithm the runtime does not apply; a
  `succeeded` receipt that recorded no verification result, or whose every recorded check
  reports failure; a result that does not name the check and say whether it passed; and a JSON
  document that declares the same member name twice. An object carrying any ZTIP envelope field
  (`ztap_version`, `envelope_type`, `transaction_id`, `integrity`) is always verified as an
  envelope, even when it also carries an `envelopes` key — previously such an object was read
  as a wrapper and never checked, and testing only `envelope_type` left the same bypass open
  to anything that dropped or nulled that one field. The success line scopes its claim:
  integrity and structure, not authenticity, and annotation fields are outside the hash.
  Unreadable input now exits 2 with a message instead of a traceback — on `ztip hash` as well
  as `ztip verify`, including a file that is not UTF-8, an envelope with no canonical form,
  and a bundle with nothing to hash; verification findings still exit 1.
- **Schema floor for a success claim.** `execution-receipt.schema.json` types every
  `verification_results` entry in every receipt state, and requires the collection to be
  non-empty when `status` is `succeeded`; non-succeeded receipts may still record none. New
  `verification_result` definition in `ztip-envelope.schema.json` (`check_id`, `check_type`,
  `passed` required; identifiers must carry a visible character; results may not be keyed by an
  annotation name, which the hash excludes). `ztip-bundle.schema.json` now also describes the
  wrapper shape the shipped examples use — carrying the same precedence rule, so an envelope
  that also has an `envelopes` key is validated as an envelope — and the schemas alone now
  accept the conformance corpus. Normative text added to
  `SPEC.md` (Bundle Verification; What Hash Verification Does Not Answer; Recorded Results),
  `SCHEMA.md`, and `CONFORMANCE.md` (Bundle Verification Conformance; test-matrix rows T36b
  and T37-T48). No change to the hash rule or to `ztap_version`; all ten examples verify and
  validate unchanged.
- **CI exercises the runtime.** `validate.yml` previously ran only JSON syntax and example
  schema checks, so it never executed the reference runtime at all — it stayed green with
  `ztip/chain.py` unable to parse. It now runs `pytest tests/`, then installs the package and
  runs `ztip verify` over every example. The manual release workflow (`publish.yml`) runs the
  same three checks before it builds an artifact. `scripts/validate-examples.py` and the test
  suite moved from the deprecated `jsonschema.RefResolver` to the `referencing` registry API,
  now share the reference runtime's bundle splitter so the two shipped tools cannot disagree
  about what a document is, and now install a format checker so `"format": "date-time"` is
  actually validated rather than merely annotated (`requirements-dev.txt` floors
  `jsonschema[format-nongpl]>=4.18`). Validation errors report the specific field that failed
  instead of dumping the whole document.

### Breaking changes for implementers

These change verdicts on content that previously passed. Each is deliberate.

- **Partial bundles.** A bundle whose `request_hash` cannot be resolved — for example receipts
  held without their requests — now fails. Pass `--allow-unresolved-refs` (CLI) or
  `allow_unresolved_refs=True` (`ztip.chain.verify_bundle`) to verify it anyway; the success
  line then states that chain linkage was not verified.
- **Receipts.** A `succeeded` receipt with an empty `verification_results` no longer validates
  or verifies. Results in any receipt state must be structured — free text is rejected — and
  each must carry `check_id`, `check_type`, and a boolean `passed`.
- **Envelopes.** Content missing `ztap_version`, `integrity.canonicalization`,
  `integrity.hash_algorithm`, or a required field of its envelope type now produces a finding
  rather than verifying clean.
- **Timestamps.** `format: date-time` is now enforced by `scripts/validate-examples.py`, so a
  malformed `created_at` / `completed_at` that previously passed validation now fails it.
- **`ztip.chain`.** `verify_bundle` gains a keyword-only `allow_unresolved_refs`; positional
  callers are unaffected. `envelopes()`, `resolved_reference_count()` and
  `unverified_bundle_keys()` are public.

- **Protocol renamed: ZTAP → ZTIP (Zero Trust Intelligence Protocol)** — repo, package,
  CLI (`ztip hash` / `ztip verify`), schema filenames, and all documentation. The envelope
  field `ztap_version` is deliberately retained as a legacy name for hash stability (it sits
  inside the canonicalized content that envelope hashes cover); see the legacy-field note in
  `SCHEMA.md`. No hashes or envelope semantics changed.

- Initial protocol doctrine.
- `SPEC.md` baseline protocol definition.
- `SCHEMA.md` envelope and field model.
- `CONFORMANCE.md` conformance requirements and invariants.
- JSON Schema Draft 2020-12 files under `schemas/`.
- 10 protocol lifecycle examples under `examples/`.
- Example validation script: `scripts/validate-examples.py`.
- Completion verification: new normative `SPEC.md` section — independent verification of
  executor results; attestation never satisfies a required check; fail-closed via
  `COMPLETION_UNVERIFIED` / `VERIFY_UNAVAILABLE`.
- Canonicalization finalized: RFC 8785 (JSON Canonicalization Scheme) with SHA-256, normative
  in `SPEC.md` and `SCHEMA.md` (hash computed with `integrity.hash_value` removed and
  underscore-prefixed annotation keys stripped).
- Reference runtime: `ztip/` package (RFC 8785 canonicalization, SHA-256 hashing, hash-chain
  verification) with `ztip hash` and `ztip verify` CLI commands.
- Example integrity hashes are real and recomputable with the reference runtime.
- Status alignment: `SPEC.md` now carries the shared `1.0-draft` version string; stale
  pre-schema / not-for-implementation notices replaced across spec, schema status blocks,
  and example draft notices to match the shipped schemas and runtime.
