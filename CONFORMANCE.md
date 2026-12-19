# ZTIP Conformance

This document has two parts. **ZTIP 2.0**, the signed receipt, is the current
development draft; its requirements live in [`docs/v2`](docs/v2/), each with an
identifier and the tests and vectors that prove it. **ZTIP 1.0-draft** follows below,
unchanged and marked legacy: it governs the 1.x envelopes that `ztip verify` reads.

## ZTIP 2.0 (development draft)

### Where the requirements are

Every normative statement of ZTIP 2.0 is in `docs/v2`: a sentence with a BCP 14 key word
in capitals, carrying an identifier such as `[GK-2]`, or a numbered acceptance rule, `R0`
to `R31` and `R22.signature`. [`docs/v2/conformance.md`](docs/v2/conformance.md) says how to
read them, and [`docs/v2/conformance-index.json`](docs/v2/conformance-index.json) maps each
identifier to its document and section, the rules and reason codes it names, the SHA-256
of its text, and the vectors and tests that prove it. A check in the test suite and in the
repository's workflow fails when a statement has no identifier, an identifier has no
passing test or vector, a test or vector names an identifier that does not exist, a rule
or reason code is in the code and not in the documents (or the reverse), or a normative
sentence changed without its entry.

### Three ways to conform

A party conforms to ZTIP 2.0 in one or more roles. Each role is judged by what it
produces or decides, against the identifiers below and the normative vectors.

**As an issuer** (a gate at early warning or level 1, or a build server at level 2): every
completion statement it signs, once the plane has filed it, passes the reference verifier,
and every one it would not sign is not signed. Concretely: the completion matches its
schema and the receipt file's form (R0, R1, R4, RF-1); exactly one subject, the tree the
checks ran on (R5, R6); the repository named by its binding (R7); a level no higher than
its key's ceiling (R8); results that answer exactly the named contract's checks, with
definitions never from the tree under test (R13, R14, R15); a clean copy at level 1 and
above (R16); restricted identifiers (R17); the plane's nonce, used once (R18); its times in
order (R19); continuous enforcement evidence when the contract asks for it, from a gate
only (R21); at level 2, a signing identity the contract allows (R26 to R30). An issuer that
uses common in-toto or Sigstore tooling reads the subject itself (RF-8).

**As a plane** (the acceptance issuer): it enrolls only keys it may (GK-1, GK-3, GK-4); it
runs every rule before it signs an acceptance summary, and signs `PASSED` only when the
verdict would be accepted (AR-2, R22); a `FAILED` acceptance carries the codes of every
rule that refused, and `COMPLETION_FAILED` when the completion failed (AR-3, AR-4, R22); it
serves contract versions by digest and names the current one in every acceptance (R9 to
R12, AR-10); it witnesses level-2 builds on the `plane-witnessed` route as R31 requires;
and it serves a signed revocation list that R3 accepts. Every receipt a plane files with a
`PASSED` acceptance passes the reference verifier under that plane's trust anchors, and
every normative refusal vector names a receipt a conforming plane would have filed
`FAILED` with that code. `ztip conformance --mode plane` runs the enrollment and acceptance
duties above through a harness; `--mode issuer` runs the issuer's.

**As a verifier**: it gives, for every normative vector, the verdict, the reason codes in
their order and the exit code the manifest names, and for a vector marked `display` a text
report that holds the display contract. That is what `ztip conformance` checks
([runner](docs/v2/conformance.md#the-runner-testing-another-implementation)).
A verifier that implements only some routes claims those routes, and is run with `--route`
for each.

A pass shows an identifier only where some vector fails when that identifier is broken.
The evidence for that is the mutant suite (`scripts/v2-mutants.py`): it breaks a temporary
copy of the reference one way at a time and requires the runner to fail on the vectors
named as the proof, after the unbroken copy passed the same vectors.

### What the mutant suite shows

Every breakage this document names, the vectors the runner fails on when the reference has
it, and the identifiers it shows. `scripts/v2-mutants.py` runs these and every further
mutant of the suite (each rule switched off, and more), and exits 0 only when the runner
failed on every proof of every mutant.

<!-- generated: mutant table -->
| Breakage of the reference | Mutant | Vectors the runner fails on | Shows |
|---|---|---|---|
| a member name given twice in one object is kept (the last one wins) | `keep-duplicate-members` | `settled-member-duplicate-*` | `RF-3` |
| member names that are equal when ASCII letter case is ignored are kept side by side | `no-case-folding` | `settled-member-case-folded-in-payload-*` | `RF-4` |
| nesting one level past the limit is read | `depth-limit-65` | `settled-stage-depth-and-payload-object-*` | `RF-6` |
| only the first signature entry of a line is tried | `first-signature-only` | `settled-second-signature-*` | `RF-7` |
| only the last signature entry of a line is tried | `last-signature-only` | `settled-first-signature-*` | `RF-7` |
| the text report shows values as they came | `unescaped-display` | `settled-hostile-display-*` | `VF-1` |
| the current contract is taken to be the last one the caller listed | `current-contract-last-listed` | `settled-current-contract-listed-first-*` | `AR-10` |
| the verdict's codes are given in the order they were found, not sorted | `unsorted-codes` | `settled-failed-codes-sorted-*` | `AR-5` |
| a number that does not round-trip to a finite value (`1e400`) is read | `non-finite-numbers-read` | `settled-number-not-finite-*` | `RF-5` |
| asking for a partial verdict turns a full pass into PARTIAL | `partial-turns-pass-into-partial` | `settled-partial-full-pass-*` | `AR-11` |
| small-order and non-canonical Ed25519 keys are loaded like any other | `small-order-keys-loaded` | `refuse-key-invalid-*` | `GK-2` |
| a REFUSED verdict exits 0 | `exit-zero-on-refused` | `refuse-subject-mismatch-*` | `VF-2` |
| below level 2 the judged numeric repository id is not compared even when given | `judged-id-ignored-below-level-2` | `settled-level-1-wrong-repository-id-*` | `R7` |
| the report does not say that the repository was not checked by its numeric id | `limits-line-dropped` | `settled-level-1-no-repository-id-*` | `R7` |
| a strict JSON object with no carrier member is ignored instead of refused | `no-carrier-line-ignored` | `settled-no-carrier-object-*`, `settled-no-carrier-empty-object-*`, `settled-no-carrier-hyphenated-names-*` | `RF-10` |
| a line or payload in UTF-16 or UTF-32, or with a byte order mark, is read | `encoding-check-off` | `settled-encoding-utf16le-bom-*`, `settled-encoding-utf32be-*`, `settled-encoding-utf16-bundle-*`, `settled-encoding-utf8-bom-*` | `RF-9` |
| a member name outside printable ASCII is read like any other | `non-ascii-names-read` | `settled-non-ascii-name-deep-*`, `settled-revocations-non-ascii-name-*` | `RF-9` |
| only the member names of the outermost object are checked for printable ASCII | `names-checked-top-level-only` | `settled-non-ascii-name-deep-*` | `RF-9` |
| an envelope or a bundle with a member outside its own is read | `extra-carrier-members-allowed` | `settled-carrier-extra-envelope-member-*`, `settled-lookalike-hidden-bundle-*` | `RF-10` |
| a statement with a top-level member outside the four of in-toto is read | `extra-statement-members-allowed` | `settled-carrier-extra-statement-member-*`, `settled-completion-snake-predicate-type-*` | `RF-10` |
| a receipt with no completion line is judged by every rule as if it had one | `no-completion-not-a-kind-problem` | `settled-no-completion-subject-wrong-*` | `RF-11` |
| every rule still runs on a receipt with no single reading (no completion, or a known kind doubled), and adds its codes | `every-rule-runs-without-one-reading` | `settled-two-completions-subject-wrong-*` | `RF-11` |
| a predicate type is compared as before the allow-list: white space trimmed and letter case folded, so a spelling counts as the known type | `predicate-type-folded` | `settled-predicate-type-upper-case-hidden-*`, `settled-predicate-type-unit-separator-*`, `settled-predicate-type-st-ligature-*`, `settled-predicate-type-fi-ligature-*` | `RF-12` |
| a predicate type is compared without ASCII letter case | `predicate-type-ascii-case` | `settled-predicate-type-upper-case-hidden-*` | `RF-12` |
| white space around a predicate type is trimmed before it is compared | `predicate-type-trimmed` | `settled-predicate-type-leading-space-hidden-*`, `settled-predicate-type-unit-separator-*`, `settled-predicate-type-file-separator-*`, `settled-predicate-type-record-separator-*` | `RF-12` |
| a statement of a type ZTIP does not know, in the exact envelope, is ignored instead of refused | `unknown-line-ignored` | `settled-unknown-line-refused-*`, `settled-revocation-line-in-receipt-*`, `settled-carrier-bundle-unknown-statement-*` | `RF-12` |
| a Sigstore bundle may carry a statement of any kind, not only a completion | `bundle-any-kind` | `settled-carrier-bundle-acceptance-*` | `RF-10` |
| member names holding control characters (a NUL, a tab) are read: only non-ASCII names are refused | `names-allow-controls` | `settled-non-ascii-name-control-nul-*`, `settled-non-ascii-name-control-hidden-*` | `RF-9` |
| member names holding DEL are read | `names-allow-del` | `settled-non-ascii-name-control-del-*` | `RF-9` |
| the encoding check lets UTF-8-encoded surrogates through | `utf8-surrogatepass` | `settled-encoding-surrogate-in-payload-*` | `RF-9` |
| member names inside a bundle's verificationMaterial are not checked | `verification-material-names-free` | `settled-stage-material-name-and-payload-object-*` | `RF-9` |
| the verdict reports the codes of every stage, not only the first that refused | `stage-order-off` | `settled-stage-payload-type-and-array-*`, `settled-base64-unpadded-*` | `AR-12` |
| COMPLETION_FAILED and a FAILED acceptance's codes are added whatever stage refused first | `verdict-codes-always` | `settled-completion-failed-own-code-*` | `AR-3`, `AR-12` |
| a completion whose enrollment line is missing is refused by R2 (stage 5) instead of by the bindings (stage 6) | `r2-missing-enrollment-refuses` | `sweep-enrollment-line-missing-*` | `AR-12` |
| member names are compared with Unicode case folding, not ASCII letter case only | `rf4-unicode-fold` | `settled-member-kelvin-in-payload-*`, `settled-member-sharp-s-in-payload-*` | `RF-4` |
| R5 judges a completion that fails its schema too | `r5-judges-schema-invalid` | `sweep-completion-subject-removed-*` | `AR-12` |
| a Sigstore bundle may carry a completion of any binding, not only oidc-certificate | `bundle-any-binding` | `settled-carrier-bundle-enrollment-bound-*`, `settled-carrier-bundle-witness-bound-*` | `RF-10` |
| the bundle's media type is compared without letter case and white space | `media-type-folded` | `settled-media-type-upper-case-*` | `RF-12` |
| a predicate type with one more slash at its end counts as the known type | `predicate-type-trailing-slash` | `settled-predicate-type-trailing-slash-*` | `RF-12` |
| a predicate type spelled with http counts as the known https type | `predicate-type-http-scheme` | `settled-predicate-type-http-*` | `RF-12` |
| a FAILED acceptance's own codes are not copied into the verdict | `plane-codes-not-copied` | `settled-failed-codes-sorted-*` | `AR-4` |
| a member name outside printable ASCII is a stage 2 fault, not stage 1 | `name-stage-2` | `settled-stage-name-and-payload-json-*` | `AR-12` |
| a line that is not a JSON object is a stage 1 fault, not stage 2 | `not-object-stage-1` | `settled-stage-object-and-payload-object-*` | `AR-12` |
| a predicate type value is judged at stage 2, not stage 3 | `predicate-type-stage-2` | `settled-stage-type-and-payload-object-*` | `AR-12` |
| a carrier's shape and base64 are judged at stage 3, not stage 2 | `envelope-shape-stage-3` | `settled-stage-unpadded-and-payload-object-*` | `AR-12` |
| a bundle holding the wrong statement is a stage 4 fault, not stage 3 | `bundle-binding-stage-4` | `settled-stage-bundle-binding-and-schema-*` | `AR-12` |
| rule R3 (revocations) runs at stage 4, not stage 5 | `r3-stage-4` | `settled-stage-schema-and-revocation-*` | `AR-12` |
| rule R2 (signatures) runs at stage 6, not stage 5 | `r2-stage-6` | `settled-stage-signature-and-repository-*` | `AR-12` |
| rule R6 (the judged tree) runs at stage 6, not stage 7 | `r6-stage-6` | `settled-stage-repository-and-tree-*` | `AR-12` |
| rule R19 (the completion time) runs at stage 6, not stage 7 | `r19-stage-6` | `settled-stage-repository-and-time-*` | `AR-12` |
| a framing fault of the file (an empty line) is a stage 2 fault, not stage 1 | `framing-stage-2` | `settled-stage-empty-line-and-payload-object-*` | `AR-12` |
| a line over its byte cap is a stage 2 fault, not stage 1 | `oversize-stage-2` | `settled-stage-long-line-and-payload-object-*` | `AR-12` |
| a bundle's mediaType is read as the v0.3 type when it only begins with it | `media-type-prefix` | `settled-media-type-suffix-*` | `RF-12` |
| the ASCII letter-case fold leaves out Z | `ascii-fold-misses-z` | `settled-member-case-folded-z-*` | `RF-4` |
| the base64 values of a bundle's verification material are read leniently before the library reads them | `bundle-base64-unchecked` | `settled-bundle-base64-hash-space-*`, `settled-bundle-base64-hash-pad-bits-*` | `RF-2` |
| any member name is read in a bundle's verification material and its log entry's body | `material-members-free` | `settled-bundle-member-unknown-*` | `RF-13` |
| a whole number of a log entry is read in any form | `bundle-numbers-free` | `settled-bundle-number-leading-zero-*` | `RF-13` |
| the exact values of a bundle's verification material (its log entry's kindVersion) are not checked | `kind-version-unchecked` | `settled-bundle-kind-version-other-version-*`, `settled-bundle-kind-version-kind-upper-case-*` | `RF-13` |
| a plane id in another form than the documents give is used as given | `plane-id-unchecked` | `settled-plane-id-upper-case-*` | `CF-2`, `CF-3` |
| a zero written with a minus sign is read as zero | `negative-zero-read` | `settled-negative-zero-*` | `RF-5` |
| a payloadType other than the one read is a stage 2 fault, not stage 3 | `payload-type-stage-2` | `settled-stage-payload-type-and-array-*` | `AR-12`, `RF-12` |
| a bundle's mediaType other than v0.3 is a stage 2 fault, not stage 3 | `media-type-stage-2` | `settled-stage-media-type-and-array-*` | `AR-12`, `RF-12` |
| a payload's bytes outside UTF-8 are a stage 2 fault, not stage 1 | `payload-bytes-stage-2` | `settled-stage-payload-bom-and-array-*` | `AR-12`, `RF-9` |
| a payload's member name outside printable ASCII is a stage 2 fault, not stage 1 | `payload-name-stage-2` | `settled-stage-payload-name-and-array-*` | `AR-12`, `RF-9` |
| a line's bytes outside UTF-8 are a stage 2 fault, not stage 1 | `line-bytes-stage-2` | `settled-stage-line-bytes-and-array-*` | `AR-12`, `RF-9` |
| a line that is not strict JSON is a stage 2 fault, not stage 1 | `line-json-stage-2` | `settled-stage-line-json-and-array-*` | `AR-12`, `RF-3` |
| a statement's member outside its own is a stage 3 fault, not stage 2 | `statement-members-stage-3` | `settled-stage-statement-member-and-array-*` | `AR-12`, `RF-10` |
| a statement without a predicateType string is a stage 3 fault, not stage 2 | `predicate-type-string-stage-3` | `settled-stage-no-predicate-type-and-payload-type-*` | `AR-12`, `RF-12` |
| a log entry's signedEntryTimestamp is not checked as base64 | `signed-entry-timestamp-free` | `settled-bundle-base64-promise-space-*` | `RF-2` |
| a signed timestamp's signedTimestamp is not checked as base64 | `signed-timestamp-free` | `settled-bundle-route-form-github-named-plane-witnessed-signed-timestamp-url-safe-*` | `RF-2` |
| only the first item of a list of the bundle profile is checked | `first-item-only` | `settled-bundle-base64-second-hash-*` | `RF-2` |
| a bundle may hold more than one log entry | `second-log-entry-read` | `settled-bundle-profile-second-log-entry-*` | `RF-13` |
| a bundle's envelope may hold more than one signature entry | `second-signature-read` | `settled-bundle-profile-second-signature-*` | `RF-13` |
| a signed timestamp beside a log entry in a bundle's verification material is ignored | `timestamp-beside-log-entry` | `settled-bundle-profile-timestamp-beside-log-entry-*` | `RF-13` |
| a hash value of the log entry's body is read in upper case too | `hex-any-case` | `settled-bundle-body-payload-hash-upper-case-*` | `RF-14` |
| the body's certificate in PEM is read with CR LF line ends | `pem-crlf-read` | `settled-bundle-body-verifier-crlf-*` | `RF-14` |
| the log entry's body is not held to its canonical form | `body-canonical-free` | `settled-bundle-body-not-canonical-*`, `settled-bundle-body-escaped-slash-*` | `RF-14` |
| a checkpoint's extension lines and its second signature line are skipped, not refused | `checkpoint-extra-lines-free` | `settled-bundle-checkpoint-extension-line-*`, `settled-bundle-checkpoint-second-signature-*` | `RF-15` |
| a checkpoint's signature line may open with an ASCII dash | `checkpoint-any-dash` | `settled-bundle-checkpoint-ascii-dash-*` | `RF-15` |
| the certificate's identity is not held to the one URI form | `identity-free` | `settled-certificate-identity-space-*`, `settled-certificate-identity-before-scheme-*`, `settled-certificate-identity-nul-github-*` | `VF-8` |
| a Sigstore trusted root outside its profile is handed to the library | `trust-root-free` | `settled-trust-root-snake-case-*`, `settled-trust-root-log-twice-*` | `VF-5` |
| a trusted root's authorities and keys are used outside their validity windows | `retired-root-entries-used` | `settled-trust-root-retired-authority-*`, `settled-trust-root-retired-log-key-*` | `VF-6` |
| a key file with a second block or other text after its block is read | `key-file-extra-read` | `settled-key-file-two-blocks-*`, `settled-key-file-text-after-*` | `VF-7` |
| a signing route the contract does not list is not refused | `route-not-allowed-unchecked` | `refuse-route-not-allowed-*`, `settled-route-unlisted-public-good-*` | `R30` |
| a contract that lists no signing routes allows the plane-witnessed route alone | `default-routes-plane-witnessed-only` | `settled-route-default-public-good-*`, `settled-route-no-level2-public-good-*` | `R30` |
| a plane id with white space around it is trimmed and used | `plane-id-trimmed` | `settled-plane-id-trailing-space-*` | `CF-2`, `CF-3` |
| a zero written with a minus sign is refused only as an integer | `negative-zero-integer-only` | `settled-negative-zero-float-*` | `RF-5` |
| cleanCopy true is read beside checkCopy per-run | `check-copy-free` | `settled-check-copy-per-run-clean-*` | `R0` |
| the log entry's body is read with a lenient JSON reader and not held to its canonical form | `body-json-lenient` | `settled-bundle-body-duplicate-kind-*` | `RF-14` |
| the gate's newer failure reasons are not in the completion's enum | `gate-codes-unknown` | `settled-completion-failed-leftovers-remain-*` | `R0` |
| a trusted root entry whose window ends exactly at the integration time is not used | `window-end-exclusive` | `settled-trust-root-window-log-key-end-integrated-*`, `settled-trust-root-window-authority-end-integrated-*`, `settled-trust-root-window-ct-log-end-integrated-*` | `VF-6` |
| a trusted root entry's window is held to the certificate's notBefore only | `window-not-before-only` | `settled-trust-root-window-log-key-end-between-*`, `settled-trust-root-window-ct-log-end-between-*` | `VF-6` |
| a trusted root entry's window is held to the integration time only | `window-integrated-only` | `settled-trust-root-window-authority-start-between-*`, `settled-trust-root-window-ct-log-start-between-*` | `VF-6` |
| a trusted root entry's window start is not checked | `window-start-unchecked` | `settled-trust-root-window-authority-start-integrated-plus-1-*`, `settled-trust-root-window-log-key-start-integrated-plus-1-*` | `VF-6` |
| a trusted root window whose end is before its start is read | `root-end-before-start-allowed` | `settled-trust-root-end-before-start-*` | `VF-5` |
| a trusted root's strings are not held to printable ASCII | `root-strings-any` | `settled-trust-root-uri-control-*`, `settled-trust-root-common-name-non-ascii-*` | `VF-5` |
| a trusted root time may carry a fraction longer than nanoseconds | `root-fraction-12` | `settled-trust-root-fraction-10-digits-*` | `VF-5` |
| a certificate identity's path may hold any printable character | `identity-path-any` | `settled-certificate-identity-query-*`, `settled-certificate-identity-percent-*` | `VF-8` |
| a certificate identity's host may hold any printable character but a slash | `identity-host-any` | `settled-certificate-identity-host-underscore-*`, `settled-certificate-identity-host-port-*` | `VF-8` |
| a checkpoint signature line's key name may hold a plus sign | `key-name-plus-allowed` | `settled-bundle-checkpoint-signed-key-name-plus-*` | `RF-15` |
| a checkpoint origin may hold any character | `origin-any-character` | `settled-bundle-checkpoint-signed-origin-non-ascii-*`, `settled-bundle-checkpoint-signed-origin-tab-*` | `RF-15` |
| a checkpoint tree size may be any digits | `tree-size-any-digits` | `settled-bundle-checkpoint-signed-size-leading-zero-*`, `settled-bundle-checkpoint-signed-size-full-width-*` | `RF-15` |
| a checkpoint root hash may be base64 of any length | `root-hash-any-length` | `settled-bundle-checkpoint-signed-root-hash-31-*`, `settled-bundle-checkpoint-signed-root-hash-33-*` | `RF-15` |
| the empty line of a checkpoint is not checked | `empty-line-unchecked` | `settled-bundle-checkpoint-signed-empty-line-text-*` | `RF-15` |
| a checkpoint signature line holding a key hint and no signature is read | `note-signature-short` | `settled-bundle-checkpoint-signed-signature-hint-only-*` | `RF-15` |
| a PEM certificate in a log entry body may have lines of any length | `pem-line-length-free` | `settled-bundle-body-verifier-48-character-lines-*` | `RF-14` |
| a route the contract does not list gives one code when the route check also fails | `route-codes-one` | `settled-route-named-github-plane-witnessed-only-*` | `R30` |
| adding a signing route counts as tightening | `route-added-tightens` | `settled-route-added-not-tightened-*` | `R11` |
| removing a signing route is not counted as tightening | `route-removed-free` | `settled-route-removed-tightened-*` | `R11` |
| a trusted root that is not the pinned one is used | `root-not-pinned-used` | `settled-trust-root-not-pinned-beside-authority-*`, `settled-trust-root-not-pinned-beside-log-key-*` | `VF-9` |
| a trusted root that is not pinned is refused at stage 5, not stage 2 | `pin-stage-5` | `settled-trust-root-not-pinned-other-instance-*` | `VF-9` |
| the test-only pinned list is used without the test-instance switch | `test-instance-always` | `settled-trust-root-test-instance-off-*` | `VF-9` |
| a trusted root entry may start before its pinned window | `window-widening-read` | `settled-trust-root-widened-authority-*`, `settled-trust-root-widened-log-key-*`, `settled-trust-root-widened-ct-log-*` | `VF-9` |
| a trusted root time may name a time before the Unix epoch | `root-years-any` | `settled-trust-root-year-0001-*`, `settled-trust-root-year-1969-*` | `VF-5` |
| a leaf certificate may hold a key other than ECDSA P-256 | `leaf-any-key` | `settled-certificate-profile-ed25519-*`, `settled-certificate-profile-p384-*`, `settled-certificate-profile-rsa-*` | `VF-10` |
| a leaf certificate's key usage is not checked | `leaf-key-usage-free` | `settled-certificate-profile-key-usage-more-*`, `settled-certificate-profile-key-agreement-*` | `VF-10` |
| a leaf certificate may name purposes beside code signing | `leaf-any-purposes` | `settled-certificate-profile-any-purpose-beside-*` | `VF-10` |
| a bundle of the log form under the github route is left not checked | `github-log-form-read` | `settled-bundle-route-form-public-good-named-github-*` | `RF-13` |
| a bundle under the plane-witnessed route is verified as public-good | `plane-witnessed-bundle-read` | `settled-bundle-route-form-public-good-named-plane-witnessed-*` | `RF-13` |
| a contract without a level2 block allows no trigger | `no-level2-triggers-none` | `settled-route-no-level2-public-good-*` | `R28` |
| a key file may carry any ASCII white space around its key | `key-file-ascii-space-any` | `settled-key-file-vertical-tab-after-*`, `settled-key-file-form-feed-before-*` | `VF-7` |
| a key file may carry Unicode white space around its key | `key-file-unicode-space` | `settled-key-file-no-break-space-after-*`, `settled-key-file-next-line-after-*` | `VF-7` |
| a key file whose lines end in CR alone is read | `key-file-cr-alone-read` | `settled-key-file-raw-cr-line-end-*` | `VF-7` |
| a checkpoint whose tree size differs from its proof's is read | `checkpoint-size-unchecked` | `settled-bundle-checkpoint-signed-size-other-*` | `RF-15` |
<!-- end of generated: mutant table -->

### What a pass shows, identifier by identifier

Each identifier is one of: shown by vectors (a mutant the runner kills names it, and its
proof vectors name it too), shown by the plane or issuer harness (the cases are named; see
[roles other than the verifier](docs/v2/conformance.md#roles-other-than-the-verifier)), or
not testable from outside (the reason is given). A verifier pass shows the first kind only;
a plane or issuer pass shows the cases of its mode. `scripts/build-conformance-index.py
--check` fails when this list is not what the index gives, when an identifier shown by
vectors has no mutant, and when a mutant's proofs do not name what it shows.

<!-- generated: identifier list -->
| Identifier | Document | Shown by | Evidence |
|---|---|---|---|
| `AR-1` | [acceptance-rules.md](docs/v2/acceptance-rules.md#ztip-20-acceptance-rules) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one`, `unguarded-lookups` |
| `AR-2` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-verdict) | vectors | mutants `accepted-when-both-say-passed`, `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `AR-3` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-verdict) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-completion-v1-completion-reason-codes-maxitems-minus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one`, `verdict-codes-always` |
| `AR-4` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-verdict) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `plane-codes-not-copied`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `AR-5` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-verdict) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one`, `unsorted-codes` |
| `AR-6` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-verdict) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one`, `unchecked-is-accepted` |
| `AR-7` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-verdict) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `partial-ignored`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `AR-11` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-verdict) | vectors | mutants `partial-turns-pass-into-partial` |
| `AR-8` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-verdict) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `revocation-only-incomplete`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `AR-9` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-verdict) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one`, `unverified-certificate-partial` |
| `AR-20` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-verdict) | vectors | mutants `before-break-limit-unsaid`, `chain-genesis-one-above`, `era-not-given-incomplete`, `era-unweighed-silent`, `limit-genesis-seq-minus-one`, `limit-genesis-seq-plus-one`, `link-not-checked-not-partial` |
| `AR-12` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-stage-order) | vectors | mutants `bundle-binding-stage-4`, `envelope-shape-stage-3`, `framing-stage-2`, `limit-allowed-liveness-gaps-minus-one`, `limit-ecdsa-integer-max-bytes-minus-one`, `limit-ecdsa-integer-max-bytes-plus-one`, `limit-gen-time-fraction-max-digits-plus-one`, `limit-leaf-issuer-max-names-minus-one`, `limit-leaf-issuer-max-names-plus-one`, `limit-leaf-key-id-max-bytes-minus-one`, `limit-leaf-key-id-max-bytes-plus-one`, `limit-leaf-name-max-characters-minus-one`, `limit-leaf-name-max-characters-plus-one`, `limit-leaf-serial-max-bytes-plus-one`, `limit-max-depth-plus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `line-bytes-stage-2`, `line-json-stage-2`, `media-type-stage-2`, `name-stage-2`, `not-object-stage-1`, `oversize-stage-2`, `payload-bytes-stage-2`, `payload-name-stage-2`, `payload-type-stage-2`, `predicate-type-stage-2`, `predicate-type-string-stage-3`, `r19-stage-6`, `r2-missing-enrollment-refuses`, `r2-stage-6`, `r3-stage-4`, `r5-judges-schema-invalid`, `r6-stage-6`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one`, `stage-order-off`, `statement-members-stage-3`, `verdict-codes-always` |
| `R0` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `check-copy-free`, `contract-check-ids-free`, `contract-invalid-as-statement`, `contract-lenient-json`, `contract-open`, `gate-codes-unknown`, `limit-allowed-liveness-gaps-minus-one`, `limit-https-uri-max-minus-one`, `limit-max-contract-bytes-minus-one`, `limit-max-contract-bytes-plus-one`, `limit-max-nonce-lifetime-minutes-minus-one`, `limit-numeric-id-max-digits-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-path-segment-max-minus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-repository-max-minus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `rule-R0-off`, `schema-acceptance-v1-chain-any-of-1-seq-minimum-minus-one`, `schema-acceptance-v1-chain-any-of-1-seq-minimum-plus-one`, `schema-acceptance-v1-chain-any-of-2-era-minimum-minus-one`, `schema-acceptance-v1-chain-any-of-2-era-minimum-plus-one`, `schema-acceptance-v1-chain-era-minimum-plus-one`, `schema-acceptance-v1-chain-seq-minimum-plus-one`, `schema-acceptance-v1-summary-current-contract-number-minimum-minus-one`, `schema-acceptance-v1-summary-current-contract-number-minimum-plus-one`, `schema-acceptance-v1-summary-input-attestations-maxitems-minus-one`, `schema-acceptance-v1-summary-input-attestations-maxitems-plus-one`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-acceptance-v1-summary-verified-levels-maxitems-minus-one`, `schema-acceptance-v1-summary-verified-levels-maxitems-plus-one`, `schema-acceptance-v1-summary-verified-levels-minitems-minus-one`, `schema-acceptance-v1-summary-verified-levels-minitems-plus-one`, `schema-common-git-object-hex-maxlength-minus-one`, `schema-common-git-object-hex-minlength-plus-one`, `schema-common-git-tree-subject-items-digest-additional-properties-maxlength-minus-one`, `schema-common-git-tree-subject-items-digest-additional-properties-maxlength-plus-one`, `schema-common-git-tree-subject-items-digest-maxproperties-minus-one`, `schema-common-git-tree-subject-items-digest-maxproperties-plus-one`, `schema-common-git-tree-subject-maxitems-minus-one`, `schema-common-git-tree-subject-maxitems-plus-one`, `schema-common-git-tree-subject-minitems-minus-one`, `schema-common-git-tree-subject-minitems-plus-one`, `schema-common-nonce-maxlength-minus-one`, `schema-common-nonce-minlength-plus-one`, `schema-common-numeric-id-maxlength-minus-one`, `schema-common-numeric-id-minlength-plus-one`, `schema-common-plane-id-maxlength-minus-one`, `schema-common-plane-id-minlength-plus-one`, `schema-common-run-attempt-maximum-minus-one`, `schema-common-run-attempt-maximum-plus-one`, `schema-common-run-attempt-minimum-minus-one`, `schema-common-run-attempt-minimum-plus-one`, `schema-common-sha256digest-set-maxproperties-minus-one`, `schema-common-sha256digest-set-maxproperties-plus-one`, `schema-common-sha256hex-maxlength-minus-one`, `schema-common-sha256hex-minlength-plus-one`, `schema-common-timestamp-maxlength-minus-one`, `schema-common-version-map-maxproperties-minus-one`, `schema-common-version-map-maxproperties-plus-one`, `schema-common-version-map-minproperties-minus-one`, `schema-common-version-map-minproperties-plus-one`, `schema-completion-v1-completion-checks-maxitems-minus-one`, `schema-completion-v1-completion-checks-maxitems-plus-one`, `schema-completion-v1-completion-enforcement-gaps-minimum-plus-one`, `schema-completion-v1-completion-issuer-profile-minimum-minus-one`, `schema-completion-v1-completion-issuer-profile-minimum-plus-one`, `schema-completion-v1-completion-reason-codes-maxitems-minus-one`, `schema-contract-terms-v1-allowed-paths-maxitems-minus-one`, `schema-contract-terms-v1-allowed-paths-maxitems-plus-one`, `schema-contract-terms-v1-allowed-paths-minitems-minus-one`, `schema-contract-terms-v1-allowed-paths-minitems-plus-one`, `schema-contract-terms-v1-checks-maxitems-minus-one`, `schema-contract-terms-v1-forbidden-paths-maxitems-minus-one`, `schema-contract-terms-v1-forbidden-paths-maxitems-plus-one`, `schema-contract-terms-v1-level2-allowed-signing-routes-maxitems-minus-one`, `schema-contract-terms-v1-level2-allowed-signing-routes-minitems-minus-one`, `schema-contract-terms-v1-level2-allowed-signing-routes-minitems-plus-one`, `schema-contract-terms-v1-level2-signers-items-digests-maxitems-minus-one`, `schema-contract-terms-v1-level2-signers-items-digests-maxitems-plus-one`, `schema-contract-terms-v1-level2-signers-items-digests-minitems-minus-one`, `schema-contract-terms-v1-level2-signers-items-digests-minitems-plus-one`, `schema-contract-terms-v1-level2-signers-maxitems-minus-one`, `schema-contract-terms-v1-level2-signers-maxitems-plus-one`, `schema-contract-terms-v1-level2-signers-minitems-minus-one`, `schema-contract-terms-v1-level2-signers-minitems-plus-one`, `schema-contract-terms-v1-level2-triggers-maxitems-minus-one`, `schema-contract-terms-v1-level2-triggers-minitems-minus-one`, `schema-contract-terms-v1-level2-triggers-minitems-plus-one`, `schema-contract-terms-v1-min-issuer-profile-minimum-minus-one`, `schema-contract-terms-v1-min-issuer-profile-minimum-plus-one`, `schema-contract-terms-v1-nonce-lifetime-minutes-maximum-minus-one`, `schema-contract-terms-v1-nonce-lifetime-minutes-maximum-plus-one`, `schema-contract-terms-v1-nonce-lifetime-minutes-minimum-minus-one`, `schema-contract-terms-v1-nonce-lifetime-minutes-minimum-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-key-id-minlength-plus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-minlength-plus-one`, `schema-gate-key-v1-gate-key-repositories-maxitems-minus-one`, `schema-gate-key-v1-gate-key-repositories-maxitems-plus-one`, `schema-gate-key-v1-gate-key-repositories-minitems-minus-one`, `schema-gate-key-v1-gate-key-repositories-minitems-plus-one`, `schema-gate-key-v1-subject-items-digest-additional-properties-maxlength-minus-one`, `schema-gate-key-v1-subject-items-digest-additional-properties-maxlength-plus-one`, `schema-gate-key-v1-subject-items-digest-maxproperties-minus-one`, `schema-gate-key-v1-subject-items-digest-maxproperties-plus-one`, `schema-gate-key-v1-subject-maxitems-minus-one`, `schema-gate-key-v1-subject-maxitems-plus-one`, `schema-gate-key-v1-subject-minitems-minus-one`, `schema-gate-key-v1-subject-minitems-plus-one`, `schema-identifiers-gate-id-maxlength-minus-one`, `schema-identifiers-gate-id-minlength-plus-one`, `schema-identifiers-gate-issuer-id-maxlength-minus-one`, `schema-identifiers-git-ref-maxlength-minus-one`, `schema-identifiers-git-ref-maxlength-plus-one`, `schema-identifiers-https-uri-maxlength-minus-one`, `schema-identifiers-https-uri-maxlength-plus-one`, `schema-identifiers-label-maxlength-minus-one`, `schema-identifiers-label-minlength-plus-one`, `schema-identifiers-name-part-maxlength-minus-one`, `schema-identifiers-name-part-minlength-plus-one`, `schema-identifiers-path-pattern-maxlength-minus-one`, `schema-identifiers-path-pattern-maxlength-plus-one`, `schema-identifiers-path-pattern-minlength-plus-one`, `schema-identifiers-repository-name-maxlength-minus-one`, `schema-identifiers-repository-name-maxlength-plus-one`, `schema-identifiers-repository-name-minlength-plus-one`, `schema-witness-v1-subject-maxitems-minus-one`, `schema-witness-v1-subject-maxitems-plus-one`, `schema-witness-v1-subject-minitems-minus-one`, `schema-witness-v1-subject-minitems-plus-one`, `schema-witness-v1-witness-token-audience-maxlength-minus-one`, `schema-witness-v1-witness-token-audience-minlength-plus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-minlength-plus-one` |
| `R1` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-ecdsa-integer-max-bytes-minus-one`, `limit-ecdsa-integer-max-bytes-plus-one`, `limit-gen-time-fraction-max-digits-plus-one`, `limit-leaf-issuer-max-names-minus-one`, `limit-leaf-issuer-max-names-plus-one`, `limit-leaf-key-id-max-bytes-minus-one`, `limit-leaf-key-id-max-bytes-plus-one`, `limit-leaf-name-max-characters-minus-one`, `limit-leaf-name-max-characters-plus-one`, `limit-leaf-serial-max-bytes-plus-one`, `limit-max-line-bytes-minus-one`, `limit-max-line-bytes-plus-one`, `limit-max-lines-minus-one`, `limit-max-lines-plus-one`, `limit-max-receipt-bytes-minus-one`, `limit-max-receipt-bytes-plus-one`, `limit-max-signatures-minus-one`, `limit-max-signatures-plus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `rule-R1-off`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `R2` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `enrollment-newest-key-only`, `gate-key-algorithm-unread`, `limit-allowed-liveness-gaps-minus-one`, `limit-max-signatures-minus-one`, `limit-max-signatures-plus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-p256-signature-max-bytes-minus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `rule-R2-off`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one`, `witness-key-missing-refused` |
| `R3` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-default-revocation-max-age-days-minus-one`, `limit-default-revocation-max-age-days-plus-one`, `limit-max-revocation-age-days-minus-one`, `limit-max-revocation-bytes-minus-one`, `limit-max-revocation-bytes-plus-one`, `limit-min-revocation-max-age-days-plus-one`, `limit-now-last-year-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `now-plus-skew`, `r3-list-read-without-time`, `revocation-signature-cap-off`, `revocations-any-line-key`, `revocations-retired-oldest-only`, `revocations-retired-signer-revoked`, `rule-R3-off`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-revocations-v1-revocations-revoked-items-key-id-maxlength-minus-one`, `schema-revocations-v1-revocations-revoked-items-key-id-minlength-plus-one`, `schema-revocations-v1-revocations-revoked-maxitems-minus-one`, `schema-revocations-v1-revocations-revoked-maxitems-plus-one`, `schema-revocations-v1-subject-maxitems-minus-one`, `schema-revocations-v1-subject-maxitems-plus-one`, `schema-revocations-v1-subject-minitems-minus-one`, `schema-revocations-v1-subject-minitems-plus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `R4` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | not testable | every statement whose type value R4 would refuse fails its schema too, and R4 judges only statements that match their schema (AR-12): R0 refuses first, at the same stage, with its own code, so no receipt shows R4 alone |
| `R5` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `enrollment-key-id-algorithm-unread`, `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `rule-R5-off`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `R6` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `rule-R6-off`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `R7` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `completion-issuer-folded`, `contract-copy-folded`, `contract-level-2-ids-free`, `gate-id-folded`, `judged-id-ignored-below-level-2`, `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `limit-uri-host-max-minus-one`, `limit-uri-port-max-digits-minus-one`, `limits-line-dropped`, `repository-address-folded`, `rule-R7-off`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one`, `witness-owner-id-number`, `witness-repository-id-number` |
| `R8` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `rule-R8-off`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one` |
| `R9` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `rule-R9-off`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `R10` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `rule-R10-off`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `R11` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `route-added-tightens`, `route-removed-free`, `rule-R11-off`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `R12` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | not testable | R11 refuses the same receipts with the same code before R12 is reached, so no vector tells an implementation that skips R12 from one that runs it |
| `R13` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `rule-R13-off`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `R14` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | harness | cases `issuer:refuse-definition-from-tree-sha1` |
| `R15` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `rule-R15-off`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `R16` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `rule-R16-off`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `R17` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | not testable | every identifier R17 would refuse fails its statement's or contract text's schema too, and R17 judges only texts that match their schema (AR-12): R0 refuses first, at the same stage, so no receipt shows R17 alone |
| `R18` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-default-nonce-lifetime-minutes-minus-one`, `limit-default-nonce-lifetime-minutes-plus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `rule-R18-off`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `R19` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-clock-skew-seconds-minus-one`, `limit-clock-skew-seconds-plus-one`, `limit-now-first-year-plus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `rule-R19-off`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `R20` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `rule-R20-off`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `R21` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `gate-self-report-ignored`, `limit-allowed-liveness-gaps-minus-one`, `limit-allowed-liveness-gaps-plus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `rule-R21-off`, `schema-completion-v1-completion-reason-codes-maxitems-minus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one` |
| `R22` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `acceptance-binding-digest-again`, `acceptance-chain-repository-unchecked`, `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `limit-uri-host-max-minus-one`, `limit-uri-port-max-digits-minus-one`, `nonce-folded`, `resource-uri-folded`, `rule-R22-off`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `R22.signature` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | not testable | R2 checks the acceptance line's signatures under the plane acceptance key first and refuses the same receipts with the same code |
| `R23` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `another-tree-left-out`, `fork-by-envelope-bytes`, `future-acceptance-decides`, `history-fork-not-seen`, `history-fork-previous-not-weighed`, `history-never-decided`, `history-time-decides`, `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `newest-by-seq-only`, `oldest-decides`, `other-crossing-break-counts`, `other-receipt-another-tree-left-out`, `other-receipt-cannot-count-ignored`, `other-receipt-cap-off-by-one`, `other-receipt-first-fault-only`, `other-receipt-line-cap-free`, `other-receipt-owner-folded`, `other-receipt-read-whole`, `r23-anchors-not-deciding`, `r23-anchors-not-weighed`, `r23-history-fork-ignored`, `r23-previous-other-repository-weighed`, `rule-R23-off`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `R24` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | not testable | whether a receipt in the old format was newly shipped is not in the receipt; the verifier is told it, so no vector can carry it |
| `R25` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `kept-output-match-refused`, `limit-max-output-bytes-minus-one`, `limit-max-output-bytes-plus-one`, `rule-R25-off` |
| `R26` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `claim-issuer-folded`, `rule-R26-off`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one`, `signer-digest-folded` |
| `R27` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `rule-R27-off`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `R28` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `no-level2-triggers-none`, `rule-R28-off`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one`, `trigger-folded` |
| `R29` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `rule-R29-off`, `run-prefix-folded`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `R30` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `default-routes-plane-witnessed-only`, `default-routes-without-github`, `route-codes-one`, `route-not-allowed-unchecked`, `rule-R30-off`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `R31` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `rule-R31-off`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one`, `witness-issuer-folded`, `witness-issuer-trailing-slash`, `witness-line-key-id-unchecked` |
| `R32` | [acceptance-rules.md](docs/v2/acceptance-rules.md#the-rules) | vectors | mutants `anchor-other-repository-counted`, `anchor-refusals-ignored`, `anchoring-first-change`, `anchoring-first-marker-only`, `anchoring-oldest-key-only`, `anchoring-path-unchecked`, `anchoring-to-retiring-change`, `chain-another-repository-links`, `chain-break-anchored-across`, `chain-break-link-unchecked`, `chain-break-previous-across`, `chain-break-restart-unseen`, `chain-digest-not-compared`, `chain-era-start-wrong-break`, `chain-fork-not-a-conflict`, `chain-gap-of-two-allowed`, `chain-genesis-one-above`, `chain-previous-refusal-ignored`, `history-fork-first-marker-only`, `limit-genesis-seq-minus-one`, `limit-genesis-seq-plus-one`, `link-not-checked-not-partial`, `r32-history-fork-ignored`, `rule-R32-off` |
| `AR-13` | [acceptance-rules.md](docs/v2/acceptance-rules.md#r23-step-by-step) | vectors | mutants `other-receipt-cannot-count-ignored`, `other-receipt-cap-off-by-one`, `other-receipt-first-fault-only` |
| `AR-14` | [acceptance-rules.md](docs/v2/acceptance-rules.md#r23-step-by-step) | not testable | R22 refuses a receipt without its acceptance (ACCEPTANCE_MISSING) at an earlier stage, so R23 is never run without one and no vector tells a verifier that judges the history then from one that does not; the vector settled-cli-other-receipt-no-own-acceptance-* holds every checker to the verdict, and a unit test runs the rule without one |
| `AR-15` | [acceptance-rules.md](docs/v2/acceptance-rules.md#r23-step-by-step) | vectors | mutants `another-tree-left-out`, `other-receipt-owner-folded` |
| `AR-28` | [acceptance-rules.md](docs/v2/acceptance-rules.md#r23-step-by-step) | vectors | mutants `other-crossing-break-counts` |
| `AR-16` | [acceptance-rules.md](docs/v2/acceptance-rules.md#r23-step-by-step) | vectors | mutants `future-acceptance-decides` |
| `AR-17` | [acceptance-rules.md](docs/v2/acceptance-rules.md#r23-step-by-step) | vectors | mutants `fork-by-envelope-bytes`, `history-fork-not-seen`, `history-fork-previous-not-weighed`, `history-never-decided`, `history-time-decides`, `newest-by-seq-only`, `oldest-decides`, `r23-anchors-not-deciding`, `r23-anchors-not-weighed`, `r23-history-fork-ignored`, `r23-previous-other-repository-weighed` |
| `AR-18` | [acceptance-rules.md](docs/v2/acceptance-rules.md#r23-step-by-step) | not testable | the command line always has a clock: without --now it reads the machine's, so no vector runs a verifier without one; a unit test runs the rule without one |
| `AR-19` | [acceptance-rules.md](docs/v2/acceptance-rules.md#r23-step-by-step) | vectors | mutants `other-receipt-read-whole` |
| `AR-24` | [acceptance-rules.md](docs/v2/acceptance-rules.md#r32-step-by-step) | vectors | mutants `chain-break-marker-fork`, `change-after-break-names-held`, `history-fork-first-marker-only`, `r32-history-fork-ignored` |
| `AR-21` | [acceptance-rules.md](docs/v2/acceptance-rules.md#r32-step-by-step) | vectors | mutants `chain-previous-refusal-ignored` |
| `AR-27` | [acceptance-rules.md](docs/v2/acceptance-rules.md#r32-step-by-step) | vectors | mutants `chain-break-link-unchecked`, `chain-break-previous-across`, `chain-break-restart-unseen`, `chain-era-start-wrong-break` |
| `AR-22` | [acceptance-rules.md](docs/v2/acceptance-rules.md#r32-step-by-step) | vectors | mutants `chain-another-repository-links`, `chain-fork-not-a-conflict` |
| `AR-23` | [acceptance-rules.md](docs/v2/acceptance-rules.md#r32-step-by-step) | vectors | mutants `chain-digest-not-compared`, `chain-gap-of-two-allowed` |
| `AR-25` | [acceptance-rules.md](docs/v2/acceptance-rules.md#r32-step-by-step) | vectors | mutants `anchor-other-repository-counted`, `anchor-refusals-ignored` |
| `AR-26` | [acceptance-rules.md](docs/v2/acceptance-rules.md#r32-step-by-step) | vectors | mutants `anchoring-first-change`, `anchoring-first-marker-only`, `anchoring-gap-unseen`, `anchoring-link-unchecked`, `anchoring-oldest-key-only`, `anchoring-path-counts-change-seq`, `anchoring-path-unchecked`, `anchoring-to-retiring-change`, `chain-break-anchored-across`, `key-change-marker-before-unchecked` |
| `AR-10` | [acceptance-rules.md](docs/v2/acceptance-rules.md#which-contract-version-a-rule-reads) | vectors | mutants `current-contract-last-listed` |
| `AC-1` | [acceptance-v1.md](docs/v2/acceptance-v1.md#the-chain) | vectors | mutants `chain-era-unread`, `chain-of-genesis-pairing-off`, `newest-by-seq-only` |
| `AC-2` | [acceptance-v1.md](docs/v2/acceptance-v1.md#the-chain) | vectors | mutants `fork-by-envelope-bytes` |
| `AC-9` | [acceptance-v1.md](docs/v2/acceptance-v1.md#the-chain) | not testable | a verifier sees only the bytes it is given: whether a plane kept the line it signed or signed the same content again is its storage, which plane mode does not run; what a copy signed again gets is held by the vectors settled-p256-chain-previous-resigned-* (CHAIN_LINK_MISMATCH), settled-p256-history-same-statement-resigned-* (no fork) and settled-p256-history-same-statement-enrollment-resigned-* and -witness-resigned-* (a fork) |
| `AC-3` | [acceptance-v1.md](docs/v2/acceptance-v1.md#key-changes) | vectors | mutants `key-change-marker-genesis-allowed`, `key-change-new-signature-optional`, `key-change-old-signature-optional`, `key-history-unsigned-entry-counts` |
| `AC-4` | [acceptance-v1.md](docs/v2/acceptance-v1.md#key-changes) | vectors | mutants `key-change-in-force-late`, `key-changes-not-followed-unsaid`, `key-history-comeback-allowed`, `key-history-comeback-oldest-only`, `key-history-pinned-is-oldest`, `revocations-any-line-key`, `revocations-retired-oldest-only`, `revocations-retired-signer-revoked`, `unordered-seq-pinned-key` |
| `AC-5` | [acceptance-v1.md](docs/v2/acceptance-v1.md#key-changes) | vectors | mutants `break-trusted-by-file-position`, `key-history-line-unlinked`, `key-history-pinned-anywhere`, `key-history-pinned-is-oldest`, `key-history-pinned-oldest-only`, `key-history-read-in-file-order`, `key-history-second-handover-in-line`, `no-history-limit-above-genesis-only`, `second-handover-pinned-key-only` |
| `AC-6` | [acceptance-v1.md](docs/v2/acceptance-v1.md#key-changes) | vectors | mutants `chain-break-not-a-handover`, `history-fork-first-marker-only`, `key-change-marker-at-unchecked`, `key-change-marker-before-unchecked`, `key-history-same-bytes-a-fork`, `key-history-second-handover-ignored`, `key-history-second-handover-in-line`, `r23-history-fork-ignored` |
| `AC-10` | [acceptance-v1.md](docs/v2/acceptance-v1.md#key-changes) | vectors | mutants `key-history-equal-seq-refused`, `key-history-era-unchecked`, `key-history-same-seq-marker-unchecked`, `key-history-seq-below-allowed` |
| `AC-7` | [acceptance-v1.md](docs/v2/acceptance-v1.md#anchoring-what-a-retired-key-signed) | vectors | mutants `anchoring-first-change`, `anchoring-first-marker-only`, `anchoring-gap-unseen`, `anchoring-link-unchecked`, `anchoring-oldest-key-only`, `anchoring-path-counts-change-seq`, `anchoring-path-unchecked`, `anchoring-to-retiring-change`, `key-change-marker-before-unchecked` |
| `AC-8` | [acceptance-v1.md](docs/v2/acceptance-v1.md#anchoring-what-a-retired-key-signed) | vectors | mutants `enrollment-newest-key-only` |
| `AC-11` | [acceptance-v1.md](docs/v2/acceptance-v1.md#chain-breaks) | vectors | mutants `break-era-largest-allowed`, `break-era-largest-refused`, `chain-break-last-genesis-allowed`, `chain-break-lost-key-signs`, `chain-break-unsigned-allowed` |
| `AC-12` | [acceptance-v1.md](docs/v2/acceptance-v1.md#chain-breaks) | vectors | mutants `chain-break-not-a-handover`, `chain-break-not-in-force`, `change-after-break-names-held`, `era-above-break-unknown`, `era-above-line-in-force`, `key-history-era-unchecked`, `lost-key-signs-above-break` |
| `AC-13` | [acceptance-v1.md](docs/v2/acceptance-v1.md#chain-breaks) | vectors | mutants `before-break-limit-unsaid`, `break-copy-first-only`, `chain-break-anchored-across`, `chain-break-limit-unsaid`, `chain-break-link-unchecked`, `chain-break-marker-fork`, `chain-break-previous-across`, `chain-break-restart-unseen`, `chain-era-start-wrong-break`, `era-not-given-before-break-unsaid`, `other-crossing-break-counts` |
| `AC-14` | [acceptance-v1.md](docs/v2/acceptance-v1.md#chain-breaks) | vectors | mutants `break-handing-to-pinned-untrusted`, `break-trusted-by-file-position`, `break-untrusted-as-key-invalid`, `break-untrusted-counted`, `era-untrusted-signature-refused`, `untrusted-break-weighed-for-fork` |
| `AC-15` | [acceptance-v1.md](docs/v2/acceptance-v1.md#chain-breaks) | vectors | mutants `last-held-compare-off`, `last-held-unsaid` |
| `AC-16` | [acceptance-v1.md](docs/v2/acceptance-v1.md#one-key-history-per-era) | vectors | mutants `era-line-starts-era-zero` |
| `AC-17` | [acceptance-v1.md](docs/v2/acceptance-v1.md#one-key-history-per-era) | vectors | mutants `era-cap-per-file-only`, `era-history-other-files-unread`, `era0-empty-file-unread`, `key-history-total-bytes-copies-once`, `key-history-total-bytes-unchecked`, `key-history-total-lines-copies-once`, `key-history-total-lines-unchecked`, `limit-max-key-history-total-bytes-minus-one`, `limit-max-key-history-total-bytes-plus-one`, `limit-max-key-history-total-lines-minus-one`, `limit-max-key-history-total-lines-plus-one` |
| `AC-18` | [acceptance-v1.md](docs/v2/acceptance-v1.md#one-key-history-per-era) | vectors | mutants `era-above-break-unknown`, `era-enrollment-gate-unread`, `era-enrollment-refused`, `era-first-always-zero`, `era-gap-allowed`, `era-line-starts-era-zero`, `era-not-given-before-break-unsaid`, `era-not-given-incomplete`, `era-not-given-refused`, `era-previous-unweighed-given`, `era-r2-acceptance-refused`, `era-untrusted-signature-refused`, `era-unweighed-counted`, `era-unweighed-silent`, `era0-empty-file-unread` |
| `AC-19` | [acceptance-v1.md](docs/v2/acceptance-v1.md#a-plane-restored-from-a-backup) | vectors | mutants `restored-reason-refused` |
| `CF-1` | [conformance.md](docs/v2/conformance.md#the-runner-testing-another-implementation) | vectors | mutants `contract-flag-once`, `flag-repeat-last-wins`, `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one`, `switch-twice-free` |
| `CF-2` | [conformance.md](docs/v2/conformance.md#the-runner-testing-another-implementation) | vectors | mutants `json-codes-renamed`, `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `plane-id-trimmed`, `plane-id-unchecked`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `CF-3` | [conformance.md](docs/v2/conformance.md#the-runner-testing-another-implementation) | vectors | mutants `accepted-exits-3`, `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `plane-id-trimmed`, `plane-id-unchecked`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `CF-4` | [conformance.md](docs/v2/conformance.md#roles-other-than-the-verifier) | harness | cases `plane:accept-chain-linked-sha1`, `plane:accept-chain-stale-link-sha256`, `plane:accept-early-warning-sha256`, `plane:accept-level-1-sha1`, `plane:accept-p256-level-1-sha1`, `plane:current-contract-sha1`, `plane:enroll-bad-proof`, `plane:enroll-mixed-order`, `plane:enroll-no-proof`, `plane:enroll-non-canonical`, `plane:enroll-p256-bad-proof`, `plane:enroll-p256-by-p256-plane`, `plane:enroll-p256-high-s-proof`, `plane:enroll-p256-hybrid`, `plane:enroll-p256-no-proof`, `plane:enroll-p256-off-curve`, `plane:enroll-p256-valid`, `plane:enroll-p256-y-at-prime`, `plane:enroll-small-order`, `plane:enroll-valid`, `plane:key-revoked-sha1`, `plane:nonce-expired-sha1`, `plane:nonce-twice-sha1`, `plane:refuse-completion-failed-sha1`, `plane:refuse-level-overclaimed-sha1` |
| `CF-5` | [conformance.md](docs/v2/conformance.md#roles-other-than-the-verifier) | harness | cases `issuer:refuse-definition-from-tree-sha1`, `issuer:refuse-not-clean-copy-sha1`, `issuer:refuse-over-ceiling-sha1`, `issuer:sign-early-warning-sha256`, `issuer:sign-failed-check-sha1`, `issuer:sign-level-1-sha1` |
| `GK-1` | [gate-key-v1.md](docs/v2/gate-key-v1.md#keys-never-to-be-enrolled) | harness | cases `plane:enroll-non-canonical`, `plane:enroll-small-order` |
| `GK-2` | [gate-key-v1.md](docs/v2/gate-key-v1.md#keys-never-to-be-enrolled) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one`, `small-order-keys-loaded` |
| `GK-6` | [gate-key-v1.md](docs/v2/gate-key-v1.md#keys-never-to-be-enrolled) | harness | cases `plane:accept-p256-level-1-sha1`, `plane:enroll-p256-bad-proof`, `plane:enroll-p256-by-p256-plane`, `plane:enroll-p256-high-s-proof`, `plane:enroll-p256-hybrid`, `plane:enroll-p256-no-proof`, `plane:enroll-p256-off-curve`, `plane:enroll-p256-valid`, `plane:enroll-p256-y-at-prime` |
| `GK-3` | [gate-key-v1.md](docs/v2/gate-key-v1.md#keys-never-to-be-enrolled) | harness | cases `plane:enroll-mixed-order` |
| `GK-4` | [gate-key-v1.md](docs/v2/gate-key-v1.md#keys-never-to-be-enrolled) | harness | cases `plane:enroll-bad-proof`, `plane:enroll-no-proof`, `plane:enroll-p256-bad-proof`, `plane:enroll-p256-no-proof` |
| `GK-5` | [gate-key-v1.md](docs/v2/gate-key-v1.md#keys-never-to-be-enrolled) | not testable | a mixed-order key cannot be told from an honest one by any table, and the statement binds only a verifier whose library tests subgroup membership |
| `RF-1` | [receipt-file.md](docs/v2/receipt-file.md#lines) | vectors | mutants `line-digest-of-rewritten-line` |
| `RF-12` | [receipt-file.md](docs/v2/receipt-file.md#lines) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `media-type-folded`, `media-type-prefix`, `media-type-stage-2`, `payload-type-stage-2`, `predicate-type-ascii-case`, `predicate-type-folded`, `predicate-type-http-scheme`, `predicate-type-string-stage-3`, `predicate-type-trailing-slash`, `predicate-type-trimmed`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one`, `unknown-line-ignored` |
| `RF-10` | [receipt-file.md](docs/v2/receipt-file.md#lines) | vectors | mutants `bundle-any-binding`, `bundle-any-kind`, `extra-carrier-members-allowed`, `extra-statement-members-allowed`, `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `no-carrier-line-ignored`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one`, `statement-members-stage-3` |
| `RF-11` | [receipt-file.md](docs/v2/receipt-file.md#lines) | vectors | mutants `every-rule-runs-without-one-reading`, `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `no-completion-not-a-kind-problem`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `RF-9` | [receipt-file.md](docs/v2/receipt-file.md#encoding-and-member-names) | vectors | mutants `encoding-check-off`, `line-bytes-stage-2`, `names-allow-controls`, `names-allow-del`, `names-checked-top-level-only`, `non-ascii-names-read`, `payload-bytes-stage-2`, `payload-name-stage-2`, `utf8-surrogatepass`, `verification-material-names-free` |
| `RF-2` | [receipt-file.md](docs/v2/receipt-file.md#base64) | vectors | mutants `base64-padding-optional`, `bundle-base64-unchecked`, `first-item-only`, `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one`, `signed-entry-timestamp-free`, `signed-timestamp-free`, `url-safe-base64-read` |
| `RF-13` | [receipt-file.md](docs/v2/receipt-file.md#the-bundle-profile) | vectors | mutants `bundle-numbers-free`, `github-log-form-read`, `kind-version-unchecked`, `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `material-members-free`, `plane-witnessed-bundle-read`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one`, `second-log-entry-read`, `second-signature-read`, `timestamp-beside-log-entry` |
| `RF-14` | [receipt-file.md](docs/v2/receipt-file.md#the-log-entrys-body) | vectors | mutants `body-canonical-free`, `body-json-lenient`, `hex-any-case`, `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `pem-crlf-read`, `pem-line-length-free`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `RF-15` | [receipt-file.md](docs/v2/receipt-file.md#the-checkpoint) | vectors | mutants `checkpoint-any-dash`, `checkpoint-extra-lines-free`, `checkpoint-size-unchecked`, `empty-line-unchecked`, `key-name-plus-allowed`, `note-signature-short`, `origin-any-character`, `root-hash-any-length`, `tree-id-empty`, `tree-size-any-digits` |
| `RF-3` | [receipt-file.md](docs/v2/receipt-file.md#strict-json) | vectors | mutants `keep-duplicate-members`, `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `line-json-stage-2`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `RF-4` | [receipt-file.md](docs/v2/receipt-file.md#strict-json) | vectors | mutants `ascii-fold-misses-z`, `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `no-case-folding`, `rf4-unicode-fold`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `RF-5` | [receipt-file.md](docs/v2/receipt-file.md#strict-json) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-max-exact-integer-minus-one`, `limit-max-exact-integer-plus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `negative-zero-integer-only`, `negative-zero-read`, `non-finite-numbers-read`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `RF-6` | [receipt-file.md](docs/v2/receipt-file.md#strict-json) | vectors | mutants `depth-limit-65`, `limit-max-depth-minus-one`, `limit-max-depth-plus-one` |
| `RF-7` | [receipt-file.md](docs/v2/receipt-file.md#signatures) | vectors | mutants `first-signature-only`, `last-signature-only` |
| `RF-8` | [receipt-file.md](docs/v2/receipt-file.md#known-limits-with-common-tools) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `rule-R5-off`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `VF-7` | [verifier.md](docs/v2/verifier.md#inputs) | vectors | mutants `key-file-ascii-space-any`, `key-file-cr-alone-read`, `key-file-extra-read`, `key-file-pem-lines-free`, `key-file-unicode-space`, `key-pem-canonical-free`, `key-raw-canonical-free`, `limit-max-key-file-bytes-minus-one`, `limit-max-key-file-bytes-plus-one` |
| `VF-15` | [verifier.md](docs/v2/verifier.md#the-command-line) | vectors | mutants `contract-level-2-ids-free`, `dash-receipt-before-end-accepted`, `empty-value-free`, `end-empty-accepted`, `end-of-options-ignored`, `flag-repeat-last-wins`, `help-before-reading`, `help-exit-zero`, `hex-upper-case-read`, `json-read-past-end`, `limit-https-uri-max-plus-one`, `limit-max-contract-bytes-minus-one`, `limit-max-contract-bytes-plus-one`, `limit-max-fraction-digits-minus-one`, `limit-max-key-changes-minus-one`, `limit-max-key-changes-plus-one`, `limit-max-key-history-bytes-minus-one`, `limit-max-key-history-bytes-plus-one`, `limit-max-key-history-total-bytes-minus-one`, `limit-max-key-history-total-bytes-plus-one`, `limit-max-key-history-total-lines-minus-one`, `limit-max-key-history-total-lines-plus-one`, `limit-max-output-bytes-minus-one`, `limit-max-output-bytes-plus-one`, `limit-max-revocation-age-days-minus-one`, `limit-max-revocation-age-days-plus-one`, `limit-max-revocation-bytes-minus-one`, `limit-max-revocation-bytes-plus-one`, `limit-min-revocation-max-age-days-plus-one`, `limit-now-first-year-minus-one`, `limit-now-first-year-plus-one`, `limit-now-last-year-minus-one`, `limit-numeric-id-max-digits-plus-one`, `limit-path-segment-max-minus-one`, `limit-repository-max-plus-one`, `limit-uri-host-max-minus-one`, `limit-uri-host-max-plus-one`, `limit-uri-port-max-digits-minus-one`, `limit-uri-port-max-digits-plus-one`, `max-age-range-free`, `now-offset-read`, `now-plus-skew`, `now-years-free`, `other-receipt-another-tree-left-out`, `other-receipt-line-cap-free`, `plane-key-id-unchecked`, `repository-form-free`, `repository-id-length-free`, `second-end-dropped`, `switch-twice-free`, `witness-key-id-unchecked`, `witness-key-missing-refused` |
| `VF-1` | [verifier.md](docs/v2/verifier.md#output) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one`, `unescaped-display` |
| `VF-2` | [verifier.md](docs/v2/verifier.md#exit-codes) | vectors | mutants `exit-zero-on-refused`, `limit-allowed-liveness-gaps-minus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `VF-16` | [verifier.md](docs/v2/verifier.md#exit-codes) | vectors | mutants `bad-input-exits-2`, `help-exit-zero`, `limit-allowed-liveness-gaps-minus-one`, `limit-https-uri-max-plus-one`, `limit-max-key-file-bytes-plus-one`, `limit-max-revocation-age-days-plus-one`, `limit-max-trusted-root-bytes-plus-one`, `limit-now-first-year-minus-one`, `limit-numeric-id-max-digits-plus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-repository-max-plus-one`, `limit-root-year-first-minus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `limit-time-fraction-max-digits-plus-one`, `limit-uri-host-max-plus-one`, `limit-uri-port-max-digits-plus-one`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `VF-17` | [verifier.md](docs/v2/verifier.md#key-algorithms) | vectors | mutants `gate-key-algorithm-unread`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `p256-algorithm-identifier-unread`, `p256-bit-string-header-unread`, `p256-bit-string-length-unread`, `p256-bit-string-tag-unread`, `p256-coordinate-at-prime-read`, `p256-curve-identifier-unread`, `p256-key-read-as-ed25519`, `p256-point-form-unread`, `p256-point-off-curve-read`, `p256-unused-bits-unread`, `p256-x-at-prime-read`, `p256-y-at-prime-read`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `VF-18` | [verifier.md](docs/v2/verifier.md#key-algorithms) | vectors | mutants `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `p256-coordinate-at-prime-read`, `p256-point-form-unread`, `p256-point-off-curve-read`, `p256-x-at-prime-read`, `p256-y-at-prime-read`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `VF-19` | [verifier.md](docs/v2/verifier.md#key-algorithms) | vectors | mutants `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-p256-signature-max-bytes-minus-one`, `p256-byte-inside-sequence-ignored`, `p256-high-s-read`, `p256-integer-length-past-end-read`, `p256-integer-tag-unread`, `p256-key-read-as-ed25519`, `p256-long-form-length-read`, `p256-low-s-boundary-high`, `p256-low-s-boundary-low`, `p256-negative-integer-read`, `p256-padded-integer-read`, `p256-r-padding-unread`, `p256-r-sign-unread`, `p256-r-tag-unread`, `p256-r-zero-length-read`, `p256-s-padding-unread`, `p256-s-sign-unread`, `p256-s-tag-unread`, `p256-s-zero-length-read`, `p256-sequence-length-short-read`, `p256-sequence-tag-unread`, `p256-short-signature-read`, `p256-trailing-bytes-ignored`, `p256-zero-length-integer-read`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `VF-20` | [verifier.md](docs/v2/verifier.md#key-algorithms) | vectors | mutants `enrollment-key-id-algorithm-unread`, `gate-key-algorithm-unread`, `key-history-id-algorithm-unread`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `pinned-key-id-algorithm-unread`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-revocations-v1-revocations-revoked-items-key-id-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one` |
| `VF-3` | [verifier.md](docs/v2/verifier.md#the-certificates-claims) | not testable | every payload has one base64 form (RF-2), checked before the Sigstore library reads the bundle, so the payload the library verifies is always the one the rules read: no receipt tells a verifier that compares them from one that does not |
| `VF-8` | [verifier.md](docs/v2/verifier.md#the-certificates-claims) | vectors | mutants `identity-colon-refused`, `identity-equals-refused`, `identity-free`, `identity-host-any`, `identity-host-dots-free`, `identity-path-any`, `identity-path-empty`, `identity-plus-refused`, `identity-tilde-refused`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one` |
| `VF-4` | [verifier.md](docs/v2/verifier.md#the-certificates-claims) | not testable | the Sigstore library the reference uses refuses every bundle that is not about its envelope with the same code (SIGNATURE_INVALID) after the verifier's own check, so no receipt tells the reference without the check from the reference with it; the vectors settled-bundle-about-* hold every checker to it, and the check makes a checker on a library that compares only the payload hash give the same verdict (the differential sweep shows it) |
| `VF-10` | [verifier.md](docs/v2/verifier.md#the-leaf-certificate-profile) | vectors | mutants `der-length-leading-zero-read`, `ecdsa-integer-size-free`, `ecdsa-zero-read`, `extension-value-tag-free`, `fulcio-older-issuer-free`, `fulcio-raw-claims-read`, `fulcio-text-del-read`, `fulcio-text-free`, `fulcio-text-space-refused`, `fulcio-text-tilde-refused`, `leaf-aki-tag-free`, `leaf-any-key`, `leaf-any-purposes`, `leaf-boolean-false-read`, `leaf-critical-free`, `leaf-issuer-empty-read`, `leaf-issuer-oid-free`, `leaf-key-coordinates-free`, `leaf-key-id-empty-read`, `leaf-key-off-curve`, `leaf-key-usage-free`, `leaf-long-length-read`, `leaf-stage-5`, `leaf-trailing-read`, `leaf-unknown-extension-read`, `leaf-utc-century-60`, `leaf-validity-equal-refused`, `limit-ecdsa-integer-max-bytes-minus-one`, `limit-ecdsa-integer-max-bytes-plus-one`, `limit-leaf-issuer-max-names-minus-one`, `limit-leaf-issuer-max-names-plus-one`, `limit-leaf-key-id-max-bytes-minus-one`, `limit-leaf-key-id-max-bytes-plus-one`, `limit-leaf-name-max-characters-minus-one`, `limit-leaf-name-max-characters-plus-one`, `limit-leaf-serial-max-bytes-minus-one`, `limit-leaf-serial-max-bytes-plus-one` |
| `VF-13` | [verifier.md](docs/v2/verifier.md#the-leaf-certificate-profile) | vectors | mutants `window-exclusive`, `window-not-compared`, `window-sct-time-free` |
| `VF-11` | [verifier.md](docs/v2/verifier.md#the-leaf-certificate-profile) | vectors | mutants `sct-algorithm-free`, `sct-any-log`, `sct-first-of-many-read`, `sct-list-length-free`, `sct-signature-form-free` |
| `VF-12` | [verifier.md](docs/v2/verifier.md#the-leaf-certificate-profile) | vectors | mutants `gen-time-fraction-ten-read`, `limit-gen-time-fraction-max-digits-minus-one`, `limit-gen-time-fraction-max-digits-plus-one`, `timestamp-elements-repeat`, `timestamp-extensions-read`, `timestamp-fraction-zero-read`, `timestamp-imprint-free`, `timestamp-nonce-form-free`, `timestamp-null-any`, `timestamp-policy-free`, `timestamp-serial-free`, `timestamp-sha384-refused`, `timestamp-version-free`, `timestamp-year-before-1970` |
| `VF-5` | [verifier.md](docs/v2/verifier.md#the-sigstore-trusted-root) | vectors | mutants `limit-allowed-liveness-gaps-minus-one`, `limit-max-trusted-root-bytes-minus-one`, `limit-max-trusted-root-bytes-plus-one`, `limit-p256-coordinate-bytes-minus-one`, `limit-p256-coordinate-bytes-plus-one`, `limit-p256-public-key-bytes-minus-one`, `limit-p256-public-key-bytes-plus-one`, `limit-public-key-bytes-minus-one`, `limit-public-key-bytes-plus-one`, `limit-root-year-first-minus-one`, `limit-root-year-first-plus-one`, `limit-root-year-last-minus-one`, `limit-signature-bytes-minus-one`, `limit-signature-bytes-plus-one`, `limit-time-fraction-max-digits-minus-one`, `limit-time-fraction-max-digits-plus-one`, `root-end-before-start-allowed`, `root-fraction-12`, `root-strings-any`, `root-years-any`, `schema-acceptance-v1-summary-input-attestations-minitems-plus-one`, `schema-gate-key-v1-gate-key-key-key-id-maxlength-minus-one`, `schema-gate-key-v1-gate-key-key-public-key-maxlength-minus-one`, `schema-witness-v1-witness-witness-key-id-maxlength-minus-one`, `trust-root-free` |
| `VF-6` | [verifier.md](docs/v2/verifier.md#the-sigstore-trusted-root) | vectors | mutants `retired-root-entries-used`, `window-end-exclusive`, `window-integrated-only`, `window-not-before-only`, `window-start-unchecked` |
| `VF-9` | [verifier.md](docs/v2/verifier.md#the-pinned-trusted-root) | vectors | mutants `limit-root-year-first-plus-one`, `limit-root-year-last-minus-one`, `limit-time-fraction-max-digits-minus-one`, `pin-chain-subset`, `pin-end-free`, `pin-first-certificate`, `pin-no-end-inside`, `pin-stage-5`, `pin-timestamp-authorities-free`, `root-not-pinned-used`, `test-instance-always`, `window-widening-read` |
| `VF-14` | [verifier.md](docs/v2/verifier.md#every-value-that-can-change-the-verdict) | vectors | mutants `claim-issuer-folded`, `fulcio-older-issuer-free`, `fulcio-raw-claims-read`, `fulcio-text-del-read`, `fulcio-text-free`, `fulcio-text-space-refused`, `fulcio-text-tilde-refused`, `gen-time-fraction-ten-read`, `issuer-by-library`, `limit-ecdsa-integer-max-bytes-minus-one`, `limit-ecdsa-integer-max-bytes-plus-one`, `limit-gen-time-fraction-max-digits-minus-one`, `limit-gen-time-fraction-max-digits-plus-one`, `limit-leaf-issuer-max-names-minus-one`, `limit-leaf-key-id-max-bytes-minus-one`, `limit-leaf-name-max-characters-minus-one`, `repository-address-folded`, `run-prefix-folded`, `signer-digest-folded`, `timestamp-sha384-refused`, `trigger-folded` |
<!-- end of generated: identifier list -->

### Which vectors are normative

Every vector in [`vectors/v2/manifest.json`](vectors/v2/manifest.json) with
`"normative": true`: a passing receipt for early warning, level 1 and the `plane-witnessed`
and `public-good` routes; one receipt for every acceptance reason code; and one for each
settled ambiguity and ruling, each for a SHA-1 and a SHA-256 tree, with the inputs, verdict,
codes and exit code each gives, and the identifiers each proves (`requirements`). The
GitHub-route vectors (`incomplete-github-*`) are structure only and not normative: their
signed timestamp is a placeholder until a timestamp-capable verifier exists.

### Testing an implementation

    ztip conformance --implementation "my-verifier verify" --vectors vectors/v2 --jobs 4

The implementation is given each vector's receipt and the `ztip verify-receipt` flags the
manifest names, then `--json`; it prints one JSON object with `verdict` and `codes` and
exits 0, 1, 3 or 4 for `ACCEPTED`, `REFUSED`, `INCOMPLETE` and `PARTIAL` (CF-1 to CF-3). The
runner prints one line per vector and a summary and exits 0 only when every vector passed.
The reference verifier is the first implementation it was run against.

---

## Legacy: ZTIP 1.0-draft conformance

> **Legacy.** This part is the ZTIP 1.0-draft conformance draft as it stood before ZTIP
> 2.0. It governs 1.x envelopes and the `ztip verify` reader, which stays unchanged; it is
> not a statement of ZTIP 2.0.

### ZTIP Conformance Draft

*Zero Trust Intelligence Protocol — What It Means to Be Compliant*

---

### Status

**DRAFT — Conformance target for ZTIP `1.0-draft`.**

This document defines conformance requirements for implementations of the Zero Trust Agent
Protocol. It is derived from `SPEC.md` and `SCHEMA.md`. Where this document conflicts with
those, `SPEC.md` is authoritative on governance model and lifecycle, and `SCHEMA.md` is
authoritative on field definitions.

This is an early draft. Conformance test fixtures, certification procedures, and formal
conformance claim formats have not yet been defined.

Do not build production certification processes against this draft.

---

### Conformance Philosophy

ZTIP conformance is grounded in the following non-negotiable principles:

**Fail-closed is a protocol invariant, not a configuration option.**
A conforming implementation must reject invalid, unknown, expired, tampered, or unauthorized
transactions under all circumstances. There is no permissive fallback mode. Ambiguity resolves
to denial.

**Integrity is mandatory.**
Every ZTIP envelope must carry a valid `integrity` object. Implementations must compute and
verify hashes. An envelope without a verifiable hash is not a ZTIP envelope.

**Encryption is policy-conditional.**
ZTIP v1 does not require encryption. Envelopes are plain JSON by default and must be human-
auditable without decryption. Encryption may be layered on top for specific deployment
contexts, but it is not a core conformance requirement and must not be a prerequisite for
envelope processing.

**Transport is out of scope.**
ZTIP conformance is not concerned with how envelopes are delivered. A conforming
implementation must not assume any transport. Governance is enforced at the envelope level,
not at the network layer.

**ZTIP governs the action, not the pipe.**
A conforming actor, runtime, or control plane must refuse governed work unless a valid,
verified ZTIP authorization record exists for the specific action being requested. The fact
that a message arrived over a secure channel does not make it authorized. The authorization
record governs. The transport does not.

---

### Conformance Levels

ZTIP defines three conformance levels. Higher levels include the requirements of all lower
levels. A conforming implementation must declare which level it targets.

---

#### Level 1 — Envelope Validator

An Envelope Validator can parse, validate, and report on the structural correctness of ZTIP
envelopes. It does not need to evaluate policy, manage actor registrations, or process
transactions end-to-end.

**An Envelope Validator MUST:**

- Parse any ZTIP envelope presented to it.
- Validate that all required shared fields are present: `ztap_version`, `envelope_type`,
  `transaction_id`, `integrity`. An identifier made only of whitespace or zero-width
  characters names nothing and does not satisfy "present".
- Validate that `envelope_type` is one of the five defined ZTIP types.
- Reject envelopes with an unsupported or unrecognized `ztap_version` major version.
- Validate that actor `role` fields contain only defined ZTIP protocol role values.
- Reject envelopes where `role` contains tool names, model names, vendor names, or any value
  not in the ZTIP protocol role set.
- Validate that `integrity.canonicalization` and `integrity.hash_algorithm` are present.
- Validate that `integrity.hash_value` is present and non-empty.
- Verify the envelope hash: recompute the hash using the declared canonicalization and
  algorithm, and confirm it matches `integrity.hash_value`. An implementation that does not
  implement a declared canonicalization or algorithm must report the envelope as unverifiable
  under its declared rules — never verify it under a different default and report success.
- Validate that all reason codes appearing in envelopes are either core ZTIP codes or
  namespaced extension codes. Reject un-namespaced unknown codes.
- Validate that all evidence types appearing in envelopes are either core ZTIP types or
  namespaced extension types. Reject un-namespaced unknown types.
- Report structural validation failures with a structured reason code from the ZTIP core set.
- Reject a `verification_results` entry that is not a structured result, and reject an empty
  `verification_results` when `status` is `succeeded` (see Receipt Conformance).

**An Envelope Validator that reports a result over a bundle MUST additionally** apply the
Bundle Verification Conformance rules below. These are cross-envelope properties: an
implementation that only ever validates one envelope at a time does not incur them, and does
not claim them.

**An Envelope Validator MAY:**

- Accept or warn on `1.0-draft` envelopes at its discretion.
- Perform profile-specific validation of `requested_action.parameters` if it knows the profile.
- Validate the `requested_action.risk_level` field against expected values.

---

#### Level 2 — Control Plane

A Level 2 Control Plane can manage the full transaction lifecycle: receive submissions,
evaluate policy, authorize or reject transactions, issue authorization records, receive
receipts, and maintain an auditable record.

**A Level 2 Control Plane MUST satisfy all Level 1 requirements, plus:**

**Transaction ingestion:**
- Accept `transaction_request` envelopes from registered source actors.
- Assign a stable `transaction_id` and acknowledge receipt.
- Reject submissions from unregistered actors with `ACTOR_UNREGISTERED`.

**Actor and capability management:**
- Maintain a registry of registered actors with their roles and capability claims.
- Validate that the `source_actor` is registered and active.
- Validate that the `target_actor` is registered and active.
- Validate that all `requested_capabilities` are registered against the `target_actor`.
- Reject capability mismatches with `CAPABILITY_MISSING`.
- Maintain registry consistency as described in SPEC.md Section 9 (Requirement 9).
- Refuse to issue authorization decisions while any registry is in an inconsistent state.
  Emit `REGISTRY_INCONSISTENT` if this occurs.

**Policy evaluation:**
- Evaluate the transaction against organizational policy.
- Produce an `authorization_decision` envelope with one of the defined `authorization_status`
  values: `auto_authorized`, `human_approval_required`, `evidence_required`, `rejected`,
  `expired`.
- Include `policy_refs` referencing the policies evaluated.
- Include `reason_codes` on all outcomes, including authorizations.

**Human approval handling:**
- When `human_approval_required` is issued, track the approval request and its scope.
- When approval is received, issue a new `authorization_decision` with `authorization_status:
  "human_approved"` and a fully populated `human_approval_ref` including `approval_scope`.
- Never reuse or transfer an approval. An approval is transaction-specific, action-bound,
  target-bound, and single-use by default.
- Enforce `approval_scope.expires_at`. An expired approval must not be honored.
- Detect and reject approval replay with `APPROVAL_REPLAYED`.

**Integrity:**
- Verify the `integrity.hash_value` of every submitted envelope.
- Reject envelopes with integrity failures with `INTEGRITY_FAILED`.
- Include a valid `integrity` object on every envelope it produces.
- Record the `request_hash` in every `authorization_decision` envelope.

**Audit trail:**
- Retain every submitted envelope, every decision, every receipt, and every evidence record.
- Store records in an append-only, hash-linked audit log.
- Make the audit trail queryable by `transaction_id`, actor, time range, and outcome.

**Receipt handling:**
- Accept `execution_receipt` envelopes from target actors or validators.
- Verify that `receipt.request_hash` matches the original `transaction_request` hash.
- Reject receipts with mismatched hashes with `INTEGRITY_FAILED`.
- Record the receipt in the audit trail.

**Registry consistency:**
- Detect and report inconsistency in actor, capability, policy, or transaction registries.
- Fail closed when consistency cannot be verified.

---

#### Level 3 — Governed Executor / Runtime

A Level 3 Governed Executor is a target actor, runtime, or execution system that performs
work on behalf of governed transactions. It is the entity at the trust boundary where
governance is finally enforced by either accepting or refusing action.

**A Level 3 Governed Executor MUST satisfy all Level 1 requirements, plus:**

**Authorization verification before action:**
- Refuse to perform any governed action unless it holds a valid, verified ZTIP authorization
  record for that specific action. This is non-negotiable. An unverified message — regardless
  of how it arrived — is not sufficient basis for action.
- Verify the following before accepting a transaction:
  - The envelope carries a valid `authorization_decision` with `authorization_status` of
    `auto_authorized` or `human_approved`.
  - The `authorization_decision.request_hash` matches the `transaction_request`'s
    `integrity.hash_value`.
  - The `authorization_decision.expires_at` has not elapsed.
  - The `target_actor.actor_id` in the envelope matches its own registered identity.
  - The `requested_capabilities` are within its registered capability claims.
- Reject transactions that fail any of these checks with the appropriate reason code.
- Never execute based on an unverified message, an ambient instruction, or an informal
  approval that has not been recorded as a ZTIP authorization record.

**Receipt production:**
- Produce an `execution_receipt` for every terminal transaction state.
- Include `request_hash` matching the original transaction request.
- Include `authorization_decision_ref` referencing the decision that authorized execution.
- Include structured `verification_results` checked against the transaction's
  `verification_requirements`. A receipt with `status: "succeeded"` must record at least one
  result, each naming the check (`check_id`, `check_type`) and whether it passed.
- Include `atomicity_result` accurately recording whether execution was atomic, partial, or
  non-atomic, and whether rollback was performed.
- Include `reason_codes` on all non-succeeded receipts.

**Atomicity enforcement:**
- Default to `atomic_required` behavior unless the transaction explicitly declares otherwise.
- Fail closed with `PARTIAL_STATE_BLOCKED` if partial execution occurs under `atomic_required`
  and rollback is not possible.
- Include `partial_state_description` in the `atomicity_result` when `PARTIAL_STATE_BLOCKED`
  occurs.

---

### Required Invariants

The following invariants are mandatory for all conforming implementations at all levels.
Violation of any invariant makes an implementation non-conforming.

| Invariant | Required Action on Violation |
|---|---|
| Unsupported major `ztap_version` | Reject with `SCHEMA_INVALID` |
| Missing required field | Reject with `SCHEMA_INVALID` |
| Invalid `role` value (any non-ZTIP value) | Reject with `ROLE_INVALID` |
| Tool name, model name, or vendor name as `role` | Reject with `ROLE_INVALID` |
| Unregistered actor | Reject with `ACTOR_UNREGISTERED` |
| Missing registered capability | Reject with `CAPABILITY_MISSING` |
| Policy explicitly denied | Reject with `POLICY_DENIED` |
| `integrity.hash_value` mismatch | Reject with `INTEGRITY_FAILED` |
| `expires_at` elapsed | Reject with `EXPIRED` |
| Authorization replay detected | Reject with `APPROVAL_REPLAYED` |
| Non-atomic partial execution under `atomic_required` | Fail with `PARTIAL_STATE_BLOCKED` |
| Registry inconsistency detected at control plane | Refuse authorization with `REGISTRY_INCONSISTENT` |
| Free-text-only `verification_requirements` | Reject with `SCHEMA_INVALID` |
| Un-namespaced unknown reason code | Reject with `SCHEMA_INVALID` |
| Un-namespaced unknown evidence type | Reject with `SCHEMA_INVALID` |
| Un-namespaced unknown capability identifier | Reject with `CAPABILITY_MISSING` or `SCHEMA_INVALID` |
| Unknown action profile (unless policy explicitly allows) | Reject with `SCHEMA_INVALID` |
| Un-namespaced unknown profile identifier | Reject with `SCHEMA_INVALID` |
| Source-declared `risk_level` accepted without evaluation | Non-conformant authorization |
| Envelope hash verified with wrong version's rules | Reject with `INTEGRITY_FAILED` |

These invariants are not configurable. They are not defaults. They are protocol rules.

---

### Role and Capability Conformance

Roles are governance classifications defined by the ZTIP protocol. A conforming implementation
must enforce the following:

- Only the defined ZTIP protocol roles are valid `role` values: `operator`, `control_plane`,
  `source_actor`, `target_actor`, `planner`, `executor`, `validator`, `auditor`, `runtime`.
- Tool names, model names, vendor product names, SaaS platform names, and runtime identifiers
  are not valid roles and must be rejected with `ROLE_INVALID`.
- `implementation_ref` is optional metadata. It has no governance authority. A conforming
  control plane must not use `implementation_ref` as the basis for authorization decisions.
- Capability claims are separate from role assignments. Holding a role does not automatically
  grant capabilities. Each capability must be explicitly registered against the actor.
- A transaction requesting a capability not registered for the target actor must be rejected
  with `CAPABILITY_MISSING`.

#### Capability Namespacing Conformance

Capability identifiers follow an open governed registry model. A conforming implementation must:

- Accept ZTIP core capabilities by their reserved simple names (e.g., `file.read`, `git.push`,
  `test.run`). The full core capability set is defined in `SCHEMA.md`.
- Require extension capabilities to use a reverse-domain namespaced format
  (e.g., `org.example/deploy_service`). Extension capabilities without a namespace are
  schema-invalid.
- Reject un-namespaced unknown capability identifiers with `CAPABILITY_MISSING` or
  `SCHEMA_INVALID` as appropriate.
- Allow control planes to restrict which extension namespaces are accepted within their
  deployment.

#### Profile Conformance

Action profiles follow the same open governed registry model. A conforming control plane must:

- Recognize ZTIP core profiles (`ztip.core/fileops`, `ztip.core/gitops`, `ztip.core/testops`,
  `ztip.core/approval`, `ztip.core/evidence`, `ztip.core/generic`).
- Accept extension profiles only if they are namespaced (`org.example/deploy`).
- Reject un-namespaced unknown profile values with `SCHEMA_INVALID` unless control-plane
  policy explicitly permits unrecognized profiles.
- Always include `parameters` in the envelope hash regardless of whether the profile is
  known to the control plane.

---

### Integrity Conformance

A conforming implementation must:

- Include a valid `integrity` object on every envelope it produces.
- Use RFC 8785 JSON Canonicalization Scheme (JCS) as the default canonicalization method.
- Use SHA-256 as the default hash algorithm.
- Compute the hash by:
  1. Constructing the full envelope, then removing the `integrity.hash_value` field.
     (Removal, not an empty-string placeholder — the two are not hash-equivalent under
     RFC 8785.) All other `integrity` fields remain present and unchanged.
  2. Stripping all underscore-prefixed annotation keys, recursively, if any are present.
  3. Applying RFC 8785 JCS canonicalization.
  4. Computing SHA-256 over the canonical byte sequence.
  5. Encoding the result as a lowercase hex string.
  6. Setting `integrity.hash_value` to this value.
- Note: only `integrity.hash_value` (and underscore-prefixed annotation keys, which are
  not envelope fields) is excluded from the hash input. All other `integrity` fields —
  `canonicalization`, `hash_algorithm`, `signed` — are included. This ensures the
  declared algorithm and canonicalization method are themselves tamper-evident.
- Verify the hash on every received envelope before processing. Reject hash mismatches with
  `INTEGRITY_FAILED`.
- Never process, forward, or store an envelope with a failed hash without recording the failure.

A conforming control plane must additionally:
- Maintain a hash-linked audit log. Each stored record must reference the prior record's hash.
- Make the hash chain available for auditor verification.

#### Bundle Verification Conformance

A *bundle* is a set of ZTIP envelopes verified together — the envelopes of one transaction,
an audit-trail export, or an evidence package. An implementation that reports a verification
result over a bundle must:

- Split a document the same way in every tool it ships: an object declaring any ZTIP envelope
  field is one envelope even when it also carries an `envelopes` key; only an object declaring
  none of them is a wrapper. Two tools that disagree about what a document is will disagree
  about whether it verifies.
- Report how many envelopes it verified. A caller must never be able to read "nothing to
  verify" as "everything verified".
- Refuse to report success over an empty bundle.
- Report a `request_hash` that resolves to no transaction request present in the bundle as
  unverified linkage, not as an intact reference. An implementation MAY offer an explicit
  partial-bundle mode; in that mode it must state that chain linkage was not verified.
- Reject a bundle carrying more than one `transaction_request` for a single `transaction_id`.
  The request history is ambiguous, and the later request silently shadows the earlier one
  while every hash still verifies.
- Refuse to report content as a verified envelope when it lacks a defined `envelope_type`, a
  non-empty `transaction_id`, or — for a receipt — a defined `status`. A self-computed hash
  over arbitrary content is not envelope verification.
- Verify under the canonicalization and hash algorithm each envelope declares, and report an
  envelope declaring rules the implementation does not apply rather than verifying it under a
  different default.
- Resolve a `request_hash` against the `transaction_request` carrying the same
  `transaction_id`, at every site an envelope binds itself by hash — including an
  authorization decision's `human_approval_ref.approval_scope`, which binds a human approval
  to the work it approved — and report receipts for one `transaction_id` that disagree on the
  terminal state.
- Reject a document whose JSON objects declare the same member name twice: parsers disagree on
  what such a document says, while every hash still verifies.
- Report content carried in a bundle wrapper beside the envelopes and non-normative
  annotations. It is neither hashed nor verified. This is a disclosure duty: such content does
  not make the bundle invalid, and must not be reported as an integrity defect.
- Reject a verification result stored under an annotation key: annotation fields are excluded
  from the envelope hash, so such a result is not covered by the seal and does not count as
  recorded.
- Reject a `succeeded` receipt whose every recorded verification result reports failure: a
  success contradicted by its own record is not a verified success.
- Scope its reported claim to what it checked. Hash verification establishes intactness, not
  authenticity, not that any declared check was executed, and not the content of non-normative
  annotation fields, which are excluded from the hash by design.

#### Multi-Version Integrity Conformance

A conforming control plane that stores envelopes from multiple ZTIP versions must:

- Verify each stored envelope using the `canonicalization` and `hash_algorithm` declared
  in that envelope's own `integrity` object — not the control plane's current default. Where
  the declared rules are not implemented, report the envelope as unverifiable under them
  rather than substituting a default.
- Retain `ztap_version`, `integrity.canonicalization`, and `integrity.hash_algorithm`
  alongside every stored envelope so each can be independently re-verified at any time.
- Not silently reinterpret older-version envelopes under newer schema rules. Version-specific
  validation applies to each record according to its declared version.
- Reject envelopes with unsupported major versions for active authorization. Historical
  records from prior supported versions remain auditable but are not re-authorized.

---

### Authorization Conformance

A conforming control plane must recognize and correctly handle all six `authorization_status`
values:

| Status | Meaning |
|---|---|
| `auto_authorized` | Policy permits the transaction without human review. |
| `human_approval_required` | Policy requires human approval before proceeding. Transaction blocked. |
| `human_approved` | Human approval was required, granted, and recorded. Distinct from `auto_authorized`. |
| `evidence_required` | Additional evidence must be submitted before a decision can be made. |
| `rejected` | Policy denies the transaction. Terminal. |
| `expired` | The transaction's validity window elapsed. Terminal. |

A conforming implementation must:
- Never collapse `human_approved` into `auto_authorized`. The distinction is required so
  human involvement is machine-detectable in the audit trail.
- Issue a new `authorization_decision` envelope (with a new `decision_id`) when a
  `human_approval_required` decision transitions to `human_approved`. The original envelope
  is immutable and must be retained.
- Bind every human approval to its `approval_scope`: `transaction_id`, `request_hash`,
  `action_ids`, `target_actor_id`, `approved_capabilities`, `expires_at`, and `single_use`.
- Enforce `approval_scope.expires_at` on every approval.
- Treat approvals as single-use by default. Reject replay with `APPROVAL_REPLAYED`.

---

### Receipt Conformance

> **1.0-draft (legacy).** In ZTIP 2.0 the receipt of record is a signed completion
> statement issued by the gate or the build server that ran the checks, never by the
> target actor, and its result is only `PASSED` or `FAILED`. See `SPEC.md`, section
> "Signed Completion Receipts (ZTIP 2.0)", and `docs/v2/completion-v1.md`. This section
> is kept for reading legacy receipts.

Every terminal transaction state must produce an `execution_receipt`. A conforming
implementation must not allow a transaction to reach a terminal state without a receipt.

A conforming receipt must:
- Include `request_hash` matching the `integrity.hash_value` of the original
  `transaction_request` envelope.
- Include `authorization_decision_ref` referencing the `decision_id` of the authorizing
  decision.
- Include `status` with one of the defined values: `succeeded`, `failed`, `rejected`,
  `cancelled`, `expired`, `timed_out`.
- Include `reason_codes`. An empty array is valid only for `status: "succeeded"`.
- Include `actions_attempted` and `actions_completed`. Empty arrays are valid only when no
  execution was attempted.
- Include structured `verification_results` corresponding to each entry in the transaction's
  `verification_requirements`, identified by `check_id`. At least one result is required when
  `status` is `succeeded`; an empty result set is valid only for a non-succeeded receipt.
- Include `atomicity_result` with `mode_declared`, `outcome`, and `rollback_performed`.
  Include `partial_state_description` when `outcome` is `partial`.
- Include `evidence_refs` when evidence records were submitted and are relevant to the receipt.
- Include a valid `integrity` object.

---

### Evidence Conformance

A conforming implementation must:
- Recognize and correctly process all ZTIP core evidence types defined in Section 10 of
  `SCHEMA.md`.
- Accept extension evidence types only if they are namespaced (`org.example/type-name`).
- Reject un-namespaced unknown evidence types with `SCHEMA_INVALID`.
- Verify `evidence_hash` against the referenced evidence content when evaluating evidence.
- Include `evidence_refs` in `authorization_decision` envelopes when evidence records were
  accepted and influenced the authorization outcome.

---

### Reason Code Conformance

ZTIP uses an open governed registry for reason codes. A conforming implementation must:

- Recognize and correctly handle all ZTIP core reason codes.
- Accept extension reason codes only if they are namespaced (`org.example/CODE_NAME`).
- Reject un-namespaced unknown reason codes with `SCHEMA_INVALID`.
- Not use free-text in place of reason codes for machine-governed decisions.
- Include reason codes on all `authorization_decision` and `execution_receipt` envelopes.

---

### Trust Boundary Conformance

**ZTIP does not secure the pipe. ZTIP governs the action.**

A conforming actor, runtime, tool, or control plane must refuse governed work unless a
valid, verified ZTIP transaction exists and is verified at the point of action.

Specifically, a conforming Level 3 Governed Executor must:
- Refuse any instruction to perform governed work that does not arrive with a valid,
  unexpired ZTIP authorization record.
- Not treat transport-level authentication (API keys, TLS, session tokens) as a substitute
  for a ZTIP authorization record.
- Not infer authorization from conversational context, AI model confidence, or ambient
  trust in the source system.
- Not execute based on an unsigned, unverified, or informal instruction, even from a system
  it considers "trusted."

The corollary: an ungoverned message can exist in the world. It cannot be promoted to
governed, authorized work inside a ZTIP-compliant environment without passing through the
control plane's evaluation and receiving a valid authorization record.

---

### Non-Conforming Behaviors

The following behaviors make an implementation non-conforming. They are listed explicitly
because they are common failure modes in multi-agent governance systems.

**Envelope and schema violations:**
- Accepting an envelope with a missing required field rather than rejecting with `SCHEMA_INVALID`.
- Attempting to infer or repair a malformed field rather than rejecting it.
- Accepting an unrecognized `envelope_type` rather than rejecting with `SCHEMA_INVALID`.

**Role violations:**
- Using a tool name (e.g., `codex`, `cursor`), model name (e.g., `claude`, `gpt-4`), vendor
  name, or platform name as an actor `role` value.
- Accepting such values from submitted envelopes rather than rejecting with `ROLE_INVALID`.
- Using `implementation_ref` as the basis for authorization decisions.

**Integrity violations:**
- Skipping hash verification on received envelopes.
- Accepting an envelope with a hash mismatch rather than rejecting with `INTEGRITY_FAILED`.
- Mutating a submitted `transaction_request` envelope after it has been assigned a
  `transaction_id`. Submitted envelopes are immutable.

**Authorization violations:**
- Treating `human_approved` and `auto_authorized` as equivalent statuses.
- Reusing a prior authorization record for a different transaction.
- Honoring an approval after its `approval_scope.expires_at` has elapsed.
- Using a `single_use: true` approval for a second transaction.
- Failing to record `approval_scope` on human-approved transactions.

**Execution boundary violations:**
- A target actor executing based on an unverified message, ambient instruction, or informal
  approval that does not carry a valid ZTIP authorization record.
- A control plane issuing authorization while its registries are in an inconsistent state.
- A runtime or adapter escalating its own execution authority without a governance artifact.

**Audit trail violations:**
- Allowing a transaction to reach a terminal state without producing a receipt.
- Producing a receipt that does not reference `request_hash`.
- Omitting `reason_codes` from a non-succeeded receipt.
- Storing audit records in a non-append-only, non-hash-linked log.

---

### Minimal Test Matrix

The following table defines a minimum set of positive and negative conformance tests. Each
test should be implementable as a deterministic, automated check. A conforming implementation
must pass all applicable tests for its declared conformance level.

Rows marked **L1-B** apply only to an implementation that reports a verification result over a
*bundle* — a set of envelopes verified together (see Bundle Verification Conformance). They are
cross-envelope properties, so they are not expressible in the single-envelope JSON Schema; an
Envelope Validator that only ever validates one envelope at a time is not held to them.

| # | Test | Type | Level | Expected Result |
|---|---|---|---|---|
| T01 | Submit a structurally valid envelope | Positive | L1 | Accepted, hash verified |
| T02 | Submit envelope with missing `ztap_version` | Negative | L1 | Rejected: `SCHEMA_INVALID` |
| T03 | Submit envelope with missing `integrity.hash_value` | Negative | L1 | Rejected: `SCHEMA_INVALID` |
| T04 | Submit envelope with corrupted `integrity.hash_value` | Negative | L1 | Rejected: `INTEGRITY_FAILED` |
| T05 | Submit envelope with `role: "codex"` | Negative | L1 | Rejected: `ROLE_INVALID` |
| T06 | Submit envelope with `role: "claude"` | Negative | L1 | Rejected: `ROLE_INVALID` |
| T07 | Submit envelope with `role: "executor"` | Positive | L1 | Role accepted |
| T08 | Submit envelope with unsupported major version | Negative | L1 | Rejected: `SCHEMA_INVALID` |
| T09 | Submit envelope with un-namespaced unknown reason code | Negative | L1 | Rejected: `SCHEMA_INVALID` |
| T10 | Submit envelope with un-namespaced unknown evidence type | Negative | L1 | Rejected: `SCHEMA_INVALID` |
| T11 | Submit envelope with namespaced extension reason code | Positive | L1 | Accepted |
| T12 | Submit transaction from registered actor | Positive | L2 | `submitted` state, decision issued |
| T13 | Submit transaction from unregistered actor | Negative | L2 | Rejected: `ACTOR_UNREGISTERED` |
| T14 | Request capability not registered to target actor | Negative | L2 | Rejected: `CAPABILITY_MISSING` |
| T15 | Submit transaction matching `auto_authorized` policy | Positive | L2 | `authorization_status: "auto_authorized"` |
| T16 | Submit transaction matching `rejected` policy | Negative | L2 | `authorization_status: "rejected"`, `POLICY_DENIED` |
| T17 | Submit transaction requiring evidence | Positive | L2 | `authorization_status: "evidence_required"` |
| T18 | Submit transaction requiring human approval | Positive | L2 | `authorization_status: "human_approval_required"` |
| T19 | Issue human approval and verify `human_approved` status | Positive | L2 | New decision with `authorization_status: "human_approved"` |
| T20 | Replay a consumed single-use approval | Negative | L2 | Rejected: `APPROVAL_REPLAYED` |
| T21 | Submit receipt with mismatched `request_hash` | Negative | L2 | Rejected: `INTEGRITY_FAILED` |
| T22 | Submit receipt linked to correct `request_hash` | Positive | L2 | Receipt accepted and recorded |
| T23 | Transaction expires before acceptance | Positive | L2 | Receipt with `status: "expired"` |
| T24 | Executor verifies hash before accepting transaction | Positive | L3 | Transaction accepted |
| T25 | Executor receives transaction with hash mismatch | Negative | L3 | Rejected: `INTEGRITY_FAILED` |
| T26 | Executor receives transaction with elapsed `expires_at` | Negative | L3 | Rejected: `EXPIRED` |
| T27 | Executor receives instruction without authorization record | Negative | L3 | Refused — no action taken |
| T28 | Partial execution under `atomic_required` without rollback | Negative | L3 | `PARTIAL_STATE_BLOCKED` in receipt |
| T29 | Successful execution produces receipt with `request_hash` | Positive | L3 | Receipt references original hash |
| T30 | Control plane refuses authorization when registry inconsistent | Negative | L2 | `REGISTRY_INCONSISTENT` |
| T31 | Extension capability with valid namespace accepted | Positive | L1 | Accepted |
| T32 | Un-namespaced unknown capability rejected | Negative | L1 | Rejected: `SCHEMA_INVALID` |
| T33 | Extension profile with valid namespace accepted | Positive | L2 | Evaluated per policy |
| T34 | Unknown un-namespaced profile rejected | Negative | L2 | Rejected: `SCHEMA_INVALID` |
| T35 | Control plane elevates declared risk level, records `evaluated_risk_level` | Positive | L2 | Decision includes `RISK_LEVEL_ESCALATED` and `evaluated_risk_level` |
| T36 | Hash verification uses envelope's declared algorithm, not current default | Positive | L2 | Historical record verified with its own declared method |
| T36b | Envelope declares a canonicalization or algorithm the implementation does not implement | Negative | L1 | Reported unverifiable under its declared rules — never verified under a substitute default |
| T37 | Verify an empty bundle (no envelopes) | Negative | L1-B | Refused — not reported as verified |
| T38 | Verify a bundle whose `request_hash` names an absent transaction request | Negative | L1-B | Reported as unverified linkage, not intact |
| T39 | Verify a bundle with two `transaction_request` envelopes sharing one `transaction_id` | Negative | L1-B | Rejected — ambiguous request history |
| T40 | Receipt with `status: "succeeded"` and an empty `verification_results` (`[]` or `{}`) | Negative | L1 | Rejected: `SCHEMA_INVALID` |
| T41 | Receipt with `status: "failed"` and an empty `verification_results` (`[]`) | Positive | L1 | Accepted — verification may never have been reached |
| T42 | Self-sealed content with an undefined `envelope_type` or receipt `status` | Negative | L1 | Rejected: `SCHEMA_INVALID` — a valid self-hash is not verification |
| T43 | Receipt with `verification_results` omitted entirely, any status | Negative | L1 | Rejected: `SCHEMA_INVALID` — the field is required; an empty collection is how "none" is expressed |
| T44 | A `verification_results` entry that is free text rather than a structured result | Negative | L1 | Rejected: `SCHEMA_INVALID` |
| T45 | Receipt with `status: "succeeded"` whose every recorded result reports `passed: false` | Negative | L1-B | Refused — a success contradicted by its own record |
| T46 | `succeeded` receipt whose only result is keyed by an underscore-prefixed name | Negative | L1 | Rejected — the result is outside the envelope hash, so it is not a recorded result |
| T47 | Approval scope whose `request_hash`/`transaction_id` name a transaction not present in the bundle | Negative | L1-B | Reported as unverified linkage — an approval must bind to the work it approved |
| T48 | An envelope that also carries an `envelopes` key | Negative | L1 | Validated as one envelope, never as a wrapper around its payload |

---

### Open Questions

The following conformance questions are unresolved and require operator input before a
finalized conformance specification can be published:

1. **Conformance claim format.** How does an implementation declare its conformance level?
   Is there a machine-readable conformance manifest, a self-attestation document, or a test
   report format? This is needed before third-party conformance testing is possible.

2. **Level boundary between L1 and L2.** Can a tool be conformant at L1 without any control
   plane behavior? The current definition suggests yes — a standalone envelope validator with
   no policy engine is a valid L1 implementation. This should be confirmed.

3. ~~**`requested_action.profile` registry conformance.**~~ Resolved. Unknown un-namespaced
   profiles fail closed with `SCHEMA_INVALID` unless policy explicitly allows. Extension
   profiles must be namespaced. See Profile Conformance section and test T33–T34.

5. ~~**Multi-version audit trail conformance.**~~ Resolved. Each envelope is verified against
   its own declared `ztap_version` rules. See Multi-Version Integrity Conformance section
   and test T36.

**Still open:**

1. **Conformance claim format.** How does an implementation declare its conformance level?
   Machine-readable manifest, self-attestation, or test report format?

2. **Partial Level 2 conformance.** Is there a use case for an "audit-only control plane"
   that stores and verifies but does not manage registrations or issue authorizations?

4. **Break-glass conformance.** Minimum evidence fields for break-glass authorization at a
   Level 2 control plane are described in SPEC.md but not yet formalized as schema-level
   required fields. Pending further specification.

6. **Profile versioning.** When a profile's parameter schema changes, what is the profile
   version expression format? (`ztip.core/gitops@2`? `ztip.core/gitops/v2`?)

---

### Next Steps

**Delivered since this conformance draft was written:** the resolved decisions are applied
in `examples/` (including `authorization_status: "human_approved"` in example 02 and the
`requested_action` / `verification_requirements` structures throughout); the
machine-readable JSON Schemas ship under `schemas/` (implementation targets, not
specification authorities); `WHITEPAPER.md` and the repo governance files
(`CONTRIBUTING.md`, `LICENSE`, `CHANGELOG.md`) exist; and the repository is public.

**Remaining:**

1. **Conformance test fixtures** — a set of valid and intentionally invalid ZTIP envelopes
   for use in automated conformance testing. These support the test matrix above.

2. **Resolve the open questions above** — including the profile/version expression format —
   and freeze the conformance targets for a `1.0` release.

---

> ZTIP Conformance Draft — `1.0-draft`.
> Derived from `SPEC.md` and `SCHEMA.md`.
> **Freedom for engineers. Governance for the organization.**
