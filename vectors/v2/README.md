# ZTIP 2.0 test vectors

TEST ONLY. Every receipt here is signed with published test keys (RFC 8032 section 7.1
TEST 1 as the gate key, TEST 2 as the plane's acceptance key, TEST 3 as the plane's
level-2 witness key, TEST 1024 as a stranger's key; the stand-in signing instance's
keys are derived from labels published in `scripts/v2_mock_sigstore.py`). Never
enroll or trust any of them.

Written by `scripts/build-v2-vectors.py`; `--check` fails if any file differs.
`manifest.json` gives each vector's receipt, the exact `ztip verify-receipt` flags
(paths relative to this folder) and the verdict, reason codes and exit code it must
give; `tests/test_v2_vectors.py` runs every one through the command. Each vector
exists for a SHA-1 (40 hex) and a SHA-256 (64 hex) repository.

Certificate-route vectors come from an in-process stand-in for a Sigstore instance
(`scripts/v2_mock_sigstore.py`), never from a public service: the public-good vectors
verify only against `trust/public-good-trusted-root.json` here, and need the optional
Sigstore library (`ztip[sigstore]`).

The GitHub-route vectors (`incomplete-github-*`) are structure only and non-normative
(`"normative": false` in the manifest). They carry a test-only placeholder where a
signed RFC 3161 timestamp would be, so a verifier that checks timestamps refuses them,
and this verifier, which does not check that route, gives INCOMPLETE. They show the
bundle's shape and the claims the rules read, nothing more: the in-process stand-in
has no timestamp authority, and no timestamp-capable verifier was available offline
to prove one it issued. Regenerate them with a real signed timestamp under the
stand-in's own root when the timestamp-capable helper exists.

Every list of codes is sorted: that is the order the verifier prints them in.

Each manifest entry also names its `route` (`gate-key`, `plane-witnessed`,
`public-good`, `github`) and the identifiers of `docs/v2` it proves
(`requirements`; see `docs/v2/conformance.md`). `ztip conformance` runs every
normative vector through an implementation under test and compares the verdict, the
sorted codes and the exit code; a flag whose value is `true` is a switch, and a
flag a vector leaves out is not given.

## Passing receipts

| Vector | Level and route | Verdict |
|---|---|---|
| `pass-early-warning-sha1` | early warning, gate key in the developer's account | ACCEPTED |
| `pass-early-warning-sha256` | early warning, gate key in the developer's account | ACCEPTED |
| `pass-level-1-sha1` | level 1, separate-account gate key | ACCEPTED |
| `pass-level-1-sha256` | level 1, separate-account gate key | ACCEPTED |
| `pass-plane-witnessed-sha1` | level 2, plane-witnessed route | ACCEPTED |
| `pass-plane-witnessed-sha256` | level 2, plane-witnessed route | ACCEPTED |
| `pass-public-good-sha1` | level 2, public-good route (needs the optional Sigstore library) | ACCEPTED |
| `pass-public-good-sha256` | level 2, public-good route (needs the optional Sigstore library) | ACCEPTED |
| `incomplete-github-sha1` | level 2, GitHub's own instance: INCOMPLETE, needs the timestamp-capable helper; structure only, non-normative (its signed timestamp is a placeholder) | INCOMPLETE |
| `incomplete-github-sha256` | level 2, GitHub's own instance: INCOMPLETE, needs the timestamp-capable helper; structure only, non-normative (its signed timestamp is a placeholder) | INCOMPLETE |
| `settled-base64-url-safe-sha1` | DSSE base64: every envelope in padded URL-safe base64, which DSSE v1.0.2 says a verifier MUST accept | ACCEPTED |
| `settled-base64-url-safe-sha256` | DSSE base64: every envelope in padded URL-safe base64, which DSSE v1.0.2 says a verifier MUST accept | ACCEPTED |
| `settled-base64-unpadded-sha1` | DSSE base64: every envelope in the standard alphabet without padding, which RFC 4648 does not allow DSSE to omit | REFUSED |
| `settled-base64-unpadded-sha256` | DSSE base64: every envelope in the standard alphabet without padding, which RFC 4648 does not allow DSSE to omit | REFUSED |
| `settled-other-receipt-unsigned-sha1` | bad input against REFUSED: another receipt whose acceptance is not signed by the plane refuses, it is not bad input | REFUSED |
| `settled-other-receipt-unsigned-sha256` | bad input against REFUSED: another receipt whose acceptance is not signed by the plane refuses, it is not bad input | REFUSED |
| `settled-failed-codes-sorted-sha1` | a FAILED acceptance's codes are copied into the verdict, sorted | REFUSED |
| `settled-failed-codes-sorted-sha256` | a FAILED acceptance's codes are copied into the verdict, sorted | REFUSED |
| `settled-certificate-two-uris-sha1` | public-good: the certificate's alternative name holds two URIs, not exactly one | REFUSED |
| `settled-certificate-two-uris-sha256` | public-good: the certificate's alternative name holds two URIs, not exactly one | REFUSED |
| `settled-revocations-future-sha1` | the revocation list is dated a second past the verifier's clock plus the five-minute skew | REFUSED |
| `settled-revocations-future-sha256` | the revocation list is dated a second past the verifier's clock plus the five-minute skew | REFUSED |
| `settled-revocations-stale-sha1` | the revocation list is more than 7 days old at the verifier's clock | PARTIAL |
| `settled-revocations-stale-sha256` | the revocation list is more than 7 days old at the verifier's clock | PARTIAL |
| `settled-binding-type-list-sha1` | the completion's binding type is a list, not a string: a coded refusal, never an internal error | REFUSED |
| `settled-binding-type-list-sha256` | the completion's binding type is a list, not a string: a coded refusal, never an internal error | REFUSED |
| `settled-binding-type-object-sha1` | the completion's binding type is an object, not a string: a coded refusal, never an internal error | REFUSED |
| `settled-binding-type-object-sha256` | the completion's binding type is an object, not a string: a coded refusal, never an internal error | REFUSED |
| `settled-other-receipt-future-sha1` | another receipt's FAILED acceptance is dated a second past the verifier's clock plus the five-minute skew: refused, and it cannot decide the tree | REFUSED |
| `settled-other-receipt-future-sha256` | another receipt's FAILED acceptance is dated a second past the verifier's clock plus the five-minute skew: refused, and it cannot decide the tree | REFUSED |
| `settled-no-tree-sha1` | no tree is given: the subject is not compared, nothing refused, so the verdict is not accepted: not checked | INCOMPLETE |
| `settled-no-tree-sha256` | no tree is given: the subject is not compared, nothing refused, so the verdict is not accepted: not checked | INCOMPLETE |
| `settled-partial-asked-sha1` | no tree is given and an offline partial verdict is asked for: partial, never accepted | PARTIAL |
| `settled-partial-asked-sha256` | no tree is given and an offline partial verdict is asked for: partial, never accepted | PARTIAL |
| `settled-no-revocations-sha1` | no revocation list is given and nothing else is missing: partial without being asked for | PARTIAL |
| `settled-no-revocations-sha256` | no revocation list is given and nothing else is missing: partial without being asked for | PARTIAL |
| `settled-public-good-no-root-sha1` | public-good without the Sigstore trusted root: the certificate is not verified, so not accepted: not checked | INCOMPLETE |
| `settled-public-good-no-root-sha256` | public-good without the Sigstore trusted root: the certificate is not verified, so not accepted: not checked | INCOMPLETE |
| `settled-public-good-no-root-partial-sha1` | public-good without the trusted root, with a partial verdict asked for: still not checked, never partial | INCOMPLETE |
| `settled-public-good-no-root-partial-sha256` | public-good without the trusted root, with a partial verdict asked for: still not checked, never partial | INCOMPLETE |
| `settled-member-duplicate-sha1` | a line whose object gives one member name twice, with the same value: not one strict JSON object, refused | REFUSED |
| `settled-member-duplicate-sha256` | a line whose object gives one member name twice, with the same value: not one strict JSON object, refused | REFUSED |
| `settled-member-case-folded-sha1` | a line whose object gives two member names that are equal after case folding: refused | REFUSED |
| `settled-member-case-folded-sha256` | a line whose object gives two member names that are equal after case folding: refused | REFUSED |
| `settled-member-case-folded-kelvin-sha1` | a line whose object gives the member names k and the Kelvin sign (written as a JSON escape), equal after case folding and not carrier names: refused | REFUSED |
| `settled-member-case-folded-kelvin-sha256` | a line whose object gives the member names k and the Kelvin sign (written as a JSON escape), equal after case folding and not carrier names: refused | REFUSED |
| `settled-depth-at-limit-sha1` | the acceptance's payload nested exactly 64 arrays and objects deep, the limit: read | ACCEPTED |
| `settled-depth-at-limit-sha256` | the acceptance's payload nested exactly 64 arrays and objects deep, the limit: read | ACCEPTED |
| `settled-depth-one-past-sha1` | the acceptance's payload nested 65 arrays and objects deep, one past the limit: not one strict JSON statement, refused | REFUSED |
| `settled-depth-one-past-sha256` | the acceptance's payload nested 65 arrays and objects deep, one past the limit: not one strict JSON statement, refused | REFUSED |
| `settled-second-signature-sha1` | the acceptance line carries two signatures and only the second is the plane's: every signature entry is tried | ACCEPTED |
| `settled-second-signature-sha256` | the acceptance line carries two signatures and only the second is the plane's: every signature entry is tried | ACCEPTED |
| `settled-hostile-display-sha1` | the completion claims a level holding an escape sequence, a carriage return and line feeds followed by a verdict word: refused, and the text report shows it as visible escapes with the real verdict alone on the last line | REFUSED |
| `settled-hostile-display-sha256` | the completion claims a level holding an escape sequence, a carriage return and line feeds followed by a verdict word: refused, and the text report shows it as visible escapes with the real verdict alone on the last line | REFUSED |
| `settled-current-contract-listed-first-sha1` | two contract versions are given and the current one is listed first: which is current comes from the plane's signed acceptance, never from the order | ACCEPTED |
| `settled-current-contract-listed-first-sha256` | two contract versions are given and the current one is listed first: which is current comes from the plane's signed acceptance, never from the order | ACCEPTED |
| `settled-first-signature-sha1` | the acceptance line carries two signatures and only the first is the plane's: a valid first signature is enough | ACCEPTED |
| `settled-first-signature-sha256` | the acceptance line carries two signatures and only the first is the plane's: a valid first signature is enough | ACCEPTED |
| `settled-certificate-payload-other-sha1` | public-good: the bundle's payload is URL-safe base64 that a lenient decoder reads as other bytes, and the certificate signs those: the payload the Sigstore library verified is not the one the rules read | REFUSED |
| `settled-certificate-payload-other-sha256` | public-good: the bundle's payload is URL-safe base64 that a lenient decoder reads as other bytes, and the certificate signs those: the payload the Sigstore library verified is not the one the rules read | REFUSED |
| `settled-line-escape-kept-sha1` | the completion line writes a character of its keyid as a JSON escape: every line digest is over the exact bytes, never over the line written again | ACCEPTED |
| `settled-line-escape-kept-sha256` | the completion line writes a character of its keyid as a JSON escape: every line digest is over the exact bytes, never over the line written again | ACCEPTED |
| `settled-partial-full-pass-sha1` | every input is given and an offline partial verdict is asked for: nothing is unchecked, so still accepted, never partial | ACCEPTED |
| `settled-partial-full-pass-sha256` | every input is given and an offline partial verdict is asked for: nothing is unchecked, so still accepted, never partial | ACCEPTED |
| `settled-level-1-no-repository-id-sha1` | level 1 without the repository's numeric id: optional below level 2, the contract's id is not compared, accepted | ACCEPTED |
| `settled-level-1-no-repository-id-sha256` | level 1 without the repository's numeric id: optional below level 2, the contract's id is not compared, accepted | ACCEPTED |
| `settled-level-1-wrong-repository-id-sha1` | level 1 with a numeric repository id other than the contract's: when the id is given it is compared at every level, refused | REFUSED |
| `settled-level-1-wrong-repository-id-sha256` | level 1 with a numeric repository id other than the contract's: when the id is given it is compared at every level, refused | REFUSED |
| `settled-level-2-no-repository-id-sha1` | level 2 without the repository's numeric id: required at level 2, refused | REFUSED |
| `settled-level-2-no-repository-id-sha256` | level 2 without the repository's numeric id: required at level 2, refused | REFUSED |
| `settled-number-not-finite-sha1` | the acceptance's payload holding the number 1e400, which common parsers read as infinity: not one strict JSON statement, refused | REFUSED |
| `settled-number-not-finite-sha256` | the acceptance's payload holding the number 1e400, which common parsers read as infinity: not one strict JSON statement, refused | REFUSED |
| `settled-member-case-folded-in-payload-sha1` | the acceptance's payload gives two member names equal after case folding, note and Note: not one strict JSON statement, refused | REFUSED |
| `settled-member-case-folded-in-payload-sha256` | the acceptance's payload gives two member names equal after case folding, note and Note: not one strict JSON statement, refused | REFUSED |
| `settled-lookalike-envelope-members-sha1` | one more line, a FAILED acceptance in an envelope whose members are spelled PayloadType, Payload and Signatures: refused, nothing in it read | REFUSED |
| `settled-lookalike-envelope-members-sha256` | one more line, a FAILED acceptance in an envelope whose members are spelled PayloadType, Payload and Signatures: refused, nothing in it read | REFUSED |
| `settled-lookalike-bundle-member-sha1` | one more line, a FAILED acceptance in a bundle whose envelope member is spelled DsseEnvelope: refused, nothing in it read | REFUSED |
| `settled-lookalike-bundle-member-sha256` | one more line, a FAILED acceptance in a bundle whose envelope member is spelled DsseEnvelope: refused, nothing in it read | REFUSED |
| `settled-lookalike-hidden-bundle-sha1` | one more line, an envelope holding a FAILED acceptance that also holds it again under dsse_envelope: refused, nothing in it read | REFUSED |
| `settled-lookalike-hidden-bundle-sha256` | one more line, an envelope holding a FAILED acceptance that also holds it again under dsse_envelope: refused, nothing in it read | REFUSED |
| `settled-lookalike-hidden-predicate-type-sha1` | one more line, an envelope of a predicate type ZTIP does not know whose members also make a FAILED acceptance under predicate_type: refused, nothing in it read | REFUSED |
| `settled-lookalike-hidden-predicate-type-sha256` | one more line, an envelope of a predicate type ZTIP does not know whose members also make a FAILED acceptance under predicate_type: refused, nothing in it read | REFUSED |
| `settled-lookalike-statement-in-bundle-sha1` | one more line, an exact v0.3 bundle whose envelope's statement is a FAILED completion spelling its predicate type predicate_type: refused, nothing in it read | REFUSED |
| `settled-lookalike-statement-in-bundle-sha256` | one more line, an exact v0.3 bundle whose envelope's statement is a FAILED completion spelling its predicate type predicate_type: refused, nothing in it read | REFUSED |
| `settled-lookalike-statement-in-bundle-upper-case-sha1` | one more line, an exact v0.3 bundle whose envelope's statement is a FAILED completion spelling its predicate type PREDICATETYPE: refused, nothing in it read | REFUSED |
| `settled-lookalike-statement-in-bundle-upper-case-sha256` | one more line, an exact v0.3 bundle whose envelope's statement is a FAILED completion spelling its predicate type PREDICATETYPE: refused, nothing in it read | REFUSED |
| `settled-lookalike-statement-other-payload-type-sha1` | one more line, an envelope of payload type application/json whose statement is a FAILED completion spelling its predicate type PredicateType: refused, nothing in it read | REFUSED |
| `settled-lookalike-statement-other-payload-type-sha256` | one more line, an envelope of payload type application/json whose statement is a FAILED completion spelling its predicate type PredicateType: refused, nothing in it read | REFUSED |
| `settled-lookalike-statement-in-envelope-sha1` | one more line, the exact in-toto envelope whose statement is a FAILED completion spelling its predicate type predicate_type: refused, nothing in it read | REFUSED |
| `settled-lookalike-statement-in-envelope-sha256` | one more line, the exact in-toto envelope whose statement is a FAILED completion spelling its predicate type predicate_type: refused, nothing in it read | REFUSED |
| `settled-lookalike-long-s-bundle-member-sha1` | one more line, a FAILED acceptance in a bundle whose envelope member is spelled with two long s letters (written as JSON escapes), which Unicode case folding makes dsseEnvelope: refused, nothing in it read | REFUSED |
| `settled-lookalike-long-s-bundle-member-sha256` | one more line, a FAILED acceptance in a bundle whose envelope member is spelled with two long s letters (written as JSON escapes), which Unicode case folding makes dsseEnvelope: refused, nothing in it read | REFUSED |
| `settled-lookalike-long-s-signatures-sha1` | one more line, a FAILED acceptance in an envelope whose signatures member alone is spelled with a long s: refused, nothing in it read | REFUSED |
| `settled-lookalike-long-s-signatures-sha256` | one more line, a FAILED acceptance in an envelope whose signatures member alone is spelled with a long s: refused, nothing in it read | REFUSED |
| `settled-lookalike-upper-snake-members-sha1` | one more line, a FAILED acceptance in an envelope whose members are spelled PAYLOAD_TYPE, PAYLOAD and SIGNATURES: refused, nothing in it read | REFUSED |
| `settled-lookalike-upper-snake-members-sha256` | one more line, a FAILED acceptance in an envelope whose members are spelled PAYLOAD_TYPE, PAYLOAD and SIGNATURES: refused, nothing in it read | REFUSED |
| `settled-lookalike-double-underscore-sha1` | one more line, a FAILED acceptance in an envelope whose payload type member is spelled payload__type: refused, nothing in it read | REFUSED |
| `settled-lookalike-double-underscore-sha256` | one more line, a FAILED acceptance in an envelope whose payload type member is spelled payload__type: refused, nothing in it read | REFUSED |
| `settled-lookalike-full-width-member-sha1` | one more line, a FAILED acceptance in an envelope whose payload type member is spelled in full-width letters (written as JSON escapes), which compatibility normalisation makes payloadType: refused, nothing in it read | REFUSED |
| `settled-lookalike-full-width-member-sha256` | one more line, a FAILED acceptance in an envelope whose payload type member is spelled in full-width letters (written as JSON escapes), which compatibility normalisation makes payloadType: refused, nothing in it read | REFUSED |
| `settled-lookalike-full-width-bundle-member-sha1` | one more line, a FAILED acceptance in a bundle whose envelope member is spelled in full-width letters (written as JSON escapes): only compatibility normalisation makes it dsseEnvelope; refused, nothing in it read | REFUSED |
| `settled-lookalike-full-width-bundle-member-sha256` | one more line, a FAILED acceptance in a bundle whose envelope member is spelled in full-width letters (written as JSON escapes): only compatibility normalisation makes it dsseEnvelope; refused, nothing in it read | REFUSED |
| `settled-lookalike-bare-statement-sha1` | one more line, a bare FAILED acceptance spelling its predicate type PredicateType: refused, nothing in it read | REFUSED |
| `settled-lookalike-bare-statement-sha256` | one more line, a bare FAILED acceptance spelling its predicate type PredicateType: refused, nothing in it read | REFUSED |
| `settled-lookalike-kelvin-sign-sha1` | one more line, an unknown statement in the exact envelope with a member spelled with the Kelvin sign (written as a JSON escape): a member name outside printable ASCII, refused | REFUSED |
| `settled-lookalike-kelvin-sign-sha256` | one more line, an unknown statement in the exact envelope with a member spelled with the Kelvin sign (written as a JSON escape): a member name outside printable ASCII, refused | REFUSED |
| `settled-two-completions-sha1` | the completion line written twice: two completions, so the receipt has no single reading, and no rule but R0 and R1 is run | REFUSED |
| `settled-two-completions-sha256` | the completion line written twice: two completions, so the receipt has no single reading, and no rule but R0 and R1 is run | REFUSED |
| `settled-two-enrollments-sha1` | the enrollment line written twice: two enrollments, so the receipt has no single reading, and no rule but R0 and R1 is run | REFUSED |
| `settled-two-enrollments-sha256` | the enrollment line written twice: two enrollments, so the receipt has no single reading, and no rule but R0 and R1 is run | REFUSED |
| `settled-no-carrier-object-sha1` | one more line, a strict JSON object with no carrier member: refused, never ignored | REFUSED |
| `settled-no-carrier-object-sha256` | one more line, a strict JSON object with no carrier member: refused, never ignored | REFUSED |
| `settled-no-carrier-empty-object-sha1` | one more line, the empty JSON object: refused, never ignored | REFUSED |
| `settled-no-carrier-empty-object-sha256` | one more line, the empty JSON object: refused, never ignored | REFUSED |
| `settled-no-carrier-hyphenated-names-sha1` | one more line whose member names are hyphenated (dsse-envelope, predicate-type): no reader takes them for carrier members, so the line has no carrier and is refused, never ignored | REFUSED |
| `settled-no-carrier-hyphenated-names-sha256` | one more line whose member names are hyphenated (dsse-envelope, predicate-type): no reader takes them for carrier members, so the line has no carrier and is refused, never ignored | REFUSED |
| `settled-encoding-utf16le-bom-sha1` | one more line, the exact in-toto envelope whose payload, a FAILED completion signed by the gate, is UTF-16 little-endian with a byte order mark: refused before it is read | REFUSED |
| `settled-encoding-utf16le-bom-sha256` | one more line, the exact in-toto envelope whose payload, a FAILED completion signed by the gate, is UTF-16 little-endian with a byte order mark: refused before it is read | REFUSED |
| `settled-encoding-utf16le-sha1` | one more line, the same payload in UTF-16 little-endian without a byte order mark: refused before it is read | REFUSED |
| `settled-encoding-utf16le-sha256` | one more line, the same payload in UTF-16 little-endian without a byte order mark: refused before it is read | REFUSED |
| `settled-encoding-utf16be-bom-sha1` | one more line, the same payload in UTF-16 big-endian with a byte order mark: refused before it is read | REFUSED |
| `settled-encoding-utf16be-bom-sha256` | one more line, the same payload in UTF-16 big-endian with a byte order mark: refused before it is read | REFUSED |
| `settled-encoding-utf16be-sha1` | one more line, the same payload in UTF-16 big-endian without a byte order mark: refused before it is read | REFUSED |
| `settled-encoding-utf16be-sha256` | one more line, the same payload in UTF-16 big-endian without a byte order mark: refused before it is read | REFUSED |
| `settled-encoding-utf32le-bom-sha1` | one more line, the same payload in UTF-32 little-endian with a byte order mark: refused before it is read | REFUSED |
| `settled-encoding-utf32le-bom-sha256` | one more line, the same payload in UTF-32 little-endian with a byte order mark: refused before it is read | REFUSED |
| `settled-encoding-utf32le-sha1` | one more line, the same payload in UTF-32 little-endian without a byte order mark: refused before it is read | REFUSED |
| `settled-encoding-utf32le-sha256` | one more line, the same payload in UTF-32 little-endian without a byte order mark: refused before it is read | REFUSED |
| `settled-encoding-utf32be-bom-sha1` | one more line, the same payload in UTF-32 big-endian with a byte order mark: refused before it is read | REFUSED |
| `settled-encoding-utf32be-bom-sha256` | one more line, the same payload in UTF-32 big-endian with a byte order mark: refused before it is read | REFUSED |
| `settled-encoding-utf32be-sha1` | one more line, the same payload in UTF-32 big-endian without a byte order mark: refused before it is read | REFUSED |
| `settled-encoding-utf32be-sha256` | one more line, the same payload in UTF-32 big-endian without a byte order mark: refused before it is read | REFUSED |
| `settled-encoding-utf8-bom-sha1` | one more line, the same payload in UTF-8 after a byte order mark: refused before it is read | REFUSED |
| `settled-encoding-utf8-bom-sha256` | one more line, the same payload in UTF-8 after a byte order mark: refused before it is read | REFUSED |
| `settled-encoding-invalid-utf8-sha1` | one more line, the same payload holding a byte that is not UTF-8: refused before it is read | REFUSED |
| `settled-encoding-invalid-utf8-sha256` | one more line, the same payload holding a byte that is not UTF-8: refused before it is read | REFUSED |
| `settled-encoding-utf16-other-payload-type-sha1` | one more line, an envelope of payload type application/json whose payload is the FAILED completion in UTF-16 with a byte order mark: refused, nothing in it read | REFUSED |
| `settled-encoding-utf16-other-payload-type-sha256` | one more line, an envelope of payload type application/json whose payload is the FAILED completion in UTF-16 with a byte order mark: refused, nothing in it read | REFUSED |
| `settled-encoding-utf16-bundle-sha1` | one more line, an exact v0.3 bundle whose envelope's payload is the FAILED completion in UTF-16 without a byte order mark: refused before it is read | REFUSED |
| `settled-encoding-utf16-bundle-sha256` | one more line, an exact v0.3 bundle whose envelope's payload is the FAILED completion in UTF-16 without a byte order mark: refused before it is read | REFUSED |
| `settled-encoding-utf32-bundle-sha1` | one more line, an exact v0.3 bundle whose envelope's payload is the FAILED completion in UTF-32 with a byte order mark: refused before it is read | REFUSED |
| `settled-encoding-utf32-bundle-sha256` | one more line, an exact v0.3 bundle whose envelope's payload is the FAILED completion in UTF-32 with a byte order mark: refused before it is read | REFUSED |
| `settled-carrier-junk-base64-other-payload-type-sha1` | one more line, an envelope of payload type application/json whose base64 payload, the FAILED completion, has a non-alphabet character after every 40: refused, nothing in it read | REFUSED |
| `settled-carrier-junk-base64-other-payload-type-sha256` | one more line, an envelope of payload type application/json whose base64 payload, the FAILED completion, has a non-alphabet character after every 40: refused, nothing in it read | REFUSED |
| `settled-non-ascii-name-dotless-i-sha1` | one more line, the exact in-toto envelope whose statement, a FAILED completion, spells its predicate type with the Turkic dotless i (written as a JSON escape): refused | REFUSED |
| `settled-non-ascii-name-dotless-i-sha256` | one more line, the exact in-toto envelope whose statement, a FAILED completion, spells its predicate type with the Turkic dotless i (written as a JSON escape): refused | REFUSED |
| `settled-non-ascii-name-dotted-i-bundle-sha1` | one more line, an exact v0.3 bundle whose statement, a FAILED completion, spells its predicate type with the Turkic dotted capital I (written as a JSON escape): refused | REFUSED |
| `settled-non-ascii-name-dotted-i-bundle-sha256` | one more line, an exact v0.3 bundle whose statement, a FAILED completion, spells its predicate type with the Turkic dotted capital I (written as a JSON escape): refused | REFUSED |
| `settled-non-ascii-name-dotless-i-signatures-sha1` | one more line, a FAILED acceptance in an envelope whose signatures member is spelled with the Turkic dotless i: refused | REFUSED |
| `settled-non-ascii-name-dotless-i-signatures-sha256` | one more line, a FAILED acceptance in an envelope whose signatures member is spelled with the Turkic dotless i: refused | REFUSED |
| `settled-non-ascii-name-combining-mark-sha1` | one more line, a FAILED acceptance in an envelope whose payload type member holds a combining acute accent: refused | REFUSED |
| `settled-non-ascii-name-combining-mark-sha256` | one more line, a FAILED acceptance in an envelope whose payload type member holds a combining acute accent: refused | REFUSED |
| `settled-non-ascii-name-zero-width-sha1` | one more line, the exact in-toto envelope whose statement, a FAILED completion, spells its predicate type with a zero-width space inside: refused | REFUSED |
| `settled-non-ascii-name-zero-width-sha256` | one more line, the exact in-toto envelope whose statement, a FAILED completion, spells its predicate type with a zero-width space inside: refused | REFUSED |
| `settled-non-ascii-name-deep-sha1` | the passing acceptance with one more member three objects deep whose name holds a zero-width space, signed by the plane: every member name at every depth is printable ASCII, refused | REFUSED |
| `settled-non-ascii-name-deep-sha256` | the passing acceptance with one more member three objects deep whose name holds a zero-width space, signed by the plane: every member name at every depth is printable ASCII, refused | REFUSED |
| `settled-lookalike-full-width-low-line-sha1` | one more line, a FAILED acceptance in a bundle whose envelope member is spelled with a full-width low line (written as a JSON escape): refused | REFUSED |
| `settled-lookalike-full-width-low-line-sha256` | one more line, a FAILED acceptance in a bundle whose envelope member is spelled with a full-width low line (written as a JSON escape): refused | REFUSED |
| `settled-non-ascii-value-read-sha1` | the passing acceptance, signed by the plane, with one more predicate member whose value, not its name, holds characters outside ASCII (written as JSON escapes): read, accepted | ACCEPTED |
| `settled-non-ascii-value-read-sha256` | the passing acceptance, signed by the plane, with one more predicate member whose value, not its name, holds characters outside ASCII (written as JSON escapes): read, accepted | ACCEPTED |
| `settled-unknown-line-refused-sha1` | one more line, a statement of a type ZTIP does not know in the exact envelope, signed by the plane: a receipt holds only the line kinds the documents list, refused | REFUSED |
| `settled-unknown-line-refused-sha256` | one more line, a statement of a type ZTIP does not know in the exact envelope, signed by the plane: a receipt holds only the line kinds the documents list, refused | REFUSED |
| `settled-carrier-half-envelope-payload-sha1` | one more line holding only a payload member: not the exact envelope, refused | REFUSED |
| `settled-carrier-half-envelope-payload-sha256` | one more line holding only a payload member: not the exact envelope, refused | REFUSED |
| `settled-carrier-half-envelope-signatures-sha1` | one more line holding only an empty signatures member: not the exact envelope, refused | REFUSED |
| `settled-carrier-half-envelope-signatures-sha256` | one more line holding only an empty signatures member: not the exact envelope, refused | REFUSED |
| `settled-carrier-other-payload-type-sha1` | one more line, an envelope of payload type application/json whose payload is no statement: refused, never ignored | REFUSED |
| `settled-carrier-other-payload-type-sha256` | one more line, an envelope of payload type application/json whose payload is no statement: refused, never ignored | REFUSED |
| `settled-carrier-bundle-empty-envelope-sha1` | one more line holding only an empty dsseEnvelope object: not the exact bundle, refused | REFUSED |
| `settled-carrier-bundle-empty-envelope-sha256` | one more line holding only an empty dsseEnvelope object: not the exact bundle, refused | REFUSED |
| `settled-carrier-bundle-empty-statement-sha1` | one more line, an exact v0.3 bundle whose envelope's payload is the empty JSON object: no statement, refused | REFUSED |
| `settled-carrier-bundle-empty-statement-sha256` | one more line, an exact v0.3 bundle whose envelope's payload is the empty JSON object: no statement, refused | REFUSED |
| `settled-carrier-bundle-hyphenated-predicate-type-sha1` | one more line, an exact v0.3 bundle whose statement, a FAILED completion, spells its predicate type predicate-Type: a member outside the statement's own, refused | REFUSED |
| `settled-carrier-bundle-hyphenated-predicate-type-sha256` | one more line, an exact v0.3 bundle whose statement, a FAILED completion, spells its predicate type predicate-Type: a member outside the statement's own, refused | REFUSED |
| `settled-carrier-extra-envelope-member-sha1` | one more line, a FAILED acceptance in an envelope with one more member beside its own three: refused | REFUSED |
| `settled-carrier-extra-envelope-member-sha256` | one more line, a FAILED acceptance in an envelope with one more member beside its own three: refused | REFUSED |
| `settled-carrier-extra-signature-member-sha1` | one more line, a FAILED acceptance in an envelope whose signature entry has a member beside keyid and sig: refused | REFUSED |
| `settled-carrier-extra-signature-member-sha256` | one more line, a FAILED acceptance in an envelope whose signature entry has a member beside keyid and sig: refused | REFUSED |
| `settled-carrier-extra-statement-member-sha1` | one more line, the exact envelope whose FAILED acceptance has one more top-level member beside the four of an in-toto statement: refused | REFUSED |
| `settled-carrier-extra-statement-member-sha256` | one more line, the exact envelope whose FAILED acceptance has one more top-level member beside the four of an in-toto statement: refused | REFUSED |
| `settled-completion-snake-predicate-type-sha1` | the completion, signed by the gate, also carries its predicate type under predicate_type: a member outside the statement's own, so the line is refused and the receipt has no completion | REFUSED |
| `settled-completion-snake-predicate-type-sha256` | the completion, signed by the gate, also carries its predicate type under predicate_type: a member outside the statement's own, so the line is refused and the receipt has no completion | REFUSED |
| `settled-no-completion-sha1` | the enrollment and the acceptance lines only: no completion, so the receipt has no single reading | REFUSED |
| `settled-no-completion-sha256` | the enrollment and the acceptance lines only: no completion, so the receipt has no single reading | REFUSED |
| `settled-empty-file-sha1` | an empty file: no line is refused, and there is no completion | REFUSED |
| `settled-empty-file-sha256` | an empty file: no line is refused, and there is no completion | REFUSED |
| `settled-one-empty-line-sha1` | a file of one empty line: the empty line is refused, and there is no completion | REFUSED |
| `settled-one-empty-line-sha256` | a file of one empty line: the empty line is refused, and there is no completion | REFUSED |
| `settled-payload-type-only-sha1` | a file of one line holding only the in-toto payload type: refused, and there is no completion | REFUSED |
| `settled-payload-type-only-sha256` | a file of one line holding only the in-toto payload type: refused, and there is no completion | REFUSED |
| `settled-junk-base64-alone-sha1` | a file of one line, the completion in the in-toto envelope with a non-alphabet character in its base64: refused, nothing in it read, and there is no completion | REFUSED |
| `settled-junk-base64-alone-sha256` | a file of one line, the completion in the in-toto envelope with a non-alphabet character in its base64: refused, nothing in it read, and there is no completion | REFUSED |
| `settled-predicate-type-unit-separator-sha1` | one more line, the exact in-toto envelope whose statement, a FAILED completion, has its predicate type followed by the unit separator U+001F (written as an escape): refused, nothing in it counted | REFUSED |
| `settled-predicate-type-unit-separator-sha256` | one more line, the exact in-toto envelope whose statement, a FAILED completion, has its predicate type followed by the unit separator U+001F (written as an escape): refused, nothing in it counted | REFUSED |
| `settled-predicate-type-file-separator-sha1` | one more line, a FAILED completion whose predicate type is followed by the file separator U+001C: refused, nothing in it counted | REFUSED |
| `settled-predicate-type-file-separator-sha256` | one more line, a FAILED completion whose predicate type is followed by the file separator U+001C: refused, nothing in it counted | REFUSED |
| `settled-predicate-type-record-separator-sha1` | one more line, a FAILED acceptance whose predicate type is followed by the record separator U+001E: refused, nothing in it counted | REFUSED |
| `settled-predicate-type-record-separator-sha256` | one more line, a FAILED acceptance whose predicate type is followed by the record separator U+001E: refused, nothing in it counted | REFUSED |
| `settled-predicate-type-st-ligature-sha1` | one more line, a FAILED completion whose predicate type spells zerotrust with the st ligature U+FB06: refused, nothing in it counted | REFUSED |
| `settled-predicate-type-st-ligature-sha256` | one more line, a FAILED completion whose predicate type spells zerotrust with the st ligature U+FB06: refused, nothing in it counted | REFUSED |
| `settled-predicate-type-fi-ligature-sha1` | one more line, a FAILED acceptance whose predicate type spells verification with the fi ligature U+FB01: refused, nothing in it counted | REFUSED |
| `settled-predicate-type-fi-ligature-sha256` | one more line, a FAILED acceptance whose predicate type spells verification with the fi ligature U+FB01: refused, nothing in it counted | REFUSED |
| `settled-predicate-type-dotted-capital-i-sha1` | one more line, a FAILED completion whose predicate type spells intelligence with the dotted capital I U+0130: refused, nothing in it counted | REFUSED |
| `settled-predicate-type-dotted-capital-i-sha256` | one more line, a FAILED completion whose predicate type spells intelligence with the dotted capital I U+0130: refused, nothing in it counted | REFUSED |
| `settled-predicate-type-dotless-i-sha1` | one more line, a FAILED completion whose predicate type spells intelligence with the dotless i U+0131: refused, nothing in it counted | REFUSED |
| `settled-predicate-type-dotless-i-sha256` | one more line, a FAILED completion whose predicate type spells intelligence with the dotless i U+0131: refused, nothing in it counted | REFUSED |
| `settled-predicate-type-nul-sha1` | one more line, a FAILED completion whose predicate type is followed by an escaped NUL: refused, nothing in it counted | REFUSED |
| `settled-predicate-type-nul-sha256` | one more line, a FAILED completion whose predicate type is followed by an escaped NUL: refused, nothing in it counted | REFUSED |
| `settled-predicate-type-full-width-sha1` | one more line, a FAILED completion whose predicate type begins with a full-width h U+FF48: refused, nothing in it counted | REFUSED |
| `settled-predicate-type-full-width-sha256` | one more line, a FAILED completion whose predicate type begins with a full-width h U+FF48: refused, nothing in it counted | REFUSED |
| `settled-predicate-type-zero-width-space-sha1` | one more line, a FAILED completion whose predicate type is followed by a zero-width space U+200B: refused, nothing in it counted | REFUSED |
| `settled-predicate-type-zero-width-space-sha256` | one more line, a FAILED completion whose predicate type is followed by a zero-width space U+200B: refused, nothing in it counted | REFUSED |
| `settled-predicate-type-upper-case-hidden-sha1` | one more line, a FAILED completion whose predicate type is the known one in upper-case ASCII: not exactly a known type, refused, nothing in it counted | REFUSED |
| `settled-predicate-type-upper-case-hidden-sha256` | one more line, a FAILED completion whose predicate type is the known one in upper-case ASCII: not exactly a known type, refused, nothing in it counted | REFUSED |
| `settled-predicate-type-leading-space-hidden-sha1` | one more line, a FAILED completion whose predicate type has a space before it: refused, nothing in it counted | REFUSED |
| `settled-predicate-type-leading-space-hidden-sha256` | one more line, a FAILED completion whose predicate type has a space before it: refused, nothing in it counted | REFUSED |
| `settled-payload-type-unit-separator-sha1` | one more line, a FAILED completion in an envelope whose payload type is the in-toto type followed by the unit separator U+001F: refused, nothing in it read | REFUSED |
| `settled-payload-type-unit-separator-sha256` | one more line, a FAILED completion in an envelope whose payload type is the in-toto type followed by the unit separator U+001F: refused, nothing in it read | REFUSED |
| `settled-carrier-bundle-unknown-statement-sha1` | one more line, an exact v0.3 bundle holding a statement of a type ZTIP does not know: refused | REFUSED |
| `settled-carrier-bundle-unknown-statement-sha256` | one more line, an exact v0.3 bundle holding a statement of a type ZTIP does not know: refused | REFUSED |
| `settled-carrier-bundle-acceptance-sha1` | the passing receipt with its acceptance carried in an exact v0.3 bundle: a bundle carries only a completion bound by oidc-certificate, refused | REFUSED |
| `settled-carrier-bundle-acceptance-sha256` | the passing receipt with its acceptance carried in an exact v0.3 bundle: a bundle carries only a completion bound by oidc-certificate, refused | REFUSED |
| `settled-non-ascii-name-control-nul-sha1` | the passing completion, signed by the gate, with a member three objects deep in its predicate whose name ends in an escaped NUL: a control character, refused, so there is no completion | REFUSED |
| `settled-non-ascii-name-control-nul-sha256` | the passing completion, signed by the gate, with a member three objects deep in its predicate whose name ends in an escaped NUL: a control character, refused, so there is no completion | REFUSED |
| `settled-non-ascii-name-control-del-sha1` | the same with DEL U+007F at the end of the name: outside printable ASCII, refused, so there is no completion | REFUSED |
| `settled-non-ascii-name-control-del-sha256` | the same with DEL U+007F at the end of the name: outside printable ASCII, refused, so there is no completion | REFUSED |
| `settled-non-ascii-name-control-hidden-sha1` | one more line, a FAILED completion with a member deep in its predicate whose name ends in a tab: refused, nothing in it counted | REFUSED |
| `settled-non-ascii-name-control-hidden-sha256` | one more line, a FAILED completion with a member deep in its predicate whose name ends in a tab: refused, nothing in it counted | REFUSED |
| `settled-revocation-line-in-receipt-sha1` | one more line, the vectors' revocation list exactly as it is: a revocation list is not a line of a receipt, refused | REFUSED |
| `settled-revocation-line-in-receipt-sha256` | one more line, the vectors' revocation list exactly as it is: a revocation list is not a line of a receipt, refused | REFUSED |
| `settled-revocation-line-upper-case-sha1` | one more line, a revocation list whose predicate type is in upper-case ASCII, signed by the plane: refused | REFUSED |
| `settled-revocation-line-upper-case-sha256` | one more line, a revocation list whose predicate type is in upper-case ASCII, signed by the plane: refused | REFUSED |
| `settled-encoding-surrogate-in-payload-sha1` | one more line, the exact in-toto envelope whose payload, a FAILED completion, holds a UTF-8-encoded surrogate (ED A0 80): not UTF-8, refused before it is read | REFUSED |
| `settled-encoding-surrogate-in-payload-sha256` | one more line, the exact in-toto envelope whose payload, a FAILED completion, holds a UTF-8-encoded surrogate (ED A0 80): not UTF-8, refused before it is read | REFUSED |
| `settled-encoding-overlong-in-payload-sha1` | one more line, the same payload holding the overlong form C0 AF: not UTF-8, refused before it is read | REFUSED |
| `settled-encoding-overlong-in-payload-sha256` | one more line, the same payload holding the overlong form C0 AF: not UTF-8, refused before it is read | REFUSED |
| `settled-junk-base64-unicode-space-sha1` | one more line, the exact in-toto envelope whose base64 payload, a FAILED completion, has a no-break space U+00A0 after every 40 characters: only ASCII white space is removed, so it is not base64 and nothing in it is read | REFUSED |
| `settled-junk-base64-unicode-space-sha256` | one more line, the exact in-toto envelope whose base64 payload, a FAILED completion, has a no-break space U+00A0 after every 40 characters: only ASCII white space is removed, so it is not base64 and nothing in it is read | REFUSED |
| `settled-junk-base64-line-separator-sha1` | the same with the line separator U+2028: not base64, nothing in it read | REFUSED |
| `settled-junk-base64-line-separator-sha256` | the same with the line separator U+2028: not base64, nothing in it read | REFUSED |
| `settled-non-ascii-name-verification-material-sha1` | one more line, an exact v0.3 bundle holding a FAILED completion whose verificationMaterial has a member name outside ASCII: refused, nothing in it read | REFUSED |
| `settled-non-ascii-name-verification-material-sha256` | one more line, an exact v0.3 bundle holding a FAILED completion whose verificationMaterial has a member name outside ASCII: refused, nothing in it read | REFUSED |
| `settled-revocations-non-ascii-name-sha1` | the plane's revocation list has a member name outside ASCII: the list cannot be used, refused | REFUSED |
| `settled-revocations-non-ascii-name-sha256` | the plane's revocation list has a member name outside ASCII: the list cannot be used, refused | REFUSED |
| `settled-completion-failed-own-code-sha1` | the completion failed and the plane's acceptance names another code only: the verdict still carries COMPLETION_FAILED, which is the verifier's own | REFUSED |
| `settled-completion-failed-own-code-sha256` | the completion failed and the plane's acceptance names another code only: the verdict still carries COMPLETION_FAILED, which is the verifier's own | REFUSED |
| `settled-plane-codes-filtered-sha1` | the plane's FAILED acceptance lists a verdict word among its codes: only reason codes are copied into the verdict | REFUSED |
| `settled-plane-codes-filtered-sha256` | the plane's FAILED acceptance lists a verdict word among its codes: only reason codes are copied into the verdict | REFUSED |

## One receipt for every reason code

Each refusal vector gives exactly its one code. "Rule" names the rule that refuses it
offline; "plane" means the code can only be seen in the plane's own records (or, for
`PREDICATE_UNKNOWN`, never alone offline), so the vector is a receipt the plane filed
with a FAILED acceptance carrying that code, and the verifier reports it.

| Reason code | Rule | SHA-1 vector | SHA-256 vector | What is wrong |
|---|---|---|---|---|
| `ACCEPTANCE_MISMATCH` | R22 | `refuse-acceptance-mismatch-sha1` | `refuse-acceptance-mismatch-sha256` | the acceptance's verifiedLevels is not the level claimed |
| `ACCEPTANCE_MISSING` | R22 | `refuse-acceptance-missing-sha1` | `refuse-acceptance-missing-sha256` | the acceptance line is missing |
| `CHECK_DEFINITION_MISMATCH` | R13 | `refuse-check-definition-mismatch-sha1` | `refuse-check-definition-mismatch-sha256` | a check's definition digest is not the contract's |
| `CHECK_NOT_IN_CONTRACT` | R13 | `refuse-check-not-in-contract-sha1` | `refuse-check-not-in-contract-sha256` | a result for a check the contract does not have |
| `CHECK_SOURCE_UNTRUSTED` | plane | `refuse-check-source-untrusted-sha1` | `refuse-check-source-untrusted-sha256` | reported by the plane: offline, a definition from the tree under test also fails the completion's schema (STATEMENT_INVALID; see below) |
| `COMPLETION_FAILED` | verdict | `refuse-completion-failed-sha1` | `refuse-completion-failed-sha256` | the completion failed and the plane filed it FAILED |
| `CONFLICTING_RECEIPTS` | R23 | `refuse-conflicting-receipts-sha1` | `refuse-conflicting-receipts-sha256` | another receipt for the tree, at the same time, FAILED |
| `CONTRACT_TIGHTENED` | R11 | `refuse-contract-tightened-sha1` | `refuse-contract-tightened-sha256` | the current contract adds a forbidden path |
| `CONTRACT_UNKNOWN` | R10 | `refuse-contract-unknown-sha1` | `refuse-contract-unknown-sha256` | the contract supplied is not the version the completion names |
| `CONTRACT_UNVERIFIABLE` | R11, R12 | `refuse-contract-unverifiable-sha1` | `refuse-contract-unverifiable-sha256` | an older version is named and the current text is not supplied |
| `ENFORCEMENT_EVIDENCE_MISSING` | R21 | `refuse-enforcement-evidence-missing-sha1` | `refuse-enforcement-evidence-missing-sha256` | the contract requires enforcement and there is no enforcement block |
| `ENFORCEMENT_NOT_CONTINUOUS` | R21 | `refuse-enforcement-not-continuous-sha1` | `refuse-enforcement-not-continuous-sha256` | the enforcement block reports a gap |
| `ENVELOPE_INVALID` | R1 | `refuse-envelope-invalid-sha1` | `refuse-envelope-invalid-sha256` | the last line ends in CR LF |
| `EVIDENCE_DIGEST_MISMATCH` | R25 | `refuse-evidence-digest-mismatch-sha1` | `refuse-evidence-digest-mismatch-sha256` | the kept lint output supplied does not match its digest |
| `IDENTIFIER_INVALID` | plane | `refuse-identifier-invalid-sha1` | `refuse-identifier-invalid-sha256` | reported by the plane: offline, an identifier outside the rule also fails its schema pattern (STATEMENT_INVALID; see below) |
| `ISSUER_PROFILE_TOO_OLD` | R20 | `refuse-issuer-profile-too-old-sha1` | `refuse-issuer-profile-too-old-sha256` | the contract's minimum issuer profile is above the issuer's |
| `KEY_EXPIRED` | R3 | `refuse-key-expired-sha1` | `refuse-key-expired-sha256` | the gate key's enrollment had expired at timeVerified |
| `KEY_INVALID` | R2 | `refuse-key-invalid-sha1` | `refuse-key-invalid-sha256` | the plane enrolled the small-order identity point as the gate key, and the completion carries the trivial signature it accepts |
| `KEY_REVOKED` | R3 | `refuse-key-revoked-sha1` | `refuse-key-revoked-sha256` | the revocation list revokes the gate key before timeVerified |
| `LEGACY_UNSIGNED` | plane | `refuse-legacy-unsigned-sha1` | `refuse-legacy-unsigned-sha256` | reported by the plane: an unsigned old-format receipt is judged by the plane, and its FAILED acceptance carries the code |
| `LEVEL_INSUFFICIENT` | R9 | `refuse-level-insufficient-sha1` | `refuse-level-insufficient-sha256` | an early-warning completion under a contract that needs level-1 |
| `LEVEL_OVERCLAIMED` | R8 | `refuse-level-overclaimed-sha1` | `refuse-level-overclaimed-sha256` | a level-1 completion from a key with an early-warning ceiling |
| `NONCE_EXPIRED` | R18 | `refuse-nonce-expired-sha1` | `refuse-nonce-expired-sha256` | the plane accepted more than the nonce's lifetime after issuing it |
| `NONCE_REUSED` | plane | `refuse-nonce-reused-sha1` | `refuse-nonce-reused-sha256` | reported by the plane: reuse is seen only in the plane's nonce records |
| `NONCE_UNKNOWN` | plane | `refuse-nonce-unknown-sha1` | `refuse-nonce-unknown-sha256` | reported by the plane: a nonce it never issued is seen only in its records |
| `NOT_CLEAN_COPY` | R16 | `refuse-not-clean-copy-sha1` | `refuse-not-clean-copy-sha256` | a level-1 completion whose checks did not run on a clean copy |
| `NO_CHECK_RESULTS` | R13, R15 | `refuse-no-check-results-sha1` | `refuse-no-check-results-sha256` | PASSED with no checks under a contract with none |
| `POLICY_NOT_PUBLISHED` | R10 | `refuse-policy-not-published-sha1` | `refuse-policy-not-published-sha256` | no contract version is supplied |
| `PREDICATE_UNKNOWN` | plane | `refuse-predicate-unknown-sha1` | `refuse-predicate-unknown-sha256` | reported by the plane: offline, a statement of an unknown type also fails its schema (STATEMENT_INVALID; see below) |
| `REASON_CODES_INCONSISTENT` | R15 | `refuse-reason-codes-inconsistent-sha1` | `refuse-reason-codes-inconsistent-sha256` | a PASSED completion with an issuer reason code |
| `RECEIPT_TOO_LARGE` | R1 | `refuse-receipt-too-large-sha1` | `refuse-receipt-too-large-sha256` | an envelope with 17 signature entries |
| `REPOSITORY_MISMATCH` | R7 | `refuse-repository-mismatch-sha1` | `refuse-repository-mismatch-sha256` | the completion names another repository |
| `RESULTS_CONTRADICT_STATUS` | R15 | `refuse-results-contradict-status-sha1` | `refuse-results-contradict-status-sha256` | a PASSED completion with a FAILED check |
| `RESULTS_DO_NOT_COVER_REQUEST` | R13 | `refuse-results-do-not-cover-request-sha1` | `refuse-results-do-not-cover-request-sha256` | a required check has no result |
| `RUNNER_NOT_HOSTED` | R27 | `refuse-runner-not-hosted-sha1` | `refuse-runner-not-hosted-sha256` | plane-witnessed: the build ran on a self-hosted runner |
| `RUN_MISMATCH` | R29 | `refuse-run-mismatch-sha1` | `refuse-run-mismatch-sha256` | public-good: the completion's run attempt is not the certificate's |
| `SIGNATURE_INVALID` | R2 | `refuse-signature-invalid-sha1` | `refuse-signature-invalid-sha256` | the completion is signed by the plane's acceptance key, a valid signature by the wrong role |
| `SIGNER_NOT_ALLOWED` | R26 | `refuse-signer-not-allowed-sha1` | `refuse-signer-not-allowed-sha256` | public-good: the signing workflow's commit is not one the contract allows |
| `SIGNING_ROUTE_NOT_ALLOWED` | R30 | `refuse-signing-route-not-allowed-sha1` | `refuse-signing-route-not-allowed-sha256` | public-good under a contract that names no route |
| `STATEMENT_INVALID` | R0 | `refuse-statement-invalid-sha1` | `refuse-statement-invalid-sha256` | the completion's executorClaim is not in its schema's enum |
| `SUBJECT_INVALID` | R5 | `refuse-subject-invalid-sha1` | `refuse-subject-invalid-sha256` | the enrollment's keyId is not the SHA-256 of its key |
| `SUBJECT_MISMATCH` | R6 | `refuse-subject-mismatch-sha1` | `refuse-subject-mismatch-sha256` | the tree in hand is another tree |
| `TIME_INVALID` | R19 | `refuse-time-invalid-sha1` | `refuse-time-invalid-sha256` | the check run finished before it started |
| `TREE_DECIDED_FAILED` | R23 | `refuse-tree-decided-failed-sha1` | `refuse-tree-decided-failed-sha256` | a newer receipt for the tree FAILED |
| `TRIGGER_NOT_ALLOWED` | R28 | `refuse-trigger-not-allowed-sha1` | `refuse-trigger-not-allowed-sha256` | public-good: the build was triggered by pull_request_target |
| `WITNESS_MISMATCH` | R31 | `refuse-witness-mismatch-sha1` | `refuse-witness-mismatch-sha256` | plane-witnessed: the plane witnessed the token after it expired |

## Detected offline together with STATEMENT_INVALID

These codes are refused offline too, but the statement that earns them always fails
its schema as well, so the offline vector gives both codes.

| Reason code | Rules | SHA-1 vector | SHA-256 vector | What is wrong |
|---|---|---|---|---|
| `CHECK_SOURCE_UNTRUSTED` | R0, R14 | `offline-check-source-untrusted-sha1` | `offline-check-source-untrusted-sha256` | a check definition comes from the tree under test |
| `IDENTIFIER_INVALID` | R0, R17 | `offline-identifier-invalid-sha1` | `offline-identifier-invalid-sha256` | an input attestation's address holds characters outside the identifier rule |
| `PREDICATE_UNKNOWN` | R0, R4 | `offline-predicate-unknown-sha1` | `offline-predicate-unknown-sha256` | the completion is an in-toto Statement v0.1 |

## Settled ambiguities and rulings

Each shows one point the documents now state, for both tree sizes.

| SHA-1 vector | SHA-256 vector | Verdict | Codes | What it shows |
|---|---|---|---|---|
| `settled-base64-unpadded-sha1` | `settled-base64-unpadded-sha256` | REFUSED | `ENVELOPE_INVALID`, `SIGNATURE_INVALID` | DSSE base64: every envelope in the standard alphabet without padding, which RFC 4648 does not allow DSSE to omit |
| `settled-base64-url-safe-sha1` | `settled-base64-url-safe-sha256` | ACCEPTED | none | DSSE base64: every envelope in padded URL-safe base64, which DSSE v1.0.2 says a verifier MUST accept |
| `settled-binding-type-list-sha1` | `settled-binding-type-list-sha256` | REFUSED | `ACCEPTANCE_MISMATCH`, `ENFORCEMENT_EVIDENCE_MISSING`, `REPOSITORY_MISMATCH`, `SIGNATURE_INVALID`, `STATEMENT_INVALID` | the completion's binding type is a list, not a string: a coded refusal, never an internal error |
| `settled-binding-type-object-sha1` | `settled-binding-type-object-sha256` | REFUSED | `ACCEPTANCE_MISMATCH`, `ENFORCEMENT_EVIDENCE_MISSING`, `REPOSITORY_MISMATCH`, `SIGNATURE_INVALID`, `STATEMENT_INVALID` | the completion's binding type is an object, not a string: a coded refusal, never an internal error |
| `settled-carrier-bundle-acceptance-sha1` | `settled-carrier-bundle-acceptance-sha256` | REFUSED | `ENVELOPE_INVALID` | the passing receipt with its acceptance carried in an exact v0.3 bundle: a bundle carries only a completion bound by oidc-certificate, refused |
| `settled-carrier-bundle-empty-envelope-sha1` | `settled-carrier-bundle-empty-envelope-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line holding only an empty dsseEnvelope object: not the exact bundle, refused |
| `settled-carrier-bundle-empty-statement-sha1` | `settled-carrier-bundle-empty-statement-sha256` | REFUSED | `STATEMENT_INVALID` | one more line, an exact v0.3 bundle whose envelope's payload is the empty JSON object: no statement, refused |
| `settled-carrier-bundle-hyphenated-predicate-type-sha1` | `settled-carrier-bundle-hyphenated-predicate-type-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, an exact v0.3 bundle whose statement, a FAILED completion, spells its predicate type predicate-Type: a member outside the statement's own, refused |
| `settled-carrier-bundle-unknown-statement-sha1` | `settled-carrier-bundle-unknown-statement-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, an exact v0.3 bundle holding a statement of a type ZTIP does not know: refused |
| `settled-carrier-extra-envelope-member-sha1` | `settled-carrier-extra-envelope-member-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED acceptance in an envelope with one more member beside its own three: refused |
| `settled-carrier-extra-signature-member-sha1` | `settled-carrier-extra-signature-member-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED acceptance in an envelope whose signature entry has a member beside keyid and sig: refused |
| `settled-carrier-extra-statement-member-sha1` | `settled-carrier-extra-statement-member-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, the exact envelope whose FAILED acceptance has one more top-level member beside the four of an in-toto statement: refused |
| `settled-carrier-half-envelope-payload-sha1` | `settled-carrier-half-envelope-payload-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line holding only a payload member: not the exact envelope, refused |
| `settled-carrier-half-envelope-signatures-sha1` | `settled-carrier-half-envelope-signatures-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line holding only an empty signatures member: not the exact envelope, refused |
| `settled-carrier-junk-base64-other-payload-type-sha1` | `settled-carrier-junk-base64-other-payload-type-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, an envelope of payload type application/json whose base64 payload, the FAILED completion, has a non-alphabet character after every 40: refused, nothing in it read |
| `settled-carrier-other-payload-type-sha1` | `settled-carrier-other-payload-type-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, an envelope of payload type application/json whose payload is no statement: refused, never ignored |
| `settled-certificate-payload-other-sha1` | `settled-certificate-payload-other-sha256` | REFUSED | `SIGNATURE_INVALID` | public-good: the bundle's payload is URL-safe base64 that a lenient decoder reads as other bytes, and the certificate signs those: the payload the Sigstore library verified is not the one the rules read |
| `settled-certificate-two-uris-sha1` | `settled-certificate-two-uris-sha256` | REFUSED | `REPOSITORY_MISMATCH`, `SIGNER_NOT_ALLOWED` | public-good: the certificate's alternative name holds two URIs, not exactly one |
| `settled-completion-failed-own-code-sha1` | `settled-completion-failed-own-code-sha256` | REFUSED | `ACCEPTANCE_MISMATCH`, `COMPLETION_FAILED`, `TIME_INVALID` | the completion failed and the plane's acceptance names another code only: the verdict still carries COMPLETION_FAILED, which is the verifier's own |
| `settled-completion-snake-predicate-type-sha1` | `settled-completion-snake-predicate-type-sha256` | REFUSED | `ENVELOPE_INVALID`, `STATEMENT_INVALID` | the completion, signed by the gate, also carries its predicate type under predicate_type: a member outside the statement's own, so the line is refused and the receipt has no completion |
| `settled-current-contract-listed-first-sha1` | `settled-current-contract-listed-first-sha256` | ACCEPTED | none | two contract versions are given and the current one is listed first: which is current comes from the plane's signed acceptance, never from the order |
| `settled-depth-at-limit-sha1` | `settled-depth-at-limit-sha256` | ACCEPTED | none | the acceptance's payload nested exactly 64 arrays and objects deep, the limit: read |
| `settled-depth-one-past-sha1` | `settled-depth-one-past-sha256` | REFUSED | `ACCEPTANCE_MISSING`, `STATEMENT_INVALID` | the acceptance's payload nested 65 arrays and objects deep, one past the limit: not one strict JSON statement, refused |
| `settled-empty-file-sha1` | `settled-empty-file-sha256` | REFUSED | `STATEMENT_INVALID` | an empty file: no line is refused, and there is no completion |
| `settled-encoding-invalid-utf8-sha1` | `settled-encoding-invalid-utf8-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, the same payload holding a byte that is not UTF-8: refused before it is read |
| `settled-encoding-overlong-in-payload-sha1` | `settled-encoding-overlong-in-payload-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, the same payload holding the overlong form C0 AF: not UTF-8, refused before it is read |
| `settled-encoding-surrogate-in-payload-sha1` | `settled-encoding-surrogate-in-payload-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, the exact in-toto envelope whose payload, a FAILED completion, holds a UTF-8-encoded surrogate (ED A0 80): not UTF-8, refused before it is read |
| `settled-encoding-utf16-bundle-sha1` | `settled-encoding-utf16-bundle-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, an exact v0.3 bundle whose envelope's payload is the FAILED completion in UTF-16 without a byte order mark: refused before it is read |
| `settled-encoding-utf16-other-payload-type-sha1` | `settled-encoding-utf16-other-payload-type-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, an envelope of payload type application/json whose payload is the FAILED completion in UTF-16 with a byte order mark: refused, nothing in it read |
| `settled-encoding-utf16be-sha1` | `settled-encoding-utf16be-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, the same payload in UTF-16 big-endian without a byte order mark: refused before it is read |
| `settled-encoding-utf16be-bom-sha1` | `settled-encoding-utf16be-bom-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, the same payload in UTF-16 big-endian with a byte order mark: refused before it is read |
| `settled-encoding-utf16le-sha1` | `settled-encoding-utf16le-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, the same payload in UTF-16 little-endian without a byte order mark: refused before it is read |
| `settled-encoding-utf16le-bom-sha1` | `settled-encoding-utf16le-bom-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, the exact in-toto envelope whose payload, a FAILED completion signed by the gate, is UTF-16 little-endian with a byte order mark: refused before it is read |
| `settled-encoding-utf32-bundle-sha1` | `settled-encoding-utf32-bundle-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, an exact v0.3 bundle whose envelope's payload is the FAILED completion in UTF-32 with a byte order mark: refused before it is read |
| `settled-encoding-utf32be-sha1` | `settled-encoding-utf32be-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, the same payload in UTF-32 big-endian without a byte order mark: refused before it is read |
| `settled-encoding-utf32be-bom-sha1` | `settled-encoding-utf32be-bom-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, the same payload in UTF-32 big-endian with a byte order mark: refused before it is read |
| `settled-encoding-utf32le-sha1` | `settled-encoding-utf32le-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, the same payload in UTF-32 little-endian without a byte order mark: refused before it is read |
| `settled-encoding-utf32le-bom-sha1` | `settled-encoding-utf32le-bom-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, the same payload in UTF-32 little-endian with a byte order mark: refused before it is read |
| `settled-encoding-utf8-bom-sha1` | `settled-encoding-utf8-bom-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, the same payload in UTF-8 after a byte order mark: refused before it is read |
| `settled-failed-codes-sorted-sha1` | `settled-failed-codes-sorted-sha256` | REFUSED | `NONCE_REUSED`, `TIME_INVALID` | a FAILED acceptance's codes are copied into the verdict, sorted |
| `settled-first-signature-sha1` | `settled-first-signature-sha256` | ACCEPTED | none | the acceptance line carries two signatures and only the first is the plane's: a valid first signature is enough |
| `settled-hostile-display-sha1` | `settled-hostile-display-sha256` | REFUSED | `ACCEPTANCE_MISMATCH`, `LEVEL_INSUFFICIENT`, `LEVEL_OVERCLAIMED`, `REPOSITORY_MISMATCH`, `STATEMENT_INVALID` | the completion claims a level holding an escape sequence, a carriage return and line feeds followed by a verdict word: refused, and the text report shows it as visible escapes with the real verdict alone on the last line |
| `settled-junk-base64-alone-sha1` | `settled-junk-base64-alone-sha256` | REFUSED | `ENVELOPE_INVALID`, `STATEMENT_INVALID` | a file of one line, the completion in the in-toto envelope with a non-alphabet character in its base64: refused, nothing in it read, and there is no completion |
| `settled-junk-base64-line-separator-sha1` | `settled-junk-base64-line-separator-sha256` | REFUSED | `ENVELOPE_INVALID` | the same with the line separator U+2028: not base64, nothing in it read |
| `settled-junk-base64-unicode-space-sha1` | `settled-junk-base64-unicode-space-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, the exact in-toto envelope whose base64 payload, a FAILED completion, has a no-break space U+00A0 after every 40 characters: only ASCII white space is removed, so it is not base64 and nothing in it is read |
| `settled-level-1-no-repository-id-sha1` | `settled-level-1-no-repository-id-sha256` | ACCEPTED | none | level 1 without the repository's numeric id: optional below level 2, the contract's id is not compared, accepted |
| `settled-level-1-wrong-repository-id-sha1` | `settled-level-1-wrong-repository-id-sha256` | REFUSED | `REPOSITORY_MISMATCH` | level 1 with a numeric repository id other than the contract's: when the id is given it is compared at every level, refused |
| `settled-level-2-no-repository-id-sha1` | `settled-level-2-no-repository-id-sha256` | REFUSED | `REPOSITORY_MISMATCH` | level 2 without the repository's numeric id: required at level 2, refused |
| `settled-line-escape-kept-sha1` | `settled-line-escape-kept-sha256` | ACCEPTED | none | the completion line writes a character of its keyid as a JSON escape: every line digest is over the exact bytes, never over the line written again |
| `settled-lookalike-bare-statement-sha1` | `settled-lookalike-bare-statement-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a bare FAILED acceptance spelling its predicate type PredicateType: refused, nothing in it read |
| `settled-lookalike-bundle-member-sha1` | `settled-lookalike-bundle-member-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED acceptance in a bundle whose envelope member is spelled DsseEnvelope: refused, nothing in it read |
| `settled-lookalike-double-underscore-sha1` | `settled-lookalike-double-underscore-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED acceptance in an envelope whose payload type member is spelled payload__type: refused, nothing in it read |
| `settled-lookalike-envelope-members-sha1` | `settled-lookalike-envelope-members-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED acceptance in an envelope whose members are spelled PayloadType, Payload and Signatures: refused, nothing in it read |
| `settled-lookalike-full-width-bundle-member-sha1` | `settled-lookalike-full-width-bundle-member-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED acceptance in a bundle whose envelope member is spelled in full-width letters (written as JSON escapes): only compatibility normalisation makes it dsseEnvelope; refused, nothing in it read |
| `settled-lookalike-full-width-low-line-sha1` | `settled-lookalike-full-width-low-line-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED acceptance in a bundle whose envelope member is spelled with a full-width low line (written as a JSON escape): refused |
| `settled-lookalike-full-width-member-sha1` | `settled-lookalike-full-width-member-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED acceptance in an envelope whose payload type member is spelled in full-width letters (written as JSON escapes), which compatibility normalisation makes payloadType: refused, nothing in it read |
| `settled-lookalike-hidden-bundle-sha1` | `settled-lookalike-hidden-bundle-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, an envelope holding a FAILED acceptance that also holds it again under dsse_envelope: refused, nothing in it read |
| `settled-lookalike-hidden-predicate-type-sha1` | `settled-lookalike-hidden-predicate-type-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, an envelope of a predicate type ZTIP does not know whose members also make a FAILED acceptance under predicate_type: refused, nothing in it read |
| `settled-lookalike-kelvin-sign-sha1` | `settled-lookalike-kelvin-sign-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, an unknown statement in the exact envelope with a member spelled with the Kelvin sign (written as a JSON escape): a member name outside printable ASCII, refused |
| `settled-lookalike-long-s-bundle-member-sha1` | `settled-lookalike-long-s-bundle-member-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED acceptance in a bundle whose envelope member is spelled with two long s letters (written as JSON escapes), which Unicode case folding makes dsseEnvelope: refused, nothing in it read |
| `settled-lookalike-long-s-signatures-sha1` | `settled-lookalike-long-s-signatures-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED acceptance in an envelope whose signatures member alone is spelled with a long s: refused, nothing in it read |
| `settled-lookalike-statement-in-bundle-sha1` | `settled-lookalike-statement-in-bundle-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, an exact v0.3 bundle whose envelope's statement is a FAILED completion spelling its predicate type predicate_type: refused, nothing in it read |
| `settled-lookalike-statement-in-bundle-upper-case-sha1` | `settled-lookalike-statement-in-bundle-upper-case-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, an exact v0.3 bundle whose envelope's statement is a FAILED completion spelling its predicate type PREDICATETYPE: refused, nothing in it read |
| `settled-lookalike-statement-in-envelope-sha1` | `settled-lookalike-statement-in-envelope-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, the exact in-toto envelope whose statement is a FAILED completion spelling its predicate type predicate_type: refused, nothing in it read |
| `settled-lookalike-statement-other-payload-type-sha1` | `settled-lookalike-statement-other-payload-type-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, an envelope of payload type application/json whose statement is a FAILED completion spelling its predicate type PredicateType: refused, nothing in it read |
| `settled-lookalike-upper-snake-members-sha1` | `settled-lookalike-upper-snake-members-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED acceptance in an envelope whose members are spelled PAYLOAD_TYPE, PAYLOAD and SIGNATURES: refused, nothing in it read |
| `settled-member-case-folded-sha1` | `settled-member-case-folded-sha256` | REFUSED | `ACCEPTANCE_MISSING`, `ENVELOPE_INVALID` | a line whose object gives two member names that are equal after case folding: refused |
| `settled-member-case-folded-in-payload-sha1` | `settled-member-case-folded-in-payload-sha256` | REFUSED | `ACCEPTANCE_MISSING`, `STATEMENT_INVALID` | the acceptance's payload gives two member names equal after case folding, note and Note: not one strict JSON statement, refused |
| `settled-member-case-folded-kelvin-sha1` | `settled-member-case-folded-kelvin-sha256` | REFUSED | `ACCEPTANCE_MISSING`, `ENVELOPE_INVALID` | a line whose object gives the member names k and the Kelvin sign (written as a JSON escape), equal after case folding and not carrier names: refused |
| `settled-member-duplicate-sha1` | `settled-member-duplicate-sha256` | REFUSED | `ACCEPTANCE_MISSING`, `ENVELOPE_INVALID` | a line whose object gives one member name twice, with the same value: not one strict JSON object, refused |
| `settled-no-carrier-empty-object-sha1` | `settled-no-carrier-empty-object-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, the empty JSON object: refused, never ignored |
| `settled-no-carrier-hyphenated-names-sha1` | `settled-no-carrier-hyphenated-names-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line whose member names are hyphenated (dsse-envelope, predicate-type): no reader takes them for carrier members, so the line has no carrier and is refused, never ignored |
| `settled-no-carrier-object-sha1` | `settled-no-carrier-object-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a strict JSON object with no carrier member: refused, never ignored |
| `settled-no-completion-sha1` | `settled-no-completion-sha256` | REFUSED | `STATEMENT_INVALID` | the enrollment and the acceptance lines only: no completion, so the receipt has no single reading |
| `settled-no-revocations-sha1` | `settled-no-revocations-sha256` | PARTIAL | none | no revocation list is given and nothing else is missing: partial without being asked for |
| `settled-no-tree-sha1` | `settled-no-tree-sha256` | INCOMPLETE | none | no tree is given: the subject is not compared, nothing refused, so the verdict is not accepted: not checked |
| `settled-non-ascii-name-combining-mark-sha1` | `settled-non-ascii-name-combining-mark-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED acceptance in an envelope whose payload type member holds a combining acute accent: refused |
| `settled-non-ascii-name-control-del-sha1` | `settled-non-ascii-name-control-del-sha256` | REFUSED | `ENVELOPE_INVALID`, `STATEMENT_INVALID` | the same with DEL U+007F at the end of the name: outside printable ASCII, refused, so there is no completion |
| `settled-non-ascii-name-control-hidden-sha1` | `settled-non-ascii-name-control-hidden-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED completion with a member deep in its predicate whose name ends in a tab: refused, nothing in it counted |
| `settled-non-ascii-name-control-nul-sha1` | `settled-non-ascii-name-control-nul-sha256` | REFUSED | `ENVELOPE_INVALID`, `STATEMENT_INVALID` | the passing completion, signed by the gate, with a member three objects deep in its predicate whose name ends in an escaped NUL: a control character, refused, so there is no completion |
| `settled-non-ascii-name-deep-sha1` | `settled-non-ascii-name-deep-sha256` | REFUSED | `ACCEPTANCE_MISSING`, `ENVELOPE_INVALID` | the passing acceptance with one more member three objects deep whose name holds a zero-width space, signed by the plane: every member name at every depth is printable ASCII, refused |
| `settled-non-ascii-name-dotless-i-sha1` | `settled-non-ascii-name-dotless-i-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, the exact in-toto envelope whose statement, a FAILED completion, spells its predicate type with the Turkic dotless i (written as a JSON escape): refused |
| `settled-non-ascii-name-dotless-i-signatures-sha1` | `settled-non-ascii-name-dotless-i-signatures-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED acceptance in an envelope whose signatures member is spelled with the Turkic dotless i: refused |
| `settled-non-ascii-name-dotted-i-bundle-sha1` | `settled-non-ascii-name-dotted-i-bundle-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, an exact v0.3 bundle whose statement, a FAILED completion, spells its predicate type with the Turkic dotted capital I (written as a JSON escape): refused |
| `settled-non-ascii-name-verification-material-sha1` | `settled-non-ascii-name-verification-material-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, an exact v0.3 bundle holding a FAILED completion whose verificationMaterial has a member name outside ASCII: refused, nothing in it read |
| `settled-non-ascii-name-zero-width-sha1` | `settled-non-ascii-name-zero-width-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, the exact in-toto envelope whose statement, a FAILED completion, spells its predicate type with a zero-width space inside: refused |
| `settled-non-ascii-value-read-sha1` | `settled-non-ascii-value-read-sha256` | ACCEPTED | none | the passing acceptance, signed by the plane, with one more predicate member whose value, not its name, holds characters outside ASCII (written as JSON escapes): read, accepted |
| `settled-number-not-finite-sha1` | `settled-number-not-finite-sha256` | REFUSED | `ACCEPTANCE_MISSING`, `STATEMENT_INVALID` | the acceptance's payload holding the number 1e400, which common parsers read as infinity: not one strict JSON statement, refused |
| `settled-one-empty-line-sha1` | `settled-one-empty-line-sha256` | REFUSED | `ENVELOPE_INVALID`, `STATEMENT_INVALID` | a file of one empty line: the empty line is refused, and there is no completion |
| `settled-other-receipt-future-sha1` | `settled-other-receipt-future-sha256` | REFUSED | `TIME_INVALID` | another receipt's FAILED acceptance is dated a second past the verifier's clock plus the five-minute skew: refused, and it cannot decide the tree |
| `settled-other-receipt-unsigned-sha1` | `settled-other-receipt-unsigned-sha256` | REFUSED | `SIGNATURE_INVALID` | bad input against REFUSED: another receipt whose acceptance is not signed by the plane refuses, it is not bad input |
| `settled-partial-asked-sha1` | `settled-partial-asked-sha256` | PARTIAL | none | no tree is given and an offline partial verdict is asked for: partial, never accepted |
| `settled-partial-full-pass-sha1` | `settled-partial-full-pass-sha256` | ACCEPTED | none | every input is given and an offline partial verdict is asked for: nothing is unchecked, so still accepted, never partial |
| `settled-payload-type-only-sha1` | `settled-payload-type-only-sha256` | REFUSED | `ENVELOPE_INVALID`, `STATEMENT_INVALID` | a file of one line holding only the in-toto payload type: refused, and there is no completion |
| `settled-payload-type-unit-separator-sha1` | `settled-payload-type-unit-separator-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED completion in an envelope whose payload type is the in-toto type followed by the unit separator U+001F: refused, nothing in it read |
| `settled-plane-codes-filtered-sha1` | `settled-plane-codes-filtered-sha256` | REFUSED | `ACCEPTANCE_MISMATCH`, `STATEMENT_INVALID`, `TIME_INVALID` | the plane's FAILED acceptance lists a verdict word among its codes: only reason codes are copied into the verdict |
| `settled-predicate-type-dotless-i-sha1` | `settled-predicate-type-dotless-i-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED completion whose predicate type spells intelligence with the dotless i U+0131: refused, nothing in it counted |
| `settled-predicate-type-dotted-capital-i-sha1` | `settled-predicate-type-dotted-capital-i-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED completion whose predicate type spells intelligence with the dotted capital I U+0130: refused, nothing in it counted |
| `settled-predicate-type-fi-ligature-sha1` | `settled-predicate-type-fi-ligature-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED acceptance whose predicate type spells verification with the fi ligature U+FB01: refused, nothing in it counted |
| `settled-predicate-type-file-separator-sha1` | `settled-predicate-type-file-separator-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED completion whose predicate type is followed by the file separator U+001C: refused, nothing in it counted |
| `settled-predicate-type-full-width-sha1` | `settled-predicate-type-full-width-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED completion whose predicate type begins with a full-width h U+FF48: refused, nothing in it counted |
| `settled-predicate-type-leading-space-hidden-sha1` | `settled-predicate-type-leading-space-hidden-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED completion whose predicate type has a space before it: refused, nothing in it counted |
| `settled-predicate-type-nul-sha1` | `settled-predicate-type-nul-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED completion whose predicate type is followed by an escaped NUL: refused, nothing in it counted |
| `settled-predicate-type-record-separator-sha1` | `settled-predicate-type-record-separator-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED acceptance whose predicate type is followed by the record separator U+001E: refused, nothing in it counted |
| `settled-predicate-type-st-ligature-sha1` | `settled-predicate-type-st-ligature-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED completion whose predicate type spells zerotrust with the st ligature U+FB06: refused, nothing in it counted |
| `settled-predicate-type-unit-separator-sha1` | `settled-predicate-type-unit-separator-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, the exact in-toto envelope whose statement, a FAILED completion, has its predicate type followed by the unit separator U+001F (written as an escape): refused, nothing in it counted |
| `settled-predicate-type-upper-case-hidden-sha1` | `settled-predicate-type-upper-case-hidden-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED completion whose predicate type is the known one in upper-case ASCII: not exactly a known type, refused, nothing in it counted |
| `settled-predicate-type-zero-width-space-sha1` | `settled-predicate-type-zero-width-space-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a FAILED completion whose predicate type is followed by a zero-width space U+200B: refused, nothing in it counted |
| `settled-public-good-no-root-sha1` | `settled-public-good-no-root-sha256` | INCOMPLETE | none | public-good without the Sigstore trusted root: the certificate is not verified, so not accepted: not checked |
| `settled-public-good-no-root-partial-sha1` | `settled-public-good-no-root-partial-sha256` | INCOMPLETE | none | public-good without the trusted root, with a partial verdict asked for: still not checked, never partial |
| `settled-revocation-line-in-receipt-sha1` | `settled-revocation-line-in-receipt-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, the vectors' revocation list exactly as it is: a revocation list is not a line of a receipt, refused |
| `settled-revocation-line-upper-case-sha1` | `settled-revocation-line-upper-case-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a revocation list whose predicate type is in upper-case ASCII, signed by the plane: refused |
| `settled-revocations-future-sha1` | `settled-revocations-future-sha256` | REFUSED | `TIME_INVALID` | the revocation list is dated a second past the verifier's clock plus the five-minute skew |
| `settled-revocations-non-ascii-name-sha1` | `settled-revocations-non-ascii-name-sha256` | REFUSED | `KEY_REVOKED` | the plane's revocation list has a member name outside ASCII: the list cannot be used, refused |
| `settled-revocations-stale-sha1` | `settled-revocations-stale-sha256` | PARTIAL | none | the revocation list is more than 7 days old at the verifier's clock |
| `settled-second-signature-sha1` | `settled-second-signature-sha256` | ACCEPTED | none | the acceptance line carries two signatures and only the second is the plane's: every signature entry is tried |
| `settled-two-completions-sha1` | `settled-two-completions-sha256` | REFUSED | `STATEMENT_INVALID` | the completion line written twice: two completions, so the receipt has no single reading, and no rule but R0 and R1 is run |
| `settled-two-enrollments-sha1` | `settled-two-enrollments-sha256` | REFUSED | `STATEMENT_INVALID` | the enrollment line written twice: two enrollments, so the receipt has no single reading, and no rule but R0 and R1 is run |
| `settled-unknown-line-refused-sha1` | `settled-unknown-line-refused-sha256` | REFUSED | `ENVELOPE_INVALID` | one more line, a statement of a type ZTIP does not know in the exact envelope, signed by the plane: a receipt holds only the line kinds the documents list, refused |
