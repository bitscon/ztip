# Predicate: ZTIP gate-key enrollment v1

Predicate type: `https://zerotrustintelligence.io/ztip/gate-key/v1`
Version: 1.0.0.
Schema: [`schemas/v2/gate-key-v1.schema.json`](../../schemas/v2/gate-key-v1.schema.json).
Status: ZTIP 2.0 development draft.

## Purpose

The enrollment statement is line 1 of a receipt at `early-warning` and `level-1`. The plane
signs it with its acceptance key. It binds a gate's public key (Ed25519 or ECDSA P-256, the
gate's choice: [key algorithms](verifier.md#key-algorithms)) to the repositories that gate
may issue completions for, and to the highest level it may claim, so that the
gate can choose neither for itself. A verifier takes the gate's public key from this line,
trusting it because the plane signed it. At `level-2` there is no line 1: the platform
certificate does this job.

An X.509 certificate is the usual way to bind a key to an identity. ZTIP uses an in-toto
statement instead so that a receipt has one format and one verifier, and a single-tenant
plane needs no certificate authority.

## Subject

Exactly one subject: `{"digest": {"sha256": "<hex>"}}`, the SHA-256 of the key's bytes
(`key.publicKey` decoded); R5 refuses any other than the SHA-256 of `key.publicKey`. Other digest algorithms
beside `sha256` are ignored.

## Fields

| Field | Required | Meaning |
|---|---|---|
| `gate` | yes | The gate this key belongs to. |
| `gate.id` | yes | The gate id, restricted characters ([identifiers](identifiers.md)). R7 refuses a completion whose `issuer.id` is not `zti-gate:` followed by this id. |
| `key` | yes | The public key. |
| `key.algorithm` | yes | `ed25519` or `ecdsa-p256` ([key algorithms](verifier.md#key-algorithms)). |
| `key.publicKey` | yes | The key's bytes in the one form its algorithm takes (an Ed25519 key's raw bytes, a P-256 key's SubjectPublicKeyInfo), standard base64 with padding. Never a key the [key algorithms](verifier.md#key-algorithms) table refuses (below): R2 refuses it `KEY_INVALID`. |
| `key.keyId` | yes | `key.algorithm`, `:SHA256:` and the subject digest (`ed25519:SHA256:<hex>` or `ecdsa-p256:SHA256:<hex>`): the id names the key's algorithm (VF-20). A `keyid` in a DSSE envelope only narrows the search for a key; it never decides. |
| `repositories` | yes | The repository names this key may issue completions for, restricted characters. R7 refuses a completion whose `repository.name` is not one of them. |
| `ceiling` | yes | `early-warning` or `level-1`: the highest level a completion signed by this key may claim (R8). An enrolled key never reaches `level-2`. |
| `posture` | with ceiling `level-1` | The result of the separate-account check the plane relied on. |
| `posture.result` | yes, in the block | `PASSED` or `FAILED`. Anything but `PASSED` makes the ceiling `early-warning` whatever `ceiling` says (R8). |
| `posture.checkedOn` | yes, in the block | When the posture was last checked. |
| `posture.reportDigest` | no | `{"sha256": ...}` of the posture report. |
| `plane` | yes | The plane that enrolled the key. |
| `plane.id` | yes | The plane's stable id, `urn:uuid:...`: the plane the verifier trusts, or R7 refuses. |
| `validFrom` | yes | Start of the enrollment's validity. |
| `validUntil` | yes | End of the enrollment's validity. Ninety days after `validFrom` by default; renewed with proof of possession. Judged at the plane's `timeVerified`, never at a time the gate wrote: outside the window the key is refused `KEY_EXPIRED` (R3). |
| `issuedOn` | yes | When the plane signed this enrollment; no later than `timeVerified` (R3). |

Times are RFC 3339, UTC, `Z` suffix. Unknown fields are ignored.

## Keys never to be enrolled

A plane MUST NOT enroll a small-order or non-canonical Ed25519 public key. [GK-1] A verifier
MUST refuse one wherever a key is loaded or named. [GK-2] With a small-order key enrolled (the
identity point's encoding, for one), the signature made of the identity's encoding and 32
zero bytes verifies for any message under RFC 8032's check, and common Ed25519 libraries
accept such a key; a non-canonical encoding (a y coordinate at or above 2^255 - 19, or
x = 0 with the sign bit set) names a point that has another encoding, so a second key id would
stand for the same key. The refused encodings are a fixed table, not curve arithmetic:
[`ztip/v2/keys.py`](../../ztip/v2/keys.py) lists the eight small-order encodings (with its
sources) and enumerates every non-canonical one. A plane-signed enrollment that names one
is refused `KEY_INVALID` (R2) and the key is never used; a revocation list that names one by
its id is refused `KEY_INVALID` (R3); as a verifier's own trust-anchor file it is bad input.
The vectors `refuse-key-invalid-*` enroll the identity point.

What a verifier refuses of a P-256 key (a point that is not on the curve, among others) is
in the [key algorithms](verifier.md#key-algorithms) table (VF-17, VF-18). A plane MUST NOT
enroll a P-256 key that a verifier refuses there (an alias encoding of a valid point, such as
the hybrid forms, another bit-string header or a coordinate written plus p, as much as a
point off the curve), MUST take as the proof of possession of a P-256 key only a signature
in its one form (VF-19, low S) that the key verifies over its challenge, never the high-S
twin of one, and MUST sign every line it signs with a P-256 key in that form. [GK-6] The
rest of this section is about Ed25519.

A table cannot catch a mixed-order key: an honest key plus a small-order component, whose
encoding is canonical and not one of the eight. So an enrolling plane MUST generate or accept
only keys in the prime-order subgroup. [GK-3] An enrolling plane MUST require proof of
possession at enrollment (a signature by the key over the plane's enrollment challenge).
[GK-4] A verifier refuses the known small-order encodings and every non-canonical encoding
(GK-2). A verifier that can test subgroup membership with its library SHOULD refuse a
mixed-order key. [GK-5] The reference verifier does not test it: it holds no curve
arithmetic, and says so in its [known limits](verifier.md#known-limits).

## Worked example

[`examples/v2/gate-key-level-1.json`](../../examples/v2/gate-key-level-1.json), line 1 of the
worked receipts. Its public key is the published test-vector key from RFC 8032 section 7.1,
TEST 1, which also signs the worked completions: a test-only value, never to be enrolled
anywhere.
