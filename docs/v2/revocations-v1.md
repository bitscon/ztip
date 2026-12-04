# Predicate: ZTIP key revocation list v1

Predicate type: `https://zerotrustintelligence.io/ztip/revocations/v1`
Version: 1.0.0. Additions that old readers can ignore keep `/v1`; any breaking change is
`/v2`.
Schema: [`schemas/v2/revocations-v1.schema.json`](../../schemas/v2/revocations-v1.schema.json).
Code: [`ztip/v2/revocations.py`](../../ztip/v2/revocations.py).
Status: ZTIP 2.0 development draft.

## Purpose

The plane revokes gate keys (an operator revokes a developer machine's key in the console)
and its own level-2 witness key when it replaces it. A verifier learns of it from this list:
one in-toto statement in one DSSE envelope, signed by the plane's acceptance key, in a file of
one line ending in LF (`revocations.intoto.jsonl`). It is not a line of a receipt; a verifier
is given it as a separate input, fetched from the plane or carried beside the receipts. Rule
R3 reads it: a key revoked at or before the plane's `timeVerified` is `KEY_REVOKED`.

## Subject

Exactly one subject: `{"digest": {"sha256": "<hex>"}}`, the SHA-256 of the raw 32-byte
Ed25519 acceptance public key of the plane that issued the list.

## Fields

| Field | Required | Meaning |
|---|---|---|
| `plane` | yes | The plane that issued the list: an object with its `id`. |
| `plane.id` | yes | The plane that issued the list; it must be the plane the verifier trusts. |
| `issuedOn` | yes | When the plane issued the list, on its own clock. A list issued before an acceptance's `timeVerified` cannot speak for that moment: R3 is then not checked. |
| `revoked` | yes | Every key the plane has revoked, each once, at most 4096. |
| `revoked[].keyId` | yes | `SHA256:<hex>` of the revoked key's raw public key, as the enrollment and the witness statement name keys. |
| `revoked[].revokedOn` | yes | From when the key no longer counts, no later than `issuedOn`. A plane that learns a key was compromised earlier writes the time of the compromise, so that receipts accepted after it stop counting. |
| `revoked[].reason` | yes | `compromised`, `retired`, `superseded` or `other`. Informational: every reason revokes. |

## What a verifier checks before it believes an entry

The file is at most 1 MiB and exactly one LF-terminated line; the line is one strict JSON
object; the envelope's `payloadType` is exactly `application/vnd.in-toto+json`; at least one
signature verifies under the plane's acceptance key (the trust anchor, never a key the list
names); the statement matches the schema; its subject is that key; its `plane.id` is the
expected plane; no key is listed twice; no `revokedOn` is after `issuedOn`. A list that fails
any of these is refused (`KEY_REVOKED`: the key's status is unknown), never ignored.

Without a list the verifier says "revocation not checked" and the verdict is `PARTIAL`, never
`ACCEPTED`. On a certificate route no plane-enrolled key signed the completion, but the list
is still required and read, so that "revocation not checked" means the same on every route.
The plane's acceptance key itself is not revoked by this list: a plane that loses that key
needs a rotation statement signed by the old and the new key, outside this predicate.
