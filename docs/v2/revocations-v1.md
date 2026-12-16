# Predicate: ZTIP key revocation list v1

Predicate type: `https://zerotrustintelligence.io/ztip/revocations/v1`
Version: 1.0.0. Additions that old readers can ignore keep `/v1`; any breaking change is
`/v2`.
Schema: [`schemas/v2/revocations-v1.schema.json`](../../schemas/v2/revocations-v1.schema.json).
Code: [`ztip/v2/revocations.py`](../../ztip/v2/revocations.py).
Status: ZTIP 2.0 development draft.
Informative only: this document carries no identifiers of its own. What it requires is
held by the numbered rules of [acceptance rules](acceptance-rules.md#the-rules) and the
statements of [the receipt file](receipt-file.md), which name what it defines.

## Purpose

The plane revokes gate keys (an operator revokes a developer machine's key in the console)
and its own level-2 witness key when it replaces it. A verifier learns of it from this list:
one in-toto statement in one DSSE envelope, signed by the plane's acceptance key, in a file of
one line ending in LF (`revocations.intoto.jsonl`). It is not a line of a receipt: a receipt
line holding it is refused (`ENVELOPE_INVALID`, [receipt file](receipt-file.md#lines), RF-12).
A verifier is given it as a separate input, fetched from the plane or carried beside the receipts. Rule
R3 reads it: a key revoked at or before the plane's `timeVerified` is `KEY_REVOKED`.

## Subject

Exactly one subject: `{"digest": {"sha256": "<hex>"}}`, the SHA-256 of the bytes of the
acceptance key of the plane that issued the list ([key algorithms](verifier.md#key-algorithms)).

## Fields

| Field | Required | Meaning |
|---|---|---|
| `plane` | yes | The plane that issued the list: an object with its `id`. |
| `plane.id` | yes | The plane that issued the list: the plane the verifier trusts, or R3 refuses the list. |
| `issuedOn` | yes | When the plane issued the list, on its own clock. A list issued before an acceptance's `timeVerified` cannot speak for that moment: R3 is then not checked. A list dated later than the verifier's clock plus five minutes is refused (`TIME_INVALID`), and one older than the maximum age at the verifier's clock is not counted (below). |
| `revoked` | yes | Every key the plane has revoked, each once, at most 4096. |
| `revoked[].keyId` | yes | The revoked key's id, `ed25519:SHA256:<hex>` or `ecdsa-p256:SHA256:<hex>` ([key algorithms](verifier.md#key-algorithms)), as the enrollment and the witness statement name keys. Never the id of a small-order or non-canonical key ([gate key](gate-key-v1.md#keys-never-to-be-enrolled)): a list that names one is refused `KEY_INVALID`. |
| `revoked[].revokedOn` | yes | From when the key no longer counts, no later than `issuedOn`. A plane that learns a key was compromised earlier writes the time of the compromise, so that receipts accepted after it stop counting. |
| `revoked[].reason` | yes | `compromised`, `retired`, `superseded` or `other`. Informational: every reason revokes. |

## What a verifier checks before it believes an entry

The file is at most 1 MiB and exactly one LF-terminated line; the line is one strict JSON
object; the line and its payload are UTF-8 JSON, and every member name in them is printable
ASCII ([receipt file](receipt-file.md#encoding-and-member-names), RF-9); the envelope's `payloadType` is exactly `application/vnd.in-toto+json`; it carries at
most `MAX_SIGNATURES` signature entries, as a receipt's envelope does; at least one
signature verifies under the plane's acceptance key (the trust anchor, never a key the list
names); the statement matches the schema; its subject is that key; its `plane.id` is the
expected plane; no key is listed twice; no `revokedOn` is after `issuedOn`; no key it names is
a small-order or non-canonical key. A list that fails any of these is refused (`KEY_REVOKED`:
the key's status is unknown; `KEY_INVALID` for a refused key), never ignored.

## How fresh the list is

A later list is better evidence than an earlier one: a plane can learn of a compromise only
after it happened, and when it does it revokes the key from the time of the compromise, which
may be before an acceptance it already signed. A list issued one second after an acceptance
says only that nothing was known against the key one second later; a list issued today can
name a compromise discovered after the acceptance. So the verifier measures the list against
its own clock, not only against the acceptance:

- a list dated later than the verifier's clock plus the five-minute skew is refused
  (`TIME_INVALID`): no honest plane issues a list from the future;
- a list older than the maximum age, measured against the verifier's clock, is not counted:
  "revocation not checked: list is N days old", and the verdict is at best `PARTIAL`. The
  maximum is 7 days unless the auditor sets another with `--revocation-max-age DAYS`;
- a key the list revokes at or before `timeVerified` is `KEY_REVOKED` whatever the list's age:
  a revocation, once signed, stays true.

The report always prints the list's issue time and its age at the verifier's clock
(`revocationList` in the JSON). A plane serves a fresh list at least daily, so that an auditor
with the default maximum always has one. Vectors: `settled-revocations-future-*` (refused) and
`settled-revocations-stale-*` (`PARTIAL`).

Without a list the verifier says "revocation not checked" and the verdict is `PARTIAL`, never
`ACCEPTED`. On a certificate route no plane-enrolled key signed the completion, but the list
is still required and read, so that "revocation not checked" means the same on every route.
The plane's acceptance key itself is not revoked by this list: a plane that loses that key
needs a rotation statement signed by the old and the new key, outside this predicate.
