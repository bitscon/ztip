# ZTIP 2.0 offline receipt verifier

Status: ZTIP 2.0 development draft. Code: [`ztip/v2/command.py`](../../ztip/v2/command.py)
(the command), [`ztip/v2/verify.py`](../../ztip/v2/verify.py) (the report),
[`ztip/v2/signatures.py`](../../ztip/v2/signatures.py) (Ed25519 over DSSE),
[`ztip/v2/certificates.py`](../../ztip/v2/certificates.py) (level 2 certificate routes),
[`ztip/v2/revocations.py`](../../ztip/v2/revocations.py) (the revocation list). Tests:
[`tests/test_v2_verify_receipt.py`](../../tests/test_v2_verify_receipt.py),
[`tests/test_v2_signatures.py`](../../tests/test_v2_signatures.py). Test vectors, one signed
receipt for every passing level and route and every reason code with the exact flags that
judge it: [`vectors/v2/`](../../vectors/v2/).

`ztip verify-receipt` judges one receipt file against the acceptance rules
([acceptance rules](acceptance-rules.md)) with the one verdict function. It never uses the
network and writes nothing but its report to standard output (errors to standard error).
Install it from the public package index pinned by hash, never from the party being audited
(README, "Verifying a ZTIP 2.0 receipt").

## Inputs

| Flag | Required | What |
|---|---|---|
| `RECEIPT` | yes | The receipt file, `receipt-<tree>.intoto.jsonl`. Read up to its size cap plus one byte; a larger file is refused with `RECEIPT_TOO_LARGE`, never read whole. |
| `--plane-id` | yes | The plane the verifier trusts (`urn:uuid:...`). |
| `--plane-key`, `--plane-key-id` | yes | The plane's acceptance public key (PEM `PUBLIC KEY`, or base64 of the raw 32 bytes) and its id `SHA256:<hex>`, written down apart from the plane at install. The file must be that key, or the command stops (exit 2). |
| `--repository`, `--repository-uri`, `--repository-id` | name and address yes; id at level 2 | The repository being judged. |
| `--contract FILE` | no, repeatable | Contract versions, the exact bytes the plane serves. Which one is current comes from the plane's signed acceptance. |
| `--tree HEX` | no | The tree being judged, computed from your own clone (`git rev-parse <commit>^{tree}`). Without it R6 is not checked. The command never runs git. |
| `--commit HEX` | no | Level 2: a commit you hold whose tree is the tree being judged. Optional: the acceptance records the certificate's commit ([acceptance rules](acceptance-rules.md#the-commit-at-level-2-and-pull-requests)). |
| `--witness-key`, `--witness-key-id` | on the `plane-witnessed` route | The plane's level-2 witness public key and its id, as for the acceptance key. It must not be the acceptance key. |
| `--sigstore-root FILE` | on the `public-good` route | Sigstore's public-good trusted root (`trusted_root.json`), fetched on an online machine and carried in. |
| `--revocations FILE` | no | The plane's signed revocation list ([revocations](revocations-v1.md)). Without it, revocation is not checked and the verdict is at best `PARTIAL`. |
| `--check-output ID=FILE` | no, repeatable | A kept check output to compare with its digest (R25). |
| `--other-receipt FILE` | no, repeatable | Other receipts for the same tree and repository (R23). Each one's acceptance line must be signed by the plane's acceptance key, or the command stops. |
| `--now TIME` | no | The verifier's clock, RFC 3339 UTC. Default: this machine's clock. |
| `--partial` | no | Ask for an offline partial verdict: what was not given is listed and the verdict is `PARTIAL`, never `ACCEPTED`. |
| `--json` | no | Print the report as JSON. |

## Output

One line per rule (`ok`, `REFUSED [codes]`, `not checked`) with its detail; the level and
the signing route; which key or certificate signed each line; the covered enforcement
window ("enforcement covered ... to ... (33 min 38 s)", or that the contract does not require
it); the verdict line; and NOT CHECKED: every rule that was not checked, with why, then what
no receipt shows at that level and route. `--json` gives the same as one object: `verdict`,
`exitCode`, `level`, `route`, `plane`, `timeVerified`, `tree`, `enforcement`, `window`,
`codes`, `signers`, `rules`, `notChecked`, `limits`. Every value taken from a statement is
printed as one escaped line, so a receipt can never print a line that looks like a verdict.

## Exit codes

| Exit | Verdict | Means |
|---|---|---|
| 0 | `ACCEPTED` | every rule held and nothing was left unchecked |
| 1 | `REFUSED` | a rule refused, or the issuer or the plane said `FAILED` |
| 2 | bad input | a file could not be read, a key file is not the key its id names, a flag is malformed |
| 3 | `INCOMPLETE` | something that must be checked was not: an input was not given, or a route this verifier cannot check yet |
| 4 | `PARTIAL` | only the revocation list was left out, or anything else when `--partial` was given |

## Signatures and roles

Every signature ZTIP defines is Ed25519 over DSSE's pre-authentication encoding, verified
with the `cryptography` package. A line is valid for its role when at least one of its
signatures verifies under the role's key; other signatures are ignored; the `keyid` is
never read. Which key may sign which line:

| Line | Signed by |
|---|---|
| enrollment | the plane's acceptance key |
| completion, binding `plane-enrollment` (early warning, level 1) | the gate key the verified enrollment names, which must not be one of the plane's own keys |
| completion, binding `plane-witnessed` | the plane's level-2 witness key |
| completion, binding `oidc-certificate` | a short-lived certificate, in a Sigstore bundle |
| witness | the plane's level-2 witness key |
| acceptance | the plane's acceptance key |
| revocation list (a separate file) | the plane's acceptance key |

A valid signature by another role is refused (`SIGNATURE_INVALID`).

## What each route checks, and what it does not

| Route | Checked | Not checked, and why |
|---|---|---|
| Gate key (early warning, level 1) | Every signature under the plane's acceptance key and the enrolled gate key; the enrollment's window and the gate key's revocation at `timeVerified`; every other rule | Whether the plane is honest (it is a trust root by construction below level 2); at early warning, that anyone but the developer's account signed |
| `plane-witnessed` | The witness key's signatures on the completion and the witness line, the plane's on the acceptance; the witness key's revocation; the witnessed claims by R7 and R26 to R31 | The build's identity independently of the plane: the plane checked the build's token, and the receipt carries the plane's word for it |
| `public-good` | Certificate chain, signed certificate timestamp, log entry (inclusion proof, checkpoint and promise) and signature, by the Sigstore library (`ztip[sigstore]`); then ZTIP's own payload type, statement, subject and certificate rules on the same certificate | Revocations in the trust root since the snapshot the verifier was given. Without the library or the trust root the signature is not checked and the verdict is `INCOMPLETE` |
| `github` | The certificate's claims are read and judged by the rules; nothing about the bundle is verified | The certificate chain and the signed timestamp: GitHub's own instance writes timestamp-only bundles, which the Python Sigstore library cannot verify, and this package does not verify certificates or timestamps itself. The verdict is `INCOMPLETE` ("not checked: needs the timestamp-capable helper") until that helper exists |

On every route the verdict also never shows whether the checks test anything useful,
failed receipts never submitted to the plane, or merges that bypassed the plane's check.
