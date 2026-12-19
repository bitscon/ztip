# ZTIP 2.0 offline receipt verifier

Status: ZTIP 2.0 development draft. Code: [`ztip/v2/command.py`](../../ztip/v2/command.py)
(the command), [`ztip/v2/verify.py`](../../ztip/v2/verify.py) (the report),
[`ztip/v2/signatures.py`](../../ztip/v2/signatures.py) (Ed25519 and ECDSA P-256 over DSSE),
[`ztip/v2/certificates.py`](../../ztip/v2/certificates.py) (level 2 certificate routes),
[`ztip/v2/revocations.py`](../../ztip/v2/revocations.py) (the revocation list),
[`ztip/v2/display.py`](../../ztip/v2/display.py) (the one output function),
[`ztip/v2/keys.py`](../../ztip/v2/keys.py) (keys a verifier refuses). Tests:
[`tests/test_v2_verify_receipt.py`](../../tests/test_v2_verify_receipt.py),
[`tests/test_v2_signatures.py`](../../tests/test_v2_signatures.py),
[`tests/test_v2_report_and_input_safety.py`](../../tests/test_v2_report_and_input_safety.py). Test vectors, one signed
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
| `--plane-id` | yes | The plane the verifier trusts: `urn:uuid:` and a UUID in lower-case hexadecimal with its hyphens, exactly as the plane writes it. Any other value (another letter case, braces, white space, the bare UUID) is bad input (exit 6), never compared and never a refusal. Vector `settled-plane-id-upper-case-*`. |
| `--plane-key`, `--plane-key-id` | yes | The plane's acceptance public key (PEM `PUBLIC KEY`, or base64 of the key's bytes) and its id, `ed25519:SHA256:<hex>` or `ecdsa-p256:SHA256:<hex>` ([key algorithms](#key-algorithms)), written down apart from the plane at install. A file that is not that key, its algorithm included, stops the command (exit 6). A key file MUST hold exactly one key: one PEM `PUBLIC KEY` block, or one line of base64 of the key's bytes, with nothing before or after it but white space, which here means space, tab, CR and LF only (a no-break space, U+0085 or any other Unicode space is text); its lines end in LF or CR LF, never CR alone; a second PEM block, the same block twice, any other character before or after it, or CR-only line ends is bad input (exit 6). [VF-7] The raw key's one line is base64 in the one form of RF-2: the unused bits of its last character are zero, as in the PEM block. The PEM block is exactly the line `-----BEGIN PUBLIC KEY-----`, then the key in base64 (the one form of RF-2) in lines of 64 characters, the last one 64 or fewer, then the line `-----END PUBLIC KEY-----`, every line before that last one ending in LF or CR LF: no empty line, no header line, no white space inside or at the end of a line of the block. The base64 decodes to the SubjectPublicKeyInfo of a key of one of the two algorithms, in the one form the [key algorithms](#key-algorithms) table gives. A block in any other form (an empty line after the first line or before the last, a header such as `Proc-Type`, a space or tab inside the base64, a base64 line of another length) is bad input (exit 6), checked by the verifier itself before any library reads the key. Vectors `settled-key-file-*`. |
| `--repository`, `--repository-uri`, `--repository-id` | name and address yes; id at level 2 | The repository being judged. Below level 2 the id is optional: without it the contract's repository id is not compared, and the report says the repository was not checked by its numeric id (`repository not checked by its numeric id` in `limits`). At level 2 a missing id is refused (`REPOSITORY_MISMATCH`). An id that is given is compared at every level. Vectors `settled-level-1-no-repository-id-*` (whose `limits` line the conformance runner checks), `settled-level-1-wrong-repository-id-*` and `settled-level-2-no-repository-id-*`. |
| `--contract FILE` | no, repeatable | Contract versions, the exact bytes the plane serves. Which one is current comes from the plane's signed acceptance. Every contract text given is judged, not only the one the receipt names: one for another repository is refused (R7), one not in its form is refused (R0). |
| `--tree HEX` | no | The tree being judged, computed from your own clone (`git rev-parse <commit>^{tree}`). Without it R6 is not checked. The command never runs git. |
| `--commit HEX` | no | Level 2: a commit you hold whose tree is the tree being judged. Optional: the acceptance records the certificate's commit ([acceptance rules](acceptance-rules.md#the-commit-at-level-2-and-pull-requests)). |
| `--witness-key`, `--witness-key-id` | on the `plane-witnessed` route | The plane's level-2 witness public key and its id, as for the acceptance key. The acceptance key given as the witness key is bad input (exit 6), and so is one of the two without the other. Both left out on the `plane-witnessed` route: the witness line is not checked and the verdict is at best `INCOMPLETE` (`PARTIAL` with `--partial`), never a refusal. |
| `--sigstore-root FILE` | on the `public-good` route | Sigstore's public-good trusted root (`trusted_root.json`), fetched on an online machine and carried in. It is held to the [trusted root profile](#the-sigstore-trusted-root) (VF-5): a file in any other form is bad input (exit 6). Its entries are only compared with the [pinned trusted root](#the-pinned-trusted-root) (VF-9), never trusted on their own: a file naming any other authority or log key, or widening a window, verifies nothing (`ENVELOPE_INVALID`, stage 2). |
| `--sigstore-test-instance` | for the vectors only | Also pin the test-only stand-in instance the vectors are signed by (VF-9). Never for a real receipt: the stand-in's private keys are published with the vectors. |
| `--revocations FILE` | no | The plane's signed revocation list ([revocations](revocations-v1.md)). Without it, revocation is not checked and the verdict is at best `PARTIAL`. |
| `--revocation-max-age DAYS` | no | The oldest revocation list that counts, in whole days at the verifier's clock (0 to 36500; default 7). An older list gives "revocation not checked: list is N days old" and `PARTIAL`. |
| `--check-output ID=FILE` | no, repeatable | A kept check output to compare with its digest (R25). The same check id twice is bad input. |
| `--other-receipt FILE` | no, repeatable | Other receipts for the same tree and repository (R23). Each one counts only when its acceptance line is signed by the plane's acceptance key; one that is not, or that is over a receipt's caps (its bytes or its lines), refuses the verdict (`SIGNATURE_INVALID`, `RECEIPT_TOO_LARGE`), and one for another tree or another repository conflicts (`CONFLICTING_RECEIPTS`): it is never left out. |
| `--previous-receipt FILE` | no | The receipt holding the repository's previous acceptance, the one this acceptance's chain link names (R32). Read as another receipt is: only its acceptance line, signed by the plane's acceptance key in force at its seq. Without it the link of a seq above 0 is not checked: `link not checked` in `limits`, and the verdict is at best `PARTIAL` (AR-20). |
| `--key-history FILE` | no, repeatable | The plane's key history for the repository, one file for each era, in any order, or the histories of more than one era in one file (AC-16, AC-17), each oldest first (the order of the files and of their lines never changes a verdict, AC-5), in the form [key changes](acceptance-v1.md#key-changes) gives. The plane serves each era's history, the current era's and each ended era's as archived (AC-16): give every era's from the receipt's own era up to the era of the key you pin. An era below the first era the history holds is not given: no signature there is checked, save that an acceptance at or above a break of the line that ends that era is still refused (AC-12), `key history before era F not given, signatures in it not checked` is in `limits` and the verdict is at best `PARTIAL` (AC-18). The verifier walks it from `--plane-key`, which may be any key of it after its last chain break (AC-5, AC-12), and judges each line under the key in force at its position, era and seq (AC-4, AC-12); a chain break it holds starts a new era of the chain, shown in `limits` (AC-11 to AC-13, AC-15), and a break whose new key no walk back from the pinned key reaches is untrusted wherever it sits, refused `CHAIN_BREAK_UNTRUSTED` and never weighed (AC-14); what a retired key signed counts only when anchored (AC-7, AC-8, `--anchor-receipt`). At most `MAX_KEY_HISTORY_BYTES` bytes and `MAX_KEY_CHANGES` lines a file, `MAX_KEY_CHANGES` records an era over every file, and `MAX_KEY_HISTORY_TOTAL_BYTES` bytes and `MAX_KEY_HISTORY_TOTAL_LINES` lines over every file given, a file given twice counted twice, all checked as the files are read, before any line is parsed (AC-17). A history that cannot be used is refused at stage 5, and one given with no acceptance line is not weighed (R22.signature); a fork it shows is refused at stage 7 (AC-6, R23, R32). Without the history, `--plane-key` is taken as in force at every seq, the genesis included, and `key changes not followed` is in `limits` whatever the seq (AC-5): pin the newest key and give the history. |
| `--anchor-receipt FILE` | no, repeatable | The receipts holding the anchoring path of an acceptance signed by a retired key, in any order: which seqs the path holds is AC-7's ([anchoring](acceptance-v1.md#anchoring-what-a-retired-key-signed)). Each is read as another receipt is (AR-19, AR-25), and one that cannot count refuses the verdict (R32, stage 7). What a path that is not whole does to the verdict and the limits is AR-20's and AR-26's. |
| `--now TIME` | no | The verifier's clock, RFC 3339 UTC, in the years 1970 to 9999; any other value is bad input. Default: this machine's clock. Every age and difference from it is computed without overflow. |
| `--partial` | no | Ask for an offline partial verdict. It changes only how an otherwise incomplete verdict is reported: what was not given is listed and a verdict that would be `INCOMPLETE` is `PARTIAL` instead. A receipt with nothing refused and nothing unchecked is still `ACCEPTED` (exit 0); a certificate that could not be verified stays `INCOMPLETE` (AR-9, AR-11; vector `settled-partial-full-pass-*`). |
| `--json` | no | Print the report as JSON. Every exit prints one JSON object then: the report, or `{"verdict": "BAD_INPUT", ...}` (exit 6) or `{"verdict": "INTERNAL_ERROR", ...}` (exit 5). |
| `--debug` | no | On an internal error, print the traceback to standard error. |
| `-h`, `--help`, `--version` | no | Print the help or the version and exit 6: there is no verdict, and 0 means `ACCEPTED` only. An argument the command line cannot be read with is bad input beside them ([the command line](#the-command-line)). The help's first line begins `usage:`; the version is one line, the program's name, a space and its version, and does not begin `usage:`. They may be given more than once and beside each other: the help prints when `-h` or `--help` is given at all, else the version. |

Every flag is spelled out: no abbreviation is accepted (`--part` is not `--partial`), a
single-valued flag given twice is bad input (even with the same value: a second
`--plane-key` never replaces the first), and an unknown flag or a second receipt is bad
input. Only `--contract`, `--check-output`, `--other-receipt`, `--anchor-receipt` and `--key-history` repeat, and the printing
flags `-h`, `--help` and `--version`, which may be given more than once.

Every path names a regular file once symbolic links are followed, or it is bad input. It is
opened without blocking and read only up to its cap plus one byte: a FIFO, a socket, a
directory, a device, a dangling or looping link is bad input, and nothing waits for a writer.

### Bad input or REFUSED

Bad input (exit 6) is anything wrong with what the auditor supplies about themselves: the
flags and their values (a `--plane-id`, a key id, a repository id or a tree that is not in
its form), the paths, and the anchor files (the plane's and the witness's key files, the
Sigstore trusted root), including an anchor file over its cap, holding a small-order key, or
not in its form (VF-5, VF-7).
A trusted root in its form that names an authority or log key not pinned, or widens a pinned
window, is not bad input: what it would anchor is the receipt's signature, and the completion
is refused at stage 2 (VF-9).
REFUSED (exit 1) is anything about the receipt, the contract, the revocation list, the check
outputs or the other receipts, their sizes included: an over-cap receipt or other receipt is
`RECEIPT_TOO_LARGE`, an over-cap contract is refused by R0, an over-cap revocation list by
R3, an over-cap check output by R25, another receipt without a plane-signed acceptance
line by R23 (`SIGNATURE_INVALID`), a previous receipt in the same way by R32, and a key
history over its caps by R22.signature (`KEY_INVALID`). An over-cap key file is bad input;
an over-cap receipt is refused. The vector `settled-other-receipt-unsigned` shows the line.

## The command line

The command line is part of the protocol surface. A verifier MUST accept each command-line
input only in the form the table below gives, and MUST answer each input that is missing,
given twice, not in its form, or for another tree, repository or plane as the table says,
with the same outcome, the same stage and the same code; no input it is given is ever left
out or ignored without that showing in the verdict. [VF-15]

These hold for every input:

- A flag's value is the next argument or follows `=` in the same argument
  (`--tree=<hex>`). An empty value, or a next argument that begins with `-`, is bad input
  (exit 6): a value that is meant to begin with `-` is written with `=`.
- A single-valued flag given twice is bad input, even with the same value; only
  `--contract`, `--check-output`, `--other-receipt`, `--anchor-receipt` and `--key-history` repeat. Flags are written in full:
  an abbreviation (`--tre`) is an unknown flag, bad input.
- The printing flags `-h`, `--help` and `--version` are no single-valued flags: each may be
  given more than once, and beside each other. The help prints when `-h` or `--help` is given
  at all; otherwise the version prints.
- `--` ends the options: every argument after it is the receipt, whatever it begins with
  (`--json`, `--debug` and `--` after it are the receipt's name, never a switch), so exactly
  one argument follows it: nothing after it, or a second argument (a second receipt), is bad
  input. Before
  `--`, an argument that begins with `-` is a flag: one that is no flag of the table (`-`,
  `-1`, `-x`) is bad input, never a receipt. A receipt whose name begins with `-`
  is given after `--`, or as `./-1`.
- `-h`, `--help` and `--version` act only once every argument is read: an argument the
  command line cannot be read with (an unknown or abbreviated flag, a flag without its value,
  a switch with a value, a single-valued flag twice, a second receipt, nothing after `--`, an
  argument before `--` that begins with `-` and is no flag) is bad input beside them too, one
  JSON object under `--json`. With none of these they print their text and exit 6, whatever
  is missing and whatever a value holds: no value is held to its form and no file is read.
- Every value given is held to its form whatever the route: a key, a trusted root or a
  revocation list given where the route does not need it is still read and still bad
  input when it is not in its form.
- Bad input is decided before stage 1 and names no code. The stages and codes below are
  those of the [acceptance rules](acceptance-rules.md#the-stage-order).

| Input | Its one accepted form | Missing | Twice | Not in its form | For another tree, repository or plane |
|---|---|---|---|---|---|
| `RECEIPT` | a path to a regular file | bad input | bad input (a second receipt) | not a regular file: bad input; over the receipt's caps: `RECEIPT_TOO_LARGE` (R1, stage 1); not a receipt: `ENVELOPE_INVALID` or `STATEMENT_INVALID` (stages 1 to 4) | refused, never accepted: another tree is `SUBJECT_MISMATCH` (R6, stage 7) against `--tree`, and its contract is not one given (`CONTRACT_UNKNOWN`, stage 7) or another repository's (`REPOSITORY_MISMATCH`, R7, stage 6); another repository is `ACCEPTANCE_MISMATCH` (R22, stage 6) |
| `--plane-id` | `urn:uuid:` and a lower-case UUID | bad input | bad input | bad input | another plane: refused at stage 5 (with the vectors' list, `KEY_REVOKED`, R3) |
| `--plane-key`, `--plane-key-id` | one key file and its id, in the forms the inputs above give, the id the key's own | bad input | bad input | bad input, and so is a key that is not the one its id names | a key pair of another plane: no line verifies (`SIGNATURE_INVALID`, R2, stage 5), nor does the revocation list (`KEY_REVOKED`, R3, stage 5) |
| `--repository` | a `repositoryName` ([identifiers](identifiers.md)) | bad input | bad input | bad input | `REPOSITORY_MISMATCH` (R7, stage 6) |
| `--repository-uri` | an `httpsUri` ([identifiers](identifiers.md)) | bad input | bad input | bad input | `REPOSITORY_MISMATCH` (R7, stage 6) and `ACCEPTANCE_MISMATCH` (R22, stage 6) |
| `--repository-id` | decimal digits, as the platform's numeric id | below level 2: the contract's id is not compared (`limits`); at level 2: `REPOSITORY_MISMATCH` (R7, stage 6) | bad input | bad input | `REPOSITORY_MISMATCH` (R7) and `ACCEPTANCE_MISMATCH` (R22), stage 6 |
| `--contract` | a path to a regular file; repeats | `POLICY_NOT_PUBLISHED` (R10, stage 7) | the same text twice is one text | over its cap or not a contract: `CONTRACT_INVALID` (R0, stage 4) | another repository's, beside the right one or alone: `REPOSITORY_MISMATCH` (R7, stage 6); a level-1 contract where a level-2 one is named: `REPOSITORY_MISMATCH` (R7, stage 6) |
| `--tree` | lower-case hex, as long as the object format's ids | R6 not checked: at best `INCOMPLETE` | bad input | bad input | `SUBJECT_MISMATCH` (R6, stage 7) |
| `--commit` | lower-case hex, as long as the object format's ids | level 2: the acceptance's record is used | bad input | bad input | level 2: `SUBJECT_MISMATCH` (stage 7); below level 2 no commit is named, and it is not read |
| `--witness-key`, `--witness-key-id` | as for the plane's key | both, on `plane-witnessed`: the witness line not checked, at best `INCOMPLETE`; one without the other: bad input | bad input | bad input, as for the plane's key | another key pair: `SIGNATURE_INVALID` (R2, stage 5) |
| `--sigstore-root` | a trusted root in its profile (VF-5) | on `public-good`: the certificate not verified, at best `INCOMPLETE` | bad input | bad input | not the pinned root: refused at stage 2 (VF-9) |
| `--sigstore-test-instance` | the switch alone | the stand-in instance is not pinned: its certificates are refused at stage 2 (VF-9) | bad input | with a value: bad input | not applicable |
| `--revocations` | a path to a regular file | revocation not checked: at best `PARTIAL` | bad input | not a list in its form, or over its cap: `KEY_REVOKED` (R3, stage 5) | another plane's list, or another file: `KEY_REVOKED` (R3, stage 5) |
| `--revocation-max-age` | whole days, in the range the inputs above give | the default the inputs above give | bad input | bad input | not applicable |
| `--check-output` | `ID=FILE`, the id a check id and the file a regular file; repeats, once per id | that output is not compared (R25) | the same id twice: bad input | bad input; over its cap or not the digest: `EVIDENCE_DIGEST_MISMATCH` (R25, stage 7) | another check's output: `EVIDENCE_DIGEST_MISMATCH` (R25, stage 7) |
| `--other-receipt` | a path to a regular file; repeats | no history beyond this receipt | each copy counts once; it never hides another | over a receipt's caps (bytes or lines): `RECEIPT_TOO_LARGE`; without an acceptance line signed by the plane's acceptance key: `SIGNATURE_INVALID` (both R23, stage 7) | another tree or another repository: `CONFLICTING_RECEIPTS` (R23, stage 7), never left out |
| `--previous-receipt` | a path to a regular file | above seq 0 the link not checked: at best `PARTIAL` | bad input | over a receipt's caps (bytes or lines): `RECEIPT_TOO_LARGE`; without an acceptance line signed by the plane's acceptance key: `SIGNATURE_INVALID` (both R32, stage 7) | another repository's, or not the acceptance the link names: `CHAIN_LINK_MISMATCH` (R32, stage 7) |
| `--key-history` | a path to a regular file; repeats, one file for each era | the pinned key signs every seq | each copy counts once, and each era's history counts | a file over its caps, the files together over theirs, or an era over its record cap, not a key history in its form, an entry not signed by both its keys, a break record not signed by its new key, or a line of keys without the pinned key: `KEY_INVALID`; a break record whose new key the pinned key does not reach walking back, wherever it sits: `CHAIN_BREAK_UNTRUSTED` (both R22.signature, stage 5) | another plane's or another repository's: `KEY_INVALID` (R22.signature, stage 5) |
| `--anchor-receipt` | a path to a regular file; repeats | an acceptance signed by a retired key is not anchored: at best `PARTIAL` | each copy counts once | over a receipt's caps (bytes or lines): `RECEIPT_TOO_LARGE`; without an acceptance line signed by the plane's acceptance key: `SIGNATURE_INVALID` (both R32, stage 7) | another repository's, or a link of the anchoring path that does not hold: `CHAIN_LINK_MISMATCH` (R32, stage 7) |
| `--now` | RFC 3339 UTC, in the years the inputs above give | this machine's clock | bad input | bad input | not applicable |
| `--partial`, `--json`, `--debug` | the switch alone | not asked | bad input | with a value: bad input | not applicable |

The rules above are recorded, word for word, in `ztip/v2/constants.json`
(`commandLineRules`), and every cell of the table in the same file (`commandLine`): its
outcomes, each with its verdict, codes and stage, and the vectors that show it; every row
also names the vectors in which its input is given in its form and the receipt passes.
`scripts/build-conformance-index.py --check` fails when a cell differs from its record, when
a vector a cell names does not give the cell's verdict and codes, and when a row has no
vector that gives its input and passes or none that a cell of the row refuses. The vectors
that need a command line a flag list cannot carry (a flag twice, an abbreviation, `--`, a
receipt whose name begins with `-`) give their own (`argv` in the manifest,
[conformance](conformance.md#the-runner-testing-another-implementation)).

The two checkers prove the table together: `scripts/v2-differential.py --command-line` gives
every input of the table missing, twice, in each malformed form, empty, followed by a value
that begins with `-`, and for another tree or repository, to both, and counts every
difference in verdict, codes or exit code; the vectors `settled-cli-*` hold the outcomes
that need a signed file.

## Output

**Take the verdict from the exit code, or from `verdict` in the `--json` output,
never by searching the text.** The text is for people. Its last line is the verdict, alone.

A verifier that prints a text report MUST NOT let any value that a receipt, a contract, a
revocation list, a certificate or a file name controls reach the terminal unescaped. [VF-1]
How this one does it follows.

In order: the receipt file name; the level (`early-warning`, `level-1` or `level-2`, and
anything else as `unknown "<value>"`); the signing route; on a certificate route whose
certificate was not verified, `certificate  claims read, certificate NOT verified`; the
plane; which key or certificate signed each line; one line per rule (`ok`,
`REFUSED [codes]`, `not checked`, or on such a route `claims read, certificate NOT
verified` for R7 and R26 to R30, never `ok`); the covered enforcement window ("enforcement
covered ... to ... (33 min 38 s)", or that the contract does not require it); the
revocation list's age ("list issued ..., N days old (...) at the verifier's clock (maximum
7 days)", or that no list was given); NOT CHECKED: every rule that was not checked, with
why, then what no receipt shows at that level and route; a summary line; and last, alone on
its line, the verdict: exactly `ACCEPTED`, `REFUSED`, `INCOMPLETE` or `PARTIAL`. No other line
begins with one of those words.

Nothing a receipt, a contract, a revocation list, a certificate or a file name controls
reaches the terminal unescaped, on standard output or standard error. One output function
(`ztip/v2/display.py`) prints every such value as printable ASCII: a backslash as `\\`, LF,
CR and TAB as `\n`, `\r`, `\t`, every other control character, ESC, DEL, C1 control and
every non-ASCII character (invisible, direction-changing, combining or look-alike) as
`\xNN`, `\uNNNN` or `\UNNNNNNNN`; in a run of two or more spaces every space is `\x20`, so
padding is visible. Every printed value is cut so that what is printed, the mark included, is
at most 64 characters, well under a terminal row, and a cut value ends `...[cut]` (an escape
is never split); the JSON output carries every value whole. A rule's detail is the rule's own
sentence, at most 400 characters, and every input value quoted in it is cut at 64 characters
first. Every line of the text report is then kept within 79 columns: a longer line goes on in
lines that begin `  ... `. So a terminal at least 80 columns wide never wraps a row, no value
can place a word at the start of a row, and no line but the last begins with a verdict word.
On a narrower terminal rows do wrap; the verdict is still the exit code or the JSON.

`--json` gives the same as one object: `verdict`, `exitCode`, `level` (one of the three
values or `unknown`, with `levelClaimed` then), `route`, `certificate` (`verified`,
`claims-read-not-verified`, or null off the certificate routes), `plane`, `timeVerified`,
`tree`, `enforcement`, `window`, `revocationList` (`issuedOn`, `ageSeconds`, `ageDays`,
`maxAgeDays`, or null), `codes`, `signers`, `rules` (each an object of `id`, the rule; `result`, one of `ok`, `refused`,
`not_checked` or `claims-read-not-verified`; `codes`; and `detail`), `notChecked` (each an
object of `rule` and `detail`), `limits`. JSON escapes every
string, and the output is ASCII.

`codes` is sorted, and so is each rule's list. A `FAILED` acceptance's own reason codes are
copied into the verdict's ([acceptance rules](acceptance-rules.md#the-verdict)).

## Exit codes

A verifier's exit status for success MUST mean `ACCEPTED` and nothing else. [VF-2] Here,
exit code 0 means `ACCEPTED` and nothing else, ever.

| Exit | Verdict | Means |
|---|---|---|
| 0 | `ACCEPTED` | every rule held and nothing was left unchecked |
| 1 | `REFUSED` | a rule refused, or the issuer or the plane said `FAILED` |
| 3 | `INCOMPLETE` | something the verdict needs was not checked: an input was not given, or a route this verifier cannot check yet |
| 4 | `PARTIAL` | only the revocation list was left out or too old, the chain link was not checked (no previous receipt), or an acceptance signed by a retired key was not anchored (no anchoring path, or a chain break above it), or a signature in an era whose key history was not given was not checked, one or more of these, or something else was left unchecked and `--partial` was given (with nothing unchecked the verdict stays `ACCEPTED`). A partial verdict says nothing of who signed what was not checked: a receipt in an era whose key history was not given is `PARTIAL` whoever signed it, a stranger included. So a policy that takes a partial receipt also requires that `R2` and `R22.signature` are not in `notChecked` (AR-20) |
| 5 | internal error | the verifier failed and gave no verdict: standard output is exactly `INTERNAL ERROR` (or the JSON object `{"verdict": "INTERNAL_ERROR", "exitCode": 5, ...}`), with no traceback unless `--debug` was given. Also every output failure: when standard output cannot be written or flushed (a full device, a closed pipe, a closed or missing stream), whatever the verdict would have been, the exit is 5 and one line goes to standard error; never 0, and never the interpreter's own 120. A standard output that is the null device opened for reading and writing is a closed stream to every implementation, with the internal-error exit: some runtimes put exactly that on a closed descriptor, so no implementation can tell the two apart, and one behaviour for both errs towards an internal error, never towards success. To discard the report, open the null device for writing only (as a shell redirection does); Python's `subprocess.DEVNULL` opens it for reading and writing, so a caller that discards the report with it gets the internal-error exit on every receipt (pass `open(os.devnull, "w")` instead). A standard output that is closed or missing when the command starts gives the internal-error exit before any input is read, so it is never taken for bad input |
| 6 | bad input | something the auditor supplied about themselves is wrong: a flag (unknown, abbreviated, repeated, malformed, missing), an argument before `--` that begins with `-` and is no flag, a path that is not a regular file, an anchor file that cannot be read, is over its cap, is not the key its id names, or holds a small-order key; also `-h`, `--help` and `--version`, which print and exit 6 |

Exit 2 is never a verdict and never bad input: it is the status of a runtime that fails on
its own, before or outside the verifier's code. The Go runtime gives it on a fatal error (a
removed `GODEBUG` setting, memory exhausted, a stack overflow, an unrecovered panic), and
many argument parsers give it on a usage error, so bad input has its own status, 6. An
interpreter that gives another status when it fails on its own, as Python gives 1 when it
cannot start (an unreadable `PYTHONHASHSEED`, memory exhausted while it starts), is started
by a launcher that gives 2 in its place: the reference's command `ztip-verify-receipt` starts
Python isolated from the environment, takes the verifier's own status apart from the
interpreter's, and exits 2 for every status the verifier did not give. A verifier MUST NOT
give a verdict's status, the bad-input status or the internal-error status for its
runtime's own failure, its own code MUST NOT exit 2, and a reader of its status MUST take
exit 2, an exit that is not in the table above, or an exit that did not print its one line
or JSON object, as an internal error, never as a verdict and never as bad input. [VF-16]

No behaviour of the command depends on a docstring or an `assert`: it gives the same
verdicts, codes and exit codes under `python -OO`, and the test suite runs the command's
tests and every vector that way. A failure to write standard error never changes the exit
code. `-h`, `--help` and `--version` print plain text to standard output even under `--json`
(and exit 6); every other exit under `--json` prints one JSON object.

## Signatures and roles

Every signature ZTIP defines is made over DSSE's pre-authentication encoding by a key of
one of the two [key algorithms](#key-algorithms), and is verified with the `cryptography`
package once the verifier has checked the key's and the signature's form itself. A line is
valid for its role when at least one of its
signatures verifies under the role's key; other signatures are ignored; the `keyid` is
never read. Which key may sign which line:

| Line | Signed by |
|---|---|
| enrollment | a key of the plane's line of acceptance keys: the newest, or a retired one anchored by the acceptance that names it (AC-4, AC-8) |
| completion, binding `plane-enrollment` (early warning, level 1) | the gate key the verified enrollment names, never one of the plane's own keys (R2 refuses it) |
| completion, binding `plane-witnessed` | the plane's level-2 witness key |
| completion, binding `oidc-certificate` | a short-lived certificate, in a Sigstore bundle |
| witness | the plane's level-2 witness key |
| acceptance | the plane's acceptance key in force at its seq: the pinned key, or the one a key history hands over to (R22.signature) |
| revocation list (a separate file) | the newest key of the plane's line of acceptance keys, never a retired one (AC-4) |
| key-change entry (in the key history file) | both its old key and its new key (AC-3) |
| break record (in the key history file) | its new key alone; the lost key it names never signs (AC-11) |

A valid signature by another role is refused (`SIGNATURE_INVALID`).

A small-order or non-canonical Ed25519 public key ([`ztip/v2/keys.py`](../../ztip/v2/keys.py):
the eight small-order encodings and every non-canonical one) is refused wherever a key is
loaded or named: as a trust-anchor file it is bad input; as the gate key a plane-signed
enrollment names it is `KEY_INVALID` (R2), and the key is never used; a revocation list that
names one by its id is refused `KEY_INVALID` (R3). With such a key enrolled, the signature
made of the identity point and 32 zero bytes verifies for any message, and the Ed25519
library accepts the key, so a verifier refuses it and an issuer never enrolls one
([gate key](gate-key-v1.md#keys-never-to-be-enrolled), GK-1 and GK-2).

## Key algorithms

Every key the protocol names (the gate key, the plane's acceptance and witness keys, the keys
of a key history and the signer of a revocation list) is an Ed25519 key or an ECDSA key on the
curve P-256 with SHA-256, and whoever makes the key picks which. No other algorithm, curve or
hash is accepted, and each key, key id and signature has exactly one form:

| | Ed25519 | ECDSA P-256 with SHA-256 |
|---|---|---|
| Standard | RFC 8032, pure Ed25519 | FIPS 186-5 ECDSA on the curve P-256 (`prime256v1`), over the SHA-256 of the pre-authentication encoding |
| `key.algorithm` (the enrollment) | `ed25519` | `ecdsa-p256` |
| Key id | `ed25519:SHA256:` and the hex SHA-256 of the key's bytes | `ecdsa-p256:SHA256:` and the hex SHA-256 of the key's bytes |
| The key's bytes (`publicKey`, base64 in the one form of RF-2) | the raw 32 bytes | the DER SubjectPublicKeyInfo of 91 bytes: `3059301306072a8648ce3d020106082a8648ce3d03010703420004` (hexadecimal: the algorithm `id-ecPublicKey`, the named curve `prime256v1`, a bit string of no unused bits holding an uncompressed point), then the point's x and y, each big-endian in 32 bytes |
| A key file (VF-7) | a PEM `PUBLIC KEY` block of the SubjectPublicKeyInfo `302a300506032b6570032100` and the raw 32 bytes, or one line of base64 of the raw 32 bytes | a PEM `PUBLIC KEY` block of the 91 bytes, or one line of base64 of the 91 bytes |
| A key that is refused | a small-order or non-canonical encoding (GK-2) | any other length or prefix (another algorithm, curve or parameters; a bit string with another tag or length, or with unused bits; the hybrid point forms), a compressed point, the point at infinity, either coordinate at or above the field's prime, a point not on the curve: so a valid point has exactly one encoding and one key id, as an Ed25519 key has |
| A signature (`sig`) | exactly 64 bytes | the ASN.1 DER `SEQUENCE` of two `INTEGER` values r and s, as DSSE and Sigstore write it: every length in its shortest form, each integer positive and in its shortest form, nothing after the sequence; r and s each below n, the order of the curve's group, and s the smaller of s and n - s (low S: s is never above n - s); so at most 71 bytes |
| A signature that never verifies | one of any other length, or one that the key does not verify | one in any other form: a high S (the malleable twin of a valid signature), a long-form or padded length, a length that counts more or fewer bytes than follow, a padding byte before an integer that does not need it, a negative integer, an integer of no bytes or none at all, a tag other than `SEQUENCE` and `INTEGER`, a byte after the sequence; or one that the key does not verify |

Where a key is read, and what a key in no accepted form gives there:

| Where | Stage | A key in no accepted form, or a key under the other algorithm's id |
|---|---|---|
| `--plane-key` and `--witness-key`, with their ids | before stage 1 | bad input (exit 6) |
| the enrollment's `keyId` and subject (R5) | stage 4 | `SUBJECT_INVALID` |
| the enrollment's key, as the gate key (R2) | stage 5 | `KEY_INVALID`, and the key is never used |
| a key-history entry's `previousKey` and `newKey` (R22.signature) | stage 5 | `KEY_INVALID`: the history cannot be used |
| a signature, under the key of its line's role (R2, R3, R22.signature) | stage 5 | it does not verify: `SIGNATURE_INVALID` unless another signature of the line verifies |
| the other key ids: `witness.keyId`, `revoked[].keyId` | stage 4 | the statement's schema: `STATEMENT_INVALID`, a revocation list `KEY_REVOKED` (R3) |
| the witness line's `witness.keyId`, against the witness key the verifier is given (R31) | stage 6 | `WITNESS_MISMATCH` unless it is exactly that key's id, its algorithm included |

- A verifier MUST accept a key of these two algorithms only, in its one form, and MUST refuse
  every other key wherever a key is read, with the answer the table above gives for that
  place. [VF-17]
- The group of P-256 has prime order, so every point on the curve is in it, and checking the
  point is all a P-256 key needs. A verifier MUST check a P-256 key's point itself before any
  library reads it: the whole prefix compared byte for byte (so the hybrid forms and every
  other header are refused, even where a library would read them), the uncompressed form
  (which has no encoding for the point at infinity), both coordinates below the field's
  prime p (each checked, since a point with a small y can be written with y + p), and the
  point on the curve (the curve's equation holds modulo p). [VF-18]
- A verifier MUST check a P-256 signature's form itself, as the table gives it, for r and
  for s alike (each integer's tag, length, sign and shortest form), before any library reads
  it, and MUST take a signature in any other form as one that does not verify;
  a signature of one algorithm checked under a key of the other never verifies. [VF-19]
- A key id names its algorithm, so a key of one algorithm and a key of the other are never
  taken for each other. A verifier MUST refuse a key presented under the other algorithm's
  id: a key file whose key is not the one `--plane-key-id` or `--witness-key-id` names, its
  algorithm included, is bad input; an enrollment whose `keyId` is not its `key.algorithm`,
  `:SHA256:` and its subject digest is `SUBJECT_INVALID` (R5); a key-history key that is not
  a key of the algorithm its id names makes the history unusable (`KEY_INVALID`). [VF-20]

A key change may hand over from a key of one algorithm to a key of the other: each of its
keys signs the entry in its own algorithm (AC-3), and nothing else about the chain
changes. An ECDSA signature made with a fresh random nonce differs each time, so the same
content signed again is another line in other bytes. Forks name signed content (AC-2), so a
second signature of the same acceptance is never a fork or a second handover. But links name
exact bytes: a copy signed again is not the line a chain link, a fork marker or an anchoring
path names, and a receipt that needs it there is refused `CHAIN_LINK_MISMATCH`. An
enrollment or witness line signed again changes the digests an acceptance names, so an
acceptance over it is other content, and beside the acceptance over the first line at the
same seq it is a fork. So a plane signs every line once and serves exactly those bytes (AC-9).
Vectors: every vector whose name holds `p256`.

## What each route checks, and what it does not

| Route | Checked | Not checked, and why |
|---|---|---|
| Gate key (early warning, level 1) | Every signature under the plane's acceptance key and the enrolled gate key; the enrollment's window and the gate key's revocation at `timeVerified`; every other rule | Whether the plane is honest (it is a trust root by construction below level 2); at early warning, that anyone but the developer's account signed |
| `plane-witnessed` | The witness key's signatures on the completion and the witness line, the plane's on the acceptance; the witness key's revocation; the witnessed claims by R7 and R26 to R31 | The build's identity independently of the plane: the plane checked the build's token, and the receipt carries the plane's word for it |
| `public-good` | The bundle's profile, the log entry's body against the envelope, the leaf certificate's profile, identity form and signed certificate timestamp's form and time, and the trusted root against the pinned one and its validity windows, by the verifier itself (RF-13 to RF-15, VF-4 to VF-6, VF-8 to VF-11); certificate chain, signed certificate timestamp, log entry (inclusion proof, checkpoint and promise) and signature, by the Sigstore library (`ztip[sigstore]`); then ZTIP's own payload type, statement, subject and certificate rules on the same certificate | Revocations in the trust root since the snapshot the verifier was given. Without the library or the trust root the signature is not checked and the verdict is `INCOMPLETE` |
| `github` | The bundle's profile and form, the leaf certificate's profile and identity form, and the signed timestamp's form, imprint and time, by the verifier itself (RF-13, VF-8, VF-10, VF-12); the certificate's claims are read and judged by the rules, and printed as "claims read, certificate NOT verified", never as `ok` or "signed"; nothing else about the bundle is verified | The certificate chain and the signed timestamp: GitHub's own instance writes timestamp-only bundles, which the Python Sigstore library cannot verify, and this package does not verify certificates or timestamps itself. The verdict is `INCOMPLETE` ("not checked: needs the timestamp-capable helper") until that helper exists |

On every route the verdict also never shows whether the checks test anything useful,
failed receipts never submitted to the plane, or merges that bypassed the plane's check.

## The certificate's claims

On the `github` and `public-good` routes the leaf certificate in the completion's Sigstore
bundle carries the signing identity. The verifier reads its claims only once the leaf is in
its [profile](#the-leaf-certificate-profile) (VF-10): the identity URI (VF-8) and the Fulcio
extensions of this table, and nothing else of the leaf as a claim.

| Claim | Where in the certificate | Rule |
|---|---|---|
| Identity (the signing workflow) | the subject alternative name: exactly one general name, a URI in the form of VF-8; anything else is refused `ENVELOPE_INVALID` (R1), at stage 2 | R7, R26 |
| `issuer` (the token issuer) | extension `1.3.6.1.4.1.57264.1.8` | R26 |
| `buildSignerUri` | `1.3.6.1.4.1.57264.1.9` | R26 |
| `buildSignerDigest` | `1.3.6.1.4.1.57264.1.10` | R26 |
| `runnerEnvironment` | `1.3.6.1.4.1.57264.1.11` | R27 |
| `sourceRepositoryUri` | `1.3.6.1.4.1.57264.1.12` | R7 |
| `sourceRepositoryDigest` (the commit) | `1.3.6.1.4.1.57264.1.13` | R29 |
| `sourceRepositoryRef` | `1.3.6.1.4.1.57264.1.14` | R29 |
| `sourceRepositoryIdentifier` | `1.3.6.1.4.1.57264.1.15` | R7 |
| `sourceRepositoryOwnerIdentifier` | `1.3.6.1.4.1.57264.1.17` | R7 |
| `buildTrigger` | `1.3.6.1.4.1.57264.1.20` | R28 |
| `runInvocationUri` | `1.3.6.1.4.1.57264.1.21` | R29 |

String decoding: every Fulcio extension is in the one form of the [leaf
profile](#the-leaf-certificate-profile) (VF-10), checked at stage 2 by the verifier's own
reader: each of these claims' extensions holds one DER `UTF8String` of one or more printable
ASCII characters, and its text is the claim. A claim is absent only when its extension is
absent, which the rules refuse; an extension in any other form (raw bytes, a byte after the
string, a length not in its shortest form, another string type, an empty string, a byte
that is not printable ASCII) is refused with `ENVELOPE_INVALID` (R1), at stage 2, never read as
an absent claim. The older Fulcio extensions `.1.1` to `.1.6` hold their text as raw bytes
and are not read as claims; `.1.1`, the older issuer, appears only beside `.1.8` and holds
exactly its text, so a reader that takes the issuer from either reads the same. Each
extension appears at most once (VF-10).

The Sigstore library is handed no identity policy: it confirms the certificate chain, the
signed certificate timestamp, the log entry and the signature, and decides nothing else.
Every claim, the token issuer included, is read by the verifier's own reader and judged by
ZTIP's own rules (the issuer by R26, the signing workflow and its commit, the repository,
its owner, the runner, the trigger, the run and the route by R7 and R26 to R30), on the same
certificate the library verified. A verifier MUST apply ZTIP's rules to the very certificate
and the very payload bytes the Sigstore library verified, never to a second reading of the
bundle. [VF-3]

A verifier MUST refuse with `ENVELOPE_INVALID` (R1), at stage 2 and before any library reads
the leaf, a completion on the `github` or `public-good` route whose leaf certificate's identity
is not in its form: its subject alternative name holds exactly one general name, a URI of the
form `https://`, a host of one or more labels of ASCII letters, digits and `-` joined by single
dots, then `/` and one or more characters from `A-Z a-z 0-9 - . _ ~ / @ : + =`. [VF-8] Two
names, another name type, no subject alternative name, a NUL or a space in the URI, a
character before its scheme, an empty label (`github..com`, `.github.com`, `github.com.`) or
an empty path (`https://github.com/`) are each refused so, on both routes, before any claim is
read, and rules R7 and R26 to R30 give no code for it. So two verifiers whose certificate
libraries read names differently give the same code. Vectors `settled-certificate-identity-*`.

The library is handed the bundle only after the verifier's own checks: the bundle is in its
profile (RF-2, RF-13 to RF-15), and the signature entry's `keyid` is removed (RF-7). The
verifier also checks itself that the log entry is about this envelope, because one Sigstore
library compares the body's text and whole signature list and the other only its decoded
payload hash: the body's `payloadHash.value` MUST be the hex SHA-256 of the envelope's payload
bytes, its signature entry's `signature` MUST be the envelope's `sig`, the same text, and its
`verifier` MUST be the bundle's own certificate (`rawBytes` decoded, then written in PEM as
RF-14 says), byte for byte; a bundle that fails this is not verified, and the completion is
refused with `SIGNATURE_INVALID` (R2). [VF-4] The body's `envelopeHash` is not compared: Sigstore
clients hash the envelope as they serialised it, which the bundle does not carry, so its value
cannot be computed again; its form is RF-14's. Vectors `settled-bundle-about-*`.

## The leaf certificate profile

On the `github` and `public-good` routes the completion's bundle carries one leaf
certificate (`verificationMaterial.certificate.rawBytes`). A verifier MUST hold it, itself
and before any certificate or Sigstore library reads it, to the one profile of this section,
and MUST refuse a completion whose leaf departs from it in any way with `ENVELOPE_INVALID`
(R1), at stage 2. [VF-10] The verifier reads the leaf with its own DER reader: one certificate and
nothing after it, every length in its shortest form, no indefinite length, every value in the
one encoding DER gives it, and no part, tag or byte the tables below do not name.

| Part | The one form accepted |
|---|---|
| the certificate | a `SEQUENCE` of the to-be-signed part, the signature algorithm and the signature, and nothing else (a `BIT STRING` of no unused bits holding one ECDSA signature value, below) |
| the to-be-signed part | a `SEQUENCE` of exactly: version, serial number, signature algorithm, issuer, validity, subject, subject public key, extensions, in that order |
| version | `[0]` holding the `INTEGER` that names X.509 (version 3), always written |
| serial number | an `INTEGER`, zero or positive, of at most 21 bytes |
| signature algorithm | `ecdsa-with-SHA256` (`1.2.840.10045.4.3.2`) or `ecdsa-with-SHA384` (`1.2.840.10045.4.3.3`), with no parameters; the to-be-signed part's and the certificate's are the same bytes |
| issuer | a name of at least one and at most 8 relative distinguished names, each holding exactly one attribute: an object identifier in its shortest form and a `PrintableString` or `UTF8String` of at least one and at most 64 printable ASCII characters |
| validity | `notBefore`, then `notAfter`, each a `UTCTime` of exactly `YYMMDDHHMMSSZ` (the years 1950 to 2049) naming a real instant, `notBefore` no later than `notAfter` |
| subject | the empty name: a `SEQUENCE` holding nothing |
| subject public key | an ECDSA key on the curve P-256: the algorithm `id-ecPublicKey` (`1.2.840.10045.2.1`) with the named curve `prime256v1` (`1.2.840.10045.3.1.7`), and the key a `BIT STRING` of no unused bits holding a point on the curve in its uncompressed form (RFC 5480), each coordinate below the field's prime |
| unique identifiers | none |
| extensions | `[3]` holding a `SEQUENCE` of one or more extensions; each an object identifier, the critical flag (absent when false, the `BOOLEAN` true when true) and an `OCTET STRING`; no object identifier twice; only the extensions of the next table, each with its flag and value |
| an ECDSA signature value | a `SEQUENCE` of two `INTEGER`s, each above zero, in its shortest form and of at most 49 bytes, and nothing else |

| Extension | Object identifier | Critical | Its value, exactly | Present |
|---|---|---|---|---|
| key usage | `2.5.29.15` | yes | a `BIT STRING` with the digital signature bit set and no other, in its DER form | always |
| extended key usage | `2.5.29.37` | no | code signing (`1.3.6.1.5.5.7.3.3`) and no other purpose: the bytes `300a06082b06010505070303` (hexadecimal) | always |
| subject alternative name | `2.5.29.17` | yes | a `SEQUENCE` of exactly one general name, a URI (`[6]`) in the form of VF-8 | always |
| subject key identifier | `2.5.29.14` | no | an `OCTET STRING` of at least one and at most 64 bytes | may be |
| authority key identifier | `2.5.29.35` | no | a `SEQUENCE` holding only the key identifier (`[0]`) of at least one and at most 64 bytes | always (a chain is built from it) |
| signed certificate timestamps | `1.3.6.1.4.1.11129.2.4.2` | no | the list of VF-11 | in the log form (`public-good`) always; in the timestamp form (`github`) never |
| Fulcio's older | `1.3.6.1.4.1.57264.1.1` to `.1.6` | no | the text itself, with no tag or length: one or more characters of printable ASCII (`0x20` to `0x7E`) and nothing else; `.1.1` (the older issuer) only beside `.1.8`, holding exactly the text `.1.8` holds | may be |
| Fulcio's | `1.3.6.1.4.1.57264.1.8` to `.1.22` | no | one DER `UTF8String` (tag `0x0C`, the length in its shortest form, nothing after it) of one or more characters of printable ASCII (`0x20` to `0x7E`) | may be |

So a basic constraints extension (even `CA` false), name constraints, a TLS feature, a
freshest CRL, an issuer alternative name, a certificate policy, any extension this table does
not name, critical or not, a critical extended key usage, a key usage not marked critical, a
compressed or off-curve key, a key on another curve or of another type, a `BOOLEAN` false
written out, and a value in a second encoding are each refused there, the same way by two
verifiers whose certificate libraries read certificates differently. Vectors
`settled-certificate-profile-*`, `settled-certificate-der-*` and
`settled-certificate-fulcio-*`.

The authority key identifier's value is read for its form only and is not compared with the
authority's key: the chain is confirmed from the pinned authority's certificates (VF-9), so
a leaf whose identifier names another key verifies, or does not, exactly as one that names
the right key. Vector `settled-certificate-der-authority-key-identifier-other-read`.

**The validity window.** The leaf's `notBefore` and `notAfter` are compared, in whole
seconds and both ends included, with each time the bundle carries, and with nothing else:
in the log form, the log entry's `integratedTime` and the signed certificate timestamp's time
(VF-11); in the timestamp form, the signed timestamp's `genTime` (VF-12). Each MUST lie within
the window, or the completion is refused with `ENVELOPE_INVALID` (R1), at stage 2. [VF-13] The
verifier's own clock (`--now`) is not compared with the window: a Sigstore leaf lives for
minutes, and the time it was used is the time the log or the timestamp authority gives.
Vectors `settled-certificate-time-*`.

**The signed certificate timestamp.** In the log form the leaf carries exactly one signed
certificate timestamp (RFC 6962). The extension's value is an `OCTET STRING` holding the
timestamp list of RFC 6962 (section 3.3) holding exactly one timestamp: the list's length, the one
timestamp's length, then the timestamp: its version `v1`, the log's id, its time (milliseconds
since the Unix epoch), an empty extension list, the hash algorithm SHA-256 and the signature
algorithm ECDSA, and the signature's length followed by an ECDSA signature value as above;
every length exact, nothing after. The log's id MUST be the SHA-256 of the public key of a
certificate transparency log of the [pinned trusted root](#the-pinned-trusted-root) (with
`--sigstore-test-instance`, also of the test-only list), and its time, cut to whole seconds,
lies within the leaf's validity window. [VF-11] A second timestamp (the same one twice, or one from a
log not pinned beside the right one), a timestamp with extensions, from a log not pinned, or
dated outside the window, is refused with `ENVELOPE_INVALID` (R1), at stage 2.
Whether its signature verifies is the Sigstore library's (stage 5). Vectors
`settled-certificate-sct-*`.

**The signed timestamp.** In the timestamp form (the `github` route) the one
`signedTimestamp` decodes to one RFC 3161 time-stamp token, in exactly this form, read by the
verifier's own DER reader as the leaf is:

| Part | The one form accepted |
|---|---|
| the token | a `SEQUENCE`: the object identifier `signedData` (`1.2.840.113549.1.7.2`), then `[0]` holding the signed data; nothing after |
| the signed data | a `SEQUENCE`: the `INTEGER` that names its CMS (version 3); a `SET` of exactly one digest algorithm; the content; then optionally `[0]` (certificates, not read); then a `SET` of exactly one signer, a `SEQUENCE` (not read); nothing else |
| a digest algorithm | a `SEQUENCE`: SHA-256 (`2.16.840.1.101.3.4.2.1`), SHA-384 (`2.16.840.1.101.3.4.2.2`) or SHA-512 (`2.16.840.1.101.3.4.2.3`), then either nothing or one empty `NULL` |
| the content | a `SEQUENCE`: the object identifier `id-ct-TSTInfo` (`1.2.840.113549.1.9.16.1.4`), then `[0]` holding one `OCTET STRING` holding the time-stamp information |
| the time-stamp information | a `SEQUENCE`: the `INTEGER` `1`; the policy (an object identifier in its shortest form); the message imprint; the serial number (as the leaf's); `genTime`; then optionally, in this order and each at most once: the accuracy (a `SEQUENCE`, not read), ordering (only ever the `BOOLEAN` true), a nonce (an `INTEGER` in its shortest form), the authority's name (`[0]`, not read); and no extensions |
| the message imprint | a `SEQUENCE`: a digest algorithm as above, then an `OCTET STRING` of that digest's length holding the digest of the envelope's signature (its one `sig`, decoded) |
| `genTime` | a `GeneralizedTime` of exactly `YYYYMMDDHHMMSS`, then an optional fraction of 1 to 9 digits (after `.`, not ending in `0`), then `Z`, naming a real instant in the years 1970 to 9999 |

A verifier MUST refuse a token in any other form, an imprint of another value, or a
`genTime` outside the leaf's validity window with `ENVELOPE_INVALID` (R1), at stage 2.
[VF-12] Whether the
token's signature verifies under a pinned timestamp authority is the timestamp-capable
helper's, which is not built: on the `github` route the verdict stays `INCOMPLETE`. Vectors
`settled-certificate-timestamp-*`.

## The Sigstore trusted root

`--sigstore-root` names a file in exactly one form, which a verifier checks itself before any
library reads it. It is read as a receipt line is (RF-3 to RF-6, RF-9): UTF-8 with no byte
order mark and no NUL, one strict JSON object, member names printable ASCII; white space
before and after it is allowed. It holds exactly these members, each present unless marked
optional, of the type named, and no others:

| Object | Its members, and no others |
|---|---|
| the root | `mediaType` (exactly `application/vnd.dev.sigstore.trustedroot+json;version=0.1`), `tlogs`, `certificateAuthorities` and `ctlogs` (each a list of at least one object), `timestampAuthorities` (optional: a list of objects, possibly empty) |
| each item of `tlogs` and of `ctlogs` (a log) | `baseUrl` (a string), `hashAlgorithm` (exactly `SHA2_256`), `publicKey` (an object), `logId` (an object) |
| a log's `publicKey` | `rawBytes` (base64 of the DER SubjectPublicKeyInfo of an ECDSA P-256 public key), `keyDetails` (exactly `PKIX_ECDSA_P256_SHA_256`), `validFor` (an object) |
| a log's `logId` | `keyId` (base64 of exactly the SHA-256 of the bytes `rawBytes` decodes to) |
| each item of `certificateAuthorities` and of `timestampAuthorities` (an authority) | `subject` (an object), `uri` (a string), `certChain` (an object), `validFor` (an object) |
| an authority's `subject` | `organization` and `commonName` (strings) |
| an authority's `certChain` | `certificates` (a list of at least one object: the authority's chain from the certificate that issues leaves up to its root, in that order, and nothing else) |
| each item of `certificates` | `rawBytes` (base64 of one DER X.509 certificate) |
| `validFor` | `start` (a time) and `end` (optional: a time no earlier than `start`) |

Every base64 value is in RF-2's one form; every string is printable ASCII (`0x20` to `0x7E`);
a time is RFC 3339 in UTC: `YYYY-MM-DDTHH:MM:SS`, an optional fraction of 1 to 9 digits, `Z`,
in the years 1970 to 9999.
Two logs of one list with the same `keyId` are refused. A verifier MUST treat a file in any other form as bad input
(exit 6), never as a refusal: it is what the auditor supplied. [VF-5] Vectors `settled-trust-root-*`.

A trusted root's `validFor` is how Sigstore retires a certificate authority or a log key. A
verifier MUST use a certificate authority, a certificate transparency log or a transparency
log only when its `validFor` holds both the leaf certificate's `notBefore` and the log entry's
`integratedTime` (`start` no later than each, and each no later than `end` when there is one),
and MUST hand the Sigstore library only those. [VF-6] When no certificate authority, no certificate
transparency log or no transparency log is left, or the library cannot verify the bundle under
the ones left, the completion is refused with `SIGNATURE_INVALID` (R2): a retired authority or
key is never trusted, whatever the library would do with it. Vectors
`settled-trust-root-retired-*` and `settled-trust-root-window-*` (each edge of each kind of
entry: a window starting at, one second before and one second after the certificate's
`notBefore`, and ending at, one second before and one second after the entry's
`integratedTime`).

## The pinned trusted root

A verifier trusts no certificate authority and no log key because a trusted root file names
it. The ones it may use are pinned in this document and shipped with the verifier as data
([`pinned-trust-roots.json`](pinned-trust-roots.json), beside this document): each
certificate authority and timestamp authority by the SHA-256 of each certificate of its chain,
in order, and each transparency log and certificate transparency log by the SHA-256 of its
public key's DER, each with its validity window. The `--sigstore-root` file is only ever
compared with this set. It passes only when every entry of each of its four lists is a pinned
entry of the same list: the same certificates in the same order, or the same key, with a `validFor` that
lies inside the pinned one (its `start` no earlier than the pinned `start`, and, when the
pinned window has an `end`, an `end` no later than it). A file may narrow a window (which is
how a retirement reaches the verifier before this list changes) or leave an entry out; it may
never add an entry or widen a window. On the `public-good` route a verifier MUST make this
comparison itself before any library reads the file, and MUST refuse a completion whose bundle
would be verified under a file holding any other entry with `ENVELOPE_INVALID` (R1), at stage
2; only then does VF-6 choose, from the file's entries, those the library is handed. [VF-9] So
a root naming a second authority or log key, beside the pinned ones or alone, verifies nothing,
whoever supplied it. Vectors `settled-trust-root-not-pinned-*` and
`settled-trust-root-widened-*`.

The vectors are signed by a stand-in instance whose private keys are published with them
(`scripts/v2_mock_sigstore.py`). It is pinned on a separate test-only list, which a verifier
adds to the pinned set only when given `--sigstore-test-instance`, never by default; the
public-good vectors pass that flag, and `settled-trust-root-test-instance-off-*` is the same
passing receipt without it.

The public-good list is Sigstore's public-good trusted root as the Sigstore library
`sigstore` 4.x carries it, less the one entry this verifier cannot read (below).

| List | Entry | SHA-256 of the DER, in chain order | `validFor` |
|---|---|---|---|
| public-good | `certificateAuthorities` (certificate authority) | `03a38ffb1f450100c2596d1d10b900ac4d504058006dda58199576bbeb9c73d0` | 2021-03-07T03:20:29Z to 2022-12-31T23:59:59.999Z |
| public-good | `certificateAuthorities` (certificate authority) | `15d795348226b4649f750f5802592c393bee7cc53c3b86982175b7ad087efe47`<br>`3ba7b6cc4e95469d4d334b49cb257ad8537076fa84b0ca87ff4ecfe6a54680c1` | 2022-04-13T20:06:15Z to no end |
| public-good | `timestampAuthorities` (timestamp authority) | `85f927bc07ab62cac3b44356c10efc81b2c6883fda7ab9e6d870d9d13acd05b7`<br>`2aca8fea5d3ce48b01cc77076293c280e6c23ffe44034757ee7833ca9f45d633` | 2025-07-04T00:00:00Z to no end |
| public-good | `tlogs` (transparency log key) | `c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d` | 2021-01-12T11:53:27Z to no end |
| public-good | `ctlogs` (certificate transparency log key) | `086092f02852ff6845d1d16b27849c456718ac163dc338d26de6bc2206366f72` | 2021-03-14T00:00:00Z to 2022-10-31T23:59:59.999Z |
| public-good | `ctlogs` (certificate transparency log key) | `dd3d306ac6c7113263191e1c99673702a24a5eb8de3cadff878a72802f29ee8e` | 2022-10-20T00:00:00Z to no end |
| test-only | `certificateAuthorities` (certificate authority) | `7c6914b2f6e7f0a1c5352104a86d7140439256079587dc1e28082f10ab801314` | 2026-01-01T00:00:00Z to no end |
| test-only | `certificateAuthorities` (a second certificate authority, for the vectors of VF-9 only) | `9ff015e905fc896403ce7750f5b117a8b5d3424959a982c8b78c12cf6fe5cb2a`<br>`96050e9347baf5abe4a284b0d10343560ae5843dc6b3664307072a1037945638` | 2026-01-01T00:00:00Z to 2026-01-02T00:00:00Z |
| test-only | `timestampAuthorities` (timestamp authority, for the vectors of VF-9 only) | `418835fe63f620413c71619e699a4d60ca7ee236d996e942ab71a3d2b5772d76` | 2026-01-01T00:00:00Z to no end |
| test-only | `tlogs` (transparency log key) | `843f8b9c29d6f68906ceeeedd930b5f63bd942e27d7557e37a65c202da829af0` | 2026-01-01T00:00:00Z to no end |
| test-only | `ctlogs` (certificate transparency log key) | `1cb737746767c054c293d6d7b98b942d3a77ab910df8774c5ef213a47d1197b8` | 2026-01-01T00:00:00Z to no end |

When Sigstore adds or rotates an authority or a key, this list changes in a new version of
this document and of the verifier; until then a receipt signed under the new one is refused.

## Every value that can change the verdict

On the `github` and `public-good` routes a verifier reads values from the leaf certificate,
its extensions, the log entry, its checkpoint and the trusted root. This table lists every one
of them that can change the verdict, once, with its one accepted form and the rule that judges
it. A verifier MUST parse and judge each value itself, by this table, before any certificate,
Sigstore or other library is called; a library is then handed only what is already judged and
may only confirm signatures (the rows marked "the library confirms"), never decide a form,
a claim or a time. [VF-14] A departure from a form is `ENVELOPE_INVALID` (R1) at stage 2; a
value in its form that a rule refuses gets that rule's code at that rule's stage; a signature
the library cannot confirm is `SIGNATURE_INVALID` (R2) at stage 5. Each row names at least one
vector in which the value is in its form and read (an accepted receipt, or on the `github`
route one that is `INCOMPLETE` with no code) and at least one in which it is refused;
`tests/test_v2_value_table.py` fails when a row lacks either, or a vector it names is not in
the suite with that outcome. The table's rows, in order, with the vectors each names, are
`valueTable` in `ztip/v2/constants.json`: `scripts/build-conformance-index.py --check` fails
when a row is added, removed or reworded, or a vector moves to another row, here alone.

| Value | Where | Its one form, and the rule | Accepted | Refused |
|---|---|---|---|---|
| the leaf's DER | `verificationMaterial.certificate.rawBytes` | one certificate of three parts, every length in its shortest form, nothing after it (VF-10) | `pass-public-good` | `settled-certificate-der-trailing-byte`, `settled-certificate-der-trailing-null`, `settled-certificate-der-length-long-form`, `settled-certificate-der-length-leading-zero` |
| version | the leaf | the version the profile's table names, always written (VF-10) | `pass-public-good` | `settled-certificate-der-version-1`, `settled-certificate-der-version-2` |
| serial number | the leaf | zero or positive, at most `LEAF_SERIAL_MAX_BYTES` bytes, shortest form (VF-10) | `settled-certificate-der-serial-21-bytes-read`, `settled-certificate-der-serial-zero-read` | `settled-certificate-der-serial-22-bytes`, `settled-certificate-der-serial-negative` |
| signature algorithm | the leaf, twice | ecdsa-with-SHA256 or ecdsa-with-SHA384, no parameters, the same bytes in both places (VF-10) | `pass-public-good`, `settled-certificate-profile-authority-sha384-read` | `settled-certificate-der-algorithm-sha512`, `settled-certificate-der-algorithm-parameters`, `settled-certificate-der-algorithm-outer-differs` |
| issuer's names | the leaf | at least one and at most `LEAF_ISSUER_MAX_NAMES` names, each of one attribute (VF-10) | `pass-public-good` | `settled-certificate-der-issuer-nine-names` |
| issuer attribute's identifier | the leaf | an object identifier in its shortest form (VF-10) | `pass-public-good` | `settled-certificate-der-issuer-attribute-oid-not-minimal` |
| issuer attribute's value | the leaf | a `PrintableString` or `UTF8String` of at least one and at most `LEAF_NAME_MAX_CHARACTERS` printable ASCII characters (VF-10) | `pass-public-good` | `settled-certificate-der-issuer-ia5-string`, `settled-certificate-der-issuer-65-characters`, `settled-certificate-der-issuer-value-empty` |
| issuer name | the leaf | byte for byte the subject of the issuing certificate of a pinned authority valid at its `notBefore` and the log entry's `integratedTime`, judged before the library is asked (VF-6, `SIGNATURE_INVALID`) | `pass-public-good` | `settled-certificate-issuer-name-upper-case`, `settled-certificate-issuer-name-trailing-space`, `settled-certificate-issuer-name-printable-string`, `settled-certificate-issuer-name-reordered`, `settled-certificate-issuer-name-added-attribute`, `settled-certificate-issuer-name-organisation-missing` |
| `notBefore`, `notAfter` | the leaf | each a `UTCTime` of `YYMMDDHHMMSSZ` naming a real instant, the century as the profile's table says (VF-10) | `pass-public-good` | `settled-certificate-der-validity-generalized`, `settled-certificate-der-validity-no-seconds`, `settled-certificate-der-validity-century` |
| the validity's order | the leaf | `notBefore` no later than `notAfter`; equal is in the profile (VF-10) | `settled-certificate-der-validity-equal-read` | `settled-certificate-der-validity-reversed` |
| subject | the leaf | the empty name (VF-10) | `pass-public-good` | `settled-certificate-der-subject-named` |
| subject public key | the leaf | a P-256 key, uncompressed, each coordinate below the field's prime, on the curve (VF-10) | `pass-public-good` | `settled-certificate-der-compressed-key`, `settled-certificate-der-off-curve-key`, `settled-certificate-der-key-x-plus-p`, `settled-certificate-profile-p384`, `settled-certificate-profile-rsa`, `settled-certificate-profile-ed25519` |
| unique identifiers | the leaf | none (VF-10) | `pass-public-good` | `settled-certificate-der-unique-identifier` |
| the extension list | the leaf | one or more; each an object identifier, the flag absent or `TRUE`, an `OCTET STRING`; no identifier twice (VF-10) | `pass-public-good` | `settled-certificate-der-extension-twice`, `settled-certificate-der-critical-false-written`, `settled-certificate-der-boolean-false-written`, `settled-certificate-der-extension-value-bare` |
| key usage | extension `2.5.29.15` | critical, digital signature alone (VF-10) | `pass-public-good` | `settled-certificate-der-key-usage-extra-bit`, `settled-certificate-der-key-usage-unused-bits`, `settled-certificate-profile-key-usage-not-critical`, `settled-certificate-profile-no-key-usage` |
| extended key usage | extension `2.5.29.37` | not critical, code signing alone (VF-10) | `pass-public-good` | `settled-certificate-der-purposes-critical`, `settled-certificate-profile-no-purposes`, `settled-certificate-profile-server-auth` |
| the identity | extension `2.5.29.17` | critical, exactly one URI in the form of VF-8 | `pass-public-good` | `settled-certificate-profile-names-not-critical`, `settled-certificate-identity-empty-label`, `settled-certificate-identity-nul`, `settled-certificate-identity-space` |
| subject key identifier | extension `2.5.29.14` | absent, or at least one and at most `LEAF_KEY_ID_MAX_BYTES` bytes (VF-10) | `settled-certificate-der-no-subject-key-identifier-read` | `settled-certificate-der-subject-key-identifier-65`, `settled-certificate-der-subject-key-identifier-empty` |
| authority key identifier | extension `2.5.29.35` | only the key identifier `[0]`, at least one and at most `LEAF_KEY_ID_MAX_BYTES` bytes; its value is not compared (VF-10) | `settled-certificate-der-authority-key-identifier-other-read` | `settled-certificate-der-authority-key-identifier-serial`, `settled-certificate-der-authority-key-identifier-tag-2`, `settled-certificate-der-no-authority-key-identifier` |
| any other extension | the leaf | none (VF-10) | `pass-public-good` | `settled-certificate-der-tls-feature`, `settled-certificate-profile-unknown-not-critical`, `settled-certificate-der-fulcio-7`, `settled-certificate-der-fulcio-23`, `settled-certificate-der-fulcio-critical` |
| the leaf's signature value | the leaf | a `BIT STRING` of no unused bits holding two positive integers, each in its shortest form and at most `ECDSA_INTEGER_MAX_BYTES` bytes (VF-10) | `pass-public-good` | `settled-certificate-der-signature-unused-bits`, `settled-certificate-der-signature-integer-padded`, `settled-certificate-der-signature-integer-long`, `settled-certificate-der-signature-integer-zero` |
| the leaf's signature | the leaf | made by a pinned authority valid at the leaf's `notBefore` and the entry's `integratedTime` (VF-6, VF-9): the library confirms it | `pass-public-good` | `settled-trust-root-window-authority-start-not-before-plus-1`, `settled-trust-root-retired-authority` |
| the older issuer | extension `1.3.6.1.4.1.57264.1.1` | raw printable ASCII, only beside `.1.8` and equal to it (VF-10) | `settled-certificate-der-fulcio-1-read` | `settled-certificate-fulcio-1-other-issuer`, `settled-certificate-fulcio-1-utf8string`, `settled-certificate-fulcio-1-alone`, `settled-certificate-fulcio-1-other-issuer-github` |
| the older claims | extensions `.1.2` to `.1.6` | raw printable ASCII; not read (VF-10) | `settled-certificate-fulcio-2-to-6-read`, `settled-certificate-fulcio-2-space-read` | `settled-certificate-fulcio-2-utf8string`, `settled-certificate-fulcio-6-empty`, `settled-certificate-fulcio-4-control`, `settled-certificate-fulcio-2-del` |
| `issuer` | extension `.1.8` | the form of VF-10's table; the value GitHub Actions' token issuer (R26, `SIGNER_NOT_ALLOWED`) | `pass-public-good` | `settled-certificate-fulcio-8-raw-bytes`, `settled-certificate-fulcio-8-ia5-string`, `settled-certificate-fulcio-8-other-issuer`, `settled-certificate-fulcio-8-upper-case-scheme`, `settled-certificate-fulcio-8-upper-case-host`, `settled-certificate-fulcio-8-del` |
| `buildSignerUri` | extension `.1.9` | the form of VF-10's table; the value by R26 | `pass-public-good` | `settled-certificate-fulcio-9-raw-bytes`, `settled-certificate-fulcio-9-trailing-byte`, `settled-certificate-fulcio-9-raw-bytes-github`, `settled-certificate-fulcio-9-del` |
| `buildSignerDigest` | extension `.1.10` | the form of VF-10's table; the value by R26 | `pass-public-good` | `settled-certificate-fulcio-10-raw-bytes`, `settled-certificate-fulcio-10-long-length`, `refuse-signer-not-allowed`, `settled-certificate-fulcio-10-upper-case`, `settled-certificate-fulcio-10-del` |
| `runnerEnvironment` | extension `.1.11` | the form of VF-10's table; the value by R27 | `pass-public-good` | `settled-certificate-fulcio-11-raw-bytes`, `settled-certificate-fulcio-11-empty`, `settled-certificate-fulcio-11-del` |
| `sourceRepositoryUri` | extension `.1.12` | the form of VF-10's table; the value by R7 | `pass-public-good` | `settled-certificate-fulcio-12-raw-bytes`, `settled-certificate-fulcio-12-non-ascii`, `settled-certificate-fulcio-12-upper-case-owner`, `settled-certificate-fulcio-12-del` |
| `sourceRepositoryDigest` | extension `.1.13` | the form of VF-10's table; the value by R29 | `pass-public-good` | `settled-certificate-fulcio-13-raw-bytes`, `settled-certificate-fulcio-13-invalid-utf8`, `settled-certificate-fulcio-13-del` |
| `sourceRepositoryRef` | extension `.1.14` | the form of VF-10's table; the value by R29 | `pass-public-good` | `settled-certificate-fulcio-14-raw-bytes`, `settled-certificate-fulcio-14-overlong-utf8`, `settled-certificate-fulcio-14-del` |
| `sourceRepositoryIdentifier` | extension `.1.15` | the form of VF-10's table; the value by R7 | `pass-public-good` | `settled-certificate-fulcio-15-raw-bytes`, `settled-certificate-fulcio-15-surrogate-utf8`, `settled-certificate-fulcio-15-del` |
| `sourceRepositoryOwnerIdentifier` | extension `.1.17` | the form of VF-10's table; the value by R7 | `pass-public-good` | `settled-certificate-fulcio-17-raw-bytes`, `settled-certificate-fulcio-17-constructed`, `settled-certificate-fulcio-17-del` |
| `buildTrigger` | extension `.1.20` | the form of VF-10's table; the value by R28 | `pass-public-good` | `settled-certificate-fulcio-20-raw-bytes`, `settled-certificate-fulcio-20-bmp-string`, `refuse-trigger-not-allowed`, `settled-certificate-fulcio-20-upper-case`, `settled-certificate-fulcio-20-del` |
| `runInvocationUri` | extension `.1.21` | the form of VF-10's table; the value by R29 | `pass-public-good` | `settled-certificate-fulcio-21-raw-bytes`, `settled-certificate-fulcio-21-ia5-string`, `refuse-run-mismatch`, `settled-certificate-fulcio-21-upper-case-owner`, `settled-certificate-fulcio-21-del` |
| the claims not read | extensions `.1.16`, `.1.18`, `.1.19`, `.1.22` | the form of VF-10's table; not read | `settled-certificate-fulcio-16-read`, `settled-certificate-fulcio-18-read`, `settled-certificate-fulcio-19-read`, `settled-certificate-der-fulcio-22-read`, `settled-certificate-fulcio-16-space-read`, `settled-certificate-fulcio-16-tilde-read` | `settled-certificate-fulcio-19-not-utf8string`, `settled-certificate-fulcio-22-not-utf8string`, `settled-certificate-fulcio-16-raw-bytes`, `settled-certificate-fulcio-18-raw-bytes`, `settled-certificate-fulcio-16-del` |
| the timestamp list | extension `1.3.6.1.4.1.11129.2.4.2` | in the log form only; its length its own, holding exactly one timestamp (VF-11) | `pass-public-good` | `settled-certificate-sct-twice`, `settled-certificate-sct-none`, `settled-certificate-sct-absent`, `settled-certificate-sct-trailing-byte`, `settled-certificate-sct-list-length-long`, `settled-certificate-sct-github-present` |
| the timestamp's version | the timestamp | `v1` (VF-11) | `pass-public-good` | `settled-certificate-sct-version-1` |
| the timestamp's log | the timestamp | a pinned certificate transparency log (VF-11) | `pass-public-good` | `settled-certificate-sct-unknown-log`, `settled-certificate-sct-unknown-log-beside-first` |
| the timestamp's time | the timestamp | within the leaf's validity, whole seconds, both ends included (VF-11, VF-13) | `settled-certificate-time-sct-at-not-before-read`, `settled-certificate-time-sct-at-not-after-read` | `settled-certificate-time-sct-before-not-before`, `settled-certificate-time-sct-after-not-after` |
| the timestamp's extensions | the timestamp | none (VF-11) | `pass-public-good` | `settled-certificate-sct-extensions` |
| the timestamp's algorithms | the timestamp | SHA-256 and ECDSA (VF-11) | `pass-public-good` | `settled-certificate-sct-algorithm-other` |
| the timestamp's signature value | the timestamp | its length its own, an ECDSA signature value as the leaf's (VF-11) | `pass-public-good` | `settled-certificate-sct-signature-padded` |
| the time-stamp token | `timestampVerificationData` | signed data of the CMS version the table names, exactly one digest algorithm and one signer, time-stamp information as content (VF-12) | `settled-certificate-timestamp-nonce-read` | `settled-certificate-timestamp-other-content-type`, `settled-certificate-timestamp-signed-data-version-1`, `settled-certificate-timestamp-two-digest-algorithms`, `settled-certificate-timestamp-two-signers`, `settled-certificate-timestamp-trailing-byte` |
| the token's digest algorithms | the token | SHA-256, SHA-384 or SHA-512, then nothing or one empty `NULL` (VF-12) | `settled-certificate-timestamp-sha384-read`, `settled-certificate-timestamp-null-parameters-read` | `settled-certificate-timestamp-sha1`, `settled-certificate-timestamp-null-not-empty` |
| the information's version and policy | the token | the version the table names; the policy an object identifier in its shortest form (VF-12) | `settled-certificate-timestamp-accuracy-read` | `settled-certificate-timestamp-version-2`, `settled-certificate-timestamp-policy-not-minimal` |
| the message imprint | the token | the digest of the envelope's signature (VF-12) | `settled-certificate-timestamp-sha384-read` | `settled-certificate-timestamp-imprint-other`, `settled-certificate-timestamp-imprint-short` |
| the token's serial number | the token | as the leaf's serial number (VF-12) | `settled-certificate-timestamp-nonce-read` | `settled-certificate-timestamp-serial-negative` |
| `genTime` | the token | the profile's form, a real instant in the years the profile names, within the leaf's validity (VF-12, VF-13) | `settled-certificate-timestamp-fraction-read`, `settled-certificate-time-gen-time-at-not-before-read` | `settled-certificate-timestamp-fraction-trailing-zero-inside`, `settled-certificate-timestamp-no-seconds`, `settled-certificate-timestamp-gen-time-1969`, `settled-certificate-time-gen-time-after-not-after`, `settled-certificate-timestamp-fraction-ten-digits` |
| the optional elements | the token | in their order, each at most once; ordering only `TRUE`; a nonce an integer in its shortest form; no extensions (VF-12) | `settled-certificate-timestamp-ordering-true-read`, `settled-certificate-timestamp-nonce-read` | `settled-certificate-timestamp-ordering-false-written`, `settled-certificate-timestamp-extensions`, `settled-certificate-timestamp-nonce-not-minimal`, `settled-certificate-timestamp-two-nonces` |
| the log entry's numbers | `tlogEntries` | `logIndex`, `integratedTime` and the proof's numbers as RF-14 says | `pass-public-good` | `settled-bundle-number-leading-zero`, `settled-bundle-number-sign`, `settled-bundle-number-json-number` |
| the log entry's base64 values | `tlogEntries` | RF-2's one form | `pass-public-good` | `settled-bundle-base64-log-id-url-safe`, `settled-bundle-base64-promise-space`, `settled-bundle-base64-root-hash-unpadded`, `settled-bundle-base64-body-line-break` |
| `kindVersion` | the log entry | present, the body's kind and version (RF-14) | `pass-public-good` | `settled-bundle-kind-version-empty`, `settled-bundle-kind-version-other-version` |
| the entry's body | `canonicalizedBody` | RF-14's form, and about this envelope (VF-4) | `pass-public-good` | `settled-bundle-body-extra-member`, `settled-bundle-body-not-canonical`, `settled-bundle-about-payload-hash-other`, `settled-bundle-about-signature-other`, `settled-bundle-about-verifier-other` |
| the entry's promise and proof | the log entry | present and in RF-14's form | `pass-public-good` | `settled-bundle-profile-no-promise`, `settled-bundle-profile-second-log-entry`, `settled-bundle-base64-second-hash` |
| the checkpoint | the proof | RF-15's form: origin, tree size, root hash, one signature line | `settled-bundle-checkpoint-signed-origin-leading-zero-read` | `settled-bundle-checkpoint-extension-line`, `settled-bundle-checkpoint-second-signature`, `settled-bundle-checkpoint-signed-root-hash-other`, `settled-bundle-checkpoint-signed-size-other`, `settled-bundle-checkpoint-signed-tree-id-empty` |
| `integratedTime` | the log entry | within the leaf's validity (VF-13) and the windows of VF-6 | `settled-certificate-time-entry-at-not-before-read` | `settled-certificate-time-entry-before-not-before`, `settled-trust-root-window-log-key-end-integrated-minus-1` |
| the entry's signatures | the log entry | the promise, the checkpoint's signature and the inclusion proof: the library confirms them | `pass-public-good` | `settled-trust-root-retired-log-key` |
| the bundle's `keyid` | the envelope | never read (RF-7) | `settled-bundle-keyid-other` | `settled-bundle-member-unknown` |
| the trusted root's form | `--sigstore-root` | VF-5's form; anything else is bad input | `settled-trust-root-pinned-extras-read` | `settled-trust-root-byte-order-mark`, `settled-trust-root-media-type-other`, `settled-trust-root-extra-member`, `settled-trust-root-key-details-p384`, `settled-trust-root-hash-sha384`, `settled-trust-root-log-id-other`, `settled-trust-root-log-twice`, `settled-trust-root-fraction-10-digits`, `settled-trust-root-year-1969` |
| the trusted root's entries | `--sigstore-root` | each a pinned entry, its window inside the pinned one (VF-9) | `settled-trust-root-second-authority-end-earlier-read` | `settled-trust-root-not-pinned-beside`, `settled-trust-root-widened-authority`, `settled-trust-root-second-authority-issuing-only`, `settled-trust-root-timestamp-authority-not-pinned` |
| the trusted root's windows | `--sigstore-root` | each entry used only within its `validFor` (VF-6) | `settled-trust-root-window-authority-start-not-before`, `settled-trust-root-window-log-key-end-integrated` | `settled-trust-root-window-authority-start-not-before-plus-1`, `settled-trust-root-window-ct-log-end-integrated-minus-1`, `settled-trust-root-retired-ct-log` |
| a key file | `--plane-key`, `--witness-key` | VF-7's one form: a PEM block or one line of base64, each in RF-2's one form | `settled-key-file-raw-line-read`, `settled-key-file-crlf-read` | `settled-key-file-raw-pad-bits`, `settled-key-file-pem-pad-bits`, `settled-key-file-pem-split-lines` |
| a P-256 key file | `--plane-key`, `--witness-key` | the 91-byte SubjectPublicKeyInfo of a point on the curve (VF-17, VF-18) | `settled-p256-key-file-pem-read`, `settled-p256-key-file-raw-line-read` | `settled-p256-key-file-compressed`, `settled-p256-key-file-off-curve`, `settled-p256-key-file-coordinate-at-prime`, `settled-p256-key-file-p384` |
| a P-256 signature | every line a P-256 key signs | canonical DER, low S (VF-19) | `pass-p256-level-1` | `settled-p256-signature-high-s`, `settled-p256-signature-long-form-length`, `settled-p256-signature-padded-integer`, `settled-p256-signature-trailing-byte` |


## Known limits

- Sigstore's public-good trusted root also lists a transparency log key of type
  `PKIX_ED25519` (a log of the newer Rekor version, whose entries are not `dsse` 0.0.1). The
  trusted root form refuses it (VF-5), so the public-good file as Sigstore publishes it is
  bad input until that entry is removed from it; it is not pinned (VF-9).

- The public-good vectors have so far been verified by one Sigstore library only (the
  Python package `sigstore>=4.6,<5`), and only against the in-process stand-in's trusted
  root (`scripts/v2_mock_sigstore.py`). A second implementation, and a real public-good
  root, have not been run against them.
- The GitHub-route vectors that pass stage 2 are non-normative: their signed timestamp is
  issued by the stand-in's test-only timestamp authority and read in its form, but no
  implementation verifies its signature yet ([vectors](../../vectors/v2/README.md)).
- Mixed-order keys are not tested. A key that is an honest key plus a small-order component
  has a valid encoding that is neither one of the eight small-order encodings nor
  non-canonical, so a table cannot catch it, and this reference holds no curve arithmetic to
  test subgroup membership. Defence rests on the issuer's duty
  ([gate key](gate-key-v1.md#keys-never-to-be-enrolled)): an enrolling plane generates or
  accepts only keys in the prime-order subgroup and requires proof of possession at
  enrollment (GK-3, GK-4). This verifier does not do what GK-5 recommends to a verifier that
  can test subgroup membership: refuse a mixed-order key. A P-256 key has no such gap: its
  group has prime order, and the verifier checks its point (VF-18).
- A terminal narrower than 80 columns wraps rows of the text report; the verdict is still
  the exit code or `verdict` in the JSON, never a search of the text.
- An older or newer major version of the optional Sigstore library is reported by its
  version ("the Sigstore library 3.6.1 is installed; this verifier needs sigstore>=4.6,<5"),
  and the public-good route is then not checked (`INCOMPLETE`). A supported version that is
  installed but cannot be loaded or run (a module of it fails to import, memory runs out
  while it loads or verifies) is the runtime's own failure: no verdict and the
  internal-error exit (VF-16), never `INCOMPLETE` and never a refusal.
