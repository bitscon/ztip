# ZTIP 2.0 identifiers

Status: ZTIP 2.0 development draft.

One character rule for every identifier a gate or a plane chooses and every later reader
displays, logs or compares. It is defined once, in
[`ztip/v2/identifiers.py`](../../ztip/v2/identifiers.py). The JSON Schema form,
[`schemas/v2/identifiers.schema.json`](../../schemas/v2/identifiers.schema.json), is
generated from it by `scripts/generate-identifier-schema.py`; a test fails if the two differ.

| Identifier | Allowed | Length | Schema definition |
|---|---|---|---|
| Name part: check id, session id, agent name | ASCII letters, digits, `.` `_` `-`; the first character a letter or digit | 1 to 128 | `namePart` |
| Repository | name parts joined by `/`; so no part is empty, `.` or `..` (the same as the owner and repository rules of common hosts) | 1 to 256 | `repositoryName` |
| Gate id | a name part that may also carry `~` (the hashed form `gate~slug~hash` must fit) | 1 to 128 | `gateId` |
| Event kind | lowercase letters, digits, `_` | 1 to 64 | `eventKind` |
| Key-signed issuer id | `zti-gate:` followed by a gate id | | `gateIssuerId` |

No other character: no space, quote, backslash, `$`, backtick, control character,
invisible or right-to-left character, nothing outside ASCII. A leading `-` is refused, so
no identifier reads as a command option.

Identifiers are compared and displayed, never placed inside a command. Where an
implementation shows a command a person may copy, it quotes every value with one shared
quoting helper.

A receipt with an identifier outside the rule is refused `IDENTIFIER_INVALID` (rule R17).

A note for schema authors: the generated patterns end with `(?![\s\S])` instead of `$`.
Validators built on Python's `re` let `$` match before a final newline, so `^lint$` would
accept `"lint\n"`. The lookahead means end of input in both ECMA-262 and Python.
