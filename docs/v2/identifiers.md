# ZTIP 2.0 identifiers

Status: ZTIP 2.0 development draft.
Informative only: this document carries no identifiers of its own. What it requires is
held by the numbered rules of [acceptance rules](acceptance-rules.md#the-rules) and the
statements of [the receipt file](receipt-file.md), which name what it defines.

One character rule for every identifier a gate or a plane chooses and every later reader
displays, logs or compares. It is defined once, in
[`ztip/v2/identifiers.py`](../../ztip/v2/identifiers.py). The JSON Schema form,
[`schemas/v2/identifiers.schema.json`](../../schemas/v2/identifiers.schema.json), is
generated from it by `scripts/generate-identifier-schema.py`; a test fails if the two differ.

| Identifier | Allowed | Length | Schema definition |
|---|---|---|---|
| Name part: check id, session id, agent name | ASCII letters, digits, `.` `_` `-`; the first character a letter or digit | 1 to 128 | `namePart` |
| Repository | segments joined by `/`; a segment is ASCII letters, digits, `.` `_` `-`, starts with a letter, a digit or `.` (so `org/.github` and `user/.dotfiles` are valid), and is never made of dots only (`.`, `..`, `...` are refused); no empty segment | 1 to 256 | `repositoryName` |
| Gate id | a name part that may also carry `~` (so that the hashed form `gate~slug~hash` fits) | 1 to 128 | `gateId` |
| Event kind | lowercase letters, digits, `_` | 1 to 64 | `eventKind` |
| Key-signed issuer id | `zti-gate:` followed by a gate id | | `gateIssuerId` |
| Version label: `contract.version`, software and plane versions | ASCII letters, digits, `.` `_` `-` `+` `~`; the first character a letter or digit | 1 to 64 | `label` |
| HTTPS URI: a level-2 issuer id, `resourceUri`, `policy.uri`, `inputAttestations[].uri`, a contract's `repository.uri` | `https://`, a host of at most 253 letters, digits, `.` and `-` (beginning and ending with a letter or digit), an optional port of at most 5 digits, then path, query and fragment of letters, digits, `-` `.` `_` `~` `!` `*` `+` `,` `=` `:` `@` `/` `?` and `%XX` escapes | 1 to 2048 | `httpsUri` |
| Contract path pattern | see [contract terms](contract-terms-v1.md#path-patterns) | 1 to 1024 | `pathPattern` |
| Git ref: a level-2 completion's `source.ref`, a witness's `sourceRepositoryRef` | `refs/` then segments of ASCII letters, digits, `.` `_` `-` joined by `/`; no segment empty, made of dots only or starting with `-` (a branch with other characters cannot reach level 2) | 1 to 255 | `gitRef` |

No other character: no space, quote, backslash, `$`, `(`, `)`, `;`, `&`, `'`, backtick,
control character, invisible or right-to-left character, nothing outside ASCII, in any
kind, URIs included. A leading `-` is refused, so no identifier reads as a command option.

## Every identifier field

`IDENTIFIER_FIELDS` in [`ztip/v2/identifiers.py`](../../ztip/v2/identifiers.py) lists every
field that holds an identifier, with its kind. Rule R17 checks every one of them; the
schemas use the same kinds; a table test sets each field to each of `$ ( ) ; & '` and
requires both R17 and the schema to refuse it, and another test requires the table and the
schemas to list the same fields.

| Statement | Fields |
|---|---|
| Completion | `repository.name`; `issuer.id` (`gateIssuerId` or `httpsUri`); `issuer.software` names (`namePart`) and versions (`label`); `contract.version` (`label`); `checks[].id`; `enforcement.session`; `source.ref` (`gitRef`) |
| Enrollment | `gate.id`; `repositories[]` |
| Acceptance | `verifier.version` names and versions; `resourceUri`; `policy.uri`; `inputAttestations[].uri`; `https://zerotrustintelligence.io/ztip/session.id` |
| Contract terms | `repository.name`; `repository.uri`; `checks[].id`; `forbiddenPaths[]`; `allowedPaths[]`; `level2.signers[].uri` |
| Witness | `token.issuer`; `claims.buildSignerUri`, `claims.sourceRepositoryUri`, `claims.runInvocationUri` (`httpsUri`); `claims.runnerEnvironment` (`namePart`); `claims.sourceRepositoryRef` (`gitRef`); `claims.buildTrigger` (`eventKind`) |

## One definition for the protocol and the product

The repository-name rule here is the one the product's own name check applies, character
for character, including the leading-dot change that admits `org/.github`. The
single definition is `REPOSITORY` in `ztip/v2/identifiers.py` (with its schema projection
`repositoryName`); an implementation that checks names elsewhere copies it from there and
tests itself against the identifier table in `tests/test_v2_statements.py`.

Identifiers are compared and displayed, never placed inside a command. Where an
implementation shows a command a person may copy, it quotes every value with one shared
quoting helper.

A receipt with an identifier outside the rule is refused `IDENTIFIER_INVALID` (rule R17).

A note for schema authors: the generated patterns end with `(?![\s\S])` instead of `$`.
Validators built on Python's `re` let `$` match before a final newline, so `^lint$` would
accept `"lint\n"`. The lookahead means end of input in both ECMA-262 and Python.
