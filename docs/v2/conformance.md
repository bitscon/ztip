# ZTIP 2.0 conformance: statements, identifiers and the runner

Status: ZTIP 2.0 development draft. Code: [`ztip/v2/conformance.py`](../../ztip/v2/conformance.py)
(the runner, `ztip conformance`) and
[`scripts/conformance_index.py`](../../scripts/conformance_index.py) (the index and its
checks). Index: [`conformance-index.json`](conformance-index.json). Tests:
[`tests/test_v2_conformance.py`](../../tests/test_v2_conformance.py). What it means to
conform as an issuer, a plane or a verifier: [CONFORMANCE.md](../../CONFORMANCE.md).

## Key words and identifiers

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY" and "OPTIONAL" in the documents of `docs/v2` are to
be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear
in all capitals, as shown here. The same words in lower case do not appear in these
documents at all, so a reader never has to guess whether a sentence is normative. A key word
inside double quotes is a quotation of another specification, not a statement of this one.

The normative statements are:

- every sentence holding one of those key words in capitals (other than "MAY" and
  "OPTIONAL", which allow and do not require). Its identifier is written right after it in
  square brackets, `[XX-n]`: two letters for the document (`RF` receipt file, `CO`
  completion, `AC` acceptance, `AR` acceptance rules, `CT` contract terms, `GK` gate key,
  `WI` witness, `RV` revocations, `ID` identifiers, `VF` verifier, `CF` this document) and a
  number that is never reused;
- every numbered rule, `R0` to `R31` and `R22.signature`: one row of the rule table in
  [acceptance rules](acceptance-rules.md#the-rules). Its identifier is the rule id.

Everything else describes, explains or restates; a field table that says what a rule
refuses points at the rule, and the rule is the statement.

## The index and its check

[`conformance-index.json`](conformance-index.json) holds one entry per statement: its
identifier, the document and section, its kind (`rule`, or the strongest key word), the
rules and reason codes it names, its text, the SHA-256 of that text, and the vectors and
tests that prove it. It is written by `scripts/build-conformance-index.py` from three
sources: the documents; the tests, each of which names the identifiers it proves with
`@pytest.mark.requirement("ID", ...)`; and the vector manifest, where each vector names its
identifiers in `requirements`. Nobody edits the index by hand.

`scripts/build-conformance-index.py --check`, run by the test suite and by the repository's
workflow, fails when:

- a normative statement has no identifier, an identifier is on a sentence without a key
  word, one sentence has two, or an identifier is used twice;
- a word "must", "should" or "shall" in lower case appears anywhere in `docs/v2`;
- an identifier has no test and no vector; a test or a vector names an identifier that does
  not exist; a vector that is not normative is named as proof;
- a rule or a reason code is in the code and not in the documents, or the reverse: the rule
  table's ids and each rule's codes against the code's rule table, the acceptance codes
  against the code's vocabulary, and the issuer codes against the table in
  [completion](completion-v1.md#issuer-reason-codes);
- the index is not what the three sources say. A changed normative sentence changes its
  SHA-256, so it fails here until the index is written again, and the diff shows which
  identifier changed and which tests and vectors prove it.

With `--junit FILE` (a JUnit report of the full test suite) it also fails when any test
the index names did not pass: was skipped, failed or did not run. The repository's workflow
runs it that way; inside the test suite every named vector is run through the reference
verifier, and every named test has to exist in the suite.

## The runner: testing another implementation

`ztip conformance` runs an implementation under test over every normative vector of
[`vectors/v2/`](../../vectors/v2/) with the inputs the manifest gives, and compares the
verdict, the reason codes in their order and the exit code with what the manifest expects:

    ztip conformance --implementation "my-verifier verify" [--vectors vectors/v2] \
        [--route ROUTE ...] [--only VECTOR ...] [--jobs N] [--timeout SECONDS] \
        [--total-timeout SECONDS] [--json]

It prints one line per vector (expected, got, `pass` or `DIFF`) and a summary, and exits 0
only when every vector it ran passed and it ran at least one; 1 when any differs; 2 for bad
input (no implementation, no manifest, an unknown route); 5 for an internal error. Values
the implementation printed are shown escaped and cut, as in the verifier's own report.

The implementation is given as a command template, split like a shell command line but
never run by a shell. Where the template holds the word `{args}`, the vector's arguments go
there; otherwise they are added at the end. The arguments are the receipt file and the
flags of `ztip verify-receipt` that the vector's manifest entry gives
([verifier](verifier.md#inputs)), every path absolute, followed by `--json`.

To be testable, an implementation MUST accept the receipt file and those flags, each
single-valued flag once and `--contract`, `--check-output` and `--other-receipt` repeated,
with the meaning [verifier](verifier.md#inputs) gives them, directly or through the
template. [CF-1] Given `--json`, an implementation MUST print exactly one JSON object on
standard output holding `verdict`, one of `ACCEPTED`, `REFUSED`, `INCOMPLETE` and
`PARTIAL`, and `codes`, an array of the verdict's reason codes. [CF-2] An implementation
MUST exit with the code its verdict maps to: 0 for `ACCEPTED`, 1 for `REFUSED`, 3 for
`INCOMPLETE` and 4 for `PARTIAL`. [CF-3]

Other members of the JSON object are not compared. The order of `codes` is compared: the
runner holds the array as printed against the manifest's, which lists each code once in the
sorted order [verifier](verifier.md) gives a verdict's codes, and it reports a difference in
order alone as `codes order`.

The runner reads standard output with the reference's own strict JSON reader. Output that
is not one JSON object, that holds a member name twice or a number that is not finite, that
has text after the object, or that nests deeper than the reader allows, is a vector that
differs. It does not end the run.

For a vector the manifest marks `display` (its receipt holds text chosen to mislead a
reader of the report) the runner starts the implementation a second time without `--json`
and holds the text report to the display contract: every byte is printable ASCII or a line
feed; the report ends with a line feed; its last line is the verdict word alone; no earlier
line begins with a verdict word; and the exit code is the one the verdict maps to.

### Bounds

The vectors need no network. The runner gives each run a fresh process in a session of its
own, the vectors folder as its working folder and no standard input, and it bounds every
run:

- it reads standard output and standard error as they come and keeps no more than 4194304
  bytes of standard output and 1048576 bytes of standard error; a run that writes more fails
  its vector at that point;
- a run that has not ended within the timeout (`--timeout`, 60 seconds by default, 3600
  seconds at the longest) fails its vector;
- when a run passes a cap or its timeout, and as soon as it has exited, the runner kills the
  whole session, so that nothing the implementation started outlives the vector;
- the whole runner run ends within `--total-timeout` (3600 seconds by default, 86400 seconds
  at the longest): a run still going then is stopped and fails its vector, a vector whose
  turn comes later is reported as not run, and the runner exits 1;
- `--jobs` runs up to 16 vectors at once.

A process that leaves the session it was started in, by starting a session of its own, is
outside what the runner can kill. The runner does not confine an implementation under test:
whoever runs one they do not trust confines it by other means.

### Roles other than the verifier

`--mode` names the role under test. `verifier` is the default and the one mode that can be
run. `plane` and `issuer` are named, and the runner refuses them as bad input (exit 2):
this package has no harness for those roles yet. A runner pass shows nothing about an
issuer or a plane.

A route is the way a receipt's completion was signed: `gate-key` (early warning and level
1), `plane-witnessed`, `public-good` and `github`. An implementation that does not implement
a route passes `--route` for each route it does; the summary names the routes run. The
`github` vectors are structure only and non-normative, so the runner never runs them.

The runner was run against the reference verifier as the first implementation (every
normative vector passes), and against a copy of the reference with one rule broken (the
vectors of that rule differ, and the runner exits 1):
`tests/test_v2_conformance.py`. Its bounds, the strict reading and the display contract are
shown with stand-in implementations in `tests/test_v2_runner_bounds.py`.
