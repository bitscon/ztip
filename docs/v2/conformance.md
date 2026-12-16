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
- every numbered rule, `R0` to `R32` and `R22.signature`: one row of the rule table in
  [acceptance rules](acceptance-rules.md#the-rules). Its identifier is the rule id.

Everything else describes, explains or restates; a field table that says what a rule
refuses points at the rule, and the rule is the statement.

## The index and its check

[`conformance-index.json`](conformance-index.json) holds one entry per statement: its
identifier, the document and section, its kind (`rule`, or the strongest key word), the
rules and reason codes it names, its text, the SHA-256 of that text, the vectors and
tests that prove it, and what a runner pass shows of it (`shownBy`): `vectors` with the
mutants that show it, `harness` with the plane or issuer cases, or `not testable` with the
reason. It also lists every sentence of `docs/v2` that holds requirement language without
a key word in capitals (`requirementLanguage`: the words "never", "always", "only",
"required", "requires", "require", "cannot", "may not", "has to", "have to", "needs to",
"need to", "forbidden", "not allowed"), each as part of an identified statement or left
out, so a reworded one changes the index. It is written by `scripts/build-conformance-index.py` from three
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
- an identifier has no label: no vector, no plane or issuer case, and no reason it is not
  testable; an identifier shown by vectors has no mutant in `scripts/v2-mutants.py` that
  names it, or a mutant's proof vectors do not name what it says it shows;
- an identifier shown by vectors lacks a normative vector in either direction: one it holds
  in (`holds`: an accepted vector, or for a statement of the `github` route alone one that
  is `INCOMPLETE` with no code) and one it breaks (`breaks`: any other); a rule that only
  the implementations agree on, with no vector to hold them to it, is not held;
- a statement's text is not the one `ztip/v2/constants.json` records (`statementDigests`):
  writing the index again does not change the record, so a reworded statement fails until
  the record is changed by hand with the vectors and tests that prove it;
- a table row or a plain sentence that restates a rule without being a statement (it
  names a code span, such as a reason code, a flag or a limit, a rule id, an identifier or a
  stage) is not the one `ztip/v2/constants.json` records for its section
  (`restatementDigests`): a reworded row fails like a reworded statement, until the record is
  changed by hand;
- a document in `docs/v2` carries no identifier and does not say in its first lines that
  it is informative only;
- the identifier list or the mutant table of [CONFORMANCE.md](../../CONFORMANCE.md) is not
  what the index and the mutant suite give (both are written with the index);
- a number in `docs/v2`, or in the ZTIP 2.0 part of [CONFORMANCE.md](../../CONFORMANCE.md),
  is not a value of the constants table [`ztip/v2/constants.json`](../../ztip/v2/constants.json)
  or differs from it. Each entry of the table lists under `stated` the places the documents
  give it; a place that is missing or holds another value fails, after KiB, MiB, minutes,
  hours, days and frequency words (`daily`, `weekly`) are turned into the table's unit, and
  so does any number at no listed place. Numbers written as words count, and a loose
  quantity written with a word such as pair, trio, gross or dozens fails as a form the
  check does not read.
  Not read as numbers: identifiers, rule ids, stage numbers, versions, dates, digests, the
  names of algorithms and of other specifications (only the names the documents use: a
  made-up `SHA-` or `TEST` number is read), the words "one" and "single", and the small
  count words "two" to "four" unless they bound something (`at most two`). The table's `constants` are what the code uses; its
  `figures` are the other numbers the documents give (examples, sizes of real files, other
  systems' limits);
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
verdict, the reason codes in their order and the exit code with what the manifest expects;
when a vector's `expect` names `limits`, the runner also requires each line it names to
begin an entry of the report's `limits` list:

    ztip conformance --implementation "my-verifier verify" [--vectors vectors/v2] \
        [--route ROUTE ...] [--only VECTOR ...] [--jobs N] [--timeout SECONDS] \
        [--total-timeout SECONDS] [--json]

It prints one line per vector (expected, got, `pass` or `DIFF`) and a summary, and exits 0
only when every vector it ran passed and it ran at least one; 1 when any differs; 6 for bad
input (no implementation, no manifest, an unknown route); 5 for an internal error. Values
the implementation printed are shown escaped and cut, as in the verifier's own report.

The implementation is given as a command template, split like a shell command line but
never run by a shell. Where the template holds the word `{args}`, the vector's arguments go
there; otherwise they are added at the end. The arguments are the receipt file and the
flags of `ztip verify-receipt` that the vector's manifest entry gives
([verifier](verifier.md#inputs)), every path absolute, followed by `--json`. A vector
that gives its own command line (`argv` in the manifest: a flag twice, an abbreviation, `--`,
a receipt whose name begins with `-`) is given `--json` and then that line as it is; its
paths are relative to the vectors folder, which is the implementation's working folder for
every vector.

To be testable, an implementation MUST accept the receipt file and those flags, each
single-valued flag once and `--contract`, `--check-output` and `--other-receipt` repeated,
with the meaning [verifier](verifier.md#inputs) gives them, directly or through the
template. [CF-1] Given `--json`, an implementation MUST print exactly one JSON object on
standard output holding `verdict`, one of `ACCEPTED`, `REFUSED`, `INCOMPLETE` and
`PARTIAL`, and `codes`, an array of the verdict's reason codes, or, for input it does not
judge ([bad input](verifier.md#bad-input-or-refused)), `verdict` `BAD_INPUT`, whose codes
are not read. [CF-2] An implementation MUST exit with the code its verdict maps to: 0 for
`ACCEPTED`, 1 for `REFUSED`, 6 for `BAD_INPUT`, 3 for `INCOMPLETE` and 4 for `PARTIAL`.
[CF-3]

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

For a vector the manifest marks `plainText` (its command line asks for help or the version,
which give no verdict) the runner holds the exit code, 6, and that standard output is
text, not empty and not one JSON object; the vector's `expect` names `BAD_INPUT` for that
exit. `plainText` names which text: for `help` the first line begins `usage:`; for `version`
the text is one line that does not begin `usage:` ([verifier](verifier.md#inputs)). So a
verifier that prints its version for help, or its help for the version, fails the vector.

### Bounds

The vectors need no network. The runner starts each run under a process watcher
([`ztip/v2/watcher.py`](../../ztip/v2/watcher.py)): a small process, the leader of a new
session, with the vectors folder as its working folder and no standard input, that starts
the implementation as its child. On Linux the watcher makes itself a child subreaper, so
every process the implementation starts stays its descendant, also when its parent ends or
it leaves the process group or the session. The runner bounds every run:

- it reads standard output and standard error as they come and keeps no more than 4194304
  bytes of standard output and 1048576 bytes of standard error; a run that writes more fails
  its vector at that point;
- a run that has not ended within the timeout (`--timeout`, 60 seconds by default, 3600
  seconds at the longest) fails its vector;
- when the implementation exits, or when the runner stops a run (a cap, a timeout), the
  watcher kills every descendant it still has, again until none is left, and the runner
  then kills every process whose session is the run's session;
- the runner is a child subreaper too: when the implementation kills or stops its watcher,
  what it started becomes the runner's child, and the runner kills it and everything under
  it when the watcher has ended or at the timeout, and fails the vector ("N process(es) it
  started outlived the run's process watcher and were still running: killed"). So nothing
  the implementation started outlives its vector, unless it kills the runner itself;
- a vector fails when the watcher found a process still running that had left the run's
  process group or session ("N process(es) it started left the run's process group or
  session and were still running: killed"). A child still running in the run's own process
  group is killed and does not fail the vector;
- the whole runner run ends within `--total-timeout` (3600 seconds by default, 86400 seconds
  at the longest): a run still going then is stopped and fails its vector, a vector whose
  turn comes later is reported as not run, and the runner exits 1;
- `--jobs` runs up to 16 vectors at once;
- every run of the implementation is contained, on every machine: the runner starts it
  through `ztip/v2/contain.py`, which, before the implementation's first instruction, sets
  "no new privileges" (a set-user or set-group program such as `crontab` or `at` runs
  without its privileges), installs a Landlock rule set (Linux, unprivileged) under which
  nothing may be written, made, removed or renamed outside a folder of the run's own (the
  runner makes it, names it in `TMPDIR` and removes it after the run) and `/dev/null`, no TCP
  connection may be made or port bound (Landlock ABI 4 and later) and, where the kernel has
  them (ABI 6 and later), no abstract UNIX socket outside the run may be reached and no
  signal sent outside it; and a seccomp filter that is an allow-list: only the calls a
  program needs to read its files, use its own memory, threads, signals, clocks and limits,
  write inside its folder and start programs are allowed (`ALLOWED` in `contain.py`, by
  name, for x86_64 and aarch64), and every other call fails with "operation not
  permitted". So no socket of any family can be made (no session bus, no
  `systemd/private`, no `systemd-run --user`, no remote shell to the local host, no
  network); no `ptrace`, `process_vm_readv` or `process_vm_writev`, `pidfd_getfd`,
  `pidfd_send_signal`, `io_uring_setup`, `bpf`, `perf_event_open`, `userfaultfd`, `mount`,
  `unshare` or `setns`; no file's mode, owner, times, extended attributes or inode flags
  change (Landlock does not cover metadata); no System V segment, message queue or
  semaphore set, POSIX message queue or kernel key is made, used, changed or removed,
  the user's own included; and no other process's priority, limits, CPUs, scheduling, I/O
  class or memory placement is touched (`setpriority`, `sched_setaffinity`,
  `sched_setscheduler`, `sched_setparam`, `sched_setattr`, `ioprio_set`, `migrate_pages`,
  `move_pages`); no file is locked or leased (`flock` is refused, and so are `fcntl`'s
  locks, leases and signal requests), so the implementation can never make another program
  wait on a file it holds. Four calls are allowed only in part: `ioctl` for the terminal and
  descriptor requests a runtime makes (never one that sets inode flags), `fcntl` for the
  requests on its own descriptors (`F_DUPFD`, `F_DUPFD_CLOEXEC`, `F_GETFD`, `F_SETFD`,
  `F_GETFL`, `F_SETFL`), `prlimit64` on the process itself, and `clone` without a namespace
  flag; `clone3`, whose flags a filter
  cannot read, answers "not implemented", so the C library falls back to `clone`. A call
  of another architecture's numbering ends the process.
  So the implementation can neither have the user's service manager, a job scheduler or a
  remote shell start a process that outlives its vector, nor leave a file behind that one
  would start later (a unit file, a shell start-up file, a crontab), nor change what other
  programs of the same user hold. Before the first vector the runner checks, in a contained
  child, that a UNIX socket cannot be made, that a file outside the run's folder cannot be
  written, that the metadata of a file it wrote cannot be changed, and that each call of
  its own fixed list (`PROBES` and `PARTIAL_PROBES` in `conformance.py`, by name, written
  apart from the filter's table) is refused, each made with a bad descriptor, address,
  process id or flag so that none can change anything even where the filter is missing.
  A filter that allows one of them fails this check. Where the containment cannot be
  installed (no Landlock, no seccomp, an architecture it does not know) or does not hold,
  the runner refuses to start any vector and says why in each vector's result ("not run:
  the runner cannot contain the implementation here: ..."). There is no flag that runs an
  implementation uncontained.
  Where the kernel lets an unprivileged program make one, the implementation also runs in a
  user namespace and an inter-process communication namespace of its own, made before the
  Landlock rules and the filter: it cannot see or reach any System V object or POSIX
  message queue of the user's, and whatever it makes there ends with its run. The runner
  checks before the first vector, in a contained child, whether the run gets its own
  namespace ("ipc namespace: own" or "ipc namespace: shared" in the self-check).
  A kernel that restricts unprivileged user namespaces may make the namespace and still
  refuse its user map (the `setgroups` and `uid_map` writes); the implementation then runs
  in it as the kernel's overflow user (`nobody`) and sees that user as the owner of every
  file it is handed. No rule of ZTIP 2.0 reads who owns a file, so the verdict is the same;
  an implementation that decides anything by a file's owner would behave differently
  under the runner than outside it.
  Around every run the runner also proves that nothing outside the run changed, with a
  listing taken before the first vector and again after every run and compared both ways,
  so an entry that disappeared shows as well as one that is new or changed: every file and
  folder under the suite's folder and each file it hands the implementation (the receipt,
  every input file of the vector and the implementation's program), with its type, size,
  mode, owner, group, modification time, inode flags and extended attributes. The user's
  System V objects are compared only for the processes the run started, from a listing
  taken just before the run and one taken after it: with the run's own namespace they are
  out of its reach and not compared at all; without it, an object counts only when the
  kernel's row names a process of the run (a segment's creator or last user, a queue's
  last sender or receiver), each with its state (a queue's message count, a segment's
  attach count and times). The watcher records every process of the run it sees, the
  implementation's own first. Another program of the same user that makes, changes or
  removes its own objects while a vector runs is therefore never counted, so a shared host
  neither fails a conformant implementation nor stops the mutant suite. What names no
  process of the run (a semaphore set, a queue never used, a POSIX message queue, a kernel
  key) is not compared; the filter refuses every call that would make, use or remove one,
  and the self-check before the first vector proves it. A
  handed file whose metadata changed is restored to what was recorded and fails the vector
  ("changed the metadata of ...: restored"); an entry of the suite's folder added, changed
  or removed fails the vector ("removed ... in the suite's folder: ..."); a new object, one
  whose state changed or one that disappeared, of those compared, fails the vector ("left
  ... behind", "changed ... object(s) it did not make", "removed ... object(s) it did not
  make"). The runner never removes, restores or recreates an object.
  Shown in `tests/test_v2_runner_service_manager.py`.

What this does not reach: a program the implementation can reach without a socket and
without writing outside its folder (a device it may open for writing) is not shut off; on a kernel without Landlock ABI 6 an implementation
can still signal the runner, and one that kills the runner ends the run with no result.
When more than one vector runs at once (`--jobs`), a process found after its watcher was killed
fails the vector whose run ended first, which may be another vector of the same run. Where
there is no `/proc` or no child subreaper (outside Linux), the watcher kills only the
run's process group and cannot see a process that left it. The runner's containment bounds what
an implementation can leave behind; it reads every file the user can, so whoever runs one
they do not trust with their files confines it by other means as well. These bounds are shown with forking stand-ins in
`tests/test_v2_runner_session.py`.

### Roles other than the verifier

`--mode` names the role under test: `verifier` (the default), `plane` or `issuer`. Plane
and issuer modes run the cases of [`vectors/v2/roles`](../../vectors/v2/roles/manifest.json)
through the harness in [`ztip/v2/roles.py`](../../ztip/v2/roles.py), with the same bounds as
verifier mode. Each case is a folder with a request, `request.json`, whose paths are
relative to its own folder; the runner starts the implementation as `TEMPLATE COMMAND
--request REQUEST` and judges what it prints, using this package's verifier as the judge.
`--list` prints the cases (or, in verifier mode, the vectors) that would run and runs none.
A line a role prints is taken exactly: its bytes, then a single LF, and no CR anywhere. A
receipt holds those bytes as they are and a line digest is taken over them, so a role that
ends its line with CR LF fails the case (faults `enroll-crlf`, `accept-crlf`, `issue-crlf` of
the test doubles).

To be testable as a plane, an implementation MUST take the commands `accept` and
`enroll` with `--request`, sign with the test key the request names (a file whose last word
is the key in hexadecimal: an Ed25519 seed, or a P-256 scalar when the word before it is
`ecdsa-p256`), and answer as follows. [CF-4] For `accept` it prints one line, its signed acceptance: the request's draft
with `verificationResult`, `verifiedLevels`, the reason codes, the current contract and the
digests of the lines it accepts filled in from the receipt lines, the contract versions
(one marked current), its nonce records and the revocation list the request gives. The
harness requires the acceptance to verify under the plane's key, its decision to be the
case's, and the receipt the case's lines and that acceptance make to get the case's
verdict. The draft's chain link is signed as the draft gives it: one case is above the
genesis seq, its judge given the previous receipt the link names, and one names a stale
link, so the receipt it makes is refused. For `enroll` it prints its signed enrollment line, or refuses: exit 1 and one JSON
object whose `refused` names the reason, `KEY_INVALID` for a key in no accepted form
(whatever the proof) and `PROOF_OF_POSSESSION_MISSING` for a proof that is missing or does
not verify under the key; the harness compares it with the case's, so a plane that skips a
key check and then refuses only the proof fails the case. The harness requires a signed enrollment line to be one a verifier reads with no problem
(the exact envelope, its members and its signature entries: RF-9, RF-10, R1), to verify
under the plane's key, to match the enrollment schema, and to sign the request's draft
exactly: the draft is the whole statement, so a plane that widens, adds to or changes
anything it was asked to enroll (the posture, the issue date as much as the key or the
window) fails `enroll-valid`. The cases enroll an honest key with a proof of possession, and offer
a small-order key, a non-canonical encoding and a mixed-order key (GK-1, GK-3), and a key
with no proof or a wrong one (GK-4); with a P-256 key they enroll an honest key with its
proof, and offer a point off the curve, the hybrid form of a valid point with its owner's
proof, a point written with y + p, no proof, a stranger's proof and the high-S twin of the
honest proof (GK-6), and enroll once as a plane whose acceptance key is P-256, which signs
its enrollment line in the one form (GK-6); they ask it to accept passing receipts, one of
them as a plane whose acceptance key is P-256 (GK-6), receipts it
is to sign `FAILED` with the right codes (AR-2, AR-3), a nonce used twice and one expired,
a revoked key, and a current contract that is not the last one listed (AR-10).

To be testable as an issuer, an implementation MUST take the command `issue` with
`--request`, and either print one line, its completion signed with the gate key the request
names, or refuse with exit 1 and one JSON object with `refused`. [CF-5] The request gives
its enrollment line, the level asked for and a draft completion whose checks have run. The
cases ask it to sign passing work at early warning and level 1 and work with a failed
check (R15), and to refuse work above its key's ceiling (R8), work not on a clean copy at
level 1 (R16) and check definitions taken from the tree under test (R14). The harness
requires a signed completion to verify under the gate key, carry the case's result, and make, with the
case's enrollment and an acceptance the harness signs with the plane's test key, a receipt
that gets the case's verdict; a wrong binding to the enrollment fails there (R7).

The test doubles in `scripts/role-doubles` (marked TEST DOUBLE: they are not a plane or a
gate) pass every case of their mode, and each fault they can be told to have fails the
cases of the duty it breaks (`tests/test_v2_roles.py`). A plane or issuer pass shows the
duties its cases name and nothing more: an issuer's enforcement of the work itself, a
plane's storage and serving of contract versions and of revocation lists, and the
`plane-witnessed` witness are not run.

A route is the way a receipt's completion was signed: `gate-key` (early warning and level
1), `plane-witnessed`, `public-good` and `github`. An implementation that does not implement
a route passes `--route` for each route it does; the summary names the routes run. The
`github` vectors are structure only and non-normative, so the runner never runs them.

The runner was run against the reference verifier as the first implementation (every
normative vector passes), and against a copy of the reference with one rule broken (the
vectors of that rule differ, and the runner exits 1):
`tests/test_v2_conformance.py`. Its bounds, the strict reading and the display contract are
shown with stand-in implementations in `tests/test_v2_runner_bounds.py`.
