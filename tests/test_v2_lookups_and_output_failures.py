"""Lookups keyed only by strings, padding, output failures, future-dated
acceptances and mixed-order keys.

* No receipt reaches the internal-error path: a value read from an input is
  never the key of a dictionary or set lookup unless it is a string. The binding
  type that did (a list or an object raised ``TypeError``) is a coded refusal,
  every node of every input set to a list or an object never raises, and a
  structural test finds every lookup in the package whose key is not shown to
  be a string, so the next one cannot be added silently.
* No behaviour depends on a docstring or an assert: the command's tests and
  every vector run under ``python -OO``.
* Padding cannot place a verdict word where a terminal wraps a row: runs of two
  or more spaces are shown, every value is cut at 64 characters, and every line
  of the report is folded within 79 columns.
* Every failure to write or flush standard output exits 5, never 0 and never
  the interpreter's 120.
* An acceptance dated after the verifier's clock plus the skew is refused
  ``TIME_INVALID`` wherever it appears, and never decides which result is newest.
* Mixed-order keys: a stated limit and the issuer's duty, in the documents.
"""

import ast
import copy
import errno
import importlib.util
import io
import json
import os
import subprocess
import sys
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tests"))

import _lookup_guard  # noqa: E402
from _v2_signed import S, judge  # noqa: E402
from test_v2_report_and_input_safety import Files, assert_safe_text, deadline, run  # noqa: E402
from ztip.v2 import command, display, rules, verify  # noqa: E402
from ztip.v2 import codes as C  # noqa: E402

PACKAGE = REPO_ROOT / "ztip"
DOCS = REPO_ROOT / "docs" / "v2"
VECTORS = REPO_ROOT / "vectors" / "v2"
VERDICT_WORDS = ("ACCEPTED", "REFUSED", "INCOMPLETE", "PARTIAL")
OUTCOMES = set(VERDICT_WORDS)
ROUTES = ("early-warning", "level-1", "plane-witnessed", "public-good", "github")
HAVE_SIGSTORE = importlib.util.find_spec("sigstore") is not None
NOT_STRINGS = (["plane-enrollment"], {"type": "plane-enrollment"}, [[]], {}, [], 7, 1.5, None,
               True)
CONTAINERS = ([], {}, [[]], {"a": {}})


# -- a receipt can never reach the internal-error path ---------------------------------

@pytest.mark.requirement("AR-1", "R0")
@pytest.mark.parametrize("value", NOT_STRINGS, ids=repr)
@pytest.mark.parametrize("route", ROUTES)
def test_a_binding_type_that_is_not_a_string_is_a_coded_refusal(route, value):
    case = S.passing(route, "sha1")
    case["completion"]["predicate"]["repository"]["binding"]["type"] = value
    verdict = judge(case)
    assert verdict.outcome == "REFUSED"
    assert C.STATEMENT_INVALID in verdict.codes


def _small_receipt(binding_type) -> bytes:
    """A few hundred bytes: one unsigned completion statement on one line."""
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"digest": {"gitTree": "ab" * 20}}],
        "predicateType": S.ZTIP + "completion/v1",
        "predicate": {"repository": {"binding": {"type": binding_type}}},
    }
    return json.dumps(statement, separators=(",", ":")).encode() + b"\n"


@pytest.mark.parametrize("value", [["plane-enrollment"], {"type": "plane-enrollment"}], ids=repr)
@pytest.mark.parametrize("as_json", [False, True])
def test_a_small_unsigned_receipt_with_such_a_binding_is_refused_not_an_internal_error(
        tmp_path, value, as_json):
    data = _small_receipt(value)
    assert len(data) < 400
    files = Files(tmp_path, S.level1(), data)
    code, out, err = run(files.args(json=True if as_json else None))
    assert code == 1, (out, err)
    if as_json:
        assert json.loads(out)["verdict"] == "REFUSED"
    else:
        assert out.endswith("\nREFUSED\n")
    assert "internal error" not in err


def _paths(node, path=()):
    yield path
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _paths(value, path + (key,))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _paths(value, path + (index,))


def _set(node, path, value):
    for step in path[:-1]:
        node = node[step]
    node[path[-1]] = value


@pytest.mark.requirement("AR-1")
@pytest.mark.parametrize("route", ROUTES)
def test_every_statement_node_set_to_a_list_or_an_object_never_raises(route):
    base = S.passing(route, "sha1")
    runs = 0
    with deadline(120):
        for kind in ("enrollment", "completion", "witness", "acceptance"):
            if base.get(kind) is None:
                continue
            for path in list(_paths(base[kind]))[1:]:
                for value in CONTAINERS:
                    case = copy.deepcopy(base)
                    _set(case[kind], path, value)
                    assert judge(case).outcome in OUTCOMES, (kind, path, value)
                    runs += 1
    assert runs > 300


@pytest.mark.requirement("AR-1")
@pytest.mark.parametrize("route", ("level-1", "plane-witnessed", "public-good"))
def test_every_contract_and_revocation_list_node_set_to_another_type_never_raises(route):
    from ztip.v2.model import ContractVersion
    base = S.passing(route, "sha1")
    contract = json.loads(base["contracts"][-1])
    listed = json.loads(S.revocation_list(revoked=((S.STRANGER, "2026-12-03T10:00:00Z",
                                                    "test"),)))
    statement = json.loads(__import__("base64").b64decode(listed["payload"]))
    with deadline(120):
        for path in list(_paths(contract))[1:]:
            for value in CONTAINERS + (1, None, True, "x"):
                changed = copy.deepcopy(contract)
                _set(changed, path, value)
                data = json.dumps(changed).encode()
                try:
                    ContractVersion.from_bytes(data)
                except ValueError:
                    continue
                case = copy.deepcopy(base)
                case["contracts"] = base["contracts"][:-1] + [data]
                assert judge(case).outcome in OUTCOMES, (path, value)
        for path in list(_paths(statement))[1:]:
            for value in CONTAINERS + (1, None, True, "x"):
                changed = copy.deepcopy(statement)
                _set(changed, path, value)
                data = S.compact(S.envelope(S.render(changed), S.PLANE)) + b"\n"
                assert judge(base, revocations=data).outcome in OUTCOMES, (path, value)


def test_every_other_acceptance_node_set_to_another_type_never_raises():
    base = S.level1("sha1")
    with deadline(120):
        for path in list(_paths(base["acceptance"]))[1:]:
            for value in CONTAINERS + (1, None):
                other = copy.deepcopy(base)
                _set(other["acceptance"], path, value)
                try:
                    data = S.assemble(other, link=False)
                except Exception:   # the test signer cannot build it: nothing to judge
                    continue
                verdict = judge(base, other_receipts=[data])
                assert verdict.outcome in OUTCOMES, (path, value)


# The structural test. Every lookup in the package whose key is not a literal, a
# module constant, a loop over constants, or checked to be a string where it is
# used (see tests/_lookup_guard.py) is listed here with the reason its key is a
# string, or of a type the package made itself. A new lookup keyed by a value read
# from an input fails this test until it goes through ztip.v2.guard (member,
# lookup) or it is added here with a reason.
OWN = "the key is a value of the package's own making, never read from an input"
CONSTANT = "the key is a constant string of the package"
PROC = "a process id the watcher parsed with int() from /proc, never read from an input"
REVIEWED = {
    ('keyhistory.py', 'KeyHistory.newest', 'self.changes[-1]'):
        'the last change of a tuple the reader built, by the int literal -1',
    ('keyhistory.py', 'KeyHistory.last_era', 'ends[-1]'):
        'the last of a non-empty list of ints the method built, by the int literal -1',
    ('keyhistory.py', '_read', 'count.get(change.history_era, 0)'):
        'an era the schema checked as a whole number, plus one for a break, in a dict the '
        'reader built',
    ('keyhistory.py', '_read', 'count[change.history_era]'):
        'an era the schema checked as a whole number, plus one for a break, in a dict the '
        'reader built',
    ('keyhistory.py', '_read', 'count[over[0]]'):
        'a key of the dict itself, taken from its own items',
    ('verify.py', 'verify_receipt', "p.split(': ', 1)[-1]"):
        'the last part of a str split of a detail the package wrote, by the int literal -1',
    ('keyhistory.py', '_judge', 'entries[i - 1]'):
        'an int index from enumerate, one below it, over a list the reader built',
    ('keyhistory.py', '_judge', '{entries[0].old}'):
        'key bytes the reader decoded and checked itself, in a set of such bytes',
    ('keyhistory.py', '_judge', 'by_old.setdefault(change.old, change)'):
        'key bytes the reader decoded and checked itself, in a dict of such bytes',
    ('keyhistory.py', '_read', 'change.content in seen'):
        'signed content text the reader built from a line it split, in a dict of such texts',
    ('keyhistory.py', '_judge', 'change.new in in_line'):
        'key bytes the reader decoded and checked itself, in a set of such bytes',
    ('keyhistory.py', '_judge', 'in_line.add(change.new)'):
        'key bytes the reader decoded and checked itself, in a set of such bytes',
    ('rules.py', 'role_keys', "raw not in plane_keys(anchors, 'enrollment')"):
        "key bytes decoded and checked as 32 bytes, among the key bytes of the plane's line",
    ('rules.py', 'r32_chain_link', 'known.setdefault(prior.seq, prior.identity())'):
        'a chain position chain_of read and checked as two ints before it is held',
    ('rules.py', 'r32_chain_link', 'known.setdefault(one.seq, one.identity())'):
        'a chain position chain_of read and checked as two ints before it is held',
    ('rules.py', 'anchoring', 'by_seq.get(at - 1, [])'):
        'an int one below a held chain seq, which chain_of checked as an int',
    ('rules.py', 'anchoring', 'by_seq[at]'):
        'a held chain seq, which chain_of checked as an int, from the keys of the same dict',
    ('rules.py', 'anchoring', 'by_seq.get(crossed.seq - 1, [])'):
        'an int one below a key change seq, which the key history reader checked as an int',
    ('rules.py', 'seq_fork', 'first.setdefault(one.seq, one)'):
        'a chain position chain_of read and checked as two ints before it is held',
    ('keyhistory.py', '_judge', 'named.setdefault(change.at, change.last)'):
        'a position of two ints the reader matched against the schema, in a dict of such',
    ('keyhistory.py', '_judge', 'era in starts'):
        'an era the reader counts itself from 0, in a dict of such eras',
    ('keyhistory.py', '_judge', 'change.last not in starts[era]'):
        'a line digest the reader matched against the schema, among line digests it computed',
    ('keyhistory.py', '_judge', '{pinned}'):
        "the caller's pinned key bytes, in a set of key bytes",
    ('keyhistory.py', '_judge', 'change.old not in reached'):
        'key bytes the reader decoded and checked itself, in a set of such bytes',
    ('keyhistory.py', '_judge', 'reached.add(change.old)'):
        'key bytes the reader decoded and checked itself, in a set of such bytes',
    ('keyhistory.py', '_judge', 'c.new not in reached'):
        'key bytes the reader decoded and checked itself, in a set of such bytes',
    ('keyhistory.py', '_read', 'seen[change.content]'):
        'signed content text the reader built from a line it split, in a dict of such texts',
    ('keyhistory.py', '_read', 'entries[seen[change.content]]'):
        'an int index the reader stored itself, over the list it built',
    ('keyhistory.py', '_read', 'd not in kept.lines'):
        'a line digest the package computed, among line digests it computed',
    ('keyhistory.py', '_judge', 'by_new.setdefault(change.new, [])'):
        'key bytes the reader decoded and checked itself, in a dict of such bytes',
    ('keyhistory.py', '_judge', 'by_new.pop(waiting.pop(), ())'):
        'key bytes the walk took from that dict or the pinned key, in a dict of such bytes',
    ('keyhistory.py', '_line_order', '{id(first)}'):
        'the id of a record the reader built, an int, in a set of such ints',
    ('keyhistory.py', '_line_order', 'id(following) in taken'):
        'the id of a record the reader built, an int, in a set of such ints',
    ('keyhistory.py', '_line_order', 'taken.add(id(following))'):
        'the id of a record the reader built, an int, in a set of such ints',
    ('keyhistory.py', '_line_order', 'id(c) not in taken'):
        'the id of a record the reader built, an int, in a set of such ints',
    ('rules.py', 'history_fork', 'at.setdefault(one.seq, [])'):
        'a position chain_of built as a tuple of two ints, in a dict of such tuples',
    ('rules.py', 'history_fork', 'at.get(change.at, ())'):
        'a position the key history reader built as a tuple of two ints, in a dict of such tuples',
    ('keyhistory.py', '_line_order', 'c.old not in news'):
        'key bytes the reader decoded and checked itself, in a set of such bytes',
    ('keyhistory.py', '_line_order', 'ordered[-1]'):
        'the last of a non-empty list the function built, by the int literal -1',
    ('keyhistory.py', '_line_order', 'by_old.get(ordered[-1].new)'):
        'key bytes the reader decoded and checked itself, in a dict of such bytes',
    ('rules.py', 'era_start_fault', 'one.link in started.lines'):
        'a line digest chain_of matched as a digest, among line digests the package computed',
    ('keyhistory.py', '_judge', 'starts[era]'):
        'an era the reader counts itself from 0, in a dict of such eras',
    ('keyhistory.py', '_judge', 'pinned not in in_line'):
        "the caller's pinned key bytes, among key bytes the reader decoded itself",
    ('rules.py', 'anchoring', 'by_seq.setdefault(one.seq[1], [])'):
        'the seq of a chain position chain_of read and checked as an int before it is held',
    ('rules.py', 'anchoring', 'crossings[-1]'):
        'the last of a non-empty list of key changes, the empty one returned before',
    ('verify.py', 'verify_receipt', 'held.get((one.era, one.seq - 1), set())'):
        'a position of two ints the key history reader matched against the schema',
    ('verify.py', 'verify_receipt', 'one.last in there'):
        'a line digest the key history reader matched against the schema, among line '
        'digests the package computed',
    ('verify.py', '_held_lines.keep', 'held.setdefault(link[0], set())'):
        'a chain position chain_of read and checked as two ints before it is held',
    ('verify.py', '_held_lines.keep', 'held.setdefault(link[0], set()).add(digest)'):
        'a chain position chain_of read and checked as two ints before it is held',
    ('leaf.py', '_extensions', 'FULCIO[name] in FULCIO_OLDER'):
        "an int from the package's own table, tested against a range of ints",
    ('conformance.py', '_listing', 'found[os.path.relpath(path, folder)]'):
        'a path below the suite folder the runner itself walked, a str it made',
    ('conformance.py', '_objects', "found[f'key {fields[0]}']"):
        'an f-string the runner made, a str',
    ('conformance.py', '_objects', "found[f'mqueue {name}']"):
        'an f-string the runner made, a str',
    ('conformance.py', '_objects', "found[f'{kind} {lookup(row, head[1])}']"):
        'an f-string the runner made, a str',
    ('conformance.py', '_object_pids', "found[f'{kind} {lookup(row, head[1])}']"):
        'an f-string the runner made, a str',
    ('conformance.py', '_object_pids', 'pids.add(int(value))'):
        'an int the runner parsed from a column of decimal digits it tested first',
    ('contain.py', 'filter_program', 'ALLOWED[arch]'):
        'platform.machine(), a str',
    ('contain.py', 'filter_program', "labels[item[0].rstrip(':')]"):
        "one of the filter program's own label strings",
    ('leaf.py', '_critical', "ID[name + '_CRITICAL']"):
        'a constant name of the package plus a constant suffix, a str',
    ('leaf.py', '_critical', "{'yes': True, 'no': False}[ID[name + '_CRITICAL']]"):
        "constants.json's own value, a str",
    ('contain.py', 'filter_program', 'ARCHITECTURES[arch]'):
        'platform.machine(), a str',
    ('contain.py', 'seccomp', 'ARCHITECTURES[arch]'):
        'platform.machine(), a str',
    ('contain.py', 'install', 'arch not in ARCHITECTURES'):
        'platform.machine(), a str',
    ('leaf.py', '_read', 'data[at]'):
        'an int index the DER reader computed and bounds-checked, into bytes',
    ('leaf.py', '_read', 'data[at + 1]'):
        'an int index the DER reader computed and bounds-checked, into bytes',
    ('leaf.py', '_read', 'data[at + 2]'):
        'an int index the DER reader computed and bounds-checked, into bytes',
    ('leaf.py', '_oid_well_formed', 'value[-1]'):
        'an int index the DER reader computed and bounds-checked, into bytes',
    ('leaf.py', '_oid_well_formed', 'value[i]'):
        'an int index the DER reader computed and bounds-checked, into bytes',
    ('leaf.py', '_oid_well_formed', 'value[i - 1]'):
        'an int index the DER reader computed and bounds-checked, into bytes',
    ('leaf.py', 'read_leaf', 'algorithm.whole not in _ALGORITHM_IDS'):
        "bytes the package's own DER reader cut from the input: hashable, compared by value",
    ('leaf.py', '_extensions', 'parts[-1]'):
        'an int index the DER reader computed and bounds-checked, into bytes',
    ('leaf.py', '_extensions', 'name.whole in found'):
        "bytes the package's own DER reader cut from the input: hashable, compared by value",
    ('leaf.py', '_extensions', 'found[name.whole]'):
        "bytes the package's own DER reader cut from the input: hashable, compared by value",
    ('leaf.py', '_extensions', 'name in FULCIO'):
        "bytes the package's own DER reader cut from the input: hashable, compared by value",
    ('leaf.py', '_extensions', 'name not in wanted'):
        "bytes the package's own DER reader cut from the input: hashable, compared by value",
    ('leaf.py', '_extensions', 'wanted[name]'):
        "bytes the package's own DER reader cut from the input: hashable, compared by value",
    ('leaf.py', '_extensions', 'name not in found'):
        'CONST_TAG',
    ('leaf.py', 'read_sct', 'sct[1:33] not in set(log_ids)'):
        "bytes the package's own DER reader cut from the input: hashable, compared by value",
    ('leaf.py', '_digest_algorithm', 'parts[0].whole not in DIGESTS'):
        "bytes the package's own DER reader cut from the input: hashable, compared by value",
    ('leaf.py', '_digest_algorithm', 'DIGESTS[parts[0].whole]'):
        "bytes the package's own DER reader cut from the input: hashable, compared by value",
    ('leaf.py', 'read_timestamp', 'parts[-1]'):
        'an int index the DER reader computed and bounds-checked, into bytes',
    ('leaf.py', 'read_timestamp', 'order.get(element.tag)'):
        'a tag byte, an int the DER reader read',
    ('rules.py', 'r0_statements', 'stages.add((4, C.CONTRACT_INVALID))'):
        'CONST_TAG',
    ('signatures.py', '_pem_block_key', 'lines[-1]'):
        'an index into a list the function made',
    ("conformance.py", "_run_contained", "got[stream]"): OWN,
    ("conformance.py", "_run_contained", "caps[stream]"): OWN,
    ("conformance.py", "_run_contained", "names[stream]"): OWN,
    ("conformance.py", "_run_contained", "got[proc.stdout]"): OWN,
    ("conformance.py", "_run_contained", "got[proc.stderr]"): OWN,
    ("conformance.py", "display_problem", "lines[-1]"): OWN,
    ("conformance.py", "_kill_session", "f.read().rsplit(b')', 1)[-1]"): OWN,
    ("conformance.py", "_children_table", "f.read().rsplit(b')', 1)[-1]"): OWN,
    ("conformance.py", "_children_table", "table[int(name)]"): PROC,
    ("conformance.py", "_sweep", "pid not in keep"): PROC,
    ("conformance.py", "_sweep", "pid not in tree"): PROC,
    ("conformance.py", "_sweep", "tree.add(pid)"): PROC,
    ("conformance.py", "_sweep", "table[pid]"): PROC,
    ("conformance.py", "_run_contained", "_WATCHERS.add(proc.pid)"): OWN,
    ("conformance.py", "_run_contained", "_WATCHERS.discard(proc.pid)"): OWN,
    ("verdict.py", "evaluate", "r.rule in UNREAD_RULES"): OWN,
    ("roles.py", "_accept", "p.get(ZTIP + 'currentContract')"): CONSTANT,
    ("roles.py", "_accept", "p.get(ZTIP + 'reasonCodes')"): CONSTANT,
    ("roles.py", "_sign", "secret_file.read_text('ascii').split()[-1]"): OWN,
    ("watcher.py", "_table", "data.rsplit(b')', 1)[-1]"): OWN,
    ("watcher.py", "_table", "table[int(name)]"): PROC,
    ("watcher.py", "_note", "pid not in SEEN"): PROC,
    ("watcher.py", "look", "c not in SEEN"): PROC,
    ("watcher.py", "_descendants", "children.setdefault(parent, [])"): PROC,
    ("watcher.py", "_descendants", "children.get(frontier.pop(), ())"): PROC,
    ("watcher.py", "_descendants", "pid not in found"): PROC,
    ("watcher.py", "_descendants", "found[pid]"): PROC,
    ("watcher.py", "_descendants", "table[pid]"): PROC,
    ("watcher.py", "kill_all", "pid not in escaped"): PROC,
    ("certificates.py", "_supported", "ch in '0123456789'"):
        "a character of a version string from importlib.metadata: a str",
    ("command.py", "gather", "check_id in outputs"):
        "a command-line argument: argparse gives a str",
    ("command.py", "gather", "outputs[check_id]"):
        "a command-line argument: argparse gives a str",
    ("display.py", "_escape", "ch in _NAMED"): "a character of a str",
    ("display.py", "_escape", "_NAMED[ch]"): "a character of a str",
    ("display.py", "_escaped", "text[i - 1]"): "an int index into a str",
    ("display.py", "_escaped", "text[i + 1]"): "an int index into a str",
    ("identifiers.py", "is_valid", "KINDS[kind]"):
        "an identifier kind named by the package's own field table",
    ("identifiers.py", "is_valid", "_COMPILED[rule.pattern]"): OWN,
    ("identifiers.py", "schema_definitions", "kind.name in defs"): OWN,
    ("identifiers.py", "schema_definitions", "defs[kind.name]"): OWN,
    ("jsonio.py", "_pairs", "key in seen"):
        "a JSON object member name from the json module: always a str",
    ("jsonio.py", "_pairs", "ascii_fold(key) in folded"):
        "a JSON object member name from the json module: always a str",
    ("jsonio.py", "_pairs", "seen[key]"):
        "a JSON object member name from the json module: always a str",
    ("jsonio.py", "_pairs", "folded.add(ascii_fold(key))"):
        "a JSON object member name, ASCII letters folded: always a str",
    ("keys.py", "is_unsafe_key", "bytes(raw) in UNSAFE_KEYS"):
        "raw is checked to be bytes in the same expression",
    ("model.py", "ContractTerms.level2_tightenings", "(uri, d) not in allowed"):
        "contract signer URIs and digests, checked to be str when the terms were read",
    ("receipt.py", "parse", "kinds.get(kind, 0)"):
        "a line kind the reader assigned from its own table",
    ("receipt.py", "parse", "kinds[kind]"): "a line kind the reader assigned from its own table",
    ("revocations.py", "_read", "entry['keyId'] in revoked"):
        "the list matched its schema just above, which makes keyId a string",
    ("revocations.py", "_read", "revoked[entry['keyId']]"):
        "the list matched its schema just above, which makes keyId a string",
    ("rules.py", "_signed_line", "keys.get(role)"): "a role name from the package's own tables",
    ("rules.py", "_signed_line", "_ROLE_NAMES[role]"): "a role name from the package's own tables",
    ("rules.py", "_signed_line", "role in signers"): "a role name from the package's own tables",
    ("rules.py", "_signed_line", "_ROLE_NAMES[signers[0]]"):
        "a role name signatures.signed_by took from the package's own key table",
    ("rules.py", "r2_signatures", "signers[kind]"):
        "a line kind the receipt reader assigned from its own table",
    ("rules.py", "r2_signatures", "keys[role]"): "a role name from the package's own tables",
    ("rules.py", "r8_level_ceiling", "LEVEL_RANK[ceiling]"):
        "ceiling is one of two module constants, assigned just above",
    ("rules.py", "r13_results_cover_contract", "by_id.get(check_id, [])"):
        "a contract check id, checked to be a str when the contract terms were read",
    ("rules.py", "_walk", "head in node"): "a path step from the package's identifier table",
    ("rules.py", "_walk", "node[head]"): "a path step from the package's identifier table",
    ("rules.py", "r25_check_outputs", "kept[_safe(_get(check, 'id'))]"):
        "_safe always returns a str",
    ("rules.py", "_get", "node.get(key)"):
        "a path step; every call of _get has its steps checked by this test at the call",
    ("schema.py", "_documents", "docs[doc['$id']]"): "a schema file of the package",
    ("schema.py", "validate", "SCHEMA_FILES[kind]"): "a statement kind named by the package",
    ("schema.py", "validate", "docs[root_id]"): "a schema id of the package",
    ("schema.py", "_resolve", "docs[doc_id]"): "a $ref of the package's own schemas",
    ("schema.py", "_resolve", "node[part.replace('~1', '/').replace('~0', '~')]"):
        "a $ref of the package's own schemas",
    ("schema.py", "json_equal", "a[k]"): "a JSON object member name: always a str",
    ("schema.py", "json_equal", "b[k]"): "a JSON object member name: always a str",
    ("schema.py", "all_unique", "key in seen"):
        "_canonical returns a tuple of str, int and float only: always hashable",
    ("schema.py", "all_unique", "seen.add(key)"):
        "_canonical returns a tuple of str, int and float only: always hashable",
    ("schema.py", "_errors", "name not in value"): "a member name the package's schema requires",
    ("schema.py", "_errors", "name in properties"): "a JSON object member name: always a str",
    ("schema.py", "_errors", "properties[name]"): "a JSON object member name: always a str",
    ("certificates.py", "_root_object_problem", "TRUSTED_ROOT[kind]"):
        "a kind of the package's own trusted root profile",
    ("certificates.py", "_root_object_problem", "bare not in value"):
        "a member name of the package's own trusted root profile",
    ("certificates.py", "_root_object_problem", "value[bare]"):
        "a member name of the package's own trusted root profile",
    ("receipt.py", "_profile_problem", "profile[kind]"):
        "a kind of the package's own bundle profile",
    ("receipt.py", "pem_certificate", "lines[-1]"):
        "the last item of a list split from bytes: a split list is never empty",
    ("verdict.py", "evaluate", "_APPLY[rule.id]"): OWN,
    ("verdict.py", "_at_stage", "R.RULE_STAGE[result.rule]"): "a rule id of the package",
    ("verdict.py", "_at_stage", "R.STAGES[first]"): "a stage number of the package's own faults",
    ("rules.py", "stage_faults", "RULE_STAGE[result.rule]"): "a rule id of the package",
    ("rules.py", "r0_statements", "stages.add((4, C.STATEMENT_INVALID))"): OWN,
    ("rules.py", "r0_statements", "stages.add((line.stage or 4, C.STATEMENT_INVALID))"):
        "a stage the reader gave the line: an int of the package's own making",
    ("rules.py", "r0_statements", "{(4, C.STATEMENT_INVALID)}"): OWN,
    ("rules.py", "r1_receipt", "stages.add((1, C.ENVELOPE_INVALID))"): OWN,
    ("rules.py", "r1_receipt", "stages.add((2, C.ENVELOPE_INVALID))"): OWN,
    ("rules.py", "r1_receipt", "stages.add((1, C.RECEIPT_TOO_LARGE))"): OWN,
    ("rules.py", "r1_receipt", "stages.add((line.stage or 2, line.code or C.ENVELOPE_INVALID))"):
        "a stage and a code the reader gave the line: of the package's own making",
    ("rules.py", "r5_subjects", "len(accepted_tree) not in _TREE_LENGTH.values()"):
        "the length of a str _single_tree returned: an int",
    ("verify.py", "Report.exit_code", "EXIT_CODES[self.verdict.outcome]"):
        "the verdict's outcome, one of the package's four words",
    ("verify.py", "_status", "result.rule in CLAIM_RULES"): "a rule id of the package",
    ("verify.py", "_status",
     "{R.OK: 'ok', R.REFUSED: 'REFUSED', R.NOT_CHECKED: 'not checked'}[result.status]"):
        "a rule status of the package",
    ("verify.py", "_verdict_word", "outcome not in EXIT_CODES"):
        "the verdict's outcome, one of the package's four words",
    ("leaf.py", "<module>", "{oid(ID['ECDSA_SHA256']), oid(ID['ECDSA_SHA384'])}"):
        "OWN_TAG",
    ("leaf.py", "_fulcio_text", "number not in FULCIO_OLDER"):
        "an int the reader took from FULCIO, the package's own table",
    ("leaf.py", "_extensions", "FULCIO[name]"):
        "the bytes of a DER element, already found in FULCIO",
    ("leaf.py", "_extensions", "fulcio[FULCIO[name]]"):
        "an int the reader took from FULCIO, the package's own table",
}


def _package_sites():
    sites = {}
    for path in sorted((PACKAGE / "v2").glob("*.py")):
        for function, site, line in _lookup_guard.lookups(path.read_text("utf-8")):
            sites.setdefault((path.name, function, site), line)
    return sites


def test_every_lookup_keyed_by_a_value_read_from_an_input_goes_through_the_guard():
    sites = _package_sites()
    unguarded = [f"ztip/v2/{module}:{line} in {function}: {site}"
                 for (module, function, site), line in sorted(sites.items())
                 if (module, function, site) not in REVIEWED]
    assert not unguarded, (
        "lookups whose key is not shown to be a string; use ztip.v2.guard.member or "
        "lookup, or check the key with isinstance where it is used:\n" + "\n".join(unguarded))
    stale = sorted(set(REVIEWED) - set(sites))
    assert not stale, f"register entries that match no lookup any more: {stale}"
    assert all(reason for reason in REVIEWED.values())


@pytest.mark.parametrize("source", [
    # the binding-type lookup that once raised, as it was written
    "def r2(btype, kind):\n"
    "    role = ROLE_OF_COMPLETION.get(btype) if kind == 'completion' else ROLE_OF_LINE.get(kind)\n",
    "def f(statement):\n    level = _get(statement, 'level')\n    return LEVEL_RANK[level]\n",
    "def f(statement, table):\n    return _get(statement, 'a') in table\n",
    "def f(statement, value):\n    return _get(statement, value)\n",
    "def f(doc, seen):\n    for item in doc:\n        seen.setdefault(item['id'], 0)\n",
    "def f(value, table):\n    if isinstance(value, list):\n        return table[value]\n",
    "def f(value, table):\n    if not isinstance(value, str):\n        pass\n"
    "    return table.get(value)\n",
])
def test_the_structural_test_finds_an_unguarded_lookup(source):
    assert _lookup_guard.lookups(source), source


@pytest.mark.parametrize("source", [
    "def f(btype):\n    return lookup(ROLE_OF_COMPLETION, btype)\n",
    "def f(level):\n    return _member(level, LEVEL_RANK) and LEVEL_RANK[level]\n",
    "def f(level):\n    if not _member(level, LEVEL_RANK):\n        return None\n"
    "    return LEVEL_RANK[level]\n",
    "def f(value, table):\n    return table.get(value) if isinstance(value, str) else None\n",
    "def f(value, table):\n    return not isinstance(value, str) or value in table\n",
    "def f(p):\n    return [_get(p, k) for k in ('a', 'b')]\n",
    "def f(table):\n    for k in KNOWN:\n        table[k] = 1\n",
    "def f(x: dict[str, int]) -> list[str]:\n    return ['a']\n",
])
def test_the_structural_test_passes_a_guarded_lookup(source):
    assert not _lookup_guard.lookups(source), source


def test_the_guard_never_hashes_anything_but_a_string():
    from ztip.v2.guard import lookup, member
    table = {"a": 1}
    for value in NOT_STRINGS:
        assert member(value, table) is False and member(value, {"a"}) is False
        assert lookup(table, value) is None and lookup(table, value, 5) == 5
    assert member("a", table) and lookup(table, "a") == 1


# -- no behaviour depends on a docstring or an assert -------------------------------------

def _python_files():
    return sorted(PACKAGE.rglob("*.py"))


def test_the_package_has_no_assert_and_reads_no_docstring():
    found = []
    for path in _python_files():
        tree = ast.parse(path.read_text("utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                found.append(f"{path.name}:{node.lineno} assert")
            elif isinstance(node, ast.Attribute) and node.attr == "__doc__":
                found.append(f"{path.name}:{node.lineno} __doc__")
            elif isinstance(node, ast.Name) and node.id == "__doc__":
                found.append(f"{path.name}:{node.lineno} __doc__")
    assert not found, found


def _oo(args, **kwargs):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run([sys.executable, "-OO", *args], cwd=REPO_ROOT, env=env,
                          capture_output=True, text=True, timeout=600, **kwargs)


_DRIVER = r"""
import io, json, os, sys
from contextlib import redirect_stderr, redirect_stdout
sys.path.insert(0, sys.argv[1])
os.chdir(sys.argv[2])
from ztip import cli
results = {}
for vid, argv in json.loads(sys.stdin.read()).items():
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(argv)
    report = json.loads(out.getvalue())
    results[vid] = [report["verdict"], sorted(report.get("codes", [])), code]
print(json.dumps(results))
"""


def test_every_vector_gives_the_same_result_under_python_OO():
    import test_v2_vectors as tv
    wanted = {v["id"]: v for v in tv.ALL if v["normative"] and not v.get("plainText")
              and (HAVE_SIGSTORE or "public-good" not in v["id"])}
    argvs = {vid: tv.argv_of(v) for vid, v in wanted.items()}
    done = _oo(["-c", _DRIVER, str(REPO_ROOT), str(tv.VECTORS)], input=json.dumps(argvs))
    assert done.returncode == 0, done.stderr[-2000:]
    results = json.loads(done.stdout)
    for vid, vector in wanted.items():
        expect = vector["expect"]
        assert results[vid] == [expect["verdict"], sorted(expect["codes"]),
                                expect["exitCode"]], vid


@pytest.mark.parametrize("flag", ["--help", "--version"])
def test_help_and_version_under_python_OO_exit_6(flag):
    done = _oo(["-m", "ztip.cli", "verify-receipt", flag])
    assert done.returncode == 6, done.stderr
    assert done.stdout.strip()


def test_the_command_tests_pass_under_python_OO():
    done = _oo(["-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", "-p", "no:xdist",
                "tests/test_v2_verify_receipt.py", "tests/test_v2_vectors.py"])
    assert done.returncode == 0, done.stdout[-3000:] + done.stderr[-2000:]


# -- padding cannot put a verdict word at the start of a terminal row ---------------------

@pytest.mark.parametrize("value, shown", [
    ("a b", "a b"),
    ("a  b", "a\\x20\\x20b"),
    ("   ACCEPTED", "\\x20\\x20\\x20ACCEPTED"),
    (" ACCEPTED", " ACCEPTED"),
    ("x  ", "x\\x20\\x20"),
    ("a b  c d", "a b\\x20\\x20c d"),
])
def test_runs_of_two_or_more_spaces_are_shown(value, shown):
    assert display.show(value) == shown


@pytest.mark.parametrize("value", ["x" * 1000, " " * 1000, "\x1b" * 1000, "\U0001f600" * 300,
                                   "ab" * 32, "a" * 65, "ecdsa-p256:SHA256:" + "f" * 64])
def test_every_value_is_cut_well_under_a_terminal_row(value):
    shown = display.show(value)
    assert len(shown) <= display.MAX_SHOWN <= 64
    if len(shown) == len(value) and shown == value:
        return
    if shown.endswith(display.CUT_MARK):
        body = shown[:-len(display.CUT_MARK)]
        assert not body.endswith("\\") and not body.endswith("\\x") \
            and not body.endswith("\\u"), body     # no escape split by the cut


def _wrapped_rows(text: str, width: int):
    for line in text.rstrip("\n").split("\n"):
        if not line:
            yield line
        for start in range(0, len(line), width):
            yield line[start:start + width]


PADDED = {
    "spaces": lambda n: " " * n + "ACCEPTED",
    "letters": lambda n: "x" * n + "ACCEPTED",
    "word and spaces": lambda n: "ok " + " " * n + "ACCEPTED",
}


@pytest.mark.requirement("VF-1")
@pytest.mark.parametrize("kind", ["completion", "enrollment", "acceptance"])
def test_padding_in_any_field_never_starts_a_terminal_row_with_a_verdict_word(kind):
    base = S.level1("sha1")
    strings = [p for p in _paths(base[kind]) if isinstance(_value(base[kind], p), str)]
    with deadline(240):
        for path in strings:
            for name, pad in PADDED.items():
                for n in (13, 66, 79):
                    case = copy.deepcopy(base)
                    _set(case[kind], path, pad(n))
                    report = _report(case)
                    text = verify.as_text(report, receipt_name=pad(n))
                    assert_safe_text(text, report.outcome)
                    lines = text.rstrip("\n").split("\n")
                    assert all(len(line) <= display.REPORT_WIDTH for line in lines), path
                    for width in (80, 100, 120, 132, 200):
                        rows = list(_wrapped_rows(text, width))
                        assert rows[-1] == report.outcome
                        for row in rows[:-1]:
                            assert not any(row.lstrip().startswith(w) for w in VERDICT_WORDS), \
                                (path, name, n, width, row)


def _value(node, path):
    for step in path:
        node = node[step]
    return node


def _report(case):
    from test_v2_report_and_input_safety import _report as report_of
    report, _, _ = report_of(case)
    return report


def test_the_report_is_folded_within_79_columns_and_goes_on_marked(tmp_path):
    case = S.passing("public-good", "sha1")
    files = Files(tmp_path, case)
    code, out, _ = run(files.args())
    assert code == 0 if HAVE_SIGSTORE else code == 3
    lines = out.rstrip("\n").split("\n")
    assert all(len(line) <= 79 for line in lines)
    assert any(line.startswith("  ... ") for line in lines)
    assert lines[-1] in VERDICT_WORDS


# -- an output failure exits 5, never 0 -----------------------------------------------------

class _Broken(io.StringIO):
    def __init__(self, exc, on):
        super().__init__()
        self.exc, self.on = exc, on

    def write(self, text):
        if self.on == "write":
            raise self.exc
        return super().write(text)

    def flush(self):
        if self.on == "flush":
            raise self.exc


FAILURES = {
    "full device": OSError(errno.ENOSPC, "No space left on device"),
    "closed pipe": BrokenPipeError(errno.EPIPE, "Broken pipe"),
    "closed stream": ValueError("I/O operation on closed file."),
    "other": RuntimeError("unexpected"),
}


def _argvs(files):
    return {
        "accepted": files.args(),
        "accepted json": files.args(json=True),
        "refused": files.args(tree=S.label_hex("another", "sha1")),
        "bad input json": files.args(json=True) + ["--no-such-flag"],
        "help": ["verify-receipt", "--help"],
        "version": ["verify-receipt", "--version"],
    }


@pytest.mark.requirement("VF-2")
@pytest.mark.parametrize("on", ["write", "flush"])
@pytest.mark.parametrize("failure", sorted(FAILURES))
def test_every_output_failure_exits_5(tmp_path, failure, on):
    from ztip import cli
    files = Files(tmp_path, S.level1())
    for label, argv in _argvs(files).items():
        err = io.StringIO()
        with redirect_stdout(_Broken(FAILURES[failure], on)), redirect_stderr(err):
            code = cli.main(argv)
        assert code == command.EXIT_INTERNAL_ERROR == 5, (label, failure, on)
        assert "could not be written to standard output" in err.getvalue()


def test_no_standard_output_at_all_exits_5(tmp_path, monkeypatch):
    from ztip import cli
    files = Files(tmp_path, S.level1())
    for label, argv in _argvs(files).items():
        monkeypatch.setattr(sys, "stdout", None)
        err = io.StringIO()
        with redirect_stderr(err):
            code = cli.main(argv)
        monkeypatch.undo()
        assert code == 5, label


def test_an_internal_error_that_cannot_be_written_exits_5(tmp_path, monkeypatch):
    from ztip import cli
    files = Files(tmp_path, S.level1())

    def explode(**_):
        raise RuntimeError("boom")
    monkeypatch.setattr(command, "verify_receipt", explode)
    with redirect_stdout(_Broken(FAILURES["full device"], "write")), \
            redirect_stderr(io.StringIO()):
        assert cli.main(files.args()) == 5


def test_a_failing_standard_error_never_changes_the_exit_code(tmp_path):
    from ztip import cli
    files = Files(tmp_path, S.level1())
    for argv, want in ((files.args(), 0), (files.args() + ["--no-such-flag"], 6)):
        with redirect_stdout(io.StringIO()), \
                redirect_stderr(_Broken(FAILURES["full device"], "write")):
            assert cli.main(argv) == want


def _command(files, **changes):
    return [sys.executable, "-m", "ztip.cli", *files.args(**changes)]


@pytest.mark.skipif(not os.path.exists("/dev/full"), reason="needs /dev/full")
@pytest.mark.parametrize("as_json", [False, True])
def test_a_full_device_exits_5_in_a_real_process(tmp_path, as_json):
    files = Files(tmp_path, S.level1())
    with open("/dev/full", "w") as full:
        done = subprocess.run(_command(files, json=True if as_json else None), cwd=REPO_ROOT,
                              stdout=full, stderr=subprocess.PIPE, text=True, timeout=120)
    assert done.returncode == 5, done.stderr
    assert "Traceback" not in done.stderr


def test_a_closed_pipe_exits_5_in_a_real_process(tmp_path):
    files = Files(tmp_path, S.level1())
    read, write = os.pipe()
    os.close(read)
    try:
        done = subprocess.run(_command(files), cwd=REPO_ROOT, stdout=write,
                              stderr=subprocess.PIPE, text=True, timeout=120)
    finally:
        os.close(write)
    assert done.returncode == 5, done.stderr
    assert "Traceback" not in done.stderr


def test_a_closed_standard_output_exits_5_in_a_real_process(tmp_path):
    files = Files(tmp_path, S.level1())
    done = subprocess.run(_command(files), cwd=REPO_ROOT, stderr=subprocess.PIPE, text=True,
                          timeout=120, preexec_fn=lambda: os.close(1))
    assert done.returncode == 5, done.stderr


def test_a_working_real_process_still_exits_0(tmp_path):
    files = Files(tmp_path, S.level1())
    done = subprocess.run(_command(files), cwd=REPO_ROOT, capture_output=True, text=True,
                          timeout=120)
    assert done.returncode == 0 and done.stdout.endswith("\nACCEPTED\n"), done.stderr


def test_output_failures_are_documented():
    doc = (DOCS / "verifier.md").read_text("utf-8")
    assert "every output failure" in doc.lower() or "Also every output failure" in doc
    assert "python -OO" in doc


# -- a future-dated acceptance is refused wherever it appears --------------------------

CLOCK = datetime(2026, 12, 3, 19, 0, 0, tzinfo=timezone.utc)
SKEW = timedelta(minutes=5)


def _acceptance(when: datetime, result: str = "PASSED", seq: int = 0):
    a = copy.deepcopy(S.level1("sha1")["acceptance"])
    a["predicate"]["timeVerified"] = when.strftime("%Y-%m-%dT%H:%M:%SZ")
    a["predicate"]["verificationResult"] = result
    if seq:   # R23 orders by chain seq, never by time
        a["predicate"][S.ZTIP + "chain"].update(seq=seq, previousDigest={"sha256": "a" * 64})
    return a


@pytest.mark.requirement("R23")
@pytest.mark.parametrize("result", ["PASSED", "FAILED"])
def test_another_acceptance_dated_in_the_future_is_refused_and_never_decides(result):
    own = _acceptance(CLOCK - timedelta(hours=1))
    future = _acceptance(CLOCK + SKEW + timedelta(seconds=1), result)
    got = rules.r23_receipt_history(own, others=[future], now=CLOCK)
    assert got.status == "refused" and got.codes == (C.TIME_INVALID,)
    assert C.TREE_DECIDED_FAILED not in got.codes


def test_this_receipts_own_acceptance_dated_in_the_future_is_refused_by_r23_too():
    own = _acceptance(CLOCK + SKEW + timedelta(seconds=1))
    got = rules.r23_receipt_history(own, others=[], now=CLOCK)
    assert got.status == "refused" and got.codes == (C.TIME_INVALID,)


def test_an_acceptance_at_the_clock_plus_the_skew_counts():
    own = _acceptance(CLOCK - timedelta(hours=1))
    newer = _acceptance(CLOCK + SKEW, "FAILED", seq=1)
    got = rules.r23_receipt_history(own, others=[newer], now=CLOCK)
    assert got.codes == (C.TREE_DECIDED_FAILED,)


def test_without_the_verifiers_clock_a_history_is_not_checked():
    own = _acceptance(CLOCK - timedelta(hours=1), seq=1)
    older = _acceptance(CLOCK - timedelta(hours=2), "FAILED")
    assert rules.r23_receipt_history(own, others=[older]).status == "not_checked"
    assert rules.r23_receipt_history(own, others=[older], now=CLOCK).status == "ok"
    assert rules.r23_receipt_history(own).status == "ok"   # alone: R19 bounds its time


def test_a_future_dated_other_receipt_refuses_the_verdict_end_to_end(tmp_path):
    case = S.level1("sha1")
    other = copy.deepcopy(case)
    other["acceptance"]["predicate"]["timeVerified"] = "2026-12-03T19:05:01Z"
    other["acceptance"]["predicate"]["verificationResult"] = "FAILED"
    other["acceptance"]["predicate"]["verifiedLevels"] = ["FAILED"]
    other["acceptance"]["predicate"][S.ZTIP + "reasonCodes"] = ["RESULTS_CONTRADICT_STATUS"]
    verdict = judge(case, other_receipts=[S.assemble(other)])
    assert verdict.outcome == "REFUSED" and verdict.codes == (C.TIME_INVALID,)


def test_r23_lists_time_invalid_in_the_rule_table_and_the_document():
    assert C.TIME_INVALID in next(r for r in rules.RULES if r.id == "R23").codes
    row = next(line for line in (DOCS / "acceptance-rules.md").read_text("utf-8").splitlines()
               if line.startswith("| R23 |"))
    assert "`TIME_INVALID`" in row
    text = " ".join((DOCS / "acceptance-rules.md").read_text("utf-8").split())
    assert "MUST be refused `TIME_INVALID`, and it never decides which result is newest" in text


# -- mixed-order keys, a stated limit and the issuer's duty ----------------------------

@pytest.mark.requirement("GK-5")
def test_the_documents_state_the_mixed_order_limit_and_the_issuers_duty():
    gate = " ".join((DOCS / "gate-key-v1.md").read_text("utf-8").split())
    assert "MUST generate or accept only keys in the prime-order subgroup" in gate
    assert "MUST require proof of possession at enrollment" in gate
    assert "SHOULD refuse a mixed-order key" in gate
    limits = " ".join((DOCS / "verifier.md").read_text("utf-8").split())
    assert "Mixed-order keys are not tested" in limits


# -- help and version under --json stay plain text -----------------------------------------

@pytest.mark.parametrize("flag", ["--help", "--version"])
def test_help_and_version_print_plain_text_even_under_json(flag):
    code, out, _ = run(["verify-receipt", "--json", flag])
    assert code == 6
    with pytest.raises(ValueError):
        json.loads(out)
