"""The conformance runner's own bounds and strictness, shown with stand-in
implementations: output over a cap fails the case, nothing a case started
outlives it, the whole run has a deadline, the order of the codes is compared
exactly, the report is read with the package's strict reader, and the text
report of a vector marked ``display`` is held to the display contract.

Every stand-in is bounded by design: the flooding one writes at most the cap
plus one mebibyte, the forking one starts two children that end by themselves,
and every test here has a hard timeout.
"""
from __future__ import annotations

import importlib.util
import json
import os
import shlex
import signal
import sys
import threading
import time
from pathlib import Path

import pytest

from ztip.v2 import conformance
from ztip.v2.limits import RUNNER_MAX_ERROR_BYTES, RUNNER_MAX_OUTPUT_BYTES

MIB = 1024 * 1024
VERDICT = "REFUSED"
CODES = ["A_CODE", "B_CODE"]
EXIT = conformance.EXIT_OF[VERDICT]
REPORT = json.dumps({"verdict": VERDICT, "codes": CODES})
HARD_TIMEOUT = 60
CHILD_SECONDS = 20
HAS_PROC = Path("/proc/self/stat").exists()


@pytest.fixture(autouse=True)
def hard_timeout():
    """No test here runs longer than HARD_TIMEOUT seconds, whatever a stand-in does."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def stop(signum, frame):
        raise TimeoutError(f"the test ran longer than {HARD_TIMEOUT} s")
    before = signal.signal(signal.SIGALRM, stop)
    signal.alarm(HARD_TIMEOUT)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, before)


def _case(tmp_path: Path, body: str, *, count: int = 1, display: bool = False):
    """A vectors folder of ``count`` vectors and a stand-in implementation whose
    program is ``body``: the folder, the template and the stand-in's command."""
    folder = tmp_path / "vectors"
    folder.mkdir()
    (folder / "r.jsonl").write_bytes(b"{}\n")
    vectors = [{"id": f"case-{n}", "receipt": "r.jsonl", "args": {}, "normative": True,
                "route": "gate-key", "display": display,
                "expect": {"verdict": VERDICT, "codes": CODES, "exitCode": EXIT}}
               for n in range(count)]
    (folder / "manifest.json").write_text(json.dumps({"vectors": vectors}))
    script = tmp_path / "standin.py"
    script.write_text(body)
    command = [sys.executable, str(script)]
    return folder, " ".join(shlex.quote(part) for part in command), command


def _run(capsys, folder: Path, template: str, *extra: str):
    capsys.readouterr()
    code = conformance.main(["--implementation", template, "--vectors", str(folder),
                             "--json", *extra])
    out = capsys.readouterr().out
    return code, (json.loads(out)["results"] if out else [])


def _answering(report: str, code: int = EXIT) -> str:
    return f"import sys\nsys.stdout.write({report!r})\nsys.exit({code})\n"


def test_a_stand_in_that_answers_as_expected_passes(tmp_path, capsys):
    folder, template, _ = _case(tmp_path, _answering(REPORT))
    code, results = _run(capsys, folder, template)
    assert code == 0 and [r["result"] for r in results] == ["pass"]


# --- M1: the caps, the process group and the deadline -------------------------------

def _flooding(stream: int, cap: int) -> str:
    """The right answer, then spaces: at most ``cap`` plus one mebibyte in all."""
    return (
        "import os, sys\n"
        f"report = {REPORT!r}.encode()\n"
        f"left = {cap + MIB}\n"
        f"if {stream} == 1:\n"
        "    os.write(1, report)\n"
        "    left -= len(report)\n"
        "chunk = b' ' * 65536\n"
        "try:\n"
        "    while left > 0:\n"
        f"        left -= os.write({stream}, chunk[:left])\n"
        "except OSError:\n"
        "    pass\n"
        f"if {stream} == 2:\n"
        "    os.write(1, report)\n"
        f"sys.exit({EXIT})\n")


@pytest.mark.parametrize("stream, cap, name", [
    (1, RUNNER_MAX_OUTPUT_BYTES, "standard output"),
    (2, RUNNER_MAX_ERROR_BYTES, "standard error"),
])
def test_output_over_the_cap_fails_the_case_and_is_not_kept(tmp_path, capsys, stream, cap, name):
    folder, template, command = _case(tmp_path, _flooding(stream, cap))
    code, results = _run(capsys, folder, template, "--timeout", "30")
    assert code == 1
    assert results[0]["result"] == "differs"
    assert results[0]["problem"] == f"{name} over {cap} bytes"
    done = conformance.run_bounded(command, cwd=tmp_path, timeout=30)
    assert done.returncode is None and done.problem == f"{name} over {cap} bytes"
    assert len(done.stdout) <= RUNNER_MAX_OUTPUT_BYTES
    assert len(done.stderr) <= RUNNER_MAX_ERROR_BYTES


def _alive(pid: int) -> bool:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return False
    return stat.rsplit(")", 1)[1].split()[0] != "Z"


def _forking(pids: Path, then: str) -> str:
    """Two children that sleep CHILD_SECONDS and end by themselves, their ids written in the
    run's own folder; then ``then``."""
    return (
        "import os, sys, time\n"
        "started = []\n"
        "for _ in range(2):\n"
        "    pid = os.fork()\n"
        "    if pid == 0:\n"
        f"        time.sleep({CHILD_SECONDS})\n"
        "        os._exit(0)\n"
        "    started.append(pid)\n"
        "with open(os.path.join(os.environ['TMPDIR'], 'pids'), 'w') as f:\n"
        "    f.write(' '.join(map(str, started)))\n"
        + then)


def _children_gone(pids: Path, within: float = 5.0) -> bool:
    started = [int(word) for word in pids.read_text().split()]
    assert len(started) == 2
    try:
        ends = time.monotonic() + within
        while time.monotonic() < ends:
            if not any(_alive(pid) for pid in started):
                return True
            time.sleep(0.05)
        return False
    finally:
        for pid in started:            # the test's own children, by process id
            if _alive(pid):
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass


@pytest.mark.skipif(not HAS_PROC, reason="needs /proc to see a process's state")
def test_a_timeout_kills_everything_the_case_started(tmp_path, capsys, run_folder_kept):
    pids = run_folder_kept / "pids"
    folder, template, _ = _case(tmp_path, _forking(pids, f"time.sleep({CHILD_SECONDS})\n"))
    began = time.monotonic()
    code, results = _run(capsys, folder, template, "--timeout", "2")
    assert code == 1 and results[0]["problem"].startswith("no answer within")
    assert time.monotonic() - began < CHILD_SECONDS - 5
    assert _children_gone(pids)


@pytest.mark.skipif(not HAS_PROC, reason="needs /proc to see a process's state")
def test_what_an_implementation_leaves_running_ends_with_it(tmp_path, capsys, run_folder_kept):
    """The children hold the standard output open after the answer is given: the
    case is judged on the answer, at once, and the children do not outlive it."""
    pids = run_folder_kept / "pids"
    then = f"sys.stdout.write({REPORT!r})\nsys.stdout.flush()\nos._exit({EXIT})\n"
    folder, template, _ = _case(tmp_path, _forking(pids, then))
    began = time.monotonic()
    code, results = _run(capsys, folder, template, "--timeout", "30")
    assert code == 0 and results[0]["result"] == "pass"
    assert time.monotonic() - began < CHILD_SECONDS - 5
    assert _children_gone(pids)


@pytest.mark.skipif(not HAS_PROC, reason="needs /proc to see a process's state")
def test_output_over_the_cap_kills_everything_the_case_started(tmp_path, capsys, run_folder_kept):
    pids = run_folder_kept / "pids"
    flood = _flooding(1, RUNNER_MAX_OUTPUT_BYTES).split("\n", 1)[1]
    folder, template, _ = _case(tmp_path, _forking(pids, flood + f"time.sleep({CHILD_SECONDS})\n"))
    code, results = _run(capsys, folder, template, "--timeout", "30")
    assert code == 1 and results[0]["problem"].startswith("standard output over")
    assert _children_gone(pids)


def _closing(seconds: float) -> str:
    """The right answer, both streams closed, ``seconds`` more of work, then the exit."""
    return (
        "import os, time\n"
        f"os.write(1, {REPORT!r}.encode())\n"
        "os.close(1)\n"
        "os.close(2)\n"
        f"time.sleep({seconds})\n"
        f"os._exit({EXIT})\n")


def test_an_implementation_that_closes_its_output_before_it_exits_is_judged_on_its_exit(
        tmp_path, capsys):
    folder, template, _ = _case(tmp_path, _closing(1))
    code, results = _run(capsys, folder, template, "--timeout", "30")
    assert results[0]["problem"] == ""
    assert code == 0 and results[0]["got"]["exitCode"] == EXIT


def test_an_implementation_that_closes_its_output_and_stays_is_stopped_at_the_timeout(
        tmp_path, capsys):
    folder, template, _ = _case(tmp_path, _closing(CHILD_SECONDS))
    began = time.monotonic()
    code, results = _run(capsys, folder, template, "--timeout", "2")
    assert time.monotonic() - began < CHILD_SECONDS - 5
    assert code == 1 and results[0]["problem"].startswith("no answer within")


def test_the_whole_run_has_a_deadline(tmp_path, capsys):
    folder, template, _ = _case(tmp_path, "import time\ntime.sleep(8)\n", count=4)
    began = time.monotonic()
    code, results = _run(capsys, folder, template, "--timeout", "8", "--total-timeout", "1")
    assert time.monotonic() - began < 6
    assert code == 1 and len(results) == 4
    assert all(r["result"] == "differs" for r in results)
    assert results[0]["problem"] == "stopped: the run's total time ran out"
    assert results[-1]["problem"] == "not run: the run's total time ran out"


@pytest.mark.parametrize("flag, value", [
    ("--timeout", "0"), ("--timeout", "-1"), ("--timeout", "nan"), ("--timeout", "1e9"),
    ("--total-timeout", "0"), ("--total-timeout", "nan"), ("--total-timeout", "1e9"),
    ("--jobs", "0"), ("--jobs", "1000"),
])
def test_a_bound_outside_its_range_is_bad_input(tmp_path, capsys, flag, value):
    folder, template, _ = _case(tmp_path, _answering(REPORT))
    code, _ = _run(capsys, folder, template, flag, value)
    assert code == 6


# --- M3: the order of the codes ------------------------------------------------------

def test_codes_out_of_order_differ(tmp_path, capsys):
    report = json.dumps({"verdict": VERDICT, "codes": list(reversed(CODES))})
    folder, template, _ = _case(tmp_path, _answering(report))
    code, results = _run(capsys, folder, template)
    assert code == 1
    assert results[0]["problem"] == "differs: codes order"
    assert results[0]["got"]["codes"] == list(reversed(CODES))


def test_a_code_given_twice_differs(tmp_path, capsys):
    report = json.dumps({"verdict": VERDICT, "codes": CODES + CODES[-1:]})
    folder, template, _ = _case(tmp_path, _answering(report))
    code, results = _run(capsys, folder, template)
    assert code == 1 and results[0]["problem"] == "differs: codes"


# --- L2: the report is read with the strict reader -----------------------------------

DEEP = '{"verdict":"REFUSED","codes":["A_CODE","B_CODE"],"x":' + "[" * 200000 + "]" * 200000 + "}"
NOT_STRICT = "standard output is not one strict JSON object"


@pytest.mark.parametrize("report, problem", [
    (DEEP, NOT_STRICT),
    ('{"verdict":"ACCEPTED","verdict":"REFUSED","codes":["A_CODE","B_CODE"]}', NOT_STRICT),
    ('{"verdict":"REFUSED","codes":["A_CODE","B_CODE"],"codes":["A_CODE","B_CODE"]}',
     NOT_STRICT),
    ('{"verdict":"REFUSED","codes":["A_CODE","B_CODE"],"n":NaN}', NOT_STRICT),
    ('{"verdict":"REFUSED","codes":["A_CODE","B_CODE"],"n":Infinity}', NOT_STRICT),
    (REPORT + "\nmore", NOT_STRICT),
    (REPORT + REPORT, NOT_STRICT),
    ("", NOT_STRICT),
    ('["REFUSED"]', NOT_STRICT),
    ('{"verdict":"REFUSED","codes":[1,2]}', "the JSON object has no verdict word"),
    ('{"verdict":"MAYBE","codes":["A_CODE","B_CODE"]}', "the JSON object has no verdict word"),
], ids=["deep", "verdict-twice", "codes-twice", "nan", "infinity", "text-after", "two-objects",
        "nothing", "not-an-object", "codes-not-text", "unknown-verdict"])
def test_a_report_that_is_not_one_strict_object_differs(tmp_path, capsys, report, problem):
    folder, template, _ = _case(tmp_path, _answering(report))
    code, results = _run(capsys, folder, template)
    assert code == 1, "a bad report is a case that differs, never an internal error"
    assert results[0]["result"] == "differs"
    assert results[0]["problem"].startswith(problem)


_OPEN = b'{"verdict":"REFUSED","codes":["A_CODE","B_CODE"]'


@pytest.mark.parametrize("out", [
    _OPEN + b',"n":"\xff"}',
    _OPEN + b',"n":' + b"9" * 5000 + b"}",
    _OPEN + b',"n":1e99999}',
    b"\xef\xbb\xbf" + _OPEN + b"}",
    _OPEN + b',"n":"\\ud800"}',
    _OPEN + b"}\x00",
    b'{"verdict":"REFUSED","codes":[["A_CODE"]]}',
    b'{"verdict":["REFUSED"],"codes":[]}',
    b'{"verdict":"REFUSED","codes":"A_CODE"}',
    b'{"codes":["A_CODE","B_CODE"]}',
], ids=["not-utf-8", "long-integer", "number-too-large", "byte-order-mark", "lone-surrogate",
        "nul-after", "codes-nested", "verdict-a-list", "codes-a-text", "no-verdict"])
def test_a_hostile_report_is_a_problem_and_never_an_exception(out):
    verdict, codes, problem = conformance.parse_report(out)
    assert codes is None and problem


def test_a_line_feed_after_the_object_is_still_one_object():
    assert conformance.parse_report(_OPEN + b"}\n") == (VERDICT, CODES, "")


def test_the_strict_reader_never_recurses_past_its_limit():
    verdict, codes, problem = conformance.parse_report(DEEP.encode())
    assert codes is None and problem.startswith(NOT_STRICT)
    assert conformance.parse_report(REPORT.encode()) == (VERDICT, CODES, "")


# --- H1, the runner's half: the text report of a hostile vector ----------------------

def _reporting(text: bytes, text_exit: int = EXIT) -> str:
    return (
        "import sys\n"
        "if '--json' in sys.argv:\n"
        f"    sys.stdout.write({REPORT!r})\n"
        f"    sys.exit({EXIT})\n"
        f"sys.stdout.buffer.write({text!r})\n"
        f"sys.exit({text_exit})\n")


GOOD_TEXT = b"receipt r.jsonl\nrule 1: failed (A_CODE)\nREFUSED\n"


def test_a_text_report_that_keeps_the_display_contract_passes(tmp_path, capsys):
    folder, template, _ = _case(tmp_path, _reporting(GOOD_TEXT), display=True)
    code, results = _run(capsys, folder, template)
    assert code == 0 and results[0]["result"] == "pass"


@pytest.mark.parametrize("text, problem", [
    (b"\x1b[2Jreceipt\nREFUSED\n", "the text report holds bytes other than printable ASCII"),
    (b"name \xe2\x80\xae txt\nREFUSED\n", "the text report holds bytes other than printable"),
    (b"ACCEPTED\rreceipt\nREFUSED\n", "the text report holds bytes other than printable ASCII"),
    (b"a\tb\nREFUSED\n", "the text report holds bytes other than printable ASCII"),
    (b"a\x00b\nREFUSED\n", "the text report holds bytes other than printable ASCII"),
    (b"a\x7fb\nREFUSED\n", "the text report holds bytes other than printable ASCII"),
    (b"receipt\nREFUSED", "the text report does not end with LF"),
    (b"receipt\nREFUSED (see above)\n", "the last line of the text report is not the verdict"),
    (b"receipt\n REFUSED\n", "the last line of the text report is not the verdict"),
    (b"receipt\nACCEPTED\n", "the last line of the text report is not the verdict"),
    (b"REFUSED\nreceipt\n", "the last line of the text report is not the verdict"),
    (b"", "the text report does not end with LF"),
    (b"ACCEPTED\nreceipt\nREFUSED\n", "line 1 of the text report begins with a verdict word"),
    (b"receipt\nACCEPTED by nobody\nREFUSED\n", "line 2 of the text report begins with a verd"),
], ids=["escape", "direction-override", "carriage-return", "tab", "nul", "delete", "no-final-lf",
        "verdict-not-alone", "verdict-indented", "other-verdict-last", "verdict-first",
        "nothing", "second-verdict-line", "line-begins-with-a-verdict"])
def test_a_text_report_that_breaks_the_display_contract_differs(tmp_path, capsys, text, problem):
    folder, template, _ = _case(tmp_path, _reporting(text), display=True)
    code, results = _run(capsys, folder, template)
    assert code == 1
    assert results[0]["problem"].startswith(problem)


def test_the_text_report_must_exit_as_the_json_report_does(tmp_path, capsys):
    folder, template, _ = _case(tmp_path, _reporting(GOOD_TEXT, text_exit=0), display=True)
    code, results = _run(capsys, folder, template)
    assert code == 1 and results[0]["problem"] == "text report: exit code 0"


def test_the_text_report_is_asked_only_for_a_vector_marked_display(tmp_path, capsys):
    folder, template, _ = _case(tmp_path, _reporting(b"\x1b[2J"), display=False)
    code, results = _run(capsys, folder, template)
    assert code == 0 and results[0]["result"] == "pass"


# --- M5: a role the runner has no harness for ----------------------------------------

@pytest.mark.skipif(importlib.util.find_spec("ztip.v2.roles") is not None,
                    reason="the harness for the other roles is present")
@pytest.mark.parametrize("mode", ["plane", "issuer"])
def test_a_role_without_a_harness_is_refused_as_bad_input(tmp_path, capsys, mode):
    folder, template, _ = _case(tmp_path, _answering(REPORT))
    capsys.readouterr()
    code = conformance.main(["--implementation", template, "--vectors", str(folder),
                             "--mode", mode])
    said = capsys.readouterr()
    assert code == 2, "a role that cannot be run is bad input, never an internal error"
    assert said.out == "" and mode in said.err and "no harness" in said.err
