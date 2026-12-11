"""The conformance runner kills every process a vector's run started, also one
that left the run's process group or session, and fails the vector when one did.

Each stand-in starts a small fixed number of children (three at most) that end by
themselves after CHILD_SECONDS; the runner's timeout is a few seconds and every
test has a hard timeout, so nothing here can run away.
"""
from __future__ import annotations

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

VERDICT = "REFUSED"
CODES = ["A_CODE", "B_CODE"]
EXIT = conformance.EXIT_OF[VERDICT]
REPORT = json.dumps({"verdict": VERDICT, "codes": CODES})
HARD_TIMEOUT = 60
CHILD_SECONDS = 40
HAS_PROC = Path("/proc/self/stat").exists()
pytestmark = pytest.mark.skipif(not HAS_PROC, reason="needs /proc to see a process's state")


@pytest.fixture(autouse=True)
def hard_timeout():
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


def _alive(pid: int) -> bool:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return False
    return stat.rsplit(")", 1)[1].split()[0] != "Z"


ANSWER = f"sys.stdout.write({REPORT!r})\nsys.stdout.flush()\nos._exit({EXIT})\n"
HANG = f"time.sleep({CHILD_SECONDS})\nos._exit(0)\n"


def _standin(pids: Path, leave: str, then: str, *, children: int = 1,
             through_grandchild: bool = False) -> str:
    """A stand-in whose children call ``leave`` (``os.setsid()``, ``os.setpgid(0, 0)``
    or ``pass``), write their process ids and sleep; then the stand-in runs ``then``.
    With ``through_grandchild`` each child starts the leaving process and exits at
    once, so the one that leaves is an orphan."""
    if through_grandchild:
        child = ("        if os.fork() == 0:\n"
                 f"            {leave}\n"
                 f"            open(os.path.join(os.environ['TMPDIR'], 'pids'), 'a').write(str(os.getpid()) + ' ')\n"
                 f"            time.sleep({CHILD_SECONDS})\n"
                 "        os._exit(0)\n")
    else:
        child = (f"        {leave}\n"
                 f"        open(os.path.join(os.environ['TMPDIR'], 'pids'), 'a').write(str(os.getpid()) + ' ')\n"
                 f"        time.sleep({CHILD_SECONDS})\n"
                 "        os._exit(0)\n")
    return ("import os, sys, time\n"
            f"for _ in range({children}):\n"
            "    if os.fork() == 0:\n"
            + child +
            "time.sleep(0.5)\n"
            + then)


def _case(tmp_path: Path, body: str):
    folder = tmp_path / "vectors"
    folder.mkdir()
    (folder / "r.jsonl").write_bytes(b"{}\n")
    vectors = [{"id": "case-0", "receipt": "r.jsonl", "args": {}, "normative": True,
                "route": "gate-key",
                "expect": {"verdict": VERDICT, "codes": CODES, "exitCode": EXIT}}]
    (folder / "manifest.json").write_text(json.dumps({"vectors": vectors}))
    script = tmp_path / "standin.py"
    script.write_text(body)
    return folder, " ".join(shlex.quote(p) for p in (sys.executable, str(script)))


def _run(capsys, folder: Path, template: str, timeout: str):
    capsys.readouterr()
    code = conformance.main(["--implementation", template, "--vectors", str(folder),
                             "--json", "--timeout", timeout])
    return code, json.loads(capsys.readouterr().out)["results"]


@pytest.fixture
def pids(run_folder_kept):
    """Where a stand-in's children's process ids are kept: they write them in the run's own
    folder, the only place a contained run may write, and the copy kept from it is read
    here. Any still alive when the test ends is killed, so a failing test leaves nothing
    running."""
    where = run_folder_kept / "pids"
    yield where
    for word in (where.read_text().split() if where.exists() else ()):
        if _alive(int(word)):
            try:
                os.kill(int(word), signal.SIGKILL)
            except OSError:
                pass


def _gone(pids: Path, expected: int, within: float = 5.0) -> bool:
    started = [int(w) for w in pids.read_text().split()]
    assert len(started) == expected
    ends = time.monotonic() + within
    try:
        while time.monotonic() < ends:
            if not any(_alive(pid) for pid in started):
                return True
            time.sleep(0.05)
        return False
    finally:
        pass


@pytest.mark.parametrize("leave", ["os.setsid()", "os.setpgid(0, 0)"])
def test_a_child_that_leaves_and_an_answer_fails_the_vector_and_is_killed(tmp_path, capsys,
                                                                          leave, pids):
    folder, template = _case(tmp_path, _standin(pids, leave, ANSWER))
    began = time.monotonic()
    code, results = _run(capsys, folder, template, "30")
    assert code == 1 and results[0]["result"] == "differs"
    assert "left the run's process group" in results[0]["problem"]
    assert time.monotonic() - began < CHILD_SECONDS - 10
    assert _gone(pids, 1)


@pytest.mark.parametrize("leave", ["os.setsid()", "os.setpgid(0, 0)"])
def test_a_child_that_leaves_while_the_run_hangs_is_killed_at_the_timeout(tmp_path, capsys,
                                                                          leave, pids):
    folder, template = _case(tmp_path, _standin(pids, leave, HANG))
    began = time.monotonic()
    code, results = _run(capsys, folder, template, "4")
    assert code == 1 and results[0]["problem"].startswith("no answer within")
    assert time.monotonic() - began < CHILD_SECONDS - 10
    assert _gone(pids, 1)


def test_an_orphan_that_left_its_session_is_found_and_killed(tmp_path, capsys, pids):
    folder, template = _case(tmp_path, _standin(pids, "os.setsid()", ANSWER, children=3,
                                                through_grandchild=True))
    code, results = _run(capsys, folder, template, "30")
    assert code == 1 and "left the run's process group" in results[0]["problem"]
    assert _gone(pids, 3)


def test_children_that_stay_in_the_group_are_killed_and_do_not_fail_the_vector(tmp_path,
                                                                               capsys, pids):
    folder, template = _case(tmp_path, _standin(pids, "pass", ANSWER, children=3))
    code, results = _run(capsys, folder, template, "30")
    assert code == 0 and results[0]["result"] == "pass"
    assert _gone(pids, 3)


#: The stand-in answers, then kills (or stops) its parent, the run's process watcher.
ATTACK = (f"sys.stdout.write({REPORT!r})\nsys.stdout.flush()\n"
          "os.kill(os.getppid(), signal.SIGNAL)\ntime.sleep(0.2)\n"
          f"os._exit({EXIT})\n")


@pytest.mark.parametrize("sig", ["SIGKILL", "SIGSTOP"])
def test_a_process_that_left_its_session_dies_when_the_watcher_is_killed_or_stopped(
        tmp_path, capsys, pids, sig):
    """The runner is itself a child subreaper: when the implementation kills or stops its
    watcher, what the implementation started is the runner's to find and kill."""
    body = _standin(pids, "os.setsid()", ATTACK.replace("SIGNAL", sig))
    folder, template = _case(tmp_path, body.replace("import os, sys, time",
                                                    "import os, signal, sys, time"))
    began = time.monotonic()
    code, results = _run(capsys, folder, template, "6")
    assert code == 1 and results[0]["result"] == "differs"
    assert time.monotonic() - began < CHILD_SECONDS - 10
    assert _gone(pids, 1)
