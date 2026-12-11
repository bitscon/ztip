"""``ztip conformance``: run an implementation under test over the ZTIP 2.0 vectors.

    ztip conformance --implementation TEMPLATE [--mode verifier|plane|issuer]
                     [--vectors DIR] [--route ROUTE ...] [--only VECTOR ...]
                     [--jobs N] [--timeout SECONDS] [--total-timeout SECONDS]
                     [--list] [--json]

Verifier mode (the default): for every normative vector in the manifest of
``DIR`` (default ``vectors/v2``) the runner starts the implementation once with
the receipt and the ``ztip verify-receipt`` flags the manifest gives (every path
absolute) and ``--json``, and compares the verdict, the reason codes in their
order and the exit code with what the manifest expects. For a vector marked
``display`` it also runs the implementation without ``--json`` and holds its
text report to the display contract. Plane and issuer modes run the role cases
of ``DIR/roles`` through the harness in ``ztip.v2.roles``. ``--list`` prints the
vectors or cases that would run and runs none. The template
is split like a shell command line and
never run by a shell; the word ``{args}`` in it marks where the arguments go,
and without it they go at the end. The contracts an implementation offers to be
testable are in ``docs/v2/conformance.md``.

Every run is bounded: it starts in a session of its own, its standard output and
standard error are read as they come with a cap each, and the whole session is
killed when it exceeds a cap, when it outlives its timeout, and when it has
exited. The runner is a child subreaper (Linux), so a process the implementation
started is still found and killed when the implementation kills or stops its
process watcher. The whole runner run has a deadline.

Exit codes: 0 every case that ran passed, and at least one ran; 1 a case
differed; 2 bad input; 5 internal error.
"""

from __future__ import annotations

import argparse
import json
import os
import selectors
import shlex
import signal
import subprocess
import sys
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from . import jsonio
from .display import show
from .guard import member
from .limits import (
    EXIT_ACCEPTED,
    EXIT_BAD_INPUT,
    EXIT_INCOMPLETE,
    EXIT_INTERNAL_ERROR,
    EXIT_PARTIAL,
    EXIT_REFUSED,
    RUNNER_DEFAULT_TIMEOUT_SECONDS,
    RUNNER_DEFAULT_TOTAL_SECONDS,
    RUNNER_MAX_ERROR_BYTES,
    RUNNER_MAX_JOBS,
    RUNNER_MAX_OUTPUT_BYTES,
    RUNNER_MAX_TIMEOUT_SECONDS,
    RUNNER_MAX_TOTAL_SECONDS,
)

PROG = "ztip conformance"
DESCRIPTION = "ztip conformance: run an implementation under test over the ZTIP 2.0 vectors."
EXIT_PASSED = EXIT_ACCEPTED
EXIT_DIFFERS = EXIT_REFUSED
EXIT_OF = {"ACCEPTED": EXIT_ACCEPTED, "REFUSED": EXIT_REFUSED, "INCOMPLETE": EXIT_INCOMPLETE,
           "PARTIAL": EXIT_PARTIAL, "BAD_INPUT": EXIT_BAD_INPUT}
#: A bad-input result has no codes (conformance.md, CF-2): none are read.
NO_CODES = ("BAD_INPUT",)
VERDICTS = tuple(EXIT_OF)
ROUTES = ("gate-key", "plane-witnessed", "public-good", "github")
MODES = ("verifier", "plane", "issuer")
#: Flags whose value is a path in the vectors folder.
PATH_FLAGS = frozenset({"--plane-key", "--witness-key", "--sigstore-root", "--revocations",
                        "--other-receipt", "--contract"})
MAX_STDOUT = RUNNER_MAX_OUTPUT_BYTES
MAX_STDERR = RUNNER_MAX_ERROR_BYTES
DEFAULT_TIMEOUT = float(RUNNER_DEFAULT_TIMEOUT_SECONDS)
DEFAULT_TOTAL = float(RUNNER_DEFAULT_TOTAL_SECONDS)
MAX_JOBS = RUNNER_MAX_JOBS
_CHUNK = 64 * 1024
#: The process watcher each run starts first (``ztip/v2/watcher.py``).
WATCHER = Path(__file__).with_name("watcher.py")
#: How long the watcher has to kill what a stopped run started before its session
#: is killed from outside.
STOP_GRACE = 10.0


class BadInput(Exception):
    """Something the caller gave cannot be used: exit 2."""


# -- the user's service manager ---------------------------------------------------------
#
# A process the implementation asks the user's service manager to start (``systemd-run
# --user``, or the session bus) is nobody's descendant here, so neither the watcher nor the
# runner sees or kills it. Before a run the runner checks, from the environment the
# implementation gets, whether that manager can be reached; where it can, the
# implementation runs in a process and mount namespace of its own, in which the manager's
# folders are hidden, or it is not started at all (``--uncontained`` aside).

#: Probes, in a child with the implementation's environment, the sockets a user's service
#: manager and session bus listen on; prints the first that takes a connection.
_PROBE = r'''
import os, socket
paths = []
for part in os.environ.get("DBUS_SESSION_BUS_ADDRESS", "").split(";"):
    if part.startswith("unix:"):
        for item in part[5:].split(","):
            if item.startswith("path="):
                paths.append(item[5:])
            elif item.startswith("abstract="):
                paths.append("\0" + item[9:])
for folder in (os.environ.get("XDG_RUNTIME_DIR"), "/run/user/%d" % os.getuid()):
    if folder:
        paths += [os.path.join(folder, "bus"), os.path.join(folder, "systemd", "private")]
for path in paths:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(2)
            s.connect(path)
            print(path.replace("\0", "@"))
            break
    except OSError:
        pass
'''
#: Mounts an empty, tiny tmpfs over each folder named before ``--``, then runs the rest.
_HIDE = ('while [ "$1" != -- ]; do mount -t tmpfs -o size=4k,mode=0700 ztip-hidden "$1" '
         '|| exit 125; shift; done; shift; exec "$@"')
#: Run the implementation even where it can reach the service manager and no namespace can
#: be made (``--uncontained``); the results then say so.
UNCONTAINED = False
_CONTAINMENT: dict = {}


def _reachable(prefix: list[str], env: dict | None = None) -> str | None:
    """The service-manager socket a child started with ``prefix`` can reach, or None
    (also when the probe itself cannot run)."""
    try:
        done = subprocess.run([*prefix, sys.executable, "-I", "-S", "-c", _PROBE],
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
                              env=env)
    except (OSError, subprocess.SubprocessError):
        return None
    found = done.stdout.decode("ascii", "replace").strip()
    return found or None


def _namespace_prefix() -> list[str] | None:
    """The command that runs the implementation in a process and mount namespace of its
    own, with the user's runtime folders hidden, or None where none can be made."""
    import shutil
    unshare, shell = shutil.which("unshare"), shutil.which("sh")
    if not sys.platform.startswith("linux") or not unshare or not shell:
        return None
    folders = [f for f in dict.fromkeys((os.environ.get("XDG_RUNTIME_DIR"),
                                         f"/run/user/{os.getuid()}")) if f and os.path.isdir(f)]
    prefix = [unshare, "--user", "--map-root-user", "--pid", "--fork", "--mount",
              "--mount-proc", "--kill-child", shell, "-c", _HIDE, "sh", *folders, "--"]
    try:
        works = subprocess.run([*prefix, "true"], stdin=subprocess.DEVNULL,
                               capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return None
    return prefix if works and _reachable(prefix) is None else None


def containment(uncontained: bool | None = None) -> tuple[list[str], dict | None, str]:
    """How runs start: ``(prefix, env, refusal)``. ``prefix`` goes before the
    implementation's command, ``env`` is its environment (None: the runner's own), and
    ``refusal``, when not empty, is why no vector may start. Decided once per runner."""
    uncontained = UNCONTAINED if uncontained is None else uncontained
    if uncontained not in _CONTAINMENT:
        reached = _reachable([])
        if reached is None:
            _CONTAINMENT[uncontained] = ([], None, "")
        else:
            prefix = _namespace_prefix()
            if prefix is not None:
                _CONTAINMENT[uncontained] = (prefix, None, "")
            elif uncontained:
                env = {k: v for k, v in os.environ.items()
                       if k not in ("DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR")}
                _CONTAINMENT[uncontained] = ([], env, "")
            else:
                _CONTAINMENT[uncontained] = ([], None, (
                    f"not run: the implementation could reach the user's service manager "
                    f"({show(reached, 80)}), through which a process it started would outlive "
                    "its vector, and this machine gives the runner no process and mount "
                    "namespace of its own to run it in; run where it can (unprivileged user "
                    "namespaces), or pass --uncontained to run anyway, not contained"))
    return _CONTAINMENT[uncontained]


def contained_note() -> str:
    """A line for the results when runs are not contained, else empty."""
    prefix, env, refusal = containment()
    if env is not None:
        return ("NOT CONTAINED: the implementation could reach the user's service manager and "
                "no namespace could be made; a process it had the manager start would "
                "outlive its vector (--uncontained)")
    return ""


@dataclass(frozen=True)
class Result:
    vector: str
    route: str
    expected: tuple
    got: tuple | None
    problem: str

    @property
    def passed(self) -> bool:
        return not self.problem


@dataclass(frozen=True)
class Outcome:
    """One bounded run: its exit code (None when it was killed or never ran), what
    it wrote, and why it was stopped ("" when it ended by itself)."""
    returncode: int | None
    stdout: bytes
    stderr: bytes
    problem: str


class Deadline:
    """The whole run's deadline, shared by every case."""

    def __init__(self, seconds: float):
        self.at = time.monotonic() + seconds

    def left(self) -> float:
        return self.at - time.monotonic()


def _kill_session(pid: int) -> None:
    """Kill the process group ``pid`` leads and every process still in its session:
    the backstop behind the watcher."""
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass
    try:
        names = os.listdir("/proc")
    except OSError:
        return
    for name in names:
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as f:
                fields = f.read().rsplit(b")", 1)[-1].split()
            if int(fields[3]) == pid and int(name) != os.getpid():
                os.kill(int(name), signal.SIGKILL)
        except (OSError, IndexError, ValueError):
            continue


#: Linux prctl option that makes a process the subreaper of its orphaned descendants.
PR_SET_CHILD_SUBREAPER = 36
_REAPER_LOCK = threading.Lock()
_REAPER: list = []          # [True] once this process is a child subreaper, [False] if it cannot be
_WATCHERS: set = set()      # the watchers of the runs in flight


def _become_subreaper() -> bool:
    """Make this process (the runner) a child subreaper, once: a process the
    implementation started becomes the runner's child when the watcher above it is
    killed, so the runner can still find and kill it."""
    with _REAPER_LOCK:
        if not _REAPER:
            try:
                import ctypes
                libc = ctypes.CDLL(None, use_errno=True)
                _REAPER.append(libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) == 0)
            except Exception:
                _REAPER.append(False)
        return _REAPER[0]


def _children_table() -> dict:
    """pid -> (parent pid, state) of every process, from /proc ({} without /proc)."""
    table = {}
    try:
        names = os.listdir("/proc")
    except OSError:
        return table
    for name in names:
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as f:
                fields = f.read().rsplit(b")", 1)[-1].split()
            table[int(name)] = (int(fields[1]), fields[0])
        except (OSError, IndexError, ValueError):
            continue
    return table


def _own_children() -> set:
    me = os.getpid()
    return {pid for pid, (parent, _) in _children_table().items() if parent == me}


def _sweep(before: set) -> int:
    """Kill every process that became this runner's child during a run (an orphan the
    runner reaps as subreaper: something the implementation started after the watcher
    above it died) and everything under it; reap them. ``before`` holds the children
    that were there when the run began; the watchers of runs in flight are left alone.
    Returns how many were found still running."""
    me = os.getpid()
    found: set = set()
    for _ in range(200):
        with _REAPER_LOCK:
            keep = before | _WATCHERS
            table = _children_table()
            mine = {pid for pid, (parent, _) in table.items()
                    if parent == me and pid not in keep}
            tree = set(mine)
            frontier = list(mine)
            while frontier:
                parent = frontier.pop()
                for pid, (ppid, _) in table.items():
                    if ppid == parent and pid not in tree:
                        tree.add(pid)
                        frontier.append(pid)
            alive = {pid for pid in tree if table[pid][1] != b"Z"}
            found |= alive
            for pid in alive:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
            for pid in mine:
                try:
                    os.waitpid(pid, os.WNOHANG)
                except ChildProcessError:
                    pass
        if not tree:
            break
        time.sleep(0.01)
    return len(found)


def _stop_run(proc: subprocess.Popen) -> None:
    """Ask the run's watcher to kill everything the run started (it is their
    subreaper, so it also finds what left the group or the session), give it
    STOP_GRACE seconds, then kill its session from outside."""
    try:
        os.kill(proc.pid, signal.SIGTERM)
    except OSError:
        pass
    ends = time.monotonic() + STOP_GRACE
    while not _exited(proc.pid) and time.monotonic() < ends:
        time.sleep(0.01)
    _kill_session(proc.pid)


def _status(fd: int) -> dict:
    """What the watcher wrote: one small JSON object, or {} when it wrote nothing."""
    data = b""
    try:
        os.set_blocking(fd, False)
        while len(data) < 65536:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            data += chunk
    except OSError:
        pass
    finally:
        os.close(fd)
    try:
        value = json.loads(data.decode("ascii")) if data else {}
    except (ValueError, UnicodeDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _exited(pid: int) -> bool:
    """Whether ``pid`` has exited, without reaping it (so its process group id
    cannot be reused before the group is killed)."""
    try:
        return os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
    except ChildProcessError:
        return True


def run_bounded(command: list[str], *, cwd: Path, timeout: float,
                max_stdout: int = MAX_STDOUT, max_stderr: int = MAX_STDERR,
                deadline: Deadline | None = None) -> Outcome:
    """Run ``command`` under the process watcher, in a session of its own with no
    standard input, reading its standard output and standard error as they come.
    Everything the run started is killed when either stream passes its cap, when
    ``timeout`` (or the deadline) passes, and as soon as the command has exited;
    a process that left the run's process group or session and was still running
    then fails the run."""
    late = f"no answer within {timeout:g} s"
    if deadline is not None and deadline.left() < timeout:
        timeout = deadline.left()
        late = "stopped: the run's total time ran out"
        if timeout <= 0:
            return Outcome(None, b"", b"", "not run: the run's total time ran out")
    prefix, env, refusal = containment()
    if refusal:
        return Outcome(None, b"", b"", refusal)
    status_r, status_w = os.pipe()
    reaper = _become_subreaper()
    try:
        with _REAPER_LOCK:
            before = _own_children() if reaper else set()
            proc = subprocess.Popen([sys.executable, "-I", "-S", str(WATCHER), str(status_w),
                                     *prefix, *command], cwd=cwd, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    start_new_session=True, close_fds=True,
                                    pass_fds=(status_w,), env=env)
            _WATCHERS.add(proc.pid)
    except OSError as exc:
        os.close(status_r)
        os.close(status_w)
        return Outcome(None, b"", b"", "the implementation could not be started: "
                                       f"{exc.strerror or exc}")
    os.close(status_w)
    swept = 0
    ends = time.monotonic() + timeout
    caps = {proc.stdout: max_stdout, proc.stderr: max_stderr}
    names = {proc.stdout: "standard output", proc.stderr: "standard error"}
    got: dict = {proc.stdout: bytearray(), proc.stderr: bytearray()}
    problem = ""
    killed = False
    with selectors.DefaultSelector() as sel:
        for stream in (proc.stdout, proc.stderr):
            os.set_blocking(stream.fileno(), False)
            sel.register(stream, selectors.EVENT_READ)
        while sel.get_map():
            left = ends - time.monotonic()
            if left <= 0:
                problem = late
                _stop_run(proc)
                killed = True
                break
            if not killed and _exited(proc.pid):
                # The watcher has exited, so the command has, and the watcher has
                # killed whatever it left running; the pipes then close. When the
                # watcher was killed instead, what it left is the runner's now.
                _kill_session(proc.pid)
                if reaper:
                    swept += _sweep(before)
                killed = True
            for key, _ in sel.select(timeout=min(left, 0.2)):
                stream = key.fileobj
                try:
                    data = os.read(stream.fileno(), _CHUNK)
                except BlockingIOError:
                    continue
                if not data:
                    sel.unregister(stream)
                    continue
                buffer = got[stream]
                room = caps[stream] - len(buffer)
                buffer += data[:max(room, 0)]
                if len(data) > room:
                    problem = f"{names[stream]} over {caps[stream]} bytes"
                    _stop_run(proc)
                    killed = True
                    sel.unregister(stream)
                    break
            if problem:
                break
    if not problem:
        # Both streams are closed, and the exit code is part of the answer: the
        # command has what is left of its time to exit before its session ends.
        while not _exited(proc.pid):
            if time.monotonic() >= ends:
                problem = late
                break
            time.sleep(0.01)
    _kill_session(proc.pid)
    if reaper:
        swept += _sweep(before)
    for stream in (proc.stdout, proc.stderr):
        try:
            stream.close()
        except OSError:
            pass
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:   # cannot happen after SIGKILL; never wait forever
        pass
    with _REAPER_LOCK:
        _WATCHERS.discard(proc.pid)
    status = _status(status_r)
    code = status.get("code")
    if not problem:
        if isinstance(status.get("error"), str):
            problem = "the implementation could not be started: " + status["error"][:200]
        elif status.get("escaped"):
            problem = (f"{len(status['escaped'])} process(es) it started left the run's "
                       "process group or session and were still running: killed")
        elif swept:
            problem = (f"{swept} process(es) it started outlived the run's process watcher "
                       "and were still running: killed")
        elif not isinstance(code, int) or isinstance(code, bool):
            problem = "the run's process watcher gave no exit status"
    return Outcome(None if problem else code, bytes(got[proc.stdout]),
                   bytes(got[proc.stderr]), problem)


def vector_args(vector: dict, folder: Path) -> list[str]:
    """The receipt and the flags of one vector, every path absolute, then ``--json``."""
    return text_args(vector, folder) + ["--json"]


def text_args(vector: dict, folder: Path) -> list[str]:
    """The receipt and the flags of one vector, every path absolute."""
    args = [str(folder / vector["receipt"])]
    for flag, value in vector["args"].items():
        if value is True:
            args.append(flag)
            continue
        for item in value if isinstance(value, list) else [value]:
            if member(flag, PATH_FLAGS):
                item = str(folder / item)
            elif flag == "--check-output":
                check_id, _, path = item.partition("=")
                item = f"{check_id}={folder / path}"
            args += [flag, item]
    return args


def command_for(template: list[str], args: list[str]) -> list[str]:
    if "{args}" in template:
        at = template.index("{args}")
        return template[:at] + args + template[at + 1:]
    return template + args


def load_manifest(folder: Path) -> list[dict]:
    path = folder / "manifest.json"
    try:
        manifest = jsonio.loads(path.read_bytes())
        vectors = manifest["vectors"]
        if not isinstance(vectors, list):
            raise TypeError("vectors is not a list")
        for vector in vectors:
            for name in ("id", "receipt", "args", "expect", "normative"):
                if name not in vector:
                    raise KeyError(name)
            expect = vector["expect"]
            if not member(expect["verdict"], EXIT_OF) or not isinstance(expect["codes"], list) \
                    or expect["codes"] != sorted(set(expect["codes"])):
                raise ValueError(f"vector {vector['id']}: the expected codes are not a sorted set")
            limits = expect.get("limits", [])
            if not isinstance(limits, list) or not all(isinstance(x, str) and x
                                                       for x in limits):
                raise ValueError(f"vector {vector['id']}: the expected limits are not a list "
                                 "of lines")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise BadInput(f"{path} is not a vector manifest ({type(exc).__name__}: {exc})")
    return vectors


def _expected(vector: dict) -> tuple:
    expect = vector["expect"]
    return (expect["verdict"], tuple(expect["codes"]), expect["exitCode"])


def parse_report(out: bytes) -> tuple[str | None, list | None, str]:
    """The verdict and codes of a ``--json`` report, read with the package's strict
    JSON reader (one object, no duplicate member names, no NaN, nothing after it,
    no deeper nesting than its limit), and a problem ("" when it is one)."""
    try:
        report = jsonio.loads(out)
    except (jsonio.JSONFormatError, ValueError, RecursionError, UnicodeDecodeError) as exc:
        return None, None, "standard output is not one strict JSON object (" \
            + show(str(exc), 48) + ")"
    if not isinstance(report, dict):
        return None, None, "standard output is not one strict JSON object (not an object)"
    verdict = report.get("verdict")
    codes = report.get("codes")
    if member(verdict, NO_CODES):
        return verdict, [], ""
    if not member(verdict, EXIT_OF) or not isinstance(codes, list) \
            or not all(isinstance(c, str) for c in codes):
        return (verdict if isinstance(verdict, str) else None), None, \
            "the JSON object has no verdict word and list of codes"
    return verdict, codes, ""


def limits_problem(out: bytes, wanted: list) -> bool:
    """Whether the report's ``limits`` list leaves out a line the vector names: each
    named line must begin an entry of that list of strings."""
    if not wanted:
        return False
    try:
        limits = jsonio.loads(out).get("limits")
    except (jsonio.JSONFormatError, ValueError, RecursionError, UnicodeDecodeError,
            AttributeError):
        return True
    if not isinstance(limits, list) or not all(isinstance(x, str) for x in limits):
        return True
    return not all(any(x.startswith(line) for x in limits) for line in wanted)


def display_problem(text: bytes, verdict: str) -> str:
    """What breaks the display contract in a text report, "" when nothing does:
    only printable ASCII and LF, ending with LF; the verdict alone on the last
    line; no other line that is, or begins with, a verdict word."""
    bad = sorted({b for b in text if not (0x20 <= b <= 0x7E or b == 0x0A)})
    if bad:
        return "the text report holds bytes other than printable ASCII and LF: " + \
            ", ".join(f"0x{b:02x}" for b in bad[:8])
    if not text.endswith(b"\n"):
        return "the text report does not end with LF"
    lines = text.decode("ascii").split("\n")[:-1]
    if not lines or lines[-1] != verdict:
        return f"the last line of the text report is not the verdict {verdict} alone"
    for number, line in enumerate(lines[:-1], start=1):
        if any(line.startswith(word) for word in VERDICTS):
            return f"line {number} of the text report begins with a verdict word"
    return ""


def run_one(vector: dict, folder: Path, template: list[str], timeout: float,
            deadline: Deadline | None = None) -> Result:
    expected = _expected(vector)
    route = vector.get("route", "")
    command = command_for(template, vector_args(vector, folder))
    done = run_bounded(command, cwd=folder, timeout=timeout, deadline=deadline)
    if done.problem:
        return Result(vector["id"], route, expected, None, done.problem)
    verdict, codes, problem = parse_report(done.stdout)
    if problem:
        return Result(vector["id"], route, expected, (verdict, None, done.returncode), problem)
    got = (verdict, tuple(codes), done.returncode)
    problems = []
    if got[0] != expected[0]:
        problems.append("verdict")
    if got[1] != expected[1]:
        problems.append("codes" if sorted(got[1]) != sorted(expected[1]) else "codes order")
    if got[2] != expected[2]:
        problems.append("exit code")
    if limits_problem(done.stdout, vector["expect"].get("limits", [])):
        problems.append("limits")
    if problems:
        return Result(vector["id"], route, expected, got, "differs: " + ", ".join(problems))
    if vector.get("display") is True:
        text = run_bounded(command_for(template, text_args(vector, folder)), cwd=folder,
                           timeout=timeout, deadline=deadline)
        if text.problem:
            return Result(vector["id"], route, expected, got, "text report: " + text.problem)
        if text.returncode != expected[2]:
            return Result(vector["id"], route, expected, got,
                          f"text report: exit code {text.returncode}")
        problem = display_problem(text.stdout, expected[0])
        if problem:
            return Result(vector["id"], route, expected, got, problem)
    return Result(vector["id"], route, expected, got, "")


def select(folder: Path, *, routes: list[str] | None = None,
           only: list[str] | None = None) -> list[dict]:
    vectors = [v for v in load_manifest(folder) if v["normative"] is True
               and (not routes or member(v.get("route"), routes))]
    if only:
        known = {v["id"] for v in vectors}
        unknown = [o for o in only if not member(o, known)]
        if unknown:
            raise BadInput("--only names no normative vector of the routes run: "
                           + show(", ".join(unknown), 200))
        vectors = [v for v in vectors if member(v["id"], only)]
    return vectors


def run(template: list[str], folder: Path, *, routes: list[str] | None = None,
        only: list[str] | None = None, jobs: int = 1, timeout: float = DEFAULT_TIMEOUT,
        total: float = DEFAULT_TOTAL) -> list[Result]:
    vectors = select(folder, routes=routes, only=only)
    deadline = Deadline(total)
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        return list(pool.map(lambda v: run_one(v, folder, template, timeout, deadline),
                             vectors))


def _shown(value: tuple | None) -> str:
    if value is None:
        return "(nothing)"
    verdict, codes, code = value
    codes_text = "?" if codes is None else "[" + ",".join(codes) + "]"
    return f"{show(verdict, 24) if verdict else '?'} {show(codes_text, 120)} exit {code}"


def as_text(results: list[Result], routes: list[str], what: str = "normative vectors") -> str:
    lines = []
    for r in results:
        lines.append(f"{'pass' if r.passed else 'DIFF'}  {r.vector}")
        lines.append(f"      expected {_shown(r.expected)}")
        if not r.passed:
            lines.append(f"      got      {_shown(r.got)}")
            lines.append(f"      {show(r.problem, 120)}")
    passed = sum(1 for r in results if r.passed)
    if contained_note():
        lines.append(contained_note())
    lines.append(f"summary: {passed} of {len(results)} {what} passed; routes: "
                 f"{', '.join(routes)}")
    return "\n".join(lines) + "\n"


def as_json(results: list[Result], routes: list[str], mode: str = "verifier") -> dict:
    def triple(value):
        if value is None:
            return None
        verdict, codes, code = value
        return {"verdict": verdict, "codes": list(codes) if codes is not None else None,
                "exitCode": code}
    return {
        "mode": mode,
        "passed": sum(1 for r in results if r.passed),
        "ran": len(results),
        "routes": routes,
        "contained": not contained_note(),
        "results": [{"case": r.vector, "vector": r.vector, "route": r.route, "result":
                     "pass" if r.passed else "differs", "expected": triple(r.expected),
                     "got": triple(r.got), "problem": r.problem} for r in results],
    }


class _Parser(argparse.ArgumentParser):
    def error(self, message: str):  # type: ignore[override]
        raise BadInput(message)

    def exit(self, status: int = 0, message: str | None = None):  # type: ignore[override]
        raise BadInput(message or "the arguments stopped the parser")


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(prog=PROG, description=DESCRIPTION, allow_abbrev=False, add_help=False)
    p.add_argument("--implementation", required=True, metavar="TEMPLATE",
                   help="the command that runs the implementation under test; {args} marks "
                        "where the arguments go (default: at the end)")
    p.add_argument("--mode", choices=MODES, default="verifier",
                   help="the role under test: verifier (default), plane or issuer")
    p.add_argument("--vectors", default="vectors/v2", metavar="DIR",
                   help="the vectors folder holding manifest.json (default vectors/v2)")
    p.add_argument("--route", action="append", choices=ROUTES[:3], metavar="ROUTE",
                   help="run only the vectors of this route (repeatable): gate-key, "
                        "plane-witnessed, public-good")
    p.add_argument("--only", action="append", metavar="CASE",
                   help="run only this vector or case (repeatable)")
    p.add_argument("--jobs", type=int, default=1, metavar="N",
                   help=f"cases run at once, 1 to {MAX_JOBS} (default 1)")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, metavar="SECONDS",
                   help=f"the longest one run may take (default {DEFAULT_TIMEOUT:g})")
    p.add_argument("--total-timeout", type=float, default=DEFAULT_TOTAL, metavar="SECONDS",
                   help=f"the longest the whole run may take (default {DEFAULT_TOTAL:g})")
    p.add_argument("--uncontained", action="store_true",
                   help="run even where the implementation can reach the user's service "
                        "manager and no namespace can be made; the results say NOT "
                        "CONTAINED")
    p.add_argument("--list", action="store_true",
                   help="print the vectors or cases that would run, and run none")
    p.add_argument("--json", action="store_true", help="print the results as JSON")
    return p


def _out(text: str) -> None:
    stream = sys.stdout
    if stream is None:
        raise OSError("there is no standard output")
    stream.write(text)
    stream.flush()


def _listed(mode: str, names: list[str], as_json: bool) -> int:
    """``--list``: the cases that would run, none run."""
    if not names:
        raise BadInput("no case matched")
    if as_json:
        _out(json.dumps({"mode": mode, "results": [{"case": n, "result": "listed"}
                                                    for n in names]}, indent=2) + "\n")
    else:
        _out("".join(n + "\n" for n in names))
    return EXIT_PASSED


def main(argv: list[str]) -> int:
    """Run the command on the arguments after ``conformance``. Never raises."""
    try:
        args = build_parser().parse_args(argv)
        template = shlex.split(args.implementation)
        if not template:
            raise BadInput("--implementation is empty")
        if not 1 <= args.jobs <= MAX_JOBS:
            raise BadInput(f"--jobs is 1 to {MAX_JOBS}")
        if not 0 < args.timeout <= RUNNER_MAX_TIMEOUT_SECONDS:
            raise BadInput(f"--timeout is 0 to {RUNNER_MAX_TIMEOUT_SECONDS} seconds")
        if not 0 < args.total_timeout <= RUNNER_MAX_TOTAL_SECONDS:
            raise BadInput(f"--total-timeout is 0 to {RUNNER_MAX_TOTAL_SECONDS} seconds")
        folder = Path(args.vectors).resolve()
        global UNCONTAINED
        # A caller in the same process may have set it already; the flag only adds.
        UNCONTAINED = UNCONTAINED or bool(args.uncontained)
        if args.mode == "verifier":
            routes = args.route or [r for r in ROUTES if r != "github"]
            if args.list:
                return _listed(args.mode, [v["id"] for v in select(
                    folder, routes=args.route, only=args.only)], args.json)
            results = run(template, folder, routes=args.route, only=args.only, jobs=args.jobs,
                          timeout=args.timeout, total=args.total_timeout)
            what = "normative vectors"
        else:
            from . import roles
            routes = ["gate-key"]
            if args.list:
                return _listed(args.mode, [c["name"] for c in roles.select(
                    args.mode, folder, args.only)], args.json)
            results = roles.run_mode(args.mode, template, folder, only=args.only,
                                     jobs=args.jobs, timeout=args.timeout,
                                     total=args.total_timeout)
            what = f"{args.mode} cases"
        if not results:
            raise BadInput("no case matched")
        if args.json:
            _out(json.dumps(as_json(results, routes, args.mode), indent=2) + "\n")
        else:
            _out(as_text(results, routes, what))
        return EXIT_PASSED if all(r.passed for r in results) else EXIT_DIFFERS
    except BadInput as exc:
        try:
            sys.stderr.write("ERROR  " + show(exc, 400) + "\n")
        except Exception:
            pass
        return EXIT_BAD_INPUT
    except Exception:
        try:
            if os.environ.get("ZTIP_DEBUG"):
                traceback.print_exc(file=sys.stderr)
            sys.stderr.write("ERROR  internal error: the conformance run gave no result\n")
        except Exception:
            pass
        return EXIT_INTERNAL_ERROR


def reference_template() -> list[str]:
    """This package's own verifier, as an implementation under test."""
    return [sys.executable, "-m", "ztip.cli", "verify-receipt"]


__all__ = ["main", "run", "run_one", "run_bounded", "Result", "Outcome", "vector_args",
           "text_args", "command_for", "load_manifest", "parse_report", "display_problem",
           "reference_template", "EXIT_OF", "ROUTES", "MODES"]
