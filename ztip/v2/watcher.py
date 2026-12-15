"""The process watcher of the conformance runner: one per run of an implementation.

    python -I -S watcher.py STATUS_FD COMMAND [ARGUMENT ...]

The runner starts this file, not the implementation, as the leader of a new
session; it starts COMMAND as its child and becomes a child subreaper (Linux
``PR_SET_CHILD_SUBREAPER``), so every process the command starts stays its
descendant even when its parent ends or it leaves the process group or the
session (``setpgid``, ``setsid``). When the command exits, or when the runner
sends SIGTERM (a timeout, a cap), the watcher kills every descendant it has,
again and again until none is left, and writes one JSON object to STATUS_FD:
``{"code": N}`` with the command's exit status (``-N`` for a signal),
``"escaped": [...]`` the process ids that were still running outside the run's
process group, ``"pids": [...]`` every process of the run it saw (the command's own
first; it looks every few milliseconds while the command runs, and again as it kills),
and ``"error"`` when the command could not be started. Then it exits.

It imports nothing but the standard library and reads ``/proc``; it never runs a
shell. Where ``/proc`` or the subreaper call is missing, it still kills its own
process group, and says so in ``"limited"``.
"""

import json
import os
import signal
import sys
import time

PR_SET_CHILD_SUBREAPER = 36
ME = os.getpid()
#: Every process of the run seen so far, in the order first seen.
SEEN: list = []
#: How often the run's processes are listed while the command runs, in seconds.
LOOK_EVERY = 0.005


class Stop(Exception):
    pass


def _stop(signum, frame):
    raise Stop()


def _subreaper() -> bool:
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        return libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) == 0
    except Exception:
        return False


def _table() -> dict:
    """Every process: pid -> (parent pid, state, process group, session)."""
    table = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as f:
                data = f.read()
        except OSError:
            continue
        fields = data.rsplit(b")", 1)[-1].split()
        try:
            table[int(name)] = (int(fields[1]), fields[0], int(fields[2]), int(fields[3]))
        except (IndexError, ValueError):
            continue
    return table


def _descendants() -> dict:
    table = _table()
    children: dict = {}
    for pid, (parent, state, group, session) in table.items():
        children.setdefault(parent, []).append(pid)
    found = {}
    frontier = [ME]
    while frontier:
        for pid in children.get(frontier.pop(), ()):
            if pid not in found:
                found[pid] = table[pid]
                frontier.append(pid)
    return found


def _children(pid: int) -> list:
    """The children of ``pid``, from each of its threads' list (cheap: no full table)."""
    found = []
    try:
        tasks = os.listdir(f"/proc/{pid}/task")
    except OSError:
        return found
    for task in tasks:
        try:
            with open(f"/proc/{pid}/task/{task}/children", "rb") as f:
                found += [int(x) for x in f.read().split()]
        except (OSError, ValueError):
            continue
    return found


def _note(pids) -> None:
    for pid in pids:
        if pid not in SEEN:
            SEEN.append(pid)


def look(child: int) -> None:
    """Note every process below this watcher, walking down from ``child``."""
    frontier = [child]
    while frontier:
        pid = frontier.pop()
        _note([pid])
        frontier += [c for c in _children(pid) if c not in SEEN]


def _reap() -> None:
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid == 0:
            return


def kill_all(have_proc: bool) -> list:
    """Kill every descendant until none is left; the ids of those found running
    outside this run's process group."""
    escaped = []
    if not have_proc:
        try:
            os.killpg(ME, signal.SIGKILL)
        except OSError:
            pass
        return escaped
    for _ in range(200):
        alive = {pid: info for pid, info in _descendants().items() if info[1] != b"Z"}
        _note(sorted(alive))
        if not alive:
            break
        for pid, (parent, state, group, session) in alive.items():
            if (group != ME or session != ME) and pid not in escaped:
                escaped.append(pid)
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        time.sleep(0.01)
        _reap()
    _reap()
    return escaped


def main(argv: list) -> int:
    status = int(argv[0])
    os.set_inheritable(status, False)
    command = argv[1:]
    signal.signal(signal.SIGTERM, _stop)
    have_proc = os.path.isdir("/proc/self")
    reaper = _subreaper()
    result: dict = {"code": None, "escaped": []}
    if not (have_proc and reaper):
        result["limited"] = True
    failed_r, failed_w = os.pipe()
    try:
        child = os.fork()
        if child == 0:
            try:
                os.close(failed_r)
                signal.signal(signal.SIGTERM, signal.SIG_DFL)
                os.execvp(command[0], command)
            except BaseException as exc:
                try:
                    os.write(failed_w, (getattr(exc, "strerror", None) or str(exc)
                                        or type(exc).__name__).encode("utf-8", "replace")[:200])
                finally:
                    os._exit(127)
        os.close(failed_w)
        failed = b""
        while True:
            chunk = os.read(failed_r, 256)
            if not chunk:
                break
            failed += chunk
        os.close(failed_r)
        if failed:
            os.waitpid(child, 0)
            result["error"] = failed.decode("utf-8", "replace")
        else:
            _note([child])
            while True:
                done, raw = os.waitpid(child, os.WNOHANG)
                if done:
                    break
                if have_proc:
                    look(child)
                time.sleep(LOOK_EVERY)
            result["code"] = os.waitstatus_to_exitcode(raw)
    except Stop:
        result["stopped"] = True
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    result["escaped"] = kill_all(have_proc)
    result["pids"] = list(SEEN)
    try:
        os.write(status, json.dumps(result).encode("ascii"))
    except OSError:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
