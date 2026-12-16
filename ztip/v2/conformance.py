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
differed; 6 bad input; 5 internal error.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import selectors
import shlex
import signal
import stat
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
from .guard import lookup, member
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
                        "--other-receipt", "--contract", "--previous-receipt",
                        "--key-history", "--anchor-receipt"})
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
    """Something the caller gave cannot be used: exit 6."""


# -- containment -------------------------------------------------------------------------
#
# Every run of the implementation is contained (conformance.md): it starts through
# ``contain.py``, which sets "no new privileges", a Landlock rule set (nothing written
# outside a folder of the run's own and /dev/null, no TCP) and a seccomp filter (no socket,
# no ptrace and the like) before the implementation's first instruction. So no process it
# starts can have the user's service manager, a scheduler or a remote shell start a
# process that outlives its vector, nor leave a file one would start later. Before the
# first vector the runner checks that the containment holds; where it cannot be installed
# or does not hold, no vector starts. There is no flag that runs uncontained.

#: The helper every run starts through.
CONTAIN = Path(__file__).with_name("contain.py")
#: The calls the runner's own check tries, by name, with each architecture's number. This
#: list is written here, apart from the filter's table in ``contain.py``, so a call left
#: out of the filter's allow-list stays refused and one wrongly added to it is seen: each
#: is made with a bad descriptor, address, process id or flag first, so none can change or
#: make anything even where the filter is missing, and each must fail with EPERM.
PROBES = {
    "x86_64": {
        "socket": 41, "socketpair": 53, "ptrace": 101, "process_vm_readv": 310,
        "process_vm_writev": 311, "bpf": 321, "io_uring_setup": 425, "pidfd_getfd": 438,
        "pidfd_send_signal": 424, "chmod": 90, "fchmod": 91, "fchmodat": 268,
        "fchmodat2": 452, "chown": 92, "fchown": 93, "lchown": 94, "fchownat": 260,
        "utime": 132, "utimes": 235, "utimensat": 280, "futimesat": 261, "setxattr": 188,
        "lsetxattr": 189, "fsetxattr": 190, "removexattr": 197, "lremovexattr": 198,
        "fremovexattr": 199, "setxattrat": 463, "removexattrat": 466, "file_setattr": 469,
        "shmget": 29, "shmat": 30, "shmdt": 67, "shmctl": 31, "msgget": 68, "msgsnd": 69,
        "msgrcv": 70, "msgctl": 71, "semget": 64, "semop": 65, "semtimedop": 220,
        "semctl": 66, "mq_open": 240, "mq_unlink": 241, "mq_timedsend": 242,
        "mq_timedreceive": 243, "mq_notify": 244, "mq_getsetattr": 245, "add_key": 248,
        "request_key": 249, "keyctl": 250, "setpriority": 141, "sched_setaffinity": 203,
        "sched_setscheduler": 144, "sched_setparam": 142, "sched_setattr": 314,
        "ioprio_set": 251, "migrate_pages": 256, "move_pages": 279, "unshare": 272,
        "setns": 308, "mount": 165, "perf_event_open": 298, "userfaultfd": 323, "kcmp": 312,
        "flock": 73,
    },
    "aarch64": {
        "socket": 198, "socketpair": 199, "ptrace": 117, "process_vm_readv": 270,
        "process_vm_writev": 271, "bpf": 280, "io_uring_setup": 425, "pidfd_getfd": 438,
        "pidfd_send_signal": 424, "fchmod": 52, "fchmodat": 53, "fchmodat2": 452,
        "fchown": 55, "fchownat": 54, "utimensat": 88, "setxattr": 5, "lsetxattr": 6,
        "fsetxattr": 7, "removexattr": 14, "lremovexattr": 15, "fremovexattr": 16,
        "setxattrat": 463, "removexattrat": 466, "file_setattr": 469, "shmget": 194,
        "shmat": 196, "shmdt": 197, "shmctl": 195, "msgget": 186, "msgsnd": 189,
        "msgrcv": 188, "msgctl": 187, "semget": 190, "semop": 193, "semtimedop": 192,
        "semctl": 191, "mq_open": 180, "mq_unlink": 181, "mq_timedsend": 182,
        "mq_timedreceive": 183, "mq_notify": 184, "mq_getsetattr": 185, "add_key": 217,
        "request_key": 218, "keyctl": 219, "setpriority": 140, "sched_setaffinity": 122,
        "sched_setscheduler": 119, "sched_setparam": 118, "sched_setattr": 274,
        "ioprio_set": 30, "migrate_pages": 238, "move_pages": 239, "unshare": 97,
        "setns": 268, "mount": 40, "perf_event_open": 241, "userfaultfd": 282, "kcmp": 272,
        "flock": 32,
    },
}
#: The calls the filter allows only in part, each tried with what it must refuse: ioctl
#: with the requests that set inode flags (FS_IOC_SETFLAGS, FS_IOC_FSSETXATTR), prlimit64 on
#: another process (and on a process id that is 0 only in its low 32 bits), clone into a
#: new user namespace (with CLONE_FS, which the kernel would refuse anyway), and clone3,
#: which must answer ENOSYS: (name, call, arguments, errno), the call by its name in
#: ``PARTIAL_CALLS``.
PARTIAL_PROBES = (
    ("ioctl FS_IOC_SETFLAGS", "ioctl", (-1, 0x40086602), 1),
    ("ioctl FS_IOC_FSSETXATTR", "ioctl", (-1, 0x401C5820), 1),
    ("prlimit64 on another process", "prlimit64", (-1,), 1),
    ("prlimit64 on a process id over 32 bits", "prlimit64", (1 << 32,), 1),
    ("clone into a new user namespace", "clone", (0x10000200,), 1),
    ("clone3", "clone3", (0, 0), 38),
    ("fcntl F_SETLK", "fcntl", (-1, 6), 1),
    ("fcntl F_SETLKW", "fcntl", (-1, 7), 1),
    ("fcntl F_OFD_SETLK", "fcntl", (-1, 37), 1),
    ("fcntl F_SETLEASE", "fcntl", (-1, 1024), 1),
    ("fcntl F_SETOWN", "fcntl", (-1, 8), 1),
    ("fcntl F_SETSIG", "fcntl", (-1, 10), 1),
    ("fcntl F_GETFD on no descriptor", "fcntl", (-1, 1), 9),
)
PARTIAL_CALLS = {"x86_64": {"ioctl": 16, "prlimit64": 302, "clone": 56, "clone3": 435,
                            "fcntl": 72},
                 "aarch64": {"ioctl": 29, "prlimit64": 261, "clone": 220, "clone3": 435,
                             "fcntl": 25}}


def probes(arch: str) -> list:
    """What the runner's check tries on ``arch``: [name, number, arguments, errno]."""
    found = [[name, number, [-1], 1] for name, number in lookup(PROBES, arch, {}).items()]
    calls = lookup(PARTIAL_CALLS, arch, {})
    found += [[name, lookup(calls, call), list(args), errno]
              for name, call, args, errno in PARTIAL_PROBES if member(call, calls)]
    return found


#: Run contained: must make no socket, must not write outside its folder, must write
#: inside it, must not change the metadata of what it wrote, and must have each probe (a
#: JSON list after the two folders) fail with its errno. Prints "held" when all hold.
_CHECK = r'''
import ctypes, os, socket, sys
inside, outside = sys.argv[1], sys.argv[2]
try:
    socket.socket(socket.AF_UNIX, socket.SOCK_STREAM).close()
    sys.exit("a socket could be made")
except PermissionError:
    pass
try:
    open(outside, "w").close()
    sys.exit("a file outside the run's folder could be written")
except PermissionError:
    pass
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
import json
for name, number, args, errno in json.loads(sys.argv[3]):
    ctypes.set_errno(0)
    args = [ctypes.c_long(number)] + [ctypes.c_long(a) for a in (args + [0] * 6)[:6]]
    if libc.syscall(*args) != -1 or ctypes.get_errno() != errno:
        sys.exit(f"the call {name} is not refused")
probe = os.path.join(inside, "probe")
with open(probe, "w") as f:
    f.write("probe")
for change in (lambda: os.chmod(probe, 0o600), lambda: os.utime(probe, ns=(0, 0)),
               lambda: os.chown(probe, os.getuid(), os.getgid()),
               lambda: os.setxattr(probe, "user.ztip", b"probe")):
    try:
        change()
        sys.exit("a file's metadata could be changed")
    except PermissionError:
        pass
print("held " + os.environ.get("CONTAIN_IPC", "shared"))
'''
_CONTAINMENT: dict = {}


def contained(folder: str, command: list[str]) -> list[str]:
    """``command`` as it is started: through the containment helper, writable ``folder``."""
    return [sys.executable, "-I", "-S", str(CONTAIN), folder, "--", *command]


def containment() -> str:
    """Why no vector may start here (the containment cannot be installed or does not
    hold), or "" when every run is contained. Decided once per runner."""
    if "refusal" not in _CONTAINMENT:
        import shutil
        import tempfile
        base = tempfile.mkdtemp(prefix="ztip-contain-")
        try:
            inside = os.path.join(base, "run")
            os.mkdir(inside)
            outside = os.path.join(base, "outside")
            tried = json.dumps(probes(platform.machine()))
            done = subprocess.run(contained(inside, [sys.executable, "-I", "-S", "-c", _CHECK,
                                                     inside, outside, tried]),
                                  stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
            said = (done.stderr or done.stdout).decode("ascii", "replace").strip()
            said_held = done.stdout.split()
            held = done.returncode == 0 and said_held[:1] == [b"held"] \
                and not os.path.exists(outside)
            _CONTAINMENT["ipc"] = "own" if said_held[1:] == [b"own"] else "shared"
            _CONTAINMENT["refusal"] = "" if held else (
                "not run: the runner cannot contain the implementation here: "
                + show(said or f"the check ended with status {done.returncode}", 160))
        except (OSError, subprocess.SubprocessError) as exc:
            _CONTAINMENT["refusal"] = ("not run: the runner cannot contain the implementation "
                                       f"here: {show(str(exc), 160)}")
        finally:
            shutil.rmtree(base, ignore_errors=True)
    return _CONTAINMENT["refusal"]


def ipc_namespace() -> str:
    """"own" when each run has an inter-process communication namespace of its own (the
    user's System V objects and message queues are out of its reach), else "shared"."""
    containment()
    return _CONTAINMENT.get("ipc", "shared")


# -- what a run leaves as it found -------------------------------------------------------
#
# The filter allows no call that changes a file's metadata or makes, uses or removes an
# object that outlives the process. Around every run the runner also checks it
# (conformance.md), with a listing taken before the first vector and again after every
# run, compared both ways so an entry that disappeared shows as well as one that is new
# or changed:
# - every file and folder under the suite's folder, and each file handed to the
#   implementation: its type, mode, owner, group, size, modification time, inode flags
#   and extended attributes. A handed file that changed is restored; any other change,
#   new entry or missing entry is reported;
# - the user's System V objects with their state (a message queue's count, a segment's
#   attach count and times, a semaphore set's times), POSIX message queues with their
#   state, and keys. A new, changed or missing one fails the vector and is reported once.
# The runner never removes, restores or recreates an object: it cannot tell the
# implementation's from another program's of the same user.

#: The ioctl requests that read and set a file's inode flags (linux/fs.h, 64-bit).
FS_IOC_GETFLAGS, FS_IOC_SETFLAGS = 0x80086601, 0x40086602


def _flags(path: str) -> int | None:
    """A file's inode flags (no-dump, append-only, immutable and the like), or None where
    the file system keeps none."""
    import fcntl
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        buffer = bytearray(8)
        fcntl.ioctl(fd, FS_IOC_GETFLAGS, buffer)
        return int.from_bytes(buffer[:4], sys.byteorder)
    except OSError:
        return None
    finally:
        os.close(fd)


def _metadata(path: str) -> tuple | None:
    """What a run must leave as it found: mode, owner, group, modification time, extended
    attributes and inode flags (None where they cannot be read), or None for no file."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    try:
        attrs: tuple | None = tuple((name, os.getxattr(path, name))
                                    for name in sorted(os.listxattr(path)))
    except OSError:
        attrs = None
    return (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, st.st_mtime_ns, attrs,
            _flags(path))


def _restore(path: str, was: tuple) -> None:
    mode, uid, gid, mtime, attrs, flags = was
    if flags is not None and _flags(path) != flags:
        import fcntl
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            fcntl.ioctl(fd, FS_IOC_SETFLAGS, flags.to_bytes(4, sys.byteorder) + bytes(4))
        finally:
            os.close(fd)
    if attrs is not None:
        for name in os.listxattr(path):
            if not member(name, dict(attrs)):
                os.removexattr(path, name)
        for name, value in attrs:
            os.setxattr(path, name, value)
    st = os.stat(path)
    if (st.st_uid, st.st_gid) != (uid, gid):
        os.chown(path, uid, gid)
    os.chmod(path, mode)
    os.utime(path, ns=(os.stat(path).st_atime_ns, mtime))


def _listing(folder: str | None) -> dict:
    """Every entry under ``folder`` (symbolic links not followed), by its path below it:
    type, size and :func:`_metadata`. Empty for no folder."""
    found: dict = {}
    if not folder:
        return found
    for top, dirs, files in os.walk(folder):
        dirs.sort()
        for name in sorted(dirs + files):
            path = os.path.join(top, name)
            try:
                st = os.lstat(path)
            except OSError:
                continue
            found[os.path.relpath(path, folder)] = (
                stat.S_IFMT(st.st_mode), st.st_size,
                None if stat.S_ISLNK(st.st_mode) else _metadata(path))
    return found


def _objects(proc: str = "/proc", mqueue: str = "/dev/mqueue") -> dict:
    """The System V objects, POSIX message queues and keys the user holds (keyrings
    whose name begins with "_", made for every login, aside), each with its state: the
    kernel table's row for a System V object, the queue's size line and modification time for a message
    queue, and the key's type and description for a key."""
    uid = str(os.getuid())
    found: dict = {}
    for kind in ("shm", "msg", "sem"):
        try:
            lines = Path(proc, "sysvipc", kind).read_text().splitlines()
        except OSError:
            continue
        head = lines[0].split() if lines else []
        for line in lines[1:]:
            row = dict(zip(head, line.split()))
            if lookup(row, "cuid") == uid and len(head) > 1:
                found[f"{kind} {lookup(row, head[1])}"] = " ".join(line.split())
    try:
        for name in sorted(os.listdir(mqueue)):
            path = os.path.join(mqueue, name)
            st = os.stat(path)
            if str(st.st_uid) == uid:
                # Reading the queue's file sets its change time, so only the size line
                # and the modification time (a message sent or taken) are compared.
                found[f"mqueue {name}"] = Path(path).read_text().strip() + f" {st.st_mtime_ns}"
    except OSError:
        pass
    try:
        lines = Path(proc, "keys").read_text().splitlines()
    except OSError:
        lines = []
    for line in lines:
        fields = line.split()
        if len(fields) > 8 and fields[5] == uid and not (
                fields[7] == "keyring" and fields[8].startswith("_")):
            found[f"key {fields[0]}"] = " ".join(fields[7:])
    return found


#: The columns of the kernel's System V tables that name a process: a segment's creator and
#: last user, a queue's last sender and receiver. A semaphore set's row names none.
PID_COLUMNS = {"shm": ("cpid", "lpid"), "msg": ("lspid", "lrpid"), "sem": ()}


def _object_pids(proc: str = "/proc") -> dict:
    """The processes each of the user's System V objects names, by the key
    :func:`_objects` gives it (only objects that name one)."""
    uid = str(os.getuid())
    found: dict = {}
    for kind, columns in PID_COLUMNS.items():
        try:
            lines = Path(proc, "sysvipc", kind).read_text().splitlines()
        except OSError:
            continue
        head = lines[0].split() if lines else []
        for line in lines[1:]:
            row = dict(zip(head, line.split()))
            if lookup(row, "cuid") != uid or len(head) < 2:
                continue
            pids = set()
            for column in columns:
                value = lookup(row, column)
                if isinstance(value, str) and value.isdigit() and value != "0":
                    pids.add(int(value))
            if pids:
                found[f"{kind} {lookup(row, head[1])}"] = frozenset(pids)
    return found


def _counted(key: str, pids, before_pids: dict, now_pids: dict, own: bool) -> bool:
    """Whether a change to the object ``key`` is the run's: only a System V object whose row
    names a process of the run, and only when the run shares the user's namespace. A
    message queue or a key names no process, and the filter refuses every call that
    would make, use or remove one."""
    kind = key.split(" ", 1)[0]
    if own or not member(kind, tuple(PID_COLUMNS)):
        return False
    named = set(lookup(before_pids, key) or ()) | set(lookup(now_pids, key) or ())
    return bool(named & set(pids))


def _compared(before: dict, after: dict) -> tuple[list, list, list]:
    """(new, changed, missing): the keys of ``after`` not in ``before``, those in both
    whose values differ, and those of ``before`` not in ``after``."""
    return (sorted(set(after) - set(before)),
            sorted(k for k in set(after) & set(before) if lookup(after, k) != lookup(before, k)),
            sorted(set(before) - set(after)))


class Guard:
    """The record a run is compared with: the handed files' metadata, the listing of the
    suite's folder and the user's objects."""

    def __init__(self, paths, folder=None):
        self.files = {p: _metadata(p) for p in sorted(set(paths))}
        self.folder = str(folder) if folder else None
        self.listing = _listing(self.folder)
        self.objects = _objects()
        self.lock = threading.Lock()

    @staticmethod
    def snapshot() -> tuple:
        """The user's objects and the processes each names, taken just before a run."""
        return _objects(), _object_pids()

    def check(self, paths, run: tuple | None = None) -> str:
        """Why the run fails ("" when it left everything as it found it). ``run`` is the
        run's processes and the :meth:`snapshot` taken before it: the user's objects are
        then compared for that run alone, and only those a process of the run names
        (conformance.md); without it, every object is compared with the last listing."""
        changed, unrestored = [], []
        for path in sorted(set(paths)):
            was = lookup(self.files, path)
            if was is None or _metadata(path) == was:
                continue
            changed.append(path)
            try:
                _restore(path, was)
            except OSError:
                pass
            if _metadata(path) != was:
                unrestored.append(path)
        problems = []
        if changed:
            names = ", ".join(os.path.basename(p) for p in changed)
            problems.append(f"changed the metadata of {show(names, 160)}: "
                            + ("not restored" if unrestored else "restored"))
        with self.lock:
            listing = _listing(self.folder)
            added, altered, missing = _compared(self.listing, listing)
            self.listing = listing
            now = _objects()
            if run is None:
                new, used, gone = _compared(self.objects, now)
            else:
                pids, (before, before_pids) = run
                now_pids = _object_pids()
                own = ipc_namespace() == "own"
                new, used, gone = (
                    [k for k in found if _counted(k, pids, before_pids, now_pids, own)]
                    for found in _compared(before, now))
            self.objects = now
        restored = {os.path.relpath(p, self.folder) for p in changed
                    if self.folder and not member(p, unrestored)}
        altered = [name for name in altered if not member(name, restored)]
        for what, names in (("added", added), ("changed", altered), ("removed", missing)):
            if names:
                problems.append(f"{what} {len(names)} entr{'y' if len(names) == 1 else 'ies'}"
                                f" in the suite's folder: {show(', '.join(names), 160)}")
        if new:
            problems.append(f"left {len(new)} object(s) behind: {show(', '.join(new), 160)}")
        if used:
            problems.append(f"changed {len(used)} object(s) it did not make: "
                            + show(", ".join(used), 160))
        if gone:
            problems.append(f"removed {len(gone)} object(s) it did not make: "
                            + show(", ".join(gone), 160))
        return "; ".join(problems)


def program_of(template: list[str]) -> list[str]:
    """The implementation's program, where it is a file."""
    import shutil
    if not template:
        return []
    found = shutil.which(template[0])
    return [os.path.realpath(found)] if found else []


def handed(vector: dict, folder: Path) -> list[str]:
    """Every file a vector hands the implementation."""
    paths = [str(folder / vector["receipt"])]
    for flag, value in vector["args"].items():
        for item in value if isinstance(value, list) else [value]:
            if value is True:
                continue
            if member(flag, PATH_FLAGS):
                paths.append(str(folder / item))
            elif flag == "--check-output":
                paths.append(str(folder / item.partition("=")[2]))
    return paths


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
    #: The processes of the run the watcher saw, the implementation's own first.
    pids: tuple = ()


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
    refusal = containment()
    if refusal:
        return Outcome(None, b"", b"", refusal)
    import shutil
    import tempfile
    folder = tempfile.mkdtemp(prefix="ztip-run-")
    try:
        return _run_contained(command, folder, cwd=cwd, timeout=timeout, late=late,
                              max_stdout=max_stdout, max_stderr=max_stderr)
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def _run_contained(command: list[str], folder: str, *, cwd: Path, timeout: float, late: str,
                   max_stdout: int, max_stderr: int) -> Outcome:
    """:func:`run_bounded`'s run, contained, with ``folder`` its own and in ``TMPDIR``."""
    env = dict(os.environ, TMPDIR=folder)
    status_r, status_w = os.pipe()
    reaper = _become_subreaper()
    try:
        with _REAPER_LOCK:
            before = _own_children() if reaper else set()
            proc = subprocess.Popen([sys.executable, "-I", "-S", str(WATCHER), str(status_w),
                                     *contained(folder, command)], cwd=cwd,
                                    stdin=subprocess.DEVNULL,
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
    pids = tuple(p for p in status.get("pids", ()) if isinstance(p, int)
                 and not isinstance(p, bool))
    return Outcome(None if problem else code, bytes(got[proc.stdout]),
                   bytes(got[proc.stderr]), problem, pids)


def vector_args(vector: dict, folder: Path) -> list[str]:
    """The receipt and the flags of one vector, every path absolute, then ``--json``; a
    vector with its own command line (``argv``) is ``--json`` then that line as it is."""
    if "argv" in vector:
        return ["--json"] + list(vector["argv"])
    return text_args(vector, folder) + ["--json"]


def text_args(vector: dict, folder: Path) -> list[str]:
    """The receipt and the flags of one vector, every path absolute. A vector with its own
    command line (``argv``) gives it as it is: its paths are relative to the vectors folder,
    the implementation's working folder."""
    if "argv" in vector:
        return list(vector["argv"])
    args = [str(folder / vector["receipt"])]
    for flag, value in vector["args"].items():
        if value is True:
            args.append(flag)
            continue
        for item in value if isinstance(value, list) else [value]:
            if member(flag, PATH_FLAGS) and item:   # an empty value is passed as it is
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
            argv = vector.get("argv", [])
            if not isinstance(argv, list) or not all(isinstance(x, str) for x in argv):
                raise ValueError(f"vector {vector['id']}: argv is not a list of arguments")
            if "plainText" in vector and (not member(vector["plainText"], PLAIN_TEXTS)
                                          or expect["exitCode"] != EXIT_BAD_INPUT):
                raise ValueError(f"vector {vector['id']}: plainText is not help or version "
                                 "of a bad-input exit")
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


#: Which text a plainText vector asks for (docs/v2/conformance.md).
PLAIN_TEXTS = ("help", "version")


def plain_text_problem(out: bytes, which: str) -> str:
    """Why ``out`` is not the text ``which`` names, "" when it is: help's first line
    begins ``usage:``; the version is one line that does not."""
    lines = out.removesuffix(b"\n").split(b"\n") if out else []
    first = next(iter(lines), b"")
    if which == "help":
        return "" if first.startswith(b"usage:") else \
            "the help text's first line does not begin usage:"
    if len(lines) != 1 or first.startswith(b"usage:"):
        return "the version text is not one line that does not begin usage:"
    return ""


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
            deadline: Deadline | None = None, guard: Guard | None = None) -> Result:
    expected = _expected(vector)
    route = vector.get("route", "")
    paths = handed(vector, folder) + program_of(template)
    if guard is None:
        guard = Guard(paths, folder)
    command = command_for(template, vector_args(vector, folder))
    before = guard.snapshot()
    done = run_bounded(command, cwd=folder, timeout=timeout, deadline=deadline)
    left = guard.check(paths, (done.pids, before))
    if left:
        return Result(vector["id"], route, expected, None, left)
    if done.problem:
        return Result(vector["id"], route, expected, None, done.problem)
    if "plainText" in vector:
        # help or version: their text and exit 6, never a JSON object, never a verdict
        got = (None, (), done.returncode)
        if done.returncode != expected[2]:
            return Result(vector["id"], route, expected, got, "differs: exit code")
        if not done.stdout.strip() or not parse_report(done.stdout)[2]:
            return Result(vector["id"], route, expected, got,
                          "the help or version text is empty or a JSON object")
        why = plain_text_problem(done.stdout, vector["plainText"])
        if why:
            return Result(vector["id"], route, expected, got, why)
        return Result(vector["id"], route, expected, expected, "")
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
        before = guard.snapshot()
        text = run_bounded(command_for(template, text_args(vector, folder)), cwd=folder,
                           timeout=timeout, deadline=deadline)
        left = guard.check(paths, (text.pids, before))
        if left:
            return Result(vector["id"], route, expected, got, "text report: " + left)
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
    guard = Guard([p for v in vectors for p in handed(v, folder)] + program_of(template),
                  folder)
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        return list(pool.map(lambda v: run_one(v, folder, template, timeout, deadline, guard),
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
        "contained": not containment(),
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
    p.add_argument("--route", action="append", choices=ROUTES, metavar="ROUTE",
                   help="run only the normative vectors of this route (repeatable): "
                        "gate-key, plane-witnessed, public-good, github")
    p.add_argument("--only", action="append", metavar="CASE",
                   help="run only this vector or case (repeatable)")
    p.add_argument("--jobs", type=int, default=1, metavar="N",
                   help=f"cases run at once, 1 to {MAX_JOBS} (default 1)")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, metavar="SECONDS",
                   help=f"the longest one run may take (default {DEFAULT_TIMEOUT:g})")
    p.add_argument("--total-timeout", type=float, default=DEFAULT_TOTAL, metavar="SECONDS",
                   help=f"the longest the whole run may take (default {DEFAULT_TOTAL:g})")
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
        if args.mode == "verifier":
            # The summary names every route whose normative vectors ran: github's are run
            # too (those refused before any signature, and the default route list's).
            routes = args.route or list(ROUTES)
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
