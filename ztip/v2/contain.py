"""Run one command contained, for the conformance runner (conformance.md).

    python -I -S contain.py WRITABLE_DIR -- COMMAND [ARGUMENT ...]

Before the command's first instruction this sets "no new privileges", installs a Landlock
rule set under which nothing may be written, made, removed or renamed outside
``WRITABLE_DIR`` and ``/dev/null`` (and, where the kernel has them, no TCP connection made or
port bound, no abstract UNIX socket reached and no signal sent outside the run), and a
seccomp filter that allows only the calls a program needs to read its files, use its own
memory, threads, signals, clocks and limits, write inside the run and start programs:
``ALLOWED`` below, by name. Every other call fails with "operation not permitted", so no
socket is made, no file's mode, owner, times, extended attributes or inode flags change,
no System V object, POSIX message queue or kernel key is made, used or removed, and no
other process's priority, limits, CPUs, scheduling, I/O class or memory is touched, and no
file is locked or leased (``flock`` is not allowed). Four calls are allowed only in part:
``ioctl`` for the terminal and descriptor requests of ``IOCTL_REQUESTS`` (never the ones
that set inode flags), ``fcntl`` for the descriptor requests of ``FCNTL_REQUESTS`` (never a
lock, a lease or a signal), ``prlimit64`` on the process itself (process id 0), and
``clone`` without a namespace flag; ``clone3``, whose flags the filter cannot read, answers
"not implemented", so the C library falls back to ``clone``. Before all of this, where the
kernel lets an unprivileged program do it, the process enters a user namespace and an
inter-process communication namespace of its own, so it cannot see or reach any System V
object or POSIX message queue of the user's (``CONTAIN_IPC`` in the environment says
``own`` or ``shared`` to the command).
A call of another architecture's numbering ends the process. Then it runs the command in
its place. Where any of this cannot be installed it runs nothing, writes why on standard
error and exits 125. Standard library only, Linux only; it imports nothing of this package.
"""

import ctypes
import os
import platform
import struct
import json
import sys
from pathlib import Path

#: The table's identifiers, read from the file beside this one: this module runs as a file
#: and imports nothing of the package.
_ID = {entry["name"]: entry["value"] for entry in json.loads(
    Path(__file__).with_name("constants.json").read_text("utf-8"))["identifiers"]}

#: Exit status when the command is not run because it cannot be contained.
CANNOT_CONTAIN = 125

# Landlock (include/uapi/linux/landlock.h).
_CREATE_RULESET, _ADD_RULE, _RESTRICT_SELF = 444, 445, 446
_CREATE_RULESET_VERSION = 1
_RULE_PATH_BENEATH = 1
_FS_WRITE_FILE = 1 << 1
_FS_REMOVE_DIR, _FS_REMOVE_FILE = 1 << 4, 1 << 5
_FS_MAKE = (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12)
_FS_REFER, _FS_TRUNCATE = 1 << 13, 1 << 14
_NET_BIND_TCP, _NET_CONNECT_TCP = 1, 2
_SCOPE_ABSTRACT_UNIX_SOCKET, _SCOPE_SIGNAL = 1, 2
#: The first Landlock ABIs with network rules and with scopes (conformance.md, bounds).
_NETWORK_ABI = int(_ID["LANDLOCK_NETWORK_ABI"])
_SCOPE_ABI = int(_ID["LANDLOCK_SCOPE_ABI"])

# seccomp (include/uapi/linux/seccomp.h, filter.h, audit.h, sched.h).
_PR_SET_NO_NEW_PRIVS = 38
_SECCOMP_SET_MODE_FILTER = 1
_RET_KILL_PROCESS, _RET_ERRNO, _RET_ALLOW = 0x80000000, 0x00050000, 0x7FFF0000
_EPERM, _ENOSYS = 1, 38
_LD_W_ABS, _JEQ_K, _JGE_K, _JSET_K, _RET_K = 0x20, 0x15, 0x35, 0x45, 0x06
#: Where seccomp_data holds the call's number, its architecture, and the low and high
#: 32 bits of its first and second arguments (both architectures are little-endian).
_NR, _ARCH, _ARG0_LOW, _ARG0_HIGH, _ARG1_LOW = 0, 4, 16, 20, 24
#: clone's namespace flags: CLONE_NEWNS, NEWCGROUP, NEWUTS, NEWIPC, NEWUSER, NEWPID, NEWNET.
CLONE_NAMESPACES = 0x00020000 | 0x02000000 | 0x04000000 | 0x08000000 | 0x10000000 | \
    0x20000000 | 0x40000000
#: The ioctl requests allowed: TCGETS, TIOCGPGRP, FIONREAD, FIONBIO, TIOCGWINSZ, FIONCLEX,
#: FIOCLEX (the same numbers on both architectures).
IOCTL_REQUESTS = (0x5401, 0x540F, 0x541B, 0x5421, 0x5413, 0x5450, 0x5451)
#: The fcntl requests allowed: F_DUPFD, F_GETFD, F_SETFD, F_GETFL, F_SETFL, F_DUPFD_CLOEXEC
#: (the same numbers on both architectures). Every lock, lease, owner and signal request
#: (F_SETLK, F_SETLKW, F_OFD_SETLK, F_SETLEASE, F_SETOWN, F_SETSIG, ...) is refused.
FCNTL_REQUESTS = (0, 1, 2, 3, 4, 1030)
#: unshare's flags for the run's own user and inter-process communication namespaces.
CLONE_NEWUSER, CLONE_NEWIPC = 0x10000000, 0x08000000

#: Per architecture: the audit architecture, the seccomp call, the lowest number of a
#: second numbering on the same architecture (x32 on x86_64), which ends the process, and
#: the numbers of the calls allowed only in part: ioctl, prlimit64, clone, clone3, fcntl.
ARCHITECTURES = {
    "x86_64": (0xC000003E, 317, 0x40000000, (16, 302, 56, 435, 72)),
    "aarch64": (0xC00000B7, 277, None, (29, 261, 220, 435, 25)),
}

#: The calls allowed whatever their arguments, by name, with each architecture's number
#: (from the kernel's unistd tables). Anything not here, and not one of the four above,
#: fails with EPERM.
ALLOWED = {
    "x86_64": {
        "read": 0, "write": 1, "open": 2, "close": 3, "stat": 4, "fstat": 5, "lstat": 6,
        "poll": 7, "lseek": 8, "mmap": 9, "mprotect": 10, "munmap": 11, "brk": 12,
        "rt_sigaction": 13, "rt_sigprocmask": 14, "rt_sigreturn": 15, "pread64": 17,
        "pwrite64": 18, "readv": 19, "writev": 20, "access": 21, "pipe": 22, "select": 23,
        "sched_yield": 24, "mremap": 25, "msync": 26, "mincore": 27, "madvise": 28, "dup": 32,
        "dup2": 33, "pause": 34, "nanosleep": 35, "getitimer": 36, "alarm": 37,
        "setitimer": 38, "getpid": 39, "sendfile": 40, "fork": 57, "vfork": 58, "execve": 59,
        "exit": 60, "wait4": 61, "kill": 62, "uname": 63,
        "fsync": 74, "fdatasync": 75, "truncate": 76, "ftruncate": 77, "getdents": 78,
        "getcwd": 79, "chdir": 80, "fchdir": 81, "rename": 82, "mkdir": 83, "rmdir": 84,
        "creat": 85, "link": 86, "unlink": 87, "symlink": 88, "readlink": 89, "umask": 95,
        "gettimeofday": 96, "getrlimit": 97, "getrusage": 98, "sysinfo": 99, "times": 100,
        "getuid": 102, "getgid": 104, "geteuid": 107, "getegid": 108, "setpgid": 109,
        "getppid": 110, "getpgrp": 111, "setsid": 112, "getgroups": 115, "getresuid": 118,
        "getresgid": 120, "getpgid": 121, "getsid": 124, "capget": 125, "rt_sigpending": 127,
        "rt_sigtimedwait": 128, "rt_sigsuspend": 130, "sigaltstack": 131, "statfs": 137,
        "fstatfs": 138, "getpriority": 140, "sched_getparam": 143, "sched_getscheduler": 145,
        "sched_get_priority_max": 146, "sched_get_priority_min": 147,
        "sched_rr_get_interval": 148, "prctl": 157, "arch_prctl": 158, "setrlimit": 160,
        "gettid": 186, "readahead": 187, "getxattr": 191, "lgetxattr": 192, "fgetxattr": 193,
        "listxattr": 194, "llistxattr": 195, "flistxattr": 196, "tkill": 200, "time": 201,
        "futex": 202, "sched_getaffinity": 204, "epoll_create": 213, "getdents64": 217,
        "set_tid_address": 218, "restart_syscall": 219, "fadvise64": 221, "timer_create": 222,
        "timer_settime": 223, "timer_gettime": 224, "timer_getoverrun": 225,
        "timer_delete": 226, "clock_gettime": 228, "clock_getres": 229,
        "clock_nanosleep": 230, "exit_group": 231, "epoll_wait": 232, "epoll_ctl": 233,
        "tgkill": 234, "waitid": 247, "openat": 257, "mkdirat": 258, "newfstatat": 262,
        "unlinkat": 263, "renameat": 264, "linkat": 265, "symlinkat": 266, "readlinkat": 267,
        "faccessat": 269, "pselect6": 270, "ppoll": 271, "set_robust_list": 273,
        "get_robust_list": 274, "splice": 275, "epoll_pwait": 281, "timerfd_create": 283,
        "eventfd": 284, "fallocate": 285, "timerfd_settime": 286, "timerfd_gettime": 287,
        "eventfd2": 290, "epoll_create1": 291, "dup3": 292, "pipe2": 293, "preadv": 295,
        "pwritev": 296, "getcpu": 309, "renameat2": 316, "getrandom": 318, "execveat": 322,
        "membarrier": 324, "copy_file_range": 326, "preadv2": 327, "pwritev2": 328,
        "statx": 332, "rseq": 334, "pidfd_open": 434, "close_range": 436, "openat2": 437,
        "faccessat2": 439, "epoll_pwait2": 441, "futex_waitv": 449,
    },
    # aarch64 has no open, creat, stat, lstat, access, readlink, getdents, mkdir, rmdir,
    # unlink, rename, link, symlink, dup2, pipe, poll, select, epoll_create, epoll_wait,
    # eventfd, arch_prctl, fork, vfork, pause, alarm, time or getpgrp.
    "aarch64": {
        "getxattr": 8, "lgetxattr": 9, "fgetxattr": 10, "listxattr": 11, "llistxattr": 12,
        "flistxattr": 13, "getcwd": 17, "eventfd2": 19, "epoll_create1": 20, "epoll_ctl": 21,
        "epoll_pwait": 22, "dup": 23, "dup3": 24, "mkdirat": 34,
        "unlinkat": 35, "symlinkat": 36, "linkat": 37, "renameat": 38, "statfs": 43,
        "fstatfs": 44, "truncate": 45, "ftruncate": 46, "fallocate": 47, "faccessat": 48,
        "chdir": 49, "fchdir": 50, "openat": 56, "close": 57, "pipe2": 59, "getdents64": 61,
        "lseek": 62, "read": 63, "write": 64, "readv": 65, "writev": 66, "pread64": 67,
        "pwrite64": 68, "preadv": 69, "pwritev": 70, "sendfile": 71, "pselect6": 72,
        "ppoll": 73, "splice": 76, "readlinkat": 78, "newfstatat": 79, "fstat": 80,
        "fsync": 82, "fdatasync": 83, "timerfd_create": 85, "timerfd_settime": 86,
        "timerfd_gettime": 87, "capget": 90, "exit": 93, "exit_group": 94, "waitid": 95,
        "set_tid_address": 96, "futex": 98, "set_robust_list": 99, "get_robust_list": 100,
        "nanosleep": 101, "getitimer": 102, "setitimer": 103, "timer_create": 107,
        "timer_gettime": 108, "timer_getoverrun": 109, "timer_settime": 110,
        "timer_delete": 111, "clock_gettime": 113, "clock_getres": 114,
        "clock_nanosleep": 115, "sched_getscheduler": 120, "sched_getparam": 121,
        "sched_getaffinity": 123, "sched_yield": 124, "sched_get_priority_max": 125,
        "sched_get_priority_min": 126, "sched_rr_get_interval": 127, "restart_syscall": 128,
        "kill": 129, "tkill": 130, "tgkill": 131, "sigaltstack": 132, "rt_sigsuspend": 133,
        "rt_sigaction": 134, "rt_sigprocmask": 135, "rt_sigpending": 136,
        "rt_sigtimedwait": 137, "rt_sigreturn": 139, "getpriority": 141, "getresuid": 148,
        "getresgid": 150, "times": 153, "setpgid": 154, "getpgid": 155, "getsid": 156,
        "setsid": 157, "getgroups": 158, "uname": 160, "getrlimit": 163, "setrlimit": 164,
        "getrusage": 165, "umask": 166, "prctl": 167, "getcpu": 168, "gettimeofday": 169,
        "getpid": 172, "getppid": 173, "getuid": 174, "geteuid": 175, "getgid": 176,
        "getegid": 177, "gettid": 178, "sysinfo": 179, "readahead": 213, "brk": 214,
        "munmap": 215, "mremap": 216, "execve": 221, "mmap": 222, "fadvise64": 223,
        "mprotect": 226, "msync": 227, "mincore": 232, "madvise": 233, "wait4": 260,
        "renameat2": 276, "getrandom": 278, "execveat": 281, "membarrier": 283,
        "copy_file_range": 285, "preadv2": 286, "pwritev2": 287, "statx": 291, "rseq": 293,
        "pidfd_open": 434, "close_range": 436, "openat2": 437, "faccessat2": 439,
        "epoll_pwait2": 441, "futex_waitv": 449,
    },
}


class CannotContain(Exception):
    """The containment cannot be installed here."""


def _libc():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    return libc


def _call(libc, number, *args, what):
    result = libc.syscall(ctypes.c_long(number), *args)
    if result < 0:
        raise CannotContain(f"{what}: {os.strerror(ctypes.get_errno())}")
    return result


def landlock(libc, folder):
    """Install the Landlock rule set; returns the ABI the kernel gave."""
    abi = libc.syscall(ctypes.c_long(_CREATE_RULESET), None, ctypes.c_size_t(0),
                       ctypes.c_uint32(_CREATE_RULESET_VERSION))
    if abi < 1:
        raise CannotContain("this kernel gives no Landlock (" +
                            os.strerror(ctypes.get_errno()) + ")")
    fs = _FS_WRITE_FILE | _FS_REMOVE_DIR | _FS_REMOVE_FILE | _FS_MAKE
    if abi >= 2:
        fs |= _FS_REFER
    if abi >= 3:
        fs |= _FS_TRUNCATE
    net = (_NET_BIND_TCP | _NET_CONNECT_TCP) if abi >= _NETWORK_ABI else 0
    scoped = (_SCOPE_ABSTRACT_UNIX_SOCKET | _SCOPE_SIGNAL) if abi >= _SCOPE_ABI else 0
    attr = struct.pack("=QQQ", fs, net, scoped)[:8 if abi < _NETWORK_ABI
                                                else 16 if abi < _SCOPE_ABI else 24]
    buffer = ctypes.create_string_buffer(attr, len(attr))
    ruleset = _call(libc, _CREATE_RULESET, buffer, ctypes.c_size_t(len(attr)),
                    ctypes.c_uint32(0), what="the Landlock rule set cannot be made")
    file_rights = _FS_WRITE_FILE | (_FS_TRUNCATE if abi >= 3 else 0)
    for path, rights in ((folder, fs), ("/dev/null", file_rights)):
        fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        try:
            rule = ctypes.create_string_buffer(struct.pack("=Qi", rights, fd), 12)
            _call(libc, _ADD_RULE, ctypes.c_int(ruleset), ctypes.c_int(_RULE_PATH_BENEATH),
                  rule, ctypes.c_uint32(0), what=f"the Landlock rule for {path} cannot be added")
        finally:
            os.close(fd)
    if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise CannotContain("no new privileges cannot be set")
    _call(libc, _RESTRICT_SELF, ctypes.c_int(ruleset), ctypes.c_uint32(0),
          what="the Landlock rule set cannot be enforced")
    os.close(ruleset)
    return abi


def filter_program(arch):
    """The seccomp filter, as (code, jump if true, jump if false, k) instructions."""
    audit, _, second, (ioctl, prlimit, clone, clone3, fcntl) = ARCHITECTURES[arch]
    allowed = sorted(set(ALLOWED[arch].values()))
    body = [(_LD_W_ABS, 0, 0, _ARCH), (_JEQ_K, "next", "kill", audit), (_LD_W_ABS, 0, 0, _NR)]
    if second is not None:
        body.append((_JGE_K, "kill", "next", second))
    body += [(_JEQ_K, "nosys", "next", clone3), (_JEQ_K, "ioctl", "next", ioctl),
             (_JEQ_K, "prlimit", "next", prlimit), (_JEQ_K, "clone", "next", clone),
             (_JEQ_K, "fcntl", "next", fcntl)]
    body += [(_JEQ_K, "allow", "next", number) for number in allowed]
    body.append(("refuse",))
    body.append(("ioctl:", (_LD_W_ABS, 0, 0, _ARG1_LOW)))
    body += [(_JEQ_K, "allow", "next", request) for request in IOCTL_REQUESTS]
    body.append(("refuse",))
    body.append(("fcntl:", (_LD_W_ABS, 0, 0, _ARG1_LOW)))
    body += [(_JEQ_K, "allow", "next", request) for request in FCNTL_REQUESTS]
    body.append(("refuse",))
    body.append(("prlimit:", (_LD_W_ABS, 0, 0, _ARG0_LOW)))
    body += [(_JEQ_K, "next", "refuse", 0), (_LD_W_ABS, 0, 0, _ARG0_HIGH),
             (_JEQ_K, "allow", "refuse", 0)]
    body.append(("clone:", (_LD_W_ABS, 0, 0, _ARG0_LOW)))
    body.append((_JSET_K, "refuse", "allow", CLONE_NAMESPACES))
    # The returns: allow, refuse (EPERM), not implemented (ENOSYS), kill.
    labels, flat = {}, []
    for item in body:
        if len(item) == 2:
            labels[item[0].rstrip(":")] = len(flat)
            item = item[1]
        if len(item) == 1:      # a jump to "refuse", written as an always-true test
            item = (_JEQ_K, "refuse", "refuse", 0)
        flat.append(item)
    for name in ("allow", "refuse", "nosys", "kill"):
        labels[name] = len(flat) + ("allow", "refuse", "nosys", "kill").index(name)
    out = []
    for at, (code, jt, jf, k) in enumerate(flat):
        jumps = []
        for j in (jt, jf):
            offset = 0 if j == "next" else labels[j] - at - 1 if isinstance(j, str) else j
            if not 0 <= offset <= 255:
                raise CannotContain(f"the seccomp filter for {arch} has a jump of {offset}")
            jumps.append(offset)
        out.append((code, jumps[0], jumps[1], k))
    out += [(_RET_K, 0, 0, _RET_ALLOW), (_RET_K, 0, 0, _RET_ERRNO | _EPERM),
            (_RET_K, 0, 0, _RET_ERRNO | _ENOSYS), (_RET_K, 0, 0, _RET_KILL_PROCESS)]
    return out


def seccomp(libc, arch):
    program = filter_program(arch)
    raw = b"".join(struct.pack("=HBBI", *instruction) for instruction in program)
    filters = ctypes.create_string_buffer(raw, len(raw))

    class Program(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    prog = Program(len(program), ctypes.cast(filters, ctypes.c_void_p))
    _call(libc, ARCHITECTURES[arch][1], ctypes.c_uint(_SECCOMP_SET_MODE_FILTER),
          ctypes.c_uint(0), ctypes.byref(prog), what="the seccomp filter cannot be installed")


def own_ipc(libc) -> bool:
    """Enter a user namespace and an inter-process communication namespace of this run's
    own, where the kernel lets an unprivileged program make them; True when it did. The
    process's own user and group are mapped to themselves where the kernel allows it, and
    otherwise read as the overflow ids inside; what it may read and write is unchanged."""
    uid, gid = os.getuid(), os.getgid()
    if libc.unshare(ctypes.c_int(CLONE_NEWUSER | CLONE_NEWIPC)) != 0:
        return False
    for path, text in (("/proc/self/setgroups", "deny"), ("/proc/self/uid_map", f"{uid} {uid} 1"),
                       ("/proc/self/gid_map", f"{gid} {gid} 1")):
        try:
            with open(path, "w") as f:
                f.write(text)
        except OSError:
            break
    return True


def install(folder):
    """Contain this process: its own inter-process namespace where it can, no new
    privileges, Landlock, then seccomp. Returns "own" or "shared" (the namespace)."""
    if not sys.platform.startswith("linux"):
        raise CannotContain(f"containment needs Linux, and this is {sys.platform}")
    arch = platform.machine()
    if arch not in ARCHITECTURES:
        raise CannotContain(f"no seccomp filter is written for the architecture {arch}")
    if not os.path.isdir(folder):
        raise CannotContain("the run's folder is not a folder")
    libc = _libc()
    ipc = "own" if own_ipc(libc) else "shared"
    landlock(libc, folder)
    seccomp(libc, arch)
    return ipc


def main(argv):
    if len(argv) < 4 or argv[2] != "--":
        sys.stderr.write("usage: contain.py WRITABLE_DIR -- COMMAND [ARGUMENT ...]\n")
        return 2
    try:
        os.environ["CONTAIN_IPC"] = install(argv[1])
    except (CannotContain, OSError, AttributeError) as exc:
        sys.stderr.write(f"contain: cannot contain the command here: {exc}\n")
        return CANNOT_CONTAIN
    sys.stdout.flush()
    try:
        os.execvp(argv[3], argv[3:])
    except OSError as exc:
        sys.stderr.write(f"contain: the command cannot be started: {exc.strerror or exc}\n")
        return 127


if __name__ == "__main__":
    sys.exit(main(sys.argv))
