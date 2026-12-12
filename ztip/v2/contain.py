"""Run one command contained, for the conformance runner (conformance.md).

    python -I -S contain.py WRITABLE_DIR -- COMMAND [ARGUMENT ...]

Before the command's first instruction this sets "no new privileges", installs a Landlock
rule set under which nothing may be written, made, removed or renamed outside
``WRITABLE_DIR`` and ``/dev/null`` (and, where the kernel has them, no TCP connection made or
port bound, no abstract UNIX socket reached and no signal sent outside the run), and a
seccomp filter under which no socket can be made, no ``ptrace``, ``process_vm_writev``,
``pidfd_getfd``, ``io_uring_setup`` or ``bpf`` call succeeds, no file's mode, owner, times or
extended attributes can be changed (Landlock does not cover them) and no System V object,
POSIX message queue or kernel key can be made; a call of another architecture's numbering
ends the process. Then it runs the command in its place. Where any
of this cannot be installed it runs nothing, writes why on standard error and exits 125.
Standard library only, Linux only; it imports nothing of this package.
"""

import ctypes
import os
import platform
import struct
import sys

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

# seccomp (include/uapi/linux/seccomp.h, filter.h, audit.h).
_PR_SET_NO_NEW_PRIVS = 38
_SECCOMP_SET_MODE_FILTER = 1
_RET_KILL_PROCESS, _RET_ERRNO, _RET_ALLOW = 0x80000000, 0x00050000, 0x7FFF0000
_EPERM = 1
_LD_W_ABS, _JEQ_K, _JGE_K, _RET_K = 0x20, 0x15, 0x35, 0x06

#: Per architecture: the audit architecture, the seccomp call, the calls refused, and the
#: lowest number of a second numbering on the same architecture (x32 on x86_64), which ends
#: the process. The calls refused, in this order: socket, socketpair, ptrace,
#: process_vm_writev, bpf, io_uring_setup, pidfd_getfd; then the metadata calls chmod,
#: fchmod, fchmodat, fchmodat2, chown, fchown, lchown, fchownat, utime, utimes, utimensat,
#: futimesat, setxattr, lsetxattr, fsetxattr, removexattr, lremovexattr, fremovexattr,
#: setxattrat, removexattrat (aarch64 has no chmod, chown, lchown, utime, utimes or
#: futimesat); then the object calls shmget, msgget, semget, mq_open, add_key, request_key,
#: keyctl.
ARCHITECTURES = {
    "x86_64": (0xC000003E, 317, (41, 53, 101, 311, 321, 425, 438,
                                 90, 91, 268, 452, 92, 93, 94, 260, 132, 235, 280, 261,
                                 188, 189, 190, 197, 198, 199, 463, 466,
                                 29, 68, 64, 240, 248, 249, 250), 0x40000000),
    "aarch64": (0xC00000B7, 277, (198, 199, 117, 271, 280, 425, 438,
                                  52, 53, 452, 55, 54, 88,
                                  5, 6, 7, 14, 15, 16, 463, 466,
                                  194, 186, 190, 180, 217, 218, 219), None),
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
    net = (_NET_BIND_TCP | _NET_CONNECT_TCP) if abi >= 4 else 0
    scoped = (_SCOPE_ABSTRACT_UNIX_SOCKET | _SCOPE_SIGNAL) if abi >= 6 else 0
    attr = struct.pack("=QQQ", fs, net, scoped)[:8 if abi < 4 else 16 if abi < 6 else 24]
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
    audit, _, refused, second = ARCHITECTURES[arch]
    # Labels: "kill" and "refuse" are the last two instructions.
    body = [(_LD_W_ABS, 0, 0, 4), (_JEQ_K, "next", "kill", audit), (_LD_W_ABS, 0, 0, 0)]
    if second is not None:
        body.append((_JGE_K, "kill", "next", second))
    for number in refused:
        body.append((_JEQ_K, "refuse", "next", number))
    body.append((_RET_K, 0, 0, _RET_ALLOW))
    kill, refuse = len(body), len(body) + 1
    out = []
    for at, (code, jt, jf, k) in enumerate(body):
        jumps = [0 if j == "next" else {"kill": kill, "refuse": refuse}[j] - at - 1
                 if isinstance(j, str) else j for j in (jt, jf)]
        out.append((code, jumps[0], jumps[1], k))
    out.append((_RET_K, 0, 0, _RET_KILL_PROCESS))
    out.append((_RET_K, 0, 0, _RET_ERRNO | _EPERM))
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


def install(folder):
    """Contain this process: no new privileges, Landlock, then seccomp."""
    if not sys.platform.startswith("linux"):
        raise CannotContain(f"containment needs Linux, and this is {sys.platform}")
    arch = platform.machine()
    if arch not in ARCHITECTURES:
        raise CannotContain(f"no seccomp filter is written for the architecture {arch}")
    if not os.path.isdir(folder):
        raise CannotContain("the run's folder is not a folder")
    libc = _libc()
    landlock(libc, folder)
    seccomp(libc, arch)


def main(argv):
    if len(argv) < 4 or argv[2] != "--":
        sys.stderr.write("usage: contain.py WRITABLE_DIR -- COMMAND [ARGUMENT ...]\n")
        return 2
    try:
        install(argv[1])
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
