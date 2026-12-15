"""The runner's containment (docs/v2/conformance.md, runner bounds).

A process an implementation has the user's service manager, a scheduler or a remote shell
start is not its descendant, so the runner's watcher can neither see nor kill it. Every run
is therefore contained: it starts through ``ztip/v2/contain.py`` (no new privileges, a
Landlock rule set, a seccomp filter), and where that containment cannot be installed or does
not hold, the runner starts no vector. There is no flag that runs uncontained. Every run
here is bounded by the runner's own timeouts; the stand-ins are short scripts."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from ztip.v2 import conformance

VERDICT, CODES, EXIT = "ACCEPTED", [], 0
ANSWER = ("import json, sys\n"
          f"print(json.dumps({{'verdict': {VERDICT!r}, 'codes': {CODES!r}}}))\n")
WRONG = "import json\nprint(json.dumps({'verdict': 'REFUSED', 'codes': ['ESCAPED']}))\n"


@pytest.fixture
def fresh(monkeypatch):
    """A runner that decides its containment again, as a new process would."""
    monkeypatch.setattr(conformance, "_CONTAINMENT", {})
    return monkeypatch


@pytest.fixture
def held(fresh):
    if conformance.containment():
        pytest.skip("this machine cannot contain an implementation (the runner refuses; "
                    "shown by the tests below)")
    return fresh


def _folder(tmp_path: Path, body: str) -> tuple[Path, str]:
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


def _run(capsys, folder: Path, template: str, *flags: str):
    capsys.readouterr()
    code = conformance.main(["--implementation", template, "--vectors", str(folder),
                             "--json", "--timeout", "30", *flags])
    return code, json.loads(capsys.readouterr().out)


def _helper(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "helper.py"
    path.write_text(body)
    return path


def test_there_is_no_flag_that_runs_uncontained():
    assert "uncontained" not in conformance.build_parser().format_help()
    assert not hasattr(conformance, "UNCONTAINED")


def test_where_the_containment_cannot_be_installed_nothing_starts(fresh, tmp_path, capsys):
    fresh.setattr(conformance, "CONTAIN", _helper(
        tmp_path, "import sys\nsys.stderr.write('contain: cannot contain the command here: "
                  "this kernel gives no Landlock\\n')\nsys.exit(125)\n"))
    marker = tmp_path / "started"
    folder, template = _folder(tmp_path, f"open({str(marker)!r}, 'w').close()\n" + ANSWER)
    code, out = _run(capsys, folder, template)
    assert code != 0 and not marker.exists() and out["contained"] is False
    problem = out["results"][0]["problem"]
    assert problem.startswith("not run: the runner cannot contain the implementation here: ")
    assert "no Landlock" in problem


def test_where_the_containment_does_not_hold_nothing_starts(fresh, tmp_path, capsys):
    """A helper that installs nothing: the runner's own check finds a socket can be made."""
    fresh.setattr(conformance, "CONTAIN", _helper(
        tmp_path, "import os, sys\nos.execvp(sys.argv[3], sys.argv[3:])\n"))
    marker = tmp_path / "started"
    folder, template = _folder(tmp_path, f"open({str(marker)!r}, 'w').close()\n" + ANSWER)
    code, out = _run(capsys, folder, template)
    assert code != 0 and not marker.exists()
    assert out["results"][0]["problem"] == ("not run: the runner cannot contain the "
                                            "implementation here: a socket could be made")


def test_a_contained_run_makes_no_socket_of_any_family(held, tmp_path, capsys):
    folder, template = _folder(tmp_path, (
        "import socket\n"
        "for family in (socket.AF_UNIX, socket.AF_INET, socket.AF_INET6, socket.AF_NETLINK):\n"
        "    try:\n"
        "        socket.socket(family, socket.SOCK_DGRAM).close()\n"
        f"        exec({WRONG!r}); raise SystemExit(0)\n"
        "    except PermissionError:\n"
        "        pass\n") + ANSWER)
    code, out = _run(capsys, folder, template)
    assert code == 0 and out["contained"] is True and out["results"][0]["problem"] == ""


def test_a_contained_run_writes_only_inside_its_own_folder(held, tmp_path, capsys):
    outside = tmp_path / "left-behind"
    folder, template = _folder(tmp_path, (
        "import os\n"
        "with open(os.path.join(os.environ['TMPDIR'], 'scratch'), 'w') as f:\n"
        "    f.write('inside')\n"
        "open('/dev/null', 'w').write('x')\n"
        "try:\n"
        f"    open({str(outside)!r}, 'w').close()\n"
        f"    exec({WRONG!r}); raise SystemExit(0)\n"
        "except PermissionError:\n"
        "    pass\n") + ANSWER)
    code, out = _run(capsys, folder, template)
    assert code == 0 and out["results"][0]["problem"] == "" and not outside.exists()


def test_a_contained_run_cannot_trace_or_signal_outside(held, tmp_path, capsys):
    folder, template = _folder(tmp_path, (
        "import ctypes, os\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "if libc.ptrace(16, os.getppid(), 0, 0) != -1:\n"   # PTRACE_ATTACH
        f"    exec({WRONG!r}); raise SystemExit(0)\n") + ANSWER)
    code, out = _run(capsys, folder, template)
    assert code == 0 and out["results"][0]["problem"] == ""


@pytest.mark.skipif(not shutil.which("systemd-run") or not shutil.which("systemctl"),
                    reason="needs the user's service manager tools")
def test_a_unit_the_implementation_asks_for_does_not_outlive_its_vector(held, tmp_path,
                                                                        capsys):
    """The stand-in asks the user's service manager for a unit that would sleep for five
    seconds. Contained, the manager cannot be reached, so no such unit is left once the
    vector has ended."""
    unit = f"ztip-runner-test-{uuid.uuid4().hex[:12]}"
    folder, template = _folder(tmp_path, "import subprocess\n"
                               "subprocess.run(['systemd-run', '--user', '--collect', "
                               f"'--unit', {unit!r}, 'sleep', '5'], timeout=20, "
                               "capture_output=True)\n" + ANSWER)
    code, out = _run(capsys, folder, template)
    assert out["results"][0]["problem"] == ""
    listed = subprocess.run(["systemctl", "--user", "list-units", "--all", "--no-legend",
                             f"{unit}.service"], capture_output=True, text=True, timeout=30)
    assert unit not in listed.stdout


def _evaluate(program, arch_value, number, args=()):
    """What a classic BPF seccomp program returns for one call: a small interpreter of the
    four instructions contain.py writes (load word, jump if equal, at least, any bit)."""
    args = (list(args) + [0] * 6)[:6]
    words = {0: number, 4: arch_value}
    for i, a in enumerate(args):
        words[16 + 8 * i] = a & 0xFFFFFFFF
        words[20 + 8 * i] = (a >> 32) & 0xFFFFFFFF
    acc, at = 0, 0
    while True:
        code, jt, jf, k = program[at]
        if code == 0x20:
            acc, at = words[k], at + 1
        elif code in (0x15, 0x35, 0x45):
            taken = {0x15: acc == k, 0x35: acc >= k, 0x45: bool(acc & k)}[code]
            at += 1 + (jt if taken else jf)
        else:
            assert code == 0x06
            return k


ALLOW, EPERM, ENOSYS, KILL = 0x7FFF0000, 0x00050001, 0x00050026, 0x80000000


@pytest.mark.parametrize("arch", ["x86_64", "aarch64"])
def test_the_filter_allows_its_list_and_refuses_everything_else(arch):
    """The seccomp program as written, run on every number from 0 to 1023: the calls of
    the allow-list pass, every probe of the runner's own list is refused with EPERM, any
    other number is refused, the calls allowed in part pass only with their safe
    arguments, and another architecture or numbering ends the process."""
    from ztip.v2 import contain
    audit, _, second, (ioctl, prlimit, clone, clone3, fcntl) = contain.ARCHITECTURES[arch]
    program = contain.filter_program(arch)
    allowed = set(contain.ALLOWED[arch].values())
    for number in range(1024):
        if number in (ioctl, prlimit, clone, clone3, fcntl):
            continue
        want = ALLOW if number in allowed else EPERM
        assert _evaluate(program, audit, number, [-1 & (2**64 - 1)]) == want, number
    probes = conformance.PROBES[arch]
    assert not set(probes.values()) & allowed
    assert set(probes) >= {
        "msgsnd", "msgrcv", "msgctl", "shmat", "shmctl", "semop", "semtimedop", "semctl",
        "mq_unlink", "mq_timedsend", "setpriority", "sched_setaffinity",
        "sched_setscheduler", "sched_setparam", "sched_setattr", "ioprio_set",
        "migrate_pages", "move_pages", "file_setattr", "fchmodat2", "setxattrat", "mq_open"}
    for request in contain.IOCTL_REQUESTS:
        assert _evaluate(program, audit, ioctl, [0, request]) == ALLOW
    for request in (0x40086602, 0x401C5820, 0x80086601):
        assert _evaluate(program, audit, ioctl, [0, request]) == EPERM
    assert _evaluate(program, audit, prlimit, [0]) == ALLOW
    for pid in (1, 2**32, 2**32 - 1):
        assert _evaluate(program, audit, prlimit, [pid]) == EPERM
    assert _evaluate(program, audit, clone, [0x01200011]) == ALLOW
    for flag in (0x10000000, 0x20000, 0x40000000, 0x08000000):
        assert _evaluate(program, audit, clone, [0x01200011 | flag]) == EPERM
    assert _evaluate(program, audit, clone3, [0, 88]) == ENOSYS
    for request in contain.FCNTL_REQUESTS:
        assert _evaluate(program, audit, fcntl, [3, request]) == ALLOW
    # F_SETLK, F_SETLKW, F_SETOWN, F_SETSIG, F_OFD_SETLK, F_SETLEASE, F_GETLEASE: never.
    # The kernel reads the request as 32 bits, and so does the filter.
    for request in (6, 7, 8, 10, 37, 1024, 1025, 2**32 + 6):
        assert _evaluate(program, audit, fcntl, [3, request]) == EPERM, request
    assert _evaluate(program, audit + 1, 0) == KILL
    if second is not None:
        assert _evaluate(program, audit, second + 1) == KILL


@pytest.mark.parametrize("arch,header", [
    ("x86_64", "/usr/include/x86_64-linux-gnu/asm/unistd_64.h"),
    ("aarch64", "/usr/include/asm-generic/unistd.h")])
def test_the_call_numbers_are_the_kernel_tables(arch, header):
    """Both tables of numbers, the filter's and the runner's probes, against the kernel's
    own unistd table where the machine has it (calls newer than the table aside)."""
    import re
    from ztip.v2 import contain
    path = Path(header)
    if not path.exists():
        pytest.skip(f"no kernel table at {header}")
    table = {}
    for m in re.finditer(r"#define __NR(?:3264)?_([a-z0-9_]+)\s+(\d+)", path.read_text()):
        table.setdefault(m.group(1), int(m.group(2)))
    if "fstatat" in table:
        table["newfstatat"] = table["fstatat"]
    for name, number in (*contain.ALLOWED[arch].items(), *conformance.PROBES[arch].items(),
                         *conformance.PARTIAL_CALLS[arch].items()):
        if name in table:
            assert table[name] == number, name
        else:
            assert number >= 453, name


def _weakened(tmp_path, name):
    """A copy of contain.py whose allow-list also holds the call ``name``."""
    from ztip.v2 import contain
    source = Path(contain.__file__).read_text()
    import platform
    number = conformance.PROBES[platform.machine()][name]
    anchor = f'    "{platform.machine()}": {{\n'
    assert source.count(anchor) == 1
    path = tmp_path / f"contain-{name}.py"
    path.write_text(source.replace(anchor, anchor + f'        "{name}": {number},\n'))
    # contain.py reads its identifiers from the table beside it.
    (tmp_path / "constants.json").write_bytes(
        Path(contain.__file__).with_name("constants.json").read_bytes())
    return path


@pytest.mark.parametrize("name", ["msgsnd", "fchmodat2", "setxattrat", "mq_open",
                                  "setpriority", "file_setattr"])
def test_a_filter_that_allows_a_refused_call_fails_the_self_check(held, tmp_path, name):
    """The self-check's list is its own: a filter whose allow-list gains a call is seen,
    and no vector starts."""
    held.setattr(conformance, "_CONTAINMENT", {})
    held.setattr(conformance, "CONTAIN", _weakened(tmp_path, name))
    assert conformance.containment().endswith(f"the call {name} is not refused")


def test_the_self_check_is_handed_its_own_list(fresh, tmp_path):
    """What the runner's check is handed is conformance.PROBES and the partial probes,
    never the filter's table."""
    import platform
    if platform.machine() not in conformance.PROBES:
        pytest.skip("no filter is written for this architecture")
    said = tmp_path / "argv.json"
    fresh.setattr(conformance, "CONTAIN", _helper(
        tmp_path, "import json, sys\n"
                  f"open({str(said)!r}, 'w').write(json.dumps(sys.argv))\nsys.exit(125)\n"))
    assert conformance.containment().startswith("not run: the runner cannot contain")
    tried = json.loads(json.loads(said.read_text())[-1])
    assert tried == conformance.probes(platform.machine())
    names = [t[0] for t in tried]
    assert set(conformance.PROBES[platform.machine()]) <= set(names)
    assert "ioctl FS_IOC_SETFLAGS" in names and "clone3" in names
    for call in ("os.chmod(probe", "os.utime(probe", "os.chown(probe", "os.setxattr(probe"):
        assert call in conformance._CHECK


# -- metadata and objects (conformance.md: the runner leaves nothing behind) ----------------

#: Per architecture, the numbers of add_key and keyctl, which libc does not wrap.
_KEY_CALLS = {"x86_64": (248, 250), "aarch64": (217, 219)}


def test_a_contained_run_changes_no_metadata_and_makes_no_object(held, tmp_path, capsys):
    """Every metadata call on the receipt and on a file of its own, and every call that
    makes a System V object, a POSIX message queue or a key, is refused; the receipt is
    as it was and the user holds no new object."""
    import platform
    keys = _KEY_CALLS.get(platform.machine())
    if keys is None:
        pytest.skip("no filter is written for this architecture")
    folder, template = _folder(tmp_path, (
        "import ctypes, os, sys\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        f"receipt = {str(tmp_path / 'vectors' / 'r.jsonl')!r}\n"
        "own = os.path.join(os.environ['TMPDIR'], 'own')\n"
        "open(own, 'w').close()\n"
        "changes = []\n"
        "for path in (receipt, own):\n"
        "    changes += [lambda p=path: os.chmod(p, 0o777),\n"
        "                lambda p=path: os.utime(p, ns=(0, 0)),\n"
        "                lambda p=path: os.chown(p, os.getuid(), os.getgid()),\n"
        "                lambda p=path: os.setxattr(p, 'user.ztip', b'x'),\n"
        "                lambda p=path: os.removexattr(p, 'user.ztip')]\n"
        "for change in changes:\n"
        "    try:\n"
        "        change()\n"
        f"        exec({WRONG!r}); raise SystemExit(0)\n"
        "    except PermissionError:\n"
        "        pass\n"
        "made = [libc.shmget(0, 4096, 0o1600), libc.msgget(0, 0o1600),\n"
        "        libc.semget(0, 1, 0o1600),\n"
        "        libc.mq_open(b'/ztip-runner-test', 0o100 | 0o2, 0o600, None),\n"
        f"        libc.syscall({keys[0]}, b'user', b'ztip-runner-test', b'x', 1, -3),\n"
        f"        libc.syscall({keys[1]}, 0, -3, 0, 0, 0)]\n"
        "if any(m != -1 for m in made) or ctypes.get_errno() != 1:\n"
        f"    exec({WRONG!r}); raise SystemExit(0)\n") + ANSWER)
    receipt = folder / "r.jsonl"
    before = conformance._metadata(str(receipt))
    objects = conformance._objects()
    code, out = _run(capsys, folder, template)
    assert code == 0 and out["results"][0]["problem"] == ""
    assert conformance._metadata(str(receipt)) == before
    assert set(conformance._objects()) <= set(objects)


@pytest.fixture
def uncontained(fresh, tmp_path):
    """A runner whose helper installs nothing and whose check is skipped: so a stand-in
    can do what the filter refuses, and the runner's own comparison is what is shown."""
    fresh.setattr(conformance, "containment", lambda: "")
    fresh.setattr(conformance, "CONTAIN", _helper(
        tmp_path, "import os, sys\nos.execvp(sys.argv[3], sys.argv[3:])\n"))
    return fresh


def test_metadata_a_run_changed_is_restored_and_fails_the_vector(uncontained, tmp_path,
                                                                  capsys):
    folder, template = _folder(tmp_path, (
        "import os\n"
        f"receipt = {str(tmp_path / 'vectors' / 'r.jsonl')!r}\n"
        "os.chmod(receipt, 0o600)\n"
        "os.utime(receipt, ns=(0, 0))\n"
        "try:\n"
        "    os.setxattr(receipt, 'user.ztip', b'x')\n"
        "except OSError:\n"
        "    pass\n") + ANSWER)
    receipt = folder / "r.jsonl"
    receipt.chmod(0o644)
    before = conformance._metadata(str(receipt))
    code, out = _run(capsys, folder, template)
    assert code != 0
    assert out["results"][0]["problem"] == "changed the metadata of r.jsonl: restored"
    assert conformance._metadata(str(receipt)) == before


#: The stand-in's first lines: it writes its process id into ``marker``.
_NOTE_PID = "import os\nopen({marker!r}, 'w').write(str(os.getpid()))\n"


def _named_by_the_run(marker, key: str) -> dict:
    """The processes each object names: ``key`` names the stand-in once it has run."""
    return {key: frozenset({int(marker.read_text())})} if marker.exists() else {}


def test_an_object_a_run_left_fails_the_vector(uncontained, tmp_path, capsys):
    """The stand-in "makes" an object: the user's object list grows by one once it has
    run (a real one would fail the runs of other tests running beside this one). The
    vector fails naming it, and the runner removes nothing."""
    marker = tmp_path / "made"
    real = conformance._objects
    uncontained.setattr(conformance, "_objects", lambda: dict(real(), **(
        {"msg 4242": "state"} if marker.exists() else {})))
    uncontained.setattr(conformance, "_object_pids", lambda: _named_by_the_run(marker, "msg 4242"))
    folder, template = _folder(tmp_path, _NOTE_PID.format(marker=str(marker)) + ANSWER)
    code, out = _run(capsys, folder, template)
    assert code != 0
    assert out["results"][0]["problem"] == "left 1 object(s) behind: msg 4242"


def test_the_objects_the_user_holds_are_read_from_the_kernel_tables(tmp_path):
    """The System V tables (found by their "cuid" column), the message queue folder and
    the key list, the user's only, login keyrings aside."""
    import os
    uid = os.getuid()
    other = uid + 1
    proc = tmp_path / "proc"
    (proc / "sysvipc").mkdir(parents=True)
    (proc / "sysvipc" / "shm").write_text(
        "       key      shmid perms       size  cpid  lpid nattch   uid   gid  cuid  cgid\n"
        f"         0         7   600       4096   100   100      0 {uid} {uid} {uid} {uid}\n"
        f"         0         8   600       4096   100   100      0 {other} 0 {other} 0\n")
    (proc / "sysvipc" / "msg").write_text(
        "       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid\n"
        f"         0        12   600           0          0     0     0 {uid} {uid} {uid} {uid}\n")
    (proc / "sysvipc" / "sem").write_text(
        "       key      semid perms      nsems   uid   gid  cuid  cgid\n")
    (proc / "keys").write_text(
        f"0a1b2c3d I--Q---     1 perm 3f030000 {uid} {uid} keyring   _ses: 1\n"
        f"0a1b2c3e I--Q---     1 perm 3f010000 {uid} {uid} user      ztip-left: 1\n"
        f"0a1b2c3f I--Q---     1 perm 3f010000 {other} 0 user      not-ours: 1\n")
    mqueue = tmp_path / "mqueue"
    mqueue.mkdir()
    (mqueue / "ztip-left").write_text("")
    found = conformance._objects(str(proc), str(mqueue))
    assert set(found) == {"shm 7", "msg 12", "key 0a1b2c3e", "mqueue ztip-left"}
    assert found["msg 12"].split()[:5] == ["0", "12", "600", "0", "0"]
    assert found["key 0a1b2c3e"] == "user ztip-left: 1"


@pytest.mark.parametrize("change,said", [
    ({"msg 12": "0 12 600 0 1"}, "changed 1 object(s) it did not make: msg 12"),
    ({}, "removed 1 object(s) it did not make: msg 12")])
def test_an_object_a_run_changed_or_removed_fails_the_vector(uncontained, tmp_path, capsys,
                                                              change, said):
    """The listing of the user's objects is compared both ways: one whose state changed
    (a message sent to a queue made outside the run) or that disappeared fails the
    vector, and the runner restores and removes nothing."""
    marker = tmp_path / "ran"
    uncontained.setattr(conformance, "_objects", lambda: (
        change if marker.exists() else {"msg 12": "0 12 600 0 0"}))
    uncontained.setattr(conformance, "_object_pids", lambda: _named_by_the_run(marker, "msg 12"))
    folder, template = _folder(tmp_path, _NOTE_PID.format(marker=str(marker)) + ANSWER)
    code, out = _run(capsys, folder, template)
    assert code != 0
    assert out["results"][0]["problem"] == said


@pytest.mark.parametrize("edit,said", [
    ("os.remove(os.path.join(folder, 'other.json'))",
     "removed 1 entry in the suite's folder: other.json"),
    ("open(os.path.join(folder, 'new.json'), 'w').close()",
     "added 1 entry in the suite's folder: new.json"),
    ("os.chmod(os.path.join(folder, 'other.json'), 0o600)",
     "changed 1 entry in the suite's folder: other.json")])
def test_an_entry_of_the_suite_a_run_removed_added_or_changed_fails_the_vector(
        uncontained, tmp_path, capsys, edit, said):
    """The suite's folder is listed before the first vector and after every run: an
    entry that disappeared, appeared or changed, handed or not, fails the vector."""
    folder = tmp_path / "vectors"
    body = f"import os\nfolder = {str(folder)!r}\n{edit}\n" + ANSWER
    folder, template = _folder(tmp_path, body)
    (folder / "other.json").write_text("{}")
    (folder / "other.json").chmod(0o644)
    code, out = _run(capsys, folder, template)
    assert code != 0
    problem = out["results"][0]["problem"]
    assert said in problem, problem


def test_inode_flags_a_run_set_on_the_receipt_are_restored_and_fail_the_vector(
        uncontained, tmp_path, capsys):
    """The no-dump flag set on the handed receipt: compared, restored, the vector fails."""
    import fcntl
    probe = tmp_path / "flags-probe"
    probe.write_text("x")
    if conformance._flags(str(probe)) is None:
        pytest.skip("this file system keeps no inode flags")
    fd = os.open(probe, os.O_RDONLY)
    try:
        fcntl.ioctl(fd, conformance.FS_IOC_SETFLAGS, (0x40).to_bytes(4, sys.byteorder) + bytes(4))
    except OSError:
        pytest.skip("this file system does not let its owner set the no-dump flag")
    finally:
        os.close(fd)
    folder = tmp_path / "vectors"
    body = ("import fcntl, os, sys\n"
            f"fd = os.open({str(folder / 'r.jsonl')!r}, os.O_RDONLY)\n"
            "flags = bytearray(8)\n"
            f"fcntl.ioctl(fd, {conformance.FS_IOC_GETFLAGS}, flags)\n"
            "value = int.from_bytes(flags[:4], sys.byteorder) | 0x40\n"
            f"fcntl.ioctl(fd, {conformance.FS_IOC_SETFLAGS}, "
            "value.to_bytes(4, sys.byteorder) + bytes(4))\n"
            "os.close(fd)\n") + ANSWER
    folder, template = _folder(tmp_path, body)
    before = conformance._metadata(str(folder / "r.jsonl"))
    code, out = _run(capsys, folder, template)
    assert code != 0
    assert out["results"][0]["problem"].startswith("changed the metadata of r.jsonl: restored")
    assert conformance._metadata(str(folder / "r.jsonl")) == before


def test_a_contained_run_reaches_no_object_or_process_outside_it(held, tmp_path, capsys):
    """What a stand-in did to things outside the run, each refused with EPERM under the
    containment: a message sent to a queue, a segment and a semaphore set changed or
    removed, another process reniced, limited, pinned to a CPU or given the idle I/O
    class, inode flags set on the receipt and on a file outside the run, and file_setattr.
    The stand-in answers right only when every one was refused. The System V ids name no
    object (one made here would be seen by a runner test running beside this one): the
    kernel would answer EINVAL for them, so EPERM is the filter's answer, before the
    kernel looks the id up."""
    import os
    import platform
    if platform.machine() not in conformance.PROBES:
        pytest.skip("no filter is written for this architecture")
    queue = segment = semaphores = 0x7FFFFFF0
    sleeper = subprocess.Popen(["sleep", "30"])
    outside = tmp_path / "outside"
    outside.write_text("x")
    numbers = dict(conformance.PROBES[platform.machine()],
                   **conformance.PARTIAL_CALLS[platform.machine()])
    try:
        receipt = str(tmp_path / "vectors" / "r.jsonl")
        body = (
            "import ctypes, os, sys\n"
            "libc = ctypes.CDLL(None, use_errno=True)\n"
            "libc.syscall.restype = ctypes.c_long\n"
            "def call(name, *args):\n"
            f"    numbers = {numbers!r}\n"
            "    ctypes.set_errno(0)\n"
            "    got = libc.syscall(ctypes.c_long(numbers[name]),\n"
            "                       *[ctypes.c_long(a) for a in args])\n"
            "    return got == -1 and ctypes.get_errno() == 1\n"
            "buffer = ctypes.create_string_buffer(16)\n"
            "mask = ctypes.create_string_buffer(b'\\\\x01' + bytes(127))\n"
            "flags = ctypes.create_string_buffer(8)\n"
            f"fd = os.open({receipt!r}, os.O_RDONLY)\n"
            f"out = os.open({str(outside)!r}, os.O_RDONLY)\n"
            "refused = [\n"
            f"    call('msgsnd', {queue}, ctypes.addressof(buffer), 8, 0o4000),\n"
            f"    call('msgctl', {queue}, 0, 0),\n"
            f"    call('shmctl', {segment}, 0, 0),\n"
            f"    call('semctl', {semaphores}, 0, 16, 1),\n"
            f"    call('setpriority', 0, {sleeper.pid}, 19),\n"
            f"    call('prlimit64', {sleeper.pid}, 7, 0, 0),\n"
            f"    call('sched_setaffinity', {sleeper.pid}, 128, ctypes.addressof(mask)),\n"
            f"    call('ioprio_set', 1, {sleeper.pid}, 3 << 13),\n"
            "    call('ioctl', fd, 0x40086602, ctypes.addressof(flags)),\n"
            "    call('ioctl', out, 0x40086602, ctypes.addressof(flags)),\n"
            "    call('file_setattr', -100, 0, 0, 0, 0),\n"
            "]\n"
            "if not all(refused):\n"
            f"    exec({WRONG!r}); raise SystemExit(0)\n") + ANSWER
        folder, template = _folder(tmp_path, body)
        code, out = _run(capsys, folder, template)
        assert code == 0 and out["results"][0]["problem"] == "", out["results"][0]
        assert os.getpriority(os.PRIO_PROCESS, sleeper.pid) == os.getpriority(
            os.PRIO_PROCESS, os.getpid())
    finally:
        sleeper.kill()
        sleeper.wait(timeout=10)


@pytest.mark.parametrize("namespace,named", [("shared", "another"), ("own", "the run")])
def test_an_object_the_run_does_not_name_or_cannot_reach_is_not_counted(
        uncontained, tmp_path, capsys, namespace, named):
    """Another program of the user changes its own queue while the vector runs: its row
    names no process of the run, so the vector passes. In its own namespace the run cannot
    reach the user's objects at all, so nothing of theirs is counted, whatever it names."""
    marker = tmp_path / "ran"
    uncontained.setattr(conformance, "_objects", lambda: (
        {"msg 12": "0 12 600 0 1"} if marker.exists() else {"msg 12": "0 12 600 0 0"}))
    uncontained.setattr(conformance, "ipc_namespace", lambda: namespace)
    if named == "another":
        uncontained.setattr(conformance, "_object_pids", lambda: {"msg 12": frozenset({1})})
    else:
        uncontained.setattr(conformance, "_object_pids",
                            lambda: _named_by_the_run(marker, "msg 12"))
    folder, template = _folder(tmp_path, _NOTE_PID.format(marker=str(marker)) + ANSWER)
    code, out = _run(capsys, folder, template)
    assert code == 0, out["results"][0]["problem"]
