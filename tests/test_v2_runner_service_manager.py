"""The runner's containment (docs/v2/conformance.md, runner bounds).

A process an implementation has the user's service manager, a scheduler or a remote shell
start is not its descendant, so the runner's watcher can neither see nor kill it. Every run
is therefore contained: it starts through ``ztip/v2/contain.py`` (no new privileges, a
Landlock rule set, a seccomp filter), and where that containment cannot be installed or does
not hold, the runner starts no vector. There is no flag that runs uncontained. Every run
here is bounded by the runner's own timeouts; the stand-ins are short scripts."""

from __future__ import annotations

import json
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


def test_the_filter_refuses_the_listed_calls_and_kills_another_numbering():
    """The seccomp program as written: the architecture checked first, then (x86_64) the
    x32 numbering, then each refused call."""
    from ztip.v2 import contain
    for arch, (audit, _, refused, second) in contain.ARCHITECTURES.items():
        program = contain.filter_program(arch)
        assert program[0] == (0x20, 0, 0, 4) and program[1][3] == audit
        assert program[-2][3] == 0x80000000 and program[-1][3] == 0x00050001
        assert program[-3][3] == 0x7FFF0000
        listed = [k for code, jt, jf, k in program if code == 0x15][1:]
        assert listed == list(refused)
        assert (second is None) == (not any(code == 0x35 for code, *_ in program))


# -- metadata and objects (conformance.md: the runner leaves nothing behind) ----------------

#: Per architecture, the numbers of add_key and keyctl, which libc does not wrap.
_KEY_CALLS = {"x86_64": (248, 250), "aarch64": (217, 219)}


def test_the_self_check_probes_every_call_the_filter_refuses(fresh, tmp_path, capsys):
    """The runner's own check is handed each refused call's number to try."""
    import platform
    from ztip.v2 import contain
    if platform.machine() not in contain.ARCHITECTURES:
        pytest.skip("no filter is written for this architecture")
    said = tmp_path / "argv.json"
    fresh.setattr(conformance, "CONTAIN", _helper(
        tmp_path, "import json, sys\n"
                  f"open({str(said)!r}, 'w').write(json.dumps(sys.argv))\nsys.exit(125)\n"))
    assert conformance.containment().startswith("not run: the runner cannot contain")
    argv = json.loads(said.read_text())
    refused = contain.ARCHITECTURES[platform.machine()][2]
    assert argv[-len(refused):] == [str(n) for n in refused]
    for call in ("os.chmod(probe", "os.utime(probe", "os.chown(probe", "os.setxattr(probe"):
        assert call in conformance._CHECK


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
    assert conformance._objects() <= objects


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


def test_an_object_a_run_left_fails_the_vector(uncontained, tmp_path, capsys):
    """The stand-in "makes" an object: the user's object list grows by one once it has
    run (a real one would fail the runs of other tests running beside this one). The
    vector fails naming it, and the runner removes nothing."""
    marker = tmp_path / "made"
    real = conformance._objects
    uncontained.setattr(conformance, "_objects", lambda: real() | (
        {"msg 4242"} if marker.exists() else set()))
    folder, template = _folder(tmp_path, f"open({str(marker)!r}, 'w').close()\n" + ANSWER)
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
    assert conformance._objects(str(proc), str(mqueue)) == {
        "shm 7", "msg 12", "key 0a1b2c3e", "mqueue ztip-left"}
