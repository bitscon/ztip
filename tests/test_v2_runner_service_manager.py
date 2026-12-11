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
