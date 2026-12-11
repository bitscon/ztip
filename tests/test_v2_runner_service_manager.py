"""The runner and the user's service manager (docs/v2/conformance.md, runner bounds).

A process an implementation has the user's service manager start is not its descendant,
so the runner's watcher can neither see nor kill it. Where the manager can be reached,
the runner starts an implementation only in a process and mount namespace of its own;
where no such namespace can be made, it refuses to start any vector unless it is told
``--uncontained``, and then says so in its results. Every run here is bounded by the
runner's own timeouts; the stand-ins are one-line scripts."""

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

BUS = "/run/user/0/bus"
VERDICT, CODES, EXIT = "ACCEPTED", [], 0


@pytest.fixture
def fresh(monkeypatch):
    """A runner that decides its containment again, as a new process would."""
    monkeypatch.setattr(conformance, "_CONTAINMENT", {})
    monkeypatch.setattr(conformance, "UNCONTAINED", False)
    return monkeypatch


@pytest.fixture
def reachable_no_namespace(fresh):
    """A machine on which the service manager can be reached and no namespace made."""
    fresh.setattr(conformance, "_reachable", lambda prefix, env=None: BUS)
    fresh.setattr(conformance, "_namespace_prefix", lambda: None)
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


ANSWER = ("import json, sys\n"
          f"print(json.dumps({{'verdict': {VERDICT!r}, 'codes': {CODES!r}}}))\n")


def _run(capsys, folder: Path, template: str, *flags: str):
    capsys.readouterr()
    code = conformance.main(["--implementation", template, "--vectors", str(folder),
                             "--json", "--timeout", "30", *flags])
    return code, json.loads(capsys.readouterr().out)


def test_where_the_manager_is_reachable_and_no_namespace_can_be_made_nothing_starts(
        reachable_no_namespace, tmp_path, capsys):
    marker = tmp_path / "started"
    folder, template = _folder(tmp_path, f"open({str(marker)!r}, 'w').close()\n" + ANSWER)
    code, out = _run(capsys, folder, template)
    assert code != 0 and not marker.exists()
    result = out["results"][0]
    assert result["problem"].startswith("not run: the implementation could reach the user's "
                                        "service manager")
    assert BUS in result["problem"] and "--uncontained" in result["problem"]


def test_uncontained_runs_without_the_managers_variables_and_says_so(
        reachable_no_namespace, tmp_path, capsys):
    reachable_no_namespace.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/bus")
    reachable_no_namespace.setenv("XDG_RUNTIME_DIR", "/nonexistent")
    seen = tmp_path / "env"
    folder, template = _folder(tmp_path, "import os\n"
                               f"open({str(seen)!r}, 'w').write(' '.join(sorted(os.environ)))\n"
                               + ANSWER)
    code, out = _run(capsys, folder, template, "--uncontained")
    assert code == 0 and out["results"][0]["problem"] == ""
    assert out["contained"] is False
    names = seen.read_text().split()
    assert "DBUS_SESSION_BUS_ADDRESS" not in names and "XDG_RUNTIME_DIR" not in names
    capsys.readouterr()
    conformance.main(["--implementation", template, "--vectors", str(folder),
                      "--timeout", "30", "--uncontained"])
    assert "NOT CONTAINED" in capsys.readouterr().out


def test_where_the_manager_cannot_be_reached_runs_are_contained_and_unchanged(
        fresh, tmp_path, capsys):
    fresh.setattr(conformance, "_reachable", lambda prefix, env=None: None)
    folder, template = _folder(tmp_path, ANSWER)
    code, out = _run(capsys, folder, template)
    assert code == 0 and out["contained"] is True
    assert conformance.containment() == ([], None, "")


def test_on_this_machine_the_runner_either_contains_or_refuses(fresh):
    """The real probe, no stand-in: either the manager is out of reach, or a namespace
    hides it, or the runner refuses."""
    prefix, env, refusal = conformance.containment(False)
    assert env is None
    if refusal:
        assert prefix == [] and conformance._reachable([]) is not None
    elif prefix:
        assert conformance._reachable(prefix) is None
    else:
        assert conformance._reachable([]) is None


def test_inside_the_namespace_the_runtime_folders_are_empty(fresh):
    prefix = conformance._namespace_prefix()
    if prefix is None:
        pytest.skip("this machine makes no unprivileged user namespace")
    folder = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    done = subprocess.run([*prefix, "ls", "-A", folder], capture_output=True, timeout=30)
    assert done.returncode == 0 and done.stdout.strip() == b""


@pytest.mark.skipif(not shutil.which("systemd-run") or not shutil.which("systemctl"),
                    reason="needs the user's service manager tools")
def test_a_unit_the_implementation_asks_for_does_not_outlive_its_vector(tmp_path, capsys,
                                                                        monkeypatch):
    """The stand-in asks the user's service manager for a unit that would sleep for five
    seconds. Contained, the manager cannot be reached; uncontained, its variables are
    gone. Either way no such unit is left once the vector has ended."""
    monkeypatch.setattr(conformance, "_CONTAINMENT", {})
    unit = f"ztip-runner-test-{uuid.uuid4().hex[:12]}"
    folder, template = _folder(tmp_path, "import subprocess\n"
                               "subprocess.run(['systemd-run', '--user', '--collect', "
                               f"'--unit', {unit!r}, 'sleep', '5'], timeout=20, "
                               "capture_output=True)\n" + ANSWER)
    code, out = _run(capsys, folder, template)
    if out["results"][0]["problem"].startswith("not run:"):
        pytest.skip("this machine refuses without --uncontained (shown above)")
    listed = subprocess.run(["systemctl", "--user", "list-units", "--all", "--no-legend",
                             f"{unit}.service"], capture_output=True, text=True, timeout=30)
    assert unit not in listed.stdout
