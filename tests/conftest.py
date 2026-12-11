"""Every test runs offline: a test that tries to open a network connection or
look up a name fails at once instead of reaching anything.

The receipt verifier, the Sigstore route and the vector builder never need the
network; this makes that a property of the whole suite rather than a promise.
"""

import socket

import pytest


class NetworkUsed(AssertionError):
    pass


def _refuse(*args, **kwargs):
    raise NetworkUsed("a test tried to use the network")


#: Where the runner can neither contain an implementation nor find the user's service
#: manager out of reach, the suite runs it uncontained and says so: the runner itself
#: refuses there by default (docs/v2/conformance.md, runner bounds), and that refusal is
#: shown by tests/test_v2_runner_service_manager.py, not by every runner test.
def _host_cannot_contain() -> bool:
    from ztip.v2 import conformance
    return bool(conformance.containment(False)[2])


RUN_UNCONTAINED = _host_cannot_contain()
#: The flags a test that starts the runner as a separate program passes.
RUNNER_FLAGS = ["--uncontained"] if RUN_UNCONTAINED else []


def pytest_report_header(config):
    if RUN_UNCONTAINED:
        return ("runner tests: NOT CONTAINED (this machine gives no process and mount "
                "namespace, and the user's service manager is reachable)")
    return None


@pytest.fixture(autouse=True)
def _runner_containment(monkeypatch):
    from ztip.v2 import conformance
    monkeypatch.setattr(conformance, "UNCONTAINED", RUN_UNCONTAINED)


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    monkeypatch.setattr(socket.socket, "connect", _refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", _refuse)
    monkeypatch.setattr(socket, "getaddrinfo", _refuse)
    monkeypatch.setattr(socket, "create_connection", _refuse)


#: Files of the repository that scripts write from the code and the documents. A test
#: works on copies: one that changes these leaves a stale or emptied file behind for the
#: next commit, so it fails here.
import hashlib  # noqa: E402
from pathlib import Path  # noqa: E402

_REPO = Path(__file__).resolve().parents[1]
GENERATED_FILES = ("CONFORMANCE.md", "docs/v2/conformance-index.json",
                   "ztip/v2/constants.json", "vectors/v2/manifest.json")


def _digests() -> dict:
    out = {}
    for name in GENERATED_FILES:
        try:
            out[name] = hashlib.sha256((_REPO / name).read_bytes()).hexdigest()
        except OSError:
            out[name] = None
    return out


@pytest.fixture(autouse=True)
def _generated_files_untouched():
    before = _digests()
    yield
    changed = [name for name, digest in _digests().items() if before[name] != digest]
    assert not changed, f"the test changed repository files it must only copy: {changed}"


#: The whole working tree, compared at the start and the end of the run: the per-test
#: guard above sees only its files and only around each test body, so a module-scoped
#: fixture or a test that empties a committed vector slips past it.
import subprocess  # noqa: E402


def _git_out(*args: str) -> bytes | None:
    try:
        return subprocess.run(["git", *args], cwd=_REPO, capture_output=True, check=True,
                              timeout=120).stdout
    except (OSError, subprocess.SubprocessError):
        return None


def _tree_state() -> tuple | None:
    """(status, digest of the tracked changes, digest of every untracked file's name
    and content), or None when the folder is not a git working tree."""
    status = _git_out("status", "--porcelain=v1", "-z", "--untracked-files=all")
    diff = _git_out("diff", "HEAD", "--binary")
    untracked = _git_out("ls-files", "--others", "--exclude-standard", "-z")
    if status is None or diff is None or untracked is None:
        return None
    contents = hashlib.sha256()
    for name in sorted(n for n in untracked.split(b"\0") if n):
        contents.update(name + b"\0")
        try:
            contents.update(hashlib.sha256((_REPO / name.decode()).read_bytes()).digest())
        except (OSError, UnicodeDecodeError):
            contents.update(b"unreadable")
    return status, hashlib.sha256(diff).hexdigest(), contents.hexdigest()


def _controller(config) -> bool:
    # An xdist worker has workerinput; the controller (or a plain run) has not.
    return not hasattr(config, "workerinput")


def pytest_sessionstart(session):
    if _controller(session.config):
        session.config.stash_tree = _tree_state()


def pytest_sessionfinish(session, exitstatus):
    if not _controller(session.config):
        return
    before = getattr(session.config, "stash_tree", None)
    if before is None:
        return
    after = _tree_state()
    if after != before:
        message = ("the test run left the working tree other than it found it: a test or "
                   "a fixture changed, emptied or added a file of the repository")
        reporter = session.config.pluginmanager.get_plugin("terminalreporter")
        if reporter is not None:
            reporter.write_line(message, red=True)
        else:
            print(message)
        session.exitstatus = pytest.ExitCode.TESTS_FAILED
