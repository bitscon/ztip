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
