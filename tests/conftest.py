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
