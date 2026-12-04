"""Block the network inside every Python process started under scripts/ci-offline.sh.

The wrapper puts this folder first on ``PYTHONPATH`` and sets ``ZTIP_OFFLINE=1``.
Python imports ``sitecustomize`` at start-up, in the process the wrapper starts
and in every Python child that inherits the environment. With the variable set,
this module adds an audit hook that refuses, before the system call is made,

* every ``connect``, ``sendto`` and ``sendmsg`` to an address that is not local;
* every name or address lookup (``getaddrinfo``, ``gethostbyname``,
  ``gethostbyaddr``, ``getnameinfo``) of a host that is not local.

Local is: a UNIX-domain socket (the address is a path), the name ``localhost``,
and a loopback address (127.0.0.0/8 or ::1). Tests may run their own servers
there. An audit hook cannot be removed once it is added, and it sees the calls of
every socket object, whichever module made it. No privilege is needed.

Not covered, by design: a Python started with ``-I``, ``-E`` or ``-S`` (it does not
read ``PYTHONPATH`` or this module), and a program that is not Python. The wrapper
proves the block in the interpreter it is about to run (``prove_offline.py``).
"""

import os
import sys

BLOCKED = "ci-offline: the network is blocked in this process"
CONNECTING = ("socket.connect", "socket.sendto", "socket.sendmsg")
RESOLVING = ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr")


def host_is_local(host) -> bool:
    """True for no host at all, ``localhost`` and a loopback address."""
    if host is None:
        return True
    if isinstance(host, (bytes, bytearray)):
        try:
            host = bytes(host).decode("ascii")
        except UnicodeDecodeError:
            return False
    if not isinstance(host, str):
        return False
    if host == "localhost":
        return True
    import ipaddress
    try:
        return ipaddress.ip_address(host.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def address_is_local(address) -> bool:
    """True for no address (a connected socket), a UNIX path and a loopback pair."""
    if address is None or isinstance(address, (str, bytes, bytearray)):
        return True
    if isinstance(address, tuple) and address:
        return host_is_local(address[0])
    return False


def refuse_the_network(event: str, arguments: tuple) -> None:
    if not event.startswith("socket."):
        return
    if event in CONNECTING:
        target, local = arguments[1], address_is_local(arguments[1])
    elif event in RESOLVING:
        target, local = arguments[0], host_is_local(arguments[0])
    elif event == "socket.getnameinfo":
        target, local = arguments[0], address_is_local(arguments[0])
    else:
        return
    if not local:
        raise PermissionError(f"{BLOCKED}: {event} {target!r}")


if os.environ.get("ZTIP_OFFLINE") == "1":
    sys.addaudithook(refuse_the_network)
