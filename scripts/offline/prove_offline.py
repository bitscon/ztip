"""Exit 0 only when the network block of ``sitecustomize.py`` is in force here.

Run by scripts/ci-offline.sh before the command. It asks for a datagram
"connection" to a documentation address (192.0.2.1, RFC 5737). That sends nothing
even where nothing blocks it: it only sets the peer of the socket. With the block
in force the call is refused before the system call is made.
"""

import socket
import sys


def main() -> int:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("192.0.2.1", 9))
    except PermissionError as refused:
        return 0 if "ci-offline: the network is blocked" in str(refused) else 1
    except OSError:
        return 1
    finally:
        probe.close()
    return 1


if __name__ == "__main__":
    sys.exit(main())
