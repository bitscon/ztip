"""The reference verifier as its launcher starts it (``bin/ztip-verify-receipt``, VF-16).

It exits with the verifier's own status plus :data:`STATUS_OFFSET`, so the launcher can tell
the verifier's status (0 to 6) from the interpreter's own failure (Python that cannot start
exits 1, a failed flush at exit 120): the launcher gives 2 for every status the verifier did
not give."""
from __future__ import annotations

import sys

#: The verifier's own status arrives at the launcher as this much more.
STATUS_OFFSET = 16


def run(argv: list[str] | None = None) -> int:
    from ztip import cli
    args = list(sys.argv[1:] if argv is None else argv)
    return STATUS_OFFSET + cli.main([cli.VERIFY_RECEIPT] + args)


if __name__ == "__main__":
    raise SystemExit(run())
