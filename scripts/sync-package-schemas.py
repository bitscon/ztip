#!/usr/bin/env python3
"""Copy schemas/v2/*.schema.json into the package, ztip/v2/schemas/.

    sync-package-schemas.py           copy
    sync-package-schemas.py --check   exit 1 if any package copy differs

``schemas/v2/`` is where the ZTIP 2.0 schemas are written and published. Rule
R0 (``ztip.v2.schema``) applies them at run time, so an installed package needs
its own copy; this script makes it, and a test fails if the two ever differ.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SOURCE = REPO_ROOT / "schemas" / "v2"
TARGET = REPO_ROOT / "ztip" / "v2" / "schemas"


def main(argv: list[str]) -> int:
    sources = {p.name: p.read_bytes() for p in sorted(SOURCE.glob("*.schema.json"))}
    targets = {p.name: p.read_bytes() for p in sorted(TARGET.glob("*.schema.json"))}
    if "--check" in argv:
        if sources != targets:
            print("ztip/v2/schemas/ differs from schemas/v2/: run "
                  "scripts/sync-package-schemas.py")
            return 1
        print("ztip/v2/schemas/ is current")
        return 0
    TARGET.mkdir(exist_ok=True)
    for name in set(targets) - set(sources):
        (TARGET / name).unlink()
    for name, data in sources.items():
        (TARGET / name).write_bytes(data)
    print(f"copied {len(sources)} schemas into ztip/v2/schemas/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
