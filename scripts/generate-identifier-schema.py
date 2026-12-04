#!/usr/bin/env python3
"""Write schemas/v2/identifiers.schema.json from the one identifier rule.

    generate-identifier-schema.py           write the file
    generate-identifier-schema.py --check   exit 1 if the file is not current

The rule is defined once, in ``ztip/v2/identifiers.py``. This schema is its
projection for JSON Schema validators, so it is generated, never hand-edited.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from ztip.v2.identifiers import SCHEMA_END, schema_definitions  # noqa: E402

TARGET = REPO_ROOT / "schemas" / "v2" / "identifiers.schema.json"


def render() -> str:
    doc = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "identifiers.schema.json",
        "title": "ZTIP 2.0 identifiers",
        "description": (
            "The restricted character set for identifiers in ZTIP statements: "
            "repository names, gate ids, check ids, session ids, agent names, "
            "event kinds, version labels, https URIs, contract path patterns and git refs. "
            "Generated from ztip/v2/identifiers.py by "
            "scripts/generate-identifier-schema.py; do not edit by hand."),
        "$comment": (
            "Patterns end with " + SCHEMA_END + " rather than $: validators that use "
            "Python's re let $ match before a final newline, so 'lint\\n' would pass."),
        "$defs": schema_definitions(),
    }
    return json.dumps(doc, indent=2, ensure_ascii=True) + "\n"


def main(argv: list[str]) -> int:
    text = render()
    if "--check" in argv:
        current = TARGET.read_text("utf-8") if TARGET.exists() else ""
        if current != text:
            print(f"{TARGET.relative_to(REPO_ROOT)} is not current: run "
                  "scripts/generate-identifier-schema.py")
            return 1
        print(f"{TARGET.relative_to(REPO_ROOT)} is current")
        return 0
    TARGET.write_text(text, encoding="utf-8")
    print(f"wrote {TARGET.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
