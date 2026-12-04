#!/usr/bin/env python3
"""Write or check the ZTIP 2.0 conformance index, ``docs/v2/conformance-index.json``.

    build-conformance-index.py                write the index
    build-conformance-index.py --check        exit 1 if the index is not current, or any
                                              check of docs/v2/conformance.md fails
    build-conformance-index.py --check --junit REPORT.xml
                                              also exit 1 unless every test the index
                                              names passed in that JUnit report

The index is written from the documents in ``docs/v2``, the requirement markers
of the tests and ``vectors/v2/manifest.json`` (see ``scripts/conformance_index.py``);
nothing in it is typed by hand.
"""

from __future__ import annotations

import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import conformance_index as CI  # noqa: E402


def junit_problems(index: dict, report: Path) -> list[str]:
    """Every test the index names that did not pass in ``report``."""
    try:
        root = ET.parse(report).getroot()
    except (OSError, ET.ParseError) as exc:
        return [f"{report}: not a JUnit report ({exc})"]
    outcome: dict[str, list[str]] = {}
    for case in root.iter("testcase"):
        classname = case.get("classname", "")
        name = case.get("name", "").split("[", 1)[0]
        module = classname.split(".")
        # pytest writes tests.test_x.Class or tests.test_x as the class name
        file_part = next((i for i, part in enumerate(module) if part.startswith("test_")), None)
        if file_part is None:
            continue
        test = f"tests/{module[file_part]}.py::" + "::".join(module[file_part + 1:] + [name])
        if case.find("skipped") is not None:
            state = "skipped"
        elif case.find("failure") is not None or case.find("error") is not None:
            state = "failed"
        else:
            state = "passed"
        outcome.setdefault(test, []).append(state)
    problems = []
    for entry in index["statements"]:
        for test in entry["tests"]:
            states = outcome.get(test)
            if not states:
                problems.append(f"{entry['id']}: {test} did not run")
            elif any(state != "passed" for state in states):
                problems.append(f"{entry['id']}: {test} did not pass "
                                f"({', '.join(sorted(set(states)))})")
    return problems


def main(argv: list[str]) -> int:
    index, problems = CI.build()
    data = CI.render(index)
    if "--check" not in argv:
        for problem in problems:
            print(f"warning: {problem}")
        CI.INDEX.write_bytes(data)
        print(f"wrote {CI.INDEX.relative_to(CI.REPO_ROOT)}: {index['counts']}")
        return 0
    failures = [str(p) for p in problems]
    if not CI.INDEX.exists():
        failures.append(f"{CI.INDEX.relative_to(CI.REPO_ROOT)} does not exist: run "
                        "scripts/build-conformance-index.py")
    elif CI.INDEX.read_bytes() != data:
        old = json.loads(CI.INDEX.read_text("utf-8"))
        for ident in CI.changed_sentences(old, index):
            failures.append(f"normative sentence {ident} changed: write the index again and "
                            "review the tests and vectors that prove it")
        failures.append(f"{CI.INDEX.relative_to(CI.REPO_ROOT)} is not current: run "
                        "scripts/build-conformance-index.py")
    if "--junit" in argv:
        at = argv.index("--junit")
        if at + 1 >= len(argv):
            print("--junit needs a report file")
            return 2
        failures += junit_problems(index, Path(argv[at + 1]))
    for failure in failures:
        print(failure)
    if failures:
        return 1
    print(f"conformance index current: {index['counts']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
