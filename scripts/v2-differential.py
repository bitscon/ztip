#!/usr/bin/env python3
"""TEST ONLY: judge every case of the single-field sweep with two verifiers.

    python scripts/v2-differential.py --checker PATH [--route level-1] [--json]

Each case of ``scripts/v2_sweep.py`` (one change to one statement of a passing
receipt, re-linked and re-signed, or one line left out) is judged by this
package's verifier and by the verifier at ``PATH`` (run as a separate process,
like the conformance runner runs one), both with the arguments of the pass vector
the case was built from. Any difference in verdict or reason codes is a
difference. Exit 0 only when there is none.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT))

import v2_sweep as W  # noqa: E402

from ztip.v2 import command  # noqa: E402
from ztip.v2.conformance import load_manifest, text_args  # noqa: E402

VECTORS = REPO_ROOT / "vectors" / "v2"


def _report(out: bytes) -> tuple:
    try:
        document = json.loads(out)
    except ValueError:
        return ("no JSON report", ())
    if not isinstance(document, dict):
        return ("no JSON report", ())
    codes = document.get("codes")
    return (document.get("verdict"), tuple(codes) if isinstance(codes, list) else ())


def reference(argv: list[str]) -> tuple:
    """This package's verifier, run in this process on ``argv``."""
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        command.main(argv)
    return _report(buffer.getvalue().encode())


def other(checker: list[str], argv: list[str]) -> tuple:
    """The other verifier, as a separate process."""
    try:
        done = subprocess.run(checker + argv, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=120, check=False)
    except subprocess.TimeoutExpired:
        return ("timeout", ())
    return _report(done.stdout)


def sweep(checker: list[str], routes: list[str], work: Path, jobs: int = 2) -> dict:
    """Every case of ``routes``: ``{"cases": n, "differences": [...]}``."""
    vectors = {v["id"]: v for v in load_manifest(VECTORS)}
    planned = []
    for route in routes:
        vector = vectors[W.ROUTES[route]]
        for number, case in enumerate(W.cases(route)):
            path = work / f"{route}-{number}.intoto.jsonl"
            path.write_bytes(W.receipt(case["case"]))
            argv = [str(path)] + text_args(vector, VECTORS)[1:] + ["--json"]
            planned.append((case["id"], argv))
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        theirs = list(pool.map(lambda item: other(checker, item[1]), planned))
    differences = []
    for (case_id, argv), their in zip(planned, theirs):
        ours = reference(argv)
        if ours != their:
            differences.append({"case": case_id,
                                "reference": {"verdict": ours[0], "codes": list(ours[1])},
                                "other": {"verdict": their[0], "codes": list(their[1])}})
    return {"cases": len(planned), "differences": differences}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--checker", required=True,
                        help="the other verifier's command (an executable path)")
    parser.add_argument("--route", action="append", choices=sorted(W.ROUTES),
                        help="a passing route to start from (repeatable; default both)")
    parser.add_argument("--jobs", type=int, default=2,
                        help="processes of the other verifier at once (default 2)")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)
    routes = args.route or list(W.ROUTES)
    work = Path(tempfile.mkdtemp(prefix="ztip-differential-"))
    try:
        result = sweep([args.checker], routes, work, jobs=args.jobs)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for item in result["differences"]:
            print(f"{item['case']}: reference {item['reference']['verdict']} "
                  f"{','.join(item['reference']['codes'])} | other "
                  f"{item['other']['verdict']} {','.join(item['other']['codes'])}")
        print(f"{result['cases']} cases, {len(result['differences'])} differences")
    return 1 if result["differences"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
