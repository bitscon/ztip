#!/usr/bin/env python3
"""TEST ONLY: judge every case of the single-field sweep with two verifiers.

    python scripts/v2-differential.py --checker PATH [--route level-1] [--pairs N] [--rows]
                                      [--command-line] [--json]

Each case of ``scripts/v2_sweep.py`` (one change to one statement of a passing
receipt, re-linked and re-signed, one line left out, or on the public-good route one
change to the completion's Sigstore bundle) is judged by this package's verifier and
by the verifier at ``PATH`` (run as a separate process, like the conformance runner
runs one), both with the arguments of the pass vector the case was built from. Each
route also gives its stale links, its chain links, its key-history cases (one entry of
a key history changed once, ``v2_sweep.key_history_cases``) and its chain-break cases (the
first acceptance of the era a chain break starts, the break record changed once, the paths
across it, acceptances of the eras around it, and breaks that do not count,
``v2_sweep.chain_break_cases``) and its history orders (small key histories given in every
order of their lines, ``v2_sweep.history_order_cases``: the cases of one history must all be
judged alike, by each verifier, or the history's order changed a verdict) and its era
histories (a line of three eras, each era's key history given in its own file or with
others, in every order, with eras left out, and broken for a restore,
``v2_sweep.era_history_cases``: the cases of one group hold the same records and must be
judged alike). With
``--pairs N`` each route also gives N cases of two faults at once, which is where the
order of the stages shows. Any difference in verdict, reason codes or exit code is a
difference (the runner's contract judges all three). With ``--command-line`` it also
judges every case of ``scripts/v2_cli_sweep.py``: each command-line input of three passing
vectors missing, given twice, malformed, or for another tree or repository (VF-15). Exit 0
only when there is no difference.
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

import v2_cli_sweep as CLI  # noqa: E402
import v2_sweep as W  # noqa: E402

from ztip.v2 import command  # noqa: E402
from ztip.v2.conformance import load_manifest, text_args  # noqa: E402

VECTORS = REPO_ROOT / "vectors" / "v2"


def _report(out: bytes, exit_code: int) -> tuple:
    """``(verdict, codes, exit code)`` of one run."""
    try:
        document = json.loads(out)
    except ValueError:
        return ("no JSON report", (), exit_code)
    if not isinstance(document, dict):
        return ("no JSON report", (), exit_code)
    codes = document.get("codes")
    return (document.get("verdict"), tuple(codes) if isinstance(codes, list) else (),
            exit_code)


def reference(argv: list[str]) -> tuple:
    """This package's verifier, run in this process on ``argv``."""
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        exit_code = command.main(argv)
    return _report(buffer.getvalue().encode(), exit_code)


def other(checker: list[str], argv: list[str]) -> tuple:
    """The other verifier, as a separate process."""
    try:
        done = subprocess.run(checker + argv, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=120, check=False)
    except subprocess.TimeoutExpired:
        return ("timeout", (), None)
    return _report(done.stdout, done.returncode)


def sweep(checker: list[str], routes: list[str], work: Path, jobs: int = 2,
          pairs: int = 0, rows: bool = False, command_line: bool = False) -> dict:
    """Every case of ``routes``, ``pairs`` cases of two faults for each route and, with
    ``rows``, every row vector (``v2_sweep.ROW_VECTORS``: pinned root, leaf, checkpoint, key
    file, route) with its own
    arguments and, with ``command_line``, every command-line case (``v2_cli_sweep``):
    ``{"cases": n, "differences": [...]}``."""
    manifest = load_manifest(VECTORS)
    vectors = {v["id"]: v for v in manifest}
    planned = []
    groups: dict[str, str] = {}     # case id: the history whose orders must be judged alike
    if command_line:
        planned += list(CLI.cases(manifest, VECTORS, work / "command-line"))
    if rows:
        for vector in W.vector_rows(manifest):
            planned.append((f"vector/{vector['id']}", text_args(vector, VECTORS) + ["--json"]))
    for route in routes:
        vector = vectors[W.ROUTES[route]]
        found = list(W.cases(route)) + (list(W.pairs(route, pairs)) if pairs else [])
        for number, case in enumerate(found):
            path = work / f"{route}-{number}.intoto.jsonl"
            path.write_bytes(case.get("receipt") or W.receipt(case["case"]))
            argv = [str(path)] + text_args(vector, VECTORS)[1:] + ["--json"]
            root = case["case"].get("_root")
            if root is not None:   # judged with this trusted root instead of the vector's
                root_path = work / f"{route}-{number}.root.json"
                root_path.write_bytes(root)
                argv[argv.index("--sigstore-root") + 1] = str(root_path)
            planned.append((case["id"], argv))
        # link faults not linked again, every kind of chain link, key-history faults,
        # chain-break faults and every order of the small key histories
        for number, case in enumerate(list(W.link_cases(route)) + list(W.chain_cases(route))
                                      + list(W.key_history_cases(route))
                                      + list(W.chain_break_cases(route))
                                      + list(W.p256_cases(route))
                                      + list(W.history_order_cases(route))
                                      + list(W.era_history_cases(route))):
            if "group" in case:
                groups[case["id"]] = case["group"]
            path = work / f"{route}-link-{number}.intoto.jsonl"
            path.write_bytes(case["receipt"])
            argv = [str(path)] + text_args(vector, VECTORS)[1:] + ["--json"] + case["args"]
            for flag, data in case.get("files", {}).items():
                # a list: the flag given once for each file, in that order (AC-16, AC-17)
                for part, one in enumerate(data if isinstance(data, list) else [data]):
                    extra = work / f"{route}-link-{number}{flag}-{part}"
                    extra.write_bytes(one)
                    argv += [flag, str(extra)]
            for flag, value in case.get("set", {}).items():   # a value the case replaces
                if isinstance(value, bytes):
                    extra = work / f"{route}-link-{number}{flag}"
                    extra.write_bytes(value)
                    value = str(extra)
                if flag in argv:
                    argv[argv.index(flag) + 1] = value
                else:
                    argv += [flag, value]
            planned.append((case["id"], argv))
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        theirs = list(pool.map(lambda item: other(checker, item[1]), planned))
    differences = []
    judged: dict[str, tuple[set, set]] = {}
    for (case_id, argv), their in zip(planned, theirs):
        ours = reference(argv)
        if case_id in groups:
            mine, others = judged.setdefault(groups[case_id], (set(), set()))
            mine.add(ours)
            others.add(their)
        if ours != their:
            differences.append({"case": case_id,
                                "reference": {"verdict": ours[0], "codes": list(ours[1]),
                                              "exitCode": ours[2]},
                                "other": {"verdict": their[0], "codes": list(their[1]),
                                          "exitCode": their[2]}})
    for group, (mine, others) in sorted(judged.items()):
        if len(mine) > 1 or len(others) > 1:     # the order of the lines changed a verdict
            differences.append({"case": group, "orderDependent": {
                "reference": sorted([list(map(str, one)) for one in mine]),
                "other": sorted([list(map(str, one)) for one in others])}})
    return {"cases": len(planned), "differences": differences}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--checker", required=True,
                        help="the other verifier's command (an executable path)")
    parser.add_argument("--route", action="append", choices=sorted(W.ROUTES),
                        help="a passing route to start from (repeatable; default all)")
    parser.add_argument("--pairs", type=int, default=0,
                        help="cases of two faults at once for each route (default 0)")
    parser.add_argument("--jobs", type=int, default=2,
                        help="processes of the other verifier at once (default 2)")
    parser.add_argument("--rows", action="store_true",
                        help="also every row vector (v2_sweep.ROW_VECTORS), with its own "
                             "arguments")
    parser.add_argument("--command-line", action="store_true",
                        help="also every command-line case (v2_cli_sweep): each input "
                             "missing, twice, malformed, for another tree or repository")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)
    # --command-line alone judges only the command-line cases; --route adds a route.
    routes = args.route or ([] if args.command_line else list(W.ROUTES))
    work = Path(tempfile.mkdtemp(prefix="ztip-differential-"))
    try:
        result = sweep([args.checker], routes, work, jobs=args.jobs, pairs=args.pairs,
                       rows=args.rows, command_line=args.command_line)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for item in result["differences"]:
            ours, theirs = item["reference"], item["other"]
            print(f"{item['case']}: reference {ours['verdict']} {','.join(ours['codes'])} "
                  f"exit {ours['exitCode']} | other {theirs['verdict']} "
                  f"{','.join(theirs['codes'])} exit {theirs['exitCode']}")
        print(f"{result['cases']} cases, {len(result['differences'])} differences")
    return 1 if result["differences"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
