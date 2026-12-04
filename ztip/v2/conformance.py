"""``ztip conformance``: run an implementation under test over the normative vectors.

    ztip conformance --implementation TEMPLATE [--vectors DIR] [--route ROUTE ...]
                     [--jobs N] [--timeout SECONDS] [--json]

For every normative vector in the manifest of ``DIR`` (default ``vectors/v2``),
the runner starts the implementation once, with the receipt and the
``ztip verify-receipt`` flags the manifest gives (every path absolute) and
``--json``, and compares the verdict, the sorted reason codes and the exit code
with what the manifest expects. The template is split like a shell command line
and never run by a shell; the word ``{args}`` in it marks where the arguments go,
and without it they go at the end. The contract an implementation offers to be
testable is in ``docs/v2/conformance.md``.

Exit codes: 0 every vector that ran passed, and at least one ran; 1 a vector
differed; 2 bad input; 5 internal error.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import traceback
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from .display import show
from .guard import member

PROG = "ztip conformance"
DESCRIPTION = "ztip conformance: run an implementation under test over the ZTIP 2.0 vectors."
EXIT_PASSED = 0
EXIT_DIFFERS = 1
EXIT_BAD_INPUT = 2
EXIT_INTERNAL_ERROR = 5
EXIT_OF = {"ACCEPTED": 0, "REFUSED": 1, "INCOMPLETE": 3, "PARTIAL": 4}
ROUTES = ("gate-key", "plane-witnessed", "public-good", "github")
#: Flags whose value is a path in the vectors folder.
PATH_FLAGS = frozenset({"--plane-key", "--witness-key", "--sigstore-root", "--revocations",
                        "--other-receipt", "--contract"})
#: The most standard output read from one run of the implementation.
MAX_STDOUT = 4 * 1024 * 1024
DEFAULT_TIMEOUT = 60.0
MAX_JOBS = 16


class BadInput(Exception):
    """Something the caller gave cannot be used: exit 2."""


@dataclass(frozen=True)
class Result:
    vector: str
    route: str
    expected: tuple
    got: tuple | None
    problem: str

    @property
    def passed(self) -> bool:
        return not self.problem


def vector_args(vector: dict, folder: Path) -> list[str]:
    """The receipt and the flags of one vector, every path absolute, then ``--json``."""
    args = [str(folder / vector["receipt"])]
    for flag, value in vector["args"].items():
        if value is True:
            args.append(flag)
            continue
        for item in value if isinstance(value, list) else [value]:
            if member(flag, PATH_FLAGS):
                item = str(folder / item)
            elif flag == "--check-output":
                check_id, _, path = item.partition("=")
                item = f"{check_id}={folder / path}"
            args += [flag, item]
    return args + ["--json"]


def command_for(template: list[str], args: list[str]) -> list[str]:
    if "{args}" in template:
        at = template.index("{args}")
        return template[:at] + args + template[at + 1:]
    return template + args


def load_manifest(folder: Path) -> list[dict]:
    path = folder / "manifest.json"
    try:
        manifest = json.loads(path.read_text("utf-8"))
        vectors = manifest["vectors"]
        if not isinstance(vectors, list):
            raise TypeError("vectors is not a list")
        for vector in vectors:
            for name in ("id", "receipt", "args", "expect", "normative"):
                if name not in vector:
                    raise KeyError(name)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise BadInput(f"{path} is not a vector manifest ({type(exc).__name__}: {exc})")
    return vectors


def _expected(vector: dict) -> tuple:
    expect = vector["expect"]
    return (expect["verdict"], tuple(sorted(expect["codes"])), expect["exitCode"])


def run_one(vector: dict, folder: Path, template: list[str], timeout: float) -> Result:
    expected = _expected(vector)
    route = vector.get("route", "")
    command = command_for(template, vector_args(vector, folder))
    try:
        done = subprocess.run(command, cwd=folder, stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return Result(vector["id"], route, expected, None, f"no answer within {timeout:g} s")
    except OSError as exc:
        return Result(vector["id"], route, expected, None,
                      f"the implementation could not be started: {exc.strerror or exc}")
    out = done.stdout[:MAX_STDOUT]
    try:
        report = json.loads(out.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return Result(vector["id"], route, expected, (None, None, done.returncode),
                      "standard output is not one JSON object")
    verdict = report.get("verdict") if isinstance(report, dict) else None
    codes = report.get("codes") if isinstance(report, dict) else None
    if not member(verdict, EXIT_OF) or not isinstance(codes, list) \
            or not all(isinstance(c, str) for c in codes):
        return Result(vector["id"], route, expected,
                      (verdict if isinstance(verdict, str) else None, None, done.returncode),
                      "the JSON object has no verdict word and list of codes")
    got = (verdict, tuple(sorted(codes)), done.returncode)
    problems = []
    if got[0] != expected[0]:
        problems.append("verdict")
    if got[1] != expected[1]:
        problems.append("codes")
    if got[2] != expected[2]:
        problems.append("exit code")
    return Result(vector["id"], route, expected, got,
                  ("differs: " + ", ".join(problems)) if problems else "")


def run(template: list[str], folder: Path, *, routes: list[str] | None = None,
        jobs: int = 1, timeout: float = DEFAULT_TIMEOUT) -> list[Result]:
    vectors = [v for v in load_manifest(folder) if v["normative"] is True
               and (not routes or member(v.get("route"), routes))]
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        return list(pool.map(lambda v: run_one(v, folder, template, timeout), vectors))


def _shown(value: tuple | None) -> str:
    if value is None:
        return "(nothing)"
    verdict, codes, code = value
    codes_text = "?" if codes is None else "[" + ",".join(codes) + "]"
    return f"{show(verdict, 24) if verdict else '?'} {show(codes_text, 120)} exit {code}"


def as_text(results: list[Result], routes: list[str]) -> str:
    lines = []
    for r in results:
        lines.append(f"{'pass' if r.passed else 'DIFF'}  {r.vector}")
        lines.append(f"      expected {_shown(r.expected)}")
        if not r.passed:
            lines.append(f"      got      {_shown(r.got)}")
            lines.append(f"      {show(r.problem, 120)}")
    passed = sum(1 for r in results if r.passed)
    lines.append(f"summary: {passed} of {len(results)} normative vectors passed; routes: "
                 f"{', '.join(routes)}")
    return "\n".join(lines) + "\n"


def as_json(results: list[Result], routes: list[str]) -> dict:
    def triple(value):
        if value is None:
            return None
        verdict, codes, code = value
        return {"verdict": verdict, "codes": list(codes) if codes is not None else None,
                "exitCode": code}
    return {
        "passed": sum(1 for r in results if r.passed),
        "ran": len(results),
        "routes": routes,
        "results": [{"vector": r.vector, "route": r.route, "result":
                     "pass" if r.passed else "differs", "expected": triple(r.expected),
                     "got": triple(r.got), "problem": r.problem} for r in results],
    }


class _Parser(argparse.ArgumentParser):
    def error(self, message: str):  # type: ignore[override]
        raise BadInput(message)

    def exit(self, status: int = 0, message: str | None = None):  # type: ignore[override]
        raise BadInput(message or "the arguments stopped the parser")


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(prog=PROG, description=DESCRIPTION, allow_abbrev=False, add_help=False)
    p.add_argument("--implementation", required=True, metavar="TEMPLATE",
                   help="the command that runs the implementation under test; {args} marks "
                        "where the vector's arguments go (default: at the end)")
    p.add_argument("--vectors", default="vectors/v2", metavar="DIR",
                   help="the vectors folder holding manifest.json (default vectors/v2)")
    p.add_argument("--route", action="append", choices=ROUTES[:3], metavar="ROUTE",
                   help="run only the vectors of this route (repeatable): gate-key, "
                        "plane-witnessed, public-good")
    p.add_argument("--jobs", type=int, default=1, metavar="N",
                   help=f"vectors run at once, 1 to {MAX_JOBS} (default 1)")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, metavar="SECONDS",
                   help="the longest one run may take (default 60)")
    p.add_argument("--json", action="store_true", help="print the results as JSON")
    return p


def _out(text: str) -> None:
    stream = sys.stdout
    if stream is None:
        raise OSError("there is no standard output")
    stream.write(text)
    stream.flush()


def main(argv: list[str]) -> int:
    """Run the command on the arguments after ``conformance``. Never raises."""
    try:
        args = build_parser().parse_args(argv)
        template = shlex.split(args.implementation)
        if not template:
            raise BadInput("--implementation is empty")
        if not 1 <= args.jobs <= MAX_JOBS:
            raise BadInput(f"--jobs is 1 to {MAX_JOBS}")
        if not 0 < args.timeout <= 3600:
            raise BadInput("--timeout is 0 to 3600 seconds")
        folder = Path(args.vectors).resolve()
        routes = args.route or [r for r in ROUTES if r != "github"]
        results = run(template, folder, routes=args.route, jobs=args.jobs,
                      timeout=args.timeout)
        if not results:
            raise BadInput("no normative vector matched")
        if args.json:
            _out(json.dumps(as_json(results, routes), indent=2) + "\n")
        else:
            _out(as_text(results, routes))
        return EXIT_PASSED if all(r.passed for r in results) else EXIT_DIFFERS
    except BadInput as exc:
        try:
            sys.stderr.write("ERROR  " + show(exc, 400) + "\n")
        except Exception:
            pass
        return EXIT_BAD_INPUT
    except Exception:
        try:
            if os.environ.get("ZTIP_DEBUG"):
                traceback.print_exc(file=sys.stderr)
            sys.stderr.write("ERROR  internal error: the conformance run gave no result\n")
        except Exception:
            pass
        return EXIT_INTERNAL_ERROR


def reference_template() -> list[str]:
    """This package's own verifier, as an implementation under test."""
    return [sys.executable, "-m", "ztip.cli", "verify-receipt"]


__all__ = ["main", "run", "run_one", "Result", "vector_args", "command_for", "load_manifest",
           "reference_template", "EXIT_OF", "ROUTES"]
