#!/usr/bin/env python3
"""The mutant suite of the ZTIP 2.0 conformance vectors.

A mutant is one named breakage of the reference verifier. The suite applies one
mutant at a time to a temporary copy of the package, runs the conformance runner
(the unbroken one, from this repository) with the broken copy as the
implementation under test, and requires the runner to FAIL on the vectors named
as that mutant's proof. Before any mutant it runs the same vectors over an
unbroken copy, which must pass, so a failure is the mutant's doing.

    python scripts/v2-mutants.py [--scratch DIR] [--only NAME ...] [--list]

A breakage with no vector that shows it yet is listed under OPEN; the script
names each and exits 1 while there is one, so the hole cannot be overlooked.

Exit codes: 0 the runner failed on every mutant and nothing is open; 1 a mutant
survived, the unbroken copy did not pass, or a breakage is open; 2 bad input.
"""

from __future__ import annotations

import argparse
import shutil
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ztip.v2 import conformance  # noqa: E402

VECTORS = REPO_ROOT / "vectors" / "v2"
PACKAGE = REPO_ROOT / "ztip"
TIMEOUT_SECONDS = 60.0
TOTAL_SECONDS = 300.0
#: Starts the copy of the package in the folder given as its first argument.
STARTER = ("import runpy, sys; sys.path.insert(0, sys.argv.pop(1)); "
           "sys.argv[0] = 'ztip'; sys.argv.insert(1, 'verify-receipt'); "
           "runpy.run_module('ztip.cli', run_name='__main__')")


class BadMutant(Exception):
    """The mutant cannot be applied as written: its text is not there exactly once."""


@dataclass(frozen=True)
class Mutant:
    name: str
    what: str
    file: str
    old: str
    new: str
    #: The vectors that are this mutant's proof: the runner must fail on each.
    killed_by: tuple


def _both(name: str) -> tuple:
    return (f"settled-{name}-sha1", f"settled-{name}-sha256")


MUTANTS = (
    Mutant("keep-duplicate-members",
           "a member name given twice in one object is kept (the last one wins)",
           "ztip/v2/jsonio.py",
           "        if key in seen:\n"
           "            raise JSONFormatError(f\"duplicate member name {json.dumps(key)}\")\n",
           "        if key in seen:\n"
           "            seen[key] = value\n"
           "            continue\n",
           _both("member-duplicate")),
    Mutant("no-case-folding",
           "member names that are equal after case folding are kept side by side",
           "ztip/v2/jsonio.py",
           "        if key.casefold() in folded:\n",
           "        if False:\n",
           _both("member-case-folded")),
    Mutant("depth-limit-65",
           "nesting one level past the limit is read",
           "ztip/v2/jsonio.py",
           "    if depth > MAX_DEPTH:\n",
           "    if depth > MAX_DEPTH + 1:\n",
           _both("depth-one-past")),
    Mutant("first-signature-only",
           "only the first signature entry of a line is tried",
           "ztip/v2/signatures.py",
           "any(verify(raw, sig, message) for sig in sigs)]",
           "any(verify(raw, sig, message) for sig in sigs[:1])]",
           _both("second-signature")),
    Mutant("unescaped-display",
           "the text report shows values as they came",
           "ztip/v2/display.py",
           "    text = value if isinstance(value, str) else str(value)\n"
           "    pieces: list[str] = []\n",
           "    text = value if isinstance(value, str) else str(value)\n"
           "    return text\n"
           "    pieces: list[str] = []\n",
           _both("hostile-display")),
    Mutant("current-contract-last-listed",
           "the current contract is taken to be the last one the caller listed",
           "ztip/v2/model.py",
           "        if self.current_digest is not None:\n"
           "            return self.find(self.current_digest)\n",
           "        if self.versions:\n"
           "            return self.versions[-1]\n",
           _both("current-contract-listed-first")),
    Mutant("no-own-completion-failed",
           "the verdict does not add COMPLETION_FAILED for a failed completion itself",
           "ztip/v2/verdict.py",
           "    if R._get(ctx.completion, \"predicate\", \"result\") == \"FAILED\":\n"
           "        codes.append(C.COMPLETION_FAILED)\n",
           "    if False:\n"
           "        codes.append(C.COMPLETION_FAILED)\n",
           _both("completion-failed-own-code")),
    Mutant("plane-codes-unfiltered",
           "every code the plane's FAILED acceptance lists is copied into the verdict",
           "ztip/v2/verdict.py",
           "if R._member(c, C.ACCEPTANCE_REASON_CODES))",
           "if isinstance(c, str))",
           _both("plane-codes-filtered")),
)

#: Named breakages no vector shows yet: (name, what, why not yet).
OPEN = (
    ("certificate-payload-check-off",
     "the payload the Sigstore library verified is not compared with the envelope's",
     "needs a public-good vector whose bundle verifies another payload"),
)


def mutate(text: str, mutant: Mutant) -> str:
    if text.count(mutant.old) != 1:
        raise BadMutant(f"{mutant.name}: the text to break occurs {text.count(mutant.old)} "
                        f"times in {mutant.file}, not once")
    changed = text.replace(mutant.old, mutant.new)
    if changed == text:
        raise BadMutant(f"{mutant.name}: the breakage changes nothing")
    return changed


def prepare(folder: Path, mutant: Mutant | None) -> Path:
    """A copy of the package in ``folder`` (which must be empty), broken as ``mutant`` says."""
    shutil.copytree(PACKAGE, folder / "ztip", ignore=shutil.ignore_patterns("__pycache__"))
    if mutant is not None:
        target = folder / mutant.file
        target.write_text(mutate(target.read_text(encoding="utf-8"), mutant), encoding="utf-8")
    return folder


def run_against(copy: Path, only: list) -> list:
    template = [sys.executable, "-B", "-c", STARTER, str(copy)]
    return conformance.run(template, VECTORS, only=list(only), jobs=1,
                           timeout=TIMEOUT_SECONDS, total=TOTAL_SECONDS)


def proofs(mutants=MUTANTS) -> list:
    return sorted({vid for m in mutants for vid in m.killed_by})


def check(scratch: Path, mutants=MUTANTS) -> list:
    """Run the unbroken copy, then each mutant, one at a time. Returns the problems found."""
    problems = []
    with tempfile.TemporaryDirectory(prefix="unbroken-", dir=scratch) as folder:
        results = run_against(prepare(Path(folder), None), proofs(mutants))
        bad = [r.vector for r in results if not r.passed]
        if bad or not results:
            problems.append("the unbroken copy does not pass: " + ", ".join(bad or ["nothing ran"]))
    for mutant in mutants:
        with tempfile.TemporaryDirectory(prefix=mutant.name + "-", dir=scratch) as folder:
            results = run_against(prepare(Path(folder), mutant), list(mutant.killed_by))
            passed = [r.vector for r in results if r.passed]
            if passed or not results:
                problems.append(f"{mutant.name} survives: the runner passes "
                                + ", ".join(passed or ["nothing ran"]))
    return problems


def main(argv: list) -> int:
    parser = argparse.ArgumentParser(prog="v2-mutants.py", allow_abbrev=False,
                                     description="The mutant suite of the ZTIP 2.0 vectors.")
    parser.add_argument("--scratch", help="folder for the temporary copies (default: the "
                                          "system's temporary folder)")
    parser.add_argument("--only", action="append", default=[], metavar="NAME")
    parser.add_argument("--list", action="store_true")
    args = parser.parse_args(argv)
    names = {m.name for m in MUTANTS}
    unknown = [n for n in args.only if n not in names]
    if unknown:
        print("no such mutant: " + ", ".join(sorted(unknown)), file=sys.stderr)
        return 2
    chosen = tuple(m for m in MUTANTS if not args.only or m.name in args.only)
    if args.list:
        for m in chosen:
            print(f"{m.name}: {m.what}; killed by {', '.join(m.killed_by)}")
        for name, what, why in OPEN:
            print(f"{name}: {what}; OPEN, no vector yet ({why})")
        return 0
    scratch = Path(args.scratch) if args.scratch else Path(tempfile.gettempdir())
    if not scratch.is_dir():
        print("the scratch folder does not exist", file=sys.stderr)
        return 2
    problems = check(scratch, chosen)
    for line in problems:
        print(line)
    for name, what, why in OPEN:
        print(f"{name} is open: no vector shows it yet ({why})")
    print(f"{len(chosen) - sum(1 for p in problems if ' survives' in p)} of {len(chosen)} "
          f"mutants killed; {len(OPEN)} open")
    return 1 if problems or OPEN else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
