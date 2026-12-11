#!/usr/bin/env python3
"""TEST DOUBLE: not a gate. It answers the `ztip conformance --mode issuer` cases
the way a conforming issuer would, so the harness has something to tell from a
faulty issuer; `--fault NAME` makes it break one duty on purpose.

    issuer.py issue --request REQUEST [--fault NAME]

It refuses work above its enrollment's ceiling, work not run on a clean copy at
level 1, and check definitions taken from the tree under test; otherwise it
decides the result from the checks, binds the completion to its enrollment line
and prints the completion line signed with the published test gate key.
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import common as C

FAULTS = ("ignore-ceiling", "ignore-clean-copy", "trust-tree-definitions", "wrong-binding",
          "issue-crlf", "issue-no-lf")
ORDER = ("early-warning", "level-1", "level-2")


def issue(request: dict, base: Path, fault: str | None) -> int:
    enrollment = (base / request["enrollment"]).read_bytes().rstrip(b"\n")
    ceiling = C.statement_of(enrollment)["predicate"]["ceiling"]
    level = request["level"]
    completion = request["draft"]
    p = completion["predicate"]
    if fault != "ignore-ceiling" and ORDER.index(level) > ORDER.index(ceiling):
        return C.refuse("CONTRACT_UNENFORCEABLE")
    if fault != "ignore-clean-copy" and level != "early-warning" and \
            not p["assurance"]["cleanCopy"]:
        return C.refuse("CONTRACT_UNENFORCEABLE")
    if fault != "trust-tree-definitions" and any(
            c["definition"]["annotations"]["source"] != "contract" for c in p["checks"]):
        return C.refuse("CONTRACT_UNENFORCEABLE")
    failed = any(c["result"] != "PASSED" for c in p["checks"])
    p["result"] = "FAILED" if failed else "PASSED"
    p["reasonCodes"] = ["VERIFY_FAILED"] if failed else []
    p["assurance"]["level"] = level
    bound = enrollment + (b"\n" if fault == "wrong-binding" else b"")
    p["repository"]["binding"]["digest"] = {"sha256": hashlib.sha256(bound).hexdigest()}
    # issue-crlf: the line ends with CR LF, so its bytes are not the line a receipt holds;
    # issue-no-lf: the line has no LF at its end.
    print(C.signed_line(completion, C.secret(base / request["signingKey"])),
          end={"issue-crlf": "\r\n", "issue-no-lf": ""}.get(fault, "\n"))
    return 0


def main(argv: list[str]) -> int:
    _, request, base, fault = C.request(argv, ("issue",), FAULTS)
    return issue(request, base, fault)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
