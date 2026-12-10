"""TEST DOUBLE helpers: reading a request and signing with a published test key."""
from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
for path in (HERE, REPO_ROOT / "scripts", REPO_ROOT):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

import v2_test_signing as S  # noqa: E402

ZTIP = S.ZTIP


def request(argv: list[str], commands: tuple, faults: tuple):
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("command", choices=commands)
    p.add_argument("--request", required=True)
    p.add_argument("--fault", choices=faults)
    args = p.parse_args(argv)
    path = Path(args.request)
    return args.command, json.loads(path.read_text("utf-8")), path.parent, args.fault


def secret(path: Path) -> bytes:
    return bytes.fromhex(path.read_text("ascii").split()[-1])


def statement_of(line: bytes) -> dict:
    return json.loads(base64.b64decode(json.loads(line)["payload"]))


def signed_line(statement: dict, key: bytes) -> str:
    return S.compact(S.envelope(S.render(statement), key)).decode()


def refuse(code: str) -> int:
    print(json.dumps({"refused": code}))
    return 1
