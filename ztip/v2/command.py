"""``ztip verify-receipt``: verify a ZTIP 2.0 receipt offline.

    ztip verify-receipt RECEIPT --plane-id URN \\
        --plane-key FILE --plane-key-id SHA256:<hex> \\
        --repository NAME --repository-uri URI [--repository-id ID] \\
        [--contract FILE ...] [--tree HEX] [--commit HEX] \\
        [--witness-key FILE --witness-key-id SHA256:<hex>] \\
        [--sigstore-root FILE] [--revocations FILE] \\
        [--check-output ID=FILE ...] [--other-receipt FILE ...] \\
        [--now TIME] [--partial] [--json]

It reads only the files it is given, never the network, and writes nothing but
its report to standard output (errors to standard error). The trust anchors are
explicit: the plane's acceptance key file and the key id written down apart
from the plane (the file must be that key), the plane id, and the repository
being judged.

Exit codes:

  0   ACCEPTED     every rule held and nothing was left unchecked
  1   REFUSED      some rule refused, or the plane or the issuer said FAILED
  2   bad input    a file could not be read, a key file is not the key its id
                   names, a flag is malformed
  3   INCOMPLETE   something that must be checked was not (an input was not
                   given, or a route this verifier cannot check yet)
  4   PARTIAL      only what may be left out offline was not checked: the
                   revocation list, or anything else when --partial was given
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from typing import Any

from .limits import (
    MAX_CONTRACT_BYTES,
    MAX_KEY_FILE_BYTES,
    MAX_OUTPUT_BYTES,
    MAX_RECEIPT_BYTES,
    MAX_REVOCATION_BYTES,
    MAX_TRUSTED_ROOT_BYTES,
)
from .model import JudgedRepository, TrustAnchors
from .rules import parse_time
from .signatures import KeyFormatError, is_key_id, key_id, load_public_key
from .statements import ROUTE_PUBLIC_GOOD
from .verify import EXIT_BAD_INPUT, acceptances_of, as_json, as_text, verify_receipt

_HEX_OBJECT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_DIGITS = re.compile(r"[0-9]{1,20}")


class BadInput(Exception):
    """An input the command cannot use; exit code 2."""


def add_parser(sub: Any) -> None:
    p = sub.add_parser(
        "verify-receipt",
        help="verify a ZTIP 2.0 signed receipt offline (exit 0 accepted, 1 refused, "
             "2 bad input, 3 incomplete, 4 partial)",
        description=__doc__.split("\n\n", 1)[0])
    p.add_argument("file", metavar="RECEIPT", help="the receipt file (.intoto.jsonl)")
    p.add_argument("--plane-id", required=True, help="the plane the verifier trusts (urn:uuid:...)")
    p.add_argument("--plane-key", required=True, metavar="FILE",
                   help="the plane's acceptance public key (PEM, or base64 of 32 bytes)")
    p.add_argument("--plane-key-id", required=True, metavar="SHA256:HEX",
                   help="the acceptance key's id, written down apart from the plane")
    p.add_argument("--repository", required=True, metavar="NAME",
                   help="the repository being judged, owner/name")
    p.add_argument("--repository-uri", required=True, metavar="URI",
                   help="the repository's address, as the contract names it")
    p.add_argument("--repository-id", metavar="ID", help="the platform's numeric repository id "
                                                         "(needed at level 2)")
    p.add_argument("--contract", action="append", default=[], metavar="FILE",
                   help="a contract version, the exact bytes the plane serves (repeatable)")
    p.add_argument("--tree", metavar="HEX", help="the tree being judged, computed from your "
                                                 "own clone (git rev-parse COMMIT^{tree})")
    p.add_argument("--commit", metavar="HEX", help="level 2: a commit you hold whose tree is "
                                                   "the tree being judged (optional)")
    p.add_argument("--witness-key", metavar="FILE",
                   help="the plane's level-2 witness public key (plane-witnessed route)")
    p.add_argument("--witness-key-id", metavar="SHA256:HEX",
                   help="the witness key's id, written down apart from the plane")
    p.add_argument("--sigstore-root", metavar="FILE",
                   help="the public-good Sigstore trusted root (trusted_root.json), fetched on "
                        "an online machine and carried in")
    p.add_argument("--revocations", metavar="FILE",
                   help="the plane's signed revocation list; without it the verdict is at "
                        "best PARTIAL")
    p.add_argument("--check-output", action="append", default=[], metavar="ID=FILE",
                   help="a kept check output, to compare with its digest (repeatable)")
    p.add_argument("--other-receipt", action="append", default=[], metavar="FILE",
                   help="another receipt for the same tree and repository (repeatable)")
    p.add_argument("--now", metavar="TIME",
                   help="the verifier's clock, RFC 3339 UTC (default: this machine's clock)")
    p.add_argument("--partial", action="store_true",
                   help="accept an offline partial verdict: what was not given is listed and "
                        "the verdict is PARTIAL, never ACCEPTED")
    p.add_argument("--json", action="store_true", help="print the report as JSON")
    p.set_defaults(func=run)


def _read(path: str, cap: int, what: str, *, over_cap_ok: bool = False) -> bytes:
    """At most ``cap`` + 1 bytes of a file: a file over its cap is never read whole."""
    try:
        with open(path, "rb") as handle:
            data = handle.read(cap + 1)
    except OSError as exc:
        raise BadInput(f"cannot read the {what} {path!r}: {exc.strerror or exc}") from exc
    if len(data) > cap and not over_cap_ok:
        raise BadInput(f"the {what} {path!r} is over the cap of {cap} bytes")
    return data


def _key(path: str, pinned: str | None, what: str) -> bytes:
    if not is_key_id(pinned):
        raise BadInput(f"the {what} id must be SHA256: and 64 lowercase hex characters")
    try:
        raw = load_public_key(_read(path, MAX_KEY_FILE_BYTES, f"{what} file"))
    except KeyFormatError as exc:
        raise BadInput(f"the {what} file {path!r}: {exc}") from exc
    if key_id(raw) != pinned:
        raise BadInput(f"the {what} file {path!r} is {key_id(raw)}, not the key {pinned} "
                       "written down apart from the plane")
    return raw


def gather(args: argparse.Namespace) -> dict:
    """Every input, read and checked; raises :class:`BadInput`."""
    plane_key = _key(args.plane_key, args.plane_key_id, "plane acceptance key")
    witness_key = None
    if args.witness_key or args.witness_key_id:
        if not (args.witness_key and args.witness_key_id):
            raise BadInput("--witness-key and --witness-key-id go together")
        witness_key = _key(args.witness_key, args.witness_key_id, "witness key")
    roots = {}
    if args.sigstore_root:
        roots[ROUTE_PUBLIC_GOOD] = _read(args.sigstore_root, MAX_TRUSTED_ROOT_BYTES,
                                         "Sigstore trusted root")
    try:
        anchors = TrustAnchors(plane_key=plane_key, witness_key=witness_key,
                               sigstore_roots=roots)
    except ValueError as exc:
        raise BadInput(str(exc)) from exc
    for flag, value, pattern in (("--tree", args.tree, _HEX_OBJECT),
                                 ("--commit", args.commit, _HEX_OBJECT),
                                 ("--repository-id", args.repository_id, _DIGITS)):
        if value is not None and not pattern.fullmatch(value):
            raise BadInput(f"{flag} {value!r} is not well formed")
    if args.now is not None:
        now = parse_time(args.now)
        if now is None:
            raise BadInput("--now must be RFC 3339 UTC with a Z suffix")
    else:
        now = datetime.now(timezone.utc)
    outputs = {}
    for item in args.check_output:
        check_id, sep, path = item.partition("=")
        if not sep or not check_id or not path:
            raise BadInput(f"--check-output {item!r} is not ID=FILE")
        if check_id in outputs:
            raise BadInput(f"--check-output names {check_id!r} twice")
        outputs[check_id] = _read(path, MAX_OUTPUT_BYTES, "check output")
    others, why = acceptances_of(
        [_read(path, MAX_RECEIPT_BYTES, "other receipt") for path in args.other_receipt],
        anchors)
    if why:
        raise BadInput(why)
    return {
        "receipt": _read(args.file, MAX_RECEIPT_BYTES, "receipt", over_cap_ok=True),
        "repository": JudgedRepository(args.repository, args.repository_uri, args.repository_id),
        "plane_id": args.plane_id,
        "anchors": anchors,
        "contracts": [_read(path, MAX_CONTRACT_BYTES, "contract", over_cap_ok=True)
                      for path in args.contract],
        "tree": args.tree,
        "commit": args.commit,
        "revocations": (_read(args.revocations, MAX_REVOCATION_BYTES, "revocation list",
                              over_cap_ok=True) if args.revocations else None),
        "outputs": outputs or None,
        "other_acceptances": others,
        "now": now,
        "partial": args.partial,
    }


def run(args: argparse.Namespace) -> int:
    try:
        inputs = gather(args)
    except BadInput as exc:
        text = str(exc)
        print("ERROR  " + (text if text.isprintable() else json.dumps(text)), file=sys.stderr)
        return EXIT_BAD_INPUT
    report = verify_receipt(**inputs)
    if args.json:
        print(json.dumps(as_json(report), indent=2, sort_keys=False))
    else:
        sys.stdout.write(as_text(report, receipt_name=args.file))
    return report.exit_code
