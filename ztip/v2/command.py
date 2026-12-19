"""``ztip verify-receipt``: verify a ZTIP 2.0 receipt offline.

    ztip verify-receipt RECEIPT --plane-id URN \\
        --plane-key FILE --plane-key-id ALGORITHM:SHA256:<hex> \\
        --repository NAME --repository-uri URI [--repository-id ID] \\
        [--contract FILE ...] [--tree HEX] [--commit HEX] \\
        [--witness-key FILE --witness-key-id ALGORITHM:SHA256:<hex>] \\
        [--sigstore-root FILE] [--sigstore-test-instance] [--revocations FILE] [--revocation-max-age DAYS] \\
        [--check-output ID=FILE ...] [--other-receipt FILE ...] \\
        [--previous-receipt FILE] [--key-history FILE ...] [--anchor-receipt FILE ...] \\
        [--now TIME] [--partial] [--json] [--debug]

It reads only the files it is given, never the network, and writes nothing but
its report to standard output (errors to standard error). The trust anchors are
explicit: the plane's acceptance key file and the key id written down apart
from the plane (the file must be that key), the plane id, and the repository
being judged.

Exit codes. 0 means ACCEPTED and nothing else, ever:

  0   ACCEPTED        every rule held and nothing was left unchecked
  1   REFUSED         some rule refused, or the plane or the issuer said FAILED
  3   INCOMPLETE      something that must be checked was not (an input was not
                      given, or a route this verifier cannot check yet)
  4   PARTIAL         only what may be left out offline was not checked: the
                      revocation list, or anything else when --partial was given
                      (a full pass is not changed by --partial)
  5   internal error  the verifier failed, or its report could not be written
                      or flushed to standard output (a full device, a closed
                      pipe, a closed stream); no verdict (--debug shows why)
  6   bad input       something the auditor supplied about themselves is
                      wrong: a flag (unknown, abbreviated, repeated, malformed,
                      missing), an argument before -- that begins with - and is
                      no flag, a path that is not a regular file, an anchor
                      file (key, trusted root) that cannot be used; also -h,
                      --help and --version, which print and exit 6

Exit 2 is never given: it is what a runtime's fatal error or a usage error of a
common argument parser gives, so a reader takes it as an internal error.

Under --json, -h, --help and --version still print plain text (and exit 6);
every other exit under --json prints one JSON object. No behaviour depends on a
docstring or an assert: the command works the same under python -OO.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import traceback
from datetime import datetime, timedelta, timezone
from typing import Any

try:
    import fcntl
except ImportError:     # not a POSIX system: no descriptor flags to read
    fcntl = None

from . import identifiers
from .certificates import trusted_root_problem
from .display import show
from .guard import member
from .limits import (
    SHA1_HEX_LENGTH,
    SHA256_HEX_LENGTH,
    MAX_REVOCATION_AGE_DAYS,
    MIN_REVOCATION_MAX_AGE_DAYS,
    NUMERIC_ID_MAX_DIGITS,
    NOW_FIRST_YEAR,
    NOW_LAST_YEAR,
    MAX_CONTRACT_BYTES,
    MAX_KEY_FILE_BYTES,
    MAX_KEY_HISTORY_BYTES,
    MAX_OUTPUT_BYTES,
    MAX_RECEIPT_BYTES,
    MAX_REVOCATION_BYTES,
    MAX_TRUSTED_ROOT_BYTES,
)
from .model import JudgedRepository, TrustAnchors
from .rules import DEFAULT_REVOCATION_MAX_AGE, parse_time
from .signatures import KeyFormatError, is_key_id, key_id, load_public_key
from .statements import ROUTE_PUBLIC_GOOD
from .verify import (
    EXIT_BAD_INPUT,
    EXIT_INTERNAL_ERROR,
    as_json,
    as_text,
    verify_receipt,
)

_HEX_OBJECT = re.compile(r"[0-9a-f]{%d}|[0-9a-f]{%d}" % (SHA1_HEX_LENGTH, SHA256_HEX_LENGTH))
_DIGITS = re.compile(r"[0-9]{1,%d}" % NUMERIC_ID_MAX_DIGITS)
_DAYS = re.compile(r"[0-9]{1,%d}" % len(str(MAX_REVOCATION_AGE_DAYS)))
#: A plane id as the plane writes it (verifier.md, Inputs): anything else is bad input.
_PLANE_ID = re.compile(r"urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


PROG = "ztip verify-receipt"
#: The parser's description. A constant, never read from a docstring: under
#: ``python -OO`` docstrings are None.
DESCRIPTION = "ztip verify-receipt: verify a ZTIP 2.0 receipt offline."


class BadInput(Exception):
    """An input the command cannot use; exit code 6. Its message may hold raw
    values (paths, flag values): it is escaped once, by the one output function,
    when it is printed."""


class _Parser(argparse.ArgumentParser):
    """argparse that never exits by itself: every error is bad input."""

    def error(self, message: str):  # type: ignore[override]
        raise BadInput(message)

    def exit(self, status: int = 0, message: str | None = None):  # type: ignore[override]
        raise BadInput(message or "the arguments stopped the parser")


class OnceFlag(argparse.Action):
    """A single-valued flag: given twice, even with the same value, is bad input."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            raise BadInput(f"{option_string} was given more than once; give it once")
        setattr(namespace, self.dest, values)


class OnceSwitch(argparse.Action):
    """A switch: given twice is bad input."""

    def __init__(self, option_strings, dest, **kwargs):
        super().__init__(option_strings, dest, nargs=0, default=False, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest):
            raise BadInput(f"{option_string} was given more than once; give it once")
        setattr(namespace, self.dest, True)


class AppendFlag(argparse._AppendAction):
    """A repeatable flag (``--contract``, ``--check-output``, ``--other-receipt``,
    ``--anchor-receipt``, ``--key-history``)."""


class _Help(argparse.Action):
    """``-h``/``--help`` (and ``--version``) only mark what to print: it is printed once
    every argument is read, so an argument the command line cannot be read with is bad
    input beside it (VF-15)."""

    def __init__(self, option_strings, dest, **kwargs):
        super().__init__(option_strings, dest, nargs=0, default=argparse.SUPPRESS, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        namespace.print_help = True


class _Version(_Help):
    def __call__(self, parser, namespace, values, option_string=None):
        namespace.print_version = True


#: The flags that print and stop.
PRINTING = ("-h", "--help", "--version")


def _version() -> str:
    try:
        from importlib.metadata import version
        return version("ztip")
    except Exception:   # not installed as a distribution: say so, never fail
        return "(version unknown)"


def build_parser() -> argparse.ArgumentParser:
    """The command's own parser: no abbreviations, no repeats of single-valued
    flags, help and version exit 6, every error is :class:`BadInput`."""
    p = _Parser(prog=PROG, add_help=False, allow_abbrev=False,
                description=DESCRIPTION,
                epilog="exit codes: 0 accepted (and nothing else), 1 refused, 3 incomplete, "
                       "4 partial, 5 internal error, 6 bad input (also after -h, --help, "
                       "--version); 2 is never given",
                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-h", "--help", action=_Help, help="print this help and exit 6")
    p.add_argument("--version", action=_Version, help="print the version and exit 6")
    p.add_argument("file", metavar="RECEIPT", nargs="?", default=None,
                   help="the receipt file (.intoto.jsonl); after --, a name that begins with -")
    once = {"action": OnceFlag, "default": None}
    p.add_argument("--plane-id", required=True, help="the plane the verifier trusts "
                                                     "(urn:uuid:...)", **once)
    p.add_argument("--plane-key", required=True, metavar="FILE",
                   help="the plane's acceptance public key (PEM, or base64 of 32 bytes)", **once)
    p.add_argument("--plane-key-id", required=True, metavar="ALGORITHM:SHA256:HEX",
                   help="the acceptance key's id, written down apart from the plane", **once)
    p.add_argument("--repository", required=True, metavar="NAME",
                   help="the repository being judged, owner/name", **once)
    p.add_argument("--repository-uri", required=True, metavar="URI",
                   help="the repository's address, as the contract names it", **once)
    p.add_argument("--repository-id", metavar="ID", help="the platform's numeric repository id "
                                                         "(needed at level 2)", **once)
    p.add_argument("--contract", action=AppendFlag, default=[], metavar="FILE",
                   help="a contract version, the exact bytes the plane serves (repeatable)")
    p.add_argument("--tree", metavar="HEX", help="the tree being judged, computed from your "
                                                 "own clone (git rev-parse COMMIT^{tree})",
                   **once)
    p.add_argument("--commit", metavar="HEX", help="level 2: a commit you hold whose tree is "
                                                   "the tree being judged (optional)", **once)
    p.add_argument("--witness-key", metavar="FILE",
                   help="the plane's level-2 witness public key (plane-witnessed route)", **once)
    p.add_argument("--witness-key-id", metavar="ALGORITHM:SHA256:HEX",
                   help="the witness key's id, written down apart from the plane", **once)
    p.add_argument("--sigstore-root", metavar="FILE",
                   help="the public-good Sigstore trusted root (trusted_root.json), fetched on "
                        "an online machine and carried in; only compared with the pinned "
                        "one, never trusted on its own", **once)
    p.add_argument("--sigstore-test-instance", action=OnceSwitch,
                   help="for the vectors only: also pin the test-only stand-in instance whose "
                        "private keys are published; never for a real receipt")
    p.add_argument("--revocations", metavar="FILE",
                   help="the plane's signed revocation list; without it the verdict is at "
                        "best PARTIAL", **once)
    p.add_argument("--revocation-max-age", metavar="DAYS",
                   help="the oldest revocation list, in whole days at the verifier's clock, "
                        "that counts (default 7); an older one gives PARTIAL", **once)
    p.add_argument("--check-output", action=AppendFlag, default=[], metavar="ID=FILE",
                   help="a kept check output, to compare with its digest (repeatable)")
    p.add_argument("--other-receipt", action=AppendFlag, default=[], metavar="FILE",
                   help="another receipt for the same tree and repository (repeatable)")
    p.add_argument("--previous-receipt", metavar="FILE",
                   help="the receipt holding the repository's previous acceptance, the one "
                        "this acceptance's chain link names; without it the link is not "
                        "checked and the verdict is at best PARTIAL", **once)
    p.add_argument("--key-history", action=AppendFlag, default=[], metavar="FILE",
                   help="the plane's key history: its key-change entries and chain breaks, "
                        "one file for each era (repeatable), walked from --plane-key"),
    p.add_argument("--anchor-receipt", action=AppendFlag, default=[], metavar="FILE",
                   help="a receipt on the anchoring path of an acceptance signed by a retired "
                        "key, up to the acceptance its key change's fork marker names; "
                        "without the whole path the verdict is at best PARTIAL (repeatable)")
    p.add_argument("--now", metavar="TIME",
                   help="the verifier's clock, RFC 3339 UTC (default: this machine's clock)",
                   **once)
    p.add_argument("--partial", action=OnceSwitch,
                   help="accept an offline partial verdict: what was not given is listed, "
                        "and an otherwise incomplete verdict is reported as partial; a full "
                        "pass is not changed")
    p.add_argument("--json", action=OnceSwitch, help="print the report as JSON")
    p.add_argument("--debug", action=OnceSwitch,
                   help="on an internal error, print the traceback to standard error")
    return p


def add_parser(sub: Any) -> None:
    """List the command under ``ztip``; ``ztip.cli.main`` hands every call that
    starts with ``verify-receipt`` to :func:`main`, which uses its own parser."""
    sub.add_parser(
        "verify-receipt", add_help=False,
        help="verify a ZTIP 2.0 signed receipt offline (exit 0 accepted and nothing else, "
             "1 refused, 3 incomplete, 4 partial, 5 internal error, 6 bad input); "
             "ztip verify-receipt --help for its flags")


def _read(path: str, cap: int, what: str, *, over_cap_ok: bool = False) -> bytes:
    """At most ``cap`` + 1 bytes of a regular file: a file over its cap is never
    read whole. The path must name a regular file after symbolic links are
    followed; it is opened without blocking (a FIFO, a socket, a directory, a
    device or a broken link is bad input, and nothing waits for a writer)."""
    shown = repr(path)   # escaped once, when the message is printed
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            raise BadInput(f"the {what} {shown} is not a regular file")
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOCTTY", 0)
                     | getattr(os, "O_CLOEXEC", 0))
    except OSError as exc:
        raise BadInput(f"cannot read the {what} {shown}: {exc.strerror or exc}") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise BadInput(f"the {what} {shown} is not a regular file")
        chunks, left = [], cap + 1
        while left > 0:
            chunk = os.read(fd, min(left, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            left -= len(chunk)
    except OSError as exc:
        raise BadInput(f"cannot read the {what} {shown}: {exc.strerror or exc}") from exc
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if len(data) > cap and not over_cap_ok:
        raise BadInput(f"the {what} {shown} is over the cap of {cap} bytes")
    return data


def _key(path: str, pinned: str | None, what: str) -> bytes:
    if not is_key_id(pinned):
        raise BadInput(f"the {what} id must be ed25519:SHA256: or ecdsa-p256:SHA256: and "
                       "64 lowercase hex characters")
    try:
        raw = load_public_key(_read(path, MAX_KEY_FILE_BYTES, f"{what} file"))
    except KeyFormatError as exc:
        raise BadInput(f"the {what} file {path!r}: {exc}") from exc
    if key_id(raw) != pinned:
        raise BadInput(f"the {what} file {path!r} is {key_id(raw)}, not the key {pinned} "
                       "written down apart from the plane")
    return raw


#: Every flag that takes a value (VF-15).
VALUE_FLAGS = ("--plane-id", "--plane-key", "--plane-key-id", "--repository", "--repository-uri",
               "--repository-id", "--contract", "--tree", "--commit", "--witness-key",
               "--witness-key-id", "--sigstore-root", "--revocations", "--revocation-max-age",
               "--check-output", "--other-receipt", "--previous-receipt", "--key-history",
               "--anchor-receipt", "--now")
#: The years ``--now`` may name (VF-15).
NOW_YEARS = (NOW_FIRST_YEAR, NOW_LAST_YEAR)


def check_values(argv: list[str]) -> None:
    """VF-15: a flag's value is never empty, and a value given as its own argument never
    begins with ``-`` (it would be read as a flag): ``--flag=VALUE`` carries one that does.
    Raises :class:`BadInput`; a flag left without any value is the parser's to report."""
    for at, token in enumerate(argv):
        name, equals, value = token.partition("=")
        if not member(name, VALUE_FLAGS):
            continue
        if not equals:
            following = argv[at + 1:at + 2]
            if not following:
                continue
            value = following[0]
            if value.startswith("-"):
                raise BadInput(f"{name} needs a value; a value that begins with - is given "
                               f"as {name}=VALUE")
        if not value:
            raise BadInput(f"{name} needs a value; an empty one is not a value")


#: Every switch (VF-15), and the flags that print and stop.
SWITCHES = ("--sigstore-test-instance", "--partial", "--json", "--debug", "-h", "--help",
            "--version")


def split_options(argv: list[str]) -> tuple[list[str], list[str]]:
    """VF-15: ``--`` ends the options. The arguments before the first ``--`` and those after
    it; every argument after it is a receipt, whatever it begins with."""
    if "--" in argv:
        at = argv.index("--")
        return argv[:at], argv[at + 1:]
    return list(argv), []


def check_flags(options: list[str]) -> None:
    """VF-15: before ``--`` an argument that begins with ``-`` is a flag, and one that is no
    flag of the table (``-``, ``-1``, ``-1.5``, ``-x``) is bad input, never a receipt.
    :func:`check_values` has already refused a separate value that begins with ``-``."""
    for token in options:
        if token.startswith("-") and not member(token.partition("=")[0],
                                                VALUE_FLAGS + SWITCHES):
            raise BadInput(f"{show(token, limit=80)} is not a flag; a receipt whose name "
                           "begins with - is given after --")


def ends_empty(argv: list[str], after: list[str]) -> None:
    """VF-15: exactly one argument follows ``--``; nothing after it is bad input."""
    if "--" in argv and not after:
        raise BadInput("nothing follows --; the receipt file follows it")


def one_receipt(args: argparse.Namespace, after: list[str], *, needed: bool = True) -> None:
    """The receipt: the one argument that is no flag, before or after ``--``. A second is bad
    input; none is bad input when ``needed``."""
    receipts = ([args.file] if args.file is not None else []) + list(after)
    if not receipts and needed:
        raise BadInput("no receipt file was given")
    if len(receipts) > 1:
        raise BadInput("a second receipt file was given; give one receipt")
    args.file = receipts[0] if receipts else None


def gather(args: argparse.Namespace) -> dict:
    """Every input, read and checked; raises :class:`BadInput` for anything the
    auditor supplied about themselves. Anything about the receipt, the contracts,
    the revocation list, the check outputs or the other receipts (their content
    and their size) is judged by the rules instead: REFUSED, never bad input."""
    if not _PLANE_ID.fullmatch(args.plane_id):
        raise BadInput("--plane-id is not urn:uuid: and a UUID in lower-case hexadecimal")
    if not identifiers.is_valid("repository", args.repository):
        raise BadInput("--repository is not a repository name (identifiers: repositoryName)")
    if not identifiers.is_valid("https_uri", args.repository_uri):
        raise BadInput("--repository-uri is not an https address (identifiers: httpsUri)")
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
        problem = trusted_root_problem(roots[ROUTE_PUBLIC_GOOD])
        if problem:
            raise BadInput(f"the Sigstore trusted root {args.sigstore_root!r} is not in the "
                           f"form the verifier reads (VF-5): {problem}")
    try:
        anchors = TrustAnchors(plane_key=plane_key, witness_key=witness_key,
                               sigstore_roots=roots,
                               sigstore_test_instance=bool(args.sigstore_test_instance))
    except ValueError as exc:
        raise BadInput(str(exc)) from exc
    for flag, value, pattern in (("--tree", args.tree, _HEX_OBJECT),
                                 ("--commit", args.commit, _HEX_OBJECT),
                                 ("--repository-id", args.repository_id, _DIGITS)):
        if value is not None and not pattern.fullmatch(value):
            raise BadInput(f"{flag} {value!r} is not well formed")
    max_age = DEFAULT_REVOCATION_MAX_AGE
    if args.revocation_max_age is not None:
        if not _DAYS.fullmatch(args.revocation_max_age) \
                or not MIN_REVOCATION_MAX_AGE_DAYS <= int(args.revocation_max_age) \
                <= MAX_REVOCATION_AGE_DAYS:
            raise BadInput(f"--revocation-max-age {args.revocation_max_age!r} is not a "
                           f"whole number of days from {MIN_REVOCATION_MAX_AGE_DAYS} to "
                           f"{MAX_REVOCATION_AGE_DAYS}")
        max_age = timedelta(days=int(args.revocation_max_age))
    if args.now is not None:
        now = parse_time(args.now)
        if now is None:
            raise BadInput("--now must be RFC 3339 UTC with a Z suffix")
        if not NOW_YEARS[0] <= now.year <= NOW_YEARS[1]:
            raise BadInput(f"--now must name a time in the years {NOW_YEARS[0]} to "
                           f"{NOW_YEARS[1]}")
    else:
        now = datetime.now(timezone.utc)
    outputs = {}
    for item in args.check_output:
        check_id, sep, path = item.partition("=")
        if not sep or not check_id or not path:
            raise BadInput(f"--check-output {item!r} is not ID=FILE")
        if check_id in outputs:
            raise BadInput(f"--check-output names {check_id!r} twice")
        outputs[check_id] = _read(path, MAX_OUTPUT_BYTES, "check output", over_cap_ok=True)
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
        "revocation_max_age": max_age,
        "outputs": outputs or None,
        "other_receipts": [_read(path, MAX_RECEIPT_BYTES, "other receipt", over_cap_ok=True)
                           for path in args.other_receipt],
        "previous_receipt": (_read(args.previous_receipt, MAX_RECEIPT_BYTES, "previous receipt",
                                   over_cap_ok=True) if args.previous_receipt else None),
        "key_history": ([_read(path, MAX_KEY_HISTORY_BYTES, "key history", over_cap_ok=True)
                         for path in args.key_history] if args.key_history else None),
        "anchor_receipts": [_read(path, MAX_RECEIPT_BYTES, "anchoring receipt",
                                  over_cap_ok=True) for path in args.anchor_receipt],
        "now": now,
        "partial": args.partial,
    }


def _fixed(verdict: str, code: int, error: str) -> dict:
    return {"verdict": verdict, "exitCode": code, "error": error}


class OutputFailed(Exception):
    """Standard output could not be written or flushed: exit 5, never a verdict."""


def _out(text: str) -> None:
    """Write ``text`` to standard output and flush it; any failure (no stream, a
    full device, a closed pipe, a closed file) is :class:`OutputFailed`."""
    stream = sys.stdout
    if stream is None:
        raise OutputFailed("there is no standard output")
    try:
        stream.write(text)
        stream.flush()
    except Exception as exc:   # OSError, BrokenPipeError, ValueError (closed), others
        raise OutputFailed(type(exc).__name__) from exc


def _err(text: str) -> None:
    """Write a line to standard error, best effort: a failure there never changes
    the exit code, and leaves nothing behind for the interpreter to flush."""
    stream = sys.stderr
    if stream is None:
        return
    try:
        stream.write(text + "\n")
        stream.flush()
    except Exception:
        _silence(stream)


def _silence(stream: Any) -> None:
    """Point a failed stream's descriptor at the null device, so that the
    interpreter's own flush at exit cannot fail and change the exit code."""
    try:
        fd = stream.fileno()
    except Exception:   # not a real file (a test's stand-in): nothing to redirect
        return
    try:
        null = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(null, fd)
        finally:
            os.close(null)
    except OSError:
        pass


def _stdout_missing() -> bool:
    """Whether standard output is closed or missing before anything runs. It is an output
    failure whatever the verdict would have been (exit 5), even where nothing would be
    written to it, as after bad input in text mode (verifier.md, exit codes). The null
    device opened for reading and writing counts as closed: it is what some runtimes put
    on a closed descriptor, so a verifier cannot tell the two apart, and every verifier
    gives the same exit for both."""
    stream = sys.stdout
    if stream is None:
        return True
    try:
        fd = stream.fileno()
    except Exception:   # not a real file (a test's stand-in): it is open
        return False
    try:
        info = os.fstat(fd)
    except OSError:
        return True
    return _is_null_read_write(fd, info)


def _is_null_read_write(fd: int, info: os.stat_result) -> bool:
    """True when ``fd`` is the null device, opened for reading and writing."""
    if fcntl is None or not stat.S_ISCHR(info.st_mode):
        return False
    try:
        null = os.stat(os.devnull)
        mode = fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE
    except OSError:
        return False
    return stat.S_ISCHR(null.st_mode) and info.st_rdev == null.st_rdev and mode == os.O_RDWR


def _output_failed(debug: bool) -> int:
    if debug:
        try:
            traceback.print_exc(file=sys.stderr)
        except Exception:
            pass
    _silence(sys.stdout)
    _err("ERROR  internal error: the report could not be written to standard output; "
         "no verdict")
    return EXIT_INTERNAL_ERROR


def main(argv: list[str]) -> int:
    """Run the command on the arguments after ``verify-receipt``. Never raises:
    any unexpected error, and any failure to write or flush standard output, is
    the fixed internal-error result (exit 5)."""
    argv = list(argv)
    options = split_options(argv)[0]
    as_json_wanted = "--json" in options
    debug = "--debug" in options
    if _stdout_missing():
        _err("ERROR  internal error: standard output is closed; no verdict")
        return EXIT_INTERNAL_ERROR
    try:
        return _run(argv, as_json_wanted)
    except OutputFailed:
        return _output_failed(debug)
    except Exception:   # the one guard: no traceback, no verdict, a fixed result
        if debug:
            try:
                traceback.print_exc(file=sys.stderr)
            except Exception:
                pass
        _err("ERROR  internal error: the verifier failed and gave no verdict"
             + ("" if debug else " (run again with --debug to see why)"))
        try:
            if as_json_wanted:
                _out(json.dumps(_fixed("INTERNAL_ERROR", EXIT_INTERNAL_ERROR,
                                       "internal error"), indent=2) + "\n")
            else:
                _out("INTERNAL ERROR\n")
        except OutputFailed:
            return _output_failed(debug)
        return EXIT_INTERNAL_ERROR


def _run(argv: list[str], as_json_wanted: bool) -> int:
    try:
        options, after = split_options(argv)
        ends_empty(argv, after)
        check_values(options)
        check_flags(options)
        parser = build_parser()
        printing = any(member(token, PRINTING) for token in options)
        if printing:
            # what is missing is not asked for: help and version print whatever is missing
            for action in parser._actions:
                action.required = False
        args = parser.parse_args(options)
        one_receipt(args, after, needed=not printing)
        if printing:
            _out(parser.format_help() if getattr(args, "print_help", False)
                 else f"{PROG} {_version()}\n")
            return EXIT_BAD_INPUT
        inputs = gather(args)
    except BadInput as exc:
        text = show(exc, limit=1000)
        _err("ERROR  " + text)
        if as_json_wanted:
            _out(json.dumps(_fixed("BAD_INPUT", EXIT_BAD_INPUT, text), indent=2) + "\n")
        return EXIT_BAD_INPUT
    report = verify_receipt(**inputs)
    if args.json:
        _out(json.dumps(as_json(report), indent=2, sort_keys=False) + "\n")
    else:
        _out(as_text(report, receipt_name=args.file))
    return report.exit_code
