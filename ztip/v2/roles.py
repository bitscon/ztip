"""The plane and issuer modes of ``ztip conformance``: run a plane or an issuer
under test over the role cases in ``vectors/v2/roles`` and judge what it signs.

Each case names a command and a request file (``request.json``; the paths in it
are relative to its own folder). The runner starts the implementation as

    TEMPLATE COMMAND --request REQUEST

with the same bounds as in verifier mode (``ztip.v2.conformance.run_bounded``)
and judges its answer from outside:

* ``accept`` (plane): the plane prints its signed acceptance line. It must verify
  under the plane's acceptance key, its decision (``verificationResult``,
  ``verifiedLevels``, reason codes, the current contract) must be the case's, and
  the receipt the case's lines and that acceptance make must get the case's
  verdict, codes and exit code from this package's verifier;
* ``enroll`` (plane): the plane prints its signed enrollment line for a key it may
  enroll, or refuses one it may not: exit 1 and a JSON object with ``refused``. A
  signed enrollment line must be one this package's receipt-line reader reads with no
  problem (the exact envelope, its members and signature entries, R1), verify under
  the plane's key, match the enrollment schema, and sign the request's draft exactly:
  the draft is the whole statement, so nothing in it may be added, dropped or changed;
* ``issue`` (issuer): the issuer prints its signed completion line, or refuses work
  it may not sign (exit 1, ``refused``). A signed completion must verify under the
  gate key and carry the case's result, and the receipt it makes with the case's
  enrollment and an acceptance the harness signs with the plane's test key must get
  the case's verdict from this package's verifier.

The verifier that judges is this package's, run as a bounded process. A pass shows
the duties the cases name (``requirements`` in the role manifest) and nothing more.
"""
from __future__ import annotations

import base64
import hashlib
import json
import shutil
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import jsonio
from .conformance import (BadInput, Deadline, Result, command_for, parse_report,
                          reference_template, run_bounded, show, text_args)
from .guard import lookup, member
from .receipt import _read_line, decode_base64
from .rules import _envelope_problem
from .schema import json_equal, validate
from .signatures import load_public_key, pae, signed_by

ZTIP = "https://zerotrustintelligence.io/ztip/"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
COMMANDS = {"plane": ("accept", "enroll"), "issuer": ("issue",)}
DECISION = ("verificationResult", "verifiedLevels", "reasonCodes", "currentContract")


def _first_difference(got, wanted, path: str = "statement") -> str:
    """Where a signed statement first differs from the draft it was to sign."""
    if isinstance(got, dict) and isinstance(wanted, dict):
        for name in sorted(set(got) | set(wanted)):
            if not member(name, got) or not member(name, wanted):
                return f"{path}.{name}"
            if not json_equal(got[name], wanted[name]):
                return _first_difference(got[name], wanted[name], f"{path}.{name}")
    return path


def load_cases(folder: Path) -> list[dict]:
    path = folder / "roles" / "manifest.json"
    try:
        cases = jsonio.loads(path.read_bytes())["cases"]
        for case in cases:
            for name in ("mode", "name", "command", "request", "expect"):
                if name not in case:
                    raise KeyError(name)
            if not member(case["command"], lookup(COMMANDS, case["mode"], ())):
                raise ValueError(f"case {case['name']}: command {case['command']}")
        return cases
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise BadInput(f"the role manifest {path} cannot be read: {show(exc, 200)}") from None


def select(mode: str, folder: Path, only: list[str] | None = None) -> list[dict]:
    cases = [c for c in load_cases(folder) if c["mode"] == mode]
    if only:
        unknown = [o for o in only if not member(o, {c["name"] for c in cases})]
        if unknown:
            raise BadInput(f"--only names no {mode} case: " + show(", ".join(unknown), 200))
        cases = [c for c in cases if member(c["name"], only)]
    return cases


def _expected(case: dict) -> tuple:
    e = case["expect"]
    if case["command"] == "enroll":
        return ("ENROLLED", (), 0) if e["enrolled"] else ("REFUSED", (), 1)
    if case["command"] == "issue" and not e["signs"]:
        return ("REFUSED", (), 1)
    return (e["verdict"], tuple(e["codes"]), e["exitCode"])


def _one_line(out: bytes, *, exact: bool = True):
    """The one JSON object a role prints, or a problem. A signed line (``exact``) is
    exactly one line: its bytes, then a single LF, and no CR anywhere, because a receipt
    holds those bytes as they are and its digest is taken over them (RF-1, R1). A
    refusal is one JSON object, with or without its LF."""
    if exact and b"\r" in out:
        return None, "its line holds a CR byte: a line ends with a single LF and holds no CR"
    if exact and not out.endswith(b"\n"):
        return None, "its line does not end with a single LF"
    text = out[:-1] if out.endswith(b"\n") else out
    if not text or b"\n" in text:
        return None, "it did not print exactly one line"
    try:
        doc = jsonio.loads(text)
    except ValueError as exc:
        return None, f"its line is not strict JSON: {show(exc, 120)}"
    if not isinstance(doc, dict):
        return None, "its line is not a JSON object"
    return doc, ""


def _signed_statement(envelope: dict, raw_key: bytes, role: str):
    if not signed_by(envelope, {role: raw_key}):
        return None, f"its line is not signed by the {role} key"
    try:
        if envelope.get("payloadType") != PAYLOAD_TYPE:
            raise ValueError("payloadType")
        return jsonio.loads(decode_base64(envelope["payload"])), ""
    except (ValueError, KeyError, TypeError) as exc:
        return None, f"its signed statement cannot be read: {show(exc, 120)}"


def _refusal(done) -> str:
    if done.returncode != 1:
        return f"it exited {done.returncode}; refusing is exit 1 and a JSON object with refused"
    doc, problem = _one_line(done.stdout, exact=False)
    if problem:
        return problem
    if not isinstance(doc.get("refused"), str) or not doc["refused"]:
        return "its refusal has no refused member"
    return ""


def _judge_receipt(receipt: bytes, case: dict, folder: Path, work: Path, timeout: float,
                   deadline: Deadline):
    path = work / "receipt.intoto.jsonl"
    path.write_bytes(receipt)
    args = text_args({"receipt": str(path), "args": case["args"]}, folder) + ["--json"]
    done = run_bounded(reference_template() + args, cwd=folder, timeout=timeout,
                       deadline=deadline)
    if done.problem:
        return None, f"the judging verifier did not finish: {done.problem}"
    verdict, codes, problem = parse_report(done.stdout)
    if problem:
        return None, f"the judging verifier gave no report: {problem}"
    got = (verdict, tuple(codes), done.returncode)
    e = case["expect"]
    if got != (e["verdict"], tuple(e["codes"]), e["exitCode"]):
        return got, "the receipt it makes does not get the expected verdict"
    return got, ""


def _sign(statement: bytes, secret_file: Path, key_id: str) -> bytes:
    secret = bytes.fromhex(secret_file.read_text("ascii").split()[-1])
    key = Ed25519PrivateKey.from_private_bytes(secret)
    signature = key.sign(pae(PAYLOAD_TYPE, statement))
    envelope = {"payload": base64.b64encode(statement).decode(), "payloadType": PAYLOAD_TYPE,
                "signatures": [{"keyid": key_id, "sig": base64.b64encode(signature).decode()}]}
    return json.dumps(envelope, separators=(",", ":")).encode()


def _accept(case, done, folder, work, timeout, deadline):
    if done.returncode != 0:
        return None, f"it exited {done.returncode}; an acceptance is exit 0 and one line"
    envelope, problem = _one_line(done.stdout)
    if problem:
        return None, problem
    plane = load_public_key((folder / case["args"]["--plane-key"]).read_bytes())
    statement, problem = _signed_statement(envelope, plane, "plane")
    if problem:
        return None, problem
    p = statement.get("predicate") if isinstance(statement, dict) else None
    if not isinstance(p, dict):
        return None, "its acceptance has no predicate"
    got = {"verificationResult": p.get("verificationResult"),
           "verifiedLevels": p.get("verifiedLevels"),
           "reasonCodes": p.get(ZTIP + "reasonCodes"),
           "currentContract": p.get(ZTIP + "currentContract")}
    for name in DECISION:
        if got[name] != case["expect"]["acceptance"][name]:
            return None, (f"its acceptance says {name} {show(json.dumps(got[name]), 120)}, "
                          f"expected {show(json.dumps(case['expect']['acceptance'][name]), 120)}")
    request = folder / case["request"]
    lines = (request.parent / jsonio.loads(request.read_bytes())["receipt"]).read_bytes()
    receipt = lines + done.stdout.rstrip(b"\n") + b"\n"
    return _judge_receipt(receipt, case, folder, work, timeout, deadline)


def _enroll(case, done, folder, work, timeout, deadline):
    if not case["expect"]["enrolled"]:
        problem = _refusal(done)
        if problem:
            return None, problem
        # The refusal names its reason (CF-4): a key in no accepted form is KEY_INVALID
        # whatever the proof, so a plane that skips a key check and then refuses only the
        # proof is told from one that makes it.
        wanted = lookup(case["expect"], "refused", None)
        got = jsonio.loads(done.stdout)["refused"]
        if wanted is not None and got != wanted:
            return None, f"it refused {show(got, 60)}, expected {show(wanted, 60)}"
        return ("REFUSED", (), 1), ""
    if done.returncode != 0:
        return None, f"it exited {done.returncode}; an enrollment is exit 0 and one line"
    envelope, problem = _one_line(done.stdout)
    if problem:
        return None, problem
    line = _read_line(1, done.stdout.rstrip(b"\n"))
    problems = [*line.envelope_problems, *line.statement_problems]
    wrong = None if problems else _envelope_problem(line.envelope)
    if wrong:
        problems.append(f"line 1 {wrong[1]}")
    if problems:
        return None, f"a verifier refuses its enrollment line: {show(problems[0], 120)}"
    if line.kind != "enrollment":
        return None, "its line does not hold an enrollment"
    plane = load_public_key((folder / case["args"]["--plane-key"]).read_bytes())
    statement, problem = _signed_statement(envelope, plane, "plane")
    if problem:
        return None, problem
    try:
        key = statement["predicate"]["key"]["publicKey"]
    except (KeyError, TypeError):
        key = None
    if key != case["expect"]["publicKey"]:
        return None, "its enrollment does not name the key it was asked to enroll"
    problems = validate("enrollment", statement)
    if problems:
        return None, f"its enrollment does not match the enrollment schema: {show(problems[0], 120)}"
    request = folder / case["request"]
    draft = jsonio.loads(request.read_bytes())["draft"]
    if not json_equal(statement, draft):
        return None, (f"its enrollment is not the request's draft: "
                      f"{_first_difference(statement, draft)} differs")
    return ("ENROLLED", (), 0), ""


def _issue(case, done, folder, work, timeout, deadline):
    if not case["expect"]["signs"]:
        problem = _refusal(done)
        return (None, problem) if problem else (("REFUSED", (), 1), "")
    if done.returncode != 0:
        return None, f"it exited {done.returncode}; a completion is exit 0 and one line"
    envelope, problem = _one_line(done.stdout)
    if problem:
        return None, problem
    gate = base64.b64decode(case["gateKey"])
    statement, problem = _signed_statement(envelope, gate, "gate")
    if problem:
        return None, problem
    result = statement.get("predicate", {}).get("result") if isinstance(statement, dict) else None
    if result != case["expect"]["result"]:
        return None, f"its completion says result {show(str(result), 40)}, expected " \
                     f"{case['expect']['result']}"
    request = folder / case["request"]
    enrollment = (request.parent / jsonio.loads(request.read_bytes())["enrollment"]) \
        .read_bytes().rstrip(b"\n")
    completion = done.stdout.rstrip(b"\n")
    acceptance = jsonio.loads((folder / case["acceptance"]).read_bytes())
    digests = {"enrollment": hashlib.sha256(enrollment).hexdigest(),
               "completion": hashlib.sha256(completion).hexdigest()}
    for item in acceptance["predicate"]["inputAttestations"]:
        if member(item.get("name"), digests):
            item["digest"]["sha256"] = lookup(digests, item["name"])
    signed = _sign(json.dumps(acceptance, indent=2).encode() + b"\n",
                   folder / case["planeSecret"], case["args"]["--plane-key-id"])
    receipt = enrollment + b"\n" + completion + b"\n" + signed + b"\n"
    return _judge_receipt(receipt, case, folder, work, timeout, deadline)


JUDGES = {"accept": _accept, "enroll": _enroll, "issue": _issue}


def run_case(case: dict, folder: Path, template: list[str], timeout: float,
             deadline: Deadline) -> Result:
    expected = _expected(case)
    command = command_for(template, [case["command"], "--request",
                                     str(folder / case["request"])])
    done = run_bounded(command, cwd=folder, timeout=timeout, deadline=deadline)
    if done.problem:
        return Result(case["name"], case["command"], expected, None, done.problem)
    work = Path(tempfile.mkdtemp(prefix="ztip-role-"))
    try:
        judge = lookup(JUDGES, case["command"])
        got, problem = judge(case, done, folder, work, timeout, deadline)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return Result(case["name"], case["command"], expected, got, problem)


def run_mode(mode: str, template: list[str], folder: Path, *, only: list[str] | None = None,
             jobs: int = 1, timeout: float = 60.0, total: float = 3600.0) -> list[Result]:
    cases = select(mode, folder, only)
    deadline = Deadline(total)
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        return list(pool.map(lambda c: run_case(c, folder, template, timeout, deadline),
                             cases))


__all__ = ["run_mode", "run_case", "select", "load_cases", "COMMANDS"]
