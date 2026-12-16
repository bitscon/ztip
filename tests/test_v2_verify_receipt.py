"""``ztip verify-receipt``: the offline receipt verifier's command.

Inputs as files and flags; the verdict (ACCEPTED, REFUSED, INCOMPLETE,
PARTIAL), the level, the route, the covered enforcement window, every rule's
result and everything not checked, in plain words and as JSON; documented exit
codes; no network; nothing written outside standard output; no exception on any
input. The legacy ``ztip verify`` is unchanged.
"""

import ast
import base64
import io
import json
import os
import random
import re
import signal
import subprocess
import sys
import zlib
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tests"))

from _v2_signed import S  # noqa: E402
from ztip import cli  # noqa: E402
from ztip.v2 import certificates, command, rules, verify  # noqa: E402
from ztip.v2.limits import MAX_RECEIPT_BYTES  # noqa: E402
from ztip.v2.receipt import parse  # noqa: E402

DOCS = REPO_ROOT / "docs" / "v2"


@contextmanager
def deadline(seconds):
    def expired(*_):
        raise TimeoutError(f"took longer than {seconds} s")
    old = signal.signal(signal.SIGALRM, expired)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)


class Files:
    """The verifier's input files for one case, in a folder of their own."""

    def __init__(self, folder: Path, case: dict, data: bytes | None = None, *,
                 revocations: bytes | None = S.revocation_list()):
        self.folder = folder
        self.case = case
        self.receipt = self.write("receipt.intoto.jsonl", data if data is not None
                                  else S.assemble(case))
        self.plane_key = self.write("plane.pem", S.public_pem(S.PLANE))
        self.witness_key = self.write("witness.pub",
                                      base64.b64encode(S.public(S.WITNESS)) + b"\n")
        self.root = self.write("trusted_root.json", S.trusted_root())
        self.contracts = [self.write(f"contract-{i}.json", c)
                          for i, c in enumerate(case["contracts"])]
        self.revocations = self.write("revocations.intoto.jsonl", revocations) \
            if revocations is not None else None

    def write(self, name: str, data: bytes) -> str:
        path = self.folder / name
        path.write_bytes(data)
        return str(path)

    def args(self, **changes) -> list[str]:
        flags = {
            "--plane-id": S.PLANE_ID,
            "--plane-key": self.plane_key,
            "--plane-key-id": S.key_id(S.PLANE),
            "--repository": S.REPO_NAME,
            "--repository-uri": S.REPO_URI,
            "--repository-id": S.REPO_ID,
            "--tree": self.case["tree"],
            "--witness-key": self.witness_key,
            "--witness-key-id": S.key_id(S.WITNESS),
            "--sigstore-root": self.root,
            "--sigstore-test-instance": True,
            "--revocations": self.revocations,
            "--now": self.case["now"],
        }
        flags.update(changes)
        out = ["verify-receipt", self.receipt]
        for flag, value in flags.items():
            if value is None:
                continue
            if value is True:
                out.append(flag)
            else:
                out.extend([flag, value])
        for contract in self.contracts:
            out.extend(["--contract", contract])
        return out


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err), deadline(60):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


def run_json(argv):
    code, out, err = run(argv + ["--json"])
    return code, (json.loads(out) if out else None), err


@pytest.fixture()
def level1(tmp_path):
    return Files(tmp_path, S.level1())


# -- exit codes, each documented and tested ------------------------------------------------------

def test_accepted_exits_0(level1):
    code, report, _ = run_json(level1.args())
    assert (code, report["verdict"]) == (0, "ACCEPTED"), report


def test_refused_exits_1(tmp_path):
    case = S.level1()
    files = Files(tmp_path, case, S.assemble(case, signers={"completion": (S.STRANGER,)}))
    code, report, _ = run_json(files.args())
    assert (code, report["verdict"], report["codes"]) == (1, "REFUSED", ["SIGNATURE_INVALID"])


@pytest.mark.parametrize("label,change", [
    ("missing receipt", {"receipt": "/nonexistent/receipt.jsonl"}),
    ("key id is another key's", {"--plane-key-id": S.key_id(S.STRANGER)}),
    ("key id malformed", {"--plane-key-id": "SHA256:abc"}),
    ("key id without its algorithm", {"--plane-key-id": "SHA256:" + "0" * 64}),
    ("key id of another algorithm", {"--plane-key-id": "ecdsa-p384:SHA256:" + "0" * 64}),
    ("key file is not a key", {"--plane-key": "README"}),
    ("tree malformed", {"--tree": "xyz"}),
    ("tree uppercase", {"--tree": "1813BE90555EBCE12F8C98E4D189F43FB0FDD99D"}),
    ("commit malformed", {"--commit": "12"}),
    ("repository id not digits", {"--repository-id": "12a"}),
    ("now not RFC 3339 UTC", {"--now": "2026-12-03 15:05:00"}),
    ("witness key without its id", {"--witness-key-id": None}),
    ("witness key is the plane key", {"--witness-key": "PLANE", "--witness-key-id":
                                      S.key_id(S.PLANE)}),
    ("check output not ID=FILE", {"--check-output": "lint"}),
    ("missing contract", {"--contract": "/nonexistent/contract.json"}),
    ("missing trust root", {"--sigstore-root": "/nonexistent/root.json"}),
])
def test_bad_input_exits_6(level1, label, change):
    change = dict(change)
    argv = level1.args(**{k: v for k, v in change.items()
                          if k not in ("receipt", "--contract")})
    if "receipt" in change:
        argv[1] = change["receipt"]
    if "--contract" in change:
        argv.extend(["--contract", change["--contract"]])
    if change.get("--plane-key") == "README":
        argv[argv.index("--plane-key") + 1] = str(REPO_ROOT / "README.md")
    if change.get("--witness-key") == "PLANE":
        argv[argv.index("--witness-key") + 1] = level1.plane_key
    code, out, err = run(argv)
    assert code == 6, (label, out, err)
    assert out == "" and err.startswith("ERROR"), label


def test_a_missing_required_flag_exits_6(level1):
    argv = level1.args()
    i = argv.index("--plane-id")
    del argv[i:i + 2]
    code, out, err = run(argv)
    assert code == 6 and out == "" and "--plane-id" in err


def test_an_other_receipt_not_signed_by_the_plane_is_refused(tmp_path, level1):
    """The other receipts are about the tree's history, not about
    the auditor's own inputs, so one that cannot count refuses (exit 1)."""
    case = S.level1()
    other = level1.write("other.jsonl", S.assemble(case, signers={"acceptance": (S.GATE,)}))
    code, out, err = run(level1.args(**{"--other-receipt": other}))
    assert code == 1 and err == "" and "other receipt 1" in out
    assert re.search(r"^R23 +REFUSED \[SIGNATURE_INVALID\]", out, re.M)


def test_incomplete_exits_3(tmp_path):
    files = Files(tmp_path, S.level2("github"))
    code, report, _ = run_json(files.args())
    assert (code, report["verdict"]) == (3, "INCOMPLETE")
    assert any("needs the timestamp-capable helper" in item["detail"]
               for item in report["notChecked"])


def test_without_the_tree_the_verdict_is_incomplete_and_partial_on_request(level1):
    assert run(level1.args(**{"--tree": None}))[0] == 3
    assert run(level1.args(**{"--tree": None, "--partial": True}))[0] == 4


def test_partial_exits_4_without_the_revocation_list(tmp_path):
    files = Files(tmp_path, S.level1(), revocations=None)
    code, report, _ = run_json(files.args())
    assert (code, report["verdict"]) == (4, "PARTIAL")
    assert report["notChecked"] == [{"rule": "R3", "detail": "revocation not checked: no "
                                                             "revocation list was given"}]


def test_the_exit_codes_are_documented():
    text = (DOCS / "verifier.md").read_text("utf-8")
    for verdict, code in verify.EXIT_CODES.items():
        assert re.search(rf"\| {code} \| `?{verdict}`? \|", text), verdict
    assert re.search(r"\| 6 \| bad input \|", text)
    assert not re.search(r"\| 2 \|", text)
    assert re.search(r"\| 5 \| internal error \|", text)
    # Read from the source, not __doc__: the command's tests also run under python -OO.
    doc = ast.get_docstring(ast.parse(Path(command.__file__).read_text("utf-8")))
    assert doc.count("ACCEPTED") == 2   # "0 means ACCEPTED", and the table


# -- what the report says ---------------------------------------------------------------------

def test_the_json_report_names_everything(level1):
    _, report, _ = run_json(level1.args())
    assert report["level"] == "level-1" and report["route"] == "gate key"
    assert report["plane"] == {"id": S.PLANE_ID, "acceptanceKey": S.key_id(S.PLANE)}
    assert report["timeVerified"] == "2026-12-03T15:04:43Z"
    assert report["tree"] == level1.case["tree"]
    assert report["enforcement"] == "covered"
    assert report["window"] == {"from": "2026-12-03T14:31:02Z", "to": "2026-12-03T15:04:40Z",
                                "seconds": 2018}
    assert [r["id"] for r in report["rules"]] == [r.id for r in rules.RULES]
    assert all(r["result"] == "ok" for r in report["rules"])
    assert report["signers"]["completion"] == "gate key " + S.key_id(S.GATE)
    assert report["notChecked"] == []
    assert "whether the checks test anything useful" in report["limits"]


def test_the_plain_report_says_the_same_in_words(level1):
    code, folded, _ = run(level1.args())
    assert code == 0
    assert all(len(line) <= 79 for line in folded.splitlines())
    out = folded.replace("\n  ... ", " ")    # lines over 79 columns go on in "  ... " lines
    assert "level        level-1" in out and "route        gate key" in out
    assert re.search(r"^R13 +ok", out, re.M)
    assert "window       enforcement covered 2026-12-03T14:31:02Z to 2026-12-03T15:04:40Z " \
           "(33 min 38 s)" in out
    assert re.search(r"^summary +level-1, accepted by plane urn:uuid:", out, re.M)
    assert out.endswith("\nACCEPTED\n")
    assert "NOT CHECKED  whether the checks test anything useful" in out


@pytest.mark.parametrize("name,route,label", [
    ("plane-witnessed", "plane-witnessed", "level-2 (plane-witnessed: identity checked by the "
                                           "plane)"),
    ("public-good", "public-good", "level-2 (platform-signed, public-good route)"),
    ("github", "github", "level-2 (platform-signed, github route)"),
    ("early-warning", "gate key", "early-warning (Early warning: not proof)"),
])
def test_the_level_and_route_are_printed(tmp_path, name, route, label):
    files = Files(tmp_path, S.passing(name, "sha1"))
    code, out, _ = run(files.args())
    assert f"route        {route}\n" in out
    assert f"level        {label}\n" in out
    if name == "plane-witnessed":
        assert "the build's identity independently of the plane" in out


def test_a_refusal_lists_its_codes_before_the_verdict_line(tmp_path):
    case = S.level1()
    case["completion"]["predicate"]["assurance"]["cleanCopy"] = False
    files = Files(tmp_path, case)
    code, out, _ = run(files.args())
    assert code == 1 and re.search(r"^summary +refused: NOT_CLEAN_COPY$", out, re.M)
    assert out.endswith("\nREFUSED\n")


def test_no_enforcement_required_is_said(tmp_path):
    case = S.level2("plane-witnessed")
    files = Files(tmp_path, case)
    _, report, _ = run_json(files.args())
    assert report["enforcement"] == "not required by the contract" and report["window"] is None


def test_a_hostile_detail_cannot_print_a_verdict_line(tmp_path):
    case = S.level1()
    case["completion"]["predicate"]["issuer"]["software"] = {"x\nACCEPTED   level-1": "1"}
    files = Files(tmp_path, case)
    code, out, _ = run(files.args())
    assert code == 1
    assert not re.search(r"^ACCEPTED", out, re.M)


# -- the legacy command is unchanged ----------------------------------------------------------

def test_the_legacy_verify_is_unchanged():
    code, out, _ = run(["verify", str(REPO_ROOT / "examples" / "01-auto-authorized-success.json")])
    assert code == 0 and out.startswith("OK  ")
    assert "this runtime does not check signatures" not in out


# -- nothing written, nothing fetched -----------------------------------------------------------

def test_it_writes_nothing(tmp_path, monkeypatch, level1):
    before = sorted(p.name for p in tmp_path.iterdir())
    work = tmp_path / "cwd"
    work.mkdir()
    monkeypatch.chdir(work)
    import builtins
    real_open = builtins.open

    def read_only(file, mode="r", *args, **kwargs):
        assert not any(m in mode for m in "wax+"), f"opened {file!r} for writing"
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", read_only)
    assert run(level1.args())[0] == 0
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted(before + ["cwd"])
    assert list(work.iterdir()) == []


def test_it_runs_as_a_program_without_the_network(tmp_path):
    files = Files(tmp_path, S.level2("public-good"))
    guard = tmp_path / "guard"
    guard.mkdir()
    (guard / "sitecustomize.py").write_text(
        "import socket\n"
        "def _no(*a, **k):\n    raise OSError('network used')\n"
        "socket.socket.connect = _no\nsocket.getaddrinfo = _no\n"
        "socket.create_connection = _no\n")
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(guard), str(REPO_ROOT)]))
    result = subprocess.run([sys.executable, "-m", "ztip.cli"] + files.args(), env=env,
                            capture_output=True, text=True, timeout=120, cwd=str(tmp_path))
    assert result.returncode == 0, result.stdout + result.stderr


# -- hostile input ------------------------------------------------------------------------------

def _mutants(data: bytes, count: int, seed: int):
    rng = random.Random(seed)
    for _ in range(count):
        choice = rng.randrange(6)
        buf = bytearray(data)
        if choice == 0:
            for _ in range(rng.randrange(1, 8)):
                buf[rng.randrange(len(buf))] = rng.randrange(256)
        elif choice == 1:
            del buf[rng.randrange(len(buf)):]
        elif choice == 2:
            start = rng.randrange(len(buf))
            buf[start:start] = buf[rng.randrange(len(buf)):][:rng.randrange(1, 200)]
        elif choice == 3:
            buf = bytearray(data.replace(b"\n", b"\r\n", 1))
        elif choice == 4:
            lines = data.split(b"\n")
            rng.shuffle(lines)
            buf = bytearray(b"\n".join(lines))
        else:
            buf = bytearray(data.replace(b'"', b"'", rng.randrange(1, 4)))
        yield bytes(buf)


def _signed_content(data: bytes):
    """What a receipt's signatures and digests cover: the exact lines the
    acceptance names by digest, and the acceptance's signed payload. Line order,
    and unsigned members such as a ``keyid`` on the acceptance line, are not."""
    parsed = parse(data)
    lines = {kind: parsed.line(kind) for kind in ("enrollment", "completion", "witness",
                                                  "acceptance")}
    content = {kind: line.raw for kind, line in lines.items()
               if line is not None and kind != "acceptance"}
    acceptance = lines["acceptance"]
    if acceptance is not None:
        content["acceptance"] = (acceptance.envelope.get("payloadType"),
                                 acceptance.envelope.get("payload"))
    return content


@pytest.mark.parametrize("name", ["level-1", "plane-witnessed", "public-good", "github"])
def test_no_mutated_receipt_raises_or_is_accepted(tmp_path, name):
    case = S.passing(name, "sha1")
    files = Files(tmp_path, case)
    good = S.assemble(case)
    with deadline(240):
        for i, mutant in enumerate(_mutants(good, 60, seed=zlib.crc32(name.encode()))):
            Path(files.receipt).write_bytes(mutant)
            code, out, err = run(files.args())
            assert code in (0, 1, 3, 4), (i, err)
            if code == 0:
                assert _signed_content(mutant) == _signed_content(good), i


def test_statement_values_of_every_json_type_never_raise(tmp_path):
    case = S.level1()
    files = Files(tmp_path, case)
    values = [None, True, 0, -1, 1.5, "", "x" * 300, [], [None], {}, {"a": {"b": []}}]
    with deadline(240):
        for kind in ("enrollment", "completion", "acceptance"):
            for key in list(case[kind]["predicate"]):
                for value in values[::3]:
                    mutated = S.passing("level-1", "sha1")
                    mutated[kind]["predicate"][key] = value
                    Path(files.receipt).write_bytes(S.assemble(mutated))
                    code, _, err = run(files.args())
                    assert code in (1, 3, 4), (kind, key, value, err)


@pytest.mark.parametrize("flag,data", [
    ("--revocations", b"\x00" * 100),
    ("--revocations", b"[]\n"),
    ("--sigstore-root", b"{}"),
    ("--sigstore-root", b"\xff\xfe"),
    ("--contract", b"{" * 5000),
    ("--contract", b'{"repository": 1}'),
])
def test_hostile_side_files_never_raise(tmp_path, flag, data):
    case = S.level2("public-good")
    files = Files(tmp_path, case)
    path = files.write("hostile", data)
    argv = files.args(**({flag: path} if flag != "--contract" else {}))
    if flag == "--contract":
        argv.extend(["--contract", path])
    code, _, err = run(argv)
    assert code in (1, 3, 4, 6), err


def test_an_oversized_receipt_is_refused_unread(tmp_path, level1, monkeypatch):
    big = S.assemble(S.level1()) + b" " * (MAX_RECEIPT_BYTES + 10) + b"\n"
    Path(level1.receipt).write_bytes(big)
    seen = []
    real = command._read

    def spy(path, cap, what, **kwargs):
        data = real(path, cap, what, **kwargs)
        seen.append(len(data))
        return data

    monkeypatch.setattr(command, "_read", spy)
    code, report, _ = run_json(level1.args())
    assert code == 1 and "RECEIPT_TOO_LARGE" in report["codes"]
    assert max(seen) == MAX_RECEIPT_BYTES + 1


# -- the install instructions -------------------------------------------------------------------

def test_the_readme_says_to_install_from_the_index_pinned_by_hash():
    text = (REPO_ROOT / "README.md").read_text("utf-8")
    assert "pip install --require-hashes" in text
    assert "never from the party\nbeing audited" in text or \
        "never from the party being audited" in text


# -- the real bundles of the public proof run, when present -------------------------------------
# They name a test repository and account, so they are kept out of this public
# repository. Set ZTIP_REAL_BUNDLES to a folder holding public-good/ and github/,
# each with bundle.json, trusted_root.json and expected.env, to run these.

REAL = os.environ.get("ZTIP_REAL_BUNDLES")


def _expected(folder: Path) -> dict:
    return dict(line.split("=", 1) for line in folder.joinpath("expected.env").read_text()
                .splitlines() if "=" in line)


@pytest.mark.skipif(not REAL, reason="ZTIP_REAL_BUNDLES is not set")
@pytest.mark.parametrize("route", ["public-good", "github"])
def test_the_real_bundles_read_and_route(route):
    folder = Path(REAL) / route
    bundle = json.loads(folder.joinpath("bundle.json").read_text())
    want = _expected(folder)
    claims = certificates.claims_of(bundle, route)
    server = want["SERVER"]
    assert claims.issuer == want["ISSUER"]
    assert claims.signer == claims.build_signer_uri == \
        f"{server}/{want['REPO_FULL']}/{want['WORKFLOW_PATH']}@{want['REF']}"
    assert claims.repository_uri == f"{server}/{want['REPO_FULL']}"
    assert (claims.repository_id, claims.repository_owner_id) == (want["REPO_ID"],
                                                                  want["OWNER_ID"])
    assert (claims.source_digest, claims.source_ref, claims.trigger) == \
        (want["COMMIT"], want["REF"], want["TRIGGER"])
    assert claims.runner_environment == "github-hosted"
    assert claims.run_invocation_uri.endswith(
        f"/actions/runs/{want['RUN_ID']}/attempts/{want['RUN_ATTEMPT']}")
    envelope = bundle["dsseEnvelope"]
    payload = base64.b64decode(envelope["payload"])
    statement = json.loads(payload)
    assert statement["subject"] == [{"digest": {"gitTree": want["TREE"]}}]
    check = certificates.verify_bundle(
        bundle, route=route, trusted_root=folder.joinpath("trusted_root.json").read_bytes(),
        payload_type=envelope["payloadType"], payload=payload)
    if route == "public-good":
        assert check.status == "verified", check
        changed = json.loads(json.dumps(bundle))
        changed["dsseEnvelope"]["payload"] = base64.b64encode(
            payload.replace(want["TREE"].encode(), b"0" * 40)).decode()
        assert certificates.verify_bundle(
            changed, route=route,
            trusted_root=folder.joinpath("trusted_root.json").read_bytes(),
            payload_type=envelope["payloadType"],
            payload=base64.b64decode(changed["dsseEnvelope"]["payload"])).status == "refused"
    else:
        assert check.status == "not_checked"
        assert check.needs == certificates.NEEDS_TIMESTAMP_HELPER
