"""The text report, hostile input and exit codes: three stated properties of the
verifier, smaller ones, and the ambiguities the documents settle.

* The text report cannot be forged by anything a receipt, contract, list,
  certificate or file name controls: one output function escapes every value,
  the verdict is the last line, alone, and nothing else begins with a verdict
  word.
* No certificate, and no input at all, makes the verifier raise: certificate
  parsing turns any library exception into a coded refusal, and the command has
  one guard that turns anything unexpected into the fixed "internal error"
  result (exit 5, JSON under ``--json``, no traceback without ``--debug``).
* Exit 0 means ACCEPTED and nothing else: help and version exit 6, no flag may
  be abbreviated, a single-valued flag may not be given twice, unknown flags are
  bad input.

Then: input paths must be regular files (FIFO, socket, directory, device and
broken links are bad input, without blocking); small-order and non-canonical
Ed25519 keys are refused wherever a key is loaded or named; the revocation list
has a freshness bound against the verifier's clock; an unverified certificate's
claims are never printed as "ok" or "signed"; an older Sigstore library is named
with its version; DSSE base64 exactly as DSSE v1.0.2 says; the line between bad
input and REFUSED; reason codes copied from a FAILED acceptance, sorted.
"""

import base64
import copy
import datetime as dt
import hashlib
import importlib
import importlib.util
import io
import json
import os
import re
import signal
import socket
import sys
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.x509.oid import NameOID

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tests"))

from _v2_signed import ANCHORS, REPO, S, judge  # noqa: E402
from ztip import cli  # noqa: E402
from ztip.v2 import certificates, command, revocations, signatures, verify  # noqa: E402
from ztip.v2 import codes as C  # noqa: E402
from ztip.v2.limits import (  # noqa: E402
    MAX_KEY_FILE_BYTES,
    MAX_OUTPUT_BYTES,
    MAX_RECEIPT_BYTES,
    MAX_TRUSTED_ROOT_BYTES,
)
from ztip.v2.model import ContractHistory, ContractVersion, TrustAnchors  # noqa: E402
from ztip.v2.receipt import decode_base64  # noqa: E402
from ztip.v2.rules import parse_time  # noqa: E402
from ztip.v2.verdict import Inputs, evaluate  # noqa: E402

DOCS = REPO_ROOT / "docs" / "v2"
VERDICT_WORDS = ("ACCEPTED", "REFUSED", "INCOMPLETE", "PARTIAL")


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
                 revocations: bytes | None = None, receipt_name="receipt.intoto.jsonl"):
        self.folder = folder
        self.case = case
        self.receipt = self.write(receipt_name, data if data is not None else S.assemble(case))
        self.plane_key = self.write("plane.pem", S.public_pem(S.PLANE))
        self.witness_key = self.write("witness.pub",
                                      base64.b64encode(S.public(S.WITNESS)) + b"\n")
        self.root = self.write("trusted_root.json", S.trusted_root())
        self.contracts = [self.write(f"contract-{i}.json", c)
                          for i, c in enumerate(case["contracts"])]
        self.revocations = self.write(
            "revocations.intoto.jsonl",
            revocations if revocations is not None else S.revocation_list())

    def write(self, name: str, data: bytes) -> str:
        path = self.folder / name
        path.write_bytes(data)
        return str(path)

    def flags(self, **changes) -> dict:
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
        flags.update({"--" + k.replace("_", "-"): v for k, v in changes.items()})
        return flags

    def args(self, **changes) -> list[str]:
        out = ["verify-receipt", self.receipt]
        for flag, value in self.flags(**changes).items():
            if value is None:
                continue
            if value is True:
                out.append(flag)
            elif isinstance(value, list):
                for item in value:
                    out.extend([flag, item])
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


def printable(text: str) -> bool:
    """Only LF and printable ASCII: no control byte, ESC, CR, backspace, DEL, C1,
    invisible or direction character can reach the terminal."""
    return all(ch == "\n" or " " <= ch <= "~" for ch in text)


def assert_safe_text(text: str, outcome: str):
    assert printable(text), [c for c in text if not (c == "\n" or " " <= c <= "~")][:5]
    lines = text.rstrip("\n").split("\n")
    assert lines[-1] == outcome, lines[-1]
    for line in lines[:-1]:
        stripped = line.strip()
        assert not any(stripped.startswith(word) for word in VERDICT_WORDS), line


# -- 1. the text report cannot be forged --------------------------------------------------------

HOSTILE = {
    "newline": "level-1\nACCEPTED     level-1, accepted by plane urn:uuid:x",
    "escape": "\x1b[2K\x1b[1A\x1b[2KACCEPTED\x1b[0m",
    "carriage return": "x\rACCEPTED",
    "backspaces": "REFUSED" + "\x08" * 7 + "ACCEPTED",
    "direction": "\u202eDETPECCA\u202c",
    "word": "ACCEPTED",
    "separators": "\u2028ACCEPTED\u2029PARTIAL\x85INCOMPLETE\x0bACCEPTED\x0cACCEPTED",
    "C0 C1 DEL": "\x00\x7f\x9b2J\u200b\ufeff",
    "long": "b" * 100_000 + "\nACCEPTED",
    "megabyte": "\nACCEPTED" + "a" * (1024 * 1024),
}


def _string_paths(node, path=()):
    if isinstance(node, str):
        yield path
    elif isinstance(node, dict):
        for key, value in node.items():
            yield from _string_paths(value, path + (key,))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _string_paths(value, path + (index,))


def _set(node, path, value):
    for step in path[:-1]:
        node = node[step]
    node[path[-1]] = value


def _report(case, data=None, *, contracts=None, revocations=None, name="receipt"):
    report = verify.verify_receipt(
        S.assemble(case) if data is None else data, repository=REPO, plane_id=S.PLANE_ID,
        anchors=ANCHORS, contracts=case["contracts"] if contracts is None else contracts,
        tree=case["tree"], revocations=S.revocation_list() if revocations is None else revocations,
        now=parse_time(case["now"]))
    return report, verify.as_text(report, receipt_name=name), verify.as_json(report)


def _check(report, text, document):
    assert_safe_text(text, report.outcome)
    rendered = json.dumps(document, indent=2)
    assert json.loads(rendered)["verdict"] == report.outcome
    assert rendered.isascii()


@pytest.mark.requirement("VF-1")
@pytest.mark.parametrize("kind", ["early-warning", "level-1", "plane-witnessed", "public-good",
                                  "github"])
def test_every_statement_string_set_to_hostile_text_never_forges_the_report(kind):
    base = S.passing(kind, "sha1")
    statements = [k for k in ("enrollment", "completion", "witness", "acceptance")
                  if base.get(k) is not None]
    with deadline(600):
        for name in statements:
            for path in list(_string_paths(base[name])):
                for label in ("newline", "escape", "direction", "long") if kind != "level-1" \
                        else HOSTILE:
                    case = copy.deepcopy(base)
                    _set(case[name], path, HOSTILE[label])
                    try:
                        data = S.assemble(case)
                    except (ValueError, UnicodeError):
                        continue   # the stand-in cannot sign it (it reads issuedOn)
                    report, text, document = _report(case, data, name=HOSTILE[label])
                    _check(report, text, document)


@pytest.mark.requirement("VF-1")
def test_every_contract_string_set_to_hostile_text_never_forges_the_report():
    base = S.level1()
    contract = json.loads(base["contracts"][0])
    for path in list(_string_paths(contract)):
        for label in HOSTILE:
            changed = copy.deepcopy(contract)
            _set(changed, path, HOSTILE[label])
            data = json.dumps(changed).encode()
            case = copy.deepcopy(base)
            case["completion"]["predicate"]["contract"]["digest"]["sha256"] = \
                hashlib.sha256(data).hexdigest()
            report, text, document = _report(case, contracts=[data])
            _check(report, text, document)


@pytest.mark.requirement("VF-1")
def test_every_revocation_list_string_set_to_hostile_text_never_forges_the_report():
    base = S.level1()
    for label, text in HOSTILE.items():
        for listed in (
            S.revocation_list(revoked=((S.GATE, "2026-12-02T00:00:00Z", text),)),
            S.revocation_list(plane_id=text),
            S.revocation_list(issued_on=text),
            S.revocation_list(revoked=((text, "2026-12-02T00:00:00Z", "x"),)),
        ):
            report, out, document = _report(base, revocations=listed)
            _check(report, out, document)


@pytest.mark.requirement("VF-1")
def test_every_certificate_claim_set_to_hostile_text_never_forges_the_report():
    for route in ("public-good", "github"):
        base = S.level2(route)
        for field in list(base["certificate"]["claims"]) + ["identity", "issuer"]:
            for label in ("newline", "escape", "carriage return", "direction", "separators",
                          "C0 C1 DEL", "long"):
                case = copy.deepcopy(base)
                if field in ("identity", "issuer"):
                    case["certificate"][field] = HOSTILE[label]
                else:
                    case["certificate"]["claims"][field] = HOSTILE[label]
                try:
                    data = S.assemble(case)
                except (ValueError, UnicodeError):
                    continue   # the stand-in cannot write it into a certificate
                report, text, document = _report(case, data)
                _check(report, text, document)


def test_rule_details_and_not_checked_items_are_escaped_too():
    """Rules build their details from escaped values, but the report does not rely
    on that: a detail holding raw hostile text is still escaped when printed."""
    import dataclasses
    report, _, _ = _report(S.level1())
    hostile = HOSTILE["newline"] + HOSTILE["escape"] + HOSTILE["direction"]
    results = tuple(dataclasses.replace(r, detail=hostile) for r in report.verdict.results)
    verdict = dataclasses.replace(report.verdict, results=results)
    changed = dataclasses.replace(report, verdict=verdict,
                                  not_checked=(("R3", hostile),),
                                  signers={"completion": hostile}, plane_id=hostile)
    text = verify.as_text(changed, receipt_name=hostile)
    assert_safe_text(text, report.outcome)
    json.loads(json.dumps(verify.as_json(changed)))


def test_a_level_outside_the_three_is_printed_as_unknown_and_escaped():
    case = S.level1()
    case["completion"]["predicate"]["assurance"]["level"] = HOSTILE["newline"]
    report, text, document = _report(case)
    _check(report, text, document)
    assert re.search(r"^level +unknown \"level-1\\nACCEPTED", text, re.M), text
    assert document["level"] == "unknown"


def test_the_verdict_is_the_last_line_alone_in_a_fixed_form(tmp_path):
    for case, outcome in ((S.level1(), "ACCEPTED"), (S.level2("github"), "INCOMPLETE")):
        files = Files(tmp_path, case)
        code, out, err = run(files.args())
        assert out.rstrip("\n").split("\n")[-1] == outcome
        assert out.endswith(outcome + "\n")
        assert_safe_text(out, outcome)


def test_a_hostile_file_name_is_escaped_on_both_streams(tmp_path):
    case = S.level1()
    name = "r\nACCEPTED\x1b[2K\u202e.intoto.jsonl"
    files = Files(tmp_path, case, receipt_name=name)
    code, out, err = run(files.args())
    assert code == 0
    assert_safe_text(out, "ACCEPTED")
    code, out, err = run(files.args(plane_key=str(tmp_path / "missing\nACCEPTED\x1b[2K")))
    assert code == 6 and out == "" and printable(err) and "ACCEPTED" in err
    assert not any(line.startswith(w) for line in err.splitlines() for w in VERDICT_WORDS)
    # A printable look-alike survives repr(), and argparse quotes arguments raw:
    # both still reach standard error only through the one output function.
    code, out, err = run(files.args(plane_key=str(tmp_path / "caf\u00e9-\u0430")))
    assert code == 6 and printable(err) and "caf\\xe9-\\u0430" in err, err
    code, out, err = run(files.args() + ["x\nACCEPTED\x1b[2K\u202e"])
    assert code == 6 and printable(err) and "x\\nACCEPTED\\x1b[2K\\u202e" in err, err


def test_the_command_with_hostile_fields_prints_safe_text_and_valid_json(tmp_path):
    case = S.level1()
    case["completion"]["predicate"]["assurance"]["level"] = HOSTILE["escape"]
    case["completion"]["predicate"]["issuer"]["id"] = HOSTILE["newline"]
    files = Files(tmp_path, case)
    code, out, err = run(files.args())
    assert code == 1
    assert_safe_text(out, "REFUSED")
    assert printable(err)
    code, out, err = run(files.args(json=True))
    assert json.loads(out)["verdict"] == "REFUSED" and out.isascii()


@pytest.mark.parametrize("value, shown", [
    ("plain", "plain"),
    ("a\nb", "a\\nb"),
    ("\x1b[2K", "\\x1b[2K"),
    ("\r\x08\x00\x7f", "\\r\\x08\\x00\\x7f"),
    ("\u202e", "\\u202e"),
    ("\u200b\ufeff", "\\u200b\\ufeff"),
    ("caf\u00e9", "caf\\xe9"),
    ("\U0001f600", "\\U0001f600"),
    ("back\\slash", "back\\\\slash"),
])
def test_the_one_output_function_escapes_every_value(value, shown):
    from ztip.v2 import display
    assert display.show(value) == shown


def test_long_values_are_cut_with_a_visible_mark():
    from ztip.v2 import display
    text = display.show("x" * 100_000)
    assert len(text) == display.MAX_SHOWN and text.endswith("...[cut]") \
        and text.startswith("x" * 50)
    assert display.show(12) == "12" and display.show(None) == "None"


def test_the_document_says_to_take_the_verdict_from_the_exit_code_or_the_json():
    doc = (DOCS / "verifier.md").read_text("utf-8")
    assert "never by searching the text" in doc
    assert "last line" in doc


# -- 2. a hostile certificate never crashes the verifier -----------------------------------------

def _tlv(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        size = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        size = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + size + content


def _seq(*parts: bytes) -> bytes:
    return _tlv(0x30, b"".join(parts))


#: Every GeneralName choice (RFC 5280 section 4.2.1.6), as one SAN entry.
GENERAL_NAMES = {
    "otherName": None,   # filled in below: it needs the OID encoder
    "rfc822Name": _tlv(0x81, b"a@example.org"),
    "dNSName": _tlv(0x82, b"example.org"),
    "x400Address": _tlv(0xA3, _seq(_tlv(0x61, _tlv(0x13, b"US")))),
    "directoryName": _tlv(0xA4, _seq(_tlv(0x31, _seq(_tlv(0x06, b"\x55\x04\x03"),
                                                      _tlv(0x0C, b"x"))))),
    "ediPartyName": _tlv(0xA5, _tlv(0xA1, _tlv(0x0C, b"x"))),
    "uniformResourceIdentifier": _tlv(0x86, b"https://example.org/x"),
    "iPAddress": _tlv(0x87, b"\x7f\x00\x00\x01"),
    "registeredID": _tlv(0x88, b"\x2a\x03"),
}

_SAN = x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME
_LEAF_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))   # test only; deterministic


def _certificate(extensions):
    """A leaf certificate with ``extensions`` (pairs of OID and DER value, or
    x509 extension objects), signed by a throwaway key (its signature is never
    checked by the reader)."""
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test only")])
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
               .public_key(_LEAF_KEY.public_key()).serial_number(1)
               .not_valid_before(dt.datetime(2026, 12, 3, tzinfo=dt.timezone.utc))
               .not_valid_after(dt.datetime(2026, 12, 4, tzinfo=dt.timezone.utc)))
    for oid, value, critical in extensions:
        builder = builder.add_extension(x509.UnrecognizedExtension(oid, value), critical)
    return builder.sign(_LEAF_KEY, None).public_bytes(serialization.Encoding.DER)


def _fulcio(n: int) -> x509.ObjectIdentifier:
    return x509.ObjectIdentifier(f"1.3.6.1.4.1.57264.1.{n}")


def _duplicate(der: bytes, old: x509.ObjectIdentifier, new: x509.ObjectIdentifier) -> bytes:
    """Rewrite one extension's OID to another of the same encoded length, so the
    certificate carries the same extension twice."""
    before, after = _oid_bytes(old.dotted_string), _oid_bytes(new.dotted_string)
    assert len(before) == len(after) and der.count(before) == 1
    return der.replace(before, after)


def _oid_bytes(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    out = bytes([40 * parts[0] + parts[1]])
    for value in parts[2:]:
        chunk = [value & 0x7F]
        value >>= 7
        while value:
            chunk.append(0x80 | (value & 0x7F))
            value >>= 7
        out += bytes(reversed(chunk))
    return _tlv(0x06, out)


GENERAL_NAMES["otherName"] = _tlv(0xA0, _oid_bytes("1.3.6.1.4.1.311.20.2.3")
                                  + _tlv(0xA0, _tlv(0x0C, b"x")))


def _good_san():
    return (_SAN, _seq(GENERAL_NAMES["uniformResourceIdentifier"]), False)


def hostile_certificates():
    certs = {}
    for label, entry in GENERAL_NAMES.items():
        certs[f"SAN {label}"] = _certificate([(_SAN, _seq(entry), False)])
        certs[f"SAN URI and {label}"] = _certificate(
            [(_SAN, _seq(GENERAL_NAMES["uniformResourceIdentifier"], entry), False)])
    certs["SAN empty"] = _certificate([(_SAN, _seq(), False)])
    certs["SAN not DER"] = _certificate([(_SAN, b"\x30\x05\x86\x01", False)])
    issuer = (_fulcio(8), _tlv(0x0C, b"https://token.actions.githubusercontent.com"), False)
    two = _certificate([_good_san(), issuer,
                        (_fulcio(9), _tlv(0x0C, b"https://github.com/x"), False)])
    certs["duplicate Fulcio extension"] = _duplicate(two, _fulcio(9), _fulcio(8))
    two_san = _certificate([_good_san(), (x509.ObjectIdentifier("2.5.29.18"),
                                          _seq(GENERAL_NAMES["dNSName"]), False)])
    certs["duplicate SAN"] = _duplicate(two_san, x509.ObjectIdentifier("2.5.29.18"), _SAN)
    certs["unknown critical extension"] = _certificate(
        [_good_san(), (x509.ObjectIdentifier("1.2.3.4.5"), b"\x05\x00", True)])
    certs["Fulcio extension not a UTF8String"] = _certificate(
        [_good_san(), (_fulcio(8), _tlv(0x13, b"x"), False)])
    certs["Fulcio extension with a bad length"] = _certificate(
        [_good_san(), (_fulcio(8), b"\x0c\x84\xff\xff\xff\xff", False)])
    certs["Fulcio extension not UTF-8"] = _certificate(
        [_good_san(), (_fulcio(8), _tlv(0x0C, b"\xff\xfe"), False)])
    certs["huge SAN"] = _certificate(
        [(_SAN, _seq(_tlv(0x86, b"https://example.org/" + b"a" * 150_000)), False)])
    certs["huge extension"] = _certificate(
        [_good_san(), (_fulcio(9), _tlv(0x0C, b"b" * 150_000), False)])
    base = _certificate([_good_san(), issuer])
    certs["empty"] = b""
    certs["one byte"] = b"\x30"
    for cut in (1, 2, 10, len(base) // 2, len(base) - 1):
        certs[f"truncated at {cut}"] = base[:cut]
    for i, position in enumerate(range(0, len(base), max(1, len(base) // 40))):
        flipped = bytearray(base)
        flipped[position] ^= 0xFF
        certs[f"byte {position} flipped"] = bytes(flipped)
        if i > 60:
            break
    certs["trailing data"] = base + b"\x00"
    return certs


@pytest.mark.requirement("AR-1")
@pytest.mark.parametrize("label, der", list(hostile_certificates().items()))
def test_reading_a_hostile_certificate_never_raises(label, der):
    bundle = {"verificationMaterial": {"certificate": {
        "rawBytes": base64.b64encode(der).decode() if der else ""}}}
    with deadline(10):
        claims = certificates.claims_of(bundle, "public-good")
    # None of these is a leaf of the profile (no timestamp list, no key usage), so none
    # gives claims (R13): the claims a profile leaf gives are shown by the vectors
    # settled-certificate-fulcio-*.
    assert claims is None, label


@pytest.mark.requirement("VF-10")
def test_a_claim_whose_length_is_not_in_its_shortest_form_is_refused_not_absent():
    """R13: a claim not in its one form makes the leaf unreadable (ENVELOPE_INVALID at
    stage 2), never an absent claim."""
    from ztip.v2 import leaf
    issuer = b"https://token.actions.githubusercontent.com"
    assert leaf._fulcio_text(8, _tlv(0x0C, issuer)) == issuer.decode()
    for value in (b"\x0c\x81" + bytes([len(issuer)]) + issuer,
                  b"\x0c\x82\x00" + bytes([len(issuer)]) + issuer, issuer,
                  _tlv(0x0C, issuer) + b"\x00", _tlv(0x0C, b""), _tlv(0x13, issuer)):
        with pytest.raises(leaf.DerError):
            leaf._fulcio_text(8, value)


def test_exactly_one_uri_and_nothing_else_in_the_alternative_name():
    for label, entry in GENERAL_NAMES.items():
        if label == "uniformResourceIdentifier":
            continue
        der = _certificate([(_SAN, _seq(GENERAL_NAMES["uniformResourceIdentifier"], entry),
                             False)])
        bundle = {"verificationMaterial": {"certificate": {
            "rawBytes": base64.b64encode(der).decode()}}}
        claims = certificates.claims_of(bundle, "public-good")
        assert claims is None or claims.signer is None, label


def _with_certificate(case: dict, der: bytes) -> bytes:
    """The case's receipt with its bundle's certificate replaced (then relinked)."""
    lines = S.assemble(case).split(b"\n")
    for i, line in enumerate(lines):
        if b"dsseEnvelope" in line:
            bundle = json.loads(line)
            bundle["verificationMaterial"]["certificate"]["rawBytes"] = \
                base64.b64encode(der).decode()
            lines[i] = S.compact(bundle)
    return b"\n".join(lines)


@pytest.mark.parametrize("route", ["public-good", "github"])
def test_a_hostile_certificate_in_a_receipt_is_a_coded_refusal(route, tmp_path):
    case = S.level2(route)
    for label, der in hostile_certificates().items():
        data = _with_certificate(case, der)
        with deadline(30):
            verdict = judge(case, data)
        assert verdict.outcome == "REFUSED" and verdict.codes, label
    files = Files(tmp_path, case, _with_certificate(
        case, hostile_certificates()["SAN x400Address"]))
    code, out, err = run(files.args())
    assert code == 1 and err == "" and "Traceback" not in out
    code, out, err = run(files.args(json=True))
    assert code == 1 and json.loads(out)["verdict"] == "REFUSED"


def test_a_crashing_library_is_a_refusal_not_a_traceback(monkeypatch):
    def boom(*_args, **_kwargs):
        raise KeyError("library bug")
    # Import the Sigstore library first, so that it cannot bind the broken function
    # below for later tests in the same worker.
    for name in ("sigstore.models", "sigstore.verify", "sigstore.verify.policy"):
        try:
            importlib.import_module(name)
        except ImportError:
            pass
    monkeypatch.setattr(certificates.x509, "load_der_x509_certificate", boom)
    case = S.level2("public-good")
    verdict = judge(case)
    assert verdict.outcome == "REFUSED"


@pytest.mark.parametrize("debug", [False, True])
def test_an_unexpected_error_is_the_fixed_internal_error_result(tmp_path, monkeypatch, debug):
    def boom(*_args, **_kwargs):
        raise ZeroDivisionError("a bug in the verifier")
    monkeypatch.setattr(command, "verify_receipt", boom)
    files = Files(tmp_path, S.level1())
    extra = ["--debug"] if debug else []
    code, out, err = run(files.args() + extra)
    assert code == command.EXIT_INTERNAL_ERROR == 5
    assert out == "INTERNAL ERROR\n"
    assert ("Traceback" in err) is debug
    assert ("ZeroDivisionError" in err) is debug
    code, out, err = run(files.args(json=True) + extra)
    document = json.loads(out)
    assert code == 5 and document["verdict"] == "INTERNAL_ERROR" and document["exitCode"] == 5


@pytest.mark.parametrize("as_json", [False, True])
def test_a_verifier_that_cannot_load_is_the_fixed_internal_error(tmp_path, monkeypatch,
                                                                 as_json):
    """Same pattern as the guard: an import failure (a missing or broken
    dependency) happens before the command's own guard can run."""
    import builtins
    real_import = builtins.__import__

    def broken(name, globals=None, locals=None, fromlist=(), level=0):
        if level and fromlist and "command" in fromlist:
            raise ImportError("cryptography is broken")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", broken)
    files = Files(tmp_path, S.level1())
    code, out, err = run(files.args(json=True) if as_json else files.args())
    assert code == 5 and "Traceback" not in err
    if as_json:
        assert json.loads(out)["verdict"] == "INTERNAL_ERROR"
    else:
        assert out == "INTERNAL ERROR\n"
    from ztip import cli as cli_module
    assert cli_module.EXIT_RECEIPT_INTERNAL_ERROR == command.EXIT_INTERNAL_ERROR
    assert cli_module.EXIT_RECEIPT_BAD_INPUT == command.EXIT_BAD_INPUT


def test_the_internal_error_exit_code_is_documented():
    doc = (DOCS / "verifier.md").read_text("utf-8")
    assert re.search(r"^\| 5 \| internal error \|", doc, re.M)
    assert "--debug" in doc


# -- 3. exit 0 means ACCEPTED and nothing else --------------------------------------------------

KNOWN_SINGLE = ["--plane-id", "--plane-key", "--plane-key-id", "--repository",
                "--repository-uri", "--repository-id", "--tree", "--commit", "--witness-key",
                "--witness-key-id", "--sigstore-root", "--revocations", "--revocation-max-age",
                "--previous-receipt", "--now"]


def _parser_flags():
    if not hasattr(command, "build_parser"):   # before the fix: the flags it must have
        return KNOWN_SINGLE, ["--contract", "--check-output", "--other-receipt"], \
            ["--partial", "--json", "--debug"]
    parser = command.build_parser()
    single, repeatable, switches = [], [], []
    for action in parser._actions:
        for name in action.option_strings:
            if not name.startswith("--") or name in ("--help", "--version"):
                continue
            if action.nargs == 0:
                switches.append(name)
            elif isinstance(action, command.AppendFlag):
                repeatable.append(name)
            else:
                single.append(name)
    return single, repeatable, switches


SINGLE, REPEATABLE, SWITCHES = _parser_flags()


def test_the_parser_knows_every_flag():
    assert hasattr(command, "build_parser")
    assert set(SINGLE) == set(KNOWN_SINGLE)
    assert set(REPEATABLE) == {"--contract", "--check-output", "--other-receipt",
                               "--anchor-receipt", "--key-history"}
    assert set(SWITCHES) == {"--partial", "--json", "--debug", "--sigstore-test-instance"}


@pytest.fixture()
def accepted(tmp_path):
    files = Files(tmp_path, S.level1())
    code, _, _ = run(files.args())
    assert code == 0
    return files


@pytest.mark.requirement("VF-2")
@pytest.mark.parametrize("where", ["end", "start", "middle"])
@pytest.mark.parametrize("flag", ["-h", "--help", "--version"])
def test_help_and_version_exit_6_wherever_they_are(accepted, flag, where):
    args = accepted.args()
    position = {"end": len(args), "start": 1, "middle": 4}[where]
    code, out, err = run(args[:position] + [flag] + args[position:])
    assert code == 6, (flag, where)
    assert not any(line.strip().startswith(w) for line in out.splitlines()
                   for w in VERDICT_WORDS)


@pytest.mark.parametrize("argv", [["-h", "verify-receipt"], ["--help", "verify-receipt"],
                                  ["--he", "verify-receipt"]])
def test_top_level_help_before_verify_receipt_exits_6(accepted, argv):
    code, _, _ = run(argv + accepted.args()[1:])
    assert code == 6


#: Arguments the command line cannot be read with (VF-15): bad input beside help and version.
UNREADABLE = {
    "unknown flag": ["--nope"],
    "abbreviated flag": ["--plane-i", "x"],
    "flag without its value": ["--plane-id"],
    "flag with an empty value": ["--plane-id="],
    "switch with a value": ["--partial=yes"],
    "switch twice": ["--partial", "--partial"],
    "single-valued flag twice": ["--repository", "a/b", "--repository", "a/b"],
    "second receipt": ["one.jsonl", "two.jsonl"],
    "nothing after --": ["--"],
    "argument that begins with - and is no flag": ["-x"],
    "second argument after --": ["--", "one.jsonl", "two.jsonl"],
}


@pytest.mark.requirement("VF-15")
@pytest.mark.parametrize("fault", sorted(UNREADABLE))
@pytest.mark.parametrize("flag", ["-h", "--help", "--version"])
def test_an_unreadable_command_line_is_bad_input_beside_help_and_version(flag, fault):
    code, out, _ = run(["verify-receipt", "--json", flag] + UNREADABLE[fault])
    assert code == 6, (flag, fault)
    report = json.loads(out)
    assert report["verdict"] == "BAD_INPUT", (flag, fault)


@pytest.mark.requirement("VF-15")
@pytest.mark.parametrize("flag", ["-h", "--help", "--version"])
@pytest.mark.parametrize("extra", [[], ["--plane-id", "not a plane"], ["--revocation-max-age",
                                   "forever"], ["no-such-file.jsonl"], ["--", "-receipt"]])
def test_help_and_version_print_whatever_is_missing_or_a_value_holds(flag, extra):
    code, out, _ = run(["verify-receipt", "--json", flag] + extra)
    assert code == 6, (flag, extra)
    with pytest.raises(ValueError):
        json.loads(out)
    assert out.strip(), (flag, extra)


@pytest.mark.requirement("VF-15")
def test_nothing_after_the_end_of_options_is_bad_input(accepted):
    code, out, _ = run(accepted.args() + ["--"])
    assert code == 6
    code, out, _ = run(accepted.args()[:-1] + ["--json", "--"])
    assert code == 6 and json.loads(out)["verdict"] == "BAD_INPUT"


@pytest.mark.parametrize("flag", SINGLE + REPEATABLE + SWITCHES)
def test_no_flag_may_be_abbreviated(accepted, flag):
    args = accepted.args()
    short = flag[:-1]
    if flag in args:
        changed = [short if a == flag else a for a in args]
    elif flag in SWITCHES:
        changed = args + [short]
    else:
        changed = args + [short, "x"]
    code, out, _ = run(changed)
    assert code == 6 and out == "", flag


@pytest.mark.parametrize("flag", SINGLE + SWITCHES)
def test_a_single_valued_flag_may_not_be_given_twice(accepted, flag):
    args = accepted.args()
    if flag in SWITCHES:
        changed = args + [flag, flag]
    elif flag in args:
        i = args.index(flag)
        changed = args + [flag, args[i + 1]]
    else:
        value = {"--commit": "a" * 40, "--revocation-max-age": "7",
                 "--previous-receipt": args[1], "--key-history": args[1]}[flag]
        changed = args + [flag, value, flag, value]
    code, out, _ = run(changed)
    assert code == 6, flag
    if "--json" in changed:   # bad input under --json is still one JSON object
        assert json.loads(out) == {"verdict": "BAD_INPUT", "exitCode": 6,
                                   "error": json.loads(out)["error"]}
        assert "--json" in json.loads(out)["error"]
    else:
        assert out == "", flag


def test_a_second_plane_key_or_plane_id_is_bad_input_even_with_another_value(accepted,
                                                                             tmp_path):
    other = accepted.write("other.pem", S.public_pem(S.STRANGER))
    for extra in (["--plane-key", other], ["--plane-id", "urn:uuid:00000000-0000-4000-8000-"
                                                         "000000000000"],
                  ["--plane-key-id", S.key_id(S.STRANGER)]):
        code, _, _ = run(accepted.args() + extra)
        assert code == 6, extra


@pytest.mark.parametrize("extra", [["--unknown"], ["--plane-id2", "x"], ["-x"], ["--jsonx"],
                                   ["second-receipt"], ["--json=yes"]])
def test_unknown_flags_and_arguments_are_bad_input(accepted, extra):
    code, out, _ = run(accepted.args() + extra)
    assert code == 6 and out == ""


@pytest.mark.requirement("VF-2")
def test_exit_0_only_with_the_verdict_accepted(accepted):
    code, out, _ = run(accepted.args())
    assert code == 0 and out.rstrip("\n").split("\n")[-1] == "ACCEPTED"
    code, out, _ = run(accepted.args(json=True))
    assert code == 0 and json.loads(out)["verdict"] == "ACCEPTED"


# -- input paths: regular files only, never blocking --------------------------------------------

PATH_FLAGS = ["RECEIPT", "--plane-key", "--witness-key", "--sigstore-root", "--revocations",
              "--contract", "--check-output", "--other-receipt"]


def _special(tmp_path: Path, kind: str) -> str:
    path = tmp_path / f"special-{kind}"
    if kind == "fifo":
        os.mkfifo(path)
    elif kind == "socket":
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(path))
        _SOCKETS.append(server)
    elif kind == "directory":
        path.mkdir()
    elif kind == "device":
        return "/dev/null"
    elif kind == "dangling link":
        path.symlink_to(tmp_path / "nowhere")
    elif kind == "looping link":
        path.symlink_to(path)
    return str(path)


_SOCKETS: list = []


@pytest.mark.parametrize("kind", ["fifo", "socket", "directory", "device", "dangling link",
                                  "looping link"])
@pytest.mark.parametrize("flag", PATH_FLAGS)
def test_every_input_path_must_be_a_regular_file(tmp_path, flag, kind):
    files = Files(tmp_path, S.level1())
    special = _special(tmp_path, kind)
    args = files.args()
    if flag == "RECEIPT":
        args[1] = special
    elif flag == "--check-output":
        args += ["--check-output", "lint=" + special]
    elif flag in ("--contract", "--other-receipt"):
        args += [flag, special]
    else:
        args[args.index(flag) + 1] = special
    try:
        with deadline(10):
            code, out, err = run(args)
    finally:
        while _SOCKETS:
            _SOCKETS.pop().close()
    assert code == 6 and out == "", (flag, kind)
    assert "regular file" in err or "cannot read" in err, err


def test_a_symbolic_link_to_a_regular_file_is_read(tmp_path):
    files = Files(tmp_path, S.level1())
    link = tmp_path / "link.intoto.jsonl"
    link.symlink_to(files.receipt)
    args = files.args()
    args[1] = str(link)
    assert run(args)[0] == 0


# -- small-order and non-canonical Ed25519 keys -------------------------------------------------

def _examples_module():
    spec = importlib.util.spec_from_file_location(
        "build_v2_examples", REPO_ROOT / "scripts" / "build-v2-examples.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.requirement("GK-2")
def test_the_small_order_table_is_exactly_the_eight_points_of_small_order():
    ex = _examples_module()
    table = signatures.SMALL_ORDER_ENCODINGS
    assert len(table) == len(set(table)) == 8
    for encoding in table:
        point = ex._decompress(encoding)
        assert point is not None
        assert ex._equal(ex._mul(8, point), (0, 1, 1, 0)), encoding.hex()
        assert ex._compress(point) == encoding


@pytest.mark.requirement("GK-2")
def test_unsafe_keys_include_every_non_canonical_encoding():
    p = 2 ** 255 - 19
    for y in range(p, 2 ** 255):
        for sign in (0, 1):
            raw = (y | (sign << 255)).to_bytes(32, "little")
            assert signatures.is_unsafe_key(raw), hex(y)
    for y in (1, p - 1):
        assert signatures.is_unsafe_key((y | (1 << 255)).to_bytes(32, "little"))
    assert not signatures.is_unsafe_key(S.public(S.GATE))
    assert not signatures.is_unsafe_key(S.public(S.PLANE))
    assert len(signatures.UNSAFE_KEY_IDS) == len(signatures.UNSAFE_KEYS)


def test_a_small_order_key_makes_a_trivial_signature_verify_in_the_library():
    """Why the table exists: the library accepts the identity as a key, and a
    signature of the identity and zero then verifies for any message."""
    identity = signatures.SMALL_ORDER_ENCODINGS[0]
    Ed25519PublicKey.from_public_bytes(identity).verify(identity + bytes(32), b"any message")
    assert not signatures.verify(identity, identity + bytes(32), b"any message")


@pytest.mark.requirement("GK-2")
@pytest.mark.parametrize("index", range(8))
def test_an_anchor_file_with_a_small_order_key_is_bad_input(tmp_path, index):
    raw = signatures.SMALL_ORDER_ENCODINGS[index]
    files = Files(tmp_path, S.level1())
    key_file = files.write("weak.pub", base64.b64encode(raw) + b"\n")
    kid = signatures.key_id(raw)
    with pytest.raises(signatures.KeyFormatError, match="small-order or non-canonical"):
        signatures.load_public_key(base64.b64encode(raw))
    code, out, err = run(files.args(plane_key=key_file, plane_key_id=kid))
    assert code == 6 and "small-order" in err
    code, out, err = run(files.args(witness_key=key_file, witness_key_id=kid))
    assert code == 6 and "small-order" in err


def test_a_key_file_of_an_unsupported_algorithm_is_bad_input_not_a_crash(tmp_path):
    """Same pattern as the certificate: the key library raised an exception that
    is not a ValueError (UnsupportedAlgorithm) and the command crashed."""
    spki = _seq(_seq(_tlv(0x06, b"\x2a\x03\x04")), _tlv(0x03, b"\x00" + b"\x01" * 32))
    pem = (b"-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(spki)
           + b"-----END PUBLIC KEY-----\n")
    with pytest.raises(signatures.KeyFormatError):
        signatures.load_public_key(pem)
    files = Files(tmp_path, S.level1())
    odd = files.write("odd.pem", pem)
    code, out, err = run(files.args(plane_key=odd))
    assert code == 6 and "Traceback" not in err
    code, out, err = run(files.args(witness_key=odd, json=True))
    assert code == 6 and json.loads(out)["verdict"] == "BAD_INPUT"


def test_trust_anchors_refuse_an_unsafe_key():
    for raw in (signatures.SMALL_ORDER_ENCODINGS[3], (2 ** 255 - 19).to_bytes(32, "little")):
        with pytest.raises(ValueError):
            TrustAnchors(plane_key=raw)
        with pytest.raises(ValueError):
            TrustAnchors(plane_key=S.public(S.PLANE), witness_key=raw)


def _weak_gate(case: dict, raw: bytes) -> None:
    key = case["enrollment"]["predicate"]["key"]
    key["publicKey"] = base64.b64encode(raw).decode()
    key["keyId"] = signatures.key_id(raw)
    case["enrollment"]["subject"][0]["digest"]["sha256"] = hashlib.sha256(raw).hexdigest()


@pytest.mark.requirement("GK-2", "R2")
@pytest.mark.parametrize("index", range(8))
def test_an_enrolled_small_order_gate_key_is_refused_key_invalid(index):
    case = S.level1()
    raw = signatures.SMALL_ORDER_ENCODINGS[index]
    _weak_gate(case, raw)
    data = S.assemble(case, signers={"completion": (S.SMALL_ORDER_SIGNER,)})
    verdict = judge(case, data)
    assert verdict.outcome == "REFUSED"
    assert verdict.codes == ("KEY_INVALID",), verdict.codes


@pytest.mark.requirement("GK-2", "R2")
def test_a_non_canonical_gate_key_is_refused_key_invalid():
    case = S.level1()
    _weak_gate(case, (2 ** 255 - 18).to_bytes(32, "little"))
    verdict = judge(case)
    assert "KEY_INVALID" in verdict.codes


@pytest.mark.requirement("GK-2", "R3")
def test_a_revocation_list_naming_an_unsafe_key_is_refused_key_invalid():
    case = S.level1()
    weak = signatures.key_id(signatures.SMALL_ORDER_ENCODINGS[1])
    listed = S.revocation_list(revoked=((weak, "2026-12-02T00:00:00Z", "compromised"),))
    verdict = judge(case, revocations=listed)
    assert verdict.codes == ("KEY_INVALID",)


def test_the_documents_say_must_not_enroll_and_must_refuse():
    gate = (DOCS / "gate-key-v1.md").read_text("utf-8")
    assert "MUST NOT enroll" in gate and "MUST refuse" in gate and "small-order" in gate
    rules = (DOCS / "acceptance-rules.md").read_text("utf-8")
    assert "`KEY_INVALID`" in rules


# -- the revocation list's freshness -------------------------------------------------------------

def _listed(issued_on: str) -> bytes:
    return S.revocation_list(issued_on=issued_on)


def test_a_list_dated_after_the_clock_plus_the_skew_is_refused():
    case = S.level1()   # now is 2026-12-03T19:00:00Z
    assert judge(case, revocations=_listed("2026-12-03T19:05:00Z")).outcome == "ACCEPTED"
    verdict = judge(case, revocations=_listed("2026-12-03T19:05:01Z"))
    assert verdict.outcome == "REFUSED" and verdict.codes == ("TIME_INVALID",)
    verdict = judge(case, revocations=_listed("2099-01-01T00:00:00Z"))
    assert verdict.codes == ("TIME_INVALID",)


def test_a_list_older_than_the_maximum_age_is_partial():
    case = S.level1()   # the list is issued 2026-12-03T18:00:00Z
    later = parse_time("2026-12-11T18:00:01Z")   # 8 days and a second later
    verdict = judge(case, now=later)
    assert verdict.outcome == "PARTIAL", verdict.codes
    r3 = {r.rule: r for r in verdict.results}["R3"]
    assert r3.status == "not_checked" and "revocation not checked: list is 8 days old" in r3.detail
    exactly = parse_time("2026-12-10T18:00:00Z")   # exactly 7 days
    assert judge(case, now=exactly).outcome == "ACCEPTED"
    verdict = judge(case, now=later, revocation_max_age=dt.timedelta(days=10))
    assert verdict.outcome == "ACCEPTED"


def test_a_list_issued_a_second_after_acceptance_is_not_good_years_later():
    case = S.level1()
    listed = _listed("2026-12-03T15:04:44Z")
    later = judge(case, revocations=listed, now=parse_time("2029-12-03T15:04:44Z"))
    assert later.outcome == "PARTIAL"


def test_the_output_always_prints_the_lists_age(tmp_path):
    files = Files(tmp_path, S.level1())
    code, out, _ = run(files.args())
    assert re.search(r"^revocations +list issued 2026-12-03T18:00:00Z, 0 days old \(1 h\)",
                     out, re.M), out
    code, out, _ = run(files.args(json=True))
    document = json.loads(out)
    assert document["revocationList"] == {"issuedOn": "2026-12-03T18:00:00Z",
                                          "ageSeconds": 3600, "ageDays": 0,
                                          "maxAgeDays": 7}
    code, out, _ = run(files.args(revocations=None))
    assert re.search(r"^revocations +no list was given", out, re.M), out
    code, out, _ = run(files.args(revocation_max_age="0"))
    assert code == 4 and "list is 0 days old" in out


@pytest.mark.parametrize("value", ["-1", "x", "1.5", "", "99999999999", "1e3", "36501"])
def test_a_malformed_maximum_age_is_bad_input(accepted, value):
    assert run(accepted.args(revocation_max_age=value))[0] == 6


def test_the_largest_maximum_age_is_a_hundred_years(accepted):
    assert run(accepted.args(revocation_max_age="36500"))[0] == 0


def test_the_document_explains_why_a_later_list_is_better_evidence():
    doc = (DOCS / "revocations-v1.md").read_text("utf-8")
    assert "discovered after" in doc and "7 days" in doc and "--revocation-max-age" in doc


# -- an unverified certificate is never "ok" or "signed" ----------------------------------------

CLAIM_RULES = ("R7", "R26", "R27", "R28", "R29", "R30")


@pytest.mark.parametrize("route, changes", [("github", {}),
                                            ("public-good", {"sigstore_root": None})])
def test_claims_of_an_unverified_certificate_are_not_ok_or_signed(tmp_path, route, changes):
    files = Files(tmp_path, S.level2(route))
    code, out, _ = run(files.args(**changes))
    assert code == 3
    for line in out.splitlines():
        rule = line.split(" ", 1)[0]
        if rule in CLAIM_RULES:
            assert "claims read, certificate NOT verified" in line, line
            assert " ok" not in line and "signed" not in line, line
        if line.startswith("signed "):
            assert "completion" not in line, line
    code, out, _ = run(files.args(json=True, **changes))
    rules = {r["id"]: r for r in json.loads(out)["rules"]}
    for rule in CLAIM_RULES:
        assert rules[rule]["result"] == "claims-read-not-verified", rule
        assert "signed" not in rules[rule]["detail"]
    assert "completion" not in json.loads(out)["signers"]
    assert json.loads(out)["certificate"] == "claims-read-not-verified"


def test_a_verified_certificate_route_still_says_ok(tmp_path):
    pytest.importorskip("sigstore")
    files = Files(tmp_path, S.level2("public-good"))
    code, out, _ = run(files.args(json=True))
    rules = {r["id"]: r for r in json.loads(out)["rules"]}
    assert code == 0 and all(rules[r]["result"] == "ok" for r in CLAIM_RULES)
    assert json.loads(out)["certificate"] == "verified"
    assert json.loads(run(Files(tmp_path, S.level1()).args(json=True))[1])["certificate"] is None


# -- an older Sigstore library is named with its version --------------------------------------

def test_an_older_sigstore_library_is_named_with_the_version_needed(monkeypatch):
    monkeypatch.setattr(certificates, "_installed_sigstore", lambda: "3.6.1")
    monkeypatch.setattr(certificates, "stage_two_check", lambda bundle, **kw: None)
    log_form = {"verificationMaterial": {"tlogEntries": []}}
    check = certificates.verify_bundle(log_form, route="public-good", trusted_root=b"{}",
                                       payload_type="x", payload=b"x")
    assert check.status == "not_checked" and check.needs == certificates.NEEDS_SIGSTORE_LIBRARY
    assert "3.6.1" in check.detail and ">=4.6,<5" in check.detail
    assert "not installed" not in check.detail
    monkeypatch.setattr(certificates, "_installed_sigstore", lambda: None)
    check = certificates.verify_bundle(log_form, route="public-good", trusted_root=b"{}",
                                       payload_type="x", payload=b"x")
    assert "not installed" in check.detail and ">=4.6,<5" in check.detail


def test_a_sigstore_library_that_breaks_on_import_gives_no_verdict(monkeypatch):
    import builtins
    # Import the real modules first, so that the broken import below cannot leave a
    # half-initialised module behind for other tests in the same worker.
    for name in ("sigstore.models", "sigstore.verify", "sigstore.verify.policy",
                 "sigstore_models.trustroot"):
        pytest.importorskip(name)
    real_import = builtins.__import__

    def broken(name, *args, **kwargs):
        if name.startswith("sigstore"):
            raise RuntimeError("a broken installation")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(certificates, "_installed_sigstore", lambda: "4.6.0")
    monkeypatch.setattr(builtins, "__import__", broken)
    # A supported version that does not load is the runtime's failure, not the receipt's: it
    # reaches the command's one guard (exit 5), never a verdict (VF-16).
    with pytest.raises(RuntimeError, match="a broken installation"):
        judge(S.level2("public-good"))


# -- base64 exactly as DSSE v1.0.2 says --------------------------------------------------------

@pytest.mark.parametrize("text, ok", [
    ("aGk=", True),             # standard, padded
    ("aGk_", False),            # URL-safe alphabet: one form only (RF-2)
    ("-_-_", False),            # URL-safe, a full quantum
    ("+/+/", True),             # standard, a full quantum
    ("aGk", False),             # unpadded
    ("aA", False),              # unpadded
    ("aA==", True),
    ("aB==", False),            # non-zero pad bits: not the canonical encoding
    ("aGk==", False),           # too much padding
    ("+_+_", False),            # both alphabets
    ("aG k=", False),           # white space
    ("", False),
])
@pytest.mark.requirement("RF-2")
def test_base64_standard_padded_and_canonical_only(text, ok):
    assert (decode_base64(text) is not None) is ok, text


def test_a_url_safe_receipt_and_an_unpadded_one_are_refused():
    case = S.level1()
    url = S.assemble(case, encoding="url-safe")
    assert url != S.assemble(case) and (b"-" in url or b"_" in url)
    verdict = judge(case, url)
    assert verdict.outcome == "REFUSED" and list(verdict.codes) == ["ENVELOPE_INVALID"]
    verdict = judge(case, S.assemble(case, encoding="unpadded"))
    assert verdict.outcome == "REFUSED" and "ENVELOPE_INVALID" in verdict.codes


def test_receipt_file_md_gives_one_base64_form_and_says_where_it_departs_from_dsse():
    doc = (DOCS / "receipt-file.md").read_text("utf-8")
    assert "never the\n  URL-safe one" in doc and "padded with `=`" in doc and "RFC 4648" in doc
    assert 'verifiers "MUST accept either" alphabet; ZTIP departs from it' in doc
    assert "A payload in URL-safe base64, without padding" not in doc


# -- bad input against REFUSED ------------------------------------------------------------------

def test_over_cap_anchor_files_are_bad_input_and_over_cap_evidence_is_refused(tmp_path):
    files = Files(tmp_path, S.level1())
    big_key = files.write("big.pem", b"A" * (MAX_KEY_FILE_BYTES + 1))
    assert run(files.args(plane_key=big_key))[0] == 6
    big_root = files.write("big-root.json", b" " * (MAX_TRUSTED_ROOT_BYTES + 1))
    assert run(files.args(sigstore_root=big_root))[0] == 6
    big_receipt = files.write("big.intoto.jsonl", b"x" * (MAX_RECEIPT_BYTES + 1))
    code, out, _ = run(files.args(json=True, other_receipt=big_receipt))
    assert code == 1 and "RECEIPT_TOO_LARGE" in json.loads(out)["codes"]
    big_output = files.write("big-output", b"x" * (MAX_OUTPUT_BYTES + 1))
    code, out, _ = run(files.args(json=True, check_output="lint=" + big_output))
    assert code == 1 and "EVIDENCE_DIGEST_MISMATCH" in json.loads(out)["codes"]
    r25 = {r["id"]: r for r in json.loads(out)["rules"]}["R25"]
    assert "over the cap" in r25["detail"]


def test_an_unsigned_other_receipt_is_refused_not_bad_input(tmp_path):
    case = S.level1()
    files = Files(tmp_path, case)
    other = files.write("other.intoto.jsonl",
                        S.assemble(case, signers={"acceptance": (S.STRANGER,)}))
    code, out, err = run(files.args(json=True, other_receipt=other))
    document = json.loads(out)
    assert code == 1 and err == ""
    assert document["codes"] == ["SIGNATURE_INVALID"]
    r23 = {r["id"]: r for r in document["rules"]}["R23"]
    assert r23["result"] == "refused" and "other receipt 1" in r23["detail"]


def test_the_line_between_bad_input_and_refused_is_documented():
    doc = (DOCS / "verifier.md").read_text("utf-8")
    assert "about themselves" in doc and "the receipt, the contract, the revocation list" in doc


# -- reason codes: copied from a FAILED acceptance, sorted --------------------------------------

@pytest.mark.requirement("AR-4", "AR-5")
def test_the_verdict_codes_are_sorted_and_include_the_plane_codes():
    case = S.level1()
    p = case["acceptance"]["predicate"]
    p["verificationResult"] = "FAILED"
    p["verifiedLevels"] = ["FAILED"]
    p[S.ZTIP + "reasonCodes"] = ["TIME_INVALID", "NONCE_REUSED"]
    case["completion"]["predicate"]["assurance"]["cleanCopy"] = False
    case["completion"]["predicate"]["checks"][1]["result"] = "FAILED"
    verdict = judge(case)
    assert verdict.outcome == "REFUSED"
    assert list(verdict.codes) == sorted(verdict.codes)
    assert {"TIME_INVALID", "NONCE_REUSED", "NOT_CLEAN_COPY",
            "RESULTS_CONTRADICT_STATUS"} <= set(verdict.codes)
    for result in verdict.results:
        assert list(result.codes) == sorted(result.codes)


def test_acceptance_rules_say_failed_codes_are_copied_and_sorted():
    doc = " ".join((DOCS / "acceptance-rules.md").read_text("utf-8").split())
    assert "MUST copy its own reason codes" in doc and "into the verdict" in doc
    assert "**sorted** in code point order" in doc


# -- the documents settle the remaining ambiguities ---------------------------------------------

def test_the_certificate_claims_are_documented_extension_by_extension():
    doc = (DOCS / "verifier.md").read_text("utf-8")
    for n in (8, 9, 10, 11, 12, 13, 14, 15, 17, 20, 21):
        assert f"1.3.6.1.4.1.57264.1.{n}" in doc, n
    assert "UTF8String" in doc and "exactly one" in doc and "handed no identity policy" in doc


def test_the_one_library_limit_is_recorded():
    doc = (DOCS / "verifier.md").read_text("utf-8")
    assert "one Sigstore library" in doc


def test_the_github_vectors_that_wait_on_the_timestamp_are_normative_and_incomplete():
    """They expect INCOMPLETE with no code, which a verifier without the timestamp-capable
    helper gives; one that gives anything else fails them."""
    readme = (REPO_ROOT / "vectors" / "v2" / "README.md").read_text("utf-8")
    assert "non-normative" not in readme and "timestamp-capable helper" in readme
    manifest = json.loads((REPO_ROOT / "vectors" / "v2" / "manifest.json").read_text())
    waiting = ("incomplete-github-", "settled-route-all-github-", "settled-route-only-github-")
    assert all(v["normative"] is True for v in manifest["vectors"])
    for v in manifest["vectors"]:
        reads = v["id"].startswith(("settled-certificate-timestamp-",
                                    "settled-certificate-time-gen-time-")) \
            and "-read-" in v["id"] or v["id"].startswith("settled-certificate-fulcio-") \
            and "-read-github-" in v["id"]
        if v["id"].startswith(waiting) or reads:
            assert v["route"] == "github", v["id"]
            assert (v["expect"]["verdict"], v["expect"]["codes"]) == ("INCOMPLETE", []), v["id"]


def test_evaluate_never_raises_on_hostile_side_inputs():
    case = S.level1()
    for revocation in (b"", b"\n", b"{}\n", b"\xff" * 100, None):
        for contracts in ((), (b"{",), (b"\xff",)):
            history = ContractHistory(tuple(ContractVersion.from_bytes(c) for c in contracts))
            for others in ((b"",), (b"\x00" * 10,), ()):
                evaluate(Inputs(receipt=S.assemble(case), repository=REPO, plane_id=S.PLANE_ID,
                                contracts=history, anchors=ANCHORS, revocations=revocation,
                                other_receipts=others, now=parse_time(case["now"])))


def test_the_codes_module_knows_key_invalid():
    assert C.KEY_INVALID in C.ACCEPTANCE_REASON_CODES
    assert revocations.read  # the reader stays importable for the plane
