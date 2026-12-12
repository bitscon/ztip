"""The verifier's own checks before any Sigstore library: the bundle profile (RF-13), the log
entry's body (RF-14) and checkpoint (RF-15), the trusted root's form (VF-5) and validity
windows (VF-6), the key file (VF-7), the certificate's identity form (VF-8), and the
completion's assurance.checkCopy."""
from __future__ import annotations

import base64
import copy
import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import v2_test_signing as S  # noqa: E402

from ztip.v2 import certificates, leaf, receipt, schema, signatures  # noqa: E402

_BUNDLE = json.loads(S.assemble(S.passing("public-good", "sha1")).split(b"\n")[0])


def _bundle() -> dict:
    return copy.deepcopy(_BUNDLE)


def _entry(bundle: dict) -> dict:
    return bundle["verificationMaterial"]["tlogEntries"][0]


def _body(bundle: dict) -> bytes:
    return base64.b64decode(_entry(bundle)["canonicalizedBody"])


def test_the_passing_bundle_is_in_its_profile():
    assert receipt.bundle_problem(_bundle()) is None


@pytest.mark.parametrize("label,change,words", [
    ("a timestamp beside the log entry", lambda b: b["verificationMaterial"].update(
        timestampVerificationData={"rfc3161Timestamps": [{"signedTimestamp": "AAAA"}]}),
     "timestampVerificationData"),
    ("a second log entry", lambda b: b["verificationMaterial"]["tlogEntries"].append(
        _entry(b)), "not exactly one"),
    ("a second signature entry", lambda b: b["dsseEnvelope"]["signatures"].append(
        b["dsseEnvelope"]["signatures"][0]), "exactly one"),
    ("a log id of 31 bytes", lambda b: _entry(b)["logId"].update(
        keyId=base64.b64encode(b"x" * 31).decode()), "32 bytes"),
    ("a whole number with a leading zero", lambda b: _entry(b).update(
        integratedTime="0" + _entry(b)["integratedTime"]), "whole number"),
    ("no inclusion promise", lambda b: _entry(b).pop("inclusionPromise"), "inclusionPromise"),
    ("a promise with a space", lambda b: _entry(b)["inclusionPromise"].update(
        signedEntryTimestamp="AAAA AAAA"), "RF-2"),
    ("another kind", lambda b: _entry(b)["kindVersion"].update(kind="intoto"), "dsse"),
])
def test_a_bundle_outside_its_profile_is_refused(label, change, words):
    bundle = _bundle()
    change(bundle)
    problem = receipt.bundle_problem(bundle)
    assert problem and words in problem, (label, problem)


def test_the_body_must_be_its_canonical_form():
    body = _body(_bundle())
    assert receipt.body_problem(body, "body") is None
    spaced = json.dumps(json.loads(body), sort_keys=True).encode()
    assert "canonical" in receipt.body_problem(spaced, "body")
    assert "strict JSON" in receipt.body_problem(
        body.replace(b'"kind":"dsse"', b'"kind":"other","kind":"dsse"', 1), "body")
    upper = json.loads(body)
    upper["spec"]["payloadHash"]["value"] = upper["spec"]["payloadHash"]["value"].upper()
    assert "lower-case hex" in receipt.body_problem(receipt.canonical_body(upper), "body")


def test_the_certificate_in_pem_has_lf_line_ends_only():
    der = b"\x30" * 100
    text = base64.b64encode(der).decode()
    pem = ("-----BEGIN CERTIFICATE-----\n"
           + "".join(text[i:i + 64] + "\n" for i in range(0, len(text), 64))
           + "-----END CERTIFICATE-----\n").encode()
    assert receipt.pem_certificate(pem) == der
    assert receipt.pem_certificate(pem.replace(b"\n", b"\r\n")) is None
    assert receipt.pem_certificate(pem.rstrip(b"\n")) is None


def test_the_checkpoint_is_one_note_and_one_signature_line():
    note = _entry(_bundle())["inclusionProof"]["checkpoint"]["envelope"]
    assert receipt.note_problem(note, "note") is None
    assert "lines" in receipt.note_problem(note.replace("\n\n", "\nTimestamp: 1\n\n", 1),
                                           "note")
    assert "lines" in receipt.note_problem(note + note.split("\n\n")[1], "note")
    assert "em dash" in receipt.note_problem(note.replace("\u2014", "-"), "note")
    assert receipt.note_problem(note.replace("\n", "\r\n"), "note")


def test_the_trusted_root_is_held_to_its_form():
    root = S.trusted_root()
    assert certificates.trusted_root_problem(root) is None
    doc = json.loads(root)
    for change in (lambda d: d.update(extra=1), lambda d: d.pop("mediaType"),
                   lambda d: d.update(ctlogs=[]), lambda d: d.update(tlogs=d["tlogs"] * 2),
                   lambda d: d["tlogs"][0].update(hashAlgorithm="SHA2_384")):
        changed = copy.deepcopy(doc)
        change(changed)
        assert certificates.trusted_root_problem(json.dumps(changed).encode()), changed
    for data in (b"", b"\xef\xbb\xbf" + root, root + b"x", root.decode().encode("utf-16")):
        assert certificates.trusted_root_problem(data)


def test_a_retired_authority_or_log_key_is_not_handed_to_the_library():
    root = S.trusted_root()
    windowed, why = certificates.windowed_root(_bundle(), root)
    assert windowed is not None and why == ""
    for kind in ("certificateAuthorities", "tlogs", "ctlogs"):
        doc = json.loads(root)
        item = doc[kind][0]
        (item if kind == "certificateAuthorities" else item["publicKey"])["validFor"][
            "end"] = "2026-02-01T00:00:00Z"
        windowed, why = certificates.windowed_root(_bundle(), json.dumps(doc).encode())
        assert windowed is None and "VF-6" in why, kind



def test_the_leaf_issuer_is_matched_byte_for_byte_before_the_library():
    """VF-6: an authority whose subject is not, byte for byte, the leaf's issuer name is
    not handed to the library, whatever name comparison the library would make."""
    for old, new in ((b"mock public-good", b"MOCK public-good"),
                     (b"mock public-good", b"mock public-goo ")):
        doc = json.loads(S.trusted_root())
        for item in doc["certificateAuthorities"]:
            for cert in item["certChain"]["certificates"]:
                der = base64.b64decode(cert["rawBytes"])
                assert old in der
                cert["rawBytes"] = base64.b64encode(der.replace(old, new)).decode()
        windowed, why = certificates.windowed_root(_bundle(), json.dumps(doc).encode())
        assert windowed is None and "byte for byte" in why and "VF-6" in why, new


def test_a_key_file_holds_exactly_one_key():
    pem = S.public_pem(S.PLANE)
    assert signatures.load_public_key(b"  \n" + pem)
    for data in (pem + pem, pem + b"and some text\n"):
        with pytest.raises(signatures.KeyFormatError):
            signatures.load_public_key(data)


def test_a_certificate_identity_outside_its_form_is_not_in_the_profile():
    assert certificates.claims_of(_bundle(), "public-good") is not None
    bundle = _bundle()
    bundle["verificationMaterial"]["certificate"]["rawBytes"] = base64.b64encode(
        b"not a certificate").decode()
    assert certificates.claims_of(bundle, "public-good") is None
    assert leaf.IDENTITY_URI.fullmatch("https://github.com/o/r/.github/x.yml@refs/h")
    for uri in ("https://github.com/o r", "0https://github.com/o", "https://github.com/o\x00",
                "http://github.com/o", "https://github.com", "https://github..com/o",
                "https://.github.com/o", "https://github.com./o", "https://github.com/"):
        assert not leaf.IDENTITY_URI.fullmatch(uri), uri


def test_only_a_per_check_copy_may_say_clean_copy():
    completion = S.passing("level-1", "sha1")["completion"]
    assert completion["predicate"]["assurance"]["checkCopy"] == "per-check"
    assert schema.validate("completion", completion) == []
    for copy_kind, clean, valid in (("per-run", True, False), ("per-run", False, True),
                                    ("per-check", False, True), ("per-job", False, False),
                                    (None, True, False)):
        changed = copy.deepcopy(completion)
        assurance = changed["predicate"]["assurance"]
        assurance["cleanCopy"] = clean
        if copy_kind is None:
            del assurance["checkCopy"]
        else:
            assurance["checkCopy"] = copy_kind
        assert (schema.validate("completion", changed) == []) is valid, (copy_kind, clean)


@pytest.mark.parametrize("case", ["github", "public-good", "refusal"])
def test_the_examples_placeholder_certificate_is_refused_at_stage_2(case):
    """The examples have no certificate authority, so their bundles carry a placeholder where
    the certificate goes (receipt-file.md): a verifier refuses it by the leaf profile, at
    stage 2, before any library (VF-10)."""
    data = (REPO_ROOT / "examples" / "v2" / f"receipt-level-2-{case}.intoto.jsonl").read_bytes()
    bundle = receipt.parse(data).line("completion").bundle
    route = "github" if case == "github" else "public-good"
    refused = certificates.stage_two_check(bundle, route=route, trusted_root=None,
                                           test_instance=True)
    assert refused is not None and refused.stage == 2 and "VF-10" in refused.detail
