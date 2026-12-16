"""Every number in docs/v2 and in the ZTIP 2.0 part of CONFORMANCE.md is the
constants table's (ztip/v2/constants.json), or says why it is not a quantity.

Each case below changes one number in a copy of the documents (or the table
alone) and requires the check to fail at that place; the unchanged copy passes.
Numbers written as words and frequency words ("daily") are numbers too.
"""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import conformance_index as CI  # noqa: E402


@pytest.fixture
def copy(tmp_path):
    shutil.copytree(REPO_ROOT / "docs" / "v2", tmp_path / "docs" / "v2")
    shutil.copy(REPO_ROOT / "CONFORMANCE.md", tmp_path / "CONFORMANCE.md")
    shutil.copy(REPO_ROOT / "ztip" / "v2" / "constants.json", tmp_path / "constants.json")
    return tmp_path


def _problems(root: Path) -> list:
    return CI.number_problems(docs=root / "docs" / "v2", conformance=root / "CONFORMANCE.md",
                              table=root / "constants.json")


def _edit(path: Path, old: str, new: str) -> None:
    text = path.read_text("utf-8")
    assert text.count(old) == 1, f"{old!r} is not in {path.name} exactly once"
    path.write_text(text.replace(old, new), "utf-8")


def test_the_documents_as_they_are_agree_with_the_table(copy):
    assert [str(p) for p in _problems(copy)] == []


CHANGES = [
    # A cited specification's number is held by constants.json's citations.
    ("docs/v2/acceptance-v1.md", "(RFC 6979)", "(RFC 6978)"),
    ("docs/v2/verifier.md", "FIPS 186-5", "FIPS 186-4"),
    ("docs/v2/revocations-v1.md", "each once, at most 4096.", "each once, at most 8192."),
    ("docs/v2/receipt-file.md", "| `MAX_REVOKED_KEYS` | 4096 |", "| `MAX_REVOKED_KEYS` | 8192 |"),
    ("docs/v2/acceptance-rules.md", "each with five minutes of clock skew",
     "each with fifty minutes of clock skew"),
    ("docs/v2/revocations-v1.md", "The file is at most 1 MiB", "The file is at most 2 MiB"),
    ("docs/v2/contract-terms-v1.md", "A contract text is at most 1 MiB",
     "A contract text is at most 2 MiB"),
    ("docs/v2/revocations-v1.md", "a fresh list at least daily", "a fresh list at least weekly"),
    ("docs/v2/revocations-v1.md", "plus the five-minute skew", "plus the ten-minute skew"),
    ("docs/v2/receipt-file.md", "| `MAX_CONTRACT_BYTES` | 1 048 576 |",
     "| `MAX_CONTRACT_BYTES` | 2 097 152 |"),
    ("docs/v2/conformance.md", "60 seconds by default", "90 seconds by default"),
    ("CONFORMANCE.md", "exits 0, 1, 3 or 4 for", "exits 0, 1, 3 or 6 for"),
    # Counts written as words after a range or "all", and code points and byte values.
    ("docs/v2/contract-terms-v1.md", "one to three of `plane-witnessed`",
     "one to four of `plane-witnessed`"),
    ("docs/v2/contract-terms-v1.md", "one to three of `plane-witnessed`",
     "one or two of `plane-witnessed`"),
    ("docs/v2/contract-terms-v1.md", "**Signing routes.** All three routes",
     "**Signing routes.** All four routes"),
    ("docs/v2/receipt-file.md", "(`U+2014`, the UTF-8", "(`U+2015`, the UTF-8"),
    ("docs/v2/receipt-file.md", "bytes `0xE2 0x80", "bytes `0xE3 0x80"),
    ("docs/v2/receipt-file.md", "(`0x20` to `0x7E`: a letter", "(`0x20` to `0x7F`: a letter"),
    ("docs/v2/verifier.md", "(tag `0x0C`, the", "(tag `0x0D`, the"),
]


@pytest.mark.parametrize("name,old,new", CHANGES)
def test_a_changed_number_in_a_document_fails_the_check(copy, name, old, new):
    _edit(copy / name, old, new)
    problems = _problems(copy)
    assert problems, f"changing {old!r} to {new!r} passed the check"
    assert any(Path(name).name in str(p) for p in problems)


def test_a_value_changed_in_the_table_alone_fails_the_check(copy):
    table = json.loads((copy / "constants.json").read_text("utf-8"))
    for entry in table["constants"]:
        if entry["name"] == "MAX_REVOKED_KEYS":
            entry["value"] = 8192
    (copy / "constants.json").write_text(json.dumps(table), "utf-8")
    problems = _problems(copy)
    assert any("MAX_REVOKED_KEYS" in str(p) for p in problems)


def test_a_new_number_the_table_does_not_hold_fails_the_check(copy):
    path = copy / "docs" / "v2" / "revocations-v1.md"
    path.write_text(path.read_text("utf-8") + "\nA list is fetched at most 77 times.\n", "utf-8")
    assert any("77" in str(p) for p in _problems(copy))


def test_a_new_number_written_as_a_word_fails_the_check(copy):
    path = copy / "docs" / "v2" / "witness-v1.md"
    path.write_text(path.read_text("utf-8") + "\nA token is kept for nineteen days.\n", "utf-8")
    assert any("nineteen" in str(p) for p in _problems(copy))


def test_the_legacy_part_of_conformance_md_is_not_read(copy):
    path = copy / "CONFORMANCE.md"
    path.write_text(path.read_text("utf-8") + "\nAt most 12345 legacy envelopes.\n", "utf-8")
    assert [str(p) for p in _problems(copy)] == []


def test_the_check_runs_in_the_index_check(copy, monkeypatch):
    """--check reports number problems: build() returns them with the others."""
    _edit(copy / "docs" / "v2" / "revocations-v1.md", "each once, at most 4096.",
          "each once, at most 8192.")
    monkeypatch.setattr(CI, "CONSTANTS", copy / "constants.json")
    monkeypatch.setattr(CI, "CONFORMANCE_MD", copy / "CONFORMANCE.md")
    _, problems = CI.build(docs=copy / "docs" / "v2")
    assert any("8192" in str(p) for p in problems)


#: Number forms the check reads besides plain digits and number words: long numbers
#: that are not digests, decimals that are not versions, ordinals, small count words
#: before a counted noun, and numbers in code spans.
ADDED = [
    ("A receipt is at most 16777216 bytes.", "16777216"),
    ("A receipt is at most 10000000 lines.", "10000000"),
    ("A list is at most 1.5 MiB.", "1.5"),
    ("A list is at most 9.0 lines.", "9.0"),
    ("The 65th level of nesting is read.", "65th"),
    ("Run it with `--jobs 17` at most.", "17"),
    ("Three statements are read in one line.", "Three"),
    # Digits mixed with letters, an underscore, an x or superscripts, and periods
    # written as phrases: refused, since the table cannot hold them.
    ("A list is at most 8k lines.", "8k"),
    ("A list is at most 0x2000 lines.", "0x2000"),
    ("A list is at most 8_192 lines.", "8_192"),
    ("A list is at most 2\u00b9\u00b3 lines.", "2\u00b9\u00b3"),
    ("A list is fetched twice a day.", "twice a day"),
    ("A list is fetched 3 times a week.", "3 times a week"),
    ("A list is kept for a fortnight.", "a fortnight"),
    ("A list is kept for a quarter.", "a quarter"),
    ("A list is kept for a week.", "a week"),
    ("A list is fetched fortnightly.", "fortnightly"),
    ("A list is fetched quarterly.", "quarterly"),
    # A comparison before a number is read unless a library's name stands right before it;
    # a leading dot, digits after a hyphen, a decimal or an array in a code span, a line
    # position past the most lines a receipt holds, a duration other than the example
    # report's, and a number in fenced code are read too.
    ("A nesting of >65 levels is refused.", "65"),
    ("A line is at most <=600000 bytes.", "600000"),
    ("A list is at most .6 MiB.", ".6"),
    ("A list is refused at depth-65.", "65"),
    ("A list nests at most `65.0` levels.", "65.0"),
    ("A list holds `[65]` entries at most.", "65"),
    ("A receipt is read up to line 9999.", "9999"),
    ("A check runs for (2 min 0 s) at most.", "2"),
    ("Run it as:\n\n```\nztip verify-receipt --max-lines 99\n```", "99"),
    # Number words the check reads, or refuses wherever they stand.
    ("A key is tried thrice.", "thrice"),
    ("The hundredth line is refused.", "hundredth"),
    ("The sixteenth line is read.", "sixteenth"),
    ("A list is at most half a MiB.", "half"),
    ("A list is fetched a couple of times.", "a couple"),
    ("A list is kept for a score of days.", "a score"),
    # Loose quantities, a version after v with two digits, and made-up test, SHA and curve
    # numbers: the masks hold only the values the documents use.
    ("A list holds a pair of keys.", "a pair of"),
    ("A list holds a trio of keys.", "a trio of"),
    ("A list holds a gross of keys.", "a gross of"),
    ("A list holds hundreds of keys.", "hundreds of"),
    ("A list holds dozens of keys.", "dozens of"),
    ("A list is at most double the cap.", "double"),
    ("A list is read by the v65 reader.", "v65"),
    ("A list holds x = 65 keys.", "65"),
    ("A list passes TEST 17.", "17"),
    ("A list is hashed with SHA-17.", "17"),
    # Sizes in byte-unit words or a count word before a binary unit, and the loose
    # quantities a word can hide: the table reads sizes in digits only.
    ("A list is at most one MiB.", "one MiB"),
    ("A list is at most two MiB.", "two MiB"),
    ("A list is at most one GiB.", "one GiB"),
    ("A list is at most a mebibyte.", "mebibyte"),
    ("A list is at most a megabyte.", "megabyte"),
    ("A list is at most a kilobyte.", "kilobyte"),
    ("A list is at most a gigabyte.", "gigabyte"),
    ("A list is at most triple the cap.", "triple"),
    ("A list is at most quadruple the cap.", "quadruple"),
    ("A list holds a handful of keys.", "a handful of"),
    ("A list holds several keys.", "several"),
    ("A list holds a few keys.", "a few"),
    ("A list is fetched three times.", "three times"),
    ("A key is trusted for an hour.", "an hour"),
    ("A key is trusted for a day.", "a day"),
    ("Its part XVI holds the keys.", "XVI"),
]


@pytest.mark.parametrize("sentence,token", ADDED)
def test_an_added_number_in_another_form_fails_the_check(copy, sentence, token):
    path = copy / "docs" / "v2" / "witness-v1.md"
    path.write_text(path.read_text("utf-8") + "\n" + sentence + "\n", "utf-8")
    assert any(repr(token) in str(p) for p in _problems(copy)), sentence


def test_a_small_count_word_changed_before_its_noun_fails_the_check(copy):
    _edit(copy / "docs" / "v2" / "receipt-file.md", "**Two statements of one known kind",
          "**Three statements of one known kind")
    assert any("Three" in str(p) and "DUPLICATE" in str(p) for p in _problems(copy))


@pytest.mark.parametrize("text", ["a digest such as 3f786850e387550fdab836ed7e6dc881de23001b",
                                  "the version v1.0.2 of DSSE", "Python 3.12 or later",
                                  "the library sigstore>=4.6,<5", "`sigstore>=4.6,<5`",
                                  "the receipt's line 3", "lines 1 and 2", "a level-2 receipt",
                                  "UTF-16 text", "ECMA-262", "`[1]`", "`1.0`",
                                  "a single line", "a stage 4 fault", "stage 1, 2 or 3",
                                  "the TEST DOUBLE", "inside double quotes", "SHA-512"])
def test_digests_and_versions_are_still_not_numbers(copy, text):
    path = copy / "docs" / "v2" / "witness-v1.md"
    path.write_text(path.read_text("utf-8") + "\nThis names " + text + ".\n", "utf-8")
    assert [str(p) for p in _problems(copy)] == []


@pytest.mark.parametrize("name", ["RF-65", "R33", "AR-99", "VF-40", "CF-9"])
def test_a_reference_to_an_identifier_no_document_defines_fails(copy, name):
    path = copy / "docs" / "v2" / "witness-v1.md"
    path.write_text(path.read_text("utf-8") + "\nSee " + name + ".\n", "utf-8")
    statements, _ = CI.extract(copy / "docs" / "v2", CI.vocabulary())
    problems = CI.reference_problems(statements, copy / "docs" / "v2", copy / "CONFORMANCE.md")
    assert any(name.split(".")[0] in str(p) for p in problems), name


def test_every_reference_in_the_documents_names_a_defined_identifier(copy):
    statements, _ = CI.extract(copy / "docs" / "v2", CI.vocabulary())
    assert [str(p) for p in CI.reference_problems(statements, copy / "docs" / "v2",
                                                  copy / "CONFORMANCE.md")] == []


def _algorithm_problems(root: Path) -> list:
    return CI.algorithm_problems(docs=root / "docs" / "v2", table=root / "constants.json",
                                 conformance=root / "CONFORMANCE.md")


def test_the_documents_name_the_table_s_digests(copy):
    assert [str(p) for p in _algorithm_problems(copy)] == []


@pytest.mark.parametrize("old,new", [
    ("by the SHA-256 of each certificate", "by the SHA-384 of each certificate"),
    ("`hashAlgorithm` (exactly `SHA2_256`)", "`hashAlgorithm` (exactly `SHA2_384`)"),
    ("The log's id MUST be the SHA-256 of", "The log's id MUST be the SHA-512 of"),
])
def test_a_changed_digest_name_fails_the_check(copy, old, new):
    _edit(copy / "docs" / "v2" / "verifier.md", old, new)
    assert _algorithm_problems(copy)


@pytest.mark.parametrize("name,old,new", [
    ("verifier.md", "| `buildTrigger` | `1.3.6.1.4.1.57264.1.20` |",
     "| `buildTrigger` | `1.3.6.1.4.1.57264.1.21` |"),
    ("verifier.md", "| `issuer` (the token issuer) | extension `1.3.6.1.4.1.57264.1.8` |",
     "| `issuer` (the token issuer) | extension `1.3.6.1.4.1.57264.1.9` |"),
    ("acceptance-rules.md", "the Build Trigger (.1.20)", "the Build Trigger (.1.19)"),
    ("verifier.md", "appears only beside `.1.8`", "appears only beside `.1.9`"),
    ("verifier.md", "| key usage | `2.5.29.15` | yes |", "| key usage | `2.5.29.15` | no |"),
    ("verifier.md", "| subject alternative name | `2.5.29.17` | yes |",
     "| subject alternative name | `2.5.29.17` | no |"),
    ("verifier.md", "| Fulcio's | `1.3.6.1.4.1.57264.1.8` to `.1.22` | no |",
     "| Fulcio's | `1.3.6.1.4.1.57264.1.8` to `.1.22` | yes |"),
    ("verifier.md", "its version `v1`, the log's id", "its version `v2`, the log's id"),
    ("witness-v1.md", "`https://token.actions.githubusercontent.com` (R31)",
     "`https://token.actions.example.com` (R31)"),
])
def test_a_changed_claim_number_criticality_version_or_issuer_fails_the_check(copy, name, old, new):
    """Claim numbers, the profile's critical flags, the timestamp's version and the token
    issuer are constants.json identifiers: a document that changes one alone fails."""
    docs = copy / "docs" / "v2"
    _edit(docs / name, old, new)
    assert CI.identifier_problems(docs, copy / "constants.json")
