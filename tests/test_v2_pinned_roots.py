"""The pinned trusted root (docs/v2/verifier.md, VF-9): one set of data, shipped beside
the document and inside the package, and listed in the document's table; the test-only
list is the vectors' stand-in instance and nothing else."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
from pathlib import Path

from ztip.v2 import certificates

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "v2" / "pinned-trust-roots.json"
PACKAGED = ROOT / "ztip" / "v2" / "pinned-trust-roots.json"
LISTS = {"publicGood": "public-good", "testOnly": "test-only"}


def test_the_document_and_the_package_hold_the_same_bytes():
    assert DOC.read_bytes() == PACKAGED.read_bytes()
    assert certificates.pinned_roots() == json.loads(DOC.read_text("utf-8"))


def test_the_document_table_lists_every_pinned_entry_and_nothing_else():
    text = (ROOT / "docs" / "v2" / "verifier.md").read_text("utf-8")
    section = text.split("## The pinned trusted root", 1)[1].split("\n## ", 1)[0]
    rows = []
    for line in section.splitlines():
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) == 4 and cells[0] in LISTS.values():
            kind = re.match(r"`(\w+)`", cells[1]).group(1)
            hashes = re.findall(r"`([0-9a-f]{64})`", cells[2])
            start, _, end = cells[3].partition(" to ")
            rows.append((cells[0], kind, tuple(hashes), start, None if end == "no end" else end))
    pinned = certificates.pinned_roots()
    want = []
    for name, label in LISTS.items():
        for kind in ("certificateAuthorities", "timestampAuthorities", "tlogs", "ctlogs"):
            for entry in pinned[name][kind]:
                hashes = tuple(entry.get("certificates") or [entry.get("publicKey")])
                window = entry["validFor"]
                want.append((label, kind, hashes, window["start"], window.get("end")))
    assert rows == want


def test_the_test_only_list_is_the_stand_in_instance_and_starts_after_the_public_ones():
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        from v2_mock_sigstore import MockInstance
    finally:
        sys.path.remove(str(ROOT / "scripts"))
    root = MockInstance("public-good").pinned_root()
    listed = certificates.pinned_roots()["testOnly"]

    def digest(raw):
        return hashlib.sha256(base64.b64decode(raw)).hexdigest()

    for kind in ("certificateAuthorities", "timestampAuthorities"):
        assert [(e["certificates"], e["validFor"]) for e in listed[kind]] == [
            ([digest(c["rawBytes"]) for c in e["certChain"]["certificates"]], e["validFor"])
            for e in root[kind]]
    for kind in ("tlogs", "ctlogs"):
        assert [e["publicKey"] for e in listed[kind]] == [
            digest(e["publicKey"]["rawBytes"]) for e in root[kind]]
    public = {h for entries in certificates.pinned_roots()["publicGood"].values()
              for e in entries for h in (e.get("certificates") or [e.get("publicKey")])}
    test_only = {h for entries in listed.values()
                 for e in entries for h in (e.get("certificates") or [e.get("publicKey")])}
    assert not public & test_only


def test_without_the_switch_the_test_only_list_is_not_pinned():
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        from v2_mock_sigstore import MockInstance
    finally:
        sys.path.remove(str(ROOT / "scripts"))
    data = json.dumps(MockInstance("public-good").trusted_root()).encode()
    assert certificates.pin_problem(data, test_instance=True) is None
    assert "VF-9" in certificates.pin_problem(data)
