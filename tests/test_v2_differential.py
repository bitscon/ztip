"""The differential sweep (``scripts/v2_sweep.py``, ``scripts/v2-differential.py``): every
single-field fault of the level-1, plane-witnessed and public-good passing receipts, the
public-good receipt's Sigstore bundle included, and pairs of those faults, judged by this
package's verifier and by a second one. Under the stage order (acceptance-rules.md, AR-12)
the same receipt gives the same verdict, codes and exit code in every conforming verifier.

The comparison runs only when ``ZTIP_SECOND_CHECKER`` names the second verifier's
executable; the shape of the sweep is checked always."""
from __future__ import annotations

import collections
import importlib.util
import math
import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import v2_sweep as W  # noqa: E402


def _differential():
    spec = importlib.util.spec_from_file_location(
        "v2_differential", REPO_ROOT / "scripts" / "v2-differential.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


#: Cases of the sweep, by route and statement kind. A change here is a change of the sweep.
#: A case whose receipt is byte for byte the passing one changes nothing and is left out.
CASES = {
    "level-1": {"enrollment": 240, "completion": 510, "acceptance": 380},
    "plane-witnessed": {"completion": 516, "witness": 243, "acceptance": 386},
    "public-good": {"completion": 516, "acceptance": 351, "bundle": 394, "root": 25},
    "p256-level-1": {"enrollment": 240, "completion": 510, "acceptance": 380},
    "p256-plane-witnessed": {"completion": 516, "witness": 243, "acceptance": 386},
}

#: Cases of two faults at once, for each route, in the comparison.
PAIRS = 500


def test_the_sweep_covers_every_field_of_every_statement():
    for route, kinds in CASES.items():
        found = list(W.cases(route))
        assert dict(collections.Counter(c["kind"] for c in found)) == kinds, route
        assert len({c["id"] for c in found}) == len(found), route
        for kind in set(kinds) - {"bundle", "root"}:  # neither is one line of the receipt
            ids = {c["id"] for c in found if c["kind"] == kind}
            assert f"{route}/{kind}/line-left-out" in ids
            for fault in W.LINE_FAULTS:
                assert f"{route}/{kind}/line/{fault}" in ids
            for fault in W.STRING_FAULTS:
                assert any(i.endswith(f"/{fault}") for i in ids), (kind, fault)
            for fault in W.MEMBER_FAULTS:
                assert any(i.endswith(f"/{fault}") for i in ids), (kind, fault)


@pytest.mark.requirement("VF-17")
@pytest.mark.requirement("VF-19")
def test_the_sweep_gives_every_p256_line_key_and_key_file_each_fault():
    """On the P-256 routes: every line a P-256 key signs, with its signature in every form
    that is not the one form (alone and beside the valid one) and signed by the Ed25519 key
    of its role; every bad key in the enrollment and in both key-file forms; and the ids of
    the other algorithm (VF-17 to VF-20)."""
    for route in ("p256-level-1", "p256-plane-witnessed"):
        ids = {c["id"] for c in W.p256_cases(route)}
        signed = ("enrollment", "completion", "acceptance") if route == "p256-level-1" \
            else ("enrollment", "witness", "acceptance")
        for kind in signed:
            if route == "p256-plane-witnessed" and kind == "enrollment":
                continue
            assert f"{route}/p256/{kind}/signed-by-ed25519-key" in ids, (route, kind)
            for fault in W.S.P256_SIGNATURE_FAULTS:
                assert f"{route}/p256/{kind}/signature/{fault}" in ids, (route, kind, fault)
                assert f"{route}/p256/{kind}/signature/{fault}/beside-valid" in ids
        for bad in W.S.bad_p256_keys():
            assert f"{route}/p256/plane-key-file/pem/{bad}" in ids
            assert f"{route}/p256/plane-key-file/raw-line/{bad}" in ids
            if route == "p256-level-1":
                assert f"{route}/p256/enrollment/key/{bad}" in ids
        assert f"{route}/p256/plane-key-file/id/ed25519" in ids
    assert not list(W.p256_cases("level-1"))


def test_the_sweep_changes_every_value_of_the_bundle():
    """Every value of the public-good receipt's bundle (envelope, verificationMaterial and
    the log entry) is changed; every base64 value in each other form (receipt-file.md,
    RF-2), every whole number in each other form (RF-13), and the keyid (RF-7)."""
    import json
    line = W.S.assemble(W.S.passing("public-good", "sha1")).splitlines()[0]
    bundle = json.loads(line)
    found = {(c["path"], c["fault"]) for c in W.cases("public-good") if c["kind"] == "bundle"}
    places = list(W._places(bundle))
    assert {p[0] for _, p in places} >= {"dsseEnvelope", "verificationMaterial"}
    assert any(p[:3] == ("verificationMaterial", "tlogEntries", 0) for _, p in places)
    base64 = numbers = 0
    for where, path in places:
        assert any(p == path for p, _ in found), path
        value = W._get(bundle, path)
        if where == "string" and W.standard_base64(value):
            base64 += 1
            for fault in W.BASE64_FAULTS:
                assert (path, fault) in found or W.BASE64_FAULTS[fault](value) == value, \
                    (path, fault)
        if where == "string" and value.isdigit():
            numbers += 1
            for fault in W.INTEGER_FAULTS:
                assert (path, fault) in found, (path, fault)
    assert base64 >= 8 and numbers >= 4
    for fault in W.KEYID_FAULTS:
        assert (("dsseEnvelope", "signatures", 0, "keyid"), fault) in found


def test_every_enumerated_field_takes_each_other_known_value():
    """A string field holding a value of one of the schemas' enumerations is set to each
    other value of it: the signing route to each other route, the binding to each other
    binding."""
    found = {(c["path"], c["fault"]) for c in W.cases("public-good") if c["kind"] == "completion"}
    route = ("predicate", "issuer", "signingRoute")
    assert {(route, "known-plane-witnessed"), (route, "known-github")} <= found
    binding = ("predicate", "repository", "binding", "type")
    assert any(p == binding and f.startswith("known-") for p, f in found)


def test_the_row_vectors_are_ones_the_comparison_runs():
    rows = W.vector_rows(_differential().load_manifest(W.Path(REPO_ROOT / "vectors" / "v2")))
    ids = {v["id"] for v in rows}
    for prefix in W.ROW_VECTORS:
        assert any(i.startswith(prefix) for i in ids), prefix
    assert len(rows) == ROWS


#: Row vectors the comparison runs with their own arguments.
ROWS = 1048


def test_pairs_are_drawn_the_same_way_every_time():
    first = [c["id"] for c in W.pairs("public-good", 40)]
    assert first == [c["id"] for c in W.pairs("public-good", 40)]
    assert len(set(first)) == 40
    for case in W.pairs("public-good", 40):
        assert case["receipt"] == W.receipt(case["case"])


def test_a_pair_whose_second_change_has_nothing_left_to_change_is_skipped():
    """Past the public-good route's 1288th pair the builder once stopped the sweep
    ("the body change changes nothing"): such a pair is skipped like one whose first change
    took away the place of the second, and the count asked for is still given."""
    assert len(list(W.pairs("public-good", 1500))) == 1500


#: What each small history of ``v2_sweep.history_order_cases`` gives, in every order of its
#: lines: (verdict, codes).
HISTORY_ORDER = {
    "honest": ("ACCEPTED", ()),
    "idle-same-seq": ("ACCEPTED", ()),
    "forged-before": ("REFUSED", ("CHAIN_BREAK_UNTRUSTED",)),
    "forged-same-old": ("REFUSED", ("CHAIN_BREAK_UNTRUSTED",)),
    "forged-p256": ("REFUSED", ("CHAIN_BREAK_UNTRUSTED",)),
    "forged-from-pinned": ("REFUSED", ("CHAIN_BREAK_UNTRUSTED",)),
    "trusted-fork": ("REFUSED", ("CONFLICTING_RECEIPTS",)),
    "trusted-fork-and-forged": ("REFUSED", ("CHAIN_BREAK_UNTRUSTED",)),
    "copies": ("ACCEPTED", ()),
    "copies-second-named": ("ACCEPTED", ()),
    "broken": ("REFUSED", ("KEY_INVALID",)),
    "loop-beside": ("REFUSED", ("KEY_INVALID",)),
}


def test_the_history_orders_are_every_order_of_each_small_history():
    assert set(W.HISTORY_ORDER_BASES) == set(HISTORY_ORDER)
    for route in W.ROUTES:
        found = list(W.history_order_cases(route))
        assert len({c["id"] for c in found}) == len(found)
        for name, items in W.HISTORY_ORDER_BASES.items():
            lines = sum(1 for i in items if not i.startswith("name "))
            group = [c for c in found if c["group"] == f"{route}/history-order/{name}"]
            assert len(group) == math.factorial(lines), (route, name)
            assert len({c["files"]["--key-history"] for c in group}) == len(group)


@pytest.mark.requirement("AC-5")
@pytest.mark.requirement("AC-14")
def test_the_order_of_a_key_historys_lines_never_changes_the_verdict(tmp_path):
    """Ruling B3: a verifier reads the whole history first, works out which breaks are trusted
    by walking back from the pinned key, and only then judges each record; so every order of
    each small history's lines gives this package's verifier one verdict, the history's."""
    D = _differential()
    from ztip.v2.conformance import load_manifest, text_args
    vectors = {v["id"]: v for v in load_manifest(D.VECTORS)}
    for route in ("level-1", "p256-level-1"):
        vector = vectors[W.ROUTES[route]]
        for number, case in enumerate(W.history_order_cases(route)):
            receipt = tmp_path / f"{route}-{number}"
            receipt.write_bytes(case["receipt"])
            history = tmp_path / f"{route}-{number}-history"
            history.write_bytes(case["files"]["--key-history"])
            argv = [str(receipt)] + text_args(vector, D.VECTORS)[1:] + [
                "--json", "--key-history", str(history)]
            verdict, codes, _ = D.reference(argv)
            name = case["group"].rsplit("/", 1)[1]
            assert (verdict, codes) == HISTORY_ORDER[name], case["id"]


@pytest.mark.skipif(not os.environ.get("ZTIP_SECOND_CHECKER"),
                    reason="ZTIP_SECOND_CHECKER names no second verifier")
def test_a_second_verifier_gives_the_same_verdict_and_codes_for_every_case(tmp_path):
    D = _differential()
    result = D.sweep([os.environ["ZTIP_SECOND_CHECKER"]], list(W.ROUTES), tmp_path, jobs=2,
                     pairs=PAIRS, rows=True)
    assert result["cases"] == sum(sum(k.values()) for k in CASES.values()) + PAIRS * len(CASES) \
        + ROWS
    assert result["differences"] == []
