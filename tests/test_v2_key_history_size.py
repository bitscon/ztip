"""The whole key history a verifier is given is bounded, and judging it takes time in
proportion to its size (acceptance-v1.md, AC-17; conformance review 28, finding 1).

Each file of a key history and each era have their own caps; the files together have two
more, ``MAX_KEY_HISTORY_TOTAL_BYTES`` and ``MAX_KEY_HISTORY_TOTAL_LINES``, a file given twice
counted twice, checked before any line is parsed. Within them the history is judged in time
in proportion to its records: the walk back from the pinned key, the line's order and the
fork test each use an index, never a search of the records for each record. Review 28's long
lines (100 to 400 eras of 16 records, one file an era) took the reference seconds and the
second checker minutes; each is now answered within a second.
"""

import contextlib
import functools
import io
import json
import random
import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import v2_sweep as W  # noqa: E402
from ztip.v2 import command, keyhistory, limits  # noqa: E402
from ztip.v2.conformance import load_manifest, text_args  # noqa: E402

VECTORS = REPO_ROOT / "vectors" / "v2"
#: The kickoff's bound for each long line, whatever its size.
SECOND = 1.0
#: The eras of 16 records each that the whole history's caps hold.
ERAS_AT_CAP = limits.MAX_KEY_HISTORY_TOTAL_LINES // limits.MAX_KEY_CHANGES


@functools.lru_cache(maxsize=None)
def _line(eras: int, forged: bool = False) -> dict:
    return W.long_line_case("level-1", eras, forged=forged)


def _judge(tmp_path: Path, case: dict) -> tuple[dict, int, float]:
    """The reference's JSON report, exit code and seconds for ``case`` on the level-1 route."""
    vector = {v["id"]: v for v in load_manifest(VECTORS)}[W.ROUTES["level-1"]]
    receipt = tmp_path / "receipt"
    receipt.write_bytes(case["receipt"])
    argv = [str(receipt)] + text_args(vector, VECTORS)[1:] + ["--json"]
    for number, data in enumerate(case["files"]["--key-history"]):
        history = tmp_path / f"history-{number}"
        history.write_bytes(data)
        argv += ["--key-history", str(history)]
    out = io.StringIO()
    keyhistory._last.clear()                      # read afresh, not the last reading
    started = time.perf_counter()
    with contextlib.redirect_stdout(out):
        exit_code = command.main(argv)
    return json.loads(out.getvalue()), exit_code, time.perf_counter() - started


@pytest.mark.requirement("AC-17")
def test_a_line_of_eras_at_the_whole_history_caps_is_judged_within_a_second(tmp_path):
    case = _line(ERAS_AT_CAP)
    files = case["files"]["--key-history"]
    assert sum(f.count(b"\n") for f in files) == limits.MAX_KEY_HISTORY_TOTAL_LINES
    assert sum(len(f) for f in files) <= limits.MAX_KEY_HISTORY_TOTAL_BYTES
    _judge(tmp_path, case)                        # imports warmed
    report, exit_code, took = _judge(tmp_path, case)
    took = min(took, _judge(tmp_path, case)[2])   # the better of two, on a busy machine
    assert (report["verdict"], report["codes"], exit_code) == ("PARTIAL", [], 4)
    assert any(line.startswith("link not checked") for line in report["limits"])
    assert took < SECOND, took


@pytest.mark.requirement("AC-17")
@pytest.mark.parametrize("eras, forged", [(100, False), (200, False), (400, False),
                                          (200, True)])
def test_review_28s_long_lines_are_answered_within_a_second(tmp_path, eras, forged):
    """Over the whole history's line cap: unusable before any line is parsed."""
    report, exit_code, took = _judge(tmp_path, _line(eras, forged))
    assert report["verdict"] == "REFUSED" and "KEY_INVALID" in report["codes"]
    assert exit_code == 1
    assert took < SECOND, took


@pytest.mark.requirement("AC-17")
def test_a_forged_line_within_the_caps_is_refused_within_a_second(tmp_path):
    """Review 28's attack within the caps: records in made-up eras chained to the key a
    published break hands over from do not line up with that break."""
    _judge(tmp_path, _line(3, True))              # imports warmed
    report, exit_code, took = _judge(tmp_path, _line(ERAS_AT_CAP, True))
    took = min(took, _judge(tmp_path, _line(ERAS_AT_CAP, True))[2])
    assert (report["verdict"], report["codes"], exit_code) == ("REFUSED", ["KEY_INVALID"], 1)
    assert took < SECOND, took


def _synthetic(n: int, *, strangers: int = 0) -> tuple[list, bytes]:
    """A line of ``n`` verified key changes in era 0, at seqs 1 onward, each record already
    read, beside ``strangers`` breaks whose new keys nobody reaches; and its newest key."""
    keys = [b"ztip test only: synthetic key %d" % i for i in range(n + 1)]
    entries = [keyhistory.Change(i + 1, keys[i], keys[i + 1], "%064x" % (i + 1),
                                 content=f"change {i}", number=i + 1) for i in range(n)]
    entries += [keyhistory.Change(i + 1, keys[i], b"ztip test only: stranger %d" % i,
                                  "%064x" % (i + 1), content=f"break {i}", number=n + i + 1,
                                  kind="break", reason="KEY_LOST", lines=("%064x" % i,))
                for i in range(strangers)]
    random.Random(28).shuffle(entries)
    return entries, keys[-1]


@pytest.mark.requirement("AC-17")
def test_judging_a_history_takes_time_in_proportion_to_its_size():
    """The judging step alone, past the caps: a walk that searched the records again for
    each key it reached would take hours here, not under a second."""
    entries, newest = _synthetic(50_000, strangers=20_000)
    started = time.perf_counter()
    history, problem = keyhistory._judge(entries, pinned=newest, era0=False)
    took = time.perf_counter() - started
    assert problem == ""
    assert len(history.changes) == 50_000 and history.newest() == newest
    assert history.untrusted.startswith("key history entries ")
    assert took < SECOND, took


def _files(*sizes_and_lines: tuple[int, int]) -> list[bytes]:
    """Files of the given sizes and line counts, never parsed: the caps refuse them first."""
    return [(b"x" * (size - lines)) + b"\n" * lines if lines else b"x" * size
            for size, lines in sizes_and_lines]


def _read(files) -> str:
    return keyhistory.read(files, pinned=b"\x01" * 32, witness_key=None, plane_id="p",
                           repository_id="1")[1]


@pytest.mark.requirement("AC-17")
def test_the_whole_history_caps_count_a_file_given_twice_twice(monkeypatch):
    calls = []
    monkeypatch.setattr(keyhistory, "_entry", lambda *a: calls.append(a) or (None, None, "x"))
    line_cap, byte_cap = limits.MAX_KEY_HISTORY_TOTAL_LINES, limits.MAX_KEY_HISTORY_TOTAL_BYTES
    one = _files((limits.MAX_KEY_CHANGES, limits.MAX_KEY_CHANGES))[0]
    copies = line_cap // limits.MAX_KEY_CHANGES
    assert "over the cap of" not in _read([one] * copies)          # at the line cap
    assert calls, "a history at the caps is read"
    calls.clear()
    assert "lines together, over the cap" in _read([one] * copies + [b"\n"])
    assert not calls, "nothing is parsed over the caps"
    big = _files((limits.MAX_KEY_HISTORY_BYTES, 1))[0]
    copies = byte_cap // limits.MAX_KEY_HISTORY_BYTES
    assert "bytes together, over the cap" not in _read([big] * copies)
    calls.clear()
    assert "bytes together, over the cap" in _read([big] * copies + [b"x"])
    assert not calls


@pytest.mark.requirement("AR-20")
def test_a_partial_verdict_shows_in_not_checked_whether_its_signatures_were_checked():
    """Review 28, finding 2: a receipt every line of which a stranger signed is partial when
    its era's key history is not given, like a genuine receipt checked before a break; only
    ``notChecked`` tells them apart, and a policy that takes partial receipts reads it."""
    vectors = {v["id"]: v for v in load_manifest(VECTORS)}

    def not_checked(name: str) -> tuple[str, set]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            command.main(text_args(vectors[name], VECTORS) + ["--json"])
        report = json.loads(out.getvalue())
        return report["verdict"], {entry["rule"] for entry in report["notChecked"]}

    forged, rules = not_checked("settled-era-history-old-receipt-stranger-not-given-sha1")
    assert forged == "PARTIAL" and {"R2", "R22.signature"} <= rules
    genuine, rules = not_checked("settled-era-history-old-receipt-archived-sha1")
    assert genuine == "PARTIAL" and not {"R2", "R22.signature"} & rules
