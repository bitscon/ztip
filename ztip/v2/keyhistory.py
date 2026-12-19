"""The plane's key history (``docs/v2/acceptance-v1.md``, key changes, AC-3 to AC-6, AC-10 to
AC-15).

The plane's acceptance key may change. Each change is a key-change entry: one in-toto
statement (predicate ``https://zerotrustintelligence.io/ztip/key-change/v1``) in one exact
DSSE envelope, signed by both the old key and the new key, naming both keys, the era of the
repository's chain and the first seq of that era the new key signs (the old key's retirement
seq) and the line digest of the last acceptance the old key signed (the fork marker). A key
history file holds a repository's entries, oldest first, one per line, each line ending in LF.

A chain's place is its position, ``(era, seq)``, ordered by era, then by seq (AC-1). A break
record (predicate ``https://zerotrustintelligence.io/ztip/chain-break/v1``, AC-11 to AC-15),
signed by its new key alone, ends its era at its seq when the chain's current key is lost: the
next era starts from seq 0 under the new key, and the keys of the era it ends are in force
there only below its seq.

:func:`read` reads the whole history and checks every record by itself before it judges
any: the order of the file's lines never changes what it finds (AC-5). Then which breaks
count: walking back from the pinned key, a record whose new key is a key reached is vouched
for by that key's signature, and its old key is reached in turn; a break whose new key is
never reached is untrusted wherever it sits in the file, read as absent and reported
(``CHAIN_BREAK_UNTRUSTED``, AC-14). Two records from one old key with other signed content
are a second handover: a fork, kept as evidence and never in force. Otherwise the records
are put in the line's order, each after the record whose new key is its old key, and the
line is checked: each record's old key is the new key of the record before it, in the
line's era where it sits, at its position or above it. An entry at the position of the
entry before it names the same fork marker (AC-10). A history that cannot be used
is refused whole (``KEY_INVALID`` in rule R22.signature), and the pinned key alone is then in
force. It never raises on the file's content.

A trusted break begins a fresh key history for the era it starts (AC-16): the verifier may be
given one file for each era, in any order, or more than one era's in one file, and reads them as one
history (AC-17), each file and each era within ``MAX_KEY_CHANGES``, and the files together
within ``MAX_KEY_HISTORY_TOTAL_BYTES`` and ``MAX_KEY_HISTORY_TOTAL_LINES``, a file given twice
counted twice: every cap is checked before any line is parsed. The line of keys starts in its
first era (AC-18): an era below it is not given, and no signature there is checked.

Judging a history takes time in proportion to its size (AC-17): the records are indexed by
their new key and by their old key, the walk back from the pinned key visits each record once,
and the line is put in order by following the index.

Two records are the same record when their signed content (payload type and payload) is the
same, whatever envelope bytes are around it (AC-6). A retired key never comes back (AC-4).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from typing import Any

from . import jsonio, schema
from .keys import UNSAFE_KEY_REASON, is_key_of, is_unsafe_key
from .limits import (MAX_KEY_CHANGES, MAX_KEY_HISTORY_BYTES, MAX_KEY_HISTORY_TOTAL_BYTES,
                     MAX_KEY_HISTORY_TOTAL_LINES)
from .receipt import (ENVELOPE_MEMBERS, _members_problem, _signature_members_problem,
                      decode_base64, encoding_problem, envelope_shape_problem,
                      non_ascii_name, read_payload)
from .signatures import key_id, key_id_algorithm, signed_by
from .statements import (CHAIN_BREAK_PREDICATE, GENESIS_DIGEST, KEY_CHANGE_PREDICATE,
                         PAYLOAD_TYPE, STATEMENT_TYPE)


def position(value: Any) -> tuple[int, int] | None:
    """``value`` as a chain position ``(era, seq)`` of two integers, never negative, else
    None."""
    if not isinstance(value, tuple) or len(value) != 2:
        return None
    if not all(isinstance(x, int) and not isinstance(x, bool) and x >= 0 for x in value):
        return None
    return value


@dataclass(frozen=True)
class Change:
    """One verified key change: from ``seq`` of era ``era`` on, ``new`` signs instead of
    ``old``; ``last`` is the line digest of the last acceptance ``old`` signed (the fork
    marker). A break record (``kind`` "break") is one too: it ends era ``era`` at ``seq``,
    ``old`` is the lost key, ``last`` the last acceptance the plane still holds in the era,
    ``reason`` why, and ``lines`` the line digest of every envelope of it the history holds,
    one of which the next era's first acceptance names (AC-11, AC-13)."""

    seq: int
    old: bytes
    new: bytes
    last: str
    content: str = ""
    number: int = 0
    kind: str = "change"
    reason: str = ""
    lines: tuple[str, ...] = ()
    era: int = 0

    @property
    def history_era(self) -> int:
        """The era whose key history holds this record (AC-16): an entry's own, a break's next
        era."""
        return self.era + 1 if self.kind == "break" else self.era

    @property
    def at(self) -> tuple[int, int]:
        """The record's position: where the old key stops."""
        return (self.era, self.seq)

    @property
    def start(self) -> tuple[int, int]:
        """The position from which the new key signs: an entry's own, a break's next era
        from seq 0."""
        return (self.era + 1, 0) if self.kind == "break" else (self.era, self.seq)


@dataclass(frozen=True)
class KeyHistory:
    """The pinned key, the line of verified changes in order, every distinct record the
    history holds that counts (``entries``, the fork marker test reads them), when it holds a
    second handover, why (``fork``): there is then no line. ``followed`` is True when a key
    history was given and read (its eras then bound where a key is in force), and
    ``untrusted`` says why breaks the pinned key does not reach were read as absent
    (AC-14)."""

    pinned: bytes
    changes: tuple[Change, ...] = ()
    entries: tuple[Change, ...] = ()
    fork: str = ""
    followed: bool = False
    untrusted: str = ""
    first: int = 0

    def first_era(self) -> int:
        """The line's first era (AC-18): every era below it is not given (0 without a line)."""
        return self.first if self.followed and not self.fork else 0

    def given(self, at: Any) -> bool:
        """Whether the history of the era of position ``at`` was given (AC-18): True unless a
        key history was followed and ``at`` sits in an era below the line's first era, below
        the break of the line that ends that era when the line holds it. A position that
        does not read is given (AC-4 judges it)."""
        at = position(at)
        if at is None or at[0] >= self.first_era():
            return True
        ended = self.ending_break(at[0])
        return ended is not None and ended.seq <= at[1]

    def newest(self) -> bytes:
        """The newest key of the line (AC-5): the last change's new key, else the pinned
        key."""
        return self.changes[-1].new if self.changes else self.pinned

    def line_keys(self) -> tuple[bytes, ...]:
        """Every key of the line, oldest first; with a second handover, the pinned key and
        every key the history names (AC-5)."""
        if self.fork:
            keys = [self.pinned]
            for change in self.entries:
                keys += [change.old, change.new]
            return tuple(dict.fromkeys(keys))
        if not self.changes:
            return (self.pinned,)
        return (self.changes[0].old,) + tuple(c.new for c in self.changes)

    def keys_at(self, at: Any) -> tuple[bytes, ...]:
        """The keys taken as the plane's at position ``at``: the key in force (none when no
        key is in force there), or with a second handover every key of :meth:`line_keys`."""
        if self.fork:
            return self.line_keys()
        key = self.key_at(at)
        return () if key is None else (key,)

    def list_keys(self) -> tuple[bytes, ...]:
        """The keys a revocation list may be signed by (AC-4): the newest key alone, or with a
        second handover every key of :meth:`line_keys`."""
        return self.line_keys() if self.fork else (self.newest(),)

    def retired(self) -> tuple[bytes, ...]:
        """The retired keys of the line: every key of it but the newest."""
        return () if self.fork else tuple(k for k in self.line_keys() if k != self.newest())

    def last_era(self) -> int:
        """The era the line ends in: the one its last break starts, else its first era."""
        ends = [c.era + 1 for c in self.changes if c.kind == "break"]
        return ends[-1] if ends else self.first_era()

    def key_at(self, at: Any) -> bytes | None:
        """The acceptance key in force at position ``at`` (AC-4, AC-12): the new key of the
        last change of the line whose new key signs from ``at`` or below, else the line's
        oldest key (the pinned key when there is no change); None where no key is in force,
        given a key history: at or above a break's seq in the era it ends, or in an era the
        line does not reach. A position that does not read gets the newest key alone
        (AC-4)."""
        at = position(at)
        if at is None:
            return self.newest()
        if not self.followed:
            return self.pinned if not self.changes else self.newest()
        if at[0] > self.last_era() or not self.given(at):
            return None
        if at[0] < self.first_era():
            return None                  # at or above the break that ends an era not given
        key = self.changes[0].old if self.changes else self.pinned
        for change in self.changes:
            if change.kind == "break" and change.era == at[0] and change.seq <= at[1]:
                return None
            if change.start <= at:
                key = change.new
        return key

    def markers(self) -> tuple[Change, ...]:
        """Every distinct record the history holds that counts, a second handover's
        included."""
        return self.entries

    def breaks(self) -> tuple[Change, ...]:
        """Every break record of the line, in order (none with a second handover)."""
        return () if self.fork else tuple(c for c in self.changes if c.kind == "break")

    def era_break(self, era: Any) -> Change | None:
        """The break of the line that started ``era`` (its era is one less), else None."""
        if not isinstance(era, int) or isinstance(era, bool):
            return None
        for change in self.breaks():
            if change.era + 1 == era:
                return change
        return None

    def ending_break(self, era: Any) -> Change | None:
        """The break of the line that ends ``era``, else None."""
        for change in self.breaks():
            if change.era == era:
                return change
        return None


@dataclass(frozen=True)
class PlaneLine:
    """The keys taken as the plane's acceptance key, by what they sign (AC-4, AC-5, AC-8):
    this receipt's acceptance (the key in force at its position, none when no key is in force
    there, or with a second handover every key), an enrollment (any key of the line), a
    revocation list (the newest key alone, or with a second handover every key) and the
    retired keys of the line."""

    acceptance: tuple[bytes, ...]
    enrollment: tuple[bytes, ...]
    revocations: tuple[bytes, ...]
    retired: tuple[bytes, ...]
    #: AC-18: the line's first era, and whether this acceptance sits in an era not given.
    first_era: int = 0
    unknown: bool = False


def plane_line(history: KeyHistory, at: Any) -> PlaneLine:
    """The :class:`PlaneLine` of ``history`` for an acceptance at position ``at``."""
    return PlaneLine(history.keys_at(at), history.line_keys(), history.list_keys(),
                     history.retired(), history.first_era(), not history.given(at))


def not_given(first: int) -> str:
    """The limit line of AC-18 for a line whose first era is ``first``."""
    return f"key history before era {first} not given, signatures in it not checked"


#: The last history read and what it was read with. One verification reads one history
#: more than once (the verdict, then the report's chain-break limits); reading is pure, so the
#: second reading is the first one's result, and a history's signatures are checked once
#: (AC-17: judging it takes time in proportion to its size). Compared by equality, never
#: hashed.
_last: list = []


def read(data: Any, *, pinned: bytes, witness_key: bytes | None, plane_id: Any,
         repository_id: Any) -> tuple[KeyHistory, str]:
    """``(history, "")`` when the history holds, else ``(pinned only, why)``; either way
    ``history.untrusted`` says why breaks the pinned key does not reach were read as absent
    (AC-14)."""
    given = _files(data)
    asked = None
    if given is not None and all(isinstance(v, (str, bytes)) or v is None
                                 for v in (pinned, witness_key, plane_id, repository_id)):
        asked = (tuple(given), pinned, witness_key, plane_id, repository_id)
        if _last and _last[0] == asked:
            return _last[1]
    try:
        history, why = _read(data, pinned=pinned, witness_key=witness_key, plane_id=plane_id,
                             repository_id=repository_id)
    except (TypeError, ValueError, KeyError):
        return KeyHistory(pinned), "the key history cannot be read"
    found = (KeyHistory(pinned, untrusted=history.untrusted), why) if why else (history, "")
    if asked is not None:
        _last[:] = [asked, found]
    return found


def _files(data: Any) -> list[bytes] | None:
    """The key history's files: one file's bytes, or a list or tuple of them (AC-17)."""
    if isinstance(data, (bytes, bytearray)):
        return [bytes(data)]
    if isinstance(data, (list, tuple)) and data and \
            all(isinstance(one, (bytes, bytearray)) for one in data):
        return [bytes(one) for one in data]
    return None


def _read(data: Any, *, pinned: bytes, witness_key: bytes | None, plane_id: Any,
          repository_id: Any) -> tuple[KeyHistory, str]:
    files = _files(data)
    if files is None:
        return KeyHistory(pinned), "the key history is not bytes"
    many = len(files) > 1
    # AC-17: the files together, a file given twice counted twice, before any line is read.
    total = sum(len(one) for one in files)
    if total > MAX_KEY_HISTORY_TOTAL_BYTES:
        return KeyHistory(pinned), (f"the key history files given are {total} bytes together, "
                                    f"over the cap of {MAX_KEY_HISTORY_TOTAL_BYTES} (AC-17)")
    total = sum(one.count(b"\n") + (1 if one and not one.endswith(b"\n") else 0)
                for one in files)
    if total > MAX_KEY_HISTORY_TOTAL_LINES:
        return KeyHistory(pinned), (f"the key history files given hold {total} lines together, "
                                    f"over the cap of {MAX_KEY_HISTORY_TOTAL_LINES} (AC-17)")
    named = []                           # (where, line) of every line of every file
    era0 = False                         # an empty file: era 0's history, no change (AC-17)
    for f, one in enumerate(files, start=1):
        what = f"key history file {f}" if many else "the key history"
        if len(one) > MAX_KEY_HISTORY_BYTES:
            return KeyHistory(pinned), (f"{what} is {len(one)} bytes, over the cap of "
                                        f"{MAX_KEY_HISTORY_BYTES}")
        if not one:
            era0 = True
            continue
        if b"\r" in one or not one.endswith(b"\n"):
            return KeyHistory(pinned), f"{what} is not lines each ending in a single LF"
        lines = one[:-1].split(b"\n")
        if len(lines) > MAX_KEY_CHANGES:
            return KeyHistory(pinned), (f"{what} has {len(lines)} entries, over the cap "
                                        f"of {MAX_KEY_CHANGES}")
        named += [((f"key history file {f} entry {n}" if many else f"key history entry {n}"),
                   raw) for n, raw in enumerate(lines, start=1)]
    if not named:
        return KeyHistory(pinned, followed=True), ""
    if not isinstance(repository_id, str):
        return KeyHistory(pinned), ("this acceptance has no chain whose repository the key "
                                    "history could be for")
    entries: list[Change] = []
    seen: dict[str, int] = {}
    for number, (where, raw) in enumerate(named, start=1):
        change, statement, why = _entry(raw, witness_key, where)
        if why:
            return KeyHistory(pinned), why
        p = statement["predicate"]
        if p["plane"]["id"] != plane_id:
            return KeyHistory(pinned), f"{where} comes from another plane"
        if p["repositoryId"] != repository_id:
            return KeyHistory(pinned), (f"{where} is for another repository than this "
                                        "acceptance's chain")
        if change.content in seen:
            # The same signed content twice counts once (AC-6), and every envelope of a break
            # is its line, whichever comes first in the file (AC-13).
            kept = entries[seen[change.content]]
            entries[seen[change.content]] = replace(
                kept, lines=kept.lines + tuple(d for d in change.lines if d not in kept.lines))
            continue
        seen[change.content] = len(entries)
        entries.append(replace(change, number=number))
    # AC-16, AC-17: each era's history, over every file given, holds at most the cap, each
    # signed content once; a break counts in the era it starts.
    count: dict[int, int] = {}
    for change in entries:
        count[change.history_era] = count.get(change.history_era, 0) + 1
    over = sorted(era for era, n in count.items() if n > MAX_KEY_CHANGES)
    if over:
        return KeyHistory(pinned), (f"the key history of era {over[0]} holds {count[over[0]]} "
                                    f"records over the files given, over the cap of "
                                    f"{MAX_KEY_CHANGES} for one era (AC-17)")
    return _judge(entries, pinned=pinned, era0=era0)


def _judge(entries: list[Change], *, pinned: bytes, era0: bool) -> tuple[KeyHistory, str]:
    """The history whose distinct records are ``entries`` (each verified by itself), judged
    whole (AC-5, AC-6, AC-14, AC-18), in time in proportion to their number (AC-17)."""
    # The whole history is read: from here on nothing depends on the order of its lines
    # (AC-5). Records are taken by position, then by signed content.
    entries = sorted(entries, key=lambda c: (c.at, c.content))
    # AC-14: a break counts only through the pinned key. Walking back from it, a record whose
    # new key is a key reached is vouched for by that key's signature, and its old key is
    # reached in turn. A break whose new key is never reached is untrusted wherever it sits:
    # read as absent, never weighed, and refused with its own code. The records are indexed
    # by their new key, so the walk visits each of them once.
    by_new: dict[bytes, list[Change]] = {}
    for change in entries:
        by_new.setdefault(change.new, []).append(change)
    reached = {pinned}
    waiting = [pinned]
    while waiting:
        for change in by_new.pop(waiting.pop(), ()):
            if change.old not in reached:
                reached.add(change.old)
                waiting.append(change.old)
    dropped = [c for c in entries if c.kind == "break" and c.new not in reached]
    untrusted = ""
    if dropped:
        numbers = sorted(c.number for c in dropped)
        untrusted = (f"key history entr{'y' if len(dropped) == 1 else 'ies'} "
                     + ", ".join(str(n) for n in numbers)
                     + (" is a chain break" if len(dropped) == 1 else " are chain breaks")
                     + " whose new key no walk back from the pinned key reaches, wherever it "
                     "sits in the file: untrusted, read as absent (AC-14)")
        entries = [c for c in entries if not (c.kind == "break" and c.new not in reached)]
    by_old: dict[bytes, Change] = {}
    for change in entries:
        first = by_old.setdefault(change.old, change)
        if first is not change:
            # Two handovers from one key, wherever they sit: a fork, and neither is in
            # force (AC-6); the history makes no line (AC-5).
            return KeyHistory(pinned, (), tuple(entries),
                              f"the key history holds two different handovers from one key "
                              f"(entries {first.number} and {change.number}, at era "
                              f"{first.era} seq {first.seq} and era {change.era} seq "
                              f"{change.seq}): a second handover, a fork",
                              followed=True, untrusted=untrusted), ""
    entries = _line_order(entries, by_old)
    in_line = {entries[0].old} if entries else set()
    # AC-18: a line whose first record is a break starts in the era that break starts (or in
    # era 0, when the break ends era 0 and era 0's history was given as an empty file); the
    # break itself sits in the era it ends. Any other line starts in era 0.
    era = entries[0].era if entries and entries[0].kind == "break" else 0
    first = era + 1 if entries and entries[0].kind == "break" and not (era == 0 and era0) \
        else 0
    if era0 and era > 0:
        # Era 0's history given, and the line starts with a break ending a later era: the
        # histories of the eras between are left out, and the records make no one line.
        return KeyHistory(pinned, untrusted=untrusted), (
            f"key history entry {entries[0].number} begins the line with a break ending era "
            f"{era}, while era 0's history is given: the history of the eras between is left "
            "out, so the records make no one line of keys (AC-18)")
    named: dict[tuple[int, int], str] = {}   # what every record at a position names
    starts: dict[int, tuple[str, ...]] = {}  # the line digests an era's seq 0 names (AC-12)
    for i, change in enumerate(entries):
        where = f"key history entry {change.number}"
        if i and change.old != entries[i - 1].new:
            return KeyHistory(pinned, untrusted=untrusted), (
                f"{where} hands over from a key no other record of the history hands the "
                "chain to: its records do not make one line of keys")
        if change.era != era:
            return KeyHistory(pinned, untrusted=untrusted), (
                f"{where} carries era {change.era}, and the line is in era {era} where it "
                "sits (AC-10)")
        if i and change.at < entries[i - 1].at:
            return KeyHistory(pinned, untrusted=untrusted), (
                f"{where} has a position below the record before it in the line")
        if change.seq == 0 and era in starts and change.last not in starts[era]:
            return KeyHistory(pinned, untrusted=untrusted), (
                f"{where} is at seq 0 of era {era} and names another line than the break "
                "that started the era (AC-12)")
        wanted = named.setdefault(change.at, change.last)
        if change.last != wanted:
            return KeyHistory(pinned, untrusted=untrusted), (
                f"{where} names another acceptance or break than the record before it at its "
                "position (AC-10, AC-12)")
        if change.new in in_line:
            return KeyHistory(pinned, untrusted=untrusted), (
                f"{where} hands over to a key the line already holds: a retired key never comes "
                "back into force")
        in_line.add(change.new)
        if change.kind == "break":
            era += 1
            starts[era] = change.lines
    if entries and pinned not in in_line:
        return KeyHistory(pinned, untrusted=untrusted), (
            "the key history's line of keys does not hold the pinned key")
    return KeyHistory(pinned, tuple(entries), tuple(entries), followed=True,
                      untrusted=untrusted, first=first), ""


def _line_order(entries: list[Change], by_old: dict[bytes, Change]) -> list[Change]:
    """``entries`` (each from its own old key, by position) in the line's order (AC-5): from
    the first record whose old key is no record's new key (or, when every one is, the first),
    each record after the one whose new key is its old key; records the walk does not reach
    follow by position, so the line check refuses them."""
    if not entries:
        return []
    news = {c.new for c in entries}
    first = next((c for c in entries if c.old not in news), entries[0])
    ordered = [first]
    taken = {id(first)}                  # each record once: a set, not a search of the list
    while len(ordered) < len(entries):
        following = by_old.get(ordered[-1].new)
        if following is None or id(following) in taken:
            break
        ordered.append(following)
        taken.add(id(following))
    return ordered + [c for c in entries if id(c) not in taken]


def _key(member: Any, where: str, which: str) -> tuple[bytes | None, str]:
    raw = decode_base64(member["publicKey"])
    if raw is None:
        return None, f"{where} names {which} that is not standard base64"
    if is_unsafe_key(raw):
        return None, f"{where} names as {which} {UNSAFE_KEY_REASON}"
    if not is_key_of(key_id_algorithm(member["keyId"]), raw):
        return None, (f"{where} names {which} that is no key of the algorithm its id names, "
                      "in its one form (VF-17, VF-20)")
    if member["keyId"] != key_id(raw):
        return None, f"{where} names {which} whose key id is not its own"
    return raw, ""


def _entry(raw: bytes, witness_key: bytes | None, where: str
           ) -> tuple[Change | None, Any, str]:
    """One entry line by itself: one exact envelope holding a key-change statement that
    matches its closed schema, whose keys are safe and its own, signed by both its old and
    its new key; else ``(None, None, why)``."""
    if not raw:
        return None, None, f"{where} is an empty line"
    problem = encoding_problem(raw)
    if problem:
        return None, None, f"{where} {problem}: it is UTF-8 JSON"
    try:
        envelope = jsonio.loads(raw)
    except jsonio.JSONFormatError as exc:
        return None, None, f"{where} is not one strict JSON object: {exc}"
    if not isinstance(envelope, dict) or non_ascii_name(envelope) is not None:
        return None, None, f"{where} is not a JSON object with printable ASCII member names"
    problem = _members_problem(envelope, ENVELOPE_MEMBERS, ENVELOPE_MEMBERS, "a DSSE envelope") \
        or _signature_members_problem(envelope.get("signatures"))
    shape = envelope_shape_problem(envelope)
    if problem is not None or shape is not None:
        return None, None, f"{where} is not one exact DSSE envelope"
    if envelope.get("payloadType") != PAYLOAD_TYPE:
        return None, None, f"{where} is not a DSSE envelope of an in-toto statement"
    statement, _, _, problem = read_payload(decode_base64(envelope.get("payload")))
    if problem:
        return None, None, f"{where} has a payload that {problem}"
    is_break = isinstance(statement, dict) and \
        statement.get("predicateType") == CHAIN_BREAK_PREDICATE
    kind = "chain-break" if is_break else "key-change"
    if schema.validate(kind, statement):
        return None, None, f"{where} does not match the {kind} schema"
    if statement.get("_type") != STATEMENT_TYPE or statement.get("predicateType") != \
            (CHAIN_BREAK_PREDICATE if is_break else KEY_CHANGE_PREDICATE):
        return None, None, f"{where} is not a {kind}/v1 statement"
    p = statement["predicate"]
    old, why = _key(p["previousKey"], where, "an old key")
    if why:
        return None, None, why
    new, why = _key(p["newKey"], where, "a new key")
    if why:
        return None, None, why
    if witness_key is not None and witness_key in (old, new):
        return None, None, f"{where} names the witness key as its old or its new key"
    if new == old:
        return None, None, f"{where} names the old key as the new key"
    if statement["subject"][0]["digest"]["sha256"] != hashlib.sha256(new).hexdigest():
        return None, None, f"{where} has a subject that is not the new key's"
    content = envelope["payloadType"] + "\x00" + envelope["payload"]
    if is_break:
        last = p["lastHeldDigest"]["sha256"]
        if last == GENESIS_DIGEST:
            return None, None, (f"{where} names the genesis value as the last acceptance the "
                                "plane holds")
        # AC-11: the new key alone signs a break; the lost key is never asked for or read.
        if "new" not in signed_by(envelope, {"new": new}):
            return None, None, f"{where} is a break record not signed by its new key"
        return Change(p["seq"], old, new, last, content, kind="break", reason=p["reason"],
                      lines=(hashlib.sha256(raw).hexdigest(),), era=p["era"]), statement, ""
    last = p["lastAcceptanceDigest"]["sha256"]
    if last == GENESIS_DIGEST:
        return None, None, f"{where} names the genesis value as the old key's last acceptance"
    if signed_by(envelope, {"old": old, "new": new}) != ["old", "new"]:
        return None, None, f"{where} is not signed by both its old and its new key"
    return Change(p["seq"], old, new, last, content, era=p["era"]), statement, ""
