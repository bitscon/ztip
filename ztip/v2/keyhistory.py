"""The plane's key history (``docs/v2/acceptance-v1.md``, key changes, AC-3 to AC-6).

The plane's acceptance key may change. Each change is a key-change entry: one in-toto
statement (predicate ``https://zerotrustintelligence.io/ztip/key-change/v1``) in one exact
DSSE envelope, signed by both the old key and the new key, naming both keys, the first seq
of the repository's chain that the new key signs (the old key's retirement seq) and the line
digest of the last acceptance the old key signed (the fork marker). A key history file holds
a repository's entries, oldest first, one per line, each line ending in LF.

:func:`read` checks every entry by itself, then the line of keys: each entry's old key is
the new key of the entry before it, at a seq above it. An entry at the seq of the entry
before it that hands over from the same old key, in other bytes, is a second handover: a
fork, kept as evidence and never in force. The pinned key may be any key of the line, the
newest included; because each entry is signed by both its keys, the line is walked from it
backwards and forwards. A history that cannot be used is refused whole (``KEY_INVALID`` in
rule R22.signature), and the pinned key alone is then in force. It never raises on the
file's content.

Two entries are the same entry when their signed content (payload type and payload) is the
same, whatever envelope bytes are around it (AC-6). Two entries from one old key whose signed
content differs are a second handover wherever they sit: the history then makes no line, and
the pinned key and every key the history names are taken as the plane's (AC-5), so the fork
shows in R23 and R32 whatever key was pinned. A retired key never comes back (AC-4).

A chain's current key is the key that last signed an acceptance in it or the key an entry
handed it to (AC-10), so entries that hand an idle chain on sit at one seq, each naming the
fork marker of the one before it. A break record (predicate
``https://zerotrustintelligence.io/ztip/chain-break/v1``, AC-11 to AC-13), signed by its new
key alone, restarts a chain whose current key is lost: it is one more change of the line, but
the line is cut there, so the pinned key must be a key after the last break.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from typing import Any

from . import jsonio, schema
from .keys import UNSAFE_KEY_REASON, is_key_of, is_unsafe_key
from .limits import MAX_KEY_CHANGES, MAX_KEY_HISTORY_BYTES
from .receipt import (ENVELOPE_MEMBERS, _members_problem, _signature_members_problem,
                      decode_base64, encoding_problem, envelope_shape_problem,
                      non_ascii_name, read_payload)
from .signatures import key_id, key_id_algorithm, signed_by
from .statements import (CHAIN_BREAK_PREDICATE, GENESIS_DIGEST, KEY_CHANGE_PREDICATE,
                         PAYLOAD_TYPE, STATEMENT_TYPE)


@dataclass(frozen=True)
class Change:
    """One verified key change: from ``seq`` on, ``new`` signs instead of ``old``; ``last``
    is the line digest of the last acceptance ``old`` signed (the fork marker). A break
    record (``kind`` "break") is one too: ``old`` is the lost key, ``last`` the last
    acceptance the plane still holds, ``reason`` why, and ``line`` its own line digest, which
    the new chain's first acceptance names (AC-11)."""

    seq: int
    old: bytes
    new: bytes
    last: str
    content: str = ""
    number: int = 0
    kind: str = "change"
    reason: str = ""
    line: str = ""


@dataclass(frozen=True)
class KeyHistory:
    """The pinned key, the line of verified changes in order, every distinct entry the
    history holds (``entries``, the fork marker test reads them) and, when it holds a second
    handover, why (``fork``): there is then no line."""

    pinned: bytes
    changes: tuple[Change, ...] = ()
    entries: tuple[Change, ...] = ()
    fork: str = ""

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

    def keys_at(self, seq: Any) -> tuple[bytes, ...]:
        """The keys taken as the plane's at ``seq``: the key in force, or with a second
        handover every key of :meth:`line_keys`."""
        return self.line_keys() if self.fork else (self.key_at(seq),)

    def list_keys(self) -> tuple[bytes, ...]:
        """The keys a revocation list may be signed by (AC-4): the newest key alone, or with a
        second handover every key of :meth:`line_keys`."""
        return self.line_keys() if self.fork else (self.newest(),)

    def retired(self) -> tuple[bytes, ...]:
        """The retired keys of the line: every key of it but the newest."""
        return () if self.fork else tuple(k for k in self.line_keys() if k != self.newest())

    def key_at(self, seq: Any) -> bytes:
        """The acceptance key in force at ``seq``: the new key of the last change of the
        line whose seq is at or below it, else the line's oldest key (the pinned key when
        there is no change). A seq that does not read gets the newest key alone (AC-4)."""
        if not isinstance(seq, int) or isinstance(seq, bool):
            return self.newest()
        key = self.changes[0].old if self.changes else self.pinned
        for change in self.changes:
            if change.seq <= seq:
                key = change.new
        return key

    def markers(self) -> tuple[Change, ...]:
        """Every distinct entry the history holds, a second handover's included."""
        return self.entries

    def breaks(self) -> tuple[Change, ...]:
        """Every break record of the line, in order (none with a second handover)."""
        return () if self.fork else tuple(c for c in self.changes if c.kind == "break")

    def break_link(self, seq: Any) -> str | None:
        """The line digest the acceptance at ``seq`` must name when a break sits at that seq
        (the last break there, AC-13), else None."""
        found = None
        for change in self.breaks():
            if change.seq == seq:
                found = change.line
        return found

    def last_break_at_or_below(self, seq: Any) -> int | None:
        """The seq of the last break at or below ``seq``, else None."""
        if not isinstance(seq, int) or isinstance(seq, bool):
            return None
        seqs = [c.seq for c in self.breaks() if c.seq <= seq]
        return max(seqs) if seqs else None

    def break_above(self, seq: Any) -> Change | None:
        """The first break above ``seq``: an acceptance below it is never anchored (AC-13)."""
        if not isinstance(seq, int) or isinstance(seq, bool):
            return None
        for change in self.breaks():
            if change.seq > seq:
                return change
        return None


@dataclass(frozen=True)
class PlaneLine:
    """The keys taken as the plane's acceptance key, by what they sign (AC-4, AC-5, AC-8):
    this receipt's acceptance (the key in force at its seq, or with a second handover every
    key), an enrollment (any key of the line), a revocation list (the newest key alone, or
    with a second handover every key) and the retired keys of the line."""

    acceptance: tuple[bytes, ...]
    enrollment: tuple[bytes, ...]
    revocations: tuple[bytes, ...]
    retired: tuple[bytes, ...]


def plane_line(history: KeyHistory, seq: Any) -> PlaneLine:
    """The :class:`PlaneLine` of ``history`` for an acceptance at ``seq``."""
    return PlaneLine(history.keys_at(seq), history.line_keys(), history.list_keys(),
                     history.retired())


def read(data: Any, *, pinned: bytes, witness_key: bytes | None, plane_id: Any,
         repository_id: Any) -> tuple[KeyHistory, str]:
    """``(history, "")`` when the history holds, else ``(pinned only, why)``."""
    try:
        history, why = _read(data, pinned=pinned, witness_key=witness_key, plane_id=plane_id,
                             repository_id=repository_id)
    except (TypeError, ValueError, KeyError):
        return KeyHistory(pinned), "the key history cannot be read"
    if why:
        return KeyHistory(pinned), why
    return history, ""


def _read(data: Any, *, pinned: bytes, witness_key: bytes | None, plane_id: Any,
          repository_id: Any) -> tuple[KeyHistory, str]:
    if not isinstance(data, (bytes, bytearray)):
        return KeyHistory(pinned), "the key history is not bytes"
    data = bytes(data)
    if len(data) > MAX_KEY_HISTORY_BYTES:
        return KeyHistory(pinned), (f"the key history is {len(data)} bytes, over the cap of "
                                    f"{MAX_KEY_HISTORY_BYTES}")
    if not data:
        return KeyHistory(pinned), ""
    if b"\r" in data or not data.endswith(b"\n"):
        return KeyHistory(pinned), "the key history is not lines each ending in a single LF"
    lines = data[:-1].split(b"\n")
    if len(lines) > MAX_KEY_CHANGES:
        return KeyHistory(pinned), (f"the key history has {len(lines)} entries, over the cap "
                                    f"of {MAX_KEY_CHANGES}")
    if not isinstance(repository_id, str):
        return KeyHistory(pinned), ("this acceptance has no chain whose repository the key "
                                    "history could be for")
    entries: list[Change] = []
    seen: set[str] = set()
    for number, raw in enumerate(lines, start=1):
        where = f"key history entry {number}"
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
            continue                    # the same signed content twice counts once (AC-6)
        seen.add(change.content)
        entries.append(replace(change, number=number))
    by_old: dict[bytes, Change] = {}
    for change in entries:
        first = by_old.setdefault(change.old, change)
        if first is not change:
            # Two handovers from one key, wherever they sit: a fork, and neither is in
            # force (AC-6); the history makes no line (AC-5).
            return KeyHistory(pinned, (), tuple(entries),
                              f"the key history holds two different handovers from one key "
                              f"(entries {first.number} and {change.number}, at seq "
                              f"{first.seq} and {change.seq}): a second handover, a fork"), ""
    in_line = {entries[0].old} if entries else set()
    after_break = set(in_line)           # the keys from the last break's new key on (AC-12)
    held: dict[int, str] = {}            # the acceptance every event at a seq names (AC-12)
    broke: dict[int, str] = {}           # the line digest of the last break at a seq
    for i, change in enumerate(entries):
        where = f"key history entry {change.number}"
        if i and change.old != entries[i - 1].new:
            return KeyHistory(pinned), (f"{where} hands over from another key than the new "
                                        "key of the entry before it")
        if i and change.seq < entries[i - 1].seq:
            return KeyHistory(pinned), (f"{where} has a seq below the entry before it")
        named = held.setdefault(change.seq, change.last)
        if i and change.seq == entries[i - 1].seq:
            # AC-10: the chain was idle, every event at one seq names the same acceptance;
            # AC-12: an entry after a break at its seq names the last break there.
            wanted = broke.get(change.seq, named) if change.kind == "change" else named
            if change.last != wanted:
                return KeyHistory(pinned), (f"{where} sits at the seq of the entry before it "
                                            "and names another acceptance or break than it "
                                            "(AC-10, AC-12)")
        if change.new in in_line:
            return KeyHistory(pinned), (f"{where} hands over to a key the line already "
                                        "holds: a retired key never comes back into force")
        in_line.add(change.new)
        if change.kind == "break":
            after_break = set()
            broke[change.seq] = change.line
        after_break.add(change.new)
    if entries and pinned not in after_break:
        if pinned in in_line:
            return KeyHistory(pinned), ("the pinned key is a key before the key history's last "
                                        "chain break: a key before a break never vouches for "
                                        "one after it (AC-12)")
        return KeyHistory(pinned), ("the key history's line of keys does not hold the pinned "
                                    "key")
    return KeyHistory(pinned, tuple(entries), tuple(entries)), ""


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
                      line=hashlib.sha256(raw).hexdigest()), statement, ""
    last = p["lastAcceptanceDigest"]["sha256"]
    if last == GENESIS_DIGEST:
        return None, None, f"{where} names the genesis value as the old key's last acceptance"
    if signed_by(envelope, {"old": old, "new": new}) != ["old", "new"]:
        return None, None, f"{where} is not signed by both its old and its new key"
    return Change(p["seq"], old, new, last, content), statement, ""
