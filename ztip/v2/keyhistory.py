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
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

from . import jsonio, schema
from .keys import UNSAFE_KEY_REASON, is_unsafe_key
from .limits import MAX_KEY_CHANGES, MAX_KEY_HISTORY_BYTES
from .receipt import (ENVELOPE_MEMBERS, _members_problem, _signature_members_problem,
                      decode_base64, encoding_problem, envelope_shape_problem,
                      non_ascii_name, read_payload)
from .signatures import key_id, signed_by
from .statements import GENESIS_DIGEST, KEY_CHANGE_PREDICATE, PAYLOAD_TYPE, STATEMENT_TYPE


@dataclass(frozen=True)
class Change:
    """One verified key change: from ``seq`` on, ``new`` signs instead of ``old``; ``last``
    is the line digest of the last acceptance ``old`` signed (the fork marker)."""

    seq: int
    old: bytes
    new: bytes
    last: str


@dataclass(frozen=True)
class KeyHistory:
    """The pinned key, the line of verified changes in order, and the second handovers
    (forks) the history holds."""

    pinned: bytes
    changes: tuple[Change, ...] = ()
    seconds: tuple[Change, ...] = ()

    def key_at(self, seq: Any) -> bytes:
        """The acceptance key in force at ``seq``: the new key of the last change of the
        line whose seq is at or below it, else the line's oldest key (the pinned key when
        there is no change). A seq that does not read gets the pinned key."""
        if not isinstance(seq, int) or isinstance(seq, bool):
            return self.pinned
        key = self.changes[0].old if self.changes else self.pinned
        for change in self.changes:
            if change.seq <= seq:
                key = change.new
        return key

    def markers(self) -> tuple[Change, ...]:
        """Every change the history holds, the second handovers included."""
        return self.changes + self.seconds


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
    line: list[Change] = []
    seconds: list[Change] = []
    seen: set[bytes] = set()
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
        if raw in seen:
            continue                    # the same bytes twice count once
        seen.add(raw)
        if line and change.seq == line[-1].seq and change.old == line[-1].old:
            seconds.append(change)      # a second handover: a fork, never in force
            continue
        if line and change.old != line[-1].new:
            return KeyHistory(pinned), (f"{where} hands over from another key than the new "
                                        "key of the entry before it")
        if line and change.seq <= line[-1].seq:
            return KeyHistory(pinned), (f"{where} has a seq that is not above the entry "
                                        "before it")
        line.append(change)
    keys = [line[0].old] + [c.new for c in line]
    if pinned not in keys:
        return KeyHistory(pinned), ("the key history's line of keys does not hold the pinned "
                                    "key")
    return KeyHistory(pinned, tuple(line), tuple(seconds)), ""


def _key(member: Any, where: str, which: str) -> tuple[bytes | None, str]:
    raw = decode_base64(member["publicKey"])
    if raw is None or len(raw) != 32:
        return None, f"{where} names {which} that is not 32 bytes of standard base64"
    if is_unsafe_key(raw):
        return None, f"{where} names as {which} {UNSAFE_KEY_REASON}"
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
    if schema.validate("key-change", statement):
        return None, None, f"{where} does not match the key-change schema"
    if statement.get("_type") != STATEMENT_TYPE or \
            statement.get("predicateType") != KEY_CHANGE_PREDICATE:
        return None, None, f"{where} is not a key-change/v1 statement"
    p = statement["predicate"]
    old, why = _key(p["previousKey"], where, "an old key")
    if why:
        return None, None, why
    new, why = _key(p["newKey"], where, "a new key")
    if why:
        return None, None, why
    if new == old or (witness_key is not None and witness_key in (old, new)):
        return None, None, f"{where} names the old key as the new key, or the witness key"
    if statement["subject"][0]["digest"]["sha256"] != hashlib.sha256(new).hexdigest():
        return None, None, f"{where} has a subject that is not the new key's"
    last = p["lastAcceptanceDigest"]["sha256"]
    if last == GENESIS_DIGEST:
        return None, None, f"{where} names the genesis value as the old key's last acceptance"
    if signed_by(envelope, {"old": old, "new": new}) != ["old", "new"]:
        return None, None, f"{where} is not signed by both its old and its new key"
    return Change(p["seq"], old, new, last), statement, ""
