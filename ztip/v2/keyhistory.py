"""The plane's key history (``docs/v2/acceptance-v1.md``, key changes).

The plane's acceptance key may change. Each change is a key-change entry: one in-toto
statement (predicate ``https://zerotrustintelligence.io/ztip/key-change/v1``) in one exact
DSSE envelope, signed by the key in force before it, naming the new key and the first seq of
the repository's chain that the new key signs. A key history file holds a repository's
entries, oldest first, one per line, each line ending in LF.

:func:`read` walks the file forward from the key the verifier pinned and believes an entry
only when everything about it holds. A history that cannot be used is refused whole
(``KEY_INVALID`` in rule R22.signature), and the pinned key alone is then in force. It never
raises on the file's content.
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
from .statements import KEY_CHANGE_PREDICATE, PAYLOAD_TYPE, STATEMENT_TYPE


@dataclass(frozen=True)
class KeyHistory:
    """The pinned key and the verified changes, each ``(seq, new key)``, in order."""

    pinned: bytes
    changes: tuple[tuple[int, bytes], ...] = ()

    def key_at(self, seq: Any) -> bytes:
        """The acceptance key in force at ``seq``: the new key of the last change whose seq
        is at or below it, else the pinned key. A seq that does not read gets the pinned
        key."""
        key = self.pinned
        if isinstance(seq, int) and not isinstance(seq, bool):
            for since, new in self.changes:
                if since <= seq:
                    key = new
        return key


def read(data: Any, *, pinned: bytes, witness_key: bytes | None, plane_id: Any,
         repository_id: Any) -> tuple[KeyHistory, str]:
    """``(history, "")`` when every entry in ``data`` holds, else ``(pinned only, why)``."""
    changes, why = _read(data, pinned=pinned, witness_key=witness_key, plane_id=plane_id,
                         repository_id=repository_id)
    if why:
        return KeyHistory(pinned), why
    return KeyHistory(pinned, changes), ""


def _read(data: Any, *, pinned: bytes, witness_key: bytes | None, plane_id: Any,
          repository_id: Any) -> tuple[tuple[tuple[int, bytes], ...], str]:
    if not isinstance(data, (bytes, bytearray)):
        return (), "the key history is not bytes"
    data = bytes(data)
    if len(data) > MAX_KEY_HISTORY_BYTES:
        return (), (f"the key history is {len(data)} bytes, over the cap of "
                    f"{MAX_KEY_HISTORY_BYTES}")
    if not data:
        return (), ""
    if b"\r" in data or not data.endswith(b"\n"):
        return (), "the key history is not lines each ending in a single LF"
    lines = data[:-1].split(b"\n")
    if len(lines) > MAX_KEY_CHANGES:
        return (), (f"the key history has {len(lines)} entries, over the cap of "
                    f"{MAX_KEY_CHANGES}")
    if not isinstance(repository_id, str):
        return (), "this acceptance has no chain whose repository the key history could be for"
    current, last_seq, changes = pinned, 0, []
    for number, raw in enumerate(lines, start=1):
        where = f"key history entry {number}"
        statement, why = _entry(raw, current, where)
        if why:
            return (), why
        p = statement["predicate"]
        new = decode_base64(p["newKey"]["publicKey"])
        if p["plane"]["id"] != plane_id:
            return (), f"{where} comes from another plane"
        if p["repositoryId"] != repository_id:
            return (), f"{where} is for another repository than this acceptance's chain"
        if p["previousKeyId"] != key_id(current):
            return (), f"{where} names another key than the key in force as previousKeyId"
        if p["seq"] <= last_seq:
            return (), f"{where} has a seq that is not above the entry before it"
        if new is None or len(new) != 32:
            return (), f"{where} names a new key that is not 32 bytes of standard base64"
        if is_unsafe_key(new):
            return (), f"{where} names {UNSAFE_KEY_REASON}"
        if new == current or (witness_key is not None and new == witness_key):
            return (), f"{where} names the key in force or the witness key as the new key"
        if p["newKey"]["keyId"] != key_id(new) or \
                statement["subject"][0]["digest"]["sha256"] != hashlib.sha256(new).hexdigest():
            return (), f"{where} has a key id or subject that is not the new key's"
        changes.append((p["seq"], new))
        current, last_seq = new, p["seq"]
    return tuple(changes), ""


def _entry(raw: bytes, current: bytes, where: str) -> tuple[Any, str]:
    """The statement of one entry line when it is one exact envelope, signed by ``current``,
    holding a key-change statement that matches its closed schema; else ``(None, why)``."""
    if not raw:
        return None, f"{where} is an empty line"
    problem = encoding_problem(raw)
    if problem:
        return None, f"{where} {problem}: it is UTF-8 JSON"
    try:
        envelope = jsonio.loads(raw)
    except jsonio.JSONFormatError as exc:
        return None, f"{where} is not one strict JSON object: {exc}"
    if not isinstance(envelope, dict) or non_ascii_name(envelope) is not None:
        return None, f"{where} is not a JSON object with printable ASCII member names"
    problem = _members_problem(envelope, ENVELOPE_MEMBERS, ENVELOPE_MEMBERS, "a DSSE envelope") \
        or _signature_members_problem(envelope.get("signatures"))
    shape = envelope_shape_problem(envelope)
    if problem is not None or shape is not None:
        return None, f"{where} is not one exact DSSE envelope"
    if envelope.get("payloadType") != PAYLOAD_TYPE:
        return None, f"{where} is not a DSSE envelope of an in-toto statement"
    if "plane" not in signed_by(envelope, {"plane": current}):
        return None, f"{where} is not signed by the acceptance key in force before it"
    statement, _, _, problem = read_payload(decode_base64(envelope.get("payload")))
    if problem:
        return None, f"{where} has a payload that {problem}"
    if schema.validate("key-change", statement):
        return None, f"{where} does not match the key-change schema"
    if statement.get("_type") != STATEMENT_TYPE or \
            statement.get("predicateType") != KEY_CHANGE_PREDICATE:
        return None, f"{where} is not a key-change/v1 statement"
    return statement, ""
