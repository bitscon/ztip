"""The plane's signed key revocation list (``docs/v2/revocations-v1.md``).

A revocation list is one in-toto statement (predicate
``https://zerotrustintelligence.io/ztip/revocations/v1``) in one DSSE envelope,
signed by the plane's acceptance key, in a file of one line. It names the gate
keys and level-2 witness keys the plane revoked, by key id, each with the time
from which it no longer counts. Rule R3 reads it: a key revoked at or before the
plane's ``timeVerified`` is ``KEY_REVOKED``.

:func:`read` checks everything about the list before any entry is believed: the
size cap, the framing, the strict JSON, the exact envelope, the plane
acceptance key's signature, the schema, that its subject is that key and that it
comes from the expected plane, that no key is listed twice, and that no key it
names is a small-order or non-canonical key (``ztip.v2.keys``: such a key must
never have been enrolled, and a list naming one is refused ``KEY_INVALID``). It
never raises on the file's content. How fresh the list must be is rule R3's
question: it depends on the verifier's clock.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping

from . import codes as C
from . import jsonio, schema
from .keys import UNSAFE_KEY_REASON, is_unsafe_key_id
from .limits import MAX_REVOCATION_BYTES, MAX_SIGNATURES
from .receipt import decode_base64, encoding_problem, non_ascii_name
from .signatures import signed_by
from .statements import PAYLOAD_TYPE, REVOCATIONS_PREDICATE, STATEMENT_TYPE


@dataclass(frozen=True)
class RevocationList:
    """A verified revocation list: its plane, when it was issued, and the revoked
    key ids with the time each stopped counting."""

    plane_id: str
    issued_on: datetime
    revoked: Mapping[str, datetime]

    def revoked_at(self, key_id: Any, when: datetime) -> bool:
        """True when ``key_id`` was revoked at or before ``when``."""
        since = self.revoked.get(key_id) if isinstance(key_id, str) else None
        return since is not None and since <= when


def read(data: Any, *, plane_key: Any, plane_id: Any) -> tuple[RevocationList | None, str]:
    """The verified list in ``data``, or ``(None, why)``."""
    listed, why, _ = read_coded(data, plane_key=plane_key, plane_id=plane_id)
    return listed, why


#: Why a list whose envelope reads is not taken: no signature verifies under the key tried.
NOT_SIGNED = "the revocation list is not signed by the plane's acceptance key"


def read_coded(data: Any, *, plane_key: Any, plane_id: Any
               ) -> tuple[RevocationList | None, str, str | None]:
    """The verified list in ``data``, or ``(None, why, code)``: ``KEY_INVALID`` for a
    list that names a small-order or non-canonical key, ``KEY_REVOKED`` (the
    key's status is unknown) for every other list that cannot be used."""
    listed, why = _read(data, plane_key=plane_key, plane_id=plane_id)
    if listed is not None:
        return listed, "", None
    code = C.KEY_INVALID if why.startswith("the revocation list names " + UNSAFE_KEY_REASON) \
        else C.KEY_REVOKED
    return None, why, code


def _read(data: Any, *, plane_key: Any, plane_id: Any) -> tuple[RevocationList | None, str]:
    from .rules import parse_time  # one time reader for the whole package

    if not isinstance(data, (bytes, bytearray)):
        return None, "the revocation list is not bytes"
    data = bytes(data)
    if len(data) > MAX_REVOCATION_BYTES:
        return None, (f"the revocation list is {len(data)} bytes, over the cap of "
                      f"{MAX_REVOCATION_BYTES}")
    if b"\r" in data or not data.endswith(b"\n") or data.count(b"\n") != 1:
        return None, "the revocation list is not exactly one line ending in a single LF"
    problem = encoding_problem(data[:-1])
    if problem:
        return None, f"the revocation list {problem}: it is UTF-8 JSON (RF-9)"
    try:
        envelope = jsonio.loads(data[:-1])
    except jsonio.JSONFormatError as exc:
        return None, f"the revocation list is not one strict JSON object: {exc}"
    if non_ascii_name(envelope) is not None:
        return None, "the revocation list has a member name that is not printable ASCII (RF-9)"
    if not isinstance(envelope, dict) or envelope.get("payloadType") != PAYLOAD_TYPE:
        return None, "the revocation list is not a DSSE envelope of an in-toto statement"
    entries = envelope.get("signatures")
    if isinstance(entries, list) and len(entries) > MAX_SIGNATURES:
        return None, (f"the revocation list's envelope has {len(entries)} signature entries, "
                      f"over the cap of {MAX_SIGNATURES}")
    payload = decode_base64(envelope.get("payload"))
    if payload is None:
        return None, "the revocation list's payload is not base64"
    if not isinstance(plane_key, bytes) or "plane" not in signed_by(envelope,
                                                                    {"plane": plane_key}):
        return None, NOT_SIGNED
    problem = encoding_problem(payload)
    if problem:
        return None, f"the revocation list's statement {problem}: it is UTF-8 JSON (RF-9)"
    try:
        statement = jsonio.loads(payload)
    except jsonio.JSONFormatError as exc:
        return None, f"the revocation list's statement is not strict JSON: {exc}"
    if non_ascii_name(statement) is not None:
        return None, ("the revocation list's statement has a member name that is not "
                      "printable ASCII (RF-9)")
    problems = schema.validate("revocations", statement)
    if problems:
        return None, "the revocation list does not match its schema: " + "; ".join(problems[:3])
    if statement.get("_type") != STATEMENT_TYPE or \
            statement.get("predicateType") != REVOCATIONS_PREDICATE:
        return None, "the revocation list is not a revocations/v1 statement"
    subject = statement["subject"][0]["digest"].get("sha256")
    if subject != hashlib.sha256(plane_key).hexdigest():
        return None, "the revocation list's subject is not the plane's acceptance key"
    predicate = statement["predicate"]
    if predicate["plane"]["id"] != plane_id:
        return None, "the revocation list comes from another plane"
    issued_on = parse_time(predicate["issuedOn"])
    revoked: dict[str, datetime] = {}
    for entry in predicate["revoked"]:
        when = parse_time(entry["revokedOn"])
        if when is None or issued_on is None:
            return None, "a time in the revocation list is not RFC 3339 UTC"
        if entry["keyId"] in revoked:
            return None, "the revocation list names a key twice"
        if is_unsafe_key_id(entry["keyId"]):
            return None, (f"the revocation list names {UNSAFE_KEY_REASON}, which no plane may "
                          "have enrolled")
        if when > issued_on:
            return None, "the revocation list revokes a key from after its own issue time"
        revoked[entry["keyId"]] = when
    if issued_on is None:
        return None, "the revocation list's issue time is not RFC 3339 UTC"
    return RevocationList(predicate["plane"]["id"], issued_on, revoked), ""
