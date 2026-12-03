"""The one character rule for identifiers in ZTIP statements.

This module is the single definition. ``schemas/v2/identifiers.schema.json`` is
generated from it by ``scripts/generate-identifier-schema.py`` and a test fails
if the two differ, so the schema and the code can never drift apart.

An identifier is something a gate or a plane chooses and every later reader
displays, logs or compares: a repository name, a gate id, a check id, a session
id. None of them may carry a character that changes what a reader sees or what
a shell does with it: no space, quote, backslash, ``$``, backtick, control,
invisible or right-to-left character, and nothing outside ASCII. A leading
``-`` is refused so that no identifier reads as a command option. Identifiers
are compared and displayed, never placed inside a command.

=============  ===========================================================  ======
Identifier     Allowed                                                      Length
=============  ===========================================================  ======
Name part      ASCII letters, digits, ``.`` ``_`` ``-``; the first          1-128
(check id,     character a letter or digit
session id,
agent name)
Repository     name parts joined by ``/``; so no part is empty, ``.`` or    1-256
               ``..``
Gate id        a name part that may also carry ``~``                        1-128
Event kind     lowercase letters, digits, ``_``                             1-64
=============  ===========================================================  ======
"""

from __future__ import annotations

import re
from typing import Any

NAME_PART_MAX = 128
GATE_ID_MAX = 128
REPOSITORY_MAX = 256
EVENT_KIND_MAX = 64

#: Core patterns, without anchors. Python checks them with ``re.fullmatch``; the
#: schema generator anchors them in a way JSON Schema validators read the same.
NAME_PART = r"[A-Za-z0-9][A-Za-z0-9._-]{0,%d}" % (NAME_PART_MAX - 1)
GATE_ID = r"[A-Za-z0-9][A-Za-z0-9._~-]{0,%d}" % (GATE_ID_MAX - 1)
REPOSITORY = r"%s(?:/%s)*" % (NAME_PART, NAME_PART)
EVENT_KIND = r"[a-z0-9_]{1,%d}" % EVENT_KIND_MAX

#: The prefix of a key-signed issuer id: ``zti-gate:<gate id>``.
GATE_ISSUER_PREFIX = "zti-gate:"
GATE_ISSUER_ID = re.escape(GATE_ISSUER_PREFIX) + "(?:" + GATE_ID + ")"


class Kind:
    __slots__ = ("name", "pattern", "max_length")

    def __init__(self, name: str, pattern: str, max_length: int) -> None:
        self.name = name
        self.pattern = pattern
        self.max_length = max_length

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Kind) and (self.pattern, self.max_length) == (
            other.pattern, other.max_length)

    def __hash__(self) -> int:
        return hash((self.pattern, self.max_length))

    def __repr__(self) -> str:
        return f"Kind({self.name!r})"


_NAME_PART = Kind("namePart", NAME_PART, NAME_PART_MAX)

#: Every identifier kind, by the name code uses. The schema definition names are
#: the ``Kind.name`` values; check, session and agent ids share the name-part rule.
KINDS: dict[str, Kind] = {
    "name_part": _NAME_PART,
    "check_id": _NAME_PART,
    "session_id": _NAME_PART,
    "agent_name": _NAME_PART,
    "gate_id": Kind("gateId", GATE_ID, GATE_ID_MAX),
    "repository": Kind("repositoryName", REPOSITORY, REPOSITORY_MAX),
    "event_kind": Kind("eventKind", EVENT_KIND, EVENT_KIND_MAX),
    "gate_issuer_id": Kind("gateIssuerId", GATE_ISSUER_ID,
                           len(GATE_ISSUER_PREFIX) + GATE_ID_MAX),
}

_COMPILED = {kind.pattern: re.compile(kind.pattern) for kind in KINDS.values()}


def is_valid(kind: str, value: Any) -> bool:
    """True only for a ``str`` that matches the rule for ``kind`` in full."""
    rule = KINDS[kind]
    if not isinstance(value, str) or len(value) > rule.max_length:
        return False
    return _COMPILED[rule.pattern].fullmatch(value) is not None


def gate_id_of(issuer_id: Any) -> str | None:
    """The gate id inside a ``zti-gate:<gate id>`` issuer id, or None."""
    if isinstance(issuer_id, str) and issuer_id.startswith(GATE_ISSUER_PREFIX):
        return issuer_id[len(GATE_ISSUER_PREFIX):]
    return None


#: The end-of-input anchor used in generated schema patterns. JSON Schema
#: validators written in Python search with ``re``, where ``$`` also matches
#: before a final newline, so ``^lint$`` would accept ``"lint\n"``. A negative
#: lookahead for any character means end of input in both ECMA-262 and Python.
SCHEMA_END = r"(?![\s\S])"


def schema_definitions() -> dict:
    """The ``$defs`` of ``identifiers.schema.json``, derived from the rule above."""
    defs: dict[str, dict] = {}
    for kind in KINDS.values():
        if kind.name in defs:
            continue
        defs[kind.name] = {
            "type": "string",
            "minLength": 1,
            "maxLength": kind.max_length,
            "pattern": "^(?:" + kind.pattern + ")" + SCHEMA_END,
        }
    return dict(sorted(defs.items()))
