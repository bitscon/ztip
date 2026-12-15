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

==============  =========================================================  ======
Identifier      Allowed                                                    Length
==============  =========================================================  ======
Name part       ASCII letters, digits, ``.`` ``_`` ``-``; the first        1-128
(check id,      character a letter or digit
session id,
agent name)
Repository      segments joined by ``/``; a segment is ASCII letters,       1-256
                digits, ``.`` ``_`` ``-``, starts with a letter, digit
                or ``.`` (so ``org/.github`` is allowed), and is never
                made of dots only (``.``, ``..``, ``...``); no empty
                segment
Gate id         a name part that may also carry ``~``                      1-128
Event kind      lowercase letters, digits, ``_``                           1-64
Label           a version label (``contract.version``, software            1-64
                versions): ASCII letters, digits, ``.`` ``_`` ``-``
                ``+`` ``~``; the first character a letter or digit
HTTPS URI       ``https://`` host, optional port, path, query and          1-2048
                fragment, of unreserved characters, ``! * + , = : @``,
                ``/`` ``?`` and ``%XX`` escapes only
Path pattern    a contract path pattern: segments of ASCII letters,        1-1024
                digits, ``.`` ``_`` ``-`` ``*`` ``?`` joined by ``/``; no
                segment empty or made of dots only, no leading ``-``
Git ref         ``refs/`` then segments of ASCII letters, digits, ``.``    1-255
                ``_`` ``-`` joined by ``/``; no segment empty, made of
                dots only, or starting with ``-``
==============  =========================================================  ======

``$ ( ) ; & '``, quotes, backslash, backtick, space, controls and anything
outside ASCII are refused by every kind, URIs included. ``IDENTIFIER_FIELDS``
lists every field of every ZTIP 2.0 statement and of the contract terms that
holds an identifier, with its kind; rule R17 and the schemas both use it.
"""

from __future__ import annotations

import re
from typing import Any

from .limits import (  # noqa: E402
    EVENT_KIND_MAX,
    GATE_ID_MAX,
    GIT_REF_MAX,
    HTTPS_URI_MAX,
    LABEL_MAX,
    NAME_PART_MAX,
    PATH_PATTERN_MAX,
    PATH_SEGMENT_MAX,
    REPOSITORY_MAX,
    URI_HOST_MAX,
    URI_PORT_MAX_DIGITS,
)

#: The end-of-input anchor used in patterns. JSON Schema validators written in
#: Python search with ``re``, where ``$`` also matches before a final newline,
#: so ``^lint$`` would accept ``"lint\n"``. A negative lookahead for any
#: character means end of input in both ECMA-262 and Python.
SCHEMA_END = r"(?![\s\S])"

#: Core patterns, without anchors. Python checks them with ``re.fullmatch``; the
#: schema generator anchors them in a way JSON Schema validators read the same.
#: Every class is spelled out: ``[0-9]``, never ``\d``, which matches non-ASCII
#: digits in Python.
NAME_PART = r"[A-Za-z0-9][A-Za-z0-9._-]{0,%d}" % (NAME_PART_MAX - 1)
GATE_ID = r"[A-Za-z0-9][A-Za-z0-9._~-]{0,%d}" % (GATE_ID_MAX - 1)
#: A repository segment may start with a dot (``org/.github``) but is never made
#: of dots only: ``.`` and ``..`` would read as path traversal.
_REPO_SEGMENT = (r"(?![.]+(?:/|%s))[A-Za-z0-9.][A-Za-z0-9._-]{0,%d}"
                 % (SCHEMA_END, NAME_PART_MAX - 1))
REPOSITORY = r"%s(?:/%s)*" % (_REPO_SEGMENT, _REPO_SEGMENT)
EVENT_KIND = r"[a-z0-9_]{1,%d}" % EVENT_KIND_MAX
LABEL = r"[A-Za-z0-9][A-Za-z0-9._+~-]{0,%d}" % (LABEL_MAX - 1)
_PCHAR = r"(?:[A-Za-z0-9._~!*+,=:@-]|%[0-9A-Fa-f]{2})"
HTTPS_URI = ((r"https://[A-Za-z0-9](?:[A-Za-z0-9.-]{0,%d}[A-Za-z0-9])?" % (URI_HOST_MAX - 2))
             + (r"(?::[0-9]{1,%d})?" % URI_PORT_MAX_DIGITS) +
             r"(?:/" + _PCHAR + r"*)*"
             r"(?:[?](?:" + _PCHAR + r"|[/?])*)?"
             r"(?:#(?:" + _PCHAR + r"|[/?])*)?")
_PATH_SEGMENT = (r"(?![.]+(?:/|%s))[A-Za-z0-9._*?][A-Za-z0-9._*?-]{0,%d}"
                 % (SCHEMA_END, PATH_SEGMENT_MAX - 1))
PATH_PATTERN = r"%s(?:/%s)*" % (_PATH_SEGMENT, _PATH_SEGMENT)
#: A git ref as a level-2 certificate names it (``refs/pull/7/merge``,
#: ``refs/heads/main``). Refs with other characters cannot reach level 2.
_REF_SEGMENT = (r"(?![.]+(?:/|%s))[A-Za-z0-9._][A-Za-z0-9._-]{0,%d}"
                % (SCHEMA_END, GIT_REF_MAX - 1))
GIT_REF = r"refs/%s(?:/%s)*" % (_REF_SEGMENT, _REF_SEGMENT)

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
    "label": Kind("label", LABEL, LABEL_MAX),
    "https_uri": Kind("httpsUri", HTTPS_URI, HTTPS_URI_MAX),
    "path_pattern": Kind("pathPattern", PATH_PATTERN, PATH_PATTERN_MAX),
    "git_ref": Kind("gitRef", GIT_REF, GIT_REF_MAX),
}

_COMPILED = {kind.pattern: re.compile(kind.pattern) for kind in KINDS.values()}


def is_valid(kind: str, value: Any) -> bool:
    """True only for a ``str`` that matches the rule for ``kind`` in full."""
    rule = KINDS[kind]
    if not isinstance(value, str) or not 1 <= len(value) <= rule.max_length:
        return False
    return _COMPILED[rule.pattern].fullmatch(value) is not None


def is_valid_issuer_id(value: Any) -> bool:
    """An issuer id is ``zti-gate:<gate id>`` or an HTTPS workflow identity URI."""
    if gate_id_of(value) is not None:
        return is_valid("gate_issuer_id", value)
    return is_valid("https_uri", value)


def gate_id_of(issuer_id: Any) -> str | None:
    """The gate id inside a ``zti-gate:<gate id>`` issuer id, or None."""
    if isinstance(issuer_id, str) and issuer_id.startswith(GATE_ISSUER_PREFIX):
        return issuer_id[len(GATE_ISSUER_PREFIX):]
    return None


#: Every field that holds an identifier, by statement: (statement, path, kind,
#: required). In a path, ``"*"`` is every element of an array, ``"<key>"`` every
#: member name of an object and ``"<value>"`` every member value. ``issuer_id``
#: is :func:`is_valid_issuer_id`. Rule R17 walks this table; the schemas carry
#: the same kinds; a table test sets each field to each refused character.
IDENTIFIER_FIELDS: tuple[tuple[str, tuple[str, ...], str, bool], ...] = (
    ("completion", ("predicate", "repository", "name"), "repository", True),
    ("completion", ("predicate", "issuer", "id"), "issuer_id", True),
    ("completion", ("predicate", "issuer", "software", "<key>"), "name_part", True),
    ("completion", ("predicate", "issuer", "software", "<value>"), "label", True),
    ("completion", ("predicate", "contract", "version"), "label", True),
    ("completion", ("predicate", "checks", "*", "id"), "check_id", True),
    ("completion", ("predicate", "enforcement", "session"), "session_id", False),
    ("completion", ("predicate", "source", "ref"), "git_ref", False),
    ("enrollment", ("predicate", "gate", "id"), "gate_id", True),
    ("enrollment", ("predicate", "repositories", "*"), "repository", True),
    ("acceptance", ("predicate", "verifier", "version", "<key>"), "name_part", True),
    ("acceptance", ("predicate", "verifier", "version", "<value>"), "label", True),
    ("acceptance", ("predicate", "resourceUri"), "https_uri", True),
    ("acceptance", ("predicate", "policy", "uri"), "https_uri", True),
    ("acceptance", ("predicate", "inputAttestations", "*", "uri"), "https_uri", False),
    ("acceptance", ("predicate", "https://zerotrustintelligence.io/ztip/session", "id"),
     "session_id", False),
    ("contract", ("repository", "name"), "repository", True),
    ("contract", ("repository", "uri"), "https_uri", True),
    ("contract", ("checks", "*", "id"), "check_id", True),
    ("contract", ("forbiddenPaths", "*"), "path_pattern", False),
    ("contract", ("allowedPaths", "*"), "path_pattern", False),
    ("contract", ("level2", "signers", "*", "uri"), "https_uri", False),
    ("witness", ("predicate", "token", "issuer"), "https_uri", True),
    ("witness", ("predicate", "claims", "buildSignerUri"), "https_uri", True),
    ("witness", ("predicate", "claims", "runnerEnvironment"), "name_part", True),
    ("witness", ("predicate", "claims", "sourceRepositoryUri"), "https_uri", True),
    ("witness", ("predicate", "claims", "sourceRepositoryRef"), "git_ref", True),
    ("witness", ("predicate", "claims", "buildTrigger"), "event_kind", True),
    ("witness", ("predicate", "claims", "runInvocationUri"), "https_uri", True),
)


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
