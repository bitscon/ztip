"""Explicit inputs to the ZTIP 2.0 acceptance rules.

The rules in ``ztip.v2.rules`` read parsed statements (plain ``dict`` values, as
JSON decodes them) and the inputs defined here. Nothing is read from ambient
state: the repository being judged, the expected plane, the tree in hand, the
contract versions, the nonce and session records and the certificate identity
are all arguments.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Mapping, NamedTuple

from . import jsonio, schema
from .limits import MAX_CONTRACT_BYTES
from .statements import (
    DEFAULT_NONCE_LIFETIME_MINUTES,
    DEFAULT_REQUIRED_LEVEL,
)

#: The contract-terms members the acceptance rules know, at each level of the
#: document. A current contract that carries any other member, at any of these
#: levels, is treated as tightened (fail closed): a rule that does not know what a
#: member means cannot tell whether it loosens or tightens.
KNOWN_CONTRACT_KEYS = frozenset({
    "repository",
    "requiredLevel",
    "checks",
    "forbiddenPaths",
    "allowedPaths",
    "requireEnforcement",
    "minIssuerProfile",
    "nonceLifetimeMinutes",
})
KNOWN_REPOSITORY_KEYS = frozenset({"name", "uri", "id"})
KNOWN_CHECK_KEYS = frozenset({"id", "definition"})
KNOWN_DEFINITION_KEYS = frozenset({"sha256"})


class JudgedRepository(NamedTuple):
    """The repository being judged: a required input of every verdict.

    The verifier says which repository it is asking about; the receipt never
    decides that. ``name`` is the repository name, ``uri`` the address the
    operator publishes with the contract, ``id`` the hosting platform's fixed
    numeric id (needed at level 2).
    """

    name: str
    uri: str
    id: str | None = None


@dataclass(frozen=True)
class ContractTerms:
    """The parts of a published contract version the acceptance rules read.

    Built from a contract-terms document (``schemas/v2/contract-terms-v1.schema.json``)
    with :meth:`from_document`, which raises ``ValueError`` (and nothing else) on
    a shape it cannot read rather than guessing.
    """

    repository_name: str
    repository_uri: str | None
    repository_id: str | None
    required_level: str
    required_level_explicit: bool
    checks: tuple[tuple[str, str], ...]
    forbidden_paths: frozenset[str]
    allowed_paths: frozenset[str] | None
    require_enforcement: bool
    min_issuer_profile: int
    nonce_lifetime_minutes: int
    unknown_keys: frozenset[str] = field(default_factory=frozenset)

    @classmethod
    def from_document(cls, doc: Any) -> "ContractTerms":
        if not isinstance(doc, Mapping):
            raise ValueError("contract terms must be a JSON object")
        unknown = {k for k in doc if k not in KNOWN_CONTRACT_KEYS}
        repo = doc.get("repository")
        if not isinstance(repo, Mapping) or not isinstance(repo.get("name"), str):
            raise ValueError("contract terms must name the repository")
        unknown |= {f"repository.{k}" for k in repo if k not in KNOWN_REPOSITORY_KEYS}
        checks = []
        for item in _list(doc.get("checks", []), "checks"):
            if not isinstance(item, Mapping):
                raise ValueError("each contract check must be an object")
            definition = item.get("definition")
            digest = definition.get("sha256") if isinstance(definition, Mapping) else None
            if not isinstance(item.get("id"), str) or not isinstance(digest, str):
                raise ValueError("each contract check needs an id and a definition digest")
            unknown |= {f"checks[].{k}" for k in item if k not in KNOWN_CHECK_KEYS}
            unknown |= {f"checks[].definition.{k}" for k in definition
                        if k not in KNOWN_DEFINITION_KEYS}
            checks.append((item["id"], digest))
        level = doc.get("requiredLevel", DEFAULT_REQUIRED_LEVEL)
        if not isinstance(level, str):
            raise ValueError("requiredLevel must be a string")
        allowed = doc.get("allowedPaths")
        profile = doc.get("minIssuerProfile", 1)
        lifetime = doc.get("nonceLifetimeMinutes", DEFAULT_NONCE_LIFETIME_MINUTES)
        enforce = doc.get("requireEnforcement", False)
        if not _is_int(profile) or not _is_int(lifetime) or not isinstance(enforce, bool):
            raise ValueError("minIssuerProfile and nonceLifetimeMinutes must be integers, "
                             "requireEnforcement a boolean")
        return cls(
            repository_name=repo["name"],
            repository_uri=_opt_str(repo.get("uri")),
            repository_id=_opt_str(repo.get("id")),
            required_level=level,
            required_level_explicit="requiredLevel" in doc,
            checks=tuple(checks),
            forbidden_paths=frozenset(_strings(doc.get("forbiddenPaths", []),
                                               "forbiddenPaths")),
            allowed_paths=(None if allowed is None
                           else frozenset(_strings(allowed, "allowedPaths"))),
            require_enforcement=enforce,
            min_issuer_profile=profile,
            nonce_lifetime_minutes=lifetime,
            unknown_keys=frozenset(unknown),
        )

    def tightenings(self, older: "ContractTerms") -> list[str]:
        """How this (current) version tightens ``older``; empty if it does not.

        Tightening: a check that is new or whose definition changed, a forbidden
        path added, an allowed path removed or reworded, an allow-list where
        there was none, the runtime-enforcement rule switched on, the repository's
        address or id changed, or any member the rule does not know, at the top
        level, in the repository block, in a check or in a check's definition.
        Dropping a check or a forbidden path, or adding an allowed path, loosens
        and is not listed.
        """
        found = []
        added = sorted(set(self.checks) - set(older.checks))
        if added:
            found.append("check added or redefined: " + ", ".join(i for i, _ in added))
        if self.forbidden_paths - older.forbidden_paths:
            found.append("forbidden path added")
        if self.allowed_paths is not None:
            if older.allowed_paths is None:
                found.append("allow-list introduced")
            elif older.allowed_paths - self.allowed_paths:
                found.append("allowed path removed or reworded")
        if self.require_enforcement and not older.require_enforcement:
            found.append("runtime enforcement switched on")
        if (self.repository_name, self.repository_uri, self.repository_id) != (
                older.repository_name, older.repository_uri, older.repository_id):
            found.append("repository name, address or id changed")
        if self.unknown_keys:
            found.append("member the rule does not know: " + ", ".join(sorted(self.unknown_keys)))
        return found


class ContractVersion:
    """One published contract version.

    ``digest`` is the SHA-256 of its exact bytes as the plane serves them.
    ``terms`` is ``None`` when the text does not match the contract-terms schema
    (``problems`` then says why; rule R0 refuses it). ``number`` is the plane's
    sequence number for the version (1, 2, ...), known online; ``None`` when the
    holder supplied the file.

    The only public way to build one is :meth:`from_bytes`, which computes the
    digest and reads the terms from the same bytes, so a digest can never be
    paired with terms it does not name. Instances are read-only. A version whose
    text the verifier does not have is simply not supplied.
    """

    __slots__ = ("version", "digest", "terms", "number", "problems", "document")

    version: str
    digest: str
    terms: ContractTerms | None
    number: int | None
    problems: tuple[str, ...]
    document: Any

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        raise TypeError("a ContractVersion is built only from the exact bytes its digest "
                        "names: use ContractVersion.from_bytes")

    @classmethod
    def from_bytes(cls, data: bytes, *, number: int | None = None,
                   version: str = "") -> "ContractVersion":
        """A contract version from its exact served bytes: the digest is computed
        here, the text read with the strict JSON reader and checked against the
        contract-terms schema. A text over ``MAX_CONTRACT_BYTES`` is refused
        unread. Never raises on the content of ``data``."""
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("contract text must be the exact bytes the plane serves")
        data = bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        if len(data) > MAX_CONTRACT_BYTES:
            return cls._make(version, digest, None, number, (
                f"contract text is {len(data)} bytes, over the cap of {MAX_CONTRACT_BYTES} "
                "bytes; it was not read",), None)
        try:
            doc = jsonio.loads(data)
        except jsonio.JSONFormatError as exc:
            return cls._make(version, digest, None, number, (f"contract text: {exc}",), None)
        problems = tuple(schema.validate("contract", doc))
        if problems:
            return cls._make(version, digest, None, number, problems, doc)
        try:
            terms = ContractTerms.from_document(doc)
        except ValueError as exc:
            return cls._make(version, digest, None, number, (str(exc),), doc)
        return cls._make(version, digest, terms, number, (), doc)

    @classmethod
    def _make(cls, version: str, digest: str, terms: ContractTerms | None,
              number: int | None, problems: tuple[str, ...], document: Any
              ) -> "ContractVersion":
        self = object.__new__(cls)
        for name, value in zip(cls.__slots__, (version, digest, terms, number, problems,
                                               document)):
            object.__setattr__(self, name, value)
        return self

    @classmethod
    def _without_text(cls, digest: str, *, number: int | None = None,
                      version: str = "") -> "ContractVersion":
        """For tests only: a version known by digest whose text is not in hand. It
        carries no terms, so no digest is ever paired with unrelated terms."""
        return cls._make(version, digest, None, number, (), None)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("a ContractVersion is read-only")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("a ContractVersion is read-only")

    def _key(self) -> tuple:
        return (self.version, self.digest, self.terms, self.number, self.problems)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, ContractVersion) and self._key() == other._key()

    def __hash__(self) -> int:
        return hash((self.version, self.digest, self.number))

    def __repr__(self) -> str:
        return (f"ContractVersion(version={self.version!r}, digest={self.digest!r}, "
                f"number={self.number!r}, terms={'present' if self.terms else None})")


@dataclass(frozen=True)
class ContractHistory:
    """The published versions of one repository's contract, and which is current.

    Which version is current is never taken from the order the caller listed them
    in. It is ``current_digest`` when given: offline, the digest the plane named in
    its signed acceptance (``.../ztip/currentContract``). Otherwise, when every
    version carries the plane's sequence ``number`` (online, the plane's own
    records) and the numbers are distinct, it is the highest. Otherwise it is
    unknown, and the rules that need it (R9, R11, R12, R20) are not checked.

    An empty history means the repository has no published contract.
    """

    versions: tuple[ContractVersion, ...] = ()
    current_digest: str | None = None

    @property
    def numbered(self) -> bool:
        numbers = [v.number for v in self.versions]
        return (bool(numbers) and all(_is_int(n) for n in numbers)
                and len(set(numbers)) == len(numbers))

    @property
    def current(self) -> ContractVersion | None:
        if self.current_digest is not None:
            return self.find(self.current_digest)
        if self.numbered:
            return max(self.versions, key=lambda v: v.number)
        return None

    def find(self, digest: Any) -> ContractVersion | None:
        if not isinstance(digest, str):
            return None
        for version in self.versions:
            if version.digest == digest:
                return version
        return None


class NonceRecord(NamedTuple):
    """What the plane recorded when it issued a nonce.

    ``consumed_by`` is the SHA-256 of the completion envelope line that used the
    nonce, or ``None`` while it is unused. ``lifetime`` comes from the contract
    (60 minutes unless raised) and is capped at a day by the rule.
    """

    nonce: str
    plane_id: str
    repository: str
    tree: str
    issued_at: datetime
    lifetime: timedelta
    consumed_by: str | None = None


class SessionRecord(NamedTuple):
    """A work session the plane minted, as the plane recorded it.

    The plane mints a session when the agent's work starts and records the start
    on its own clock; the completion's ``enforcement.session`` names it, and the
    acceptance repeats the id and start (``.../ztip/session``) for offline
    verifiers. Work done before ``started_at`` is outside every receipt.
    ``plane_id`` and ``repository`` (the repository name) must be the expected
    plane and the repository being judged, or rule R21 refuses the record.
    """

    session_id: str
    plane_id: str
    repository: str
    started_at: datetime


class CertificateIdentity(NamedTuple):
    """Claims from a level-2 signing certificate.

    Read from the certificate by the signature verifier, after it has verified the
    certificate chain; the rules only compare them. ``signer`` is the identity
    the certificate was issued to (the workflow identity URI); the completion's
    ``issuer.id`` must equal it.
    """

    repository_uri: str | None
    repository_id: str | None
    signer: str | None


def _list(value: Any, name: str) -> list:
    if not isinstance(value, list):
        raise ValueError(f"{name} must be an array")
    return value


def _strings(value: Any, name: str) -> list[str]:
    items = _list(value, name)
    if not all(isinstance(item, str) for item in items):
        raise ValueError(f"{name} must hold strings")
    return items


def _opt_str(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)
