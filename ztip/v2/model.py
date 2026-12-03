"""Explicit inputs to the ZTIP 2.0 acceptance rules.

The rules in ``ztip.v2.rules`` read parsed statements (plain ``dict`` values, as
JSON decodes them) and the inputs defined here. Nothing is read from ambient
state: the tree in hand, the contract versions, the nonce record, the
certificate identity and the current time are all arguments.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Mapping, NamedTuple

from .statements import (
    DEFAULT_NONCE_LIFETIME_MINUTES,
    DEFAULT_REQUIRED_LEVEL,
)

#: The contract-terms members the acceptance rules know. A current contract that
#: carries any other member is treated as tightened (fail closed): a rule that
#: does not know what a member means cannot tell whether it loosens or tightens.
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


@dataclass(frozen=True)
class ContractTerms:
    """The parts of a published contract version the acceptance rules read.

    Built from a contract-terms document (``schemas/v2/contract-terms-v1.schema.json``)
    with :meth:`from_document`. Validate the document against the schema first;
    this constructor refuses a shape it cannot read rather than guessing.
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
    def from_document(cls, doc: Mapping[str, Any]) -> "ContractTerms":
        if not isinstance(doc, Mapping):
            raise ValueError("contract terms must be a JSON object")
        repo = doc.get("repository")
        if not isinstance(repo, Mapping) or not isinstance(repo.get("name"), str):
            raise ValueError("contract terms must name the repository")
        checks = []
        for item in _list(doc.get("checks", []), "checks"):
            definition = item.get("definition") if isinstance(item, Mapping) else None
            digest = definition.get("sha256") if isinstance(definition, Mapping) else None
            if not isinstance(item.get("id"), str) or not isinstance(digest, str):
                raise ValueError("each contract check needs an id and a definition digest")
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
            unknown_keys=frozenset(k for k in doc if k not in KNOWN_CONTRACT_KEYS),
        )

    def tightenings(self, older: "ContractTerms") -> list[str]:
        """How this (current) version tightens ``older``; empty if it does not.

        Tightening: a check that is new or whose definition changed, a forbidden
        path added, an allowed path removed or reworded, an allow-list where
        there was none, the runtime-enforcement rule switched on, or any member
        the rule does not know. Dropping a check or a forbidden path, or adding
        an allowed path, loosens and is not listed.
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
        if self.unknown_keys:
            found.append("member the rule does not know: " + ", ".join(sorted(self.unknown_keys)))
        return found


@dataclass(frozen=True)
class ContractVersion:
    """One published version: its label, the SHA-256 of its exact served bytes,
    and its terms when the text is in hand (``None`` when it is not)."""

    version: str
    digest: str
    terms: ContractTerms | None


@dataclass(frozen=True)
class ContractHistory:
    """Every published version for one repository, oldest first; the last is current.

    An empty history means the repository has no published contract.
    """

    versions: tuple[ContractVersion, ...] = ()

    @property
    def current(self) -> ContractVersion | None:
        return self.versions[-1] if self.versions else None

    def find(self, digest: Any) -> ContractVersion | None:
        for version in self.versions:
            if version.digest == digest:
                return version
        return None


class NonceRecord(NamedTuple):
    """What the plane recorded when it issued a nonce.

    ``consumed_by`` is the SHA-256 of the completion envelope that used the nonce,
    or ``None`` while it is unused. ``lifetime`` comes from the contract (60
    minutes unless raised) and is capped at a day by the rule.
    """

    nonce: str
    plane_id: str
    repository: str
    tree: str
    issued_at: datetime
    lifetime: timedelta
    consumed_by: str | None = None


class CertificateIdentity(NamedTuple):
    """Repository claims from a level-2 signing certificate.

    Read from the certificate by the signature verifier, after it has verified the
    certificate chain; the rules only compare them.
    """

    repository_uri: str | None
    repository_id: str | None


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
