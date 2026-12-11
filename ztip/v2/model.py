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
from .keys import UNSAFE_KEY_REASON, is_unsafe_key
from .limits import DEFAULT_NONCE_LIFETIME_MINUTES, MAX_CONTRACT_BYTES
from .statements import (
    DEFAULT_REQUIRED_LEVEL,
    DEFAULT_SIGNING_ROUTES,
    HOSTED_RUNNER,
    LEVEL2_TRIGGERS,
    ROUTE_WITNESSED,
    WITNESS_PREDICATE,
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
    "level2",
})
KNOWN_REPOSITORY_KEYS = frozenset({"name", "uri", "id", "ownerId"})
KNOWN_LEVEL2_KEYS = frozenset({"signers", "triggers", "runnerEnvironment",
                               "allowedSigningRoutes"})
KNOWN_SIGNER_KEYS = frozenset({"uri", "digests"})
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
class Level2Terms:
    """What a contract requires of a level-2 completion's signing identity.

    ``signers`` pairs each allowed signing workflow (the certificate's Build Signer
    URI, ``https://github.com/<workflow repository>/<path>@<ref>``) with the
    commit ids of that workflow the operator approved. ``triggers`` are the events
    a run may be triggered by (all four of ``LEVEL2_TRIGGERS`` when the contract
    does not narrow them). ``runner_environment`` is always ``github-hosted``.
    ``signing_routes`` are the routes the contract lists in
    ``allowedSigningRoutes``, or ``None`` when it lists none: then all three.
    """

    signers: tuple[tuple[str, frozenset[str]], ...]
    triggers: frozenset[str]
    runner_environment: str
    signing_routes: frozenset[str] | None

    @property
    def allowed_routes(self) -> frozenset[str]:
        if self.signing_routes is None:
            return DEFAULT_SIGNING_ROUTES
        return self.signing_routes

    def allows_signer(self, uri: Any, digest: Any) -> bool:
        return isinstance(uri, str) and isinstance(digest, str) and any(
            uri == allowed and digest in digests for allowed, digests in self.signers)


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
    repository_owner_id: str | None = None
    level2: Level2Terms | None = None

    def level2_tightenings(self, older: Level2Terms) -> list[str]:
        current = self.level2
        found = []
        allowed = {(uri, d) for uri, digests in current.signers for d in digests}
        if any((uri, d) not in allowed for uri, digests in older.signers for d in digests):
            found.append("an approved signing workflow or workflow commit removed")
        if older.triggers - current.triggers:
            found.append("a trigger removed")
        if older.allowed_routes - current.allowed_routes:
            found.append("a signing route removed")
        if current.runner_environment != older.runner_environment:
            found.append("the runner environment changed")
        return found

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
        level2 = None
        if "level2" in doc:
            level2, more = _level2_terms(doc["level2"])
            unknown |= more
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
            repository_owner_id=_opt_str(repo.get("ownerId")),
            level2=level2,
        )

    def tightenings(self, older: "ContractTerms") -> list[str]:
        """How this (current) version tightens ``older``; empty if it does not.

        Tightening: a check that is new or whose definition changed, a forbidden
        path added, an allowed path removed or reworded, an allow-list where
        there was none, the runtime-enforcement rule switched on, the repository's
        address, id or owner id changed, or any member the rule does not know, at
        the top level, in the repository block, in a check or in a check's
        definition, in the level-2 block or in a signer. At level 2: an approved
        signing workflow or workflow commit removed, a trigger removed, the runner
        environment changed, a signing route removed from those accepted (an absent
        list accepting all three), or the level-2 block removed. Dropping a check or
        a forbidden path, adding an allowed path, an approved workflow commit, a
        trigger or a signing route, or introducing a level-2 block loosens and is not
        listed.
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
        if (self.repository_name, self.repository_uri, self.repository_id,
                self.repository_owner_id) != (
                older.repository_name, older.repository_uri, older.repository_id,
                older.repository_owner_id):
            found.append("repository name, address, id or owner id changed")
        if older.level2 is not None:
            if self.level2 is None:
                found.append("level-2 terms removed")
            else:
                found.extend(self.level2_tightenings(older.level2))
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


@dataclass(frozen=True)
class TrustAnchors:
    """What a verifier trusts, obtained apart from the plane being audited.

    ``plane_key`` is the raw 32-byte Ed25519 public key of the plane's acceptance
    key: it signs enrollments, acceptances and revocation lists. ``witness_key`` is
    the plane's level-2 witness key (the ``plane-witnessed`` route), when the
    verifier has it. ``sigstore_roots`` maps a certificate route (``public-good``)
    to the exact bytes of its Sigstore trusted root. A verifier pins each key by
    its id (``SHA256:<hex>``), written down outside the plane at install; the
    command checks a key file against that id before it builds this.

    The roles are kept apart: the witness key is never the acceptance key. A
    small-order or non-canonical key is refused (:mod:`ztip.v2.keys`).
    """

    plane_key: bytes
    witness_key: bytes | None = None
    sigstore_roots: Mapping[str, bytes] = field(default_factory=dict)
    #: Pin the test-only stand-in instance of the vectors too (VF-9,
    #: ``--sigstore-test-instance``); never for a real receipt.
    sigstore_test_instance: bool = False

    def __post_init__(self) -> None:
        for name, key in (("plane_key", self.plane_key), ("witness_key", self.witness_key)):
            if key is not None and not (isinstance(key, bytes) and len(key) == 32):
                raise ValueError(f"{name} must be the raw 32 bytes of an Ed25519 public key")
            if is_unsafe_key(key):
                raise ValueError(f"{name} is {UNSAFE_KEY_REASON}: refused")
        if self.plane_key is None:
            raise ValueError("the plane's acceptance key is required")
        if self.witness_key is not None and self.witness_key == self.plane_key:
            raise ValueError("the witness key must not be the plane's acceptance key")
        if not isinstance(self.sigstore_roots, Mapping) or not all(
                isinstance(k, str) and isinstance(v, bytes)
                for k, v in self.sigstore_roots.items()):
            raise ValueError("sigstore_roots maps a route name to trusted-root bytes")


class NonceRecord(NamedTuple):
    """What the plane recorded when it issued a nonce.

    ``consumed_by`` is the SHA-256 of the completion envelope line that used the
    nonce, or ``None`` while it is unused. ``lifetime`` comes from the contract
    (60 minutes unless raised) and is capped at a day by the rule. At level 2 the
    plane binds the nonce to one build run too: ``run_id`` and ``run_attempt``
    (rule R29); a partial re-run keeps the first attempt's nonce and is refused.
    """

    nonce: str
    plane_id: str
    repository: str
    tree: str
    issued_at: datetime
    lifetime: timedelta
    consumed_by: str | None = None
    run_id: str | None = None
    run_attempt: int | None = None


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


#: The level-2 claims, by the name a witness statement and a certificate-identity
#: document use (the Fulcio certificate extension names) and the field they fill.
CLAIM_FIELDS = (
    ("buildSignerUri", "build_signer_uri"),
    ("buildSignerDigest", "signer_digest"),
    ("runnerEnvironment", "runner_environment"),
    ("sourceRepositoryUri", "repository_uri"),
    ("sourceRepositoryDigest", "source_digest"),
    ("sourceRepositoryRef", "source_ref"),
    ("sourceRepositoryIdentifier", "repository_id"),
    ("sourceRepositoryOwnerIdentifier", "repository_owner_id"),
    ("buildTrigger", "trigger"),
    ("runInvocationUri", "run_invocation_uri"),
)


class CertificateIdentity(NamedTuple):
    """The level-2 signing identity: claims a verified certificate carries.

    The signature verifier fills it after it has verified the certificate chain to
    the trust root of a signing route and the certificate's log entry or signed
    timestamp; the rules only compare it. On the plane-witnessed route it is read
    from the witness statement (:meth:`from_witness`), whose signature by the
    plane's witness key the signature verifier checks. Fulcio extension numbers:

    ``issuer`` (.1.8) the token issuer; ``signer`` the certificate's subject
    alternative name, the identity the certificate was issued to;
    ``build_signer_uri`` (.1.9) and ``signer_digest`` (.1.10) the signing workflow
    and its commit; ``runner_environment`` (.1.11); ``repository_uri`` (.1.12);
    ``source_digest`` (.1.13) and ``source_ref`` (.1.14) the commit and ref the
    run was for; ``repository_id`` (.1.15) and ``repository_owner_id`` (.1.17);
    ``trigger`` (.1.20); ``run_invocation_uri`` (.1.21), with the run id and
    attempt. ``route`` is the signing route whose trust root verified it
    (``github``, ``public-good``) or ``plane-witnessed``.
    """

    repository_uri: str | None
    repository_id: str | None
    signer: str | None
    issuer: str | None = None
    build_signer_uri: str | None = None
    signer_digest: str | None = None
    runner_environment: str | None = None
    repository_owner_id: str | None = None
    source_digest: str | None = None
    source_ref: str | None = None
    trigger: str | None = None
    run_invocation_uri: str | None = None
    route: str | None = None

    @classmethod
    def from_claims(cls, claims: Any, *, issuer: Any, signer: Any,
                    route: Any) -> "CertificateIdentity | None":
        """From claims named as in :data:`CLAIM_FIELDS`. ``None`` when the claims are
        not an object; a claim that is not a string is left out (``None``)."""
        if not isinstance(claims, Mapping):
            return None
        values = {field_name: _opt_str(claims.get(name)) for name, field_name in CLAIM_FIELDS}
        return cls(issuer=_opt_str(issuer), signer=_opt_str(signer), route=_opt_str(route),
                   **values)

    @classmethod
    def from_document(cls, doc: Any) -> "CertificateIdentity | None":
        """From a certificate-identity document: ``route``, ``issuer``,
        ``subjectAlternativeName`` and ``claims`` (the form the worked examples
        use for what a verifier read from a certificate)."""
        if not isinstance(doc, Mapping):
            return None
        return cls.from_claims(doc.get("claims"), issuer=doc.get("issuer"),
                               signer=doc.get("subjectAlternativeName"),
                               route=doc.get("route"))

    @classmethod
    def from_witness(cls, statement: Any) -> "CertificateIdentity | None":
        """The identity a witness statement records: the claims the plane checked
        in the build's token, the token's issuer, and the signing workflow as the
        identity (there is no certificate on that route)."""
        if not isinstance(statement, Mapping) or \
                statement.get("predicateType") != WITNESS_PREDICATE:
            return None
        predicate = statement.get("predicate")
        if not isinstance(predicate, Mapping) or not isinstance(predicate.get("claims"),
                                                                Mapping):
            return None
        token = predicate.get("token")
        issuer = token.get("issuer") if isinstance(token, Mapping) else None
        claims = predicate["claims"]
        return cls.from_claims(claims, issuer=issuer, signer=claims.get("buildSignerUri"),
                               route=ROUTE_WITNESSED)


def _level2_terms(value: Any) -> tuple[Level2Terms, set[str]]:
    if not isinstance(value, Mapping):
        raise ValueError("level2 must be an object")
    unknown = {f"level2.{k}" for k in value if k not in KNOWN_LEVEL2_KEYS}
    signers = []
    for item in _list(value.get("signers"), "level2.signers"):
        if not isinstance(item, Mapping) or not isinstance(item.get("uri"), str):
            raise ValueError("each level-2 signer needs a uri")
        unknown |= {f"level2.signers[].{k}" for k in item if k not in KNOWN_SIGNER_KEYS}
        signers.append((item["uri"], frozenset(_strings(item.get("digests"),
                                                        "level2.signers[].digests"))))
    triggers = value.get("triggers", list(LEVEL2_TRIGGERS))
    runner = value.get("runnerEnvironment", HOSTED_RUNNER)
    routes = value.get("allowedSigningRoutes")
    if not isinstance(runner, str):
        raise ValueError("runnerEnvironment must be a string")
    listed = None if routes is None else frozenset(
        _strings(routes, "level2.allowedSigningRoutes"))
    return Level2Terms(tuple(signers), frozenset(_strings(triggers, "level2.triggers")),
                       runner, listed), unknown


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
