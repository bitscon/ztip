"""Names that identify ZTIP 2.0 statements.

A ZTIP 2.0 receipt is a file of up to three in-toto statements, one per line,
each in a DSSE envelope (``receipt-<tree>.intoto.jsonl``):

=====  ==========================  ======================================
Line   Statement                   Signed by
=====  ==========================  ======================================
1      gate-key enrollment         the plane's acceptance key
2      completion                  the gate key, or a platform identity
3      acceptance (SLSA summary)   the plane's acceptance key
=====  ==========================  ======================================

Line 1 is present at early warning and level 1, absent at level 2. A level-2
completion signed on the plane-witnessed route adds a witness statement, signed by
the plane's level-2 witness key. Lines are found by predicate type, never by
position (``ztip.v2.receipt``).
"""

from .limits import IDENTIFIERS as _ID
from .limits import SHA256_HEX_LENGTH

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PAYLOAD_TYPE = "application/vnd.in-toto+json"

#: The permanent home of the ZTIP predicate type names.
ZTIP_BASE = "https://zerotrustintelligence.io/ztip/"

COMPLETION_PREDICATE = ZTIP_BASE + "completion/v1"
GATE_KEY_PREDICATE = ZTIP_BASE + "gate-key/v1"
#: The plane's record that it checked a level-2 build's sign-in token itself
#: (the plane-witnessed signing route).
WITNESS_PREDICATE = ZTIP_BASE + "witness/v1"
ACCEPTANCE_PREDICATE = "https://slsa.dev/verification_summary/v1"
#: The plane's signed list of revoked gate and witness keys (rule R3). Not a line
#: of a receipt: a separate file a verifier is given.
REVOCATIONS_PREDICATE = ZTIP_BASE + "revocations/v1"

#: Extension fields ZTIP adds to the SLSA verification summary.
REASON_CODES_EXTENSION = ZTIP_BASE + "reasonCodes"
NONCE_EXTENSION = ZTIP_BASE + "nonce"
#: When the plane issued the nonce (its own clock), so an offline verifier can
#: hold ``issuedOn`` between the nonce and the acceptance (R19).
NONCE_ISSUED_EXTENSION = ZTIP_BASE + "nonceIssuedOn"
#: The contract version current at ``timeVerified``: the plane's sequence number
#: and the digest of its exact bytes (R9, R11, R12, R20).
CURRENT_CONTRACT_EXTENSION = ZTIP_BASE + "currentContract"
#: The work session the plane minted: its id and the plane-recorded start (R21).
SESSION_EXTENSION = ZTIP_BASE + "session"
#: Level 2: the build run the plane bound the nonce to, its id and attempt (R29).
RUN_EXTENSION = ZTIP_BASE + "run"
#: The acceptance's link to the previous acceptance of the same repository (acceptance-v1.md,
#: the chain): ``{"seq", "previousDigest", "repositoryId"}``, closed.
CHAIN_EXTENSION = ZTIP_BASE + "chain"
#: The previous digest of the first acceptance of a chain (seq 0).
GENESIS_DIGEST = "0" * SHA256_HEX_LENGTH
#: A key-change entry of the plane's key history (acceptance-v1.md, key changes).
KEY_CHANGE_PREDICATE = ZTIP_BASE + "key-change/v1"
#: A break record of the plane's key history (acceptance-v1.md, chain breaks).
CHAIN_BREAK_PREDICATE = ZTIP_BASE + "chain-break/v1"

#: Assurance levels, lowest first.
EARLY_WARNING = "early-warning"
LEVEL_1 = "level-1"
LEVEL_2 = "level-2"
LEVELS = (EARLY_WARNING, LEVEL_1, LEVEL_2)
LEVEL_RANK = {level: rank for rank, level in enumerate(LEVELS)}

#: What every screen says about the lowest level.
EARLY_WARNING_LABEL = "Early warning: not proof"

#: The ``verifiedLevels`` value the acceptance summary records for each level.
VERIFIED_LEVEL = {
    EARLY_WARNING: "ZTIP_COMPLETION_EARLY_WARNING",
    LEVEL_1: "ZTIP_COMPLETION_LEVEL_1",
    LEVEL_2: "ZTIP_COMPLETION_LEVEL_2",
}

#: The level a contract requires when it does not say. Early warning lets a
#: change merge only when the contract says ``early-warning`` in so many words.
DEFAULT_REQUIRED_LEVEL = LEVEL_1

# The nonce lifetimes and the clock skew are in the constants table
# (ztip/v2/constants.json, read by ztip.v2.limits).

#: Binding types: where the completion's repository name came from.
BINDING_ENROLLMENT = "plane-enrollment"
BINDING_CERTIFICATE = "oidc-certificate"
#: Level 2 on the plane-witnessed route: the plane checked the build's sign-in
#: token itself and signed the completion with its level-2 witness key.
BINDING_WITNESSED = "plane-witnessed"

#: Level-2 signing routes. ``github``: GitHub's own signing instance (no public
#: log). ``plane-witnessed``: the plane's witness key, after the plane checked the
#: build's token. ``public-good``: the public Sigstore instance, whose log is
#: public forever. Every level-2 completion names its route.
ROUTE_GITHUB = "github"
ROUTE_WITNESSED = "plane-witnessed"
ROUTE_PUBLIC_GOOD = "public-good"
SIGNING_ROUTES = (ROUTE_GITHUB, ROUTE_WITNESSED, ROUTE_PUBLIC_GOOD)
#: The routes a contract accepts when its ``level2.allowedSigningRoutes`` (or its ``level2``
#: block) is absent: all three. The licensee narrows them by listing fewer.
DEFAULT_SIGNING_ROUTES = frozenset(SIGNING_ROUTES)
#: The values of ``assurance.checkCopy``; only per-check may carry cleanCopy true.
CHECK_COPY_PER_CHECK = "per-check"
CHECK_COPY_PER_RUN = "per-run"
#: Which binding type each route signs with.
BINDING_OF_ROUTE = {ROUTE_GITHUB: BINDING_CERTIFICATE, ROUTE_PUBLIC_GOOD: BINDING_CERTIFICATE,
                    ROUTE_WITNESSED: BINDING_WITNESSED}

#: The issuer of GitHub Actions sign-in tokens (certificate extension .1.8); its host is
#: constants.json's ``GITHUB_TOKEN_ISSUER_HOST``.
GITHUB_TOKEN_ISSUER = "https://" + _ID["GITHUB_TOKEN_ISSUER_HOST"]
#: The only runner environment level 2 accepts (certificate extension .1.11).
HOSTED_RUNNER = "github-hosted"
#: The events a level-2 run may be triggered by, unless a contract narrows the
#: list. ``pull_request_target`` and ``workflow_run`` are never allowed: they run
#: base-branch context against other commits.
LEVEL2_TRIGGERS = ("pull_request", "merge_group", "push", "workflow_dispatch")

#: A level-2 completion on a certificate route travels as a Sigstore bundle
#: holding its DSSE envelope, with the certificate and its log entry or timestamp.
SIGSTORE_BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"

#: Where a check definition may come from. Never the tree under test.
TRUSTED_CHECK_SOURCES = frozenset({"contract", "base-revision"})

#: The ``inputAttestations`` names in the acceptance summary.
INPUT_ENROLLMENT = "enrollment"
INPUT_COMPLETION = "completion"
INPUT_WITNESS = "witness"
