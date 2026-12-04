"""Size limits of ZTIP 2.0: every count and length a verifier accepts is bounded.

Everything a verifier reads before it checks a signature is chosen by whoever
handed it the file, so nothing in a receipt or a contract may be unbounded. The
receipt reader (``ztip.v2.receipt``) applies the byte and line caps before it
parses any JSON and refuses an oversized receipt with ``RECEIPT_TOO_LARGE``
(rule R1); a contract text over its cap is refused unread (rule R0); the schemas
carry the item caps as ``maxItems`` (a test holds the two to the same values);
every string in the schemas has a ``maxLength``.

Each cap is chosen to fit real use with room to spare, and the byte caps are
chosen so that every statement the schemas allow, with every list at its cap
and every string at its longest, still fits (the documents give the arithmetic).
"""

#: Checks in one contract version, and results in one completion. GitHub Actions
#: runs at most 256 jobs from one matrix, and level 2 runs one fresh job per
#: check, so no level-2 contract can have more; real contracts have a handful.
MAX_CHECKS = 256

#: Patterns in ``forbiddenPaths`` and in ``allowedPaths``, each. Real contracts
#: list a few directories; 256 leaves room for generated lists.
MAX_PATH_PATTERNS = 256

#: Level 2: signing workflows a contract allows, and approved commits of each.
#: An operator approves each release of the signing workflow; 64 commits is
#: years of releases, and older ones should be removed as they are retired.
MAX_SIGNERS = 8
MAX_SIGNER_DIGESTS = 64

#: Repositories one gate key is enrolled for. A gate serves one developer
#: machine; a developer working across more repositories enrolls again.
MAX_REPOSITORIES = 256

#: Reason codes in a completion: the issuer vocabulary has seven codes and each
#: may appear once, so this is the vocabulary's size.
MAX_ISSUER_CODES = 7

#: Reason codes in an acceptance: each code once, and room above the size of
#: the acceptance vocabulary for codes later profiles add.
MAX_ACCEPTANCE_CODES = 64

#: Members of a software-version map (``issuer.software``, ``verifier.version``).
MAX_SOFTWARE_ENTRIES = 16

#: Algorithms in one digest set (in-toto lets a subject carry several).
MAX_DIGEST_ALGORITHMS = 8

#: Longest digest value in a digest set: 128 hex characters is SHA-512.
MAX_DIGEST_LENGTH = 128

#: Signature entries on one DSSE envelope. One per signer is the normal case;
#: each further entry costs a signature verification.
MAX_SIGNATURES = 16

#: Bytes in one receipt line, without its LF: the envelope, its base64 payload
#: and its signatures. The largest completion the schemas allow (256 checks, every
#: string at its longest) is under 300 KiB as a line.
MAX_LINE_BYTES = 512 * 1024

#: Lines in one receipt file: three ZTIP lines and room for lines of other kinds,
#: which a verifier ignores.
MAX_LINES = 16

#: Bytes in one receipt file. Three lines at their largest fit with room to spare.
MAX_RECEIPT_BYTES = 2 * 1024 * 1024

#: Bytes in one contract text. The largest contract the schema allows (256
#: checks, 256 forbidden and 256 allowed path patterns of the longest length)
#: is under 600 KiB.
MAX_CONTRACT_BYTES = 1024 * 1024

#: Bytes in a revocation list file (one envelope line). A list of
#: ``MAX_REVOKED_KEYS`` entries is about 600 KiB as a line.
MAX_REVOCATION_BYTES = 1024 * 1024

#: Keys one revocation list names. A plane enrolls one gate key per developer
#: machine and replaces each every 90 days; retired keys may be dropped from the
#: list once every enrollment of theirs has expired.
MAX_REVOKED_KEYS = 4096

#: Bytes in a public key file a verifier is given (PEM or base64 of 32 bytes).
MAX_KEY_FILE_BYTES = 4096

#: Bytes in a Sigstore trusted root file. Sigstore's public-good root is about
#: 7 KiB and GitHub's about 32 KiB.
MAX_TRUSTED_ROOT_BYTES = 1024 * 1024

#: Bytes in a kept check output a verifier is given (rule R25).
MAX_OUTPUT_BYTES = 16 * 1024 * 1024
