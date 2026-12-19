"""Limits, sizes, times and counts of ZTIP 2.0, read from ONE table.

The table is ``ztip/v2/constants.json``: every limit, size, time and count that a
document in ``docs/v2`` states, each with its unit and the places the documents
state it (``stated``). This module reads the ``constants`` and gives each as a
module constant of the same name; the rest of the package imports them from here
and never writes the number again. ``scripts/build-conformance-index.py --check``
holds the documents to the table: a stated place that is missing or holds another
value fails it, and so does any number in ``docs/v2`` the table does not hold
(``tests/test_v2_document_numbers.py``). The table's ``figures`` are numbers the
documents give that the code does not use; this module does not read them.

Everything a verifier reads before it checks a signature is chosen by whoever
handed it the file, so nothing in a receipt or a contract may be unbounded. The
receipt reader (``ztip.v2.receipt``) applies the byte and line caps before it
parses any JSON and refuses an oversized receipt with ``RECEIPT_TOO_LARGE``
(rule R1); a contract text over its cap is refused unread (rule R0); the schemas
carry the item caps as ``maxItems`` (a test holds the two to the same values);
every string in the schemas has a ``maxLength``. Each cap's reason is its
``meaning`` in the table and its arithmetic is in the documents.
"""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

#: Where the table is.
TABLE_PATH = Path(__file__).with_name("constants.json")
#: The units a constant may have.
UNITS = ("bytes", "seconds", "minutes", "days", "count", "characters", "columns", "exit",
         "years")


def _load() -> dict[str, int]:
    table = json.loads(TABLE_PATH.read_text("utf-8"))
    values: dict[str, int] = {}
    for entry in table["constants"]:
        name, value, unit = entry["name"], entry["value"], entry["unit"]
        if not isinstance(name, str):
            raise ValueError("constants.json: a name is not a string")
        if not isinstance(unit, str):
            raise ValueError(f"constants.json: {name}: the unit is not a string")
        if type(value) is not int or unit not in UNITS or name in values:
            raise ValueError(f"constants.json: bad entry {name}")
        values[name] = value
    return values


#: Every constant of the table, by name.
CONSTANTS: dict[str, int] = _load()

MAX_CHECKS = CONSTANTS["MAX_CHECKS"]
#: The years --now may name (verifier.md, inputs).
NOW_FIRST_YEAR = CONSTANTS["NOW_FIRST_YEAR"]
NOW_LAST_YEAR = CONSTANTS["NOW_LAST_YEAR"]
MAX_PATH_PATTERNS = CONSTANTS["MAX_PATH_PATTERNS"]
MAX_SIGNERS = CONSTANTS["MAX_SIGNERS"]
MAX_SIGNER_DIGESTS = CONSTANTS["MAX_SIGNER_DIGESTS"]
MAX_REPOSITORIES = CONSTANTS["MAX_REPOSITORIES"]
MAX_ISSUER_CODES = CONSTANTS["MAX_ISSUER_CODES"]
MAX_ACCEPTANCE_CODES = CONSTANTS["MAX_ACCEPTANCE_CODES"]
MAX_SOFTWARE_ENTRIES = CONSTANTS["MAX_SOFTWARE_ENTRIES"]
MAX_DIGEST_ALGORITHMS = CONSTANTS["MAX_DIGEST_ALGORITHMS"]
MAX_DIGEST_LENGTH = CONSTANTS["MAX_DIGEST_LENGTH"]
MAX_SIGNATURES = CONSTANTS["MAX_SIGNATURES"]
MAX_LINE_BYTES = CONSTANTS["MAX_LINE_BYTES"]
MAX_LINES = CONSTANTS["MAX_LINES"]
MAX_RECEIPT_BYTES = CONSTANTS["MAX_RECEIPT_BYTES"]
MAX_CONTRACT_BYTES = CONSTANTS["MAX_CONTRACT_BYTES"]
MAX_REVOCATION_BYTES = CONSTANTS["MAX_REVOCATION_BYTES"]
MAX_REVOKED_KEYS = CONSTANTS["MAX_REVOKED_KEYS"]
MAX_KEY_FILE_BYTES = CONSTANTS["MAX_KEY_FILE_BYTES"]
MAX_TRUSTED_ROOT_BYTES = CONSTANTS["MAX_TRUSTED_ROOT_BYTES"]
MAX_OUTPUT_BYTES = CONSTANTS["MAX_OUTPUT_BYTES"]
MAX_DEPTH = CONSTANTS["MAX_DEPTH"]
MAX_EXACT_INTEGER = CONSTANTS["MAX_EXACT_INTEGER"]
MAX_FRACTION_DIGITS = CONSTANTS["MAX_FRACTION_DIGITS"]
DEFAULT_NONCE_LIFETIME_MINUTES = CONSTANTS["DEFAULT_NONCE_LIFETIME_MINUTES"]
MAX_NONCE_LIFETIME_MINUTES = CONSTANTS["MAX_NONCE_LIFETIME_MINUTES"]
CLOCK_SKEW_SECONDS = CONSTANTS["CLOCK_SKEW_SECONDS"]
DEFAULT_REVOCATION_MAX_AGE_DAYS = CONSTANTS["DEFAULT_REVOCATION_MAX_AGE_DAYS"]
MAX_REVOCATION_AGE_DAYS = CONSTANTS["MAX_REVOCATION_AGE_DAYS"]
REVOCATION_LIST_INTERVAL_DAYS = CONSTANTS["REVOCATION_LIST_INTERVAL_DAYS"]
ENROLLMENT_VALIDITY_DAYS = CONSTANTS["ENROLLMENT_VALIDITY_DAYS"]
PUBLIC_KEY_BYTES = CONSTANTS["PUBLIC_KEY_BYTES"]
SIGNATURE_BYTES = CONSTANTS["SIGNATURE_BYTES"]
P256_PUBLIC_KEY_BYTES = CONSTANTS["P256_PUBLIC_KEY_BYTES"]
P256_COORDINATE_BYTES = CONSTANTS["P256_COORDINATE_BYTES"]
P256_SIGNATURE_MAX_BYTES = CONSTANTS["P256_SIGNATURE_MAX_BYTES"]
SMALL_ORDER_ENCODING_COUNT = CONSTANTS["SMALL_ORDER_ENCODING_COUNT"]
SHA1_HEX_LENGTH = CONSTANTS["SHA1_HEX_LENGTH"]
SHA256_HEX_LENGTH = CONSTANTS["SHA256_HEX_LENGTH"]
NAME_PART_MAX = CONSTANTS["NAME_PART_MAX"]
GATE_ID_MAX = CONSTANTS["GATE_ID_MAX"]
REPOSITORY_MAX = CONSTANTS["REPOSITORY_MAX"]
EVENT_KIND_MAX = CONSTANTS["EVENT_KIND_MAX"]
LABEL_MAX = CONSTANTS["LABEL_MAX"]
HTTPS_URI_MAX = CONSTANTS["HTTPS_URI_MAX"]
PATH_PATTERN_MAX = CONSTANTS["PATH_PATTERN_MAX"]
GIT_REF_MAX = CONSTANTS["GIT_REF_MAX"]
MAX_SHOWN = CONSTANTS["MAX_SHOWN"]
REPORT_WIDTH = CONSTANTS["REPORT_WIDTH"]
EXIT_ACCEPTED = CONSTANTS["EXIT_ACCEPTED"]
EXIT_REFUSED = CONSTANTS["EXIT_REFUSED"]
EXIT_BAD_INPUT = CONSTANTS["EXIT_BAD_INPUT"]
EXIT_INCOMPLETE = CONSTANTS["EXIT_INCOMPLETE"]
EXIT_PARTIAL = CONSTANTS["EXIT_PARTIAL"]
EXIT_INTERNAL_ERROR = CONSTANTS["EXIT_INTERNAL_ERROR"]
RUNNER_MAX_OUTPUT_BYTES = CONSTANTS["RUNNER_MAX_OUTPUT_BYTES"]
RUNNER_MAX_ERROR_BYTES = CONSTANTS["RUNNER_MAX_ERROR_BYTES"]
RUNNER_DEFAULT_TIMEOUT_SECONDS = CONSTANTS["RUNNER_DEFAULT_TIMEOUT_SECONDS"]
RUNNER_MAX_TIMEOUT_SECONDS = CONSTANTS["RUNNER_MAX_TIMEOUT_SECONDS"]
RUNNER_DEFAULT_TOTAL_SECONDS = CONSTANTS["RUNNER_DEFAULT_TOTAL_SECONDS"]
RUNNER_MAX_TOTAL_SECONDS = CONSTANTS["RUNNER_MAX_TOTAL_SECONDS"]
RUNNER_MAX_JOBS = CONSTANTS["RUNNER_MAX_JOBS"]
LEAF_SERIAL_MAX_BYTES = CONSTANTS["LEAF_SERIAL_MAX_BYTES"]
MIN_REVOCATION_MAX_AGE_DAYS = CONSTANTS["MIN_REVOCATION_MAX_AGE_DAYS"]
ALLOWED_LIVENESS_GAPS = CONSTANTS["ALLOWED_LIVENESS_GAPS"]
ROOT_YEAR_FIRST = CONSTANTS["ROOT_YEAR_FIRST"]
ROOT_YEAR_LAST = CONSTANTS["ROOT_YEAR_LAST"]
TIME_FRACTION_MAX_DIGITS = CONSTANTS["TIME_FRACTION_MAX_DIGITS"]
NUMERIC_ID_MAX_DIGITS = CONSTANTS["NUMERIC_ID_MAX_DIGITS"]
LEAF_ISSUER_MAX_NAMES = CONSTANTS["LEAF_ISSUER_MAX_NAMES"]
LEAF_NAME_MAX_CHARACTERS = CONSTANTS["LEAF_NAME_MAX_CHARACTERS"]
ECDSA_INTEGER_MAX_BYTES = CONSTANTS["ECDSA_INTEGER_MAX_BYTES"]
LEAF_KEY_ID_MAX_BYTES = CONSTANTS["LEAF_KEY_ID_MAX_BYTES"]
MAX_KEY_HISTORY_BYTES = CONSTANTS["MAX_KEY_HISTORY_BYTES"]
MAX_KEY_CHANGES = CONSTANTS["MAX_KEY_CHANGES"]
MAX_KEY_HISTORY_TOTAL_BYTES = CONSTANTS["MAX_KEY_HISTORY_TOTAL_BYTES"]
MAX_KEY_HISTORY_TOTAL_LINES = CONSTANTS["MAX_KEY_HISTORY_TOTAL_LINES"]
GEN_TIME_FRACTION_MAX_DIGITS = CONSTANTS["GEN_TIME_FRACTION_MAX_DIGITS"]
URI_HOST_MAX = CONSTANTS["URI_HOST_MAX"]
URI_PORT_MAX_DIGITS = CONSTANTS["URI_PORT_MAX_DIGITS"]
PATH_SEGMENT_MAX = CONSTANTS["PATH_SEGMENT_MAX"]
RUN_ATTEMPT_MAX = CONSTANTS["RUN_ATTEMPT_MAX"]
PEM_LINE_CHARACTERS = CONSTANTS["PEM_LINE_CHARACTERS"]
GENESIS_SEQ = CONSTANTS["GENESIS_SEQ"]

#: The same times as durations.
CLOCK_SKEW = timedelta(seconds=CLOCK_SKEW_SECONDS)
DEFAULT_REVOCATION_MAX_AGE = timedelta(days=DEFAULT_REVOCATION_MAX_AGE_DAYS)


def _identifiers() -> dict[str, str]:
    """The table's ``identifiers``: the leaf profile's object identifiers and fixed byte
    values, each a string, by name (``scripts/conformance_index.py`` holds the documents to
    them)."""
    values: dict[str, str] = {}
    for entry in json.loads(TABLE_PATH.read_text("utf-8")).get("identifiers", []):
        name, value = entry["name"], entry["value"]
        if not isinstance(name, str) or not isinstance(value, str) or name in values:
            raise ValueError(f"constants.json: bad identifier {name}")
        values[name] = value
    return values


#: The leaf profile's identifiers (VF-10 to VF-12, VF-7), by name.
IDENTIFIERS: dict[str, str] = _identifiers()
