#!/usr/bin/env python3
"""The mutant suite of the ZTIP 2.0 conformance vectors.

A mutant is one named breakage of the reference verifier. The suite applies one
mutant at a time to a temporary copy of the package, runs the conformance runner
(the unbroken one, from this repository) with the broken copy as the
implementation under test, and requires the runner to FAIL on every vector named
as that mutant's proof. Before any mutant it runs the same vectors over an
unbroken copy, which must pass, so a failure is the mutant's doing.

    python scripts/v2-mutants.py [--scratch DIR] [--only NAME ...] [--jobs 1|2] [--list]
    python scripts/v2-mutants.py --discover NAME ...

Each mutant names the identifiers of docs/v2 it shows (``shows``); its proof
vectors name them too. ``scripts/conformance_index.py`` holds every identifier
marked "shown by vectors" to a mutant here (the drift check), and CONFORMANCE.md
lists the breakages it names (:data:`NAMED`). ``--discover`` runs a mutant over
every normative vector that names one of its identifiers and prints the ones the
runner fails on, to choose its proof.

Exit codes: 0 the runner failed on every proof of every mutant and nothing is
open; 1 a mutant survived, the unbroken copy did not pass, or a breakage is open;
2 bad input.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ztip.v2 import conformance  # noqa: E402

VECTORS = REPO_ROOT / "vectors" / "v2"
PACKAGE = REPO_ROOT / "ztip"
INDEX = REPO_ROOT / "docs" / "v2" / "conformance-index.json"
TIMEOUT_SECONDS = 60.0
TOTAL_SECONDS = 600.0
#: Starts the copy of the package in the folder given as its first argument.
STARTER = ("import runpy, sys; sys.path.insert(0, sys.argv.pop(1)); "
           "sys.argv[0] = 'ztip'; sys.argv.insert(1, 'verify-receipt'); "
           "runpy.run_module('ztip.cli', run_name='__main__')")


class BadMutant(Exception):
    """The mutant cannot be applied as written: its text is not there exactly once."""


@dataclass(frozen=True)
class Mutant:
    name: str
    what: str
    file: str
    old: str
    new: str
    #: The vectors that are this mutant's proof: the runner must fail on each.
    killed_by: tuple
    #: The identifiers of docs/v2 this breakage violates; its proofs name them.
    shows: tuple = ()


def _both(name: str) -> tuple:
    return (f"settled-{name}-sha1", f"settled-{name}-sha256")


def _refuse(code: str) -> tuple:
    return (f"refuse-{code}-sha1", f"refuse-{code}-sha256")


#: The breakages of the reference that CONFORMANCE.md names, each a mutant below.
NAMED = ("keep-duplicate-members", "no-case-folding", "depth-limit-65",
         "first-signature-only", "last-signature-only", "unescaped-display",
         "certificate-payload-check-off", "current-contract-last-listed",
         "no-own-completion-failed", "plane-codes-unfiltered", "unsorted-codes",
         "non-finite-numbers-read", "partial-turns-pass-into-partial",
         "lookalike-carriers-ignored", "small-order-keys-loaded", "exit-zero-on-refused",
         "decoded-statement-names-unchecked", "lookalike-ascii-lower-only",
         "lookalike-no-compatibility-normalisation",
         "loose-statement-not-counted", "judged-id-ignored-below-level-2",
         "limits-line-dropped", "no-carrier-line-ignored",
         "every-rule-runs-without-one-reading")

BREAKAGES = (
    Mutant("keep-duplicate-members",
           "a member name given twice in one object is kept (the last one wins)",
           "ztip/v2/jsonio.py",
           "        if key in seen:\n"
           "            raise JSONFormatError(f\"duplicate member name {json.dumps(key)}\")\n",
           "        if key in seen:\n"
           "            seen[key] = value\n"
           "            continue\n",
           _both("member-duplicate"), ("RF-3",)),
    Mutant("no-case-folding",
           "member names that are equal after case folding are kept side by side",
           "ztip/v2/jsonio.py",
           "        if key.casefold() in folded:\n",
           "        if False:\n",
           _both("member-case-folded-kelvin"), ("RF-4",)),
    Mutant("depth-limit-65",
           "nesting one level past the limit is read",
           "ztip/v2/jsonio.py",
           "    if depth > MAX_DEPTH:\n",
           "    if depth > MAX_DEPTH + 1:\n",
           _both("depth-one-past"), ("RF-6",)),
    Mutant("first-signature-only",
           "only the first signature entry of a line is tried",
           "ztip/v2/signatures.py",
           "any(verify(raw, sig, message) for sig in sigs)]",
           "any(verify(raw, sig, message) for sig in sigs[:1])]",
           _both("second-signature"), ("RF-7",)),
    Mutant("last-signature-only",
           "only the last signature entry of a line is tried",
           "ztip/v2/signatures.py",
           "any(verify(raw, sig, message) for sig in sigs)]",
           "any(verify(raw, sig, message) for sig in sigs[-1:])]",
           _both("first-signature"), ("RF-7",)),
    Mutant("unescaped-display",
           "the text report shows values as they came",
           "ztip/v2/display.py",
           "    text = value if isinstance(value, str) else str(value)\n"
           "    pieces: list[str] = []\n",
           "    text = value if isinstance(value, str) else str(value)\n"
           "    return text\n"
           "    pieces: list[str] = []\n",
           _both("hostile-display"), ("VF-1",)),
    Mutant("certificate-payload-check-off",
           "the payload the Sigstore library verified is not compared with the one the "
           "rules read",
           "ztip/v2/certificates.py",
           "    if verified_type != payload_type or verified_payload != payload:\n",
           "    if False:\n",
           _both("certificate-payload-other"), ("VF-3",)),
    Mutant("current-contract-last-listed",
           "the current contract is taken to be the last one the caller listed",
           "ztip/v2/model.py",
           "        if self.current_digest is not None:\n"
           "            return self.find(self.current_digest)\n",
           "        if self.versions:\n"
           "            return self.versions[-1]\n",
           _both("current-contract-listed-first"), ("AR-10",)),
    Mutant("no-own-completion-failed",
           "the verdict does not add COMPLETION_FAILED for a failed completion itself",
           "ztip/v2/verdict.py",
           "    if R._get(ctx.completion, \"predicate\", \"result\") == \"FAILED\":\n"
           "        codes.append(C.COMPLETION_FAILED)\n",
           "    if False:\n"
           "        codes.append(C.COMPLETION_FAILED)\n",
           _both("completion-failed-own-code"), ("AR-3",)),
    Mutant("plane-codes-unfiltered",
           "every code the plane's FAILED acceptance lists is copied into the verdict",
           "ztip/v2/verdict.py",
           "if R._member(c, C.ACCEPTANCE_REASON_CODES))",
           "if isinstance(c, str))",
           _both("plane-codes-filtered"), ("AR-4",)),
    Mutant("unsorted-codes",
           "the verdict's codes are given in the order they were found, not sorted",
           "ztip/v2/verdict.py",
           "    codes = sorted(set(codes))\n",
           "    codes = list(dict.fromkeys(codes))\n",
           _both("failed-codes-sorted"), ("AR-5",)),
    Mutant("non-finite-numbers-read",
           "a number that does not round-trip to a finite value (1e400) is read",
           "ztip/v2/jsonio.py",
           "    if not math.isfinite(value) or (value == 0.0 and mantissa.strip(\"-+0.\") != \"\"):\n",
           "    if False:\n",
           _both("number-not-finite"), ("RF-5",)),
    Mutant("partial-turns-pass-into-partial",
           "asking for a partial verdict turns a full pass into PARTIAL",
           "ztip/v2/verdict.py",
           "    elif all(r.status == R.OK for r in results):\n"
           "        outcome = ACCEPTED\n",
           "    elif all(r.status == R.OK for r in results):\n"
           "        outcome = PARTIAL if partial else ACCEPTED\n",
           _both("partial-full-pass"), ("AR-11",)),
    Mutant("lookalike-carriers-ignored",
           "member names in another letter case or snake_case are not seen as carrier "
           "members, so a statement under them is ignored",
           "ztip/v2/receipt.py",
           "    return exact if exact is not None and exact != name else None\n",
           "    return None\n",
           _both("lookalike-envelope-members") + _both("lookalike-bundle-member")
           + _both("lookalike-hidden-bundle") + _both("lookalike-hidden-predicate-type"),
           ("RF-9",)),
    Mutant("small-order-keys-loaded",
           "small-order and non-canonical Ed25519 keys are loaded like any other",
           "ztip/v2/keys.py",
           "    return isinstance(raw, (bytes, bytearray)) and bytes(raw) in UNSAFE_KEYS\n",
           "    return False\n",
           _refuse("key-invalid"), ("GK-2",)),
    Mutant("exit-zero-on-refused",
           "a REFUSED verdict exits 0",
           "ztip/v2/verify.py",
           "EXIT_CODES = {ACCEPTED: EXIT_ACCEPTED, REFUSED: EXIT_REFUSED,",
           "EXIT_CODES = {ACCEPTED: EXIT_ACCEPTED, REFUSED: EXIT_ACCEPTED,",
           _refuse("subject-mismatch"), ("VF-2",)),
    Mutant("decoded-statement-names-unchecked",
           "the member names of a decoded payload are checked for look-alikes only when it "
           "already has an exact predicateType, so a statement that spells it only as a "
           "look-alike hides in a bundle or an envelope of another payload type",
           "ztip/v2/receipt.py",
           "    decoded = carrier.decoded if isinstance(carrier.decoded, dict) else {}\n",
           "    decoded = carrier.statement if isinstance(carrier.statement, dict) else {}\n",
           _both("lookalike-statement-in-bundle")
           + _both("lookalike-statement-in-bundle-upper-case")
           + _both("lookalike-statement-other-payload-type")
           + _both("lookalike-statement-in-envelope"), ("RF-9",)),
    Mutant("lookalike-ascii-lower-only",
           "member names are compared in ASCII lower case only, without Unicode case "
           "folding or compatibility normalisation",
           "ztip/v2/receipt.py",
           "    folded = unicodedata.normalize(\"NFKC\", unicodedata.normalize(\"NFKC\", "
           "name).casefold())\n",
           "    folded = name.lower()\n",
           _both("lookalike-long-s-bundle-member") + _both("lookalike-full-width-bundle-member"),
           ("RF-9",)),
    Mutant("lookalike-no-compatibility-normalisation",
           "member names are case folded but not compatibility normalised (NFKC), so "
           "full-width spellings are not look-alikes",
           "ztip/v2/receipt.py",
           "    folded = unicodedata.normalize(\"NFKC\", unicodedata.normalize(\"NFKC\", "
           "name).casefold())\n",
           "    folded = name.casefold()\n",
           _both("lookalike-full-width-bundle-member"), ("RF-9",)),
    Mutant("loose-statement-not-counted",
           "a statement only a reader of look-alike names finds in a carrier is not counted",
           "ztip/v2/receipt.py",
           "        return tuple(s for s in (self.statement, self.loose_statement) "
           "if s is not None)\n",
           "        return tuple(s for s in (self.statement,) if s is not None)\n",
           _both("lookalike-statement-in-bundle")
           + _both("lookalike-statement-other-payload-type"), ("RF-9", "R0")),
    Mutant("judged-id-ignored-below-level-2",
           "below level 2 the judged numeric repository id is not compared even when given",
           "ztip/v2/rules.py",
           "                and (repository.id is not None or level == LEVEL_2):\n",
           "                and (level == LEVEL_2):\n",
           _both("level-1-wrong-repository-id"), ("R7",)),
    Mutant("limits-line-dropped",
           "the report does not say that the repository was not checked by its numeric id",
           "ztip/v2/verify.py",
           "    if isinstance(repository, JudgedRepository) and repository.id is None \\\n",
           "    if False and isinstance(repository, JudgedRepository) and repository.id is None \\\n",
           _both("level-1-no-repository-id"), ("R7",)),
    Mutant("no-carrier-line-ignored",
           "a strict JSON object with no carrier member is ignored instead of refused",
           "ztip/v2/receipt.py",
           "    if not carriers:\n"
           "        return Line(number, raw, digest, obj, None, None,\n",
           "    if not carriers:\n"
           "        return Line(number, raw, digest, obj, None, None, (), (), foreign=True)\n"
           "        return Line(number, raw, digest, obj, None, None,\n",
           _both("no-carrier-object") + _both("no-carrier-empty-object")
           + _both("no-carrier-hyphenated-names"), ("RF-10",)),
    Mutant("every-rule-runs-without-one-reading",
           "every rule still runs on a receipt with no single reading (no completion, or a "
           "known kind doubled), and adds its codes",
           "ztip/v2/verdict.py",
           "    if ctx.receipt.kind_problems:\n",
           "    if False:\n",
           _both("two-completions") + _both("two-enrollments"), ("RF-11",)),
)

#: One breakage for each other identifier marked "shown by vectors".
FURTHER = (
    Mutant("unguarded-lookups",
           "a value read from an input is used as a lookup key whatever its type",
           "ztip/v2/guard.py",
           "    return table.get(key, default) if isinstance(key, str) else default\n",
           "    return table.get(key, default)\n",
           _both("binding-type-list") + _both("binding-type-object"), ("AR-1",)),
    Mutant("accepted-when-both-say-passed",
           "a receipt is accepted when the completion and the acceptance say PASSED, "
           "whatever the rules found",
           "ztip/v2/verdict.py",
           "    if codes or not passed:\n",
           "    if passed:\n"
           "        codes = []\n"
           "    if not passed:\n",
           _refuse("subject-mismatch") + _refuse("level-overclaimed"), ("AR-2",)),
    Mutant("unchecked-is-accepted",
           "a verdict with a rule left unchecked for a missing input is accepted",
           "ztip/v2/verdict.py",
           "        else:\n"
           "            outcome = INCOMPLETE\n"
           "    elif all(r.status == R.OK for r in results):\n",
           "        else:\n"
           "            outcome = ACCEPTED\n"
           "    elif all(r.status == R.OK for r in results):\n",
           _both("no-tree"), ("AR-6",)),
    Mutant("partial-ignored",
           "asking for a partial verdict changes nothing",
           "ztip/v2/verdict.py",
           "        elif partial or needs == {R.NEEDS_REVOCATION_LIST}:\n",
           "        elif needs == {R.NEEDS_REVOCATION_LIST}:\n",
           _both("partial-asked"), ("AR-7",)),
    Mutant("revocation-only-incomplete",
           "a verdict missing only the revocation list is INCOMPLETE unless partial was "
           "asked for",
           "ztip/v2/verdict.py",
           "        elif partial or needs == {R.NEEDS_REVOCATION_LIST}:\n",
           "        elif partial:\n",
           _both("no-revocations"), ("AR-8",)),
    Mutant("unverified-certificate-partial",
           "a certificate that could not be verified gives PARTIAL when partial was asked "
           "for",
           "ztip/v2/verdict.py",
           "        if needs & BLOCKING:\n",
           "        if needs & BLOCKING and not partial:\n",
           _both("public-good-no-root-partial"), ("AR-9",)),
    Mutant("contract-flag-once",
           "only the last --contract given is read",
           "ztip/v2/command.py",
           "for path in args.contract]",
           "for path in args.contract[-1:]]",
           _both("current-contract-listed-first"), ("CF-1",)),
    Mutant("json-codes-renamed",
           "the JSON report gives the codes under another name",
           "ztip/v2/verify.py",
           "        \"codes\": list(verdict.codes),\n",
           "        \"reasonCodes\": list(verdict.codes),\n",
           ("pass-level-1-sha1", "pass-level-1-sha256"), ("CF-2",)),
    Mutant("accepted-exits-3",
           "an ACCEPTED verdict exits 3",
           "ztip/v2/verify.py",
           "EXIT_CODES = {ACCEPTED: EXIT_ACCEPTED,",
           "EXIT_CODES = {ACCEPTED: EXIT_INCOMPLETE,",
           ("pass-level-1-sha1", "pass-level-1-sha256"), ("CF-3",)),
    Mutant("line-digest-of-rewritten-line",
           "a line digest is taken over the line written again, not its exact bytes",
           "ztip/v2/receipt.py",
           "    return hashlib.sha256(raw).hexdigest()\n",
           "    return hashlib.sha256(json.dumps(json.loads(raw), separators=(\",\", \":\"))"
           ".encode()).hexdigest()\n",
           _both("line-escape-kept"), ("RF-1",)),
    Mutant("url-safe-base64-refused",
           "a payload in the URL-safe base64 alphabet is refused",
           "ztip/v2/receipt.py",
           "    url_safe = \"-\" in value or \"_\" in value\n",
           "    url_safe = \"-\" in value or \"_\" in value\n"
           "    if url_safe:\n"
           "        return None\n",
           _both("base64-url-safe"), ("RF-2",)),
)

#: Rules that are switched off one at a time, each with its proof vectors: every
#: normative vector naming the rule that the runner fails on with the rule off. Rule
#: R1 is switched off in its receipt function only (it has two). R12 is not here: R11
#: refuses every receipt R12 refuses, with the same code, so no vector can show R12
#: alone; R22.signature likewise sits under R2, and R24 has no vector (CONFORMANCE.md).
KILLS = {
    "R0": (
        "offline-check-source-untrusted-sha1", "offline-check-source-untrusted-sha256",
        "offline-identifier-invalid-sha1", "offline-identifier-invalid-sha256",
        "offline-predicate-unknown-sha1", "offline-predicate-unknown-sha256",
        "refuse-statement-invalid-sha1", "refuse-statement-invalid-sha256",
        "settled-binding-type-list-sha1", "settled-binding-type-list-sha256",
        "settled-binding-type-object-sha1", "settled-binding-type-object-sha256",
        "settled-lookalike-bundle-member-sha1", "settled-lookalike-bundle-member-sha256",
        "settled-lookalike-envelope-members-sha1", "settled-lookalike-envelope-members-sha256",
        "settled-lookalike-hidden-bundle-sha1", "settled-lookalike-hidden-bundle-sha256",
        "settled-lookalike-hidden-predicate-type-sha1", "settled-lookalike-hidden-predicate-type-sha256",
    ),
    "R1": (
        "refuse-envelope-invalid-sha1", "refuse-envelope-invalid-sha256",
        "refuse-receipt-too-large-sha1", "refuse-receipt-too-large-sha256",
        "settled-base64-unpadded-sha1", "settled-base64-unpadded-sha256",
        "settled-lookalike-bundle-member-sha1", "settled-lookalike-bundle-member-sha256",
        "settled-lookalike-envelope-members-sha1", "settled-lookalike-envelope-members-sha256",
        "settled-lookalike-hidden-bundle-sha1", "settled-lookalike-hidden-bundle-sha256",
        "settled-lookalike-hidden-predicate-type-sha1", "settled-lookalike-hidden-predicate-type-sha256",
    ),
    "R2": (
        "refuse-key-invalid-sha1", "refuse-key-invalid-sha256",
        "refuse-signature-invalid-sha1", "refuse-signature-invalid-sha256",
        "settled-binding-type-list-sha1", "settled-binding-type-list-sha256",
        "settled-binding-type-object-sha1", "settled-binding-type-object-sha256",
    ),
    "R3": (
        "refuse-key-expired-sha1", "refuse-key-expired-sha256",
        "refuse-key-revoked-sha1", "refuse-key-revoked-sha256",
        "settled-no-revocations-sha1", "settled-no-revocations-sha256",
        "settled-revocations-future-sha1", "settled-revocations-future-sha256",
        "settled-revocations-stale-sha1", "settled-revocations-stale-sha256",
    ),
    "R4": (
        "offline-predicate-unknown-sha1", "offline-predicate-unknown-sha256",
    ),
    "R5": (
        "refuse-subject-invalid-sha1", "refuse-subject-invalid-sha256",
    ),
    "R6": (
        "refuse-subject-mismatch-sha1", "refuse-subject-mismatch-sha256",
        "settled-no-tree-sha1", "settled-no-tree-sha256",
    ),
    "R7": (
        "refuse-repository-mismatch-sha1", "refuse-repository-mismatch-sha256",
        "settled-certificate-two-uris-sha1", "settled-certificate-two-uris-sha256",
        "settled-level-2-no-repository-id-sha1", "settled-level-2-no-repository-id-sha256",
    ),
    "R8": (
        "refuse-level-overclaimed-sha1", "refuse-level-overclaimed-sha256",
    ),
    "R9": (
        "refuse-level-insufficient-sha1", "refuse-level-insufficient-sha256",
    ),
    "R10": (
        "refuse-contract-unknown-sha1", "refuse-contract-unknown-sha256",
        "refuse-policy-not-published-sha1", "refuse-policy-not-published-sha256",
    ),
    "R11": (
        "refuse-contract-tightened-sha1", "refuse-contract-tightened-sha256",
    ),
    "R13": (
        "refuse-check-definition-mismatch-sha1", "refuse-check-definition-mismatch-sha256",
        "refuse-check-not-in-contract-sha1", "refuse-check-not-in-contract-sha256",
        "refuse-results-do-not-cover-request-sha1", "refuse-results-do-not-cover-request-sha256",
    ),
    "R14": (
        "offline-check-source-untrusted-sha1", "offline-check-source-untrusted-sha256",
    ),
    "R15": (
        "refuse-reason-codes-inconsistent-sha1", "refuse-reason-codes-inconsistent-sha256",
        "refuse-results-contradict-status-sha1", "refuse-results-contradict-status-sha256",
    ),
    "R16": (
        "refuse-not-clean-copy-sha1", "refuse-not-clean-copy-sha256",
    ),
    "R17": (
        "offline-identifier-invalid-sha1", "offline-identifier-invalid-sha256",
    ),
    "R18": (
        "refuse-nonce-expired-sha1", "refuse-nonce-expired-sha256",
    ),
    "R19": (
        "refuse-time-invalid-sha1", "refuse-time-invalid-sha256",
    ),
    "R20": (
        "refuse-issuer-profile-too-old-sha1", "refuse-issuer-profile-too-old-sha256",
    ),
    "R21": (
        "refuse-enforcement-evidence-missing-sha1", "refuse-enforcement-evidence-missing-sha256",
        "refuse-enforcement-not-continuous-sha1", "refuse-enforcement-not-continuous-sha256",
    ),
    "R22": (
        "refuse-acceptance-mismatch-sha1", "refuse-acceptance-mismatch-sha256",
        "refuse-acceptance-missing-sha1", "refuse-acceptance-missing-sha256",
    ),
    "R23": (
        "refuse-conflicting-receipts-sha1", "refuse-conflicting-receipts-sha256",
        "refuse-tree-decided-failed-sha1", "refuse-tree-decided-failed-sha256",
        "settled-other-receipt-future-sha1", "settled-other-receipt-future-sha256",
        "settled-other-receipt-unsigned-sha1", "settled-other-receipt-unsigned-sha256",
    ),
    "R25": (
        "refuse-evidence-digest-mismatch-sha1", "refuse-evidence-digest-mismatch-sha256",
    ),
    "R26": (
        "refuse-signer-not-allowed-sha1", "refuse-signer-not-allowed-sha256",
        "settled-certificate-two-uris-sha1", "settled-certificate-two-uris-sha256",
    ),
    "R27": (
        "refuse-runner-not-hosted-sha1", "refuse-runner-not-hosted-sha256",
    ),
    "R28": (
        "refuse-trigger-not-allowed-sha1", "refuse-trigger-not-allowed-sha256",
    ),
    "R29": (
        "refuse-run-mismatch-sha1", "refuse-run-mismatch-sha256",
    ),
    "R30": (
        "refuse-signing-route-not-allowed-sha1", "refuse-signing-route-not-allowed-sha256",
    ),
    "R31": (
        "refuse-witness-mismatch-sha1", "refuse-witness-mismatch-sha256",
    ),
}
#: Identifiers besides the rule that a rule's proofs show.
ALSO_SHOWS = {"R5": ("RF-8",)}


def _rule_off(rule: str) -> Mutant:
    old = f"    rule = \"{rule}\"\n"
    if rule == "R1":
        old += "    if not isinstance(receipt, Receipt):\n"
    return Mutant(f"rule-{rule}-off", f"rule {rule} always holds", "ztip/v2/rules.py",
                  old, old.replace(f"    rule = \"{rule}\"\n",
                                   f"    rule = \"{rule}\"\n    return _ok(rule)\n"),
                  KILLS[rule], (rule,) + ALSO_SHOWS.get(rule, ()))


RULES_OFF = tuple(_rule_off(rule) for rule in KILLS)
MUTANTS = BREAKAGES + FURTHER + RULES_OFF

#: Named breakages no vector shows yet: (name, what, why not yet). None is open.
OPEN: tuple = ()


def index_statements() -> list:
    """The statements of the conformance index, each with its identifier."""
    return json.loads(INDEX.read_text("utf-8"))["statements"]


def mutate(text: str, mutant: Mutant) -> str:
    if text.count(mutant.old) != 1:
        raise BadMutant(f"{mutant.name}: the text to break occurs {text.count(mutant.old)} "
                        f"times in {mutant.file}, not once")
    changed = text.replace(mutant.old, mutant.new)
    if changed == text:
        raise BadMutant(f"{mutant.name}: the breakage changes nothing")
    return changed


def prepare(folder: Path, mutant: Mutant | None) -> Path:
    """A copy of the package in ``folder`` (which must be empty), broken as ``mutant`` says."""
    shutil.copytree(PACKAGE, folder / "ztip", ignore=shutil.ignore_patterns("__pycache__"))
    if mutant is not None:
        target = folder / mutant.file
        target.write_text(mutate(target.read_text(encoding="utf-8"), mutant), encoding="utf-8")
    return folder


def run_against(copy: Path, only: list) -> list:
    template = [sys.executable, "-B", "-c", STARTER, str(copy)]
    return conformance.run(template, VECTORS, only=list(only), jobs=1,
                           timeout=TIMEOUT_SECONDS, total=TOTAL_SECONDS)


def proofs(mutants=MUTANTS) -> list:
    return sorted({vid for m in mutants for vid in m.killed_by})


def _one(scratch: Path, mutant: Mutant) -> str | None:
    with tempfile.TemporaryDirectory(prefix=mutant.name + "-", dir=scratch) as folder:
        results = run_against(prepare(Path(folder), mutant), list(mutant.killed_by))
        passed = [r.vector for r in results if r.passed]
        if passed or not results:
            return (f"{mutant.name} survives: the runner passes "
                    + ", ".join(passed or ["nothing ran"]))
    return None


def check(scratch: Path, mutants=MUTANTS, jobs: int = 1) -> list:
    """Run the unbroken copy, then each mutant, one or two at a time. Returns the
    problems found."""
    problems = []
    with tempfile.TemporaryDirectory(prefix="unbroken-", dir=scratch) as folder:
        results = run_against(prepare(Path(folder), None), proofs(mutants))
        bad = [r.vector for r in results if not r.passed]
        if bad or not results:
            problems.append("the unbroken copy does not pass: " + ", ".join(bad or ["nothing ran"]))
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        found = list(pool.map(lambda m: _one(scratch, m), mutants))
    problems.extend(p for p in found if p)
    return problems


def discover(scratch: Path, mutant: Mutant) -> list:
    """The normative vectors naming one of the mutant's identifiers that the runner
    fails on with the mutant applied."""
    candidates = [v["id"] for v in conformance.select(VECTORS)
                  if set(v.get("requirements", ())) & set(mutant.shows)]
    with tempfile.TemporaryDirectory(prefix=mutant.name + "-", dir=scratch) as folder:
        results = run_against(prepare(Path(folder), mutant), candidates)
    return sorted(r.vector for r in results if not r.passed)


def main(argv: list) -> int:
    parser = argparse.ArgumentParser(prog="v2-mutants.py", allow_abbrev=False,
                                     description="The mutant suite of the ZTIP 2.0 vectors.")
    parser.add_argument("--scratch", help="folder for the temporary copies (default: the "
                                          "system's temporary folder)")
    parser.add_argument("--only", action="append", default=[], metavar="NAME")
    parser.add_argument("--jobs", type=int, choices=(1, 2), default=1,
                        help="mutants run at once (1 or 2)")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--discover", action="store_true",
                        help="print, for each chosen mutant, the vectors naming its "
                             "identifiers that the runner fails on")
    args = parser.parse_args(argv)
    names = {m.name for m in MUTANTS}
    unknown = [n for n in args.only if n not in names]
    if unknown:
        print("no such mutant: " + ", ".join(sorted(unknown)), file=sys.stderr)
        return 2
    chosen = tuple(m for m in MUTANTS if not args.only or m.name in args.only)
    if args.list:
        for m in chosen:
            print(f"{m.name}: {m.what}; shows {', '.join(m.shows)}; killed by "
                  f"{', '.join(m.killed_by)}")
        for name, what, why in OPEN:
            print(f"{name}: {what}; OPEN, no vector yet ({why})")
        return 0
    scratch = Path(args.scratch) if args.scratch else Path(tempfile.gettempdir())
    if not scratch.is_dir():
        print("the scratch folder does not exist", file=sys.stderr)
        return 2
    if args.discover:
        for m in chosen:
            print(f"{m.name}: {' '.join(discover(scratch, m)) or 'NONE'}", flush=True)
        return 0
    problems = check(scratch, chosen, args.jobs)
    for line in problems:
        print(line)
    for name, what, why in OPEN:
        print(f"{name} is open: no vector shows it yet ({why})")
    survivors = sum(1 for p in problems if " survives" in p)
    print(f"{len(chosen) - survivors} of {len(chosen)} mutants killed; {len(OPEN)} open")
    return 1 if problems or OPEN else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
