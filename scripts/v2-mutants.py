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
    #: When set, ``file`` is JSON and the breakage sets the number at this JSON pointer from
    #: ``old`` to ``new`` (a generated mutant of a schema bound).
    pointer: str = ""


def _both(name: str) -> tuple:
    return (f"settled-{name}-sha1", f"settled-{name}-sha256")


def S_LINES(fault: str) -> tuple:
    """The vectors of a P-256 signature fault on every other line a P-256 key signs: the
    enrollment, the acceptance, the witness line, the witnessed route's completion, the
    revocation list and both signatures of a key-change entry."""
    return (_both(f"p256-signature-{fault}-enrollment") + _both(f"p256-signature-{fault}-acceptance")
            + _both(f"p256-signature-{fault}-witness")
            + _both(f"p256-signature-{fault}-completion-witnessed")
            + _both(f"p256-revocations-{fault}")
            + (f"settled-p256-key-change-new-key-{fault}-sha1",
               f"settled-p256-key-change-old-key-{fault}-sha1"))


def _p256_key_proofs(name: str) -> tuple:
    """The one-line key file and the enrollment vectors of a bad P-256 key."""
    return (f"settled-p256-key-file-raw-line-{name}-sha1",) + _both(f"p256-enrollment-{name}")


def _p256_prefix_unread(name: str, what: str, start: int, stop: int, faults: tuple,
                        shows: tuple) -> "Mutant":
    """A mutant that leaves the bytes ``start`` to ``stop`` of a P-256 key's prefix out of
    the comparison."""
    keep = (f"bytes(raw[:{start}]) + bytes(raw[{stop}:len(prefix)]) "
            f"!= prefix[:{start}] + prefix[{stop}:]")
    return Mutant(name, what, "ztip/v2/keys.py",
                  "            or bytes(raw[:len(prefix)]) != prefix or",
                  f"            or {keep} or",
                  sum((_p256_key_proofs(fault) for fault in faults), ()), shows)


def _refuse(code: str) -> tuple:
    return (f"refuse-{code}-sha1", f"refuse-{code}-sha256")


#: The breakages of the reference that CONFORMANCE.md names, each a mutant below.
NAMED = ("keep-duplicate-members", "no-case-folding", "depth-limit-65",
         "first-signature-only", "last-signature-only", "unescaped-display",
         "current-contract-last-listed",
         "unsorted-codes",
         "non-finite-numbers-read", "partial-turns-pass-into-partial",
         "small-order-keys-loaded", "exit-zero-on-refused",
         "judged-id-ignored-below-level-2", "limits-line-dropped",
         "no-carrier-line-ignored", "encoding-check-off", "non-ascii-names-read",
         "names-checked-top-level-only", "extra-carrier-members-allowed",
         "extra-statement-members-allowed",
         "no-completion-not-a-kind-problem", "every-rule-runs-without-one-reading",
         "predicate-type-folded", "predicate-type-ascii-case", "predicate-type-trimmed",
         "unknown-line-ignored", "bundle-any-kind", "names-allow-controls", "names-allow-del",
         "utf8-surrogatepass", "verification-material-names-free",
         "stage-order-off", "verdict-codes-always", "r2-missing-enrollment-refuses",
         "rf4-unicode-fold", "r5-judges-schema-invalid", "bundle-any-binding",
         "media-type-folded", "predicate-type-trailing-slash", "predicate-type-http-scheme",
         "plane-codes-not-copied",
         "name-stage-2", "not-object-stage-1", "predicate-type-stage-2", "envelope-shape-stage-3",
         "bundle-binding-stage-4", "r3-stage-4", "r2-stage-6", "r6-stage-6",
         "r19-stage-6", "framing-stage-2", "oversize-stage-2", "media-type-prefix",
         "ascii-fold-misses-z", "bundle-base64-unchecked", "material-members-free", "bundle-numbers-free",
         "kind-version-unchecked", "plane-id-unchecked", "negative-zero-read",
         "payload-type-stage-2", "media-type-stage-2", "payload-bytes-stage-2",
         "payload-name-stage-2", "line-bytes-stage-2", "line-json-stage-2",
         "statement-members-stage-3", "predicate-type-string-stage-3",
         "signed-entry-timestamp-free", "signed-timestamp-free", "first-item-only",
         "second-log-entry-read", "second-signature-read", "timestamp-beside-log-entry",
         "hex-any-case", "pem-crlf-read", "body-canonical-free",
         "checkpoint-extra-lines-free", "checkpoint-any-dash",
         "identity-free", "trust-root-free", "retired-root-entries-used",
         "key-file-extra-read", "route-not-allowed-unchecked", "default-routes-plane-witnessed-only",
         "plane-id-trimmed", "negative-zero-integer-only", "check-copy-free",
         "body-json-lenient",
         "gate-codes-unknown",
         "window-end-exclusive", "window-not-before-only", "window-integrated-only",
         "window-start-unchecked", "root-end-before-start-allowed", "root-strings-any",
         "root-fraction-12", "identity-path-any", "identity-host-any",
         "key-name-plus-allowed", "origin-any-character", "tree-size-any-digits",
         "root-hash-any-length", "empty-line-unchecked", "note-signature-short",
         "pem-line-length-free", "route-codes-one", "route-added-tightens",
         "route-removed-free", "root-not-pinned-used", "pin-stage-5",
         "test-instance-always", "window-widening-read", "root-years-any", "leaf-any-key",
         "leaf-key-usage-free", "leaf-any-purposes", "github-log-form-read",
         "plane-witnessed-bundle-read", "no-level2-triggers-none",
         "key-file-ascii-space-any", "key-file-unicode-space", "key-file-cr-alone-read",
         "checkpoint-size-unchecked")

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
           "member names that are equal when ASCII letter case is ignored are kept side by "
           "side",
           "ztip/v2/jsonio.py",
           "        if ascii_fold(key) in folded:\n",
           "        if False:\n",
           _both("member-case-folded-in-payload"), ("RF-4",)),
    Mutant("rf4-unicode-fold",
           "member names are compared with Unicode case folding, not ASCII letter case only",
           "ztip/v2/jsonio.py",
           "    return text.translate(_ASCII_LOWER)\n",
           "    return text.casefold()\n",
           _both("member-kelvin-in-payload") + _both("member-sharp-s-in-payload"),
           ("RF-4",)),
    Mutant("depth-limit-65",
           "nesting one level past the limit is read",
           "ztip/v2/jsonio.py",
           "    if depth > MAX_DEPTH:\n",
           "    if depth > MAX_DEPTH + 1:\n",
           _both("stage-depth-and-payload-object"), ("RF-6",)),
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
    Mutant("current-contract-last-listed",
           "the current contract is taken to be the last one the caller listed",
           "ztip/v2/model.py",
           "        if self.current_digest is not None:\n"
           "            return self.find(self.current_digest)\n",
           "        if self.versions:\n"
           "            return self.versions[-1]\n",
           _both("current-contract-listed-first"), ("AR-10",)),
    Mutant("unsorted-codes",
           "the verdict's codes are given in the order they were found, not sorted",
           "ztip/v2/verdict.py",
           "    codes = sorted(set(codes))\n",
           "    codes = list(dict.fromkeys(codes))\n",
           _both("failed-codes-sorted"), ("AR-5",)),
    Mutant("non-finite-numbers-read",
           "a number that does not round-trip to a finite value (`1e400`) is read",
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
           "    # Stage 2: the carrier's shape.\n"
           "    envelope, bundle = obj, None\n",
           "    # Stage 2: the carrier's shape.\n"
           "    if \"dsseEnvelope\" not in obj and not any(member(n, obj) for n in "
           "ENVELOPE_MEMBERS):\n"
           "        return Line(number, raw, digest, obj, None, None, (), (), True)\n"
           "    envelope, bundle = obj, None\n",
           _both("no-carrier-object") + _both("no-carrier-empty-object")
           + _both("no-carrier-hyphenated-names"), ("RF-10",)),
    Mutant("encoding-check-off",
           "a line or payload in UTF-16 or UTF-32, or with a byte order mark, is read",
           "ztip/v2/receipt.py",
           "    if data.startswith(b\"\\xef\\xbb\\xbf\"):\n",
           "    return None\n"
           "    if data.startswith(b\"\\xef\\xbb\\xbf\"):\n",
           _both("encoding-utf16le-bom") + _both("encoding-utf32be")
           + _both("encoding-utf16-bundle") + _both("encoding-utf8-bom"), ("RF-9",)),
    Mutant("non-ascii-names-read",
           "a member name outside printable ASCII is read like any other",
           "ztip/v2/receipt.py",
           "                if not _printable_ascii(key):\n",
           "                if False:\n",
           _both("non-ascii-name-deep") + _both("revocations-non-ascii-name"), ("RF-9",)),
    Mutant("names-checked-top-level-only",
           "only the member names of the outermost object are checked for printable ASCII",
           "ztip/v2/receipt.py",
           "                stack.append(item)\n",
           "                pass\n",
           _both("non-ascii-name-deep"), ("RF-9",)),
    Mutant("extra-carrier-members-allowed",
           "an envelope or a bundle with a member outside its own is read",
           "ztip/v2/receipt.py",
           "    other = [name for name in obj if not member(name, allowed)]\n",
           "    other = []\n",
           _both("carrier-extra-envelope-member") + _both("lookalike-hidden-bundle"),
           ("RF-10",)),
    Mutant("extra-statement-members-allowed",
           "a statement with a top-level member outside the four of in-toto is read",
           "ztip/v2/receipt.py",
           "    other = [name for name in statement if not member(name, STATEMENT_MEMBERS)]\n",
           "    other = []\n",
           _both("carrier-extra-statement-member") + _both("completion-snake-predicate-type"),
           ("RF-10",)),
    Mutant("no-completion-not-a-kind-problem",
           "a receipt with no completion line is judged by every rule as if it had one",
           "ztip/v2/receipt.py",
           "        kind_problems.append(\"no completion line\")\n",
           "        pass\n",
           _both("no-completion-subject-wrong"), ("RF-11",)),
    Mutant("every-rule-runs-without-one-reading",
           "every rule still runs on a receipt with no single reading (no completion, or a "
           "known kind doubled), and adds its codes",
           "ztip/v2/verdict.py",
           "    if ctx.receipt.kind_problems:\n",
           "    if False:\n",
           _both("two-completions-subject-wrong"), ("RF-11",)),
    Mutant("predicate-type-folded",
           "a predicate type is compared as before the allow-list: white space trimmed and "
           "letter case folded, so a spelling counts as the known type",
           "ztip/v2/receipt.py",
           "    return lookup(KIND_OF, predicate_type)\n",
           "    return {k.casefold(): v for k, v in KIND_OF.items()}.get(\n"
           "        predicate_type.strip().casefold())\n",
           _both("predicate-type-upper-case-hidden") + _both("predicate-type-unit-separator")
           + _both("predicate-type-st-ligature") + _both("predicate-type-fi-ligature"),
           ("RF-12",)),
    Mutant("predicate-type-ascii-case",
           "a predicate type is compared without ASCII letter case",
           "ztip/v2/receipt.py",
           "    return lookup(KIND_OF, predicate_type)\n",
           "    return {k.lower(): v for k, v in KIND_OF.items()}.get(\n"
           "        predicate_type.lower() if predicate_type.isascii() else predicate_type)\n",
           _both("predicate-type-upper-case-hidden"), ("RF-12",)),
    Mutant("predicate-type-trimmed",
           "white space around a predicate type is trimmed before it is compared",
           "ztip/v2/receipt.py",
           "    return lookup(KIND_OF, predicate_type)\n",
           "    return KIND_OF.get(predicate_type.strip())\n",
           _both("predicate-type-leading-space-hidden") + _both("predicate-type-unit-separator")
           + _both("predicate-type-file-separator") + _both("predicate-type-record-separator"),
           ("RF-12",)),
    Mutant("unknown-line-ignored",
           "a statement of a type ZTIP does not know, in the exact envelope, is ignored "
           "instead of refused",
           "ztip/v2/receipt.py",
           "        return refused(3, f\"has a statement whose predicate type {why}; it is "
           "refused and \"\n",
           "        return Line(number, raw, digest, envelope, statement, None, (), ())\n"
           "        return refused(3, f\"has a statement whose predicate type {why}; it is "
           "refused and \"\n",
           _both("unknown-line-refused") + _both("revocation-line-in-receipt")
           + _both("carrier-bundle-unknown-statement"), ("RF-12",)),
    Mutant("bundle-any-kind",
           "a Sigstore bundle may carry a statement of any kind, not only a completion",
           "ztip/v2/receipt.py",
           "    if bundle is not None and (kind != \"completion\" or _binding_type(statement)\n"
           "                               != BINDING_CERTIFICATE):\n",
           "    if bundle is not None and kind == \"completion\" and "
           "_binding_type(statement) != BINDING_CERTIFICATE:\n",
           _both("carrier-bundle-acceptance"), ("RF-10",)),
    Mutant("bundle-any-binding",
           "a Sigstore bundle may carry a completion of any binding, not only "
           "oidc-certificate",
           "ztip/v2/receipt.py",
           "    if bundle is not None and (kind != \"completion\" or _binding_type(statement)\n"
           "                               != BINDING_CERTIFICATE):\n",
           "    if bundle is not None and kind != \"completion\":\n",
           _both("carrier-bundle-enrollment-bound") + _both("carrier-bundle-witness-bound"),
           ("RF-10",)),
    Mutant("media-type-folded",
           "the bundle's media type is compared without letter case and white space",
           "ztip/v2/receipt.py",
           "    if bundle is not None and obj.get(\"mediaType\") != SIGSTORE_BUNDLE_MEDIA_TYPE:\n",
           "    if bundle is not None and str(obj.get(\"mediaType\")).strip().lower() \\\n"
           "            != SIGSTORE_BUNDLE_MEDIA_TYPE:\n",
           _both("media-type-upper-case"), ("RF-12",)),
    Mutant("predicate-type-trailing-slash",
           "a predicate type with one more slash at its end counts as the known type",
           "ztip/v2/receipt.py",
           "    return lookup(KIND_OF, predicate_type)\n",
           "    return lookup(KIND_OF, predicate_type.removesuffix(\"/\"))\n",
           _both("predicate-type-trailing-slash"), ("RF-12",)),
    Mutant("predicate-type-http-scheme",
           "a predicate type spelled with http counts as the known https type",
           "ztip/v2/receipt.py",
           "    return lookup(KIND_OF, predicate_type)\n",
           "    return lookup(KIND_OF, \"https:\" + predicate_type[len(\"http:\"):]\n"
           "                  if predicate_type.startswith(\"http:\") else predicate_type)\n",
           _both("predicate-type-http"), ("RF-12",)),
    Mutant("stage-order-off",
           "the verdict reports the codes of every stage, not only the first that refused",
           "ztip/v2/verdict.py",
           "    if first is not None:\n"
           "        results = tuple(_at_stage(r, first) for r in results)\n"
           "    codes: list[str] = [code for stage, code in faults if stage == first]\n",
           "    codes: list[str] = [code for stage, code in faults]\n",
           _both("stage-payload-type-and-array") + _both("base64-unpadded"), ("AR-12",)),
    Mutant("plane-codes-not-copied",
           "a FAILED acceptance's own codes are not copied into the verdict",
           "ztip/v2/verdict.py",
           "            codes.extend(c for c in acceptance_codes if R._member(c, "
           "C.ACCEPTANCE_REASON_CODES))\n",
           "            pass\n",
           _both("failed-codes-sorted"), ("AR-4",)),
    Mutant("verdict-codes-always",
           "COMPLETION_FAILED and a FAILED acceptance's codes are added whatever stage "
           "refused first",
           "ztip/v2/verdict.py",
           "    if first is None or first == R.VERDICT_STAGE:\n",
           "    if True:\n",
           _both("completion-failed-own-code"), ("AR-3", "AR-12")),
    Mutant("r2-missing-enrollment-refuses",
           "a completion whose enrollment line is missing is refused by R2 (stage 5) instead "
           "of by the bindings (stage 6)",
           "ztip/v2/rules.py",
           "            if receipt.count(\"enrollment\") == 0:\n",
           "            if False:\n",
           ("sweep-enrollment-line-missing-sha1", "sweep-enrollment-line-missing-sha256"),
           ("AR-12",)),
    Mutant("r5-judges-schema-invalid",
           "R5 judges a completion that fails its schema too",
           "ztip/v2/verdict.py",
           "    \"R5\": lambda c: R.r5_subjects(_valid(c.completion, \"completion\"),\n",
           "    \"R5\": lambda c: R.r5_subjects(c.completion,\n",
           ("sweep-completion-subject-removed-sha1", "sweep-completion-subject-removed-sha256"),
           ("AR-12",)),
    Mutant("base64-padding-optional",
           "a base64 value without its padding is read as if padded",
           "ztip/v2/receipt.py",
           "    if not isinstance(value, str) or not value or len(value) % 4 "
           "or not _B64.fullmatch(value):\n",
           "    if isinstance(value, str) and len(value) % 4:\n"
           "        value += \"=\" * (-len(value) % 4)\n"
           "    if not isinstance(value, str) or not value or len(value) % 4 "
           "or not _B64.fullmatch(value):\n",
           _both("base64-unpadded"), ("RF-2",)),
    Mutant("names-allow-controls",
           "member names holding control characters (a NUL, a tab) are read: only non-ASCII "
           "names are refused",
           "ztip/v2/receipt.py",
           "    return all(\" \" <= character <= \"~\" for character in name)\n",
           "    return name.isascii()\n",
           _both("non-ascii-name-control-nul") + _both("non-ascii-name-control-hidden"),
           ("RF-9",)),
    Mutant("names-allow-del",
           "member names holding DEL are read",
           "ztip/v2/receipt.py",
           "    return all(\" \" <= character <= \"~\" for character in name)\n",
           "    return all(\" \" <= character <= \"\\x7f\" for character in name)\n",
           _both("non-ascii-name-control-del"), ("RF-9",)),
    Mutant("utf8-surrogatepass",
           "the encoding check lets UTF-8-encoded surrogates through",
           "ztip/v2/receipt.py",
           "        data.decode(\"utf-8\", errors=\"strict\")\n",
           "        data.decode(\"utf-8\", errors=\"surrogatepass\")\n",
           _both("encoding-surrogate-in-payload"), ("RF-9",)),
    Mutant("verification-material-names-free",
           "member names inside a bundle's verificationMaterial are not checked",
           "ztip/v2/receipt.py",
           "    name = non_ascii_name(obj)\n",
           "    name = non_ascii_name({k: v for k, v in obj.items() if k != \"verificationMaterial\"})\n",
           _both("stage-material-name-and-payload-object"), ("RF-9",)),
    Mutant('name-stage-2',
           'a member name outside printable ASCII is a stage 2 fault, not stage 1',
           'ztip/v2/receipt.py',
           '        return refused(1, f"has the member name {_show(name)}, which is not printable ASCII "',
           '        return refused(2, f"has the member name {_show(name)}, which is not printable ASCII "',
           _both("stage-name-and-payload-json"), ('AR-12',)),
    Mutant('not-object-stage-1',
           'a line that is not a JSON object is a stage 1 fault, not stage 2',
           'ztip/v2/receipt.py',
           '        return refused(2, "is not a JSON object")',
           '        return refused(1, "is not a JSON object")',
           _both("stage-object-and-payload-object"), ('AR-12',)),
    Mutant('predicate-type-stage-2',
           'a predicate type value is judged at stage 2, not stage 3',
           'ztip/v2/receipt.py',
           '        return refused(3, f"has a statement whose predicate type {why}; it is refused and "',
           '        return refused(2, f"has a statement whose predicate type {why}; it is refused and "',
           _both("stage-type-and-payload-object"), ('AR-12',)),
    Mutant('envelope-shape-stage-3',
           "a carrier's shape and base64 are judged at stage 3, not stage 2",
           'ztip/v2/receipt.py',
           '        return refused(2, f"{shape[1]} (RF-2, RF-10)", obj, shape[0])',
           '        return refused(3, f"{shape[1]} (RF-2, RF-10)", obj, shape[0])',
           _both("stage-unpadded-and-payload-object"), ('AR-12',)),
    Mutant('bundle-binding-stage-4',
           'a bundle holding the wrong statement is a stage 4 fault, not stage 3',
           'ztip/v2/receipt.py',
           '        return refused(3, f"is a Sigstore bundle holding a {kind} that is not a completion "',
           '        return refused(4, f"is a Sigstore bundle holding a {kind} that is not a completion "',
           _both("stage-bundle-binding-and-schema"), ('AR-12',)),
    Mutant('r3-stage-4',
           'rule R3 (revocations) runs at stage 4, not stage 5',
           'ztip/v2/rules.py',
           '"R2": 5, "R3": 5, "R4": 4',
           '"R2": 5, "R3": 4, "R4": 4',
           _both("stage-schema-and-revocation"), ('AR-12',)),
    Mutant('r2-stage-6',
           'rule R2 (signatures) runs at stage 6, not stage 5',
           'ztip/v2/rules.py',
           '"R1": 1, "R2": 5, "R3": 5',
           '"R1": 1, "R2": 6, "R3": 5',
           _both("stage-signature-and-repository"), ('AR-12',)),
    Mutant('r6-stage-6',
           'rule R6 (the judged tree) runs at stage 6, not stage 7',
           'ztip/v2/rules.py',
           '"R6": 7, "R7": 6',
           '"R6": 6, "R7": 6',
           _both("stage-repository-and-tree"), ('AR-12',)),
    Mutant('r19-stage-6',
           'rule R19 (the completion time) runs at stage 6, not stage 7',
           'ztip/v2/rules.py',
           '"R19": 7, "R20": 7',
           '"R19": 6, "R20": 7',
           _both("stage-repository-and-time"), ('AR-12',)),
    Mutant('framing-stage-2',
           'a framing fault of the file (an empty line) is a stage 2 fault, not stage 1',
           'ztip/v2/rules.py',
           '        stages.add((1, C.ENVELOPE_INVALID))',
           '        stages.add((2, C.ENVELOPE_INVALID))',
           _both("stage-empty-line-and-payload-object"), ('AR-12',)),
    Mutant('oversize-stage-2',
           'a line over its byte cap is a stage 2 fault, not stage 1',
           'ztip/v2/rules.py',
           '        stages.add((1, C.RECEIPT_TOO_LARGE))',
           '        stages.add((2, C.RECEIPT_TOO_LARGE))',
           _both("stage-long-line-and-payload-object"), ('AR-12',)),
    Mutant('media-type-prefix',
           "a bundle's mediaType is read as the v0.3 type when it only begins with it",
           'ztip/v2/receipt.py',
           '    if bundle is not None and obj.get("mediaType") != SIGSTORE_BUNDLE_MEDIA_TYPE:',
           '    if bundle is not None and not str(obj.get("mediaType")).startswith(SIGSTORE_BUNDLE_MEDIA_TYPE):',
           _both("media-type-suffix"), ('RF-12',)),
    Mutant('ascii-fold-misses-z',
           'the ASCII letter-case fold leaves out Z',
           'ztip/v2/jsonio.py',
           '_ASCII_LOWER = {code: code + 32 for code in range(ord("A"), ord("Z") + 1)}',
           '_ASCII_LOWER = {code: code + 32 for code in range(ord("A"), ord("Z"))}',
           _both("member-case-folded-z"), ('RF-4',)),
    Mutant('bundle-base64-unchecked',
           "the base64 values of a bundle's verification material are read leniently before the library reads them",
           'ztip/v2/receipt.py',
           '        if data is None:\n            return f"{where} is not non-empty, padded, canonical standard base64 (RF-2)"\n',
           '        if data is None:\n            data = base64.b64decode(value) if isinstance(value, str) else b""\n',
           _both("bundle-base64-hash-space") + _both("bundle-base64-hash-pad-bits"), ('RF-2',)),
    Mutant('material-members-free',
           "any member name is read in a bundle's verification material and its log entry's body",
           'ztip/v2/receipt.py',
           '        if not member(name, allowed):\n            return (f"{where} has the member',
           '        if False:\n            return (f"{where} has the member',
           _both("bundle-member-unknown"), ('RF-13',)),
    Mutant('bundle-numbers-free',
           'a whole number of a log entry is read in any form',
           'ztip/v2/receipt.py',
           '        if isinstance(value, str) and _WHOLE_NUMBER.fullmatch(value) and value.isascii():\n            return None\n        return f"{where} is not a whole number',
           '        if True:\n            return None\n        return f"{where} is not a whole number',
           _both("bundle-number-leading-zero"), ('RF-13',)),
    Mutant('kind-version-unchecked',
           "the exact values of a bundle's verification material (its log entry's kindVersion) are not checked",
           'ztip/v2/receipt.py',
           '        return None if value == detail else f"{where} is not exactly {detail} (RF-13, RF-14)"',
           '        return None if value == detail or where.startswith("verificationMaterial") else f"{where} is not exactly {detail} (RF-13, RF-14)"',
           _both("bundle-kind-version-other-version") + _both("bundle-kind-version-kind-upper-case"), ('RF-13',)),
    Mutant('payload-type-stage-2',
           'a payloadType other than the one read is a stage 2 fault, not stage 3',
           'ztip/v2/receipt.py',
           '        return refused(3, f"has payloadType {why or _show(payload_type)}',
           '        return refused(2, f"has payloadType {why or _show(payload_type)}',
           _both("stage-payload-type-and-array"), ('AR-12', 'RF-12')),
    Mutant('media-type-stage-2',
           "a bundle's mediaType other than v0.3 is a stage 2 fault, not stage 3",
           'ztip/v2/receipt.py',
           '        return refused(3, f"is a Sigstore bundle of media type',
           '        return refused(2, f"is a Sigstore bundle of media type',
           _both("stage-media-type-and-array"), ('AR-12', 'RF-12')),
    Mutant('payload-bytes-stage-2',
           "a payload's bytes outside UTF-8 are a stage 2 fault, not stage 1",
           'ztip/v2/receipt.py',
           '        return None, 1, C.ENVELOPE_INVALID, f"{problem}: a payload is UTF-8 JSON (RF-9)"',
           '        return None, 2, C.ENVELOPE_INVALID, f"{problem}: a payload is UTF-8 JSON (RF-9)"',
           _both("stage-payload-bom-and-array"), ('AR-12', 'RF-9')),
    Mutant('payload-name-stage-2',
           "a payload's member name outside printable ASCII is a stage 2 fault, not stage 1",
           'ztip/v2/receipt.py',
           '        return None, 1, C.ENVELOPE_INVALID, (f"has the member name',
           '        return None, 2, C.ENVELOPE_INVALID, (f"has the member name',
           _both("stage-payload-name-and-array"), ('AR-12', 'RF-9')),
    Mutant('line-bytes-stage-2',
           "a line's bytes outside UTF-8 are a stage 2 fault, not stage 1",
           'ztip/v2/receipt.py',
           '        return refused(1, f"{problem}: a line is UTF-8 JSON (RF-9)")',
           '        return refused(2, f"{problem}: a line is UTF-8 JSON (RF-9)")',
           _both("stage-line-bytes-and-array"), ('AR-12', 'RF-9')),
    Mutant('line-json-stage-2',
           'a line that is not strict JSON is a stage 2 fault, not stage 1',
           'ztip/v2/receipt.py',
           '        return refused(1, f"is not one strict JSON object: {exc}")',
           '        return refused(2, f"is not one strict JSON object: {exc}")',
           _both("stage-line-json-and-array"), ('AR-12', 'RF-3')),
    Mutant('statement-members-stage-3',
           "a statement's member outside its own is a stage 3 fault, not stage 2",
           'ztip/v2/receipt.py',
           '        return None, 2, C.ENVELOPE_INVALID, (\n            f"holds a statement with the member',
           '        return None, 3, C.ENVELOPE_INVALID, (\n            f"holds a statement with the member',
           _both("stage-statement-member-and-array"), ('AR-12', 'RF-10')),
    Mutant('predicate-type-string-stage-3',
           'a statement without a predicateType string is a stage 3 fault, not stage 2',
           'ztip/v2/receipt.py',
           '        return None, 2, C.STATEMENT_INVALID, ("is not one strict JSON statement: it has no "',
           '        return None, 3, C.STATEMENT_INVALID, ("is not one strict JSON statement: it has no "',
           _both("stage-no-predicate-type-and-payload-type"), ('AR-12', 'RF-12')),
    Mutant('signed-entry-timestamp-free',
           "a log entry's signedEntryTimestamp is not checked as base64",
           'ztip/v2/receipt.py',
           '        if data is None:\n            return f"{where} is not non-empty',
           '        if data is None and not where.endswith("signedEntryTimestamp"):\n            return f"{where} is not non-empty',
           _both("bundle-base64-promise-space"), ('RF-2',)),
    Mutant('signed-timestamp-free',
           "a signed timestamp's signedTimestamp is not checked as base64",
           'ztip/v2/receipt.py',
           '        if data is None:\n            return f"{where} is not non-empty',
           '        if data is None and not where.endswith("signedTimestamp"):\n            return f"{where} is not non-empty',
           _both("bundle-route-form-github-named-plane-witnessed-signed-timestamp-url-safe"), ('RF-2',)),
    Mutant('first-item-only',
           'only the first item of a list of the bundle profile is checked',
           'ztip/v2/receipt.py',
           '    for index, item in enumerate(value):',
           '    for index, item in enumerate(value[:1]):',
           _both("bundle-base64-second-hash"), ('RF-2',)),
    Mutant('second-log-entry-read',
           'a bundle may hold more than one log entry',
           'ztip/v2/receipt.py',
           '    if kind == "one" and len(value) != 1:',
           '    if kind == "one" and len(value) < 1:',
           _both("bundle-profile-second-log-entry"), ('RF-13',)),
    Mutant('second-signature-read',
           "a bundle's envelope may hold more than one signature entry",
           'ztip/v2/receipt.py',
           '    if isinstance(signatures, list) and len(signatures) != 1:',
           '    if isinstance(signatures, list) and len(signatures) < 1:',
           _both("bundle-profile-second-signature"), ('RF-13',)),
    Mutant('timestamp-beside-log-entry',
           "a signed timestamp beside a log entry in a bundle's verification material is ignored",
           'ztip/v2/receipt.py',
           '    problem = _profile_problem(material, form, "verificationMaterial", PROFILE)',
           '    if form == "log form":\n        material = {k: v for k, v in material.items() if k != "timestampVerificationData"}\n    problem = _profile_problem(material, form, "verificationMaterial", PROFILE)',
           _both("bundle-profile-timestamp-beside-log-entry"), ('RF-13',)),
    Mutant('body-json-lenient',
           "the log entry's body is read with a lenient JSON reader and not held to its canonical form",
           'ztip/v2/receipt.py',
           '        body = jsonio.loads(data)\n',
           '        body = json.loads(data)\n        data = canonical_body(body) if isinstance(body, dict) else data\n',
           _both("bundle-body-duplicate-kind"), ('RF-14',)),
    Mutant('hex-any-case',
           "a hash value of the log entry's body is read in upper case too",
           'ztip/v2/receipt.py',
           '_HEX_64 = re.compile(r"[0-9a-f]{%d}" % SHA256_HEX_LENGTH)',
           '_HEX_64 = re.compile(r"[0-9a-fA-F]{%d}" % SHA256_HEX_LENGTH)',
           _both("bundle-body-payload-hash-upper-case"), ('RF-14',)),
    Mutant('pem-crlf-read',
           "the body's certificate in PEM is read with CR LF line ends",
           'ztip/v2/receipt.py',
           '    if not isinstance(data, bytes) or not data.startswith(_PEM_BEGIN) \\',
           '    data = data.replace(b"\\r\\n", b"\\n") if isinstance(data, bytes) else data\n    if not isinstance(data, bytes) or not data.startswith(_PEM_BEGIN) \\',
           _both("bundle-body-verifier-crlf"), ('RF-14',)),
    Mutant('body-canonical-free',
           "the log entry's body is not held to its canonical form",
           'ztip/v2/receipt.py',
           '    if canonical_body(body) != data:',
           '    if False:',
           _both("bundle-body-not-canonical") + _both("bundle-body-escaped-slash"), ('RF-14',)),
    Mutant('checkpoint-extra-lines-free',
           "a checkpoint's extension lines and its second signature line are skipped, not refused",
           'ztip/v2/receipt.py',
           '    lines = note[:-1].split("\\n")\n',
           '    lines = note[:-1].split("\\n")\n    lines = lines[:3] + lines[lines.index("", 3):lines.index("", 3) + 2] if "" in lines[3:] else lines\n',
           _both("bundle-checkpoint-extension-line") + _both("bundle-checkpoint-second-signature"), ('RF-15',)),
    Mutant('checkpoint-any-dash',
           "a checkpoint's signature line may open with an ASCII dash",
           'ztip/v2/receipt.py',
           '    if not signature.startswith(NOTE_DASH):',
           '    if not signature.startswith(NOTE_DASH) and not signature.startswith("- "):',
           _both("bundle-checkpoint-ascii-dash"), ('RF-15',)),
    Mutant('identity-free',
           "the certificate's identity is not held to the one URI form",
           'ztip/v2/leaf.py',
           '    if not IDENTITY_URI.fullmatch(identity):\n',
           '    if False:\n',
           _both("certificate-identity-space") + _both("certificate-identity-before-scheme") + _both("certificate-identity-nul-github"), ('VF-8',)),
    Mutant('trust-root-free',
           'a Sigstore trusted root outside its profile is handed to the library',
           'ztip/v2/command.py',
           '        problem = trusted_root_problem(roots[ROUTE_PUBLIC_GOOD])\n',
           '        problem = None\n',
           _both("trust-root-snake-case") + _both("trust-root-log-twice"), ('VF-5',)),
    Mutant('retired-root-entries-used',
           "a trusted root's authorities and keys are used outside their validity windows",
           'ztip/v2/certificates.py',
           '    return all(start <= (when, 0) and (end is None or (when, 0) <= end) for when in times)',
           '    return True',
           _both("trust-root-retired-authority") + _both("trust-root-retired-log-key"), ('VF-6',)),
    Mutant('key-file-extra-read',
           'a key file with a second block or other text after its block is read',
           'ztip/v2/signatures.py',
           '    found = _PEM_BLOCK.fullmatch(text)',
           '    found = _PEM_BLOCK.match(text)',
           _both("key-file-two-blocks") + _both("key-file-text-after"), ('VF-7',)),
    Mutant('route-not-allowed-unchecked',
           "a signing route the contract does not list is not refused",
           'ztip/v2/rules.py',
           '        if route not in (listed if listed is not None else DEFAULT_SIGNING_ROUTES):',
           '        if False:',
           _refuse("route-not-allowed") + _both("route-unlisted-public-good"), ('R30',)),
    Mutant('default-routes-plane-witnessed-only',
           'a contract that lists no signing routes allows the plane-witnessed route alone',
           'ztip/v2/statements.py',
           'DEFAULT_SIGNING_ROUTES = frozenset(SIGNING_ROUTES)',
           'DEFAULT_SIGNING_ROUTES = frozenset({ROUTE_WITNESSED})',
           _both("route-default-public-good") + _both("route-no-level2-public-good"), ('R30',)),
    Mutant('plane-id-trimmed',
           'a plane id with white space around it is trimmed and used',
           'ztip/v2/command.py',
           '    if not _PLANE_ID.fullmatch(args.plane_id):\n',
           '    args.plane_id = args.plane_id.strip()\n    if not _PLANE_ID.fullmatch(args.plane_id):\n',
           _both("plane-id-trailing-space"), ('CF-2', 'CF-3')),
    Mutant('negative-zero-integer-only',
           'a zero written with a minus sign is refused only as an integer',
           'ztip/v2/jsonio.py',
           '    value = float(text)\n    _negative_zero(text, value)\n',
           '    value = float(text)\n',
           _both("negative-zero-float"), ('RF-5',)),
    Mutant('check-copy-free',
           'cleanCopy true is read beside checkCopy per-run',
           'ztip/v2/schemas/completion-v1.schema.json',
           '"const": "per-check"',
           '"enum": ["per-check", "per-run"]',
           _both("check-copy-per-run-clean"), ('R0',)),
    Mutant('gate-codes-unknown',
           "the gate's newer failure reasons are not in the completion's enum",
           'ztip/v2/schemas/completion-v1.schema.json',
           '"LEFTOVERS_REMAIN",',
           '',
           _both("completion-failed-leftovers-remain"), ('R0',)),
    Mutant('plane-id-unchecked',
           'a plane id in another form than the documents give is used as given',
           'ztip/v2/command.py',
           '    if not _PLANE_ID.fullmatch(args.plane_id):\n',
           '    if False:\n',
           _both("plane-id-upper-case"), ('CF-2', 'CF-3')),
    Mutant('negative-zero-read',
           'a zero written with a minus sign is read as zero',
           'ztip/v2/jsonio.py',
           '    if value == 0 and text.startswith("-"):\n',
           '    if False:\n',
           _both("negative-zero"), ('RF-5',)),
    Mutant('window-end-exclusive',
           'a trusted root entry whose window ends exactly at the integration time is not used',
           'ztip/v2/certificates.py',
           '(end is None or (when, 0) <= end)',
           '(end is None or (when, 0) < end)',
           _both("trust-root-window-log-key-end-integrated") + _both("trust-root-window-authority-end-integrated") + _both("trust-root-window-ct-log-end-integrated"), ('VF-6',)),
    Mutant('window-not-before-only',
           "a trusted root entry's window is held to the certificate's notBefore only",
           'ztip/v2/certificates.py',
           '                                 not_before, integrated)]',
           '                                 not_before)]',
           _both("trust-root-window-log-key-end-between") + _both("trust-root-window-ct-log-end-between"), ('VF-6',)),
    Mutant('window-integrated-only',
           "a trusted root entry's window is held to the integration time only",
           'ztip/v2/certificates.py',
           '                                 not_before, integrated)]',
           '                                 integrated)]',
           _both("trust-root-window-authority-start-between") + _both("trust-root-window-ct-log-start-between"), ('VF-6',)),
    Mutant('window-start-unchecked',
           "a trusted root entry's window start is not checked",
           'ztip/v2/certificates.py',
           'all(start <= (when, 0) and (end is None',
           'all((end is None',
           _both("trust-root-window-authority-start-integrated-plus-1") + _both("trust-root-window-log-key-start-integrated-plus-1"), ('VF-6',)),
    Mutant('root-end-before-start-allowed',
           'a trusted root window whose end is before its start is read',
           'ztip/v2/certificates.py',
           '    if kind == "validFor" and "end" in value \\\n',
           '    if False and kind == "validFor" and "end" in value \\\n',
           _both("trust-root-end-before-start"), ('VF-5',)),
    Mutant('root-strings-any',
           "a trusted root's strings are not held to printable ASCII",
           'ztip/v2/certificates.py',
           'all(" " <= c <= "~" for c in value)',
           'True',
           _both("trust-root-uri-control") + _both("trust-root-common-name-non-ascii"), ('VF-5',)),
    Mutant('root-fraction-12',
           'a trusted root time may carry a fraction longer than nanoseconds',
           'ztip/v2/certificates.py',
           '(?:\\.([0-9]{1,%d}))?Z" % TIME_FRACTION_MAX_DIGITS)',
           '(?:\\.([0-9]{1,12}))?Z")',
           _both("trust-root-fraction-10-digits"), ('VF-5',)),
    Mutant('identity-path-any',
           "a certificate identity's path may hold any printable character",
           'ztip/v2/leaf.py',
           '/[A-Za-z0-9\\-._~/@:+=]+")',
           '/[!-~]+")',
           _both("certificate-identity-query") + _both("certificate-identity-percent"), ('VF-8',)),
    Mutant('identity-host-any',
           "a certificate identity's host may hold any printable character but a slash",
           'ztip/v2/leaf.py',
           'r"https://[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)*/',
           'r"https://[!-.0-~]+/',
           _both("certificate-identity-host-underscore") + _both("certificate-identity-host-port"), ('VF-8',)),
    Mutant('key-name-plus-allowed',
           "a checkpoint signature line's key name may hold a plus sign",
           'ztip/v2/receipt.py',
           ' and c != "+" for c in name)',
           ' for c in name)',
           _both("bundle-checkpoint-signed-key-name-plus"), ('RF-15',)),
    Mutant('origin-any-character',
           'a checkpoint origin may hold any character',
           'ztip/v2/receipt.py',
           '_NOTE_ORIGIN = re.compile(r"[ -~]* - [0-9]+")',
           '_NOTE_ORIGIN = re.compile(r"[^\\n]* - [0-9]+")',
           _both("bundle-checkpoint-signed-origin-non-ascii") + _both("bundle-checkpoint-signed-origin-tab"), ('RF-15',)),
    Mutant('tree-size-any-digits',
           'a checkpoint tree size may be any digits',
           'ztip/v2/receipt.py',
           '    if not _WHOLE_NUMBER.fullmatch(size) or not size.isascii():',
           '    if not size.isdigit():',
           _both("bundle-checkpoint-signed-size-leading-zero") + _both("bundle-checkpoint-signed-size-full-width"), ('RF-15',)),
    Mutant('root-hash-any-length',
           'a checkpoint root hash may be base64 of any length',
           'ztip/v2/receipt.py',
           '    if found is None or len(found) != 32:',
           '    if found is None:',
           _both("bundle-checkpoint-signed-root-hash-31") + _both("bundle-checkpoint-signed-root-hash-33"), ('RF-15',)),
    Mutant('empty-line-unchecked',
           'the empty line of a checkpoint is not checked',
           'ztip/v2/receipt.py',
           '    if empty != "":',
           '    if False:',
           _both("bundle-checkpoint-signed-empty-line-text"), ('RF-15',)),
    Mutant('note-signature-short',
           'a checkpoint signature line holding a key hint and no signature is read',
           'ztip/v2/receipt.py',
           '    if found is None or len(found) <= 4:',
           '    if found is None:',
           _both("bundle-checkpoint-signed-signature-hint-only"), ('RF-15',)),
    Mutant('pem-line-length-free',
           'a PEM certificate in a log entry body may have lines of any length',
           'ztip/v2/receipt.py',
           '    if any(len(line) != 64 for line in lines[:-1]) \\\n            or not all(',
           '    if not all(',
           _both("bundle-body-verifier-48-character-lines"), ('RF-14',)),
    Mutant('route-codes-one',
           'a route the contract does not list gives one code when the route check also fails',
           'ztip/v2/rules.py',
           '            codes.append(C.ROUTE_NOT_ALLOWED)',
           '            codes = codes or [C.ROUTE_NOT_ALLOWED]',
           _both("route-named-github-plane-witnessed-only"), ('R30',)),
    Mutant('route-added-tightens',
           'adding a signing route counts as tightening',
           'ztip/v2/model.py',
           '        if older.allowed_routes - current.allowed_routes:',
           '        if older.allowed_routes ^ current.allowed_routes:',
           _both("route-added-not-tightened"), ('R11',)),
    Mutant('route-removed-free',
           'removing a signing route is not counted as tightening',
           'ztip/v2/model.py',
           '        if older.allowed_routes - current.allowed_routes:',
           '        if False:',
           _both("route-removed-tightened"), ('R11',)),
    Mutant('root-not-pinned-used',
           'a trusted root that is not the pinned one is used',
           'ztip/v2/certificates.py',
           '        problem = pin_problem(trusted_root, test_instance=test_instance)',
           '        problem = None',
           _both("trust-root-not-pinned-beside-authority") + _both("trust-root-not-pinned-beside-log-key"), ('VF-9',)),
    Mutant('pin-stage-5',
           'a trusted root that is not pinned is refused at stage 5, not stage 2',
           'ztip/v2/certificates.py',
           '        problem = pin_problem(trusted_root, test_instance=test_instance)\n'
           '        if problem is not None:\n'
           '            return BundleCheck("refused", problem, stage=2)',
           '        problem = pin_problem(trusted_root, test_instance=test_instance)\n'
           '        if problem is not None:\n'
           '            return BundleCheck("refused", problem)',
           _both("trust-root-not-pinned-other-instance"), ('VF-9',)),
    Mutant('test-instance-always',
           'the test-only pinned list is used without the test-instance switch',
           'ztip/v2/certificates.py',
           '    return [pinned["publicGood"]] + ([pinned["testOnly"]] if test_instance else [])',
           '    return [pinned["publicGood"]] + [pinned["testOnly"]]',
           _both("trust-root-test-instance-off"), ('VF-9',)),
    Mutant('window-widening-read',
           'a trusted root entry may start before its pinned window',
           'ztip/v2/certificates.py',
           '    if start is None or start < low:',
           '    if start is None:',
           _both("trust-root-widened-authority") + _both("trust-root-widened-log-key") + _both("trust-root-widened-ct-log"), ('VF-9',)),
    Mutant('root-years-any',
           'a trusted root time may name a time before the Unix epoch',
           'ztip/v2/certificates.py',
           '    if not ROOT_YEAR_FIRST <= int(found.group(1)) <= ROOT_YEAR_LAST:',
           '    if False:',
           _both("trust-root-year-0001") + _both("trust-root-year-1969"), ('VF-5',)),
    Mutant('leaf-any-key',
           'a leaf certificate may hold a key other than ECDSA P-256',
           'ztip/v2/leaf.py',
           '        raise DerError("the key is not an uncompressed P-256 point on the curve")',
           '        pass',
           _both("certificate-profile-ed25519") + _both("certificate-profile-p384") + _both("certificate-profile-rsa"), ('VF-10',)),
    Mutant('leaf-key-usage-free',
           "a leaf certificate's key usage is not checked",
           'ztip/v2/leaf.py',
           '    if found[KEY_USAGE][1] != KEY_USAGE_VALUE:',
           '    if False:',
           _both("certificate-profile-key-usage-more") + _both("certificate-profile-key-agreement"), ('VF-10',)),
    Mutant('leaf-any-purposes',
           'a leaf certificate may name purposes beside code signing',
           'ztip/v2/leaf.py',
           '    if found[EXTENDED_KEY_USAGE][1] != CODE_SIGNING_VALUE:',
           '    if CODE_SIGNING_VALUE[2:] not in found[EXTENDED_KEY_USAGE][1]:',
           _both("certificate-profile-any-purpose-beside"), ('VF-10',)),
    Mutant('github-log-form-read',
           'a bundle of the log form under the github route is left not checked',
           'ztip/v2/certificates.py',
           '    if route == ROUTE_GITHUB and log_form:',
           '    if False:',
           _both("bundle-route-form-public-good-named-github"), ('RF-13',)),
    Mutant('plane-witnessed-bundle-read',
           'a bundle under the plane-witnessed route is verified as public-good',
           'ztip/v2/certificates.py',
           '    if route != ROUTE_PUBLIC_GOOD:\n        return BundleCheck("refused", "the completion names no certificate',
           '    if route != ROUTE_PUBLIC_GOOD:\n        route = ROUTE_PUBLIC_GOOD\n    if False:\n        return BundleCheck("refused", "the completion names no certificate',
           _both("bundle-route-form-public-good-named-plane-witnessed"), ('RF-13',)),
    Mutant('no-level2-triggers-none',
           'a contract without a level2 block allows no trigger',
           'ztip/v2/rules.py',
           'else LEVEL2_TRIGGERS',
           'else frozenset()',
           _both("route-no-level2-public-good"), ('R28',)),
    Mutant('key-file-ascii-space-any',
           'a key file may carry any ASCII white space around its key',
           'ztip/v2/signatures.py',
           '    text = data.strip(b" \\t\\r\\n")',
           '    text = data.strip()',
           _both("key-file-vertical-tab-after") + _both("key-file-form-feed-before"), ('VF-7',)),
    Mutant('key-file-unicode-space',
           'a key file may carry Unicode white space around its key',
           'ztip/v2/signatures.py',
           '    text = data.strip(b" \\t\\r\\n")',
           '    text = data.decode("utf-8", "surrogateescape").strip().encode("utf-8", "surrogateescape")',
           _both("key-file-no-break-space-after") + _both("key-file-next-line-after"), ('VF-7',)),
    Mutant('key-file-cr-alone-read',
           'a key file whose lines end in CR alone is read',
           'ztip/v2/signatures.py',
           '    if re.search(rb"\\r(?!\\n)", data):',
           '    if False:',
           _both("key-file-raw-cr-line-end"), ('VF-7',)),
    Mutant('checkpoint-size-unchecked',
           "a checkpoint whose tree size differs from its proof's is read",
           'ztip/v2/receipt.py',
           '    if int(size) != int(proof["treeSize"]):',
           '    if False:',
           _both("bundle-checkpoint-signed-size-other"), ('RF-15',)),
)

#: One breakage for each other identifier marked "shown by vectors".
FURTHER = (
    # ECDSA P-256 keys beside Ed25519 (VF-17 to VF-20): each check of the one form.
    Mutant("p256-point-off-curve-read",
           "a P-256 key whose point is not on the curve is read as a key",
           "ztip/v2/keys.py",
           "    if (y * y - (x * x * x - 3 * x + P256_B)) % P256_P != 0:\n        return None\n",
           "",
           _both("p256-key-file-off-curve") + ("settled-p256-enrollment-off-curve-sha1",),
           ("VF-17", "VF-18")),
    Mutant("p256-coordinate-at-prime-read",
           "a P-256 coordinate at or above the field prime is read",
           "ztip/v2/keys.py",
           "    if x >= P256_P or y >= P256_P:\n        return None\n",
           "",
           _both("p256-key-file-coordinate-at-prime")
           + ("settled-p256-enrollment-coordinate-at-prime-sha1",), ("VF-17", "VF-18")),
    Mutant("p256-curve-identifier-unread",
           "a P-256 key's curve identifier is not compared: another curve's name is taken",
           "ztip/v2/keys.py",
           "            or bytes(raw[:len(prefix)]) != prefix or",
           "            or bytes(raw[:13]) != prefix[:13] or",
           ("settled-p256-key-file-raw-line-other-curve-sha1",
            "settled-p256-enrollment-other-curve-sha1"),
           ("VF-17",)),
    Mutant("p256-high-s-read",
           "a P-256 signature with a high S (the malleable twin) verifies",
           "ztip/v2/keys.py",
           "    if not (0 < r < P256_N and 0 < s < P256_N) or s > P256_N - s:",
           "    if not (0 < r < P256_N and 0 < s < P256_N):",
           _both("p256-signature-high-s"),
           ("VF-19",)),
    Mutant("p256-long-form-length-read",
           "a P-256 signature whose sequence length is in long form is read",
           "ztip/v2/keys.py",
           "    if sig[0] != 0x30 or sig[1] >= 0x80 or sig[1] != len(sig) - 2:",
           "    if sig[1:2] == b\"\\x81\":\n        sig = sig[:1] + sig[2:]\n"
           "    if sig[0] != 0x30 or sig[1] >= 0x80 or sig[1] != len(sig) - 2:",
           _both("p256-signature-long-form-length"), ("VF-19",)),
    Mutant("p256-trailing-bytes-ignored",
           "bytes after a P-256 signature's sequence are ignored",
           "ztip/v2/keys.py",
           "    if sig[0] != 0x30 or sig[1] >= 0x80 or sig[1] != len(sig) - 2:\n        return None\n"
           "    rest, values = sig[2:], []",
           "    if sig[0] != 0x30 or sig[1] >= 0x80 or sig[1] > len(sig) - 2:\n        return None\n"
           "    rest, values = sig[2:2 + sig[1]], []",
           _both("p256-signature-trailing-byte"), ("VF-19",)),
    Mutant("p256-byte-inside-sequence-ignored",
           "a byte after s inside a P-256 signature's sequence is ignored",
           "ztip/v2/keys.py",
           "    if rest:\n        return None\n    r, s = values",
           "    r, s = values",
           _both("p256-signature-byte-inside-sequence"), ("VF-19",)),
    Mutant("p256-padded-integer-read",
           "a P-256 signature integer with a zero byte it does not need is read",
           "ztip/v2/keys.py",
           "        if body[0] == 0 and (len(body) == 1 or not body[1] & 0x80):  # zero, or padded",
           "        if body[0] == 0 and len(body) == 1:  # zero, or padded",
           _both("p256-signature-padded-integer") + _both("p256-signature-padded-s"),
           ("VF-19",)),
    Mutant("p256-negative-integer-read",
           "a P-256 signature integer with its top bit set (a negative integer) is read as "
           "positive",
           "ztip/v2/keys.py",
           "        if body[0] & 0x80:      # negative\n            return None\n",
           "",
           _both("p256-signature-negative-r"), ("VF-19",)),
    Mutant("p256-integer-tag-unread",
           "a P-256 signature's integers are read whatever their tag",
           "ztip/v2/keys.py",
           "        if len(rest) < 2 or rest[0] != 0x02 or rest[1] >= 0x80 or rest[1] == 0 \\",
           "        if len(rest) < 2 or rest[1] >= 0x80 or rest[1] == 0 \\",
           _both("p256-signature-integer-tag-other"), ("VF-19",)),
    # Each per-integer check of VF-19 held for r and for s alike: the check made for one
    # integer only is killed by the vector of the other.
    Mutant("p256-r-sign-unread",
           "a P-256 signature integer's sign (top bit set: negative) is checked for s only, not for r",
           "ztip/v2/keys.py",
           '        if body[0] & 0x80:      # negative',
           '        if body[0] & 0x80 and values:      # negative',
           _both("p256-signature-negative-r"), ("VF-19",)),
    Mutant("p256-r-tag-unread",
           "a P-256 signature integer's tag (02) is checked for s only, not for r",
           "ztip/v2/keys.py",
           '        if len(rest) < 2 or rest[0] != 0x02 or rest[1] >= 0x80 or rest[1] == 0 \\',
           '        if len(rest) < 2 or (rest[0] != 0x02 and values) or rest[1] >= 0x80 or rest[1] == 0 \\',
           _both("p256-signature-integer-tag-other"), ("VF-19",)),
    Mutant("p256-r-padding-unread",
           "a P-256 signature integer's shortest form (no zero byte it does not need) is checked for s only, not for r",
           "ztip/v2/keys.py",
           '        if body[0] == 0 and (len(body) == 1 or not body[1] & 0x80):  # zero, or padded',
           '        if values and body[0] == 0 and (len(body) == 1 or not body[1] & 0x80):  # zero, or padded',
           _both("p256-signature-padded-integer"), ("VF-19",)),
    Mutant("p256-r-zero-length-read",
           "a P-256 signature integer of no bytes (02 00) is checked for s only, not for r",
           "ztip/v2/keys.py",
           '        if len(rest) < 2 or rest[0] != 0x02 or rest[1] >= 0x80 or rest[1] == 0 \\',
           '        if len(rest) < 2 or rest[0] != 0x02 or rest[1] >= 0x80 or (rest[1] == 0 and values) \\',
           _both("p256-signature-r-zero-length"), ("VF-19",)),
    Mutant("p256-s-sign-unread",
           "a P-256 signature integer's sign (top bit set: negative) is checked for r only, not for s",
           "ztip/v2/keys.py",
           '        if body[0] & 0x80:      # negative',
           '        if body[0] & 0x80 and not values:      # negative',
           _both("p256-signature-negative-s") + S_LINES("negative-s"), ("VF-19",)),
    Mutant("p256-s-tag-unread",
           "a P-256 signature integer's tag (02) is checked for r only, not for s",
           "ztip/v2/keys.py",
           '        if len(rest) < 2 or rest[0] != 0x02 or rest[1] >= 0x80 or rest[1] == 0 \\',
           '        if len(rest) < 2 or (rest[0] != 0x02 and not values) or rest[1] >= 0x80 or rest[1] == 0 \\',
           _both("p256-signature-s-integer-tag-other") + S_LINES("s-integer-tag-other"), ("VF-19",)),
    Mutant("p256-s-padding-unread",
           "a P-256 signature integer's shortest form (no zero byte it does not need) is checked for r only, not for s",
           "ztip/v2/keys.py",
           '        if body[0] == 0 and (len(body) == 1 or not body[1] & 0x80):  # zero, or padded',
           '        if not values and body[0] == 0 and (len(body) == 1 or not body[1] & 0x80):  # zero, or padded',
           _both("p256-signature-padded-s"), ("VF-19",)),
    Mutant("p256-s-zero-length-read",
           "a P-256 signature integer of no bytes (02 00) is checked for r only, not for s",
           "ztip/v2/keys.py",
           '        if len(rest) < 2 or rest[0] != 0x02 or rest[1] >= 0x80 or rest[1] == 0 \\',
           '        if len(rest) < 2 or rest[0] != 0x02 or rest[1] >= 0x80 or (rest[1] == 0 and not values) \\',
           _both("p256-signature-s-zero-length"), ("VF-19",)),
    Mutant("gate-key-algorithm-unread",
           "the enrollment's gate key is checked to be a key of either algorithm, not of the "
           "one its key.algorithm names (R2)",
           "ztip/v2/rules.py",
           "    return raw is not None and not signatures.is_key_of(_get(key, \"algorithm\"), raw)",
           "    return raw is not None and not (signatures.is_key_of(\"ed25519\", raw)\n"
           "                                    or signatures.is_key_of(\"ecdsa-p256\", raw))",
           _both("p256-enrollment-p256-key-as-ed25519")
           + _both("p256-enrollment-ed25519-key-as-p256"), ("R2", "VF-17", "VF-20")),
    Mutant("enrollment-key-id-algorithm-unread",
           "the enrollment's keyId is compared without its algorithm (R5)",
           "ztip/v2/rules.py",
           "    if _get(enrollment, \"predicate\", \"key\", \"keyId\") != f\"{algorithm}:SHA256:{digest}\":",
           "    if str(_get(enrollment, \"predicate\", \"key\", \"keyId\")).split(\":\", 1)[-1] \\\n"
           "            != f\"SHA256:{digest}\":",
           _both("p256-enrollment-key-id-other-algorithm")
           + _both("p256-enrollment-ed25519-key-id-other-algorithm"), ("R5", "VF-20")),
    Mutant("pinned-key-id-algorithm-unread",
           "a pinned key id is compared with the key file without its algorithm",
           "ztip/v2/command.py",
           "    if key_id(raw) != pinned:",
           "    if key_id(raw).split(\":\", 1)[1] != pinned.split(\":\", 1)[1]:",
           _both("p256-key-file-under-ed25519-id") + _both("p256-witness-key-file-under-ed25519-id")
           + _both("p256-ed25519-key-file-under-p256-id"), ("VF-20",)),
    Mutant("key-history-id-algorithm-unread",
           "a key-history entry's key is checked to be a key of either algorithm, and its id "
           "compared without its algorithm",
           "ztip/v2/keyhistory.py",
           "    if not is_key_of(key_id_algorithm(member[\"keyId\"]), raw):",
           "    if not (is_key_of(\"ed25519\", raw) or is_key_of(\"ecdsa-p256\", raw)):\n"
           "        return None, \"no key\"\n"
           "    if member[\"keyId\"].split(\":\", 1)[1] != key_id(raw).split(\":\", 1)[1]:\n"
           "        return None, \"not its id\"\n"
           "    return raw, \"\"\n"
           "    if False:",
           ("settled-p256-key-change-new-key-under-ed25519-id-sha1",
            "settled-p256-key-change-old-key-under-ed25519-id-sha1",
            "settled-p256-key-change-new-key-ed25519-under-p256-id-sha1"),
           ("R22.signature", "VF-20")),
    Mutant("p256-key-read-as-ed25519",
           "a signature under a P-256 key is checked as an Ed25519 signature",
           "ztip/v2/signatures.py",
           "    values = p256_signature(signature) if algorithm == P256 else None",
           "    values = None",
           ("pass-p256-level-1-sha1", "pass-p256-level-1-sha256",
            "settled-p256-gate-ed25519-plane-sha1", "settled-p256-plane-ed25519-gate-sha1"),
           ("VF-17", "VF-19")),
    # Each check of a P-256 key's form held alone: an alias encoding of a valid point is
    # refused as Ed25519's are (VF-17, VF-18).
    Mutant("p256-y-at-prime-read",
           "a P-256 key whose y is at or above the field prime is read (x still checked)",
           "ztip/v2/keys.py",
           "    if x >= P256_P or y >= P256_P:",
           "    if x >= P256_P:",
           _both("p256-key-file-y-at-prime") + _p256_key_proofs("y-at-prime"),
           ("VF-17", "VF-18")),
    Mutant("p256-x-at-prime-read",
           "a P-256 key whose x is at or above the field prime is read (y still checked)",
           "ztip/v2/keys.py",
           "    if x >= P256_P or y >= P256_P:",
           "    if y >= P256_P:",
           _both("p256-key-file-coordinate-at-prime")
           + ("settled-p256-enrollment-coordinate-at-prime-sha1",), ("VF-17", "VF-18")),
    # The PEM block reader compares the whole prefix again before the key is read, so the
    # prefix mutants below are killed by the one-line key files and the enrollment.
    _p256_prefix_unread("p256-bit-string-header-unread",
                        "the last four bytes of a P-256 key's prefix (the bit string's tag, "
                        "length and unused bits, and the point's form byte) are not compared",
                        23, 27, ("hybrid-06", "unused-bits"), ("VF-17",)),
    _p256_prefix_unread("p256-point-form-unread",
                        "a P-256 key's point-form byte is not compared: the hybrid forms 06 "
                        "and 07 are read", 26, 27, ("hybrid-06", "hybrid-07"), ("VF-17", "VF-18")),
    _p256_prefix_unread("p256-unused-bits-unread",
                        "a P-256 key's bit string may say it has unused bits", 25, 26,
                        ("unused-bits",), ("VF-17",)),
    _p256_prefix_unread("p256-bit-string-length-unread",
                        "a P-256 key's bit string length is not compared", 24, 25,
                        ("bit-string-length",), ("VF-17",)),
    _p256_prefix_unread("p256-bit-string-tag-unread",
                        "a P-256 key's bit string tag is not compared", 23, 24,
                        ("bit-string-tag",), ("VF-17",)),
    _p256_prefix_unread("p256-algorithm-identifier-unread",
                        "a P-256 key's algorithm identifier (id-ecPublicKey) is not compared",
                        6, 13, ("algorithm-identifier-other",), ("VF-17",)),
    # Each check of a P-256 signature's form held alone (VF-19).
    Mutant("p256-zero-length-integer-read",
           "a P-256 signature integer of no bytes (02 00) is not refused by the form check",
           "ztip/v2/keys.py",
           "        if len(rest) < 2 or rest[0] != 0x02 or rest[1] >= 0x80 or rest[1] == 0 \\",
           "        if len(rest) < 2 or rest[0] != 0x02 or rest[1] >= 0x80 \\",
           _both("p256-signature-r-zero-length") + _both("p256-signature-s-zero-length")
           + _both("p256-signature-r-zero-length-acceptance")
           + _both("p256-signature-r-zero-length-beside-valid"), ("VF-19",)),
    Mutant("p256-sequence-tag-unread",
           "a P-256 signature's outer tag is not compared: a SET is read as the SEQUENCE",
           "ztip/v2/keys.py",
           "    if sig[0] != 0x30 or sig[1] >= 0x80 or sig[1] != len(sig) - 2:\n        return None\n"
           "    rest, values = sig[2:], []",
           "    if sig[1] >= 0x80 or sig[1] != len(sig) - 2:\n        return None\n"
           "    rest, values = sig[2:], []",
           _both("p256-signature-sequence-tag-other"), ("VF-19",)),
    Mutant("p256-sequence-length-short-read",
           "a P-256 signature whose sequence length counts more bytes than follow is read",
           "ztip/v2/keys.py",
           "    if sig[0] != 0x30 or sig[1] >= 0x80 or sig[1] != len(sig) - 2:\n        return None\n"
           "    rest, values = sig[2:], []",
           "    if sig[0] != 0x30 or sig[1] >= 0x80 or sig[1] < len(sig) - 2:\n        return None\n"
           "    rest, values = sig[2:], []",
           _both("p256-signature-sequence-length-long"), ("VF-19",)),
    Mutant("p256-integer-length-past-end-read",
           "a P-256 signature integer whose length runs past the sequence is read",
           "ztip/v2/keys.py",
           "                or len(rest) < 2 + rest[1]:",
           "                or False:",
           _both("p256-signature-s-length-past-end"), ("VF-19",)),
    Mutant("p256-short-signature-read",
           "a P-256 signature of fewer than two bytes reaches the reading",
           "ztip/v2/keys.py",
           "or len(sig) > longest or len(sig) < 2:",
           "or len(sig) > longest or not sig:",
           _both("p256-signature-one-byte"), ("VF-19",)),
    Mutant("p256-low-s-boundary-high",
           "low S off by one: s = (n + 1) / 2 is counted as low, so the twin at that one value "
           "verifies",
           "ztip/v2/keys.py",
           "    if not (0 < r < P256_N and 0 < s < P256_N) or s > P256_N - s:",
           "    if not (0 < r < P256_N and 0 < s < P256_N) or s - 1 > P256_N - s:",
           _both("p256-signature-high-s-boundary"), ("VF-19",)),
    Mutant("p256-low-s-boundary-low",
           "low S off by one: s = (n - 1) / 2, the largest low S, is counted as high",
           "ztip/v2/keys.py",
           "    if not (0 < r < P256_N and 0 < s < P256_N) or s > P256_N - s:",
           "    if not (0 < r < P256_N and 0 < s < P256_N) or s >= P256_N - s - 1:",
           _both("p256-signature-low-s-boundary"), ("VF-19",)),
    # The witness line names the witness key that signs it (R31).
    Mutant("witness-line-key-id-unchecked",
           "the witness line's witness.keyId is not compared with the witness key's id",
           "ztip/v2/rules.py",
           "    if witness_key is not None and _get(w, \"witness\", \"keyId\") "
           "!= signatures.key_id(witness_key):",
           "    if False:",
           _both("p256-witness-key-id-stranger") + _both("p256-witness-key-id-plane-key")
           + _both("p256-witness-key-id-other-algorithm") + _both("witness-key-id-ed25519-stranger")
           + _both("witness-key-id-ed25519-under-p256-id"), ("R31",)),
    # The anchoring of what a retired key signed (AC-4 to AC-8, AR-25, AR-26).
    Mutant("anchoring-path-unchecked",
           "an acceptance signed by a retired key counts without its anchoring path",
           "ztip/v2/rules.py",
           "    if key == history.newest():\n        return \"\", \"\"\n    change = history.changes[-1]",
           "    if True:\n        return \"\", \"\"\n    change = history.changes[-1]",
           _both("retired-forged-genesis") + _both("anchored-none"), ("R32", "AR-26", "AC-7")),
    Mutant("anchoring-link-unchecked",
           "the links of the anchoring path are not compared",
           "ztip/v2/rules.py",
           "        if lower and not any(h.digest is not None and h.digest == by_seq[at][0].link",
           "        if False and not any(h.digest is not None and h.digest == by_seq[at][0].link",
           _both("anchor-link-broken") + _both("retired-forged-genesis-path"),
           ("AR-26", "AC-7")),
    Mutant("anchoring-gap-unseen",
           "an anchoring path with a seq no receipt fills counts as whole",
           "ztip/v2/rules.py",
           "    if len(by_seq) - 1 != change.seq - 1 - own.seq:",
           "    if False:",
           ("settled-anchored-gap-sha1",) + _both("retired-forged-linked"), ("AR-26", "AC-7")),
    Mutant("anchor-refusals-ignored",
           "an anchoring receipt that cannot count is left out",
           "ztip/v2/rules.py",
           "    faults: list[tuple[str, str]] = [(code, why) for _, code, why in anchors_refused]",
           "    faults: list[tuple[str, str]] = []",
           _both("anchor-over-cap") + _both("anchor-unsigned"), ("R32", "AR-25")),
    Mutant("anchor-other-repository-counted",
           "an anchoring receipt of another repository is taken on the path",
           "ztip/v2/rules.py",
           "        if at is None or at[2] != repository:\n            faults.append((C.CHAIN_LINK_MISMATCH",
           "        if at is None:\n            faults.append((C.CHAIN_LINK_MISMATCH",
           _both("anchor-another-repository"), ("R32", "AR-25")),
    Mutant("r23-anchors-not-weighed",
           "R23 does not weigh the anchoring receipts for a fork",
           "ztip/v2/rules.py",
           "    weighed = list(held) + extra",
           "    weighed = list(held) + [one for one in extra if one.statement is previous]",
           ("settled-anchor-fork-with-other-sha1",), ("R23", "AR-17")),
    Mutant("r23-previous-other-repository-weighed",
           "R23 weighs a previous receipt of another repository for a fork",
           "ztip/v2/rules.py",
           "    if before is not None and before[2] == own_link[2]:\n        extra.append(",
           "    if before is not None:\n        extra.append(",
           ("settled-chain-previous-another-repository-same-seq-sha1",), ("R23", "AR-17")),
    # Anchoring is transitive; the two-change line (AC-4 to AC-7, AR-17, AR-24, AR-26).
    Mutant("anchoring-to-retiring-change",
           "a retired key's acceptance is anchored to the change that retired that key, not "
           "across every later change",
           "ztip/v2/rules.py",
           "    change = history.changes[-1]",
           "    change = next(c for c in history.changes if c.old == key)",
           _both("two-changes-anchored-first-change-only") + _both("two-changes-thief-path"),
           ("R32", "AR-26", "AC-7")),
    Mutant("anchoring-first-change",
           "every retired key is anchored to the first change",
           "ztip/v2/rules.py",
           "    change = history.changes[-1]",
           "    change = history.changes[0]",
           _both("two-changes-middle-anchored")
           + _both("two-changes-anchored-first-change-only"), ("R32", "AR-26", "AC-7")),
    Mutant("anchoring-path-counts-change-seq",
           "the anchoring path counts the last change's own seq as part of it",
           "ztip/v2/rules.py",
           "        if own.seq < one.seq < change.seq:",
           "        if own.seq < one.seq <= change.seq:",
           ("settled-anchored-gap-change-seq-sha1", "settled-retired-forged-gap-change-seq-sha1"),
           ("AR-26", "AC-7")),
    Mutant("anchoring-oldest-key-only",
           "only the oldest key's acceptances need anchoring (a middle key of a two-change "
           "line does not)",
           "ztip/v2/rules.py",
           "    key = history.key_at(own.seq)\n    if key == history.newest():",
           "    key = history.key_at(own.seq)\n    if key != history.changes[0].old:",
           _both("two-changes-middle-not-anchored") + ("settled-two-changes-k1-thief-no-path-sha1",),
           ("R32", "AR-26", "AC-7")),
    Mutant("anchoring-first-marker-only",
           "the anchoring path is compared with the first change's fork marker alone",
           "ztip/v2/rules.py",
           "    for crossed in history.changes:",
           "    for crossed in history.changes[:1]:",
           _both("two-changes-second-marker-off") + _both("two-changes-thief-path-forged-above"),
           ("R32", "AR-26", "AC-7")),
    Mutant("history-fork-first-marker-only",
           "only the first change's fork marker is compared with the acceptances held",
           "ztip/v2/rules.py",
           "    for change in history.markers():",
           "    for change in history.markers()[:1]:",
           _both("two-changes-second-marker-off-held"), ("R32", "AR-24", "AC-6")),
    Mutant("revocations-retired-oldest-only",
           "a revocation list signed by a retired key is KEY_INVALID only for the oldest key",
           "ztip/v2/keyhistory.py",
           "        return () if self.fork else tuple(k for k in self.line_keys() if k != self.newest())",
           "        return () if self.fork else tuple(k for k in self.line_keys()[:1] if k != self.newest())",
           _both("two-changes-middle-key-list"), ("R3", "AC-4")),
    Mutant("key-history-comeback-oldest-only",
           "a key that comes back is refused only when it is the oldest key",
           "ztip/v2/keyhistory.py",
           "        if change.new in in_line:",
           "        if change.new == entries[0].old:",
           _both("two-changes-middle-key-comeback"), ("R22.signature", "AC-4")),
    Mutant("r23-anchors-not-deciding",
           "an anchoring receipt's acceptance for this tree is weighed for a fork but never "
           "decides",
           "ztip/v2/rules.py",
           "        entries.append((one.seq, when, verdict))",
           "        entries.append((one.seq, when, verdict)) if one.statement is previous else None",
           _both("anchor-failed-same-tree-top") + ("settled-anchor-failed-same-tree-alone-sha1",
                                                   "settled-anchor-failed-same-tree-outside-path-sha1"),
           ("R23", "AR-17")),
    Mutant("key-history-weighed-without-acceptance",
           "a key history is weighed for a receipt with no acceptance line",
           "ztip/v2/verdict.py",
           "    if inputs.key_history is not None and link is not None:",
           "    if inputs.key_history is not None:",
           _both("missing-acceptance-history") + _both("missing-acceptance-history-pinned-first"),
           ("R22.signature",)),
    Mutant("r3-list-read-without-time",
           "R3 reads and refuses the revocation list without the plane's timeVerified",
           "ztip/v2/rules.py",
           "    if not (isinstance(time_verified, datetime) and _aware(time_verified)):\n"
           "        return _not_checked(rule, \"the plane's timeVerified is unknown",
           "    if revocations is not None and isinstance(anchors, TrustAnchors) and all(\n"
           "            revocation_list.read_coded(revocations, plane_key=k, plane_id=plane_id)[0]\n"
           "            is None for k in plane_keys(anchors, \"revocations\")):\n"
           "        return _refuse(rule, [C.KEY_REVOKED], \"the list cannot be used\")\n"
           "    if not (isinstance(time_verified, datetime) and _aware(time_verified)):\n"
           "        return _not_checked(rule, \"the plane's timeVerified is unknown",
           _both("missing-acceptance-list-unread") + _both("missing-acceptance-history-old-list"),
           ("R3",)),
    Mutant("no-history-limit-above-genesis-only",
           "without a key history, key changes not followed is listed above the genesis seq "
           "only",
           "ztip/v2/verify.py",
           "    if key_history is None:",
           "    if key_history is None and link is not None and link[0] > 0:",
           _both("retired-forged-genesis-no-history"), ("AC-5",)),
    Mutant("revocations-any-line-key",
           "a revocation list signed by a retired key of the line is used",
           "ztip/v2/keyhistory.py",
           "        return self.line_keys() if self.fork else (self.newest(),)",
           "        return self.line_keys()",
           _both("retired-forged-genesis-old-list") + ("settled-anchored-old-list-stale-sha1",),
           ("R3", "AC-4")),
    Mutant("revocations-retired-signer-revoked",
           "a revocation list signed by a retired key is KEY_REVOKED, not KEY_INVALID",
           "ztip/v2/rules.py",
           "        return _refuse(rule, [C.KEY_INVALID], \"the revocation list is signed by a retired key \"",
           "        return _refuse(rule, [C.KEY_REVOKED], \"the revocation list is signed by a retired key \"",
           ("settled-key-change-revocations-old-key-sha1",), ("R3", "AC-4")),
    Mutant("key-history-comeback-allowed",
           "a key the line retired may come back into force",
           "ztip/v2/keyhistory.py",
           "        if change.new in in_line:",
           "        if False:",
           _both("key-history-comeback"), ("R22.signature", "AC-4")),
    Mutant("key-history-witness-old-key-allowed",
           "the witness key may be an entry's old key",
           "ztip/v2/keyhistory.py",
           "    if witness_key is not None and witness_key in (old, new):",
           "    if witness_key is not None and witness_key == new:",
           _both("key-history-witness-old-key"), ("R22.signature",)),
    Mutant("enrollment-newest-key-only",
           "an enrollment signed by a retired key of the line is never anchored",
           "ztip/v2/keyhistory.py",
           "    return PlaneLine(history.keys_at(seq), history.line_keys(), history.list_keys(),",
           "    return PlaneLine(history.keys_at(seq), history.list_keys(), history.list_keys(),",
           _both("anchored-enrollment-before-change"), ("R2", "AC-8")),
    Mutant("second-handover-pinned-key-only",
           "with a second handover only the pinned key is taken as the plane's",
           "ztip/v2/keyhistory.py",
           "            for change in self.entries:\n                keys += [change.old, change.new]",
           "            for change in ():\n                keys += [change.old, change.new]",
           ("settled-key-rotation-second-handover-pinned-thief-sha1",), ("AC-5",)),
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
           "        elif partial or needs <= {R.NEEDS_REVOCATION_LIST, R.NEEDS_PREVIOUS_RECEIPT,\n",
           "        elif needs <= {R.NEEDS_REVOCATION_LIST, R.NEEDS_PREVIOUS_RECEIPT,\n",
           ("settled-partial-asked-sha1", "settled-partial-asked-sha256"), ("AR-7",)),
    Mutant("revocation-only-incomplete",
           "a verdict missing only the revocation list is INCOMPLETE unless partial was asked for",
           "ztip/v2/verdict.py",
           "        elif partial or needs <= {R.NEEDS_REVOCATION_LIST, R.NEEDS_PREVIOUS_RECEIPT,\n",
           "        elif partial or needs <= {R.NEEDS_PREVIOUS_RECEIPT,\n",
           ("settled-no-revocations-sha1", "settled-no-revocations-sha256"), ("AR-8",)),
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
    Mutant('url-safe-base64-read',
           'a value in the URL-safe base64 alphabet is read as standard base64',
           'ztip/v2/receipt.py',
           '    if not isinstance(value, str) or not value or len(value) % 4 or not _B64.fullmatch(value):\n',
           '    value = value.replace("-", "+").replace("_", "/") if isinstance(value, str) else value\n    if not isinstance(value, str) or not value or len(value) % 4 or not _B64.fullmatch(value):\n',
           _both("base64-url-safe"), ('RF-2',)),
    Mutant('key-file-pem-lines-free',
           "a key file's PEM block may split its base64 into lines of any length",
           'ztip/v2/signatures.py',
           '    if any(len(line) != 64 for line in lines[:-1]) or len(lines[-1]) > 64:',
           '    if False:',
           _both("key-file-pem-split-lines"), ('VF-7',)),
    Mutant('identity-host-dots-free',
           "a certificate identity's host may hold empty labels",
           'ztip/v2/leaf.py',
           'r"https://[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)*/',
           'r"https://[A-Za-z0-9.-]+/',
           _both("certificate-identity-empty-label") + _both("certificate-identity-leading-dot") + _both("certificate-identity-trailing-dot"), ('VF-8',)),
    Mutant('identity-path-empty',
           "a certificate identity's path may be empty",
           'ztip/v2/leaf.py',
           '/[A-Za-z0-9\\-._~/@:+=]+")',
           '/[A-Za-z0-9\\-._~/@:+=]*")',
           _both("certificate-identity-empty-path"), ('VF-8',)),
    Mutant('pin-end-free',
           "a pinned window's end is not compared",
           'ztip/v2/certificates.py',
           '    if "end" not in pinned:\n        return True\n',
           '    if True:\n        return True\n',
           _both("trust-root-second-authority-end-later") + _both("trust-root-second-authority-no-end"), ('VF-9',)),
    Mutant('pin-no-end-inside',
           'an entry with no end counts inside a pinned window that has one',
           'ztip/v2/certificates.py',
           '    return end is not None and end <= root_time(pinned["end"])',
           '    return end is None or end <= root_time(pinned["end"])',
           _both("trust-root-second-authority-no-end"), ('VF-9',)),
    Mutant('pin-chain-subset',
           "an authority's chain is compared as a subset of the pinned one",
           'ztip/v2/certificates.py',
           '        return found == pinned["certificates"] and _inside(',
           '        return set(found) <= set(pinned["certificates"]) and _inside(',
           _both("trust-root-second-authority-issuing-only"), ('VF-9',)),
    Mutant('pin-first-certificate',
           "only an authority's first certificate is compared",
           'ztip/v2/certificates.py',
           '        return found == pinned["certificates"] and _inside(',
           '        return found[:1] == pinned["certificates"][:1] and _inside(',
           _both("trust-root-second-authority-issuing-only"), ('VF-9',)),
    Mutant('pin-timestamp-authorities-free',
           "a trusted root's timestamp authorities are not compared",
           'ztip/v2/certificates.py',
           '            for index, entry in enumerate(root.get(kind, [])):\n                if not any(_pinned_entry(',
           '            for index, entry in enumerate(root.get(kind, []) if kind != "timestampAuthorities" else []):\n                if not any(_pinned_entry(',
           _both("trust-root-timestamp-authority-not-pinned") + _both("trust-root-timestamp-authority-widened"), ('VF-9',)),
    Mutant('tree-id-empty',
           "a checkpoint origin's tree id may be empty",
           'ztip/v2/receipt.py',
           '_NOTE_ORIGIN = re.compile(r"[ -~]* - [0-9]+")',
           '_NOTE_ORIGIN = re.compile(r"[ -~]* - [0-9]*")',
           _both("bundle-checkpoint-signed-tree-id-empty"), ('RF-15',)),
    Mutant('default-routes-without-github',
           'a contract that lists no signing routes does not allow the github route',
           'ztip/v2/statements.py',
           'DEFAULT_SIGNING_ROUTES = frozenset(SIGNING_ROUTES)',
           'DEFAULT_SIGNING_ROUTES = frozenset({ROUTE_WITNESSED, ROUTE_PUBLIC_GOOD})',
           _both("route-default-github"), ('R30',)),
    Mutant('leaf-stage-5',
           'a leaf outside its profile is refused at stage 5, not stage 2',
           'ztip/v2/certificates.py',
           '        problem = leaf.bundle_problem(bundle, ct_log_ids=ct_log_ids(test_instance=test_instance))\n        if problem is not None:\n            return BundleCheck("refused", problem, stage=2)',
           '        problem = leaf.bundle_problem(bundle, ct_log_ids=ct_log_ids(test_instance=test_instance))\n        if problem is not None:\n            return BundleCheck("refused", problem)',
           _both("certificate-der-trailing-byte"), ('VF-10',)),
    Mutant('leaf-unknown-extension-read',
           'a leaf may carry an extension the profile does not name',
           'ztip/v2/leaf.py',
           '            raise DerError("an extension the leaf profile does not name")',
           '            continue',
           _both("certificate-der-tls-feature") + _both("certificate-profile-name-constraints") + _both("certificate-profile-unknown-not-critical"), ('VF-10',)),
    Mutant('leaf-critical-free',
           "a leaf extension's critical flag is not compared with the profile's",
           'ztip/v2/leaf.py',
           '        if critical != wanted[name]:',
           '        if False:',
           _both("certificate-profile-key-usage-not-critical") + _both("certificate-der-purposes-critical") + _both("certificate-profile-names-not-critical"), ('VF-10',)),
    Mutant('leaf-boolean-false-read',
           'a critical flag written out as false is read',
           'ztip/v2/leaf.py',
           '        elif len(parts) == 2:\n            critical = False',
           '        elif len(parts) == 2 or (len(parts) == 3 and parts[1].value == b"\\x00"):\n            critical = False',
           _both("certificate-der-critical-false-written"), ('VF-10',)),
    Mutant('leaf-trailing-read',
           'bytes after the leaf certificate are read',
           'ztip/v2/leaf.py',
           '    if len(found) != 1 or found[0].tag != tag:',
           '    if not found or found[0].tag != tag:',
           _both("certificate-der-trailing-null"), ('VF-10',)),
    Mutant('leaf-long-length-read',
           'a DER length not in its shortest form is read',
           'ztip/v2/leaf.py',
           '        if length < 0x80 or data[at + 2] == 0:',
           '        if False:',
           _both("certificate-der-length-long-form"), ('VF-10',)),
    Mutant('leaf-key-off-curve',
           "a leaf's key need not be a point on the curve",
           'ztip/v2/leaf.py',
           '            or key.whole[26] != 0x04 or not _on_curve(key.whole[26:]):',
           '            or key.whole[26] != 0x04:',
           _both("certificate-der-off-curve-key"), ('VF-10',)),
    Mutant('sct-first-of-many-read',
           'only the first signed certificate timestamp of the list is read',
           'ztip/v2/leaf.py',
           '    sct = listed[4:]\n    if size != len(sct):',
           '    sct = listed[4:4 + size]\n    if size > len(listed) - 4:',
           _both("certificate-sct-twice") + _both("certificate-sct-unknown-log-beside-second"), ('VF-11',)),
    Mutant('sct-any-log',
           'a signed certificate timestamp from a log that is not pinned is read',
           'ztip/v2/leaf.py',
           '    if sct[1:33] not in set(log_ids):',
           '    if False:',
           _both("certificate-sct-unknown-log") + _both("trust-root-other-instance-pinned-root"), ('VF-11',)),
    Mutant('window-sct-time-free',
           "the signed certificate timestamp's time is not held to the leaf's validity",
           'ztip/v2/leaf.py',
           '                     read_sct(leaf.scts, ct_log_ids) // 1000]',
           '                     read_sct(leaf.scts, ct_log_ids) * 0 + leaf.not_before]',
           _both("certificate-time-sct-day-before") + _both("certificate-time-sct-31-years-ahead") + _both("certificate-time-sct-after-not-after"), ('VF-13',)),
    Mutant('window-exclusive',
           "a time at the leaf's notBefore or notAfter is outside its window",
           'ztip/v2/leaf.py',
           '            if not leaf.not_before <= when <= leaf.not_after:',
           '            if not leaf.not_before < when < leaf.not_after:',
           _both("certificate-time-sct-at-not-before-read") + _both("certificate-time-entry-at-not-before-read"), ('VF-13',)),
    Mutant('window-not-compared',
           "no time the bundle carries is compared with the leaf's validity",
           'ztip/v2/leaf.py',
           '            if not leaf.not_before <= when <= leaf.not_after:',
           '            if False:',
           _both("certificate-time-entry-before-not-before") + _both("certificate-time-gen-time-after-not-after"), ('VF-13',)),
    Mutant('timestamp-imprint-free',
           "the signed timestamp's imprint is not compared with the envelope's signature",
           'ztip/v2/leaf.py',
           '    if imprint[1].value != digest(signature).digest():',
           '    if False:',
           _both("certificate-timestamp-imprint-other") + _both("certificate-timestamp-imprint-short"), ('VF-12',)),
    Mutant('timestamp-version-free',
           "the time-stamp information's version is not read",
           'ztip/v2/leaf.py',
           '    if len(info) < 5 or info[0].whole != _TST_INFO_VERSION:',
           '    if len(info) < 5:',
           _both("certificate-timestamp-version-2"), ('VF-12',)),
    Mutant('timestamp-extensions-read',
           'time-stamp information with extensions is read',
           'ztip/v2/leaf.py',
           '    order = {0x30: 0, 0x01: 1, 0x02: 2, 0xA0: 3}',
           '    order = {0x30: 0, 0x01: 1, 0x02: 2, 0xA0: 3, 0xA1: 4}',
           _both("certificate-timestamp-extensions"), ('VF-12',)),
    Mutant('contract-open',
           'the contract-terms schema allows members it does not list',
           'ztip/v2/schemas/contract-terms-v1.schema.json',
           '  "type": "object",\n  "additionalProperties": false,\n  "required": ["repository", "checks"],',
           '  "type": "object",\n  "additionalProperties": true,\n  "required": ["repository", "checks"],',
           _refuse("contract-invalid") + _both("contract-closed-top-member-unknown"), ('R0',)),
    Mutant('contract-invalid-as-statement',
           'a contract text outside its schema is refused STATEMENT_INVALID',
           'ztip/v2/rules.py',
           '            stages.add((4, C.CONTRACT_INVALID))',
           '            stages.add((4, C.STATEMENT_INVALID))',
           _refuse("contract-invalid") + _both("contract-closed-route-member-singular") + _both("contract-text-byte-order-mark"), ('R0',)),
    Mutant('timestamp-fraction-zero-read',
           "a genTime fraction ending in 0 is read",
           'ztip/v2/leaf.py',
           'rb"(?:\\.[0-9]{0,%d}[1-9])?Z" % (GEN_TIME_FRACTION_MAX_DIGITS - 1))',
           'rb"(?:\\.[0-9]{1,%d})?Z" % GEN_TIME_FRACTION_MAX_DIGITS)',
           _both("certificate-timestamp-fraction-trailing-zero-inside"), ('VF-12',)),
    Mutant('timestamp-nonce-form-free',
           "a nonce not in its shortest form is read",
           'ztip/v2/leaf.py',
           '        if element.tag == 0x02:\n            value = element.value',
           '        if False:\n            value = element.value',
           _both("certificate-timestamp-nonce-not-minimal"), ('VF-12',)),
    Mutant('timestamp-elements-repeat',
           "an optional element of the time-stamp information may appear twice",
           'ztip/v2/leaf.py',
           '        if rank is None or rank <= last:',
           '        if rank is None or rank < last:',
           _both("certificate-timestamp-two-nonces"), ('VF-12',)),
    Mutant('timestamp-serial-free',
           "the time-stamp information's serial number is not read",
           'ztip/v2/leaf.py',
           '    integer(info[3], most=LEAF_SERIAL_MAX_BYTES)',
           '    pass',
           _both("certificate-timestamp-serial-negative"), ('VF-12',)),
    Mutant('timestamp-policy-free',
           "the time-stamp information's policy identifier is not read",
           'ztip/v2/leaf.py',
           '    _oid_well_formed(info[1])',
           '    pass',
           _both("certificate-timestamp-policy-not-minimal"), ('VF-12',)),
    Mutant('timestamp-null-any',
           "any NULL after a digest algorithm is read",
           'ztip/v2/leaf.py',
           'parts[1].whole == b"\\x05\\x00"',
           'parts[1].tag == 0x05',
           _both("certificate-timestamp-null-not-empty"), ('VF-12',)),
    Mutant('timestamp-year-before-1970',
           "a genTime before 1970 is read",
           'ztip/v2/leaf.py',
           '    if year < 1970:',
           '    if year < 1900:',
           _both("certificate-timestamp-gen-time-1969"), ('VF-12',)),
    Mutant('sct-algorithm-free',
           "the signed certificate timestamp's algorithm bytes are not read",
           'ztip/v2/leaf.py',
           '    if sct[43:45] != b"\\x04\\x03":',
           '    if False:',
           _both("certificate-sct-algorithm-other"), ('VF-11',)),
    Mutant('sct-list-length-free',
           "the timestamp list's own length is not compared",
           'ztip/v2/leaf.py',
           '    if len(listed) < 4 or int.from_bytes(listed[:2], "big") != len(listed) - 2:',
           '    if len(listed) < 4:',
           _both("certificate-sct-list-length-long"), ('VF-11',)),
    Mutant('sct-signature-form-free',
           "the signed certificate timestamp's signature value is not read",
           'ztip/v2/leaf.py',
           '    ecdsa_value(sct[47:])\n',
           '',
           _both("certificate-sct-signature-padded"), ('VF-11',)),
    Mutant('leaf-key-id-empty-read',
           "an empty subject key identifier is read",
           'ztip/v2/leaf.py',
           '        if not 1 <= len(value) <= LEAF_KEY_ID_MAX_BYTES:',
           '        if not 0 <= len(value) <= LEAF_KEY_ID_MAX_BYTES:',
           _both("certificate-der-subject-key-identifier-empty"), ('VF-10',)),
    Mutant('leaf-validity-equal-refused',
           "a leaf whose notBefore equals its notAfter is refused",
           'ztip/v2/leaf.py',
           '    if not_before > not_after:',
           '    if not_before >= not_after:',
           _both("certificate-der-validity-equal-read"), ('VF-10',)),
    Mutant('leaf-utc-century-60',
           "a two-digit year from 50 to 59 is read in the 2000s",
           'ztip/v2/leaf.py',
           'year + (1900 if year >= 50 else 2000)',
           'year + (1900 if year >= 60 else 2000)',
           _both("certificate-der-validity-century"), ('VF-10',)),
    Mutant('leaf-key-coordinates-free',
           "a leaf key's coordinates are not held below the field's prime",
           'ztip/v2/leaf.py',
           '    return x < _P and y < _P and (',
           '    return (',
           _both("certificate-der-key-x-plus-p"), ('VF-10',)),
    Mutant('leaf-issuer-oid-free',
           "an issuer attribute's identifier is not read",
           'ztip/v2/leaf.py',
           '        _oid_well_formed(parts[0])',
           '        pass',
           _both("certificate-der-issuer-attribute-oid-not-minimal"), ('VF-10',)),
    Mutant('leaf-issuer-empty-read',
           "an empty issuer value is read",
           'ztip/v2/leaf.py',
           '_NAME_TEXT = re.compile(rb"[\\x20-\\x7e]{1,%d}"',
           '_NAME_TEXT = re.compile(rb"[\\x20-\\x7e]{0,%d}"',
           _both("certificate-der-issuer-value-empty"), ('VF-10',)),
    Mutant('leaf-aki-tag-free',
           "the authority key identifier's one element is not held to the key identifier",
           'ztip/v2/leaf.py',
           '    if len(inner) != 1 or inner[0].tag != 0x80 \\',
           '    if len(inner) != 1 \\',
           _both("certificate-der-authority-key-identifier-tag-2"), ('VF-10',)),
    Mutant('der-length-leading-zero-read',
           "a long DER length with a leading zero byte is read",
           'ztip/v2/leaf.py',
           '        if length < 0x80 or data[at + 2] == 0:',
           '        if length < 0x80:',
           _both("certificate-der-length-leading-zero"), ('VF-10',)),
    Mutant('ecdsa-integer-size-free',
           "an ECDSA integer of any size is read",
           'ztip/v2/leaf.py',
           '        integer(part, most=ECDSA_INTEGER_MAX_BYTES, positive=True)',
           '        integer(part, most=1024, positive=True)',
           _both("certificate-der-signature-integer-long"), ('VF-10',)),
    Mutant('ecdsa-zero-read',
           "an ECDSA integer of zero is read",
           'ztip/v2/leaf.py',
           '        integer(part, most=ECDSA_INTEGER_MAX_BYTES, positive=True)',
           '        integer(part, most=ECDSA_INTEGER_MAX_BYTES, positive=False)',
           _both("certificate-der-signature-integer-zero"), ('VF-10',)),
    Mutant('extension-value-tag-free',
           "an extension's value is read whatever its tag",
           'ztip/v2/leaf.py',
           '        if name.tag != 0x06 or value.tag != 0x04:',
           '        if name.tag != 0x06:',
           _both("certificate-der-extension-value-bare"), ('VF-10',)),
    Mutant('fulcio-text-free',
           "a Fulcio extension's text is not held to printable ASCII",
           'ztip/v2/leaf.py',
           '    if not _TEXT.fullmatch(value):',
           '    if False:',
           _both("certificate-fulcio-12-control") + _both("certificate-fulcio-4-control")
           + _both("certificate-fulcio-6-empty") + _both("certificate-fulcio-9-empty"),
           ('VF-10', 'VF-14')),
    Mutant('fulcio-raw-claims-read',
           "a claim extension written as raw bytes is read as its text, as a library reads it",
           'ztip/v2/leaf.py',
           '    if number not in FULCIO_OLDER:\n        value = one(value, 0x0C).value',
           '    if number not in FULCIO_OLDER and value[:1] == b"\\x0c":\n        value = one(value, 0x0C).value',
           _both("certificate-fulcio-8-raw-bytes") + _both("certificate-fulcio-19-not-utf8string"), ('VF-10', 'VF-14')),
    Mutant('fulcio-older-issuer-free',
           "the older issuer extension .1.1 is not compared with .1.8",
           'ztip/v2/leaf.py',
           '    if OLDER_ISSUER in fulcio and fulcio.get(ISSUER) != fulcio[OLDER_ISSUER]:',
           '    if False:',
           _both("certificate-fulcio-1-other-issuer") + _both("certificate-fulcio-1-alone"), ('VF-10', 'VF-14')),
    Mutant('issuer-by-library',
           "the Sigstore library is handed the issuer policy, so it decides the issuer first",
           'ztip/v2/certificates.py',
           'verifier.verify_dsse(parsed, _NO_IDENTITY_POLICY)',
           'verifier.verify_dsse(parsed, __import__("sigstore.verify.policy", fromlist=["x"])'
           '.OIDCIssuerV2("https://token.actions.githubusercontent.com"))',
           _both("certificate-fulcio-8-other-issuer"), ('VF-3', 'VF-14')),
    Mutant('contract-lenient-json',
           "a contract text is read by a lenient JSON reader",
           'ztip/v2/model.py',
           '            doc = jsonio.loads(data)',
           '            doc = __import__("json").loads(data)',
           _both("contract-closed-nonce-lifetime-twice") + _both("contract-text-duplicate-escaped"), ('R0',)),
    Mutant('contract-check-ids-free',
           "a contract may list one check id twice",
           'ztip/v2/model.py',
           'for i in sorted({i for i in ids if ids.count(i) > 1}))',
           'for i in sorted({i for i in ids if ids.count(i) > 2}))',
           _both("contract-closed-check-twice"), ('R0',)),
    Mutant('key-pem-canonical-free',
           "a PEM block's base64 with its unused bits set is read",
           'ztip/v2/signatures.py',
           '    if base64.b64encode(der) != joined:',
           '    if False:',
           _both("key-file-pem-pad-bits"), ('VF-7',)),
    Mutant('key-raw-canonical-free',
           "a raw key line's base64 with its unused bits set is read",
           'ztip/v2/signatures.py',
           '        if base64.b64encode(raw) != text:',
           '        if False:',
           _both("key-file-raw-pad-bits"), ('VF-7',)),
    # Every claim value the verdict reads is compared exactly, and each allow-list's edges
    # are held by a vector of their own (VF-8, VF-10, VF-12, VF-14).
    Mutant('claim-issuer-folded',
           "the token issuer claim is compared in any letter case",
           'ztip/v2/rules.py',
           '    if certificate.issuer != GITHUB_TOKEN_ISSUER:',
           '    if str(certificate.issuer).lower() != GITHUB_TOKEN_ISSUER:',
           _both("certificate-fulcio-8-upper-case-scheme")
           + _both("certificate-fulcio-8-upper-case-host"), ('R26', 'VF-14')),
    Mutant('repository-address-folded',
           "the certificate's repository address is compared in any letter case",
           'ztip/v2/rules.py',
           '            if certificate.repository_uri != repository.uri:',
           '            if str(certificate.repository_uri).lower() != str(repository.uri).lower():',
           _both("certificate-fulcio-12-upper-case-owner"), ('R7', 'VF-14')),
    Mutant('signer-digest-folded',
           "the build signer digest is compared in any letter case",
           'ztip/v2/model.py',
           'uri == allowed and digest in digests for allowed, digests in self.signers)',
           'uri == allowed and digest.lower() in digests for allowed, digests in self.signers)',
           _both("certificate-fulcio-10-upper-case"), ('R26', 'VF-14')),
    Mutant('trigger-folded',
           "the trigger is compared in any letter case",
           'ztip/v2/rules.py',
           '    if not _member(certificate.trigger, allowed):',
           '    if not _member(str(certificate.trigger).lower(), allowed):',
           _both("certificate-fulcio-20-upper-case"), ('R28', 'VF-14')),
    Mutant('run-prefix-folded',
           "the run address's repository prefix is compared in any letter case",
           'ztip/v2/rules.py',
           '            or not uri.startswith(repository_uri + "/"):',
           '            or not uri.lower().startswith(repository_uri.lower() + "/"):',
           _both("certificate-fulcio-21-upper-case-owner"), ('R29', 'VF-14')),
    Mutant('fulcio-text-del-read',
           "a Fulcio text may hold DEL (0x7F)",
           'ztip/v2/leaf.py',
           r'_TEXT = re.compile(rb"[\x20-\x7e]+")',
           r'_TEXT = re.compile(rb"[\x20-\x7f]+")',
           _both("certificate-fulcio-2-del") + _both("certificate-fulcio-16-del")
           + _both("certificate-fulcio-8-del"), ('VF-10', 'VF-14')),
    Mutant('fulcio-text-space-refused',
           "a Fulcio text may not hold a space (0x20)",
           'ztip/v2/leaf.py',
           r'_TEXT = re.compile(rb"[\x20-\x7e]+")',
           r'_TEXT = re.compile(rb"[\x21-\x7e]+")',
           _both("certificate-fulcio-16-space-read") + _both("certificate-fulcio-2-space-read"),
           ('VF-10', 'VF-14')),
    Mutant('fulcio-text-tilde-refused',
           "a Fulcio text may not hold a tilde (0x7E)",
           'ztip/v2/leaf.py',
           r'_TEXT = re.compile(rb"[\x20-\x7e]+")',
           r'_TEXT = re.compile(rb"[\x20-\x7d]+")',
           _both("certificate-fulcio-16-tilde-read"), ('VF-10', 'VF-14')),
    Mutant('gen-time-fraction-ten-read',
           "a genTime fraction of 10 digits is read",
           'ztip/v2/leaf.py',
           '% (GEN_TIME_FRACTION_MAX_DIGITS - 1))',
           '% GEN_TIME_FRACTION_MAX_DIGITS)',
           _both("certificate-timestamp-fraction-ten-digits"), ('VF-12', 'VF-14')),
    Mutant('timestamp-sha384-refused',
           "a SHA-384 time-stamp digest is refused",
           'ztip/v2/leaf.py',
           '           oid(ID["SHA384_ALGORITHM"]): hashlib.sha384,\n',
           '',
           _both("certificate-timestamp-sha384-read"), ('VF-12', 'VF-14')),
    Mutant('identity-plus-refused',
           "the identity's path may not hold +",
           'ztip/v2/leaf.py',
           '/[A-Za-z0-9\\-._~/@:+=]+")',
           '/[A-Za-z0-9\\-._~/@:=]+")',
           _both("certificate-identity-plus-read"), ('VF-8',)),
    Mutant('identity-tilde-refused',
           "the identity's path may not hold ~",
           'ztip/v2/leaf.py',
           '/[A-Za-z0-9\\-._~/@:+=]+")',
           '/[A-Za-z0-9\\-._/@:+=]+")',
           _both("certificate-identity-tilde-read"), ('VF-8',)),
    Mutant('identity-colon-refused',
           "the identity's path may not hold :",
           'ztip/v2/leaf.py',
           '/[A-Za-z0-9\\-._~/@:+=]+")',
           '/[A-Za-z0-9\\-._~/@+=]+")',
           _both("certificate-identity-colon-read"), ('VF-8',)),
    Mutant('identity-equals-refused',
           "the identity's path may not hold =",
           'ztip/v2/leaf.py',
           '/[A-Za-z0-9\\-._~/@:+=]+")',
           '/[A-Za-z0-9\\-._~/@:+]+")',
           _both("certificate-identity-equals-read"), ('VF-8',)),
    # The command line is part of the protocol (VF-15): each input judged, never ignored.
    Mutant('other-receipt-another-tree-left-out',
           "another receipt for another tree or repository is left out of the history",
           'ztip/v2/rules.py',
           '            return _refuse(rule, [C.CONFLICTING_RECEIPTS],\n'
           '                           "an acceptance for another tree or repository was given")',
           '            continue',
           _both("cli-other-receipt-another-tree-level-1")
           + _both("cli-other-receipt-another-repository-level-1"), ('R23', 'VF-15')),
    Mutant('contract-level-2-ids-free',
           "a level-2 contract text in hand need not carry the repository id and owner id",
           'ztip/v2/rules.py',
           '        elif level == LEVEL_2 and (terms.repository_id is None',
           '        elif False and (terms.repository_id is None',
           _both("cli-contract-level-1-beside-plane-witnessed")
           + _both("cli-contract-level-1-beside-public-good"), ('R7', 'VF-15')),
    Mutant('witness-key-missing-refused',
           "a witness key not given refuses the witnessed lines' signatures",
           'ztip/v2/rules.py',
           '        if role == "witness" and keys.get("witness") is None:',
           '        if False:',
           _both("cli-witness-key-missing"), ('R2', 'VF-15')),
    Mutant('now-years-free',
           "the verifier's clock may name any year",
           'ztip/v2/command.py',
           '        if not NOW_YEARS[0] <= now.year <= NOW_YEARS[1]:',
           '        if False:',
           _both("cli-now-before-1970"), ('VF-15',)),
    Mutant('now-plus-skew',
           "the revocation list's date is compared with the clock plus the skew, a sum that "
           "is no time near the year 9999",
           'ztip/v2/rules.py',
           '    if listed.issued_on - now > _SKEW:',
           '    if listed.issued_on > now + _SKEW:',
           _both("cli-now-last-second-level-1"), ('R3', 'VF-15')),
    Mutant('repository-form-free',
           "the repository's name on the command line may take any form",
           'ztip/v2/command.py',
           '    if not identifiers.is_valid("repository", args.repository):',
           '    if False:',
           _both("cli-repository-space-after"), ('VF-15',)),
    Mutant('other-receipt-line-cap-free',
           "another receipt over a receipt's line cap is read",
           'ztip/v2/verdict.py',
           '    whole = over_caps(bytes(data))',
           '    whole = over_caps(bytes(data)[:1])',
           _both("cli-other-receipt-line-cap-level-1"), ('R23', 'VF-15')),
    Mutant('empty-value-free',
           "an empty value of a flag is read as the flag not given",
           'ztip/v2/command.py',
           '        if not value:\n            raise BadInput(f"{name} needs a value; an empty one is not a value")',
           '        if False:\n            pass',
           _both("cli-sigstore-root-empty") + _both("cli-revocations-empty"), ('VF-15',)),
    Mutant("plane-key-id-unchecked",
           "the plane key file is loaded without comparing its id to --plane-key-id",
           "ztip/v2/command.py",
           '    plane_key = _key(args.plane_key, args.plane_key_id, "plane acceptance key")',
           '    plane_key = load_public_key(_read(args.plane_key, MAX_KEY_FILE_BYTES, "key"))',
           _both("cli-plane-key-other-id") + _both("cli-plane-key-other-id-forged"),
           ("VF-15",)),
    Mutant("witness-key-id-unchecked",
           "the witness key file is loaded without comparing its id to --witness-key-id",
           "ztip/v2/command.py",
           '        witness_key = _key(args.witness_key, args.witness_key_id, "witness key")',
           '        witness_key = load_public_key(_read(args.witness_key, MAX_KEY_FILE_BYTES, '
           '"key"))',
           _both("cli-witness-key-other-id"), ("VF-15",)),
    Mutant("flag-repeat-last-wins",
           "a single-valued flag given twice keeps its last value",
           "ztip/v2/command.py",
           '        if getattr(namespace, self.dest) is not None:\n'
           '            raise BadInput(f"{option_string} was given more than once; give it once")',
           '        if False:\n            pass',
           _both("cli-tree-twice") + _both("cli-plane-id-twice") + _both("cli-now-twice"),
           ("VF-15", "CF-1")),
    Mutant("switch-twice-free",
           "a switch given twice is read as given once",
           "ztip/v2/command.py",
           '        if getattr(namespace, self.dest):\n'
           '            raise BadInput(f"{option_string} was given more than once; give it once")',
           '        if False:\n            pass',
           _both("cli-partial-twice") + _both("cli-debug-twice"), ("VF-15", "CF-1")),
    Mutant("end-of-options-ignored",
           "-- is read as an argument, not as the end of the options",
           "ztip/v2/command.py",
           '    if "--" in argv:\n        at = argv.index("--")',
           '    if False:\n        at = argv.index("--")',
           _both("cli-end-of-options-level-1") + _both("cli-receipt-dash-number-after-end"),
           ("VF-15",)),
    Mutant("dash-receipt-before-end-accepted",
           "before --, an argument of one - and a name is read as the receipt",
           "ztip/v2/command.py",
           '        if token.startswith("-") and not member(token.partition("=")[0],',
           '        if token.startswith("--") and not member(token.partition("=")[0],',
           _both("cli-receipt-dash-number"), ("VF-15",)),
    Mutant("now-offset-read",
           "--now with a +00:00 offset is read as UTC",
           "ztip/v2/command.py",
           '        now = parse_time(args.now)',
           '        now = parse_time(args.now.replace("+00:00", "Z"))',
           _both("cli-now-offset"), ("VF-15",)),
    Mutant("max-age-range-free",
           "--revocation-max-age is not held to its largest value",
           "ztip/v2/command.py",
           '                or not MIN_REVOCATION_MAX_AGE_DAYS <= int(args.revocation_max_age) \\\n'
           '                <= MAX_REVOCATION_AGE_DAYS:',
           '                or False:',
           _both("cli-revocation-max-age-over"), ("VF-15",)),
    Mutant("hex-upper-case-read",
           "--tree and --commit are read in either letter case",
           "ztip/v2/command.py",
           '% (SHA1_HEX_LENGTH, SHA256_HEX_LENGTH))',
           '% (SHA1_HEX_LENGTH, SHA256_HEX_LENGTH), re.I)',
           _both("cli-tree-upper-case") + _both("cli-commit-upper-case"), ("VF-15",)),
    Mutant("repository-id-length-free",
           "--repository-id is read at any length",
           "ztip/v2/command.py",
           '_DIGITS = re.compile(r"[0-9]{1,%d}" % NUMERIC_ID_MAX_DIGITS)',
           '_DIGITS = re.compile(r"[0-9]+")',
           _both("cli-repository-id-21-digits"), ("VF-15",)),
    Mutant("bad-input-exits-2",
           "bad input exits 2, the status a runtime gives on a fatal error",
           "ztip/v2/command.py",
           '            _out(json.dumps(_fixed("BAD_INPUT", EXIT_BAD_INPUT, text), '
           'indent=2) + "\\n")\n        return EXIT_BAD_INPUT',
           '            _out(json.dumps(_fixed("BAD_INPUT", EXIT_BAD_INPUT, text), '
           'indent=2) + "\\n")\n        return 2',
           _both("cli-tree-twice") + _both("cli-receipt-dash-number"), ("VF-16",)),
    Mutant("gate-id-folded",
           "the issuer's gate id is compared with the enrolled one ignoring letter case",
           "ztip/v2/rules.py",
           '            if gate is None or gate != _get(enrollment, "predicate", "gate", "id"):',
           '            if gate is None or gate.lower() != str(_get(enrollment, "predicate", '
           '"gate", "id")).lower():',
           _both("exact-enrollment-gate-id-upper-case-level-1")
           + _both("exact-enrollment-gate-id-upper-case-early-warning"), ("R7",)),
    Mutant("contract-copy-folded",
           "a contract's repository name and address are compared ignoring letter case and "
           "a trailing slash",
           "ztip/v2/rules.py",
           '        if terms.repository_name != repository.name or terms.repository_uri != '
           'repository.uri:',
           '        if terms.repository_name.lower() != repository.name.lower() or '
           'terms.repository_uri.lower().rstrip("/") != repository.uri.lower().rstrip("/"):',
           _both("exact-contract-copy-name-upper-case-level-1")
           + _both("exact-contract-copy-address-upper-case-level-1")
           + _both("exact-contract-copy-address-trailing-slash-public-good"), ("R7",)),
    Mutant("witness-repository-id-number",
           "the repository id the certificate or witness gives is compared as a number",
           "ztip/v2/rules.py",
           '            if repository.id is None or certificate.repository_id != repository.id:',
           '            if repository.id is None or int(certificate.repository_id) != '
           'int(repository.id):',
           _both("exact-witness-repository-id-leading-zero"), ("R7",)),
    Mutant("witness-owner-id-number",
           "the owner id the certificate or witness gives is compared as a number",
           "ztip/v2/rules.py",
           '                        and certificate.repository_owner_id != '
           'version.terms.repository_owner_id:',
           '                        and int(certificate.repository_owner_id) != '
           'int(version.terms.repository_owner_id):',
           _both("exact-witness-owner-id-leading-zero"), ("R7",)),
    Mutant("completion-issuer-folded",
           "the completion's issuer id is compared with the certificate's identity ignoring "
           "letter case",
           "ztip/v2/rules.py",
           '                    _get(p, "issuer", "id") != certificate.signer:',
           '                    str(_get(p, "issuer", "id")).lower() != '
           'certificate.signer.lower():',
           _both("exact-completion-issuer-host-upper-case"), ("R7",)),
    Mutant("resource-uri-folded",
           "the acceptance's resourceUri is compared ignoring letter case",
           "ztip/v2/rules.py",
           '            _get(a, "resourceUri") != repository.uri:',
           '            str(_get(a, "resourceUri")).lower() != repository.uri.lower():',
           _both("exact-acceptance-resource-uri-host-upper-case-level-1"), ("R22",)),
    Mutant("nonce-folded",
           "the acceptance's nonce is compared with the completion's ignoring letter case",
           "ztip/v2/rules.py",
           '    if _get(a, NONCE_EXTENSION) != _get(p, "nonce"):',
           '    if str(_get(a, NONCE_EXTENSION)).lower() != str(_get(p, "nonce")).lower():',
           _both("exact-acceptance-nonce-upper-case")
           + _both("exact-completion-nonce-upper-case"), ("R22",)),
    Mutant("other-receipt-owner-folded",
           "another receipt's resourceUri is compared ignoring letter case",
           "ztip/v2/rules.py",
           '                or _get(acc, "predicate", "resourceUri") != resource \\\n',
           '                or str(_get(acc, "predicate", "resourceUri")).lower() != '
           'str(resource).lower() \\\n',
           _both("exact-other-receipt-owner-upper-case-level-1"), ("R23", "AR-15")),
    Mutant("other-receipt-cannot-count-ignored",
           "another receipt that cannot count is left out instead of reported",
           "ztip/v2/rules.py",
           '    if refused:\n        return _refuse(rule, [code for code, _ in refused],',
           '    if False:\n        return _refuse(rule, [code for code, _ in refused],',
           _both("other-receipt-unsigned") + _both("cli-other-receipt-line-cap-level-1")
           + _both("cli-other-receipt-cap-plus-one-level-1"), ("R23", "AR-13")),
    Mutant("other-receipt-first-fault-only",
           "of the other receipts that cannot count, only the first is reported",
           "ztip/v2/rules.py",
           '        return _refuse(rule, [code for code, _ in refused],',
           '        return _refuse(rule, [code for code, _ in refused[:1]],',
           _both("cli-other-receipt-two-cannot-count-level-1"), ("R23", "AR-13")),
    Mutant("other-receipt-cap-off-by-one",
           "another receipt one byte over a receipt's cap is read",
           "ztip/v2/verdict.py",
           '    whole = over_caps(bytes(data))\n    if whole:',
           '    whole = over_caps(bytes(data)[:-1])\n    if whole:',
           _both("cli-other-receipt-cap-plus-one-level-1"), ("R23", "AR-13")),
    Mutant("another-tree-left-out",
           "an acceptance for another tree or repository is left out of the history",
           "ztip/v2/rules.py",
           '            return _refuse(rule, [C.CONFLICTING_RECEIPTS],\n'
           '                           "an acceptance for another tree or repository was given")',
           '            continue',
           _both("cli-other-receipt-another-tree-level-1")
           + _both("cli-other-receipt-another-repository-level-1"), ("R23", "AR-15")),
    Mutant("future-acceptance-decides",
           "an acceptance dated after the verifier's clock is not refused",
           "ztip/v2/rules.py",
           '    if clock is not None:\n        future =',
           '    if False:\n        future =',
           _both("other-receipt-future"), ("R23", "AR-16")),
    Mutant("oldest-decides",
           "the lowest chain seq decides, not the highest",
           "ztip/v2/rules.py",
           '    newest = max(seqs)',
           '    newest = min(seqs)',
           ("refuse-tree-decided-failed-sha1", "refuse-tree-decided-failed-sha256"),
           ("R23", "AR-17")),
    Mutant("history-never-decided",
           "a history of more than one acceptance is always reported not checked",
           "ztip/v2/rules.py",
           '    if clock is None and len(seqs) > 1:',
           '    if len(seqs) > 1:',
           _both("cli-other-receipt-newest-passed-level-1"), ("R23", "AR-17")),
    Mutant("other-receipt-read-whole",
           "another receipt whose first line does not read cannot count",
           "ztip/v2/verdict.py",
           '    line = parsed.line("acceptance")',
           '    line = parsed.line("acceptance") if bytes(data)[:1] == b"{" else None',
           _both("cli-other-receipt-junk-line-passed-level-1")
           + _both("cli-other-receipt-junk-line-failed-level-1"), ("R23", "AR-19")),
    Mutant("history-fork-not-seen",
           "different acceptances at one chain seq are not a fork",
           "ztip/v2/rules.py",
           '    fork = seq_fork(weighed, history) or history_fork(weighed, history)',
           '    fork = history_fork(weighed, history)',
           ("settled-history-fork-same-seq-sha1",), ("R23", "AR-17")),
    Mutant("history-time-decides",
           "the latest timeVerified decides, not the highest chain seq",
           "ztip/v2/rules.py",
           '    seqs = {seq for seq, _, _ in entries}\n    newest = max(seqs)\n'
           '    decided = next(verdict for seq, _, verdict in entries if seq == newest)',
           '    seqs = {seq for seq, _, _ in entries}\n    newest = max(seqs)\n'
           '    decided = max(entries, key=lambda entry: entry[1])[2]',
           _both("history-older-time-higher-seq-failed"), ("R23", "AR-17")),
    Mutant("kept-output-match-refused",
           "a kept check output that matches its digest is refused",
           "ztip/v2/rules.py",
           '                or hashlib.sha256(bytes(data)).hexdigest() != want:',
           '                or hashlib.sha256(bytes(data)).hexdigest() == want:',
           _both("check-output-matches"), ("R25",)),
    # wave 17
    Mutant("help-exit-zero",
           "help and version exit 0, as if a verdict",
           "ztip/v2/command.py",
           '                 else f"{PROG} {_version()}\\n")\n            return EXIT_BAD_INPUT',
           '                 else f"{PROG} {_version()}\\n")\n            return 0',
           ("settled-cli-print-help-exit-6-sha1", "settled-cli-print-version-exit-6-sha1"),
           ("VF-15", "VF-16")),
    Mutant("help-before-reading",
           "help and version act before the rest of the command line is read",
           "ztip/v2/command.py",
           '        ends_empty(argv, after)\n        check_values(options)\n'
           '        check_flags(options)\n',
           '        if not any(member(t, PRINTING) for t in options):\n'
           '            ends_empty(argv, after)\n            check_values(options)\n'
           '            check_flags(options)\n',
           _both("cli-unreadable-beside-help-nothing-after-end"), ("VF-15",)),
    Mutant("end-empty-accepted",
           "-- with nothing after it is accepted",
           "ztip/v2/command.py",
           '    if "--" in argv and not after:',
           '    if False:',
           _both("cli-end-nothing-after"), ("VF-15",)),
    Mutant("second-end-dropped",
           "a second -- is dropped, not read as a receipt",
           "ztip/v2/command.py",
           '        return argv[:at], argv[at + 1:]',
           '        return argv[:at], [a for a in argv[at + 1:] if a != "--"]',
           _both("cli-end-twice"), ("VF-15",)),
    Mutant("json-read-past-end",
           "--json after -- is read as the flag, not as the receipt's name",
           "ztip/v2/command.py",
           '    if args.json:\n        _out(json.dumps(as_json(report)',
           '    if args.json or "--json" in argv:\n        _out(json.dumps(as_json(report)',
           ("settled-cli-end-json-receipt-sha1",), ("VF-15",)),
    Mutant("witness-issuer-folded",
           "the witness token's issuer is compared without case",
           "ztip/v2/rules.py",
           '    if _get(w, "token", "issuer") != GITHUB_TOKEN_ISSUER:',
           '    if str(_get(w, "token", "issuer")).lower() != GITHUB_TOKEN_ISSUER.lower():',
           _both("exact-witness-token-issuer-upper-case"), ("R31",)),
    Mutant("witness-issuer-trailing-slash",
           "the witness token's issuer is compared without a trailing slash",
           "ztip/v2/rules.py",
           '    if _get(w, "token", "issuer") != GITHUB_TOKEN_ISSUER:',
           '    if str(_get(w, "token", "issuer")).rstrip("/") != GITHUB_TOKEN_ISSUER:',
           _both("exact-witness-token-issuer-trailing-slash"), ("R31",)),
    Mutant("gate-self-report-ignored",
           "a completion that reports its gate was not live the whole window is not refused",
           "ztip/v2/rules.py",
           '        and not (isinstance(reasons, list) and C.ENFORCEMENT_NOT_CONTINUOUS in reasons)\n',
           '',
           _both("completion-failed-enforcement-not-continuous"), ("R21",)),
    Mutant("revocation-signature-cap-off",
           "a revocation list's envelope may carry any number of signatures",
           "ztip/v2/revocations.py",
           '    if isinstance(entries, list) and len(entries) > MAX_SIGNATURES:',
           '    if False:',
           _both("limit-max-signatures-revocations-over"), ("R3",)),
    Mutant("chain-previous-refusal-ignored",
           "a previous receipt that cannot count (unsigned, over its caps) is judged as absent",
           "ztip/v2/rules.py",
           "    elif previous_refused is not None:\n        return _refuse(rule, [previous_refused[0]]",
           "    elif False:\n        return _refuse(rule, [previous_refused[0]]",
           ("settled-chain-previous-unsigned-sha1", "settled-chain-previous-unsigned-sha256"),
           ("R32", "AR-21")),
    Mutant("chain-fork-not-a-conflict",
           "another statement at the same seq is a broken link, not a fork",
           "ztip/v2/rules.py",
           '            fork = seq_fork(held, history)\n',
           '            fork = ""\n',
           _both("chain-fork-previous"), ("R32", "AR-22")),
    Mutant("chain-another-repository-links",
           "a previous acceptance of another repository may hold the link",
           "ztip/v2/rules.py",
           "    elif before is None or before[2] != repository or before[0] >= seq:",
           "    elif before is None or before[0] >= seq:",
           ("settled-chain-previous-another-repository-sha1",
            "settled-chain-previous-another-repository-sha256"), ("R32", "AR-22")),
    Mutant("chain-gap-of-two-allowed",
           "a previous acceptance two below holds the link",
           "ztip/v2/rules.py",
           "    elif seq - before[0] > 1:",
           "    elif seq - before[0] > 2:",
           ("settled-chain-gap-sha1", "settled-chain-gap-sha256"), ("R32", "AR-23")),
    Mutant("chain-digest-not-compared",
           "the previous acceptance is not compared with the digest the link names",
           "ztip/v2/rules.py",
           "    elif previous_digest != previous_digest_named:",
           "    elif False:",
           ("settled-chain-link-stale-sha1", "settled-chain-link-stale-sha256"), ("R32", "AR-23")),
    Mutant("chain-genesis-one-above",
           "seq 1 is taken for the genesis and needs no previous receipt",
           "ztip/v2/rules.py",
           "        if seq != GENESIS_SEQ:\n            not_checked.append(",
           "        if seq > GENESIS_SEQ + 1:\n            not_checked.append(",
           ("settled-chain-link-not-checked-sha1", "settled-chain-link-not-checked-sha256"),
           ("R32", "AR-20")),
    Mutant("link-not-checked-not-partial",
           "a link not checked for want of the previous receipt does not give PARTIAL",
           "ztip/v2/verdict.py",
           "needs <= {R.NEEDS_REVOCATION_LIST, R.NEEDS_PREVIOUS_RECEIPT,\n",
           "needs <= {R.NEEDS_REVOCATION_LIST,\n",
           ("settled-chain-link-not-checked-sha1", "settled-chain-link-not-checked-sha256"),
           ("R32", "AR-20")),
    Mutant("acceptance-chain-repository-unchecked",
           "the acceptance's chain may name another repository id than the one given",
           "ztip/v2/rules.py",
           '        if link is None or link[2] != repository.id:',
           '        if link is None:',
           _both("cli-repository-id-other"), ("R22",)),
    Mutant("acceptance-binding-digest-again",
           "R22 compares the completion's binding digest again (R7's check, so a binding "
           "digest R7 settles refuses twice)",
           "ztip/v2/rules.py",
           '        if enrollment_digest is None or named.get(INPUT_ENROLLMENT) != enrollment_digest:',
           '        if enrollment_digest is None or named.get(INPUT_ENROLLMENT) != enrollment_digest'
           ' \\\n                or _get(p, "repository", "binding", "digest", "sha256") != enrollment_digest:',
           _both("binding-digest-other-acceptance-right-level-1"), ("R22",)),
    Mutant("key-history-unsigned-entry-counts",
           "a key-change entry signed by neither of its keys counts",
           "ztip/v2/keyhistory.py",
           '    if signed_by(envelope, {"old": old, "new": new}) != ["old", "new"]:',
           '    if False:',
           ("settled-key-history-unsigned-sha1",), ("R22.signature", "AC-3")),
    Mutant("key-history-another-plane-counts",
           "a key-change entry of another plane counts",
           "ztip/v2/keyhistory.py",
           '        if p["plane"]["id"] != plane_id:',
           '        if False:',
           ("settled-key-history-another-plane-sha1",), ("R22.signature",)),
    Mutant("key-history-another-repository-counts",
           "a key-change entry for another repository counts",
           "ztip/v2/keyhistory.py",
           '        if p["repositoryId"] != repository_id:',
           '        if False:',
           ("settled-key-history-another-repository-sha1",), ("R22.signature",)),
    Mutant("key-history-previous-key-unchecked",
           "a key-change entry may name a key id that is not its key's",
           "ztip/v2/keyhistory.py",
           '    if member["keyId"] != key_id(raw):',
           '    if False:',
           ("settled-key-history-previous-key-id-sha1",), ("R22.signature",)),
    Mutant("key-history-equal-seq",
           "two key changes at one seq count",
           "ztip/v2/keyhistory.py",
           "        if i and change.seq <= entries[i - 1].seq:",
           "        if i and change.seq < entries[i - 1].seq:",
           ("settled-key-history-seq-not-above-last-key-signs-sha1",), ("R22.signature",)),
    Mutant("key-history-witness-key-allowed",
           "the witness key may become the acceptance key",
           "ztip/v2/keyhistory.py",
           "    if witness_key is not None and witness_key in (old, new):",
           "    if witness_key is not None and witness_key == old:",
           ("settled-key-history-witness-key-sha1",), ("R22.signature",)),
    Mutant("key-change-in-force-late",
           "a key change is in force only above its own seq",
           "ztip/v2/keyhistory.py",
           '            if change.seq <= seq:',
           '            if change.seq < seq:',
           _both("key-change-followed"), ("R22.signature", "AC-4")),
    # Key changes (AC-1 to AC-6, AR-24), forks across inputs, and the chain's own checks.
    Mutant("key-change-old-signature-optional",
           "a key-change entry the new key alone signs counts",
           "ztip/v2/keyhistory.py",
           '    if signed_by(envelope, {"old": old, "new": new}) != ["old", "new"]:',
           '    if "new" not in signed_by(envelope, {"old": old, "new": new}):',
           ("settled-key-history-new-key-only-sha1",), ("R22.signature", "AC-3")),
    Mutant("key-change-new-signature-optional",
           "a key-change entry the old key alone signs counts",
           "ztip/v2/keyhistory.py",
           '    if signed_by(envelope, {"old": old, "new": new}) != ["old", "new"]:',
           '    if "old" not in signed_by(envelope, {"old": old, "new": new}):',
           ("settled-key-history-old-key-only-sha1", "settled-key-rotation-leak-old-key-only-sha1"),
           ("R22.signature", "AC-3")),
    Mutant("key-change-marker-genesis-allowed",
           "a key change may name the genesis value as the old key's last acceptance",
           "ztip/v2/keyhistory.py",
           '    if last == GENESIS_DIGEST:',
           '    if False:',
           ("settled-key-history-marker-genesis-sha1",), ("R22.signature", "AC-3")),
    Mutant("key-history-pinned-is-oldest",
           "below the first change the pinned key is in force, even when it is a newer key",
           "ztip/v2/keyhistory.py",
           '        key = self.changes[0].old if self.changes else self.pinned',
           '        key = self.pinned',
           _both("key-rotation-pinned-newest-below-change"), ("AC-4", "AC-5")),
    Mutant("key-history-pinned-anywhere",
           "a history whose line of keys does not hold the pinned key is used",
           "ztip/v2/keyhistory.py",
           "    if entries and pinned not in in_line:",
           "    if False:",
           ("settled-key-rotation-leak-pinned-newest-sha1",
            "settled-key-rotation-leak-pinned-newest-sha256"), ("AC-5",)),
    Mutant("key-history-pinned-oldest-only",
           "the pinned key must be the history's oldest key: no walking backwards",
           "ztip/v2/keyhistory.py",
           "    if entries and pinned not in in_line:",
           "    if entries and pinned != entries[0].old:",
           ("settled-key-rotation-pinned-newest-sha1", "settled-key-rotation-pinned-newest-sha256"),
           ("AC-5",)),
    Mutant("key-history-line-unlinked",
           "an entry may hand over from another key than the new key of the entry before it",
           "ztip/v2/keyhistory.py",
           "        if i and change.old != entries[i - 1].new:",
           "        if False:",
           ("settled-key-history-line-broken-sha1",), ("R22.signature", "AC-5")),
    Mutant("key-history-second-handover-ignored",
           "a second handover the key history holds is not reported as a fork",
           "ztip/v2/rules.py",
           "    fork = getattr(history, \"fork\", \"\")\n    if fork:\n        return fork\n    held = list(held)",
           "    held = list(held)",
           ("settled-key-rotation-second-handover-sha1", "settled-key-rotation-second-handover-sha256"),
           ("AC-6",)),
    Mutant("key-history-second-handover-in-line",
           "two handovers from one key are read in file order as the line, not as a fork",
           "ztip/v2/keyhistory.py",
           "        if first is not change:",
           "        if False:",
           ("settled-key-rotation-second-handover-thief-then-real-sha1",
            "settled-key-rotation-second-handover-thief-then-real-sha256",
            "settled-key-rotation-second-handover-another-seq-sha1"), ("AC-5", "AC-6")),
    Mutant("key-history-same-bytes-a-fork",
           "the same entry given twice, in the same or in other bytes, is a second handover",
           "ztip/v2/keyhistory.py",
           "        if change.content in seen:\n            continue",
           "        if False:\n            continue",
           ("settled-key-rotation-same-entry-twice-sha1",
            "settled-fork-evidence-history-signatures-swapped-sha1"), ("AC-6",)),
    Mutant("key-change-marker-before-unchecked",
           "the fork marker is not compared with the acceptance at the seq before the change",
           "ztip/v2/rules.py",
           "        if top and not any(h.digest is not None and h.digest == crossed.last for h in top):",
           "        if False:",
           ("settled-key-rotation-old-key-signs-again-sha1",
            "settled-key-rotation-old-key-signs-again-sha256",
            "settled-retired-forged-before-change-sha1"), ("AC-6", "AC-7", "AR-26")),
    Mutant("key-change-marker-at-unchecked",
           "the fork marker is not compared with the link of the acceptance at the change's seq",
           "ztip/v2/rules.py",
           '            if one.seq == change.seq and one.link != change.last:',
           '            if False:',
           ("settled-key-rotation-marker-disagrees-link-sha1",), ("AC-6",)),
    Mutant("r23-history-fork-ignored",
           "R23 does not weigh the forks the key history shows",
           "ztip/v2/rules.py",
           '    fork = seq_fork(weighed, history) or history_fork(weighed, history)',
           '    fork = seq_fork(weighed, history)',
           ("settled-key-rotation-marker-disagrees-other-at-change-sha1",), ("R23", "AC-6", "AR-17")),
    Mutant("r32-history-fork-ignored",
           "R32 does not weigh the forks the key history shows",
           "ztip/v2/rules.py",
           "    fork = history_fork(held + [one for _, one in path], history)\n    if fork:\n"
           "        return _refuse(rule, [C.CONFLICTING_RECEIPTS], fork)\n    not_checked",
           "    not_checked",
           ("settled-key-rotation-second-handover-other-over-cap-sha1",), ("R32", "AR-24")),
    Mutant("history-fork-previous-not-weighed",
           "R23 does not weigh the previous receipt's acceptance for a fork",
           "ztip/v2/rules.py",
           '    if before is not None and before[2] == own_link[2]:',
           '    if False:',
           _both("history-fork-previous-and-other"), ("R23", "AR-17")),
    Mutant("fork-by-envelope-bytes",
           "acceptances are the same for forks only in the same envelope bytes",
           "ztip/v2/rules.py",
           "        return \"content:\" + self.content if self.content is not None else \\",
           "        return \"digest:\" + self.digest if self.digest is not None else \\",
           ("settled-history-same-statement-other-bytes-sha1",
            "settled-history-same-statement-other-bytes-sha256",
            "settled-fork-evidence-other-keyid-sha1"), ("R23", "AR-17", "AC-2")),
    Mutant("key-history-envelope-members-open",
           "a key-change entry's envelope may carry members a receipt line's may not",
           "ztip/v2/keyhistory.py",
           '    problem = _members_problem(envelope, ENVELOPE_MEMBERS, ENVELOPE_MEMBERS, "a DSSE envelope") \\',
           '    problem = None \\',
           ("settled-key-history-envelope-extra-member-sha1",
            "settled-key-history-envelope-extra-null-sha1"), ("R22.signature",)),
    Mutant("key-history-signature-members-open",
           "a key-change entry's signature entries may carry members a receipt line's may not",
           "ztip/v2/keyhistory.py",
           '        or _signature_members_problem(envelope.get("signatures"))',
           '        or None',
           ("settled-key-history-signature-extra-member-sha1",), ("R22.signature",)),
    Mutant("key-history-carriage-return-allowed",
           "a key history may end its lines in CR LF",
           "ztip/v2/keyhistory.py",
           '    if b"\\r" in data or not data.endswith(b"\\n"):',
           '    if not data.endswith(b"\\n"):',
           ("settled-key-history-carriage-return-sha1",), ("R22.signature",)),
    Mutant("key-history-empty-lines-skipped",
           "empty lines of a key history are passed over",
           "ztip/v2/keyhistory.py",
           '        change, statement, why = _entry(raw, witness_key, where)',
           '        if not raw:\n            continue\n'
           '        change, statement, why = _entry(raw, witness_key, where)',
           ("settled-key-history-empty-line-sha1",), ("R22.signature",)),
    Mutant("key-history-payload-type-unchecked",
           "a key-change entry's payload type is not read",
           "ztip/v2/keyhistory.py",
           '    if envelope.get("payloadType") != PAYLOAD_TYPE:',
           '    if False:',
           ("settled-key-history-payload-type-sha1",), ("R22.signature",)),
    Mutant("chain-of-genesis-pairing-off",
           "a previous or other receipt's chain may pair the genesis value with another seq",
           "ztip/v2/rules.py",
           '            or (digest == GENESIS_DIGEST) != (seq == GENESIS_SEQ):',
           '            or False:',
           ("settled-chain-previous-zero-not-genesis-sha1",
            "settled-history-other-one-genesis-sha1"), ("AC-1",)),
    Mutant("unordered-seq-pinned-key",
           "an acceptance whose seq does not read is judged under the pinned key, not the "
           "newest key alone",
           "ztip/v2/keyhistory.py",
           "            return self.newest()\n",
           "            return self.pinned\n",
           ("settled-unordered-other-by-first-sha1", "settled-unordered-previous-by-first-sha1"),
           ("AC-4",)),
    Mutant("key-changes-not-followed-unsaid",
           "without the key history the report does not say key changes were not followed",
           "ztip/v2/verify.py",
           '    if key_history is None:',
           '    if False:',
           _both("key-rotation-retired-key-no-history"), ("AC-4",)),
)

#: Mutants of earlier suites that the stage order (AR-12) or the one base64 form (RF-2)
#: made equivalent: no receipt can tell the broken reference from the unbroken one, so
#: they are kept here with the reason and not run.
RETIRED = (
    ("certificate-payload-check-off", "every payload has one base64 form (RF-2), checked "
     "before the Sigstore library reads the bundle, so the payload the library verifies is "
     "always the one the rules read: no receipt can tell the comparison from its absence"),
    ("no-own-completion-failed", "COMPLETION_FAILED is added only at stage 7, and a failed "
     "completion reaches stage 7 only beside a FAILED acceptance that names "
     "COMPLETION_FAILED itself (R22 refuses at stage 6 otherwise), so the copied code "
     "always supplies it"),
    ("plane-codes-unfiltered", "an acceptance listing a code outside its vocabulary fails "
     "its schema at stage 4, so nothing of it is copied, filtered or not"),
    ("lenient-b64-unicode-ws", "the lenient base64 reading is gone: every value not in the "
     "strict form refuses its line at stage 2 (RF-2)"),
    ("rule-R4-off", "a statement with a type value R4 refuses fails its schema too, and R4 "
     "judges only statements that match their schema"),
    ("rule-R14-off", "a check source R14 refuses fails the completion's schema too, and R14 "
     "is a stage 7 rule, not run after a stage 4 fault"),
    ("rule-R17-off", "an identifier R17 refuses fails its statement's or contract's schema "
     "too, and R17 judges only texts that match their schema"),
    ('leaf-names-not-critical-read',
     'the Sigstore library the reference hands the bundle to refuses the same bundle '
     'itself, with the same code at the same stage, so no receipt tells the broken '
     'reference from the unbroken one; the vectors '
     'settled-certificate-profile-names-not-critical-* still hold every implementation '
     'to VF-10'),
    ('leaf-authority-read',
     'the Sigstore library the reference hands the bundle to refuses the same bundle '
     'itself, with the same code at the same stage, so no receipt tells the broken '
     'reference from the unbroken one; the vectors '
     'settled-certificate-profile-authority-* still hold every implementation to VF-10'),
    ('leaf-name-constraints-read',
     'the Sigstore library the reference hands the bundle to refuses the same bundle '
     'itself, with the same code at the same stage, so no receipt tells the broken '
     'reference from the unbroken one; the vectors '
     'settled-certificate-profile-name-constraints-* still hold every implementation '
     'to VF-10'),
    ('leaf-unknown-critical-read',
     'the Sigstore library the reference hands the bundle to refuses the same bundle '
     'itself, with the same code at the same stage, so no receipt tells the broken '
     'reference from the unbroken one; the vectors '
     'settled-certificate-profile-unknown-critical-* still hold every implementation '
     'to VF-10'),
    ('integrated-time-unchecked',
     'the Sigstore library the reference hands the bundle to refuses the same bundle '
     'itself, with the same code at the same stage, so no receipt tells the broken '
     'reference from the unbroken one; the vectors '
     'settled-certificate-profile-expired-before-entry-* and '
     'settled-certificate-profile-expires-at-entry-read-* still hold every '
     'implementation to VF-10'),
    ("history-without-own-acceptance", "R22 refuses a receipt without its own acceptance "
     "at an earlier stage, so R23 is never run without one: no receipt can tell the "
     "history judged from the history not checked (AR-14)"),
    ('public-good-timestamp-form-read',
     'the Sigstore library the reference hands the bundle to refuses the same bundle '
     'itself, with the same code at the same stage, so no receipt tells the broken '
     'reference from the unbroken one; the vectors '
     'settled-bundle-route-form-github-named-public-good-* still hold every '
     'implementation to RF-13'),
)

#: Rules that are switched off one at a time, each with its proof vectors: every
#: normative vector naming the rule that the runner fails on with the rule off. Rule
#: R1 is switched off in its receipt function only (it has two). R12 is not here: R11
#: refuses every receipt R12 refuses, with the same code, so no vector can show R12
#: alone; R22.signature likewise sits under R2, and R24 has no vector (CONFORMANCE.md).
KILLS = {
    "R0": (
        "settled-check-source-schema-first-sha1", "settled-check-source-schema-first-sha256",
        "settled-identifier-schema-first-sha1", "settled-identifier-schema-first-sha256",
        "settled-predicate-unknown-schema-first-sha1",
        "settled-predicate-unknown-schema-first-sha256",
        "refuse-statement-invalid-sha1", "refuse-statement-invalid-sha256",
        "settled-binding-type-list-sha1", "settled-binding-type-list-sha256",
        "settled-binding-type-object-sha1", "settled-binding-type-object-sha256",
        "settled-carrier-bundle-empty-statement-sha1",
        "settled-carrier-bundle-empty-statement-sha256",
        "settled-empty-file-sha1", "settled-empty-file-sha256",
        "settled-no-completion-sha1", "settled-no-completion-sha256",
        "settled-two-completions-sha1", "settled-two-completions-sha256",
        "settled-two-enrollments-sha1", "settled-two-enrollments-sha256",
    ),
    "R1": (
        "refuse-envelope-invalid-sha1", "refuse-envelope-invalid-sha256",
        "refuse-receipt-too-large-sha1", "refuse-receipt-too-large-sha256",
        "settled-base64-unpadded-sha1", "settled-base64-unpadded-sha256",
        "settled-carrier-bundle-empty-envelope-sha1",
        "settled-carrier-bundle-empty-envelope-sha256",
        "settled-carrier-bundle-hyphenated-predicate-type-sha1",
        "settled-carrier-bundle-hyphenated-predicate-type-sha256",
        "settled-carrier-extra-envelope-member-sha1",
        "settled-carrier-extra-envelope-member-sha256",
        "settled-carrier-extra-signature-member-sha1",
        "settled-carrier-extra-signature-member-sha256",
        "settled-carrier-extra-statement-member-sha1",
        "settled-carrier-extra-statement-member-sha256",
        "settled-carrier-half-envelope-payload-sha1",
        "settled-carrier-half-envelope-payload-sha256",
        "settled-carrier-half-envelope-signatures-sha1",
        "settled-carrier-half-envelope-signatures-sha256",
        "settled-carrier-junk-base64-other-payload-type-sha1",
        "settled-carrier-junk-base64-other-payload-type-sha256",
        "settled-carrier-other-payload-type-sha1", "settled-carrier-other-payload-type-sha256",
        "settled-completion-snake-predicate-type-sha1",
        "settled-completion-snake-predicate-type-sha256",
        "settled-encoding-invalid-utf8-sha1", "settled-encoding-invalid-utf8-sha256",
        "settled-encoding-utf16-bundle-sha1", "settled-encoding-utf16-bundle-sha256",
        "settled-encoding-utf16-other-payload-type-sha1",
        "settled-encoding-utf16-other-payload-type-sha256",
        "settled-encoding-utf16be-bom-sha1", "settled-encoding-utf16be-bom-sha256",
        "settled-encoding-utf16be-sha1", "settled-encoding-utf16be-sha256",
        "settled-encoding-utf16le-bom-sha1", "settled-encoding-utf16le-bom-sha256",
        "settled-encoding-utf16le-sha1", "settled-encoding-utf16le-sha256",
        "settled-encoding-utf32-bundle-sha1", "settled-encoding-utf32-bundle-sha256",
        "settled-encoding-utf32be-bom-sha1", "settled-encoding-utf32be-bom-sha256",
        "settled-encoding-utf32be-sha1", "settled-encoding-utf32be-sha256",
        "settled-encoding-utf32le-bom-sha1", "settled-encoding-utf32le-bom-sha256",
        "settled-encoding-utf32le-sha1", "settled-encoding-utf32le-sha256",
        "settled-encoding-utf8-bom-sha1", "settled-encoding-utf8-bom-sha256",
        "settled-junk-base64-alone-sha1", "settled-junk-base64-alone-sha256",
        "settled-lookalike-bare-statement-sha1", "settled-lookalike-bare-statement-sha256",
        "settled-lookalike-bundle-member-sha1", "settled-lookalike-bundle-member-sha256",
        "settled-lookalike-double-underscore-sha1", "settled-lookalike-double-underscore-sha256",
        "settled-lookalike-envelope-members-sha1", "settled-lookalike-envelope-members-sha256",
        "settled-lookalike-full-width-bundle-member-sha1",
        "settled-lookalike-full-width-bundle-member-sha256",
        "settled-lookalike-full-width-low-line-sha1",
        "settled-lookalike-full-width-low-line-sha256",
        "settled-lookalike-full-width-member-sha1", "settled-lookalike-full-width-member-sha256",
        "settled-lookalike-hidden-bundle-sha1", "settled-lookalike-hidden-bundle-sha256",
        "settled-lookalike-hidden-predicate-type-sha1",
        "settled-lookalike-hidden-predicate-type-sha256",
        "settled-lookalike-kelvin-sign-sha1", "settled-lookalike-kelvin-sign-sha256",
        "settled-lookalike-long-s-bundle-member-sha1",
        "settled-lookalike-long-s-bundle-member-sha256",
        "settled-lookalike-long-s-signatures-sha1", "settled-lookalike-long-s-signatures-sha256",
        "settled-lookalike-statement-in-bundle-sha1",
        "settled-lookalike-statement-in-bundle-sha256",
        "settled-lookalike-statement-in-bundle-upper-case-sha1",
        "settled-lookalike-statement-in-bundle-upper-case-sha256",
        "settled-lookalike-statement-in-envelope-sha1",
        "settled-lookalike-statement-in-envelope-sha256",
        "settled-lookalike-statement-other-payload-type-sha1",
        "settled-lookalike-statement-other-payload-type-sha256",
        "settled-lookalike-upper-snake-members-sha1",
        "settled-lookalike-upper-snake-members-sha256",
        "settled-no-carrier-empty-object-sha1", "settled-no-carrier-empty-object-sha256",
        "settled-no-carrier-hyphenated-names-sha1", "settled-no-carrier-hyphenated-names-sha256",
        "settled-no-carrier-object-sha1", "settled-no-carrier-object-sha256",
        "settled-non-ascii-name-combining-mark-sha1",
        "settled-non-ascii-name-combining-mark-sha256",
        "settled-non-ascii-name-deep-sha1", "settled-non-ascii-name-deep-sha256",
        "settled-non-ascii-name-dotless-i-sha1", "settled-non-ascii-name-dotless-i-sha256",
        "settled-non-ascii-name-dotless-i-signatures-sha1",
        "settled-non-ascii-name-dotless-i-signatures-sha256",
        "settled-non-ascii-name-dotted-i-bundle-sha1",
        "settled-non-ascii-name-dotted-i-bundle-sha256",
        "settled-non-ascii-name-zero-width-sha1", "settled-non-ascii-name-zero-width-sha256",
        "settled-one-empty-line-sha1", "settled-one-empty-line-sha256",
        "settled-payload-type-only-sha1", "settled-payload-type-only-sha256",
    ),
    "R2": (
        "refuse-key-invalid-sha1", "refuse-key-invalid-sha256",
        "refuse-signature-invalid-sha1", "refuse-signature-invalid-sha256",
    ),
    "R3": (
        "refuse-key-expired-sha1", "refuse-key-expired-sha256",
        "refuse-key-revoked-sha1", "refuse-key-revoked-sha256",
        "settled-no-revocations-sha1", "settled-no-revocations-sha256",
        "settled-revocations-future-sha1", "settled-revocations-future-sha256",
        "settled-revocations-stale-sha1", "settled-revocations-stale-sha256",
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
        "settled-level-1-wrong-repository-id-sha1", "settled-level-1-wrong-repository-id-sha256",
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
    "R15": (
        "refuse-reason-codes-inconsistent-sha1", "refuse-reason-codes-inconsistent-sha256",
        "refuse-results-contradict-status-sha1", "refuse-results-contradict-status-sha256",
    ),
    "R16": (
        "refuse-not-clean-copy-sha1", "refuse-not-clean-copy-sha256",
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
    "R32": (
        "settled-chain-link-stale-sha1", "settled-chain-link-stale-sha256",
        "settled-chain-gap-sha1", "settled-chain-gap-sha256",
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


# -- generated: every limit one past where it stands (wave 17, R16) -------------------------
# Each limit the code reads (constants.json) and each bound of a schema is moved by one, both
# ways. Moved toward the side its vectors refuse, the vector one past the limit is let through;
# moved away, the vector exactly at the limit is refused: either way the runner must fail.

def _boundaries():
    here = str(Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    import v2_boundaries
    return v2_boundaries


def _manifest() -> dict:
    return {v["id"]: v for v in json.loads((VECTORS / "manifest.json").read_text("utf-8"))[
        "vectors"] if v.get("normative", True)}


def _ids(stems, manifest: dict) -> tuple:
    out = []
    for stem in stems:
        for vid in (f"{stem}-sha1", f"{stem}-sha256", stem):
            if vid in manifest and vid not in out:
                out.append(vid)
    return tuple(out)


def _proved(ids, manifest: dict) -> tuple:
    """``(proof, shows)``: the identifiers every proof names; when the proofs name none in
    common, those of the first proof, with the proofs that name them all."""
    known = {s["id"] for s in json.loads(INDEX.read_text("utf-8"))["statements"]}
    named = [set(manifest[vid].get("requirements", ())) & known for vid in ids]
    common = set.intersection(*named) if named else set()
    if not common and named:
        common = named[0]
        ids = tuple(vid for vid, n in zip(ids, named) if common <= n)
    return tuple(ids), tuple(sorted(common))


#: Limits the code reads whose vectors lie below them (a least value): one less lets the
#: vector under the limit through.
_LEAST = ("MIN_REVOCATION_MAX_AGE_DAYS", "NOW_FIRST_YEAR", "ROOT_YEAR_FIRST")
#: Limits that are an exact size: one more or one less refuses the passing vector.
_EXACT = ("PUBLIC_KEY_BYTES", "SIGNATURE_BYTES", "P256_PUBLIC_KEY_BYTES", "P256_COORDINATE_BYTES")


def _limit_mutants() -> tuple:
    import re
    B = _boundaries()
    manifest = _manifest()
    text = (PACKAGE / "v2" / "constants.json").read_text("utf-8")
    out = []
    for name, entry in B.CODE_LIMITS.items():
        found = re.search(r'\{"name": "%s", "value": (-?\d+),' % name, text)
        if found is None:
            raise BadMutant(f"{name} has no value in constants.json")
        value = int(found.group(1))
        at = _ids([a for a, _ in entry["pairs"]], manifest)
        past = _ids([b for _, b in entry["pairs"]
                     if b not in SECOND_READER.get(name, ())], manifest)
        for step, word in ((1, "plus-one"), (-1, "minus-one")):
            toward = (step < 0) if name in _LEAST else (step > 0)
            proof = at if name in _EXACT or not toward else past
            proof, shows = _proved(proof, manifest)
            out.append(Mutant(
                f"limit-{name.lower().replace('_', '-')}-{word}",
                f"{name} is {value + step}, not {value}", "ztip/v2/constants.json",
                f'{{"name": "{name}", "value": {value},',
                f'{{"name": "{name}", "value": {value + step},',
                proof, shows))
    return tuple(out)


def _schema_mutants() -> tuple:
    import re
    B = _boundaries()
    manifest = _manifest()
    where: dict = {}
    for spec in B.schema_specs():
        if spec.shadowed or spec.id not in manifest:
            continue
        place = spec.place
        key = (place.definition, place.keyword, place.bound)
        where.setdefault(key, {"at": [], "past": []})[
            "at" if spec.side == "at" else "past"].append(spec.id)
    out = []
    for (definition, keyword, bound), sides in sorted(where.items()):
        file, _, pointer = definition.partition("#")
        least = keyword.startswith("min")
        slug = re.sub(r"[^a-z0-9]+", "-", re.sub(r"([a-z])([A-Z])", r"\1-\2",
                      file.replace(".schema.json", "") + "-" + pointer.split("/$defs/")[-1]
                      .replace("properties/", "").replace(B.ZTIP, "")).lower()).strip("-")
        for step, word in ((1, "plus-one"), (-1, "minus-one")):
            toward = (step < 0) if least else (step > 0)
            proof = tuple(sides["past"] if toward else sides["at"])
            if not proof or (least and bound + step < 0):
                continue
            proof, shows = _proved(proof, manifest)
            out.append(Mutant(
                f"schema-{slug}-{keyword.lower()}-{word}",
                f"the schema {keyword} at {file}#{pointer} is {bound + step}, not {bound}",
                f"ztip/v2/schemas/{file}", str(bound), str(bound + step),
                proof, shows, pointer=f"{pointer}/{keyword}"))
    return tuple(out)


#: Generated mutants no input can tell from the unbroken reference, with the reason: the same
#: bound is held a second time beside the one moved. The suite does not run them; a test
#: checks that each still names a generated mutant.
EQUIVALENT_REASONS = {
    "pattern": "the schema's pattern beside the bound holds the same length (and "
               "ztip/v2/identifiers.py holds it again from the same constant)",
    "enum": "the items are distinct values of a list of that many (uniqueItems and enum), "
            "so no list can be longer",
    "contains": "contains requires the one item, so no list can be shorter",
    "code": "the code holds the same count again from its own constant",
    "form": "the value's form cannot write one past the limit",
    "schema": "the schema holds the same bound again",
    "low-s": "a P-256 signature one byte longer than the longest one form has an S of 33 "
             "bytes, a high S, or a byte the form refuses: the reading refuses it either way",
}
EQUIVALENT = {
    "limit-p256-signature-max-bytes-plus-one": "low-s",
    "schema-common-git-object-hex-maxlength-plus-one": "pattern",
    "schema-common-git-object-hex-minlength-minus-one": "pattern",
    "schema-common-nonce-maxlength-plus-one": "pattern",
    "schema-common-nonce-minlength-minus-one": "pattern",
    "schema-common-numeric-id-maxlength-plus-one": "pattern",
    "schema-common-numeric-id-minlength-minus-one": "pattern",
    "schema-common-plane-id-maxlength-plus-one": "pattern",
    "schema-common-plane-id-minlength-minus-one": "pattern",
    "schema-common-sha256hex-maxlength-plus-one": "pattern",
    "schema-common-sha256hex-minlength-minus-one": "pattern",
    "schema-common-timestamp-maxlength-plus-one": "pattern",
    "schema-gate-key-v1-gate-key-key-key-id-maxlength-plus-one": "pattern",
    "schema-gate-key-v1-gate-key-key-key-id-minlength-minus-one": "pattern",
    "schema-gate-key-v1-gate-key-key-public-key-maxlength-plus-one": "pattern",
    "schema-gate-key-v1-gate-key-key-public-key-minlength-minus-one": "pattern",
    "schema-identifiers-event-kind-maxlength-plus-one": "pattern",
    "schema-identifiers-event-kind-minlength-minus-one": "pattern",
    "schema-identifiers-gate-id-maxlength-plus-one": "pattern",
    "schema-identifiers-gate-id-minlength-minus-one": "pattern",
    "schema-identifiers-gate-issuer-id-maxlength-plus-one": "pattern",
    "schema-identifiers-gate-issuer-id-minlength-minus-one": "pattern",
    "schema-identifiers-git-ref-minlength-minus-one": "pattern",
    "schema-identifiers-https-uri-minlength-minus-one": "pattern",
    "schema-identifiers-label-maxlength-plus-one": "pattern",
    "schema-identifiers-label-minlength-minus-one": "pattern",
    "schema-identifiers-name-part-maxlength-plus-one": "pattern",
    "schema-identifiers-name-part-minlength-minus-one": "pattern",
    "schema-identifiers-path-pattern-minlength-minus-one": "pattern",
    "schema-identifiers-repository-name-minlength-minus-one": "pattern",
    "schema-revocations-v1-revocations-revoked-items-key-id-maxlength-plus-one": "pattern",
    "schema-revocations-v1-revocations-revoked-items-key-id-minlength-minus-one": "pattern",
    "schema-witness-v1-witness-token-audience-maxlength-plus-one": "pattern",
    "schema-witness-v1-witness-token-audience-minlength-minus-one": "pattern",
    "schema-witness-v1-witness-witness-key-id-maxlength-plus-one": "pattern",
    "schema-witness-v1-witness-witness-key-id-minlength-minus-one": "pattern",
    "schema-acceptance-v1-summary-reason-codes-maxitems-plus-one": "enum",
    "schema-completion-v1-completion-reason-codes-maxitems-plus-one": "enum",
    "schema-contract-terms-v1-level2-allowed-signing-routes-maxitems-plus-one": "enum",
    "schema-contract-terms-v1-level2-triggers-maxitems-plus-one": "enum",
    "schema-acceptance-v1-summary-input-attestations-minitems-minus-one": "contains",
    "schema-contract-terms-v1-checks-maxitems-plus-one": "code",
    # a four-digit year cannot be 10000; a time to the microsecond has no seventh digit;
    # the age has no sign, so -1 is not in its form
    "limit-now-last-year-plus-one": "form",
    "limit-root-year-last-plus-one": "form",
    "limit-max-fraction-digits-plus-one": "form",
    "limit-min-revocation-max-age-days-minus-one": "form",
    # the contract schema's maximum is the same 1440
    "limit-max-nonce-lifetime-minutes-plus-one": "schema",
    # the identifiers schema's path pattern holds the same 255-character segment
    "limit-path-segment-max-plus-one": "schema",
}

#: Vectors that do not prove a generated limit mutant because a second reader refuses them as
#: well: a value one level too deep inside a Sigstore bundle is refused by the bundle's own
#: reading (ENVELOPE_INVALID either way).
SECOND_READER = {"MAX_DEPTH": ("settled-depth-one-past-in-bundle",)}

ALL_GENERATED = _limit_mutants() + _schema_mutants()
GENERATED = tuple(m for m in ALL_GENERATED if m.name not in EQUIVALENT)


RULES_OFF = tuple(_rule_off(rule) for rule in KILLS)
MUTANTS = BREAKAGES + FURTHER + RULES_OFF + GENERATED

#: Named breakages no vector shows yet: (name, what, why not yet). None is open.
OPEN: tuple = ()


def index_statements() -> list:
    """The statements of the conformance index, each with its identifier."""
    return json.loads(INDEX.read_text("utf-8"))["statements"]


def _parent(doc, pointer: str):
    """The object holding the last step of ``pointer`` and that step. A member name may hold a
    slash (the ZTIP predicate members are URLs), so steps are joined until a member matches."""
    parts = pointer.strip("/").split("/")
    node, i = doc, 0
    while i < len(parts) - 1:
        for j in range(len(parts) - 1, i, -1):
            step = "/".join(parts[i:j])
            if isinstance(node, dict) and step in node:
                node, i = node[step], j
                break
            if isinstance(node, list) and step.isdigit() and int(step) < len(node):
                node, i = node[int(step)], j
                break
        else:
            raise BadMutant(f"no member at {pointer}")
    return node, parts[-1]


def mutate(text: str, mutant: Mutant) -> str:
    if mutant.pointer:
        doc = json.loads(text)
        node, last = _parent(doc, mutant.pointer)
        if not isinstance(node, dict) or node.get(last) != int(mutant.old) \
                or type(node.get(last)) is not int:
            raise BadMutant(f"{mutant.name}: {mutant.pointer} is not {mutant.old}")
        node[last] = int(mutant.new)
        return json.dumps(doc, indent=2) + "\n"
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
            # Nothing a mutant shows is worth anything then: the mutants are not run.
            return ["the unbroken copy does not pass, so no mutant was run: "
                    + ", ".join(bad or ["nothing ran"])]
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
    if any(p.startswith("the unbroken copy") for p in problems):
        return 1
    survivors = sum(1 for p in problems if " survives" in p)
    print(f"{len(chosen) - survivors} of {len(chosen)} mutants killed; {len(OPEN)} open")
    return 1 if problems or OPEN else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
