"""TEST ONLY: every command-line input of the verifier, missing, repeated, malformed and
for another tree or repository (VF-15).

``cases(manifest, folder, work)`` gives ``(id, argv)`` pairs, each argv the arguments of
one passing vector (level 1, plane-witnessed, public-good) with one of its inputs
changed. ``scripts/v2-differential.py --command-line`` judges every case with two
verifiers and counts any difference in verdict, reason codes or exit code. Files the
cases need (an empty file, a contract for another repository, a receipt for another
repository, a file over a cap) are written under ``work``.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT))

import v2_test_signing as S  # noqa: E402

from ztip.v2.conformance import text_args  # noqa: E402
from ztip.v2.limits import (MAX_CONTRACT_BYTES, MAX_KEY_FILE_BYTES,  # noqa: E402
                            MAX_RECEIPT_BYTES)

#: The passing vectors the cases start from.
BASES = ("pass-level-1-sha1", "pass-plane-witnessed-sha1", "pass-public-good-sha1")

OTHER_PLANE = "urn:uuid:00000000-0000-4000-8000-000000000000"
OTHER_NAME = "example-org/other-repo"
OTHER_URI = "https://github.com/example-org/other-repo"

#: Malformed values of each single-valued flag, beyond the generic ones.
MALFORMED = {
    "--plane-id": ["urn:uuid:6F1C2A9E-3B7D-4E55-9A01-2C8D5E7F9B14",
                   "6f1c2a9e-3b7d-4e55-9a01-2c8d5e7f9b14",
                   "urn:uuid:{6f1c2a9e-3b7d-4e55-9a01-2c8d5e7f9b14}"],
    "--plane-key-id": ["sha256:" + "0" * 64, "ed25519:SHA256:" + "0" * 63,
                       "ed25519:SHA256:" + "A" * 64, "SHA256:" + "0" * 64,
                       "ecdsa-p384:SHA256:" + "0" * 64],
    "--witness-key-id": ["sha256:" + "0" * 64, "ecdsa-p256:SHA256:" + "0" * 65,
                         "SHA256:" + "0" * 64],
    "--repository": ["example-org", "/example-repo", "example-org/", "a/b/c",
                     "example-org/example-repo\t", "example org/example-repo",
                     "example-org/example-repo.git", "-x/y", "\u00e9/x"],
    "--repository-uri": ["https://github.com/example-org", "http://github.com/example-org/"
                         "example-repo", "https://github.com/example-org/example-repo/",
                         "https://github.com/example-org/example-repo.git",
                         "github.com/example-org/example-repo",
                         "https://GITHUB.com/example-org/example-repo",
                         "https://github.com/example-org/example-repo?x=1"],
    "--repository-id": ["0100001", "-1", "1e5", "100001.0", "1" * 21, "\uff11"],
    "--tree": ["0" * 39, "0" * 41, "A" * 40, "g" * 40, "0" * 63],
    "--commit": ["0" * 39, "A" * 64],
    "--revocation-max-age": ["-1", "36501", "7.0", "07", "1e3", "+7", "\uff17"],
    "--now": ["2026-12-03T19:00:00", "2026-12-03T19:00:00+00:00", "2026-12-03t19:00:00z",
              "2026-12-03T19:00:00.5Z", "2026-12-03 19:00:00Z", "2026-02-30T00:00:00Z",
              "2026-12-03T23:59:60Z", "1969-12-31T23:59:59Z", "0001-01-01T00:00:00Z",
              "10000-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "1970-01-01T00:00:00Z",
              "2026-12-03T19:00:00.123456789Z"],
}
#: The value of each flag naming another plane, repository or tree.
ANOTHER = {
    "--plane-id": OTHER_PLANE,
    "--repository": OTHER_NAME,
    "--repository-uri": OTHER_URI,
    "--repository-id": "100002",
    "--revocation-max-age": "0",
}
SINGLE = ("--plane-id", "--plane-key", "--plane-key-id", "--repository", "--repository-uri",
          "--repository-id", "--tree", "--commit", "--witness-key", "--witness-key-id",
          "--sigstore-root", "--revocations", "--revocation-max-age", "--now")
FILES = ("--plane-key", "--witness-key", "--sigstore-root", "--revocations")


def _pairs(tokens: list[str]) -> tuple[str, list[tuple[str, str | None]]]:
    """The receipt and the ``(flag, value)`` pairs of ``text_args``' tokens."""
    receipt, out, i = tokens[0], [], 1
    while i < len(tokens):
        flag = tokens[i]
        if flag in ("--sigstore-test-instance", "--partial", "--json", "--debug"):
            out.append((flag, None))
            i += 1
        else:
            out.append((flag, tokens[i + 1]))
            i += 2
    return receipt, out


def _argv(receipt: str | list | None, pairs: list) -> list[str]:
    argv = [] if receipt is None else ([receipt] if isinstance(receipt, str) else receipt)
    argv = list(argv)
    for flag, value in pairs:
        argv += [flag] if value is None else [flag, value]
    return argv + ["--json"]


def _without(pairs: list, *flags: str) -> list:
    return [(f, v) for f, v in pairs if f not in flags]


def _set(pairs: list, flag: str, *values) -> list:
    """``flag`` given once for each of ``values``, where it stood (or at the end)."""
    out, done = [], False
    for f, v in pairs:
        if f == flag:
            if not done:
                out += [(flag, value) for value in values]
                done = True
            continue
        out.append((f, v))
    if not done:
        out += [(flag, value) for value in values]
    return out


def _files(work: Path, folder: Path) -> dict:
    """The files the cases name."""
    work.mkdir(parents=True, exist_ok=True)
    made = {}

    def put(name: str, data: bytes) -> str:
        path = work / name
        path.write_bytes(data)
        made[name] = str(path)
        return str(path)
    put("empty", b"")
    put("not-json", b"not json\n")
    folder_path = work / "a-folder"
    folder_path.mkdir(exist_ok=True)
    made["a-folder"] = str(folder_path)
    made["missing"] = str(work / "no-such-file")
    made["null"] = "/dev/null"
    put("over-receipt-cap", b"\n" * (MAX_RECEIPT_BYTES + 1))
    put("over-contract-cap", b" " * (MAX_CONTRACT_BYTES + 1))
    put("over-key-cap", b"\n" * (MAX_KEY_FILE_BYTES + 1))
    doc = json.loads(S.contract_bytes("level-1"))
    doc["repository"]["name"] = OTHER_NAME
    doc["repository"]["uri"] = OTHER_URI
    put("contract-other-repository", (json.dumps(doc, indent=2) + "\n").encode())
    put("contract-level-1", S.contract_bytes("level-1"))
    for route in ("level-1", "plane-witnessed", "public-good"):
        case = S.passing(route, "sha1")
        case["acceptance"]["predicate"]["resourceUri"] = OTHER_URI
        put(f"receipt-{route}-other-repository", S.assemble(case))
        case = S.passing(route, "sha1")
        case["acceptance"]["predicate"]["timeVerified"] = "2026-12-03T18:59:00Z"
        case["acceptance"]["predicate"]["verificationResult"] = "PASSED"
        put(f"receipt-{route}-newer", S.assemble(case))
    return made


def cases(manifest: list[dict], folder: Path, work: Path):
    """Every command-line case, as ``(id, argv)``."""
    vectors = {v["id"]: v for v in manifest}
    made = _files(work, folder)
    receipts = {base: str(folder / vectors[base]["receipt"]) for base in BASES}
    trees = {base: vectors[base]["args"]["--tree"] for base in BASES}
    keys = {"plane": (str(folder / "keys/plane-acceptance.pem"), S.key_id(S.PLANE)),
            "witness": (str(folder / "keys/witness.pem"), S.key_id(S.WITNESS))}
    for base in BASES:
        route = base[len("pass-"):-len("-sha1")]
        receipt, pairs = _pairs(text_args(vectors[base], folder))
        # Inputs the passing vectors leave out, given with an accepted value.
        pairs += [("--revocation-max-age", "7")]
        if route != "level-1":
            pairs += [("--commit", S.passing(route, "sha1")["commit"])]
        others = [b for b in BASES if b != base]
        name = route

        def case(what, argv):
            return (f"command-line/{name}/{what}", argv)
        yield case("as-given", _argv(receipt, pairs))
        # The receipt.
        yield case("receipt-missing", _argv(None, pairs))
        yield case("receipt-twice", _argv([receipt, receipt], pairs))
        for label in ("empty", "a-folder", "missing", "null", "over-receipt-cap", "not-json"):
            yield case(f"receipt-{label}", _argv(made[label], pairs))
        for other in others:
            yield case(f"receipt-another-tree-{other}", _argv(receipts[other], pairs))
        yield case("receipt-another-repository",
                   _argv(made[f"receipt-{route}-other-repository"], pairs))
        # Each single-valued flag.
        for flag in SINGLE:
            here = [v for f, v in pairs if f == flag]
            value = here[0] if here else None
            yield case(f"{flag[2:]}-missing", _argv(receipt, _without(pairs, flag)))
            if value is None:
                continue
            yield case(f"{flag[2:]}-twice", _argv(receipt, _set(pairs, flag, value, value)))
            yield case(f"{flag[2:]}-equals-form",
                       _argv(receipt, _without(pairs, flag)) + [f"{flag}={value}"])
            yield case(f"{flag[2:]}-empty", _argv(receipt, _set(pairs, flag, "")))
            yield case(f"{flag[2:]}-space-after",
                       _argv(receipt, _set(pairs, flag, value + " ")))
            yield case(f"{flag[2:]}-space-before",
                       _argv(receipt, _set(pairs, flag, " " + value)))
            for number, bad in enumerate(MALFORMED.get(flag, [])):
                yield case(f"{flag[2:]}-malformed-{number}",
                           _argv(receipt, _set(pairs, flag, bad)))
            if flag in ANOTHER:
                yield case(f"{flag[2:]}-another", _argv(receipt, _set(pairs, flag, ANOTHER[flag])))
                yield case(f"{flag[2:]}-twice-another",
                           _argv(receipt, _set(pairs, flag, value, ANOTHER[flag])))
            if flag in FILES:
                for label in ("empty", "a-folder", "missing", "null", "not-json",
                              "over-key-cap", "contract-level-1"):
                    yield case(f"{flag[2:]}-file-{label}", _argv(receipt, _set(pairs, flag,
                                                                                made[label])))
        for other in others:
            yield case(f"tree-of-{other}", _argv(receipt, _set(pairs, "--tree", trees[other])))
            yield case(f"tree-twice-{other}",
                       _argv(receipt, _set(pairs, "--tree", trees[base], trees[other])))
        yield case("tree-other-format",
                   _argv(receipt, _set(pairs, "--tree", "0" * (64 if len(trees[base]) == 40
                                                                else 40))))
        # The keys, swapped or alone.
        yield case("plane-key-is-witness-key", _argv(receipt, _set(_set(
            pairs, "--plane-key", keys["witness"][0]), "--plane-key-id", keys["witness"][1])))
        yield case("plane-key-other-id", _argv(receipt, _set(
            pairs, "--plane-key-id", keys["witness"][1])))
        yield case("witness-key-is-plane-key", _argv(receipt, _set(_set(
            pairs, "--witness-key", keys["plane"][0]), "--witness-key-id", keys["plane"][1])))
        yield case("witness-key-both-missing",
                   _argv(receipt, _without(pairs, "--witness-key", "--witness-key-id")))
        yield case("witness-key-other-id", _argv(receipt, _set(
            pairs, "--witness-key-id", "ed25519:SHA256:" + "0" * 64)))
        yield case("revocations-other-routes-receipt",
                   _argv(receipt, _set(pairs, "--revocations", receipts[others[0]])))
        # Contracts.
        contracts = [v for f, v in pairs if f == "--contract"]
        yield case("contract-none", _argv(receipt, _without(pairs, "--contract")))
        yield case("contract-twice", _argv(receipt, _set(pairs, "--contract", *contracts,
                                                         *contracts)))
        yield case("contract-and-level-1", _argv(receipt, _set(
            pairs, "--contract", *contracts, made["contract-level-1"])))
        yield case("contract-level-1-first", _argv(receipt, _set(
            pairs, "--contract", made["contract-level-1"], *contracts)))
        yield case("contract-only-level-1",
                   _argv(receipt, _set(pairs, "--contract", made["contract-level-1"])))
        yield case("contract-and-other-repository", _argv(receipt, _set(
            pairs, "--contract", *contracts, made["contract-other-repository"])))
        yield case("contract-only-other-repository", _argv(receipt, _set(
            pairs, "--contract", made["contract-other-repository"])))
        for label in ("empty", "a-folder", "missing", "null", "not-json", "over-contract-cap"):
            yield case(f"contract-and-{label}",
                       _argv(receipt, _set(pairs, "--contract", *contracts, made[label])))
        yield case("contract-and-a-receipt",
                   _argv(receipt, _set(pairs, "--contract", *contracts, receipt)))
        # Other receipts.
        tail = pairs

        def with_others(*paths):
            return _argv(receipt, tail + [("--other-receipt", p) for p in paths])
        yield case("other-receipt-itself", with_others(receipt))
        yield case("other-receipt-itself-twice", with_others(receipt, receipt))
        yield case("other-receipt-newer-passed", with_others(made[f"receipt-{route}-newer"]))
        for other in others:
            yield case(f"other-receipt-another-tree-{other}", with_others(receipts[other]))
            yield case(f"other-receipt-another-tree-twice-{other}",
                       with_others(receipts[other], receipts[other]))
            yield case(f"other-receipt-itself-and-another-tree-{other}",
                       with_others(receipt, receipts[other]))
        yield case("other-receipt-another-repository",
                   with_others(made[f"receipt-{route}-other-repository"]))
        for label in ("empty", "a-folder", "missing", "null", "not-json", "over-receipt-cap",
                      "contract-level-1"):
            yield case(f"other-receipt-{label}", with_others(made[label]))
        yield case("other-receipt-empty-and-another-tree",
                   with_others(made["empty"], receipts[others[0]]))
        yield case("other-receipt-another-tree-and-over-cap",
                   with_others(receipts[others[0]], made["over-receipt-cap"]))
        # Check outputs.
        for number, item in enumerate(["unit-tests", "=" + made["empty"], "unit-tests=",
                                       "unit-tests=" + made["missing"],
                                       "unit-tests=" + made["a-folder"],
                                       "unit-tests=" + made["empty"],
                                       "no-such-check=" + made["empty"],
                                       "Unit-Tests=" + made["empty"]]):
            yield case(f"check-output-{number}",
                       _argv(receipt, pairs + [("--check-output", item)]))
        yield case("check-output-twice", _argv(receipt, pairs + [
            ("--check-output", "unit-tests=" + made["empty"]),
            ("--check-output", "unit-tests=" + made["empty"])]))
        # Switches, unknown and abbreviated flags.
        for flag in ("--partial", "--sigstore-test-instance", "--debug"):
            yield case(f"{flag[2:]}-twice", _argv(receipt, pairs + [(flag, None),
                                                                     (flag, None)]))
            yield case(f"{flag[2:]}-with-value", _argv(receipt, pairs) + [f"{flag}=yes"])
        yield case("sigstore-root-and-test-instance-missing", _argv(receipt, _without(
            pairs, "--sigstore-root", "--sigstore-test-instance")))
        yield case("commit-another", _argv(receipt, _set(pairs, "--commit", "1" * 40)))
        yield case("commit-other-format", _argv(receipt, _set(pairs, "--commit", "1" * 64)))
        yield case("revocation-max-age-zero", _argv(receipt, _set(
            pairs, "--revocation-max-age", "0")))
        yield case("revocation-max-age-largest", _argv(receipt, _set(
            pairs, "--revocation-max-age", "36500")))
        for flag, value in (("--repository", "-x/y"), ("--contract", "-c"),
                            ("--now", "-1"), ("--revocation-max-age", "-0"),
                            ("--other-receipt", "-")):
            yield case(f"{flag[2:]}-dash-value", _argv(receipt, pairs) + [flag, value])
            yield case(f"{flag[2:]}-dash-value-equals-form",
                       _argv(receipt, pairs) + [f"{flag}={value}"])
        yield case("sigstore-test-instance-missing",
                   _argv(receipt, _without(pairs, "--sigstore-test-instance")))
        yield case("json-twice", _argv(receipt, pairs) + ["--json"])
        for extra in (["--tre", trees[base]], ["--unknown"], ["-t"], ["--"], ["--now"],
                      ["--plane"], ["-"]):
            yield case(f"extra-{'-'.join(t.strip('-') or 'dash' for t in extra[:1])}",
                       _argv(receipt, pairs) + extra)
        # "--" ends the options; before it a name that begins with "-" is no receipt.
        yield case("receipt-after-end-of-options", _argv(None, pairs) + ["--", receipt])
        yield case("two-receipts-after-end-of-options",
                   _argv(None, pairs) + ["--", receipt, receipt])
        for name in ("-1", "-x", "--x", "-", "--json"):
            label = name.strip("-") or "dash"
            yield case(f"dash-name-{label}-{len(name) - len(name.lstrip('-'))}-before-end",
                       _argv(None, pairs) + [name])
            yield case(f"dash-name-{label}-{len(name) - len(name.lstrip('-'))}-after-end",
                       _argv(None, pairs) + ["--", name])
