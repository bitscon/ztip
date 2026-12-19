"""TEST ONLY: every limit of ZTIP 2.0 at its edge, on both sides, generated.

A limit is held only when a verifier that moves it by one fails a vector: one exactly at
the limit that is accepted, and one just past it that is refused with its code. This module
finds the places a limit applies by itself, never from a hand-picked list:

* :func:`schema_places`: every bound a schema applies (``minLength``, ``maxLength``,
  ``minItems``, ``maxItems``, ``minProperties``, ``maxProperties``, ``minimum``,
  ``maximum``), at every path of every statement kind, the contract and the revocation list
  where it applies, each ``$ref`` followed. Each place gets a vector at the bound and one
  just past it (:func:`schema_specs`): the value at the place is built to exactly that size
  and every copy of it elsewhere (other lines, the contract, the command line) follows, so
  the receipt differs from a passing one only in that size.
* :func:`code_places`: every function of ``ztip.v2`` that reads a limit of
  ``constants.json``; :data:`CODE_PLACES` names, for each, the vectors that hold it at the
  limit and just past it.

``tests/test_v2_boundaries.py`` fails when a place has no vector on either side, when a
vector is not exactly at (or one past) its bound, and when a constant or figure of
``constants.json`` is not classified (:data:`NOT_LIMITS` gives the reason for each one that
is not a limit a verifier holds). ``scripts/build-v2-vectors.py`` writes the vectors.
"""

from __future__ import annotations

import ast
import copy
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import v2_test_signing as S

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKAGE = REPO_ROOT / "ztip" / "v2"
SCHEMAS = PACKAGE / "schemas"
CONSTANTS = PACKAGE / "constants.json"
ZTIP = S.ZTIP

BOUNDS = ("minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties",
          "minimum", "maximum")
#: The documents a schema applies to, and the schema.
KINDS = {"completion": "completion-v1.schema.json", "enrollment": "gate-key-v1.schema.json",
         "acceptance": "acceptance-v1.schema.json", "witness": "witness-v1.schema.json",
         "contract": "contract-terms-v1.schema.json",
         "revocations": "revocations-v1.schema.json"}


def _schemas() -> dict:
    return {p.name: json.loads(p.read_text("utf-8")) for p in SCHEMAS.glob("*.json")}


@dataclass(frozen=True)
class Place:
    """One bound of a schema, at one path of one document kind. ``path`` steps are member
    names, ``[]`` (an item of a list: the first), ``*`` (a member an object's
    ``additionalProperties`` allows) and ``propertyNames`` (a member's name).
    ``definition`` is where the bound is written: ``file#/json/pointer``."""
    kind: str
    path: tuple
    keyword: str
    bound: int
    definition: str

    @property
    def text(self) -> str:
        return f"{self.kind} /{'/'.join(self.path)} {self.keyword} {self.bound}"

    @property
    def slug(self) -> str:
        steps = []
        for step in self.path:
            step = step.replace(ZTIP, "")
            step = {"[]": "item", "*": "member", "propertyNames": "name"}.get(step, step)
            steps.append(re.sub(r"[^a-z0-9]+", "-", re.sub(r"([a-z])([A-Z])", r"\1-\2", step)
                                .lower()).strip("-"))
        word = {"minLength": "min-length", "maxLength": "max-length", "minItems": "min-items",
                "maxItems": "max-items", "minProperties": "min-members",
                "maxProperties": "max-members", "minimum": "minimum",
                "maximum": "maximum"}[self.keyword]
        return "-".join([self.kind] + [s for s in steps if s] + [word])

    @property
    def upper(self) -> bool:
        return self.keyword.startswith("max")


def schema_places() -> list[Place]:
    """Every bound of every schema, at every path it applies (``$ref`` followed)."""
    docs = _schemas()
    out: list[Place] = []

    def resolve(ref: str, current: str):
        name, _, pointer = ref.partition("#")
        name = name or current
        node = docs[name]
        for part in pointer.strip("/").split("/"):
            if part:
                node = node[part]
        return node, name, pointer

    def walk(kind: str, node: Any, current: str, pointer: str, path: tuple, seen: frozenset):
        if not isinstance(node, dict):
            return
        if "$ref" in node:
            ref = node["$ref"]
            if (ref, path) not in seen:
                target, name, ptr = resolve(ref, current)
                walk(kind, target, name, ptr, path, seen | {(ref, path)})
        for keyword in BOUNDS:
            if keyword in node and type(node[keyword]) is int:
                out.append(Place(kind, path, keyword, node[keyword], f"{current}#{pointer}"))
        for name, sub in node.get("properties", {}).items():
            walk(kind, sub, current, f"{pointer}/properties/{name}", path + (name,), seen)
        if isinstance(node.get("items"), dict):
            walk(kind, node["items"], current, f"{pointer}/items", path + ("[]",), seen)
        if isinstance(node.get("additionalProperties"), dict):
            walk(kind, node["additionalProperties"], current,
                 f"{pointer}/additionalProperties", path + ("*",), seen)
        if isinstance(node.get("propertyNames"), dict):
            walk(kind, node["propertyNames"], current, f"{pointer}/propertyNames",
                 path + ("propertyNames",), seen)
        for i, sub in enumerate(node.get("anyOf", [])):
            walk(kind, sub, current, f"{pointer}/anyOf/{i}", path + (f"anyOf{i}",), seen)
        for word in ("if", "then", "not", "contains"):
            if isinstance(node.get(word), dict):
                walk(kind, node[word], current, f"{pointer}/{word}", path + (word,), seen)

    for kind, name in KINDS.items():
        walk(kind, docs[name], name, "", (), frozenset())
    return out


# -- the limits ztip.v2 reads, by function ---------------------------------------------------

def constant_names() -> list[str]:
    return [c["name"] for c in json.loads(CONSTANTS.read_text("utf-8"))["constants"]]


def code_places() -> dict[str, list[str]]:
    """Every function of ``ztip/v2`` (``module:function``, ``module:-`` for module level)
    that reads a constant of ``constants.json``, by constant. ``limits.py`` itself, which
    reads every one, is left out."""
    names = set(constant_names())
    found: dict[str, set] = {}
    for path in sorted(PACKAGE.glob("*.py")):
        if path.name == "limits.py":
            continue
        stack: list[str] = []

        class Visitor(ast.NodeVisitor):
            def _scoped(self, node):
                stack.append(node.name)
                self.generic_visit(node)
                stack.pop()
            visit_FunctionDef = visit_AsyncFunctionDef = visit_ClassDef = _scoped

            def _use(self, name):
                if name in names:
                    found.setdefault(name, set()).add(
                        f"{path.name}:{'.'.join(stack) or '-'}")

            def visit_Name(self, node):
                self._use(node.id)

            def visit_Attribute(self, node):
                self._use(node.attr)
                self.generic_visit(node)

            def visit_alias(self, node):
                self._use(node.name)

        Visitor().visit(ast.parse(path.read_text("utf-8")))
    return {k: sorted(v) for k, v in sorted(found.items())}


# -- building a value of exactly one size -------------------------------------------------------

def _definition_name(place: Place) -> str:
    """The name of the definition the bound belongs to: the last ``$defs`` entry of its
    pointer, else the member it is written on."""
    pointer = place.definition.split("#", 1)[1]
    parts = pointer.strip("/").split("/")
    if "$defs" in parts:
        return parts[parts.index("$defs") + 1]
    named = [p for p in parts if p not in ("properties", "items", "additionalProperties",
                                           "propertyNames", "anyOf") and not p.isdigit()]
    return named[-1] if named else place.kind


def _fill(old: str, n: int, pad: str = "x") -> str:
    return (old + pad * n)[:n]


def _repository_name(n: int) -> str:
    if n <= 2:
        return _fill("ex", n)
    owner = _fill("example-org", (n - 1) // 2)
    return owner + "/" + _fill("example-repo", n - 1 - len(owner))


def _uri(old: str, n: int) -> str:
    if n >= len(old) + 2:
        return old + "/" + "x" * (n - len(old) - 1)
    if n == len(old) + 1:
        return old + "x"
    if n >= len("https://a"):
        return "https://" + _fill("a", n - len("https://"))
    return _fill("https://", n)


def _git_ref(n: int) -> str:
    if n >= len("refs/x"):
        return "refs/" + _fill("heads/main", n - len("refs/"))
    return _fill("refs/", n)


def _path_pattern(n: int) -> str:
    if n <= 0:
        return ""
    parts = -(-(n + 1) // 256)
    letters = n - (parts - 1)
    sizes = [letters // parts + (1 if i < letters % parts else 0) for i in range(parts)]
    return "/".join(_fill("src", size) for size in sizes)


def _timestamp(old: str, n: int) -> str:
    base = old[:19]
    if n <= 20:
        return (base + "Z")[:n]
    digits = n - 21
    return base + "." + "0" * digits + "Z"


def sized_string(place: Place, old: str, n: int) -> str:
    """A string of exactly ``n`` characters for ``place``: in its form whenever the form
    allows that length, starting from ``old``."""
    name = _definition_name(place)
    if name in ("namePart", "gateId", "label", "eventKind"):
        return _fill(old, n, "x")
    if name == "gateIssuerId":
        if n < len("zti-gate:"):
            return "zti-gate:"[:n]
        return "zti-gate:" + _fill(old.split(":", 1)[1], n - len("zti-gate:"))
    if name == "repositoryName":
        return _repository_name(n)
    if name == "httpsUri":
        return _uri(old, n)
    if name == "gitRef":
        return _git_ref(n)
    if name == "pathPattern":
        return _path_pattern(n)
    if name == "numericId":
        return _fill(old, n, "0") if n <= len(old) else old + "0" * (n - len(old))
    if name == "timestamp":
        return _timestamp(old, n)
    if n > len(old):    # fixed sizes: hex, a nonce, a plane id, a key id, a key, an audience
        pad = "0" if re.fullmatch(r"[0-9a-fA-F:SHA256]*", old) else "A"
        return old + pad * (n - len(old))
    return old[:n]


# -- a case, its copies and its command line ----------------------------------------------------

LINES = ("enrollment", "completion", "witness", "acceptance")


def _replace(value: Any, old: Any, new: Any) -> Any:
    if isinstance(value, dict):
        return {k: _replace(v, old, new) for k, v in value.items()}
    if isinstance(value, list):
        return [_replace(v, old, new) for v in value]
    if type(value) is type(old) and value == old:
        return copy.deepcopy(new)
    return value


def contract_doc(case: dict) -> dict:
    return json.loads(case["contracts"][0])


def set_contract_doc(case: dict, doc: dict) -> None:
    data = (json.dumps(doc, indent=2) + "\n").encode()
    S._set_contract(case, data)


#: The command-line flags whose value is a copy of a value in the case.
FLAG_VALUES = (("--repository", S.REPO_NAME), ("--repository-uri", S.REPO_URI),
               ("--repository-id", S.REPO_ID), ("--plane-id", S.PLANE_ID))


def rename(case: dict, old: str, new: str, args: dict) -> None:
    """Every copy of the string ``old`` in the case (every line, the certificate's claims,
    the contract) and on the command line becomes ``new``."""
    if old == new:
        return
    for kind in LINES:
        if case.get(kind) is not None:
            case[kind] = _replace(case[kind], old, new)
    if case.get("certificate"):
        case["certificate"] = _replace(case["certificate"], old, new)
    set_contract_doc(case, _replace(contract_doc(case), old, new))
    for flag, value in FLAG_VALUES:
        if args.get(flag, value) == old:
            args[flag] = new
    if case.get("commit") == old:
        case["commit"] = new


def fix_derived(case: dict) -> None:
    """Values written from others: a level-1 issuer id from the gate id, and the run's
    address from the repository's address, the run id and the attempt."""
    enrollment = case.get("enrollment")
    completion = case["completion"]["predicate"]
    if enrollment is not None:
        completion["issuer"]["id"] = "zti-gate:" + enrollment["predicate"]["gate"]["id"]
    witness = case.get("witness")
    claims = (witness["predicate"]["claims"] if witness is not None
              else (case.get("certificate") or {}).get("claims"))
    source = completion.get("source")
    if claims is not None and isinstance(source, dict) and "runInvocationUri" in claims:
        claims["runInvocationUri"] = (f"{claims['sourceRepositoryUri']}/actions/runs/"
                                      f"{source['run']['id']}/attempts/"
                                      f"{source['run']['attempt']}")


# -- one place set to one size -------------------------------------------------------------------

def _route(place: Place) -> str:
    """The passing case a place is shown on: the first route whose receipt carries it."""
    path = place.path
    if place.kind == "witness":
        return "plane-witnessed"
    if place.kind == "acceptance" and path and path[1:2] == (ZTIP + "run",):
        return "plane-witnessed"
    if place.kind == "completion" and path[1:2] in (("source",),) or "anyOf1" in path:
        return "plane-witnessed"
    if place.kind == "contract" and (path[:1] == ("level2",)
                                     or path[:2] == ("repository", "ownerId")):
        return "plane-witnessed"
    return "level-1"


def _document(case: dict, kind: str, holder: dict) -> Any:
    if kind == "contract":
        return holder.setdefault("contract", contract_doc(case))
    if kind == "revocations":
        return holder["revocations"]
    return case[kind]


def _steps(place: Place) -> list:
    return [s for s in place.path if not s.startswith("anyOf")]


def _get(doc: Any, steps: list) -> Any:
    node = doc
    for step in steps:
        node = node[0] if step == "[]" else node[step]
    return node


#: Members a passing receipt leaves out, made in their form where a place needs them.
OPTIONAL = {"gitBlob": "0" * 40, "baseCommit": "0" * 40,
            "outputDigest": {"sha256": "0" * 64}}


def _ensure(doc: Any, steps: list) -> None:
    """Make every optional member on the way to a place, in its form."""
    node = doc
    for step in steps[:-1]:
        if step == "[]":
            node = node[0]
            continue
        if step not in node and step in OPTIONAL:
            node[step] = copy.deepcopy(OPTIONAL[step])
        node = node[step]
    last = steps[-1]
    if last not in ("[]", "*", "propertyNames") and isinstance(node, dict) \
            and last not in node and last in OPTIONAL:
        node[last] = copy.deepcopy(OPTIONAL[last])


def _parent(doc: Any, steps: list) -> tuple:
    """The object or list that holds the place, and the key of the place in it."""
    node = doc
    for step in steps[:-1]:
        node = node[0] if step == "[]" else node[step]
    last = steps[-1]
    return node, (0 if last == "[]" else last)


#: Members a digest set may carry beside the ones the documents name (other algorithms,
#: ignored, as in-toto requires of consumers).
OTHER_ALGORITHMS = ("sha384", "sha512", "sha3-256", "sha3-384", "sha3-512", "blake2b",
                    "blake2s", "md5", "sha224", "sha512-224")


def _objects(place: Place, node: dict, n: int) -> dict:
    """``node`` with exactly ``n`` members, its first member kept."""
    keys = list(node)
    name = _definition_name(place)
    if name == "versionMap":
        out = {k: node[k] for k in keys[:n]}
        i = 0
        while len(out) < n:
            out[f"component-{i}"] = f"1.0.{i}"
            i += 1
        return out
    out = {k: node[k] for k in keys[:n]}
    for algorithm in OTHER_ALGORITHMS:
        if len(out) >= n:
            break
        out.setdefault(algorithm, "0" * 64)
    return out


def _items(place: Place, case: dict, doc: Any, items: list, n: int, args: dict) -> list:
    """``items`` with exactly ``n`` entries for list places: the first ones kept and new ones
    made in the list's form (each different where the list's items are unique)."""
    key = (place.kind, "/".join(_steps(place)))
    base = list(items)
    if key == ("contract", "level2/allowedSigningRoutes"):     # the route's own first
        base.sort(key=lambda route: route != case["route"])
    if n <= len(base):
        return base[:n]
    out = list(base)
    i = 0
    while len(out) < n:
        if key in (("contract", "forbiddenPaths"), ("contract", "allowedPaths")):
            new = f"extra/path-{i}/**"
        elif key == ("enrollment", "predicate/repositories"):
            new = f"example-org/extra-repo-{i}"
        elif key == ("contract", "level2/signers/[]/digests"):
            new = S.sha256(f"signer digest {i}".encode())[:40]
        elif key == ("contract", "level2/signers"):
            new = {"uri": f"https://github.com/example-org/build-workflows/.github/workflows/"
                          f"extra-{i}.yml@refs/tags/v1", "digests": [base[0]["digests"][0]]}
        elif key == ("contract", "level2/triggers"):
            new = ([t for t in ("pull_request", "merge_group", "push", "workflow_dispatch")
                    if t not in out] + out)[0]
        elif key == ("contract", "level2/allowedSigningRoutes"):
            new = ([r for r in ("github", "plane-witnessed", "public-good") if r not in out]
                   + out)[0]
        elif key == ("revocations", "predicate/revoked"):
            new = {"keyId": "ed25519:SHA256:" + S.sha256(f"revoked key {i}".encode()),
                   "revokedOn": "2026-12-01T00:00:00Z", "reason": "retired"}
        else:
            new = copy.deepcopy(base[0]) if base else None
        out.append(new)
        i += 1
    return out


def _checks(case: dict, n: int) -> None:
    """The contract and the completion with the same ``n`` checks, every one passed."""
    contract = contract_doc(case)
    first = contract["checks"][:n]
    done = {c["id"]: c for c in case["completion"]["predicate"]["checks"]}
    checks, results = [], []
    for i in range(n):
        if i < len(first):
            item = first[i]
            result = done[item["id"]]
        else:
            definition = S.sha256(f"check definition {i}".encode())
            item = {"id": f"check-{i}", "definition": {"sha256": definition}}
            result = {"id": item["id"], "definition": {"digest": {"sha256": definition},
                                                       "annotations": {"source": "contract"}},
                      "result": "PASSED"}
        checks.append(item)
        results.append(result)
    contract["checks"] = checks
    set_contract_doc(case, contract)
    case["completion"]["predicate"]["checks"] = results


def _acceptance_failed_with(case: dict, codes: list) -> None:
    acceptance = case["acceptance"]["predicate"]
    acceptance["verificationResult"] = "FAILED"
    acceptance["verifiedLevels"] = ["FAILED"]
    acceptance[ZTIP + "reasonCodes"] = codes


def _failed_with(case: dict, codes: list) -> None:
    predicate = case["completion"]["predicate"]
    predicate["result"] = "FAILED"
    predicate["reasonCodes"] = codes
    predicate["checks"][-1]["result"] = "FAILED"
    _acceptance_failed_with(case, ["COMPLETION_FAILED"])


def revocation_statement() -> dict:
    return {"_type": "https://in-toto.io/Statement/v1",
            "subject": [{"digest": {"sha256": S.sha256(S.public(S.PLANE))}}],
            "predicateType": ZTIP + "revocations/v1",
            "predicate": {"plane": {"id": S.PLANE_ID}, "issuedOn": S.REVOCATIONS_ISSUED_ON,
                          "revoked": [{"keyId": "ed25519:SHA256:" + S.sha256(b"a retired key"),
                                       "revokedOn": "2026-12-01T00:00:00Z",
                                       "reason": "retired"}]}}


def set_size(place: Place, case: dict, args: dict, holder: dict, n: int, side: str) -> None:
    """Make the value at ``place`` exactly ``n`` in size (characters, items, members, or the
    number itself). At the bound every copy follows; past it only the place changes."""
    steps = _steps(place)
    key = (place.kind, "/".join(steps))
    if key == ("contract", "checks") and side != "at":
        contract = contract_doc(case)    # past the bound only the contract's list changes
        contract["checks"] = (contract["checks"] * n)[:n]
        set_contract_doc(case, contract)
        return
    if key in (("contract", "checks"), ("completion", "predicate/checks")):
        _checks(case, n)
        return
    if key == ("completion", "predicate/reasonCodes"):
        codes = sorted(__import__("ztip.v2.codes", fromlist=["x"]).ISSUER_REASON_CODES)
        _failed_with(case, (codes * 2)[:n])
        return
    if key == ("acceptance", f"predicate/{ZTIP}reasonCodes"):
        codes = sorted(__import__("ztip.v2.codes", fromlist=["x"]).ACCEPTANCE_REASON_CODES)
        _acceptance_failed_with(case, (codes * 2)[:n])
        return
    doc = _document(case, place.kind, holder)
    _ensure(doc, steps)
    if key == ("contract", "nonceLifetimeMinutes") and side == "at":
        # the nonce is used exactly at the end of its lifetime, too
        acceptance = case["acceptance"]["predicate"]
        verified = S.parse_time(acceptance["timeVerified"])
        acceptance[ZTIP + "nonceIssuedOn"] = (verified - __import__("datetime").timedelta(
            minutes=n)).strftime("%Y-%m-%dT%H:%M:%SZ")
    if place.keyword in ("minimum", "maximum"):
        node, last = _parent(doc, steps)
        if _chain_branch(place):
            # the chain's second branch: a seq above 0 with a previousDigest that is not the
            # genesis value, or its third: an era above 0 with one; at 0 (one under) no
            # branch holds
            node[last] = n
            node["previousDigest"] = {"sha256": S.sha256(b"ztip test only: a previous "
                                                         b"acceptance")}
            return
        if key == ("completion", "predicate/source/run/attempt") or \
                key == ("acceptance", f"predicate/{ZTIP}run/attempt"):
            if side == "at":
                case["completion"]["predicate"]["source"]["run"]["attempt"] = n
                case["acceptance"]["predicate"][ZTIP + "run"]["attempt"] = n
                return
        node[last] = n
        return
    if place.keyword in ("minItems", "maxItems"):
        node, last = _parent(doc, steps)
        node[last] = _items(place, case, doc, node[last], n, args)
        return
    if place.keyword in ("minProperties", "maxProperties"):
        node, last = _parent(doc, steps)
        node[last] = _objects(place, node[last], n)
        return
    # strings
    if steps[-1] == "propertyNames":
        table = _get(doc, steps[:-1])
        old = next(iter(table))
        new = sized_string(place, old, n)
        rebuilt = {(new if k == old else k): v for k, v in table.items()}
        table.clear()
        table.update(rebuilt)
        return
    if steps[-1] == "*":
        table = _get(doc, steps[:-1])
        if "version" in steps or "software" in steps:
            first = next(iter(table))
            table[first] = sized_string(place, table[first], n)
        else:
            table["sha512"] = "0" * n
        return
    node, last = _parent(doc, steps)
    old = node[last]
    if key == ("witness", "predicate/claims/runInvocationUri") and side == "at":
        claims = case["witness"]["predicate"]["claims"]
        suffix = len(claims["runInvocationUri"]) - len(claims["sourceRepositoryUri"])
        old_uri = claims["sourceRepositoryUri"]
        rename(case, old_uri, _uri(old_uri, n - suffix), args)
        return
    if _definition_name(place) == "gateIssuerId" and side == "at":
        gate = case["enrollment"]["predicate"]["gate"]["id"]
        rename(case, gate, _fill(gate, n - len("zti-gate:")), args)
        return
    new = sized_string(place, old, n)
    if side == "at" and place.kind not in ("revocations",):
        if place.kind == "contract":
            holder.pop("contract", None)
        rename(case, old, new, args)
        if place.kind == "contract" and contract_doc(case) == doc:
            node[last] = new
            set_contract_doc(case, doc)
    else:
        node[last] = new


def _signer(kind: str, case: dict) -> bytes:
    if kind in ("enrollment", "acceptance"):
        return S.PLANE
    if kind == "completion" and case["completion"]["predicate"]["repository"].get(
            "binding", {}).get("type") == "plane-enrollment":
        return S.GATE
    return S.WITNESS


def one_line_changed(place: Place, case: dict, n: int, side: str) -> bytes:
    """The passing receipt of ``case`` with only ``place``'s line changed, re-signed by its
    role's key: every digest that names the line stays the passing one."""
    import base64
    receipt = S.assemble(case)
    lines = receipt.split(b"\n")[:-1]
    kinds = [k for k in LINES if case.get(k) is not None]
    at = kinds.index(place.kind)
    statement = json.loads(base64.b64decode(json.loads(lines[at])["payload"]))
    view = {place.kind: statement, "route": case["route"]}
    if place.kind == "completion" and place.path[1:2] == ("checks",) and place.keyword in (
            "minItems", "maxItems"):
        node = statement["predicate"]["checks"]
        node[:] = (node * n)[:n]
    elif place.kind == "completion" and place.path[1:2] == ("reasonCodes",):
        codes = sorted(__import__("ztip.v2.codes", fromlist=["x"]).ISSUER_REASON_CODES)
        statement["predicate"]["reasonCodes"] = (codes * 2)[:n]
    elif place.kind == "acceptance" and place.path[1:2] == (ZTIP + "reasonCodes",):
        codes = sorted(__import__("ztip.v2.codes", fromlist=["x"]).ACCEPTANCE_REASON_CODES)
        statement["predicate"][ZTIP + "reasonCodes"] = (codes * 2)[:n]
    else:
        set_size(place, view, {}, {}, n, side)
    lines[at] = S.compact(S.envelope(S.render(statement), _signer(place.kind, case)))
    return b"".join(line + b"\n" for line in lines)


# Members the assembler writes itself when it links the lines: a size set on the case is lost,
# so the at-side sets it on the written line, before any later line takes its digest.
RELINKED = {("witness", ("subject", "[]", "digest")),
            ("completion", ("predicate", "repository", "binding", "digest"))}


def _relinked(place: "Place") -> bool:
    return place.keyword in ("minProperties", "maxProperties") and \
        (place.kind, tuple(place.path)) in RELINKED


def line_edit(place: "Place", case: dict, n: int, side: str):
    """An ``assemble`` edit that sets ``place`` on its written line and signs it again."""
    import base64

    def edit(line: bytes) -> bytes:
        statement = json.loads(base64.b64decode(json.loads(line)["payload"]))
        set_size(place, {place.kind: statement, "route": case["route"]}, {}, {}, n, side)
        return S.compact(S.envelope(S.render(statement), _signer(place.kind, case)))
    return edit


@dataclass
class Spec:
    """One generated vector: ``place`` set to ``size`` (``side`` is ``at``, ``over`` or
    ``under``), its expected verdict and codes."""
    id: str
    place: Place
    side: str
    size: int
    route: str
    fmt: str
    verdict: str
    codes: list
    why: str = ""
    shadowed: bool = False
    existing: bool = False

    def description(self) -> str:
        what = {"minLength": "characters", "maxLength": "characters", "minItems": "items",
                "maxItems": "items", "minProperties": "members", "maxProperties": "members",
                "minimum": "", "maximum": ""}[self.place.keyword]
        size = f"{self.size} {what}".strip()
        where = f"{self.route}: {self.place.text}"
        if self.side == "at":
            return (f"{where}, exactly at its bound ({size}), every copy of the value the "
                    "same: in its schema" + ("" if self.verdict != "ACCEPTED" else ", accepted")
                    + ("" if self.verdict == "ACCEPTED" else
                       f", and the verdict is {self.verdict} {', '.join(self.codes)}"))
        return (f"{where}, one past its bound ({size}), nothing else changed: out of its "
                f"schema, {', '.join(self.codes)}")

    def requirements(self) -> list[str]:
        if self.place.kind == "revocations":
            return ["R3"]
        if (self.place.kind, self.place.path[1:2]) == ("completion", ("reasonCodes",)) \
                and self.side == "at":
            return ["R0", "R21", "AR-3"]
        return ["R0"]

    def record(self) -> dict:
        return {"place": self.place.text, "definition": self.place.definition,
                "side": self.side, "size": self.size}

    def build(self, fmt: str | None = None) -> dict:
        fmt = fmt or self.fmt
        case = S.passing(self.route, fmt)
        args: dict = {}
        holder: dict = {}
        files: dict = {}
        if self.side != "at" and self.place.kind in LINES:
            # past the bound only this line changes, after every digest is linked
            return {"case": case, "receipt": one_line_changed(self.place, case, self.size,
                                                               self.side)}
        if self.place.kind == "revocations":
            holder["revocations"] = revocation_statement()
        set_size(self.place, case, args, holder, self.size, self.side)
        if "contract" in holder:
            set_contract_doc(case, holder.pop("contract"))
        fix_derived(case)
        checks = case["completion"]["predicate"].get("checks") or []
        if self.side == "at" and checks and "outputDigest" in checks[0]:
            # a kept output that matches, so the check's output is compared and holds
            output = b"check output\n"
            checks[0]["outputDigest"]["sha256"] = S.sha256(output)
            args["--check-output"] = [f"{checks[0]['id']}=out"]
            files["out"] = output
        if self.place.kind == "revocations":
            files["list"] = S.compact(S.envelope(S.render(holder["revocations"]),
                                                 S.PLANE)) + b"\n"
            args["--revocations"] = "list"
        built = {"case": case, "args": args}
        if _relinked(self.place):
            built["receipt"] = S.assemble(case, edit={self.place.kind: line_edit(
                self.place, case, self.size, self.side)})
        if files:
            built["files"] = files
        return built


_OBJECT_FORMAT = ("gitTree", "commit", "sourceRepositoryDigest", "baseCommit")

#: Bounds that no value in its form reaches: the form decides first (a pattern with a fixed
#: start, one fixed value, a closed list of names, a value written from others). The vector
#: at such a bound is the passing receipt, its value as short or as long as the form
#: allows, and a verifier off by one at the bound gives the same verdict on every receipt.
SHADOWED = {
    "completion-predicate-issuer-id-any-of0-min-length":
        "a level-1 issuer id is zti-gate: and a gate id, at least 10 characters",
    "completion-predicate-issuer-id-any-of1-min-length":
        "a level-2 issuer id is a signing workflow's address in its form, far longer",
    "completion-predicate-source-ref-min-length":
        "a source ref is a branch, tag or pull-request ref in its form",
    "witness-predicate-claims-source-repository-ref-min-length":
        "a source ref is a branch, tag or pull-request ref in its form",
    "acceptance-predicate-resource-uri-min-length":
        "the repository's address is an https URI in the command line's form",
    "contract-repository-uri-min-length":
        "the repository's address is an https URI in the command line's form",
    "witness-predicate-claims-source-repository-uri-min-length":
        "the repository's address is an https URI in the command line's form",
    "witness-predicate-claims-source-repository-uri-max-length":
        "the run's address (runInvocationUri, at most 2048 characters) is written from "
        "the repository's address and is longer",
    "acceptance-predicate-policy-uri-min-length":
        "a contract's address is an https URI in its form",
    "acceptance-predicate-input-attestations-item-uri-min-length":
        "a line's address is an https URI in its form",
    "acceptance-predicate-reason-codes-max-items":
        "the acceptance vocabulary has fewer codes, and each is listed at most once",
    "witness-predicate-token-issuer-min-length":
        "the token's issuer has one accepted value",
    "witness-predicate-token-issuer-max-length":
        "the token's issuer has one accepted value",
    "witness-predicate-claims-build-signer-uri-min-length":
        "a signing workflow's address is in its form, far longer",
    "contract-level2-signers-item-uri-min-length":
        "a signing workflow's address is in its form, far longer",
    "witness-predicate-claims-runner-environment-min-length":
        "the runner environment has one accepted value (github-hosted)",
    "witness-predicate-claims-runner-environment-max-length":
        "the runner environment has one accepted value (github-hosted)",
    "witness-predicate-claims-build-trigger-min-length":
        "a trigger is one of four names",
    "witness-predicate-claims-build-trigger-max-length":
        "a trigger is one of four names",
    "witness-predicate-claims-run-invocation-uri-min-length":
        "the run's address is written from the repository's address, the run id and the "
        "attempt, far longer",
}

#: Places whose bound only a P-256 key reaches (its 91-byte key, its 82-character id): the
#: vector at the bound is one written for the P-256 keys, a key in its form.
AT_VECTOR = {
    "enrollment-predicate-key-public-key-max-length": "pass-p256-level-1",
    "enrollment-predicate-key-key-id-max-length": "pass-p256-level-1",
    "witness-predicate-witness-key-id-max-length": "pass-p256-plane-witnessed",
    "revocations-predicate-revoked-item-key-id-max-length": "settled-p256-revoked-other-key",
}

#: Places shown at their bound on another route than :func:`_route` gives.
ROUTE_AT = {"acceptance-predicate-input-attestations-min-items": "public-good"}


def _format(place: Place, side: str) -> str:
    if _definition_name(place) == "gitObjectHex" and place.keyword == "maxLength" \
            and any(step in _OBJECT_FORMAT for step in place.path):
        return "sha256"
    return "sha1"


def sides(place: Place) -> list[tuple[str, int]]:
    if place.upper:
        return [("at", place.bound), ("over", place.bound + 1)]
    return [("at", place.bound), ("under", place.bound - 1)]


def schema_specs() -> list[Spec]:
    """Two vectors for every schema place: at its bound, and one past it."""
    specs = []
    for place in schema_places():
        for side, size in sides(place):
            fmt = _format(place, side)
            verdict, codes = expected(place, side, size)
            route = ROUTE_AT.get(place.slug, _route(place)) if side == "at" else _route(place)
            if side == "at" and place.slug in AT_VECTOR:
                specs.append(Spec(f"{AT_VECTOR[place.slug]}-{fmt}", place, side, size, route,
                                  fmt, "ACCEPTED", [], "", shadowed=False, existing=True))
                continue
            if side == "at" and place.slug in SHADOWED:
                specs.append(Spec(f"pass-{route}-{fmt}", place, side, size, route, fmt,
                                  "ACCEPTED", [], SHADOWED[place.slug], shadowed=True))
                continue
            if side == "at" and route != _route(place):
                specs.append(Spec(f"pass-{route}-{fmt}", place, side, size, route, fmt,
                                  "ACCEPTED", [], "", shadowed=False, existing=True))
                continue
            specs.append(Spec(f"limit-{place.slug}-{side}-{fmt}", place, side, size, route,
                              fmt, verdict, codes, ""))
    return specs


#: The code a value past a bound gives, by the document that carries it: a statement out of
#: its schema, a contract text out of its schema, a revocation list out of its schema (a list
#: that cannot be read revokes every key it could have named).
PAST_CODES = {"enrollment": ["STATEMENT_INVALID"], "completion": ["STATEMENT_INVALID"],
              "witness": ["STATEMENT_INVALID"], "acceptance": ["STATEMENT_INVALID"],
              "contract": ["CONTRACT_INVALID"], "revocations": ["KEY_REVOKED"]}


def _chain_branch(place: Place) -> bool:
    """The seq of the acceptance chain's branch above seq 0, or the era of its branch of a
    later era: the branches that are not the genesis."""
    return place.kind == "acceptance" and ZTIP + "chain" in place.path and (
        ("anyOf1" in place.path and place.path[-1:] == ("seq",))
        or ("anyOf2" in place.path and place.path[-1:] == ("era",)))


def expected(place: Place, side: str, size: int) -> tuple[str, list]:
    """The verdict and codes a vector at ``side`` of ``place`` must give."""
    if side != "at":
        return "REFUSED", PAST_CODES[place.kind]
    if _chain_branch(place):
        # a seq above 0 without the previous receipt, or seq 0 of a later era without the
        # break record that started it: the link is not checked (AR-20)
        return "PARTIAL", []
    if (place.kind, place.path[1:2]) == ("completion", ("reasonCodes",)):
        # a completion that lists reason codes failed: refused, and R21 takes the gate at its
        # word when it reports its enforcement was not continuous
        codes = sorted(__import__("ztip.v2.codes", fromlist=["x"]).ISSUER_REASON_CODES)
        listed = (codes * 2)[:size]
        return "REFUSED", ["COMPLETION_FAILED"] + (
            ["ENFORCEMENT_NOT_CONTINUOUS"] if "ENFORCEMENT_NOT_CONTINUOUS" in listed else [])
    return "ACCEPTED", []


# -- measuring a place in a built case ---------------------------------------------------------

def measure(place: Place, case: dict, contract: dict | None = None,
            revocations: dict | None = None) -> int | None:
    """The size of the value at ``place``: characters, items, members, or the number. None
    when the case does not carry the place."""
    doc = {"contract": contract, "revocations": revocations}.get(place.kind, case.get(place.kind))
    steps = _steps(place)
    try:
        if steps[-1] == "propertyNames":
            return len(next(iter(_get(doc, steps[:-1]))))
        if steps[-1] == "*":
            table = _get(doc, steps[:-1])
            if "version" in steps or "software" in steps:
                return len(next(iter(table.values())))
            others = [v for k, v in table.items() if k != "gitTree"]
            return max(len(v) for v in others) if others else None
        value = _get(doc, steps)
    except (KeyError, IndexError, TypeError, StopIteration):
        return None
    if place.keyword in ("minimum", "maximum"):
        return value
    return len(value)


def measure_built(place: Place, built: dict) -> int | None:
    """:func:`measure` on what a spec builds."""
    import base64
    case = built["case"]
    if "receipt" in built:
        lines = built["receipt"].split(b"\n")[:-1]
        kinds = [k for k in LINES if case.get(k) is not None]
        case = dict(case)
        for kind, line in zip(kinds, lines):
            case[kind] = json.loads(base64.b64decode(json.loads(line)["payload"]))
    contract = json.loads(case["contracts"][0])
    revocations = None
    if "list" in built.get("files", {}):
        line = json.loads(built["files"]["list"].split(b"\n")[0])
        revocations = json.loads(base64.b64decode(line["payload"]))
    return measure(place, case, contract, revocations)


# -- the ledger: every number of constants.json is a limit held on both sides, or says why not --

def _pairs(*stems: str) -> list[tuple[str, str]]:
    """``settled-limit-<stem>-at`` and its past side, ``-over`` or ``-under``."""
    return [(f"settled-limit-{s}-at", f"settled-limit-{s}-{'under' if s.endswith('first-year') else 'over'}")
            for s in stems]


_LINE_KINDS = ("enrollment", "completion", "witness", "acceptance")

#: The limits the code reads: the functions that read each (``module:function``; the
#: module's own level is left out) and the vectors that hold it, exactly at the limit and one
#: past it, by their names without the tree size.
CODE_LIMITS: dict[str, dict] = {
    "MAX_LINE_BYTES": {"sites": ["receipt.py:parse"],
                       "pairs": _pairs(*(f"max-line-bytes-{k}" for k in _LINE_KINDS))},
    "MAX_SIGNATURES": {"sites": ["receipt.py:envelope_shape_problem", "revocations.py:_read",
                                 "signatures.py:signatures_of"],
                       "pairs": _pairs(*(f"max-signatures-{k}" for k in _LINE_KINDS),
                                       "max-signatures-revocations")},
    "MAX_LINES": {"sites": ["receipt.py:over_caps"], "pairs": _pairs("max-lines")},
    "MAX_RECEIPT_BYTES": {"sites": ["command.py:gather", "receipt.py:over_caps",
                                    "receipt.py:parse"],
                          "pairs": _pairs("max-receipt-bytes")},
    "MAX_CONTRACT_BYTES": {"sites": ["command.py:gather", "model.py:ContractVersion.from_bytes"],
                           "pairs": _pairs("max-contract-bytes")},
    "MAX_REVOCATION_BYTES": {"sites": ["command.py:gather", "revocations.py:_read"],
                             "pairs": _pairs("max-revocation-bytes")},
    "MAX_KEY_FILE_BYTES": {"sites": ["command.py:_key", "signatures.py:load_public_key"],
                           "pairs": _pairs("max-key-file-bytes-plane",
                                           "max-key-file-bytes-witness")},
    "MAX_TRUSTED_ROOT_BYTES": {"sites": ["command.py:gather"],
                               "pairs": _pairs("max-trusted-root-bytes")},
    "MAX_OUTPUT_BYTES": {"sites": ["command.py:gather", "rules.py:r25_check_outputs"],
                         "pairs": _pairs("max-output-bytes")},
    "MAX_EXACT_INTEGER": {"sites": ["jsonio.py:_int"],
                          "pairs": _pairs("max-exact-integer-completion",
                                          "max-exact-integer-contract")},
    "MAX_DEPTH": {"sites": ["jsonio.py:_check", "jsonio.py:deeper_than", "schema.py:validate"],
                  "pairs": [("settled-depth-at-limit", "settled-depth-one-past"),
                            ("settled-depth-at-limit", "settled-depth-one-past-in-bundle")]},
    "MAX_FRACTION_DIGITS": {"sites": [], "pairs": _pairs("max-fraction-digits-now")},
    "CLOCK_SKEW_SECONDS": {"sites": [], "pairs": _pairs("clock-skew-seconds")},
    "DEFAULT_REVOCATION_MAX_AGE_DAYS": {"sites": [],
                                        "pairs": _pairs("default-revocation-max-age-days")},
    "MAX_REVOCATION_AGE_DAYS": {"sites": ["command.py:gather"],
                                "pairs": _pairs("max-revocation-age-days")},
    "MIN_REVOCATION_MAX_AGE_DAYS": {"sites": ["command.py:gather"], "pairs": [
        ("settled-limit-min-revocation-max-age-days-at",
         "settled-limit-min-revocation-max-age-days-under")]},
    "NOW_FIRST_YEAR": {"sites": [], "pairs": _pairs("now-first-year")},
    "NOW_LAST_YEAR": {"sites": [], "pairs": [("settled-cli-now-last-second-level-1",
                                              "settled-limit-now-last-year-over")]},
    "DEFAULT_NONCE_LIFETIME_MINUTES": {"sites": ["model.py:ContractTerms.from_document"],
                                       "pairs": _pairs("default-nonce-lifetime-minutes")},
    "MAX_NONCE_LIFETIME_MINUTES": {"sites": ["rules.py:_expired"], "pairs": [
        ("limit-contract-nonce-lifetime-minutes-maximum-at",
         "limit-contract-nonce-lifetime-minutes-maximum-over")]},
    "ALLOWED_LIVENESS_GAPS": {"sites": ["rules.py:r21_enforcement"], "pairs": [
        ("pass-level-1", "refuse-enforcement-not-continuous")]},
    "LEAF_SERIAL_MAX_BYTES": {"sites": ["leaf.py:read_leaf", "leaf.py:read_timestamp"], "pairs": [
        ("settled-certificate-der-serial-21-bytes-read", "settled-certificate-der-serial-22-bytes")]},
    "LEAF_ISSUER_MAX_NAMES": {"sites": ["leaf.py:_name"], "pairs": [
        ("settled-limit-leaf-issuer-max-names-at", "settled-certificate-der-issuer-nine-names")]},
    "LEAF_NAME_MAX_CHARACTERS": {"sites": [], "pairs": [
        ("settled-limit-leaf-name-max-characters-at",
         "settled-certificate-der-issuer-65-characters")]},
    "LEAF_KEY_ID_MAX_BYTES": {"sites": ["leaf.py:_extensions"], "pairs": [
        ("settled-limit-leaf-key-id-max-bytes-at",
         "settled-certificate-der-subject-key-identifier-65")]},
    "ECDSA_INTEGER_MAX_BYTES": {"sites": ["leaf.py:ecdsa_value"], "pairs": [
        ("settled-limit-ecdsa-integer-max-bytes-at",
         "settled-certificate-der-signature-integer-long")]},
    "ROOT_YEAR_FIRST": {"sites": ["certificates.py:root_time"], "pairs": [("settled-limit-root-year-first-at",
                                                "settled-trust-root-year-1969")]},
    "ROOT_YEAR_LAST": {"sites": ["certificates.py:root_time"], "pairs": _pairs("root-year-last")},
    "TIME_FRACTION_MAX_DIGITS": {"sites": [], "pairs": [
        ("settled-limit-time-fraction-max-digits-at", "settled-trust-root-fraction-10-digits")]},
    "REPOSITORY_MAX": {"sites": [], "pairs": [
        ("limit-completion-predicate-repository-name-max-length-at", "settled-limit-cli-repository-over")]},
    "HTTPS_URI_MAX": {"sites": [], "pairs": [
        ("limit-contract-repository-uri-max-length-at", "settled-limit-cli-repository-uri-over")]},
    "NUMERIC_ID_MAX_DIGITS": {"sites": [], "pairs": [
        ("limit-contract-repository-id-max-length-at",
         "settled-limit-cli-repository-id-over")]},
    "PUBLIC_KEY_BYTES": {"sites": ["keys.py:algorithm_of", "signatures.py:_pem_block_key",
                                   "signatures.py:key_id", "signatures.py:load_public_key"],
                         "pairs": [("pass-level-1", "settled-limit-public-key-bytes-key-file-under"),
                                   ("pass-level-1", "settled-limit-public-key-bytes-key-file-over")]},
    "SIGNATURE_BYTES": {"sites": ["signatures.py:verify"],
                        "pairs": [("pass-level-1", "settled-limit-signature-bytes-under"),
                                  ("pass-level-1", "settled-limit-signature-bytes-over")]},
    "P256_PUBLIC_KEY_BYTES": {"sites": ["keys.py:_p256_sizes", "signatures.py:_pem_block_key",
                                        "signatures.py:load_public_key"],
                              "pairs": [("pass-p256-level-1", "settled-p256-key-file-trailing-byte"),
                                        ("pass-p256-level-1", "settled-p256-key-file-point-only")]},
    "P256_COORDINATE_BYTES": {"sites": ["keys.py:_p256_sizes"],
                              "pairs": [("pass-p256-level-1", "settled-p256-key-file-trailing-byte"),
                                        ("pass-p256-level-1",
                                         "settled-p256-key-file-coordinate-at-prime")]},
    "P256_SIGNATURE_MAX_BYTES": {"sites": ["keys.py:_p256_sizes"],
                                 "pairs": [("settled-p256-signature-longest",
                                            "settled-p256-signature-longest-high-s")]},
    # Numbers that were written inside patterns and code.
    "GEN_TIME_FRACTION_MAX_DIGITS": {"sites": [], "pairs": [
        ("settled-limit-gen-time-fraction-max-digits-at",
         "settled-certificate-timestamp-fraction-ten-digits")]},
    "URI_HOST_MAX": {"sites": [], "pairs": _pairs("uri-host-max")},
    "URI_PORT_MAX_DIGITS": {"sites": [], "pairs": _pairs("uri-port-max-digits")},
    "PATH_SEGMENT_MAX": {"sites": [], "pairs": _pairs("path-segment-max")},
    # The key history (C5).
    "MAX_KEY_HISTORY_BYTES": {"sites": ["command.py:gather", "keyhistory.py:_read"],
                              "pairs": _pairs("max-key-history-bytes")},
    "MAX_KEY_CHANGES": {"sites": ["keyhistory.py:_read"], "pairs": _pairs("max-key-changes")},
    "MAX_KEY_HISTORY_TOTAL_BYTES": {"sites": ["keyhistory.py:_read"],
                                    "pairs": _pairs("max-key-history-total-bytes")},
    "MAX_KEY_HISTORY_TOTAL_LINES": {"sites": ["keyhistory.py:_read"],
                                    "pairs": _pairs("max-key-history-total-lines")},
    # The chain (C1): seq 0 is the genesis, and holds without a previous receipt.
    "GENESIS_SEQ": {"sites": ["rules.py:chain_of", "rules.py:era_start_fault",
                             "rules.py:r32_chain_link"], "pairs": [
        ("settled-chain-genesis-accepted", "settled-chain-link-not-checked"),
        ("settled-chain-genesis-accepted", "settled-chain-seq-negative")]},
}

#: Limits the schemas hold: each names the schema places it bounds, by a part of their names
#: when its value is shared with another limit; every such place has its two vectors.
SCHEMA_LIMITS: dict[str, tuple[str, ...]] = {
    "MAX_CHECKS": ("checks",), "MAX_PATH_PATTERNS": ("paths",),
    "MAX_REPOSITORIES": ("repositories",), "MAX_SIGNERS": ("signers",),
    "MAX_SIGNER_DIGESTS": ("signers-item-digests",), "MAX_ISSUER_CODES": ("reason-codes",),
    "MAX_ACCEPTANCE_CODES": ("reason-codes",), "MAX_SOFTWARE_ENTRIES": ("software",),
    "MAX_DIGEST_ALGORITHMS": ("digest",), "MAX_DIGEST_LENGTH": ("member",),
    "MAX_REVOKED_KEYS": ("revoked",), "SHA1_HEX_LENGTH": (), "SHA256_HEX_LENGTH": (),
    "NAME_PART_MAX": (), "GATE_ID_MAX": ("gate",), "REPOSITORY_MAX": ("repository",),
    "EVENT_KIND_MAX": ("trigger",), "LABEL_MAX": ("version", "software-member"),
    "HTTPS_URI_MAX": ("uri",), "PATH_PATTERN_MAX": ("paths",), "GIT_REF_MAX": ("ref",),
    "MAX_NONCE_LIFETIME_MINUTES": ("nonce-lifetime",), "MIN_LENGTH": (),
    "NUMERIC_ID_MAX_DIGITS": ("id",), "FIRST_ISSUER_PROFILE": ("profile",),
    "TIME_MAX_CHARACTERS": (), "RUN_ATTEMPT_MAX": ("attempt",),
}

#: The numbers of constants.json that are no limit a verifier holds, and why.
NOT_LIMITS: dict[str, str] = {
    "GENESIS_HEX_DIGIT": "the one hex digit of the genesis value: AC-1's sentence states it and "
                         "every chain vector's genesis link holds it",
    **{name: "an exit status: the exit table's tests and every vector's exitCode hold it"
       for name in ("EXIT_ACCEPTED", "EXIT_REFUSED", "EXIT_BAD_INPUT", "EXIT_INCOMPLETE",
                    "EXIT_PARTIAL", "EXIT_INTERNAL_ERROR", "EXIT_NEVER_GIVEN",
                    "INTERPRETER_FLUSH_EXIT", "INTERPRETER_START_EXIT")},
    **{name: "the conformance runner's own bound: tests/test_v2_conformance.py holds it"
       for name in ("RUNNER_MAX_OUTPUT_BYTES", "RUNNER_MAX_ERROR_BYTES",
                    "RUNNER_DEFAULT_TIMEOUT_SECONDS", "RUNNER_MAX_TIMEOUT_SECONDS",
                    "RUNNER_DEFAULT_TOTAL_SECONDS", "RUNNER_MAX_TOTAL_SECONDS",
                    "RUNNER_MAX_JOBS", "EXAMPLE_JOBS")},
    **{name: "a bound of the text report, not of what is judged: the display tests and every "
             "display vector hold it"
       for name in ("MAX_SHOWN", "REPORT_WIDTH", "TERMINAL_COLUMNS", "RULE_DETAIL_MAX")},
    **{name: "a character or byte the documents name, not a size"
       for name in ("LINE_FEED", "CARRIAGE_RETURN", "BYTE_ORDER_MARK", "PRINTABLE_ASCII_FIRST",
                    "VISIBLE_ASCII_FIRST", "PRINTABLE_ASCII_LAST", "NOTE_EM_DASH",
                    "NOTE_EM_DASH_BYTE_1", "NOTE_EM_DASH_BYTE_2", "NOTE_EM_DASH_BYTE_3",
                    "NEXT_LINE", "UTF8STRING_TAG")},
    **{name: "a size of a fixed form (a key, a digest, a signature's half): its encodings are "
             "held by the schemas' fixed lengths and the key and signature vectors"
       for name in ("NONCE_BYTES", "SIGNATURE_HALF_BYTES", "SHA1_BYTES", "HASH_BYTES",
                    "HEX_DIGEST_CHARACTERS", "NOTE_KEY_HINT_BYTES", "PEM_LINE_CHARACTERS",
                    "WHOLE_NUMBER_BITS", "BASE64_QUANTUM")},
    **{name: "a count of a closed list the documents give whole (routes, triggers, byte order "
             "marks, refused encodings, line kinds): each member has its vector"
       for name in ("SIGNING_ROUTES", "DEFAULT_TRIGGERS", "BOM_ENCODINGS",
                    "SMALL_ORDER_ENCODING_COUNT", "LEVEL_1_RECEIPT_LINES", "DUPLICATE")},
    **{name: "a size the documents report about real files or real use, not a limit"
       for name in ("LARGEST_COMPLETION_LINE_BYTES", "LARGEST_CONTRACT_BYTES",
                    "LARGEST_REVOCATION_LIST_BYTES", "REAL_TRUSTED_ROOT_MIN_BYTES",
                    "REAL_TRUSTED_ROOT_MAX_BYTES", "GITHUB_MATRIX_JOBS")},
    "KEY_HISTORY_TOTAL_ERAS": "why the whole key history's caps have their values: the "
                              "histories of that many eras at their cap; the caps themselves "
                              "(MAX_KEY_HISTORY_TOTAL_BYTES, MAX_KEY_HISTORY_TOTAL_LINES) have "
                              "their vectors",
    "ENROLLMENT_VALIDITY_DAYS": "the plane's default when it enrolls a key; the verifier reads "
                                "validFrom and validUntil (R3), whose vectors hold them",
    "REVOCATION_LIST_INTERVAL_DAYS": "how often a plane serves a list; the verifier holds the "
                                     "list's age (DEFAULT_REVOCATION_MAX_AGE_DAYS)",
    "UTC_TIME_YEAR_FIRST": "the DER UTCTime form's own range (RFC 5280): the validity-century "
                           "vector holds the reading",
    "UTC_TIME_YEAR_LAST": "the DER UTCTime form's own range (RFC 5280): the validity-century "
                          "vector holds the reading",
}


def schema_limit_places(name: str, value: int) -> list[Place]:
    """The schema places a limit of :data:`SCHEMA_LIMITS` bounds: those whose bound is its value
    (a length for characters, a count of items or members, a number) and whose name holds one
    of its hints."""
    hints = SCHEMA_LIMITS[name]
    found = []
    for place in schema_places():
        if place.bound != value:
            continue
        if hints and not any(h in place.slug for h in hints):
            continue
        found.append(place)
    return found
