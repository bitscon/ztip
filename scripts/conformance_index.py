"""The ZTIP 2.0 conformance index: every normative statement in ``docs/v2``, its
identifier, and the tests and vectors that prove it.

How a statement is found (``docs/v2/conformance.md`` says the same in words):

* a sentence holding a BCP 14 key word in capitals (``MUST``, ``MUST NOT``,
  ``SHOULD``, ``SHOULD NOT``, ``SHALL``, ``SHALL NOT``, ``REQUIRED``,
  ``RECOMMENDED``, ``NOT RECOMMENDED``), outside code spans and outside text in
  double quotes (a quotation of another specification). It carries its
  identifier, ``[XX-n]``, right after it;
* a numbered rule: a row of the rule table in ``acceptance-rules.md`` (``| R7 |``).
  Its identifier is the rule id.

The words ``must``, ``should`` and ``shall`` in lower case never appear in
``docs/v2``, so whether a sentence is normative is never a guess.

Tests name the identifiers they prove with ``@pytest.mark.requirement("ID", ...)``;
vectors with ``requirements`` in ``vectors/v2/manifest.json``. The index
(``docs/v2/conformance-index.json``) is written from the documents, the test
markers and the manifest by ``scripts/build-conformance-index.py``, which also
checks everything below in ``--check`` mode:

* every normative statement has exactly one identifier, every identifier is on a
  normative statement, and no identifier is used twice;
* the index is what the documents say: a changed normative sentence changes its
  hash (``sha256``) and fails the check until the index is written again;
* every identifier has at least one test or vector; every test marker and every
  vector names identifiers that exist; every named vector is normative;
* every refusal the code can raise is registered (:func:`refusal_problems`): a
  rule's function names only the codes its entry in ``ztip.v2.rules.RULES`` carries,
  no module names a reason code that no rule registers, and no refusal carries a
  code written as text;
* every rule and reason code in the code is in the documents, and the reverse:
  the rule table's ids and codes against ``ztip.v2.rules.RULES``, the acceptance
  vocabulary against ``ztip.v2.codes``, the issuer vocabulary against the table in
  ``completion-v1.md``.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCS = REPO_ROOT / "docs" / "v2"
TESTS = REPO_ROOT / "tests"
MANIFEST = REPO_ROOT / "vectors" / "v2" / "manifest.json"
INDEX = DOCS / "conformance-index.json"
PACKAGE = REPO_ROOT / "ztip" / "v2"

#: Document prefixes of identifiers. A new document gets a new prefix here.
PREFIXES = {
    "receipt-file.md": "RF",
    "completion-v1.md": "CO",
    "acceptance-v1.md": "AC",
    "acceptance-rules.md": "AR",
    "contract-terms-v1.md": "CT",
    "gate-key-v1.md": "GK",
    "witness-v1.md": "WI",
    "revocations-v1.md": "RV",
    "identifiers.md": "ID",
    "verifier.md": "VF",
    "conformance.md": "CF",
}
KEYWORDS = re.compile(r"\b(MUST NOT|MUST|SHOULD NOT|SHOULD|SHALL NOT|SHALL|NOT RECOMMENDED|"
                      r"RECOMMENDED|REQUIRED)\b")
LOWER = re.compile(r"\b([Mm]ust|[Ss]hould|[Ss]hall)\b")
TAG = re.compile(r"\[([A-Z]{2}-[0-9]+)\]")
RULE_ROW = re.compile(r"^\| (R[0-9]+(?:\.signature)?) \|")
CODE_SPAN = re.compile(r"`[^`]*`")
QUOTED = re.compile("\"[^\"]*\"|\u201c[^\u201d]*\u201d")
SENTENCE_END = re.compile(r"(?<=[.!?:])\s+(?=[A-Z\[`*\"(_])")
CODE_NAME = re.compile(r"`([A-Z][A-Z0-9_]{2,})`")
RULE_REF = re.compile(r"\bR[0-9]+(?:\.signature)?\b")


@dataclass
class Statement:
    id: str | None
    document: str
    section: str
    text: str
    kind: str                       # "rule" or the strongest key word
    rules: list = field(default_factory=list)
    codes: list = field(default_factory=list)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.text.encode("utf-8")).hexdigest()


@dataclass
class Problem:
    where: str
    what: str

    def __str__(self) -> str:
        return f"{self.where}: {self.what}"


def _anchor(heading: str) -> str:
    """GitHub's anchor for a heading."""
    text = heading.strip().lower()
    text = re.sub(r"[^a-z0-9 _-]", "", text)
    return text.replace(" ", "-")


def _visible(text: str) -> str:
    """``text`` without code spans and quotations, where key words do not count."""
    return QUOTED.sub(" ", CODE_SPAN.sub(" ", text))


def _normal(text: str) -> str:
    return " ".join(TAG.sub(" ", text).split())


def units(path: Path):
    """The units of a Markdown document: (section anchor, kind, text, first line).
    A unit is a table row, a list item with its continuation lines, a paragraph
    or a heading; fenced code is skipped."""
    section = ""
    lines = path.read_text("utf-8").split("\n")
    fenced = False
    current: list[str] = []
    kind = None
    start = 0

    def flush():
        nonlocal current, kind
        if current:
            yield section, kind, " ".join(s.strip() for s in current), start
        current, kind = [], None

    for number, line in enumerate(lines, start=1):
        if line.startswith("```"):
            yield from flush()
            fenced = not fenced
            continue
        if fenced:
            continue
        stripped = line.strip()
        if not stripped:
            yield from flush()
            continue
        if stripped.startswith("#"):
            yield from flush()
            heading = stripped.lstrip("#").strip()
            yield section, "heading", heading, number
            section = _anchor(heading)
            continue
        if stripped.startswith("|"):
            yield from flush()
            yield section, "row", stripped, number
            continue
        marker = re.match(r"^(- |\* |[0-9]+\. )", stripped)
        if marker:
            yield from flush()
            current, kind, start = [stripped[marker.end():]], "item", number
            continue
        if kind is None:
            current, kind, start = [stripped], "paragraph", number
        else:
            current.append(stripped)
    yield from flush()


def sentences(text: str) -> list[tuple[str, list[str]]]:
    """The sentences of a unit, each with the tags written right after it."""
    masked = CODE_SPAN.sub(lambda m: "x" * len(m.group(0)), text)
    cuts = [0]
    for match in SENTENCE_END.finditer(masked):
        # Never inside a quotation: an odd number of quote marks before the cut.
        if masked[:match.start()].count('"') % 2 == 0:
            cuts.append(match.end())
    cuts.append(len(text))
    pieces = [text[a:b] for a, b in zip(cuts, cuts[1:])]
    out: list[tuple[str, list[str]]] = []
    for piece in pieces:
        leading = []
        rest = piece
        while True:
            match = re.match(r"^\s*\[([A-Z]{2}-[0-9]+)\]\s*", rest)
            if not match:
                break
            leading.append(match.group(1))
            rest = rest[match.end():]
        if leading and out:
            out[-1][1].extend(leading)
        elif leading:
            out.append(("", leading))
        if rest.strip():
            inner = TAG.findall(rest)
            body = rest
            trailing = []
            # A tag at the very end of the piece (before a table pipe) belongs to it.
            while True:
                match = re.search(r"\s*\[([A-Z]{2}-[0-9]+)\]\s*(\|?\s*)$", body)
                if not match:
                    break
                trailing.insert(0, match.group(1))
                body = body[:match.start()] + match.group(2)
            if len(inner) != len(trailing):
                out.append((body, trailing + ["<inside>"]))
            else:
                out.append((body, trailing))
    return out


def _codes_in(text: str, vocabulary: set) -> list[str]:
    return sorted({c for c in CODE_NAME.findall(text) if c in vocabulary})


def extract(docs: Path = DOCS, vocabulary: set | None = None):
    """Every normative statement in ``docs`` and every problem with how they are
    marked: (statements, problems). Every file under ``docs`` is read, whatever its
    extension or folder, except the index itself."""
    vocabulary = vocabulary or set()
    statements: list[Statement] = []
    problems: list[Problem] = []
    for path in sorted(p for p in docs.rglob("*") if p.is_file()):
        # Every file under the documents is read, whatever its extension or folder.
        # Only the index itself is left out: it is this tool's own data.
        name = path.relative_to(docs).as_posix()
        if name == INDEX.name:
            continue
        prefix = PREFIXES.get(name)
        try:
            found = list(units(path))
        except UnicodeDecodeError:
            problems.append(Problem(f"docs/v2/{name}", "is not UTF-8 text: the scan cannot "
                                                       "read it for normative statements"))
            continue
        for section, kind, text, line in found:
            where = f"docs/v2/{name}:{line}"
            visible = _visible(text)
            for match in LOWER.finditer(visible):
                problems.append(Problem(where, f"'{match.group(0)}' in lower case: write the "
                                               "key word in capitals with an identifier, or "
                                               "reword the sentence"))
            if kind == "heading":
                if KEYWORDS.search(visible):
                    problems.append(Problem(where, "a key word in a heading"))
                continue
            rule = RULE_ROW.match(text) if name == "acceptance-rules.md" else None
            if rule and section == "the-rules":
                cells = [c.strip() for c in text.strip("|").split("|")]
                codes = sorted(set(re.findall(r"`([A-Z][A-Z0-9_]+)`", cells[2]))) \
                    if len(cells) > 2 else []
                if TAG.search(text):
                    problems.append(Problem(where, "a rule row carries its rule id; no tag"))
                statements.append(Statement(rule.group(1), name, section, _normal(text), "rule",
                                            [rule.group(1)], codes))
                continue
            for sentence, tags in sentences(text):
                body = _visible(sentence)
                keyword = KEYWORDS.search(body)
                if "<inside>" in tags:
                    problems.append(Problem(where, "a tag inside a sentence: put it right "
                                                   "after the sentence it marks"))
                    tags = [t for t in tags if t != "<inside>"]
                if keyword and not tags:
                    problems.append(Problem(where, "a normative sentence without an "
                                                   f"identifier: {_normal(sentence)[:100]}"))
                    continue
                if tags and not keyword:
                    problems.append(Problem(where, f"identifier {', '.join(tags)} on a "
                                                   "sentence without a key word"))
                    continue
                if len(tags) > 1:
                    problems.append(Problem(where, f"one sentence, several identifiers: "
                                                   f"{', '.join(tags)}"))
                if not tags:
                    continue
                ident = tags[0]
                if prefix is None or not ident.startswith(prefix + "-"):
                    problems.append(Problem(where, f"identifier {ident} does not use this "
                                                   f"document's prefix {prefix}"))
                words = KEYWORDS.findall(body)
                strongest = next(w for w in ("MUST NOT", "MUST", "SHALL NOT", "SHALL",
                                             "REQUIRED", "SHOULD NOT", "SHOULD",
                                             "NOT RECOMMENDED", "RECOMMENDED") if w in words)
                statements.append(Statement(ident, name, section, _normal(sentence), strongest,
                                            sorted(set(RULE_REF.findall(sentence))),
                                            _codes_in(sentence, vocabulary)))
    seen: dict[str, Statement] = {}
    for statement in statements:
        if statement.id in seen:
            problems.append(Problem(f"docs/v2/{statement.document}",
                                    f"identifier {statement.id} is used twice"))
        seen[statement.id] = statement
    return statements, problems


# -- what names an identifier: test markers and vectors ------------------------------------

def test_markers(tests: Path = TESTS) -> dict[str, list[str]]:
    """``{test id: [identifiers]}`` from ``@pytest.mark.requirement(...)``, read from the
    source of every test module (never imported)."""
    found: dict[str, list[str]] = {}
    for path in sorted(tests.glob("test_*.py")):
        tree = ast.parse(path.read_text("utf-8"))
        for node in tree.body:
            targets = []
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                targets = [(node.name, node.decorator_list)]
            elif isinstance(node, ast.ClassDef):
                targets = [(f"{node.name}::{f.name}", f.decorator_list + node.decorator_list)
                           for f in node.body if isinstance(f, ast.FunctionDef)]
            for name, decorators in targets:
                if not name.split("::")[-1].startswith("test"):
                    continue
                for decorator in decorators:
                    if isinstance(decorator, ast.Call) and \
                            ast.unparse(decorator.func) == "pytest.mark.requirement":
                        ids = []
                        for arg in decorator.args:
                            if not (isinstance(arg, ast.Constant) and isinstance(arg.value, str)):
                                raise ValueError(f"{path.name}::{name}: requirement ids "
                                                 "must be string literals")
                            ids.append(arg.value)
                        found.setdefault(f"tests/{path.name}::{name}", []).extend(ids)
    return found


def vector_requirements(manifest: Path = MANIFEST) -> tuple[dict[str, list[str]], dict]:
    data = json.loads(manifest.read_text("utf-8"))
    named = {}
    normative = {}
    for vector in data["vectors"]:
        named[vector["id"]] = list(vector.get("requirements", []))
        normative[vector["id"]] = bool(vector.get("normative"))
    return named, normative


# -- code against documents ---------------------------------------------------------------

def _issuer_codes_in_docs(docs: Path) -> set[str]:
    text = (docs / "completion-v1.md").read_text("utf-8")
    part = text.split("## Issuer reason codes", 1)[1].split("\n## ", 1)[0]
    return set(re.findall(r"^\| `([A-Z][A-Z0-9_]+)` \|", part, re.M))


def code_problems(statements: list[Statement], docs: Path = DOCS) -> list[Problem]:
    sys.path.insert(0, str(REPO_ROOT))
    from ztip.v2 import codes as C
    from ztip.v2 import rules as R

    problems = []
    rows = {s.id: s for s in statements if s.kind == "rule"}
    in_code = {rule.id: set(rule.codes) for rule in R.RULES}
    for rule_id in sorted(set(in_code) - set(rows)):
        problems.append(Problem("acceptance-rules.md", f"rule {rule_id} is in the code and "
                                                       "not in the rule table"))
    for rule_id in sorted(set(rows) - set(in_code)):
        problems.append(Problem("acceptance-rules.md", f"rule {rule_id} is in the rule table "
                                                       "and not in the code"))
    if set(R.RULE_IDS) != set(in_code):
        problems.append(Problem("ztip/v2/rules.py", "RULE_IDS and RULES disagree"))
    for rule_id in sorted(set(rows) & set(in_code)):
        documented = set(rows[rule_id].codes)
        if documented != in_code[rule_id]:
            problems.append(Problem("acceptance-rules.md",
                                    f"rule {rule_id}: codes in the table "
                                    f"{sorted(documented)} are not the code's "
                                    f"{sorted(in_code[rule_id])}"))
    documented = set().union(*(set(s.codes) for s in rows.values())) if rows else set()
    verdict_only = {C.COMPLETION_FAILED}
    text = (docs / "acceptance-rules.md").read_text("utf-8")
    for code in sorted(verdict_only):
        if f"`{code}` is not a rule's code" not in " ".join(text.split()):
            problems.append(Problem("acceptance-rules.md",
                                    f"{code} is the verdict's own code and is not stated"))
    documented |= verdict_only
    acceptance = set(C.ACCEPTANCE_REASON_CODES)
    for code in sorted(acceptance - documented):
        problems.append(Problem("acceptance-rules.md", f"acceptance code {code} is in the "
                                                       "code and in no rule of the table"))
    for code in sorted(documented - acceptance):
        problems.append(Problem("acceptance-rules.md", f"acceptance code {code} is in the "
                                                       "table and not in the code"))
    issuer_docs = _issuer_codes_in_docs(docs)
    issuer = set(C.ISSUER_REASON_CODES)
    for code in sorted(issuer ^ issuer_docs):
        where = "the code" if code in issuer else "completion-v1.md"
        problems.append(Problem("completion-v1.md", f"issuer code {code} is only in {where}"))
    return problems


# -- every refusal is registered ---------------------------------------------------------

#: The verdict's own code. No rule registers it; acceptance-rules.md says so.
VERDICT_ONLY = ("COMPLETION_FAILED",)


def _assigns(statement: ast.AST, name: str) -> bool:
    if isinstance(statement, ast.AnnAssign):
        targets = [statement.target]
    elif isinstance(statement, ast.Assign):
        targets = statement.targets
    else:
        return False
    return any(isinstance(target, ast.Name) and target.id == name for target in targets)


def _named(node: ast.AST) -> str | None:
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return None


def _rules_register(tree: ast.AST, names: set) -> tuple[dict, dict]:
    """Read the ``RULES`` table from the source of rules.py: the code names each rule
    registers, and the rule each rule function belongs to."""
    registered: dict = {}
    owner: dict = {}
    for statement in tree.body:
        if not _assigns(statement, "RULES") or statement.value is None:
            continue
        for call in ast.walk(statement.value):
            if not (isinstance(call, ast.Call) and _named(call.func) == "Rule"
                    and len(call.args) >= 3 and isinstance(call.args[0], ast.Constant)):
                continue
            rule_id = call.args[0].value
            registered[rule_id] = {_named(n) for n in ast.walk(call.args[1])} & names
            function = _named(call.args[2])
            if function is not None:
                owner[function] = rule_id
    return registered, owner


def refusal_problems(package: Path = PACKAGE) -> list[Problem]:
    """Every refusal the code can raise is registered.

    The register is the ``RULES`` table of ``ztip/v2/rules.py``: each rule with the
    reason codes it may refuse with (:func:`code_problems` holds that table to the
    rule table of the documents). This reads the source of every module in
    ``package`` and reports

    * a rule's function that names a reason code its rule does not register;
    * a reason code named anywhere that no rule registers (the verdict's own code
      apart);
    * a refusal whose code is written as text in a ``_refuse(...)`` call: a code is
      named through ``ztip.v2.codes``, or it is in no vocabulary at all.

    It reads names, so a code a function only computes (taken from a list another
    function returned) is seen where it is named, not where it is raised.
    """
    sys.path.insert(0, str(REPO_ROOT))
    from ztip.v2 import codes as C

    vocabulary_values = set(C.ACCEPTANCE_REASON_CODES) | set(VERDICT_ONLY)
    names = {name for name, value in vars(C).items()
             if name.isupper() and isinstance(value, str) and value in vocabulary_values}
    trees = {path.name: ast.parse(path.read_text("utf-8"))
             for path in sorted(package.glob("*.py")) if path.name != "codes.py"}
    registered, owner = _rules_register(trees.get("rules.py", ast.Module([], [])), names)
    if not registered:
        return [Problem("ztip/v2/rules.py", "no RULES table was found: the refusals "
                                            "cannot be checked")]
    everywhere = set().union(*registered.values())
    problems = []
    for module, tree in trees.items():
        where = f"ztip/v2/{module}"
        for statement in tree.body:
            if _assigns(statement, "RULES"):
                continue
            function = statement.name if isinstance(
                statement, (ast.FunctionDef, ast.AsyncFunctionDef)) else None
            rule_id = owner.get(function) if module == "rules.py" else None
            for node in ast.walk(statement):
                name = _named(node)
                if name in names:
                    if rule_id is not None and name not in registered[rule_id]:
                        problems.append(Problem(where, (
                            f"line {node.lineno}: {function} is rule {rule_id} and names "
                            f"{name}, which {rule_id} does not register in RULES")))
                    elif name not in everywhere and name not in VERDICT_ONLY:
                        problems.append(Problem(where, (
                            f"line {node.lineno}: {name} is named here and no rule "
                            "registers it in RULES")))
                if isinstance(node, ast.Call) and _named(node.func) == "_refuse":
                    given = node.args[1] if len(node.args) > 1 else next(
                        (k.value for k in node.keywords if k.arg == "codes"), None)
                    parts = given.elts if isinstance(given, (ast.List, ast.Tuple, ast.Set)) \
                        else [given]
                    for part in parts:
                        if isinstance(part, ast.Constant) and isinstance(part.value, str):
                            problems.append(Problem(where, (
                                f"line {node.lineno}: a refusal with the code "
                                f"{part.value!r} written as text: name it through "
                                "ztip.v2.codes so that it is registered")))
    return problems


# -- the index ---------------------------------------------------------------------------

def vocabulary() -> set[str]:
    sys.path.insert(0, str(REPO_ROOT))
    from ztip.v2 import codes as C
    return set(C.ACCEPTANCE_REASON_CODES) | set(C.ISSUER_REASON_CODES)


def build(docs: Path = DOCS, tests: Path = TESTS, manifest: Path = MANIFEST):
    """The index document and every problem found: (index, problems)."""
    statements, problems = extract(docs, vocabulary())
    problems += code_problems(statements, docs)
    problems += refusal_problems()
    markers = test_markers(tests)
    vectors, normative = vector_requirements(manifest)
    ids = {s.id for s in statements}
    by_id: dict[str, dict] = {s.id: {"tests": [], "vectors": []} for s in statements}
    for test, named in sorted(markers.items()):
        for ident in named:
            if ident not in ids:
                problems.append(Problem(test, f"names identifier {ident}, which does not "
                                              "exist"))
            else:
                by_id[ident]["tests"].append(test)
    for vector, named in sorted(vectors.items()):
        for ident in named:
            if ident not in ids:
                problems.append(Problem(f"vector {vector}", f"names identifier {ident}, "
                                                            "which does not exist"))
            elif not normative[vector]:
                problems.append(Problem(f"vector {vector}", "is not normative and cannot "
                                                            f"prove {ident}"))
            else:
                by_id[ident]["vectors"].append(vector)
    entries = []
    for s in statements:
        proof = by_id[s.id]
        if not proof["tests"] and not proof["vectors"]:
            problems.append(Problem(s.id, "no test or vector proves it"))
        entries.append({
            "id": s.id,
            "document": f"docs/v2/{s.document}",
            "location": f"docs/v2/{s.document}#{s.section}",
            "kind": s.kind,
            "rules": s.rules,
            "codes": s.codes,
            "text": s.text,
            "sha256": s.sha256,
            "vectors": sorted(set(proof["vectors"])),
            "tests": sorted(set(proof["tests"])),
        })
    index = {
        "note": ("ZTIP 2.0 conformance index, written by scripts/build-conformance-index.py "
                 "from docs/v2, the requirement markers of the tests and "
                 "vectors/v2/manifest.json; never edit it by hand. Each entry is one "
                 "normative statement: its identifier, where it is, the rules and reason "
                 "codes it names, the SHA-256 of its text, and the vectors and tests that "
                 "prove it."),
        "counts": {
            "statements": len(entries),
            "rules": sum(1 for e in entries if e["kind"] == "rule"),
            "keywords": sum(1 for e in entries if e["kind"] != "rule"),
            "vectors": len({v for e in entries for v in e["vectors"]}),
            "tests": len({t for e in entries for t in e["tests"]}),
        },
        "statements": entries,
    }
    return index, problems


def render(index: dict) -> bytes:
    return (json.dumps(index, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def changed_sentences(old: dict, new: dict) -> list[str]:
    """Identifiers whose sentence changed since ``old`` was written."""
    before = {e["id"]: e["sha256"] for e in old.get("statements", [])}
    return sorted(e["id"] for e in new["statements"]
                  if e["id"] in before and before[e["id"]] != e["sha256"])
