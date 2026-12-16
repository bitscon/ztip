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
  ``completion-v1.md``;
* every identifier has one label (:func:`label`): shown by vectors, by the plane or
  issuer harness, or not testable (:data:`NOT_TESTABLE`, with the reason); one shown by
  vectors has a mutant that names it, whose proofs name it too (:func:`drift_problems`);
* every document carries identifiers or says it is informative only
  (:func:`document_problems`); every sentence with requirement language is listed in
  the index (:func:`requirement_language`);
* every row and plain sentence that restates a rule (names a code, a flag, a rule or a
  stage) is recorded, by section, in constants.json (:func:`restatement_problems`);
* every number in the documents is the constants table's (:func:`number_problems`);
* the identifier list and the mutant table of CONFORMANCE.md are what the index and
  the mutant suite give (:func:`generated_problems`).
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from fractions import Fraction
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


# --- numbers in the documents ------------------------------------------------

#: The constants table, and the document whose ZTIP 2.0 part is read with docs/v2.
CONSTANTS = PACKAGE / "constants.json"
CONFORMANCE_MD = REPO_ROOT / "CONFORMANCE.md"
#: Where the ZTIP 2.0 part of CONFORMANCE.md ends.
LEGACY = re.compile(r"^## Legacy\b", re.M)

NUMBER_WORDS = {
    "zero": 0, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7,
    "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13,
    "fourteen": 14, "fifteen": 15, "sixteen": 16, "seventeen": 17, "eighteen": 18,
    "nineteen": 19, "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60,
    "seventy": 70, "eighty": 80, "ninety": 90, "hundred": 100, "thousand": 1000,
    "million": 1000000, "twice": 2, "thrice": 3, "dozen": 12,
    # Ordinals from the third on ("first" and "second" are not read, as "one" is not: they
    # name an order in every other sentence).
    "third": 3, "fourth": 4, "fifth": 5, "sixth": 6, "seventh": 7, "eighth": 8, "ninth": 9,
    "tenth": 10, "eleventh": 11, "twelfth": 12, "thirteenth": 13, "fourteenth": 14,
    "fifteenth": 15, "sixteenth": 16, "seventeenth": 17, "eighteenth": 18,
    "nineteenth": 19, "twentieth": 20, "thirtieth": 30, "fortieth": 40, "fiftieth": 50,
    "sixtieth": 60, "seventieth": 70, "eightieth": 80, "ninetieth": 90, "hundredth": 100,
    "thousandth": 1000, "millionth": 1000000,
}
#: Frequency words: a number of seconds.
FREQUENCY_WORDS = {"hourly": 3600, "daily": 86400, "weekly": 604800,
                   "fortnightly": 1209600, "monthly": 2592000, "quarterly": 7776000,
                   "yearly": 31536000, "annually": 31536000}
#: Forms a number can take that no stated place reads, refused wherever they stand: a
#: period written as a phrase ("twice a day", "3 times a week", "a fortnight") and a
#: word that mixes digits with letters, an underscore or superscripts ("8k", "0x2000",
#: "8_192", a superscript exponent). Identifiers, versions, algorithm names and the
#: other non-quantities are masked before this is read. Roman numerals are not read:
#: they cannot be told from words and abbreviations by their letters.
_PERIOD = r"(?:second|minute|hour|day|week|fortnight|month|quarter|year)"
UNREAD_FORMS = re.compile(
    r"\b(?:once|twice|thrice|[\w-]+ times) (?:a|an|per|every) " + _PERIOD + r"\b"
    r"|\ban? (?:week|fortnight|quarter)\b"
    # Fractions and loose quantities written as words, and a number with a leading dot.
    r"|\bhalf\b|\ba (?:couple|score)\b|(?<![\w.])\.\d+"
    # Loose quantities: a pair, a trio, a gross, double; hundreds, dozens, thousands of.
    r"|\ban? (?:pair|trio|gross) of\b|\b(?:hundreds|dozens|thousands|scores) of\b"
    r"|(?<!test )\bdouble(?! quotes)\b|\b(?:triple|quadruple)\b"
    r"|\ba handful of\b|\bseveral\b|\ba few\b"
    # A size in a byte-unit word, or a count written as a word before a binary unit: the
    # table reads sizes in digits before KiB, MiB or GiB only.
    r"|\b(?:kilo|mega|giga|tera|kibi|mebi|gibi|tebi)bytes?\b"
    r"|\b(?:one|an?|two|three|four|five|six|seven|eight|nine|ten)[ -](?:KiB|MiB|GiB)\b"
    # A count of times and an hour or a day written as a phrase ("three times", "an hour"),
    # and a Roman numeral of two letters or more ("XVI", upper case only): the table cannot
    # hold them.
    r"|\b(?:two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|\d+) times\b"
    r"|\ban? (?:minute|hour|day|month|year)\b"
    r"|(?-i:\b(?=[IVXLCDM]{2,}\b)(?=[IVXLCDM]*[IVX])"
    r"M{0,3}(?:CM|CD|D?C{0,3})(?:XC|XL|L?X{0,3})(?:IX|IV|V?I{0,3})\b)"
    # A version after v with more than one digit: the versions the documents name have one.
    r"|\bv\d{2,}\b", re.I)
_ORDINAL_OR_DIGITS = re.compile(r"\d+(?:st|nd|rd|th)?", re.I)


def _mixed_words(masked: str):
    """The words of ``masked`` that begin with a digit or a superscript and are neither
    plain digits nor an ordinal (a word that begins with a letter is a name: base64, C1)."""
    for m in re.finditer(r"\w+", masked):
        word = m.group(0)
        if word[0].isnumeric() and not _ORDINAL_OR_DIGITS.fullmatch(word) \
                and not re.fullmatch(HEX_FIGURE, word):
            yield m
#: Units a document may write after a number, in the table's base units.
DOC_UNITS = {
    "byte": ("bytes", 1), "bytes": ("bytes", 1), "KiB": ("bytes", 1024),
    "MiB": ("bytes", 1 << 20), "GiB": ("bytes", 1 << 30),
    "second": ("seconds", 1), "seconds": ("seconds", 1), "minute": ("seconds", 60),
    "minutes": ("seconds", 60), "hour": ("seconds", 3600), "hours": ("seconds", 3600),
    "day": ("seconds", 86400), "days": ("seconds", 86400), "week": ("seconds", 604800),
    "weeks": ("seconds", 604800),
}
#: The table's units, in the same base units.
TABLE_UNITS = {"bytes": ("bytes", 1), "seconds": ("seconds", 1),
               "minutes": ("seconds", 60), "days": ("seconds", 86400)}
_WORD = r"(?:" + "|".join(sorted(NUMBER_WORDS, key=len, reverse=True)) + r")"
#: A code point (``U+2014``) and a byte value (``0x7E``) are read as numbers too, in a code
#: span as well: their value is the hexadecimal one.
HEX_FIGURE = r"U\+[0-9A-F]{4,6}\b|0x[0-9A-Fa-f]{2,}\b"
_DIGITS = (HEX_FIGURE + r"|2\^\d+(?: - 1)?|\d+(?:st|nd|rd|th)\b|\d{1,3}(?: \d{3})+(?![\w])"
           r"|\d(?:[\d,]*\d)?(?:\.\d+)?(?![\w])")
#: One number as a document writes it. "one" and "once" are not read: they are
#: how English says "a" and "a single time", in every other sentence.
NUMBER = re.compile(r"(?<![\w.^])(?:" + _DIGITS + r")|\b(?:" + _WORD + r"(?:-" + _WORD +
                    r")?|" + "|".join(FREQUENCY_WORDS) + r")\b", re.I)
_UNIT = r"(?:[ -](?P<unit>" + "|".join(sorted(DOC_UNITS, key=len, reverse=True)) + r")\b)?"
_SLOT = (r"(?P<number>(?:" + _DIGITS + r")|\b(?i:" + _WORD + r"(?:-" + _WORD + r")?)\b)" + _UNIT +
         r"|(?P<frequency>\b(?i:" + "|".join(FREQUENCY_WORDS) + r")\b)")
#: Small counts written as words are read as a bound (right after one of the words of
#: BOUND) and as a count (right before a counted noun, COUNTED); elsewhere ("pad bits are
#: zero", "the two checkers") they are words.
SMALL_WORDS = {"zero", "two", "three", "four", "twice"}
COUNTED = re.compile(r"^\**\s+(?:[a-z]+\s+)?(?:statements?|lines?|signatures?|keys?|members?|"
                     r"entries|bytes?|characters?|digits?|checks?|levels?|versions?|"
                     r"acceptances?|completions?|enrollments?|witnesses|certificates?|"
                     r"contracts?|receipts?|days|hours|minutes|seconds|weeks)\b", re.I)
BOUND = re.compile(r"\b(?:at most|at least|exactly|up to|no more than|no fewer than|more than|"
                   r"fewer than|within|every|only|maximum of|minimum of|all|"
                   r"(?:zero|one|two|three|\d+)\s+(?:to|or))\s+$", re.I)
#: A version bound is masked only right after the name of a library: "sigstore>=4.6,<5".
LIBRARIES = ("sigstore", "cryptography", "pytest", "securesystemslib", "jsonschema", "Python")
LIBRARY_BOUND = (r"\b(?:" + "|".join(LIBRARIES) + r")(?:[<>]=?|==|~=)\d+(?:\.\d+)*"
                 r"(?:,(?:[<>]=?|==|!=)\d+(?:\.\d+)*)*")
#: Line positions ("line 2", "lines 1 and 2") are names, not quantities, up to the most
#: lines a receipt may hold; a larger one is read as a number.
LINE_POSITION = re.compile(r"\b[Ll]ines? (\d+)((?:, \d+)* and \d+)?\b")
#: Numbers that are not quantities: masked before the numbers are read.
NOT_A_QUANTITY = [re.compile(p) for p in (
    r"\b(?:R\d+(?:\.signature)?|[A-Z]{2}-\d+)\b",        # rule ids and identifiers
    r"\b(?:RFC|BCP|FIPS|SP|IEEE) ?\d+(?:-\d+)?\b|\bECMA-\d+\b",  # other specifications
    r"\b[Ss]ections? \d+(?:\.\d+)*",                     # their sections
    r"\bv\d(?:\.\d+)*(?:-draft)?\b",                       # versions after v: one digit
    r"(?:\b(?:ZTIP|Python|Go|DSSE|in-toto|Sigstore|SLSA|Rekor|Fulcio|TUF|OpenSSL|pytest|"
    r"Unicode|cryptography|sigstore|bundle|library|version|Version:)[ =]|version=)"
    r"\d+(?:\.\d+)+(?:-draft)?\b",                         # and after a name
    r"\b\d+(?:\.\d+){2,}\b", r"\b\d+\.\d+-draft\b",        # dotted: versions and OIDs
    r"\b(?:SHA-?(?:1|2|3|224|256|384|512)|sha(?:1|256|384|512)|Ed25519|X25519|X\.509|"
    r"UTF-8|ISO 8601|base64|PKCS ?#?\d+|"
    r"Curve25519|P-256|P-384|x509)\b",                         # names of algorithms and formats
    r"\b[Ll]evels? [012](?: (?:and|or) [012])?\b",       # conformance levels
    r"\b[Ss]tages? [1-7](?:(?:, [1-7])* (?:and|or|to) [1-7])?\b",  # the stage order
    r"\b[Ll]evel-[012]\b", r"\bUTF-(?:8|16|32)\b",         # and hyphenated names
    r"\b\d{4}-\d{2}-\d{2}(?:T[\d:.]+Z)?\b",              # dates and times
    r"\b(?=[0-9a-f]*[a-f])[0-9a-f]{8,}\b",                # digests: a letter a to f,
    r"\b(?:[0-9a-f]{128}|[0-9a-f]{96}|[0-9a-f]{64}|[0-9a-f]{40})\b",  # or a digest's length
    r"(?:\b\d+)?\.1\.\d+\b",                               # OIDs
    r"\bTEST (?:[123]|1024)\b",                           # test names of RFC 8032
    r"\b1, 2, \.\.\.",                                   # a counting example
    r"\bJSON Schema \d{4}-\d{2}\b", r"\b\d+\.x\b",        # versions of other things
    LIBRARY_BOUND,                                       # a library's version bounds
    r"2\^255 - 19\b", r"\b[xy] = [01]\b",                # curve arithmetic
    r"(?<= )\[\d\](?= )",                                   # DER context tags (in code)
    r"\(version \d\)",                                    # the X.509 version a field names
    r"\b(?:Landlock )?ABI \d+\b",                          # Landlock's interface versions
    r"\(33 min 38 s\)",                                 # the example report line's duration
)]


def _number(text: str):
    """The value of one number as written, or None."""
    text = re.sub(r"(?<=\d)(?:st|nd|rd|th)$", "", text.lower())
    if text.startswith(("u+", "0x")):
        return int(text[2:], 16)
    if text.startswith("2^"):
        power = int(text[2:].split()[0])
        return (1 << power) - (1 if text.endswith("- 1") else 0)
    if text[0].isdigit():
        digits = text.replace(" ", "").replace(",", "")
        return int(digits) if "." not in digits else Fraction(digits)
    total = 0
    for word in text.split("-"):
        total += NUMBER_WORDS[word]
    return total


def _slot_value(match: re.Match, unit_override: str | None):
    """(value, base unit or None) of a filled slot."""
    if match.group("frequency"):
        return FREQUENCY_WORDS[match.group("frequency").lower()], "seconds"
    value = _number(match.group("number"))
    unit = unit_override or match.group("unit")
    if unit:
        base, factor = DOC_UNITS[unit]
        return Fraction(value) * factor, base
    return Fraction(value), None


def _template(text: str) -> re.Pattern:
    before, _, after = text.partition("{}")
    part = lambda s: r"\s+".join(re.escape(w) for w in s.split(" "))  # noqa: E731
    return re.compile(part(before) + r"(?:" + _SLOT + r")" + part(after))


def _table_entries(table: Path) -> list[dict]:
    data = json.loads(table.read_text("utf-8"))
    return list(data["constants"]) + list(data.get("figures", []))


def _number_units(docs: Path, conformance: Path):
    """(document name, line, text) of every unit read for numbers."""
    for path in sorted(docs.glob("*.md")):
        for _, _, text, line in units(path):
            yield path.name, line, text
        for line, text in _fenced_lines(path):
            yield path.name, line, text
    legacy = LEGACY.search(conformance.read_text("utf-8"))
    end = conformance.read_text("utf-8")[:legacy.start()].count("\n") + 1 if legacy else None
    for _, _, text, line in [*units(conformance),
                             *((None, None, text, line) for line, text
                               in _fenced_lines(conformance))]:
        if end is None or line < end:
            yield conformance.name, line, text


#: What a code span holds that is not a quantity: flags and names with digits in them,
#: identifiers of vectors and files, quoted JSON, and character ranges. The other numbers
#: in a code span are read ("`--jobs 16`").
CODE_NOT_A_QUANTITY = re.compile(r"(?<![\w.:/=+;-])(?!(?:U\+[0-9A-F]{4,6}|0x[0-9A-Fa-f]{2,})"
                                 r"(?![\w.:/=+;-]))[\w.:/=+;-]*[A-Za-z_][\w.:/=+;-]*"
                                 r"|\"[^\"]*\"|\d-\d")
#: In a code span, what is not a quantity beyond names: a dotted number of three parts or
#: more (an OID, a version), a time fragment (`:60`), a requirement such as
#: `sigstore>=4.6,<5`, and the example values 0 and 1 (`[1]`, `{"hello":1}`, `1.0`). Every
#: other number in a code span is read, in a JSON example and a decimal literal too
#: (`[65]`, `65.0`).
CODE_FORM = re.compile(r"\b\d+(?:\.\d+){2,}\b|^:\d+$|^[a-z][\w-]*(?:(?:[<>]=?|==|~=|,<|,!=)"
                       r"\d+(?:\.\d+)*)+$")
CODE_EXAMPLE_VALUE = re.compile(r"(?<![\w.])[01](?:\.0+)?(?![\w.])")


def _code_span(m: re.Match) -> str:
    blank = lambda x: " " * len(x.group(0))  # noqa: E731
    inner = CODE_FORM.sub(blank, m.group(0)[1:-1])
    inner = CODE_NOT_A_QUANTITY.sub(blank, inner)
    return " " + CODE_EXAMPLE_VALUE.sub(blank, inner) + " "


def _max_lines(table: Path | None = None) -> int:
    """MAX_LINES as the constants table holds it."""
    for entry in _table_entries(table or CONSTANTS):
        if entry["name"] == "MAX_LINES":
            return int(entry["value"])
    return 0


def _masked(text: str, max_lines: int | None = None) -> str:
    blank = lambda m: " " * len(m.group(0))  # noqa: E731
    limit = _max_lines() if max_lines is None else max_lines
    text = CODE_SPAN.sub(_code_span, text)
    text = re.sub(r"\]\([^)]*\)", blank, text)
    text = LINE_POSITION.sub(lambda m: blank(m) if all(
        int(n) <= limit for n in re.findall(r"\d+", m.group(0))) else m.group(0), text)
    for pattern in NOT_A_QUANTITY:
        text = pattern.sub(blank, text)
    return text


def _fenced_lines(path: Path):
    """(line, text) of every line inside fenced code, written as a code span so that it
    is read as code: names masked, numbers read."""
    fenced = False
    for number, line in enumerate(path.read_text("utf-8").split("\n"), start=1):
        if line.startswith("```"):
            fenced = not fenced
        elif fenced and line.strip():
            yield number, "`" + line.replace("`", " ") + "`"


#: A reference to an identifier of docs/v2 or to a rule, in any document.
REFERENCE = re.compile(r"(?<![\w-])(?:(?:RF|AR|VF|CF|GK|WT|RV|CP|CT|ID|AC|CO)-\d+|"
                       r"R\d+(?:\.signature)?)(?![\w-])")


def reference_problems(statements: list, docs: Path = DOCS,
                       conformance: Path | None = None) -> list[Problem]:
    """Every identifier or rule a document names must be one the documents define: a
    reference to ``RF-65`` or ``R32`` names nothing and fails."""
    conformance = conformance or CONFORMANCE_MD
    defined = {s.id if hasattr(s, "id") else s["id"] for s in statements}
    problems = []
    for name, line, text in _number_units(docs, conformance):
        for m in REFERENCE.finditer(text):
            if m.group(0) not in defined:
                problems.append(Problem(f"{name}:{line}", f"names {m.group(0)}, which no "
                                        "document defines"))
    return problems


#: A digest or algorithm name as the documents write it.
_ALGORITHM = r"(?P<algorithm>SHA-?[0-9]+|SHA2_[0-9]+|sha[0-9]+)"


def algorithm_problems(docs: Path = DOCS, table: Path | None = None,
                       conformance: Path | None = None) -> list[Problem]:
    """Every place the table's ``algorithms`` list for a digest is in the documents and
    names that digest: the masking of algorithm names above keeps the number check from
    reading them, so this check reads them instead."""
    table = table or CONSTANTS
    problems: list[Problem] = []
    read = list(_number_units(docs, conformance or CONFORMANCE_MD))
    for entry in json.loads(table.read_text("utf-8")).get("algorithms", []):
        for stated in entry["stated"]:
            head, tail = stated.split("{}")
            pattern = re.compile(re.escape(head) + _ALGORITHM + re.escape(tail))
            found = False
            for name, line, text in read:
                for m in pattern.finditer(text):
                    found = True
                    if m.group("algorithm") != entry["value"]:
                        problems.append(Problem(f"{name}:{line}", f"names "
                                                f"{m.group('algorithm')} for {entry['name']}, "
                                                f"but constants.json holds {entry['value']}"))
            if not found:
                problems.append(Problem(f"constants.json {entry['name']}", "stated at "
                                        f"{stated!r}, which is in no document"))
    return problems


#: The parts of verifier.md that hold the leaf profile's identifiers: from its claims to its
#: trusted root, and the table of every value that can change the verdict.
IDENTIFIER_SECTIONS = (("## The certificate's claims", "## The Sigstore trusted root"),
                       ("## Every value that can change the verdict", "## Known limits"))
_CODE = re.compile(r"`([^`]+)`")
_DOTTED = re.compile(r"^\d+(?:\.\d+){3,}$")
_HEX = re.compile(r"^(?=[0-9a-f]*[a-f])[0-9a-f]{8,}$")


def identifier_problems(docs: Path = DOCS, table: Path | None = None) -> list[Problem]:
    """The leaf profile's object identifiers and fixed byte values are the table's
    ``identifiers``: each stated place holds the table's value, and every object identifier
    or hexadecimal value written in the leaf profile's parts of verifier.md is one the table
    holds (a Fulcio extension is the table's arc and a number in its range)."""
    table = table or CONSTANTS
    problems: list[Problem] = []
    entries = json.loads(table.read_text("utf-8")).get("identifiers", [])
    values = {e["name"]: e["value"] for e in entries}
    read = list(_number_units(docs, CONFORMANCE_MD))
    for entry in entries:
        for stated in entry["stated"]:
            head, tail = stated.split("{}")
            pattern = re.compile(re.escape(head) + r"(?P<value>[0-9A-Za-z.<>=,]+?)" + re.escape(tail))
            found = False
            for name, line, text in read:
                for m in pattern.finditer(text):
                    found = True
                    if m.group("value") != entry["value"]:
                        problems.append(Problem(f"{name}:{line}", f"names {m.group('value')} "
                                                f"for {entry['name']}, but constants.json "
                                                f"holds {entry['value']}"))
            if not found:
                problems.append(Problem(f"constants.json {entry['name']}", "stated at "
                                        f"{stated!r}, which is in no document"))
    arc = values.get("FULCIO_ARC", "")
    try:
        numbers = set(range(1, int(values["FULCIO_OLDER_LAST"]) + 1)) | set(
            range(int(values["FULCIO_FIRST"]), int(values["FULCIO_LAST"]) + 1))
    except (KeyError, ValueError):
        numbers = set()
    known = set(values.values())
    text = (docs / "verifier.md").read_text("utf-8")
    for start, end in IDENTIFIER_SECTIONS:
        if start not in text or end not in text:
            problems.append(Problem("verifier.md", f"no part from {start!r} to {end!r}"))
            continue
        offset = text.index(start)
        part = text[offset:text.index(end, offset)]
        first = text[:offset].count("\n") + 1
        for m in _CODE.finditer(part):
            span = m.group(1)
            line = first + part[:m.start()].count("\n")
            if _DOTTED.match(span):
                fulcio = span.startswith(arc + ".") and span[len(arc) + 1:].isdigit() \
                    and int(span[len(arc) + 1:]) in numbers
                if span not in known and not fulcio:
                    problems.append(Problem(f"verifier.md:{line}", f"names {span}, which the "
                                            "table's identifiers do not hold"))
            elif _HEX.match(span) and span not in known:
                problems.append(Problem(f"verifier.md:{line}", f"names {span}, which the "
                                        "table's identifiers do not hold"))
    return problems



VALUE_TABLE = ("## Every value that can change the verdict", "## Known limits")


def value_table_rows(text: str) -> list[dict]:
    """The rows of verifier.md's value table (VF-14): value, where, and the vector names in
    the accepted and refused cells, in the table's order."""
    start, end = VALUE_TABLE
    part = text[text.index(start):text.index(end)]
    rows = []
    for line in part.splitlines():
        if not line.startswith("| ") or line.startswith("| Value |"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split(" | ")]
        if len(cells) != 5:
            raise ValueError(f"a value-table row of other than five cells: {line[:80]}")
        rows.append({"value": cells[0], "where": cells[1], "rule": cells[2],
                     "accepted": re.findall(r"`([a-z0-9-]+)`", cells[3]),
                     "refused": re.findall(r"`([a-z0-9-]+)`", cells[4])})
    return rows


def value_table_problems(docs: Path = DOCS, table: Path | None = None) -> list[Problem]:
    """verifier.md's value table is constants.json's ``valueTable``, row for row: the same
    rows in the same order, each naming the same value, place, rule and vectors. A row
    deleted, added or reworded (its rule too), or a vector moved to another row, is a problem
    until the table of record is changed with it."""
    table = table or CONSTANTS
    want = json.loads(table.read_text("utf-8")).get("valueTable", [])
    try:
        rows = value_table_rows((docs / "verifier.md").read_text("utf-8"))
    except ValueError as exc:
        return [Problem("verifier.md", str(exc))]
    problems: list[Problem] = []
    if len(rows) != len(want):
        problems.append(Problem("verifier.md", f"the value table has {len(rows)} rows, "
                                f"constants.json's valueTable {len(want)}"))
    for i, (row, held) in enumerate(zip(rows, want), 1):
        for key in ("value", "where", "rule", "accepted", "refused"):
            if row[key] != held.get(key):
                problems.append(Problem(f"verifier.md value table row {i}",
                                        f"{key} is {row[key]!r}, constants.json holds "
                                        f"{held.get(key)!r}"))
    return problems


COMMAND_LINE = "| Input | Its one accepted form |"
#: The command-line table's columns after the input (VF-15).
COMMAND_LINE_COLUMNS = ("form", "missing", "twice", "malformed", "another")


def command_line_rows(text: str) -> list[dict]:
    """The rows of verifier.md's command-line table (VF-15): the input and its five cells."""
    part = text[text.index(COMMAND_LINE):]
    part = part[:part.index("\n\n")]
    rows = []
    for line in part.splitlines()[2:]:
        cells = [c.strip() for c in line.strip().strip("|").split(" | ")]
        if len(cells) != 1 + len(COMMAND_LINE_COLUMNS):
            raise ValueError(f"a command-line row of other than six cells: {line[:80]}")
        rows.append({"input": cells[0], "cells": dict(zip(COMMAND_LINE_COLUMNS, cells[1:]))})
    return rows


COMMAND_LINE_RULES = "These hold for every input:"


def command_line_rules(text: str) -> list[str]:
    """The rules verifier.md lists for every command-line input, each on one line."""
    part = text[text.index(COMMAND_LINE_RULES) + len(COMMAND_LINE_RULES):text.index(COMMAND_LINE)]
    return [" ".join(item.split()) for item in part.strip().split("\n- ")
            if item.strip("- \n")]


def _vector_outcomes(manifest: Path) -> dict:
    return {v["id"]: (v["expect"]["verdict"], v["expect"]["codes"])
            for v in json.loads(manifest.read_text("utf-8"))["vectors"] if v.get("normative")}


def split_outside(text: str, separator: str) -> list[str]:
    """``text`` split at ``separator`` (a regular expression) wherever it is outside
    parentheses and backticks."""
    found, depth, tick, start, at = [], 0, False, 0, 0
    pattern = re.compile(separator)
    while at < len(text):
        ch = text[at]
        if ch == "`":
            tick = not tick
        elif not tick and ch == "(":
            depth += 1
        elif not tick and ch == ")":
            depth -= 1
        if depth == 0 and not tick:
            match = pattern.match(text, at)
            if match and match.end() > at:
                found.append(text[start:at])
                start = at = match.end()
                continue
        at += 1
    found.append(text[start:])
    return [part.strip() for part in found if part.strip()]


def cell_rules(cell: str) -> list[str]:
    """The rules of a command-line cell (R16): its parts between semicolons, each split at
    every "or" outside parentheses and backticks. Each has an outcome of its own."""
    rules = []
    for part in split_outside(cell, r";\s+"):
        rules += split_outside(part, r",? or ")
    return rules


def rule_sentences(rule: str) -> list[str]:
    """The sentences of a command-line rule (a bullet of verifier.md): each is a rule of its
    own (R16), held by a record of ``commandLineRuleVectors``."""
    return [s for s in re.split(r"(?<=\.)\s+(?=[A-Z`])", rule.lstrip("- ").strip()) if s]


def _vector_entries(manifest: Path) -> dict:
    return {v["id"]: v for v in json.loads(manifest.read_text("utf-8"))["vectors"]
            if v.get("normative")}


def command_line_rule_problems(record: dict, manifest: Path = MANIFEST) -> list[Problem]:
    """R16: every sentence of the rules for every command-line input has a record of
    ``commandLineRuleVectors`` naming vectors that keep it (accepted, or the help text's exit
    6) and vectors that break it (refused or bad input), or the reason it is no rule."""
    entries = _vector_entries(manifest)
    rules = record.get("commandLineRules", [])
    held = record.get("commandLineRuleVectors", [])
    problems = []
    text = " ".join(rules)
    for item in held:
        fragment = item.get("rule", "")
        if not fragment or fragment not in text:
            problems.append(Problem("constants.json commandLineRuleVectors",
                                    f"{fragment!r} is in no command-line rule"))
            continue
        if item.get("reason"):
            continue
        for side in ("holds", "breaks"):
            if not item.get(side):
                problems.append(Problem("constants.json commandLineRuleVectors",
                                        f"{fragment!r} names no vector that {side[:-1]}s it"))
            for name in item.get(side, []):
                got = [entries[n] for n in (f"{name}-sha1", f"{name}-sha256", name)
                       if n in entries]
                if not got:
                    problems.append(Problem("constants.json commandLineRuleVectors",
                                            f"{name} is not a normative vector"))
                    continue
                for entry in got:
                    verdict = entry["expect"]["verdict"]
                    keeps = verdict != "BAD_INPUT" or bool(entry.get("plainText"))
                    if side == "holds" and not keeps:
                        problems.append(Problem("constants.json commandLineRuleVectors",
                                                f"{entry['id']} does not keep {fragment!r}"))
                    if side == "breaks" and (verdict == "ACCEPTED"
                                             or bool(entry.get("plainText"))):
                        problems.append(Problem("constants.json commandLineRuleVectors",
                                                f"{entry['id']} does not break {fragment!r}"))
    fragments = [item.get("rule", "") for item in held]
    for rule in rules:
        for sentence in rule_sentences(rule):
            if not any(f and f in sentence for f in fragments):
                problems.append(Problem("verifier.md", "the command-line rule "
                                        f"{sentence[:70]!r} has no record of vectors that keep "
                                        "and break it"))
    return problems


def _both_sizes(outcomes: dict, name: str) -> list:
    """The outcomes of both tree sizes of vector ``name``, or of ``name`` itself."""
    found = [outcomes[n] for n in (f"{name}-sha1", f"{name}-sha256") if n in outcomes]
    return found or ([outcomes[name]] if name in outcomes else [])


def command_line_problems(docs: Path = DOCS, table: Path | None = None,
                          manifest: Path = MANIFEST) -> list[Problem]:
    """verifier.md's command-line table is constants.json's ``commandLine``, cell for cell:
    a row added, removed or moved, or a cell reworded, is a problem until the record is
    changed with it. Each outcome of a cell names normative vectors that give its verdict
    and codes, or the reason none can; each row names a vector in which its input is given in
    its form and the receipt is accepted, and has a vector a cell refuses or does not
    accept."""
    table = table or CONSTANTS
    record = json.loads(table.read_text("utf-8"))
    want = record.get("commandLine", [])
    text = (docs / "verifier.md").read_text("utf-8")
    try:
        rows = command_line_rows(text)
        rules = command_line_rules(text)
    except ValueError as exc:
        return [Problem("verifier.md", str(exc))]
    outcomes = _vector_outcomes(manifest)
    problems: list[Problem] = []
    if rules != record.get("commandLineRules"):
        problems.append(Problem("verifier.md", "the rules for every command-line input are "
                                "not the ones constants.json's commandLineRules holds"))
    if len(rows) != len(want):
        problems.append(Problem("verifier.md", f"the command-line table has {len(rows)} "
                                f"rows, constants.json's commandLine {len(want)}"))
    for i, (row, held) in enumerate(zip(rows, want), 1):
        where = f"verifier.md command-line row {i}"
        if row["input"] != held.get("input"):
            problems.append(Problem(where, f"input is {row['input']!r}, constants.json holds "
                                    f"{held.get('input')!r}"))
        for column in COMMAND_LINE_COLUMNS:
            if row["cells"][column] != held.get("cells", {}).get(column):
                problems.append(Problem(where, f"the {column} cell is not the one "
                                        "constants.json holds"))
        refused = False
        for name in held.get("holds", []):
            got = _both_sizes(outcomes, name)
            if not got or any(g != ("ACCEPTED", []) for g in got):
                problems.append(Problem(where, f"{name} is not a normative vector that is "
                                        "accepted"))
        if not held.get("holds"):
            problems.append(Problem(where, "no vector gives the input in its form and passes"))
        for column in COMMAND_LINE_COLUMNS[1:]:
            cell = held.get("outcomes", {}).get(column, [])
            if not cell:
                problems.append(Problem(where, f"the {column} cell has no outcome"))
            words = row["cells"][column]
            whens = [outcome.get("when") for outcome in cell]
            for when in whens:
                if when is not None and when not in words:
                    problems.append(Problem(where, f"the {column} cell's outcome for {when!r} "
                                            "is no part of the cell"))
            parts = cell_rules(words)
            if len(parts) > 1:
                for part in parts:
                    if not any(when and when in part for when in whens):
                        problems.append(Problem(where, f"the {column} cell's rule "
                                                f"{part[:60]!r} has no outcome of its own"))
            for outcome in cell:
                if outcome.get("reason"):
                    continue
                if not outcome.get("vectors"):
                    problems.append(Problem(where, f"an outcome of the {column} cell names no "
                                            "vector and no reason"))
                expected = (outcome.get("verdict"), outcome.get("codes"))
                for name in outcome.get("vectors", []):
                    got = _both_sizes(outcomes, name)
                    if not got or any(g != expected for g in got):
                        problems.append(Problem(where, f"{name} does not give the {column} "
                                                f"cell's {expected[0]} {expected[1]}"))
                refused = refused or expected[0] != "ACCEPTED"
        if not refused:
            problems.append(Problem(where, "no vector that a cell of the row refuses or does "
                                    "not accept"))
    return problems + command_line_rule_problems(record, manifest)


STAGE_WORDS = re.compile(r"\b[Ss]tages? ([1-7](?:(?:, | to | and | or )[1-7])*)\b")


def stage_table(docs: Path = DOCS) -> dict[str, set[int]]:
    """The stages acceptance-rules.md's stage table puts each rule at."""
    stages: dict[str, set[int]] = {}
    for line in (docs / "acceptance-rules.md").read_text("utf-8").splitlines():
        match = re.match(r"\| Stage ([1-7]): .*\| ([^|]*) \|\s*$", line)
        if not match:
            continue
        number, rules = int(match.group(1)), match.group(2)
        for first, last in re.findall(r"\bR(\d+)(?: to R(\d+))?", rules):
            for n in range(int(first), int(last or first) + 1):
                stages.setdefault(f"R{n}", set()).add(number)
    return stages


def stage_mentions(docs: Path = DOCS) -> list[dict]:
    """Every sentence of the documents that names a stage by its number, with the numbers it
    names: the record constants.json's ``stageMentions`` holds."""
    found = []
    for path in sorted(docs.glob("*.md")):
        for _section, _kind, text, _line in units(path):
            for body, _tags in sentences(text):
                body = _normal(body)
                numbers = [int(n) for match in STAGE_WORDS.finditer(body)
                           for n in re.findall(r"[1-7]", match.group(1))]
                if numbers:
                    found.append({"file": path.name, "stages": numbers,
                                  "sha256": hashlib.sha256(body.encode()).hexdigest()[:16],
                                  "text": body})
    return found


def stage_problems(docs: Path = DOCS, table: Path | None = None) -> list[Problem]:
    """A stage number written in prose is the stage table's: beside a rule, the number is one
    of the stages the table puts that rule at; and every sentence that names a stage is the
    one constants.json's ``stageMentions`` records, so a number changed in prose fails the
    check until it is checked against the stage table and the record is changed with it."""
    table = table or CONSTANTS
    record = json.loads(table.read_text("utf-8")).get("stageMentions", [])
    have = stage_mentions(docs)
    stages = stage_table(docs)
    problems = []
    kept = {(m["file"], m["sha256"], tuple(m["stages"])) for m in record}
    for mention in have:
        if (mention["file"], mention["sha256"], tuple(mention["stages"])) not in kept:
            problems.append(Problem(mention["file"], "the stage numbers of "
                                    f"{mention['text'][:70]!r} are not the ones constants.json's "
                                    "stageMentions records: check them against the stage table, "
                                    "then change the record"))
        if mention["text"].startswith("| Stage "):
            continue
        for clause in re.split(r";\s+|\|", mention["text"]):
            numbers = {int(n) for match in STAGE_WORDS.finditer(clause)
                       for n in re.findall(r"[1-7]", match.group(1))}
            rules = {f"R{n}" for n in re.findall(r"\bR(\d+)\b", clause)} & set(stages)
            if numbers and rules and not all(any(n in stages[r] for r in rules)
                                             for n in numbers):
                problems.append(Problem(mention["file"], f"stage {sorted(numbers)} beside "
                                        f"{', '.join(sorted(rules))}, which the stage table puts "
                                        f"at stages {sorted(set().union(*(stages[r] for r in rules)))}: "
                                        f"{clause[:70]!r}"))
    if len(have) != len(record):
        problems.append(Problem("constants.json stageMentions", f"the documents name stages in "
                                f"{len(have)} sentences, the record holds {len(record)}"))
    return problems


def statement_digest_problems(statements: list, table: Path | None = None) -> list[Problem]:
    """Every statement's text is constants.json's ``statementDigests`` record: a statement
    added, removed or reworded is a problem until the record is changed with it."""
    table = table or CONSTANTS
    want = json.loads(table.read_text("utf-8")).get("statementDigests", {})
    have = {s.id: s.sha256 for s in statements}
    problems = []
    for ident in sorted(set(want) | set(have)):
        if ident not in have:
            problems.append(Problem(ident, "is in statementDigests but no document holds it"))
        elif ident not in want:
            problems.append(Problem(ident, "is not in statementDigests"))
        elif want[ident] != have[ident]:
            problems.append(Problem(ident, "its text is not the one statementDigests "
                                    "records: read again the vectors and tests that prove it, then "
                                    "change the record"))
    return problems


#: What makes a sentence restate a rule: a code span (a reason code, a flag, a field, a limit's
#: words, a verdict), a rule id, a document identifier or a stage number.
RESTATES = re.compile(r"`[^`]+`|\bR[0-9]+(?:\.signature)?\b|\b[A-Z]{2}-[0-9]+\b|\b[Ss]tages? [0-9]")


def restating_sentences(docs: Path = DOCS) -> dict[str, str]:
    """Every sentence of docs/v2 that restates a rule without being a statement (it names a
    code span, a rule, an identifier or a stage, and carries no identifier): table rows and
    plain sentences included. The digest of each section's such sentences, by
    ``document#section``, the first 16 hex digits."""
    found: dict[str, list[str]] = {}
    for path in sorted(docs.glob("*.md")):
        for section, kind, text, _ in units(path):
            if kind == "heading":
                continue
            if path.name == "acceptance-rules.md" and section == "the-rules" \
                    and RULE_ROW.match(text):
                continue                      # a rule row: statementDigests holds it
            for body, tags in sentences(text):
                if tags or not RESTATES.search(body):
                    continue                  # a statement: statementDigests holds it
                found.setdefault(f"{path.name}#{section}", []).append(_normal(body))
    return {key: hashlib.sha256("\n".join(found[key]).encode("utf-8")).hexdigest()[:16]
            for key in sorted(found)}


def restatement_problems(docs: Path = DOCS, table: Path | None = None) -> list[Problem]:
    """Every section's restating sentences (:func:`restating_sentences`) are constants.json's
    ``restatementDigests`` record: a row or a plain sentence that names a code, a flag, a rule
    or a stage, added, removed or reworded, is a problem until the record is changed with it."""
    table = table or CONSTANTS
    want = json.loads(table.read_text("utf-8")).get("restatementDigests", {})
    have = restating_sentences(docs)
    problems = []
    for key in sorted(set(want) | set(have)):
        where = f"docs/v2/{key}"
        if key not in have:
            problems.append(Problem(where, "is in restatementDigests but holds no sentence "
                                           "that restates a rule"))
        elif key not in want:
            problems.append(Problem(where, "holds sentences that restate a rule (a code, a "
                                           "flag, a rule or a stage) that restatementDigests "
                                           "does not record"))
        elif want[key] != have[key]:
            problems.append(Problem(where, "a row or a sentence that names a code, a flag, a "
                                           "rule or a stage changed: read again the rule it "
                                           "restates and the vectors that prove it, then "
                                           "change restatementDigests"))
    return problems


def number_problems(docs: Path = DOCS, conformance: Path | None = None,
                    table: Path | None = None) -> list[Problem]:
    """Every number in docs/v2 and in the ZTIP 2.0 part of CONFORMANCE.md is a value
    of the constants table, stated where the table says it is, and equal to it.

    Each table entry (``constants`` and ``figures``) lists under ``stated`` the
    places the documents give it: a text with ``{}`` where the number stands,
    optionally ``{"text": ..., "unit": ...}`` when the unit is written apart from
    the number. Every place must be found and must hold the table's value, after
    turning KiB, MiB, minutes, hours, days and frequency words ("daily") into the
    table's unit; every number in the documents must be at one of these places or
    be one of the non-quantities above (identifiers, versions, dates, ...). "one" and
    "once" are not read, and the small count words of SMALL_WORDS only as a bound."""
    conformance = conformance or CONFORMANCE_MD
    table = table or CONSTANTS
    problems: list[Problem] = []
    read = list(_number_units(docs, conformance))
    max_lines = _max_lines(table)
    tokens = {}
    for name, line, text in read:
        masked = _masked(text, max_lines)
        for m in NUMBER.finditer(masked):
            if m.group(0).lower() in SMALL_WORDS and (
                    not BOUND.search(masked[:m.start()]) and not COUNTED.search(masked[m.end():])
                    or re.search(r"\d\s+$", masked[:m.start()])):
                # A small count word is read as a bound or before a counted noun, but not
                # after a number, where it is an adjective ("32 zero bytes").
                continue
            tokens[(name, line, m.start())] = (m.group(0), text)
    claimed = set()
    for entry in _table_entries(table):
        base = TABLE_UNITS.get(entry["unit"])
        for stated in entry.get("stated", []):
            if isinstance(stated, str):
                stated = {"text": stated}
            pattern, found = _template(stated["text"]), False
            for name, line, text in read:
                if stated.get("in") and stated["in"] != name:
                    continue
                for m in pattern.finditer(text):
                    found = True
                    start, end = m.span("number") if m.group("number") else m.span("frequency")
                    claimed.update(k for k in tokens if k[0] == name and k[1] == line and
                                   start <= k[2] < end)
                    value, unit = _slot_value(m, stated.get("unit"))
                    if unit is not None:
                        if base is None or base[0] != unit:
                            problems.append(Problem(f"{name}:{line}", f"gives {entry['name']} "
                                                    f"in {unit}, but its unit is {entry['unit']}"))
                            continue
                        value = value / base[1]
                    if value != entry["value"]:
                        written = text[start:m.end()].strip()
                        problems.append(Problem(f"{name}:{line}", f"says {written!r} for "
                                                f"{entry['name']}, but constants.json holds "
                                                f"{entry['value']} {entry['unit']}"))
            if not found:
                problems.append(Problem(f"constants.json {entry['name']}", "stated at "
                                        f"{stated['text']!r}, which is in no document"))
    for name, line, text in read:
        masked = _masked(text, max_lines)
        for m in [*UNREAD_FORMS.finditer(masked), *_mixed_words(masked)]:
            problems.append(Problem(f"{name}:{line}", f"the number {m.group(0)!r} is in a "
                                    "form this check does not read: write it in digits, "
                                    "with a unit, at a place constants.json states"))
    for key, (token, text) in sorted(tokens.items()):
        if key not in claimed:
            near = " ".join(text[max(0, key[2] - 40):key[2] + len(token) + 20].split())
            problems.append(Problem(f"{key[0]}:{key[1]}", f"the number {token!r} is not a "
                                    f"value of constants.json (... {near} ...)"))
    problems.extend(_citation_problems(read, table))
    return problems


#: A specification the documents cite by its number ("RFC 6979", "FIPS 186-5").
CITATION = re.compile(r"\b(?:RFC|BCP|FIPS|SP|IEEE) ?\d+(?:-\d+)?\b|\bECMA-\d+\b")


def _citation_problems(read: list, table: Path) -> list[Problem]:
    """A cited specification's number is not a quantity, but it is not free text either:
    an implementer follows it. Every citation in the documents is one that constants.json's
    ``citations`` lists, written exactly so, and every one listed is cited somewhere."""
    listed = {c["name"] for c in json.loads(table.read_text("utf-8")).get("citations", [])}
    problems, seen = [], set()
    for name, line, text in read:
        for m in CITATION.finditer(text):
            seen.add(m.group(0))
            if m.group(0) not in listed:
                problems.append(Problem(f"{name}:{line}", f"cites {m.group(0)!r}, which "
                                        "constants.json's citations do not list"))
    for missing in sorted(listed - seen):
        problems.append(Problem("constants.json citations", f"{missing!r} is cited in no "
                                "document"))
    return problems



# --- what a runner pass shows, identifier by identifier -----------------------

MUTANTS_SCRIPT = REPO_ROOT / "scripts" / "v2-mutants.py"
ROLES_MANIFEST = REPO_ROOT / "vectors" / "v2" / "roles" / "manifest.json"
LABELS = ("vectors", "harness", "not testable")
#: Identifiers no run of an implementation can show, each with the reason.
NOT_TESTABLE = {
    "VF-4": ("the Sigstore library the reference uses refuses every bundle that is not about "
             "its envelope with the same code (SIGNATURE_INVALID) after the verifier's own "
             "check, so no receipt tells the reference without the check from the reference "
             "with it; the vectors settled-bundle-about-* hold every checker to it, and the "
             "check makes a checker on a library that compares only the payload hash give the "
             "same verdict (the differential sweep shows it)"),
    "VF-3": ("every payload has one base64 form (RF-2), checked before the Sigstore library "
             "reads the bundle, so the payload the library verifies is always the one the "
             "rules read: no receipt tells a verifier that compares them from one that does "
             "not"),
    "R12": ("R11 refuses the same receipts with the same code before R12 is reached, so no "
            "vector tells an implementation that skips R12 from one that runs it"),
    "R22.signature": ("R2 checks the acceptance line's signatures under the plane acceptance "
                      "key first and refuses the same receipts with the same code"),
    "R24": ("whether a receipt in the old format was newly shipped is not in the receipt; "
            "the verifier is told it, so no vector can carry it"),
    "R4": ("every statement whose type value R4 would refuse fails its schema too, and R4 "
           "judges only statements that match their schema (AR-12): R0 refuses first, at "
           "the same stage, with its own code, so no receipt shows R4 alone"),
    "R17": ("every identifier R17 would refuse fails its statement's or contract text's "
            "schema too, and R17 judges only texts that match their schema (AR-12): R0 "
            "refuses first, at the same stage, so no receipt shows R17 alone"),
    "AR-14": ("R22 refuses a receipt without its acceptance (ACCEPTANCE_MISSING) at an "
              "earlier stage, so R23 is never run without one and no vector tells a verifier "
              "that judges the history then from one that does not; the vector "
              "settled-cli-other-receipt-no-own-acceptance-* holds every checker to the "
              "verdict, and a unit test runs the rule without one"),
    "AR-18": ("the command line always has a clock: without --now it reads the machine's, "
              "so no vector runs a verifier without one; a unit test runs the rule without "
              "one"),
    "GK-5": ("a mixed-order key cannot be told from an honest one by any table, and the "
             "statement binds only a verifier whose library tests subgroup membership"),
    "AC-9": ("a verifier sees only the bytes it is given: whether a plane kept the line it "
             "signed or signed the same content again is its storage, which plane mode does "
             "not run; what a copy signed again gets is held by the vectors "
             "settled-p256-chain-previous-resigned-* (CHAIN_LINK_MISMATCH), "
             "settled-p256-history-same-statement-resigned-* (no fork) and "
             "settled-p256-history-same-statement-enrollment-resigned-* and -witness-resigned-* "
             "(a fork)"),
}


def load_mutants(path: Path | None = None):
    """The mutant suite's module (``scripts/v2-mutants.py``)."""
    import importlib.util
    path = path or MUTANTS_SCRIPT
    spec = importlib.util.spec_from_file_location("v2_mutants_for_index", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def role_requirements(manifest: Path | None = None) -> dict[str, list[str]]:
    """Identifier -> the plane and issuer harness cases that name it."""
    manifest = manifest or ROLES_MANIFEST
    if not manifest.exists():
        return {}
    named: dict[str, list[str]] = {}
    for case in json.loads(manifest.read_text("utf-8"))["cases"]:
        for ident in case.get("requirements", []):
            named.setdefault(ident, []).append(f"{case['mode']}:{case['name']}")
    return named


def label(entries: list[dict], mutants, harness: dict) -> list[Problem]:
    """Give every index entry exactly one label and its evidence, in place."""
    problems = []
    shown: dict[str, list[str]] = {}
    for mutant in mutants:
        for ident in mutant.shows:
            shown.setdefault(ident, []).append(mutant.name)
    for e in entries:
        e["mutants"] = sorted(shown.get(e["id"], []))
        e["harness"] = sorted(harness.get(e["id"], []))
        e["reason"] = NOT_TESTABLE.get(e["id"], "")
        if e["reason"]:
            e["shownBy"] = "not testable"
        elif e["vectors"]:
            e["shownBy"] = "vectors"
        elif e["harness"]:
            e["shownBy"] = "harness"
        else:
            e["shownBy"] = None
            problems.append(Problem(e["id"], "no vector, no plane or issuer harness case and no "
                                             "reason it is not testable"))
    return problems


def drift_problems(statements: list[dict], mutants) -> list[Problem]:
    """An identifier shown by vectors needs a mutant the runner kills that names it,
    and every mutant's proof vectors must name what the mutant says it shows."""
    problems = []
    vectors = {s["id"]: set(s["vectors"]) for s in statements}
    names = {}
    for mutant in mutants:
        for ident in mutant.shows:
            names.setdefault(ident, []).append(mutant.name)
            if ident not in vectors:
                problems.append(Problem(f"mutant {mutant.name}", f"shows {ident}, which does "
                                                                  "not exist"))
                continue
            missing = [v for v in mutant.killed_by if v not in vectors[ident]]
            if missing:
                problems.append(Problem(f"mutant {mutant.name}", f"shows {ident}, but its "
                                        f"proof {', '.join(missing)} does not name it"))
    for s in statements:
        if s.get("shownBy") == "vectors" and not names.get(s["id"]):
            problems.append(Problem(s["id"], "is marked shown by vectors, but no mutant the "
                                             "runner kills names it"))
    return problems


#: Statements shown by vectors that no vector can show in one direction, with the reason.
#: A direction is "holds" (a vector the statement leaves accepted) or "breaks" (a vector the
#: statement makes refused, bad input, or not accepted).
ONE_DIRECTION: dict[tuple[str, str], str] = {}
#: Statements whose only route is the github route, whose best verdict is INCOMPLETE without
#: codes (AR-9): such a vector holds them.
INCOMPLETE_HOLDS = {
    "VF-12": ("only the github route carries a signed timestamp, and its best verdict is "
              "INCOMPLETE without codes until its signature is checked (AR-9)"),
}


def direction_problems(entries: list[dict], manifest: Path = MANIFEST) -> list[Problem]:
    """Every statement shown by vectors has a normative vector in each direction: one it
    holds in (accepted) and one it breaks (not accepted). A rule held only by implementations
    that agree is not held: a vector must hold it. Records each direction in place."""
    expect = {v["id"]: v["expect"] for v in json.loads(manifest.read_text("utf-8"))["vectors"]}
    problems = []
    for e in entries:
        def holding(vid: str) -> bool:
            want = expect[vid]
            return want["verdict"] == "ACCEPTED" or (
                e["id"] in INCOMPLETE_HOLDS and want["verdict"] == "INCOMPLETE"
                and not want["codes"] and "-github-" in vid)
        e["holds"] = [v for v in e["vectors"] if holding(v)]
        e["breaks"] = [v for v in e["vectors"] if not holding(v)]
        if e.get("shownBy") != "vectors":
            continue
        for direction in ("holds", "breaks"):
            if not e[direction] and (e["id"], direction) not in ONE_DIRECTION:
                problems.append(Problem(e["id"], f"no normative vector it {direction[:-1]}s "
                                        "in: every statement shown by vectors needs one "
                                        "accepted and one not"))
    return problems


#: A document without identifiers says so in its first lines.
INFORMATIVE = re.compile(r"^Informative only\b", re.M)
INFORMATIVE_LINES = 12


def document_problems(docs: Path = DOCS) -> list[Problem]:
    """Every document in docs/v2 carries identifiers or says it is informative only."""
    problems = []
    for path in sorted(docs.glob("*.md")):
        text = path.read_text("utf-8")
        has = bool(TAG.search(text)) or any(RULE_ROW.match(l) for l in text.split("\n"))
        says = bool(INFORMATIVE.search("\n".join(text.split("\n")[:INFORMATIVE_LINES])))
        if not has and not says:
            problems.append(Problem(path.name, "carries no identifier and does not say in its "
                                               "first lines that it is informative only"))
        elif has and says:
            problems.append(Problem(path.name, "carries identifiers and says it is informative "
                                               "only"))
    return problems


#: Words that state a requirement without a BCP 14 key word. Every sentence holding
#: one is listed in the index: as part of an identified statement, or left out.
REQUIREMENT_WORDS = ("never", "always", "only", "required", "requires", "require", "cannot",
                     "may not", "has to", "have to", "needs to", "need to", "forbidden",
                     "not allowed")
REQUIREMENT = re.compile(r"\b(?:" + "|".join(REQUIREMENT_WORDS) + r")\b", re.I)


def requirement_language(docs: Path = DOCS) -> dict:
    """Every sentence of docs/v2 holding requirement words, identified or left out."""
    matched, left = [], []
    for path in sorted(docs.glob("*.md")):
        for section, kind, text, line in units(path):
            if kind == "heading":
                continue
            rule = RULE_ROW.match(text) if kind == "row" else None
            for body, tags in sentences(text):
                visible = _visible(body)
                if not REQUIREMENT.search(visible):
                    continue
                body = _normal(body)
                where = f"docs/v2/{path.name}#{section}"
                ids = [t for t in tags if t != "<inside>"] or ([rule.group(1)] if rule else [])
                if ids:
                    matched.append({"id": ids[0], "location": where, "text": body})
                else:
                    left.append({"location": where, "text": body,
                                 "sha256": hashlib.sha256(body.encode("utf-8")).hexdigest()})
    return {"words": list(REQUIREMENT_WORDS), "matched": matched, "leftOut": left}


def _star(vectors) -> list[str]:
    """``settled-x-sha1`` and ``settled-x-sha256`` written once, as ``settled-x-*``."""
    out = []
    for v in vectors:
        stem = re.sub(r"-sha(?:1|256)$", "-*", v)
        if stem not in out:
            out.append(stem)
    return out


def identifier_table(index: dict) -> str:
    """The per-identifier list CONFORMANCE.md holds, as the index gives it."""
    rows = ["| Identifier | Document | Shown by | Evidence |", "|---|---|---|---|"]
    for s in index["statements"]:
        document = s["document"].rsplit("/", 1)[-1]
        if s["shownBy"] == "vectors":
            evidence = "mutants " + ", ".join(f"`{m}`" for m in s["mutants"])
        elif s["shownBy"] == "harness":
            evidence = "cases " + ", ".join(f"`{c}`" for c in s["harness"])
        else:
            evidence = s["reason"]
        rows.append(f"| `{s['id']}` | [{document}]({s['location']}) | {s['shownBy']} | "
                    f"{evidence} |")
    return "\n".join(rows) + "\n"


def mutant_table(module) -> str:
    """The breakages CONFORMANCE.md names, each with its proof and what it shows."""
    by_name = {m.name: m for m in module.MUTANTS}
    rows = ["| Breakage of the reference | Mutant | Vectors the runner fails on | Shows |",
            "|---|---|---|---|"]
    for name in module.NAMED:
        m = by_name[name]
        rows.append(f"| {m.what} | `{m.name}` | " +
                    ", ".join(f"`{v}`" for v in _star(m.killed_by)) + " | " +
                    ", ".join(f"`{i}`" for i in m.shows) + " |")
    return "\n".join(rows) + "\n"


GENERATED = re.compile(r"(<!-- generated: (?P<name>[a-z ]+) -->\n)(?P<body>.*?)"
                       r"(<!-- end of generated: (?P=name) -->)", re.S)


def generated_parts(index: dict, module=None) -> dict[str, str]:
    module = module or load_mutants()
    return {"identifier list": identifier_table(index), "mutant table": mutant_table(module)}


def write_generated(index: dict, path: Path | None = None) -> str:
    """CONFORMANCE.md with its generated parts written from the index and the mutants."""
    path = path or CONFORMANCE_MD
    parts = generated_parts(index)
    text = path.read_text("utf-8")
    found = {m.group("name") for m in GENERATED.finditer(text)}
    if found != set(parts):
        raise ValueError(f"{path.name}: generated parts {sorted(found)}, expected "
                         f"{sorted(parts)}")
    return GENERATED.sub(lambda m: m.group(1) + parts[m.group("name")] + m.group(4), text)


def generated_problems(index: dict, path: Path | None = None) -> list[Problem]:
    path = path or CONFORMANCE_MD
    try:
        current = write_generated(index, path)
    except ValueError as error:
        return [Problem(path.name, str(error))]
    if current != path.read_text("utf-8"):
        return [Problem(path.name, "its identifier list or mutant table is not what the "
                                   "index and scripts/v2-mutants.py give: run "
                                   "scripts/build-conformance-index.py")]
    return []


def vocabulary() -> set[str]:
    sys.path.insert(0, str(REPO_ROOT))
    from ztip.v2 import codes as C
    return set(C.ACCEPTANCE_REASON_CODES) | set(C.ISSUER_REASON_CODES)


def build(docs: Path = DOCS, tests: Path = TESTS, manifest: Path = MANIFEST):
    """The index document and every problem found: (index, problems)."""
    statements, problems = extract(docs, vocabulary())
    problems += code_problems(statements, docs)
    problems += refusal_problems()
    problems += number_problems(docs, CONFORMANCE_MD, CONSTANTS)
    problems += algorithm_problems(docs, CONSTANTS, CONFORMANCE_MD)
    problems += identifier_problems(docs, CONSTANTS)
    problems += value_table_problems(docs, CONSTANTS)
    problems += command_line_problems(docs, CONSTANTS, manifest)
    problems += statement_digest_problems(statements, CONSTANTS)
    problems += restatement_problems(docs, CONSTANTS)
    problems += stage_problems(docs, CONSTANTS)
    problems += reference_problems(statements, docs, CONFORMANCE_MD)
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
    module = load_mutants()
    problems += label(entries, module.MUTANTS, role_requirements())
    problems += drift_problems(entries, module.MUTANTS)
    problems += direction_problems(entries, manifest)
    problems += document_problems(docs)
    index = {
        "note": ("ZTIP 2.0 conformance index, written by scripts/build-conformance-index.py "
                 "from docs/v2, the requirement markers of the tests and "
                 "vectors/v2/manifest.json; never edit it by hand. Each entry is one "
                 "normative statement: its identifier, where it is, the rules and reason "
                 "codes it names, the SHA-256 of its text, the vectors and tests that "
                 "prove it, the vectors it holds and breaks in (holds, breaks), and what a "
                 "runner pass shows of it (shownBy, mutants, harness, reason). "
                 "requirementLanguage lists every sentence with requirement words, "
                 "identified or left out."),
        "counts": {
            "statements": len(entries),
            "rules": sum(1 for e in entries if e["kind"] == "rule"),
            "keywords": sum(1 for e in entries if e["kind"] != "rule"),
            "vectors": len({v for e in entries for v in e["vectors"]}),
            "tests": len({t for e in entries for t in e["tests"]}),
        },
        "statements": entries,
        "requirementLanguage": requirement_language(docs),
    }
    return index, problems


def render(index: dict) -> bytes:
    return (json.dumps(index, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def changed_sentences(old: dict, new: dict) -> list[str]:
    """Identifiers whose sentence changed since ``old`` was written, then the sentences
    with requirement language left out of the statements that were added or removed
    (``docs/v2/x.md#section: added "..."``)."""
    before = {e["id"]: e["sha256"] for e in old.get("statements", [])}
    changed = sorted(e["id"] for e in new["statements"]
                     if e["id"] in before and before[e["id"]] != e["sha256"])
    was = {(e["location"], e["text"]) for e in old.get("requirementLanguage", {}).get("leftOut", [])}
    now = {(e["location"], e["text"]) for e in new.get("requirementLanguage", {}).get("leftOut", [])}
    for how, items in (("removed", was - now), ("added", now - was)):
        changed += [f'{where}: {how} "{text}"' for where, text in sorted(items)]
    return changed
