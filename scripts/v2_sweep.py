"""TEST ONLY: every single-field fault of a passing receipt, re-linked and re-signed.

The sweep starts from a passing case of :mod:`v2_test_signing` and changes one
place in one statement:

* every string value, wherever it stands, five ways: upper case (ASCII letters),
  one more unit separator (U+001F) at the end, one more space at the end, the
  first character as its full-width form, one more NUL at the end;
* every member of every object and every item of every list, at every depth, six
  ways: removed, ``null``, ``0``, ``[]``, ``{}`` and ``""``;
* every line of the receipt left out;
* every line three more ways: a member outside printable ASCII in its predicate
  (``note`` and the control character U+0001), one more top-level member in its
  statement, and every signature on it made by a stranger's key.

On the public-good route the completion line is a Sigstore bundle, and the sweep also
changes one place in the bundle itself (:func:`bundle_cases`): every value of its
envelope, its ``verificationMaterial`` and its log entry, the same five ways for a string
and six for a member, every member name in snake_case and with one more letter, every
base64 value in five forms the documents refuse (URL-safe, unpadded, a space or a line
break inside, non-zero pad bits), every whole number as a JSON number, with a leading zero
or with a sign, the certificate as a chain or with a chain beside it, and a ``keyid``
added to its signature entry.

:func:`assemble` then links every digest again and signs every line with the
published test keys, as the vectors are built, so each case differs from the
passing receipt in exactly one place. :func:`pairs` combines two single faults in one
receipt, so that the order of the stages shows: a verifier that moves a check to
another stage reports other codes for some pair. The differential check
(``scripts/v2-differential.py``) judges every case with two verifiers and fails
on any difference in verdict, codes or exit code; ``scripts/build-v2-vectors.py`` pins a
subset as normative vectors.
"""

from __future__ import annotations

import base64
import binascii
import copy
import functools
import importlib.util
import json
import random
import sys
from pathlib import Path
from typing import Any, Callable, Iterator

import v2_test_signing as S

#: The passing cases the sweep starts from, by the pass vector whose arguments it uses.
ROUTES = {"level-1": "pass-level-1-sha1", "plane-witnessed": "pass-plane-witnessed-sha1",
          "public-good": "pass-public-good-sha1", "p256-level-1": "pass-p256-level-1-sha1",
          "p256-plane-witnessed": "pass-p256-plane-witnessed-sha1"}
KINDS = ("enrollment", "completion", "witness", "acceptance")
_GONE = object()
_SNAKE = object()
_RENAMED = object()
_AS_CHAIN = object()


def _ascii_upper(text: str) -> str:
    return "".join(chr(ord(c) - 32) if "a" <= c <= "z" else c for c in text)


def _full_width_first(text: str) -> str:
    if not text or not "\x21" <= text[0] <= "\x7e":
        return text
    return chr(0xFEE0 + ord(text[0])) + text[1:]


#: How a string value is changed, by name.
STRING_FAULTS: dict[str, Callable[[str], str]] = {
    "upper-case": _ascii_upper,
    "unit-separator": lambda s: s + "\x1f",
    "space": lambda s: s + " ",
    "full-width-first": _full_width_first,
    "nul": lambda s: s + "\x00",
}

#: What a member is replaced with, by name (``removed`` takes it out).
MEMBER_FAULTS: dict[str, Any] = {
    "removed": _GONE, "null": None, "zero": 0, "empty-list": [], "empty-object": {},
    "empty-string": "",
}


def standard_base64(text: Any) -> bool:
    """True when ``text`` is non-empty, padded, canonical standard base64: the one form the
    documents accept (receipt-file.md, Base64)."""
    if not isinstance(text, str) or not text:
        return False
    try:
        return base64.b64encode(base64.b64decode(text, validate=True)).decode() == text
    except (binascii.Error, ValueError):
        return False


def _pad_bits(text: str) -> str:
    """The same bytes with non-zero pad bits: the lowest bit of the last character before
    the padding set, which a canonical encoding leaves zero (RFC 4648 section 3.5)."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    pads = len(text) - len(text.rstrip("="))
    if not pads:
        return text
    where = len(text) - pads - 1
    return text[:where] + alphabet[alphabet.index(text[where]) | 1] + text[where + 1:]


def _middle(text: str, insert: str) -> str:
    return text[:len(text) // 2] + insert + text[len(text) // 2:]


#: How a base64 value is written in a form the documents refuse, by name.
BASE64_FAULTS: dict[str, Callable[[str], str]] = {
    "url-safe": lambda s: s.replace("+", "-").replace("/", "_"),
    "unpadded": lambda s: s.rstrip("="),
    "space-inside": lambda s: _middle(s, " "),
    "line-break-inside": lambda s: _middle(s, "\n"),
    "pad-bits": _pad_bits,
}

#: How a whole-number value of the bundle, written as protobuf's JSON mapping writes one (a
#: string of decimal digits), is written in another form, by name.
INTEGER_FAULTS: dict[str, Callable[[str], Any]] = {
    "number": int,
    "leading-zero": lambda s: "0" + s,
    "plus-sign": lambda s: "+" + s,
}

#: What a ``keyid`` added to the bundle's signature entry says, by name: a ``keyid`` is
#: never read (RF-7), so each must give what the passing receipt gives.
KEYID_FAULTS = {"keyid-other": "SHA256:00", "keyid-empty": "",
                "keyid-gate-key": S.key_id(S.GATE)}


def _schema_enums() -> tuple[tuple[str, ...], ...]:
    """Every list of two or more known strings the schemas of schemas/v2 give (``enum``)."""
    found: set[tuple[str, ...]] = set()

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            values = node.get("enum")
            if isinstance(values, list) and len(values) > 1 \
                    and all(isinstance(v, str) for v in values):
                found.add(tuple(values))
            for item in node.values():
                walk(item)
        elif isinstance(node, list):
            for item in node:
                walk(item)
    for path in sorted((Path(__file__).resolve().parents[1] / "schemas" / "v2").glob("*.json")):
        walk(json.loads(path.read_text("utf-8")))
    return tuple(sorted(found))


#: The enumerations of the schemas: a string field holding one of these values is also set
#: to each other known value of its enumeration (a route to each other route).
ENUMS = _schema_enums()


def known_values(value: Any) -> list[str]:
    """The other known values of every enumeration that holds ``value``, in order."""
    out: list[str] = []
    for values in ENUMS:
        if value in values:
            out += [v for v in values if v != value and v not in out]
    return out


def _places(doc: Any, path: tuple = ()) -> Iterator[tuple[str, tuple]]:
    """("member", path) for every member of every object and every list item, ("string", path) for
    every string value, depth first in document order."""
    if isinstance(doc, dict):
        for key, value in doc.items():
            yield "member", path + (key,)
            yield from _places(value, path + (key,))
    elif isinstance(doc, list):
        for index, value in enumerate(doc):
            yield "member", path + (index,)
            yield from _places(value, path + (index,))
    elif isinstance(doc, str):
        yield "string", path


def _get(doc: Any, path: tuple) -> Any:
    for step in path:
        doc = doc[step]
    return doc


def _snake(name: str) -> str:
    return "".join("_" + c.lower() if "A" <= c <= "Z" else c for c in name)


def _set(doc: Any, path: tuple, value: Any) -> None:
    parent = _get(doc, path[:-1])
    if value is _GONE:
        del parent[path[-1]]
    elif value is _SNAKE or value is _RENAMED or value is _AS_CHAIN:
        new = {_SNAKE: _snake(path[-1]), _RENAMED: path[-1] + "x",
               _AS_CHAIN: "x509CertificateChain"}[value]
        items = [(new if k == path[-1] else k,
                  {"certificates": [v]} if k == path[-1] and value is _AS_CHAIN else v)
                 for k, v in parent.items()]
        parent.clear()
        parent.update(items)
    else:
        parent[path[-1]] = value


def _label(path: tuple) -> str:
    return "/".join(str(step) for step in path) or "(top)"


#: Faults of a whole line, by name: each changes the statement or its signing.
LINE_FAULTS = ("name-outside-ascii", "extra-top-level-member", "signed-by-stranger")


def _line_change(kind: str, name: str) -> Callable[[dict], None]:
    def apply(case: dict) -> None:
        statement = case[kind]
        if name == "name-outside-ascii":
            statement["predicate"]["note\x01"] = 1
        elif name == "extra-top-level-member":
            statement["extra"] = 1
        else:
            case.setdefault("_signers", {})[kind] = (S.STRANGER,)
    return apply


def _left_out(kind: str) -> Callable[[dict], None]:
    def apply(case: dict) -> None:
        case[kind] = None
    return apply


def _value_change(kind: str, path: tuple, new: Any) -> Callable[[dict], None]:
    def apply(case: dict) -> None:
        _set(case[kind], path, copy.deepcopy(new) if new is not _GONE else new)
    return apply


def _bundle_change(path: tuple, new: Any) -> Callable[[dict], None]:
    """A change to the completion line's bundle, made to the line's bytes as soon as it is
    written: the bundle is not signed again, every digest of the line is taken after."""
    def edit(line: bytes) -> bytes:
        doc = json.loads(line)
        _set(doc, path, new if any(new is m for m in _MARKS) else copy.deepcopy(new))
        return S.compact(doc)

    def apply(case: dict) -> None:
        case.setdefault("_edit", []).append(edit)
    return apply


_MARKS = (_GONE, _SNAKE, _RENAMED, _AS_CHAIN)


def _case(base: dict, route: str, kind: str, path: tuple, fault: str, apply) -> dict:
    changed = copy.deepcopy(base)
    apply(changed)
    return {"id": f"{route}/{kind}/{fault}" if not path else
            f"{route}/{kind}/{_label(path)}/{fault}",
            "kind": kind, "path": path, "fault": fault, "case": changed, "apply": apply}


def cases(route: str, fmt: str = "sha1") -> Iterator[dict]:
    """Every case of the sweep for one passing route: ``{"id", "kind", "path",
    "fault", "case", "apply"}`` (``case`` is the changed case, ready for :func:`receipt`;
    ``apply`` makes the same change to a copy of the passing case). A change that leaves
    the value as it was is skipped, and so is one the builder undoes when it links the
    lines again (a digest it writes itself): its receipt is the passing one, judged with the
    passing trusted root. On the public-good route the bundle's cases
    (:func:`bundle_cases`) follow the statements'."""
    passing = receipt(S.passing(route, fmt))
    for case in _cases(route, fmt):
        if "_root" not in case["case"] and receipt(case["case"]) == passing:
            continue
        yield case


def _cases(route: str, fmt: str = "sha1") -> Iterator[dict]:
    base = S.passing(route, fmt)
    for kind in KINDS:
        statement = base.get(kind)
        if not isinstance(statement, dict):
            continue
        yield _case(base, route, kind, (), "line-left-out", _left_out(kind))
        for name in LINE_FAULTS:
            found = _case(base, route, kind, (), name, _line_change(kind, name))
            found["id"] = f"{route}/{kind}/line/{name}"
            yield found
        for where, path in _places(statement):
            faults = STRING_FAULTS if where == "string" else MEMBER_FAULTS
            for name, how in faults.items():
                old = _get(statement, path)
                new = how(old) if where == "string" else how
                if new is not _GONE and type(new) is type(old) and new == old:
                    continue
                yield _case(base, route, kind, path, name, _value_change(kind, path, new))
            if where == "string":
                for other in known_values(_get(statement, path)):
                    if kind == "completion" and path == _BUNDLE_SWITCH \
                            and not base.get("certificate"):
                        continue   # a bundle needs a certificate this route has none of
                    yield _case(base, route, kind, path, f"known-{other}",
                                _value_change(kind, path, other))
    if route == "public-good":
        yield from bundle_cases(fmt)
        yield from row_cases(fmt)
        yield from root_cases(fmt)


def bundle_cases(fmt: str = "sha1") -> Iterator[dict]:
    """Every case of the sweep that changes the public-good completion's bundle: ids
    ``public-good/bundle/<path>/<fault>``."""
    route = "public-good"
    base = S.passing(route, fmt)
    line = S.assemble(base).splitlines()[0]
    bundle = json.loads(line)
    for where, path in _places(bundle):
        if where == "string":
            old = _get(bundle, path)
            faults = dict(STRING_FAULTS)
            if standard_base64(old):
                faults.update(BASE64_FAULTS)
            if old.isdigit() and old.isascii():
                faults.update(INTEGER_FAULTS)
            for name, how in faults.items():
                new = how(old)
                if new == old:
                    continue
                yield _case(base, route, "bundle", path, name, _bundle_change(path, new))
            continue
        old = _get(bundle, path)
        for name, how in MEMBER_FAULTS.items():
            if how is not _GONE and type(how) is type(old) and how == old:
                continue
            yield _case(base, route, "bundle", path, name, _bundle_change(path, how))
        if isinstance(path[-1], str) and _snake(path[-1]) != path[-1]:
            yield _case(base, route, "bundle", path, "snake-case-name",
                        _bundle_change(path, _SNAKE))
        if isinstance(path[-1], str):
            yield _case(base, route, "bundle", path, "unknown-name",
                        _bundle_change(path, _RENAMED))
    chain = {"certificates": [copy.deepcopy(bundle["verificationMaterial"]["certificate"])]}
    for name, change in (("certificate-as-chain", chain), ("chain-beside-certificate", chain)):
        path = ("verificationMaterial",
                "certificate" if name == "certificate-as-chain" else "x509CertificateChain")
        if name == "certificate-as-chain":
            yield _case(base, route, "bundle", path, name, _bundle_change(path, _AS_CHAIN))
        else:
            yield _case(base, route, "bundle", path, name, _bundle_change(path, change))
    for name, keyid in KEYID_FAULTS.items():
        path = ("dsseEnvelope", "signatures", 0, "keyid")
        yield _case(base, route, "bundle", path, name, _bundle_change(path, keyid))


@functools.lru_cache(maxsize=1)
def _builder():
    """The vector builder (scripts/build-v2-vectors.py): the sweep makes every bundle, log
    body, checkpoint and trusted-root change of the vectors too, with the same code."""
    spec = importlib.util.spec_from_file_location(
        "ztip_build_v2_vectors", Path(__file__).with_name("build-v2-vectors.py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _doc_change(change: Callable[[dict], None]) -> Callable[[dict], None]:
    """A change to the completion line's bundle as a document (``change`` edits it in
    place; a change to the log entry's body signs the entry again around it)."""
    def edit(line: bytes) -> bytes:
        doc = json.loads(line)
        change(doc)
        return S.compact(doc)

    def apply(case: dict) -> None:
        case.setdefault("_edit", []).append(edit)
    return apply


def _unknown_key_line(text: str) -> str:
    """The checkpoint with one more signature line, by a key the trusted root does not
    name (its name and its signature are test-only)."""
    return text + "\u2014 test-only-unknown-key " + base64.b64encode(b"\x00" * 68).decode() + "\n"


def row_cases(fmt: str = "sha1") -> Iterator[dict]:
    """The public-good bundle's cases that add or rebuild rather than change a value (review
    rows of the bundle profile, RF-13 to RF-15, and of VF-4): one more member in every
    object of the bundle; every bundle, log body and checkpoint change of the vectors, the
    log entry signed again around a changed body; and a checkpoint signature line by a key
    the trusted root does not name. Ids ``public-good/bundle/<path>/added-member`` and
    ``public-good/bundle/profile-<name>``."""
    route = "public-good"
    base = S.passing(route, fmt)
    bundle = json.loads(S.assemble(base).splitlines()[0])
    objects = [()] + [path for where, path in _places(bundle)
                      if where == "member" and isinstance(_get(bundle, path), dict)]
    for path in objects:
        yield _case(base, route, "bundle", path + ("extra",), "added-member",
                    _bundle_change(path + ("extra",), "x"))
    builder = _builder()
    for name, entry in builder.PROFILE_CASES.items():
        if (entry[4] if len(entry) > 4 else route) != route:
            continue
        yield _case(base, route, "bundle", (), f"profile-{name}", _doc_change(entry[1]))
    yield _case(base, route, "bundle", (), "profile-checkpoint-unknown-key",
                _doc_change(builder.checkpoint_change(_unknown_key_line)))


def _root_value(edit: Callable[[str], str], *where) -> Callable[[dict], None]:
    def change(doc: dict) -> None:
        node = doc
        for step in where[:-1]:
            node = node[step]
        node[where[-1]] = edit(node[where[-1]])
    return change


def root_cases(fmt: str = "sha1") -> Iterator[dict]:
    """The public-good receipt judged with a changed trusted root (VF-5, VF-6): every
    trusted-root change of the vectors, and the review's other rows (UTF-16, not JSON, a log
    key or log id in URL-safe base64, a log key with a line break, no transparency log).
    Ids ``public-good/root/<name>``; the case's ``_root`` is the root file's bytes."""
    route = "public-good"
    base = S.passing(route, fmt)
    builder = _builder()
    root = S.trusted_root()
    changes = {name: entry[1] for name, entry in builder.ROOT_CASES.items()}
    url_safe = BASE64_FAULTS["url-safe"]
    changes.update({
        "utf-16": lambda b: b.decode("utf-8").encode("utf-16"),
        "not-json": lambda b: b"not json\n",
        "log-key-line-break": builder._root_doc(_root_value(
            lambda s: _middle(s, "\n"), "tlogs", 0, "publicKey", "rawBytes")),
        "log-key-url-safe": builder._root_doc(_root_value(
            url_safe, "tlogs", 0, "publicKey", "rawBytes")),
        "log-id-url-safe": builder._root_doc(_root_value(
            url_safe, "tlogs", 0, "logId", "keyId")),
        "no-tlogs": builder._root_doc(lambda d: d.update(tlogs=[])),
    })
    for name, change in changes.items():
        data = change(root)
        if data == root:
            continue

        def apply(case: dict, data: bytes = data) -> None:
            case["_root"] = data
        yield _case(base, route, "root", (), name, apply)


#: The vectors of the pinned trusted root, the leaf profile and identity form, the signed
#: checkpoints, the key files and the route pairings. Each is judged by both verifiers with
#: its own arguments.
ROW_VECTORS = ("settled-trust-root-", "settled-certificate-profile-",
               "settled-certificate-identity-", "settled-bundle-checkpoint-signed-",
               "settled-bundle-body-verifier-", "settled-key-file-",
               "settled-witness-key-file-", "settled-bundle-route-form-", "settled-route-",
               "settled-certificate-der-", "settled-certificate-sct-",
               "settled-certificate-time-", "settled-certificate-timestamp-",
               "settled-contract-closed-", "refuse-contract-invalid-",
               "settled-certificate-fulcio-", "settled-contract-text-")


def vector_rows(manifest: list[dict]) -> list[dict]:
    """The vectors of :data:`ROW_VECTORS`, normative or not, in manifest order."""
    return [v for v in manifest if v["id"].startswith(ROW_VECTORS)]


#: The completion member whose value decides whether its line is a Sigstore bundle.
_BUNDLE_SWITCH = ("predicate", "repository", "binding", "type")


def _overlap(one: dict, two: dict) -> bool:
    """True when two single faults cannot both be made in one receipt: the same line
    changed as a whole, or one place inside the other."""
    if one["kind"] != two["kind"]:
        if two["kind"] == "bundle":
            one, two = two, one
        if one["kind"] != "bundle" or two["kind"] != "completion":
            return False
        # The bundle is written only while the completion's binding type names a
        # certificate: a fault on that type, or on a member holding it, leaves no bundle.
        shorter = min(len(two["path"]), len(_BUNDLE_SWITCH))
        return two["path"][:shorter] == _BUNDLE_SWITCH[:shorter]
    if not one["path"] or not two["path"]:
        return True
    shorter = min(len(one["path"]), len(two["path"]))
    if one["path"][:shorter] == two["path"][:shorter]:
        return True
    # Two items of one list: removing one shifts the other, so they are made together only
    # when neither is removed; they are counted as overlapping, the same either way.
    split = next(i for i in range(shorter) if one["path"][i] != two["path"][i])
    return isinstance(one["path"][split], int) and isinstance(two["path"][split], int)


def pairs(route: str, count: int, fmt: str = "sha1", seed: int = 0) -> Iterator[dict]:
    """``count`` cases of two single faults of :func:`cases` in one receipt, drawn the same
    way every time: ids ``<route>/pair/<first id>+<second id>``, each with its receipt
    built (``"receipt"``). Pairs whose two faults cannot both be made are skipped: the
    first change took away the place of the second, or left the second nothing to change
    (the builder's ``SystemExit``)."""
    singles = list(cases(route, fmt))
    base = S.passing(route, fmt)
    draw = random.Random(f"{route}/{fmt}/{seed}")
    seen: set = set()
    made = 0
    while made < count and len(seen) < len(singles) ** 2:
        one, two = draw.sample(singles, 2)
        key = (one["id"], two["id"])
        if key in seen or (two["id"], one["id"]) in seen or _overlap(one, two):
            seen.add(key)
            continue
        seen.add(key)
        changed = copy.deepcopy(base)
        try:
            one["apply"](changed)
            two["apply"](changed)
            data = receipt(changed)
        except (IndexError, KeyError, TypeError, SystemExit):
            continue   # the first change took away the place, or the effect, of the second
        made += 1
        yield {"id": f"{route}/pair/{one['id']}+{two['id']}", "kind": "pair",
               "path": (), "fault": "pair", "case": changed, "receipt": data}


def receipt(case: dict) -> bytes:
    """The receipt file of a sweep case: re-linked and re-signed. A line left out (its
    statement ``None``) is not written; the others are as :func:`assemble` writes them,
    with the line signers and the bundle edits the case names."""
    case = dict(case)
    case.pop("_root", None)   # the trusted root a case is judged with: not in the receipt
    options: dict = {}
    signers = case.pop("_signers", None)
    if signers:
        options["signers"] = signers
    edits = tuple(case.pop("_edit", ()))
    if edits:
        def edit(line: bytes) -> bytes:
            for one in edits:
                line = one(line)
            return line
        options["edit"] = {"completion": edit}
    gone = [kind for kind in ("completion", "acceptance") if case.get(kind) is None]
    if not gone:
        return S.assemble(case, **options)
    order = [kind for kind in KINDS if kind in ("completion", "acceptance")
             or case.get(kind) is not None]
    stand_in = {"predicate": {"repository": {"binding": {}}}}
    whole = dict(case, **{kind: stand_in for kind in gone})
    lines = S.assemble(whole, **options).splitlines(keepends=True)
    return b"".join(line for line, kind in zip(lines, order) if kind not in gone)


# -- link faults, not linked again, and the chain link ------------------------------------------

#: Every link between the lines, by the route: the line it is written in, and where.
_STALE = S.sha256(b"ztip test only: a line that is not in this receipt")


def _links(route: str, base: dict) -> list[tuple[str, str, Callable[[dict], None]]]:
    """``(name, line kind, change)`` for each link of ``route``'s passing receipt."""
    found = []
    binding = base["completion"]["predicate"]["repository"]["binding"]
    if binding.get("type") == "plane-enrollment":
        found.append(("completion-binding", "completion", lambda s: s["predicate"]["repository"]
                      ["binding"].__setitem__("digest", {"sha256": _STALE})))
    if base.get("witness") is not None:
        found.append(("witness-subject", "witness",
                      lambda s: s.__setitem__("subject", [{"digest": {"sha256": _STALE}}])))
        found.append(("witness-token-audience", "witness", lambda s: s["predicate"]["token"]
                      .__setitem__("audience", "sha256:" + _STALE)))
    for item in base["acceptance"]["predicate"]["inputAttestations"]:
        name = item["name"]
        found.append((f"acceptance-names-{name}", "acceptance",
                      lambda s, name=name: next(
                          i for i in s["predicate"]["inputAttestations"] if i["name"] == name)
                      ["digest"].__setitem__("sha256", _STALE)))
    return found


@functools.lru_cache(maxsize=None)
def _signer(route: str, kind: str) -> bytes:
    """The key of ``kind``'s role on ``route``'s passing case (P-256 on a p256 route)."""
    role = "gate" if kind == "completion" else ("witness" if kind == "witness" else "plane")
    return S.case_key(S.passing(route, "sha1"), role)


def _resign(route: str, kind: str, changes: list) -> Callable[[bytes], bytes]:
    """An ``assemble`` edit: the written line of ``kind`` with ``changes`` made to its
    statement and signed again by its role's key, before any digest of it is taken. The
    link is not written again: it stays stale."""
    def edit(line: bytes) -> bytes:
        statement = json.loads(base64.b64decode(json.loads(line)["payload"]))
        for change in changes:
            change(statement)
        return S.compact(S.envelope(S.render(statement), _signer(route, kind)))
    return edit


def link_cases(route: str, fmt: str = "sha1", partial: bool = True) -> Iterator[dict]:
    """Each link of ``route``'s passing receipt set to a line not in the receipt and NOT
    linked again, alone and two at a time (the builder re-links every digest, so a stale
    link is never built there). With ``partial`` each case is judged also with
    ``--partial``. Each case: ``{"id", "receipt", "args"}``."""
    base = S.passing(route, fmt)
    links = _links(route, base)
    groups = [(one,) for one in links] + [
        (one, two) for i, one in enumerate(links) for two in links[i + 1:]]
    for group in groups:
        by_kind: dict = {}
        for _, kind, change in group:
            by_kind.setdefault(kind, []).append(change)
        data = S.assemble(base, edit={kind: _resign(route, kind, changes)
                                      for kind, changes in by_kind.items()})
        name = "+".join(n for n, _, _ in group)
        yield {"id": f"{route}/stale-link/{name}", "receipt": data, "args": []}
        if partial:
            yield {"id": f"{route}/stale-link/{name}/partial", "receipt": data,
                   "args": ["--partial"]}


def chain_cases(route: str, fmt: str = "sha1") -> Iterator[dict]:
    """The chain link of ``route``'s passing receipt given each kind of previous receipt:
    linked, missing, stale, forked, reordered, from another repository, with a gap, and
    the receipt itself (C6). Each case: ``{"id", "receipt", "args", "files"}``, ``files``
    mapping a flag to the bytes of the file it names."""
    def made(seq: int, previous_seq: int | None, *, stale: bool = False,
             repository_id: str = S.REPO_ID, fork: bool = False, given: bool = True):
        case = S.passing(route, fmt)
        previous = copy.deepcopy(case)
        when = S.parse_time(case["acceptance"]["predicate"]["timeVerified"]) \
            - __import__("datetime").timedelta(minutes=1)
        previous["acceptance"]["predicate"]["timeVerified"] = when.strftime(
            "%Y-%m-%dT%H:%M:%SZ")
        S.set_chain(previous, seq if fork else previous_seq, repository_id=repository_id)
        data = S.assemble(previous)
        S.set_chain(case, seq, _STALE if stale else S.acceptance_digest(data))
        files = {"--previous-receipt": data} if given else {}
        return S.assemble(case), files

    for name, kwargs in (("linked", {"seq": 1, "previous_seq": 0}),
                         ("missing", {"seq": 1, "previous_seq": 0, "given": False}),
                         ("stale", {"seq": 2, "previous_seq": 1, "stale": True}),
                         ("forked", {"seq": 1, "previous_seq": 0, "fork": True}),
                         ("reordered", {"seq": 1, "previous_seq": 2}),
                         ("another-repository", {"seq": 1, "previous_seq": 0,
                                                 "repository_id": "100002"}),
                         ("gap", {"seq": 3, "previous_seq": 1}),
                         ("gap-at-zero", {"seq": 2, "previous_seq": 0})):
        data, files = made(**kwargs)
        yield {"id": f"{route}/chain/{name}", "receipt": data, "args": [], "files": files}
    case = S.passing(route, fmt)
    S.chained(case, 1)
    itself = S.assemble(case)
    yield {"id": f"{route}/chain/itself", "receipt": itself, "args": [],
           "files": {"--previous-receipt": itself}}


def key_history_cases(route: str, fmt: str = "sha1") -> Iterator[dict]:
    """``route``'s passing receipt at seq 1, signed by the plane's next key, with its
    previous receipt (seq 0, the pinned key) and a key history of one entry (the pinned key
    hands over to the next key at seq 1), that entry changed once: each value of its
    statement (signed again by both keys), each member of its envelope and signature
    entries, its base64, its signatures, and the file's line endings. Each case:
    ``{"id", "receipt", "args", "files"}``."""
    case = S.passing(route, fmt)
    pinned = S.case_key(case, "plane")   # on a p256 route the change hands over to Ed25519
    previous = S.chained(case, 1)
    data = S.assemble(case, signers={"acceptance": (S.PLANE_NEXT,)})
    last = S.acceptance_digest(previous)

    def entry(edit=None) -> bytes:
        return S.key_change(pinned, S.PLANE_NEXT, 1, last=last, edit=edit)

    def made(name: str, history: bytes) -> dict:
        return {"id": f"{route}/key-history/{name}", "receipt": data, "args": [],
                "files": {"--previous-receipt": previous, "--key-history": history}}

    yield made("as-written", entry())
    statement = json.loads(base64.b64decode(json.loads(entry())["payload"]))

    def value(path: tuple, new: Any):
        return lambda doc: _set(doc, path, copy.deepcopy(new) if new is not _GONE else new)

    for where, path in _places(statement):
        old = _get(statement, path)
        faults = STRING_FAULTS if where == "string" else MEMBER_FAULTS
        for name, how in faults.items():
            new = how(old) if where == "string" else how
            if new is not _GONE and type(new) is type(old) and new == old:
                continue
            yield made(f"statement/{_label(path)}/{name}", entry(value(path, new)))
        if where == "string":
            for other in known_values(old):
                yield made(f"statement/{_label(path)}/known-{other}",
                           entry(value(path, other)))

    def enveloped(name: str, edit) -> dict:
        doc = json.loads(entry())
        edit(doc)
        return made(f"envelope/{name}", S.compact(doc) + b"\n")

    def put(where, key, new):
        def edit(doc):
            target = doc if where is None else doc["signatures"][where]
            target[key] = new
        return edit

    yield enveloped("extra-member", put(None, "extra", 1))
    yield enveloped("extra-null-member", put(None, "x", None))
    yield enveloped("signature-extra-member", put(0, "extra", 1))
    yield enveloped("payload-type-other", put(None, "payloadType", "application/json"))
    yield enveloped("old-signature-dropped",
                    lambda doc: doc.__setitem__("signatures", doc["signatures"][1:]))
    yield enveloped("new-signature-dropped",
                    lambda doc: doc.__setitem__("signatures", doc["signatures"][:1]))
    yield enveloped("signatures-swapped",
                    lambda doc: doc.__setitem__("signatures", doc["signatures"][::-1]))
    yield enveloped("stranger-signature-added", lambda doc: doc["signatures"].append(
        S.envelope(base64.b64decode(doc["payload"]), S.STRANGER)["signatures"][0]))
    for name, keyid in KEYID_FAULTS.items():
        yield enveloped(f"keyid/{name}", put(0, "keyid", keyid))
    for name, how in BASE64_FAULTS.items():
        for where, key in ((None, "payload"), (0, "sig")):
            doc = json.loads(entry())
            target = doc if where is None else doc["signatures"][where]
            if how(target[key]) == target[key]:
                continue
            yield enveloped(f"{key}/{name}", put(where, key, how(target[key])))
    one = entry()
    for name, history in (("crlf", one[:-1] + b"\r\n"), ("no-lf", one[:-1]),
                          ("empty-line", b"\n" + one), ("twice", one + one),
                          ("empty-file", b"")):
        yield made(f"file/{name}", history)


def chain_break_cases(route: str, fmt: str = "sha1") -> Iterator[dict]:
    """``route``'s passing receipt at era 1 seq 0, the first acceptance after a chain break:
    the plane lost the key that signed era 0 seq 0 (a stand-in key), and a break record
    signed by the pinned key alone ends era 0 at seq 1, naming that acceptance as the last it
    holds; the receipt names the record's line digest. The record changed once (each value of
    its statement, signed again by the new key; each member of its envelope and signature
    entries; its base64; its signatures; the file's line endings), the receipt naming the
    changed record, and the paths across the break: the era 0 receipt given as the previous
    receipt, and the receipt naming it instead of the break. Then the eras (AC-11 to AC-13):
    era 1 seq 1 linked to era 1 seq 0, an acceptance in an era above the line's last, and
    an era 0 acceptance after the break; and breaks that do not count (AC-14): one signed by
    no key the pinned key reaches, and one after the pinned key. Each case:
    ``{"id", "receipt", "args", "files"}``."""
    case = S.passing(route, fmt)
    pinned = S.case_key(case, "plane")
    lost = S.PLANE_THIRD if pinned == S.PLANE_NEXT else S.PLANE_NEXT
    held = S.chained(case, 1, signers={"enrollment": (lost,), "acceptance": (lost,)})
    last = S.acceptance_digest(held)

    def record(edit=None) -> bytes:
        return S.chain_break(lost, pinned, 1, last=last, edit=edit)

    def receipt_naming(digest: str, era: int = 1, seq: int = 0) -> bytes:
        one = copy.deepcopy(case)
        S.set_chain(one, seq, digest, era=era)
        return S.assemble(one)

    def made(name: str, history: bytes, *, names: bytes | None = None,
             files: dict | None = None) -> dict:
        line = names if names is not None else history.split(b"\n")[0]
        return {"id": f"{route}/chain-break/{name}", "receipt": receipt_naming(S.sha256(line)),
                "args": [], "files": {"--key-history": history, **(files or {})}}

    yield made("as-written", record())
    yield made("previous-across", record(), files={"--previous-receipt": held})
    yield {"id": f"{route}/chain-break/link-held", "receipt": receipt_naming(last), "args": [],
           "files": {"--key-history": record()}}
    # The eras (AC-11 to AC-13).
    first_line = record().split(b"\n")[0]
    first = copy.deepcopy(case)
    first["acceptance"]["predicate"]["timeVerified"] = "2026-01-01T00:00:00Z"
    S.set_chain(first, 0, S.sha256(first_line), era=1)
    first_data = S.assemble(first)
    for name, era, seq, previous, files in (
            ("era/second-linked", 1, 1, S.acceptance_digest(first_data),
             {"--previous-receipt": first_data}),
            ("era/second-no-previous", 1, 1, S.acceptance_digest(first_data), {}),
            ("era/second-gap", 1, 2, S.acceptance_digest(first_data),
             {"--previous-receipt": first_data}),
            ("era/above-line", 2, 0, S.sha256(first_line), {}),
            ("era/old-after-break", 0, 1, last, {"--previous-receipt": held}),
            ("era/old-at-break", 0, 1, last, {}),
            ("era/previous-later-era", 0, 1, last, {"--previous-receipt": first_data}),
            ("era/genesis-later-era", 1, 0, "0" * 64, {})):
        yield {"id": f"{route}/chain-break/{name}", "args": [],
               "receipt": receipt_naming(previous, era, seq),
               "files": {"--key-history": record(), **files}}
    # Breaks that do not count (AC-14).
    for name, history in (
            ("untrusted/not-the-pinned", S.chain_break(lost, S.STRANGER, 1, last=last)),
            ("untrusted/after-pinned", record() + S.chain_break(
                pinned, S.STRANGER, 1, last=S.acceptance_digest(first_data), era=1)),
            ("untrusted/after-pinned-at-zero", record() + S.chain_break(
                pinned, S.STRANGER, 0, last=S.sha256(first_line), era=1)),
            ("untrusted/second-trusted-era", record() + S.chain_break(
                pinned, S.STRANGER, 1, last=S.acceptance_digest(first_data), era=1,
                signers=(pinned,)))):
        yield {"id": f"{route}/chain-break/{name}", "args": [],
               "receipt": receipt_naming(S.sha256(record().split(b"\n")[0])),
               "files": {"--key-history": history}}
    statement = json.loads(base64.b64decode(json.loads(record())["payload"]))

    def value(path: tuple, new: Any):
        return lambda doc: _set(doc, path, copy.deepcopy(new) if new is not _GONE else new)

    for where, path in _places(statement):
        old = _get(statement, path)
        faults = STRING_FAULTS if where == "string" else MEMBER_FAULTS
        for name, how in faults.items():
            new = how(old) if where == "string" else how
            if new is not _GONE and type(new) is type(old) and new == old:
                continue
            yield made(f"statement/{_label(path)}/{name}", record(value(path, new)))
        if where == "string":
            for other in known_values(old):
                yield made(f"statement/{_label(path)}/known-{other}", record(value(path, other)))

    def enveloped(name: str, edit) -> dict:
        doc = json.loads(record())
        edit(doc)
        return made(f"envelope/{name}", S.compact(doc) + b"\n")

    def put(where, key, new):
        def edit(doc):
            target = doc if where is None else doc["signatures"][where]
            target[key] = new
        return edit

    def signed_by(*keys):
        return lambda doc: doc.__setitem__("signatures", S.envelope(
            base64.b64decode(doc["payload"]), *keys)["signatures"])

    yield enveloped("extra-member", put(None, "extra", 1))
    yield enveloped("extra-null-member", put(None, "x", None))
    yield enveloped("signature-extra-member", put(0, "extra", 1))
    yield enveloped("payload-type-other", put(None, "payloadType", "application/json"))
    yield enveloped("signature-dropped", lambda doc: doc.__setitem__("signatures", []))
    yield enveloped("lost-key-only", signed_by(lost))
    yield enveloped("lost-key-added", signed_by(pinned, lost))
    yield enveloped("lost-key-first", signed_by(lost, pinned))
    yield enveloped("stranger-only", signed_by(S.STRANGER))
    yield enveloped("stranger-signature-added", lambda doc: doc["signatures"].append(
        S.envelope(base64.b64decode(doc["payload"]), S.STRANGER)["signatures"][0]))
    for name, keyid in KEYID_FAULTS.items():
        yield enveloped(f"keyid/{name}", put(0, "keyid", keyid))
    for name, how in BASE64_FAULTS.items():
        for where, key in ((None, "payload"), (0, "sig")):
            doc = json.loads(record())
            target = doc if where is None else doc["signatures"][where]
            if how(target[key]) == target[key]:
                continue
            yield enveloped(f"{key}/{name}", put(where, key, how(target[key])))
    one = record()
    for name, history in (("crlf", one[:-1] + b"\r\n"), ("no-lf", one[:-1]),
                          ("empty-line", b"\n" + one), ("twice", one + one),
                          ("empty-file", b"")):
        yield made(f"file/{name}", history, names=one[:-1])


#: The receipts of :func:`era_history_cases`, by name: (era, seq, the key that signs the
#: enrollment and the acceptance, the key that signs the acceptance instead or None).
ERA_RECEIPTS = {
    "era-2-first": (2, 0, "P", None),
    "era-1-held": (1, 1, "M", None),
    "era-1-late": (1, 3, "L", None),
    "era-1-stranger": (1, 1, "M", "S"),
    "era-1-handed-over": (1, 3, "M", None),
    "era-1-above-break": (1, 5, "L", None),
    "era-0-held": (0, 1, "A", None),
    "era-0-stranger": (0, 1, "A", "S"),
}


def era_history_cases(route: str, fmt: str = "sha1") -> Iterator[dict]:
    """Owner decision 39 (AC-16 to AC-18) and the restore break (AC-19): a line of three eras,
    each with its own key history. Era 0 is under A and a break from A to M ends it at seq 3;
    in era 1 M hands over to L at seq 2, and a break from L to the pinned key P ends it at
    seq 4; era 2 is under P. Era 0's history is empty of records but its own (the break
    belongs to the era it starts): era 1's history holds the first break and M's handover,
    era 2's the second break. Each receipt of :data:`ERA_RECEIPTS` is judged with the
    histories given in many ways: every era in its own file, in every order of the files; all
    in one file, in order and reversed; a file given twice; and some eras left out (an
    older era not given, the middle era not given, era 0 given as an empty file before a
    gap). Then the same with both breaks' reason ``PLANE_RESTORED``. The cases of one
    ``group`` hold the same records and must all be judged alike. Each case:
    ``{"id", "receipt", "args", "files"}`` (and ``group``), ``files["--key-history"]`` a list
    of files."""
    import itertools
    case = S.passing(route, fmt)
    pinned = S.case_key(case, "plane")
    others = [k for k in (S.PLANE, S.PLANE_NEXT, S.PLANE_THIRD, S.PLANE_FOURTH)
              if k != pinned]
    keys = {"A": others[0], "M": others[1], "L": others[2], "P": pinned, "S": S.STRANGER}
    marker = {(e, n): S.sha256(f"ztip test only: era {e} seq {n}".encode())
              for e in range(3) for n in range(6)}

    for reason in ("KEY_LOST", "PLANE_RESTORED"):
        first = S.chain_break(keys["A"], keys["M"], 3, last=marker[(0, 2)], reason=reason)
        handover = S.key_change(keys["M"], keys["L"], 2, last=marker[(1, 1)], era=1)
        second = S.chain_break(keys["L"], keys["P"], 4, last=marker[(1, 3)], reason=reason,
                               era=1)
        era = {1: first + handover, 2: second}
        starts = {1: S.sha256(first.split(b"\n")[0]), 2: S.sha256(second.split(b"\n")[0])}
        whole = [era[1], era[2]]
        sets = {
            "split": (whole, "all"),
            "split-reversed": ([era[2], era[1]], "all"),
            "one-file": ([era[1] + era[2]], "all"),
            "one-file-reversed": ([second + handover + first], "all"),
            "era-1-twice": ([era[1], era[2], era[1]], "all"),
            "split-and-one-file": ([era[1], era[1] + era[2]], "all"),
            "era-0-empty": ([b"", era[1], era[2]], "from-0"),
            "era-0-empty-last": ([era[2], era[1], b""], "from-0"),
            "era-0-empty-one-file": ([b"", era[1] + era[2]], "from-0"),
            "era-2-only": ([era[2]], "era-2"),
            "era-1-only": ([era[1]], "era-1"),
            "era-0-empty-gap": ([b"", era[2]], "gap"),
            "handover-left-out": ([first, era[2]], "handover-left-out"),
            "first-break-only": ([first], "first-break"),
        }
        if reason != "KEY_LOST":       # the restore break: as written, and an era left out
            sets = {n: sets[n] for n in ("split", "one-file-reversed", "era-0-empty",
                                         "era-2-only")}
        tag = "lost" if reason == "KEY_LOST" else "restored"
        for name, (era_no, seq, signer, instead) in ERA_RECEIPTS.items():
            one = copy.deepcopy(case)
            previous = starts[era_no] if seq == 0 else marker[(era_no, seq - 1)]
            S.set_chain(one, seq, previous, era=era_no)
            receipt = S.assemble(one, signers={
                "enrollment": (keys[signer],),
                "acceptance": (keys[instead or signer],)})
            for history, (files, group) in sets.items():
                yield {"id": f"{route}/era-history/{tag}/{name}/{history}",
                       "group": f"{route}/era-history/{tag}/{name}/{group}",
                       "receipt": receipt, "args": [],
                       "files": {"--key-history": list(files)}}


# -- P-256 keys and signatures (VF-17 to VF-20) ------------------------------------------------

def _role(kind: str) -> str:
    return {"completion": "gate", "witness": "witness"}.get(kind, "plane")


def _signed_bytes(doc: dict) -> bytes:
    return S.pae(doc["payloadType"], base64.b64decode(doc["payload"]))


def _p256_resigned(change) -> Callable[[bytes], bytes]:
    def edit(line: bytes) -> bytes:
        doc = json.loads(line)
        for entry in doc["signatures"]:
            entry["sig"] = S.b64(S.p256_change(change, base64.b64decode(entry["sig"]),
                                               _signed_bytes(doc)))
        return S.compact(doc)
    return edit


def _p256_beside_valid(change) -> Callable[[bytes], bytes]:
    def edit(line: bytes) -> bytes:
        doc = json.loads(line)
        valid = doc["signatures"][0]
        doc["signatures"] = [dict(valid, sig=S.b64(S.p256_change(
            change, base64.b64decode(valid["sig"]), _signed_bytes(doc)))), valid]
        return S.compact(doc)
    return edit


def _name_raw(case: dict, algorithm: str, raw: bytes, key_id: str | None = None) -> None:
    key = case["enrollment"]["predicate"]["key"]
    digest = S.sha256(raw)
    key.update(algorithm=algorithm, publicKey=S.b64(raw),
               keyId=key_id or f"{algorithm}:SHA256:{digest}")
    case["enrollment"]["subject"] = [{"digest": {"sha256": digest}}]


def p256_cases(route: str, fmt: str = "sha1") -> Iterator[dict]:
    """On a route signed by P-256 keys: every line a P-256 key signs with its signatures in
    each form that is not the one form (alone, and beside the valid one) and signed by the
    Ed25519 key of its role instead; the enrollment naming each bad P-256 key, a key of
    one algorithm under the other's name or id; the witness line naming its key under the
    other algorithm's id; and the plane's and the witness's key files holding each bad key
    in both forms, or the real key under the other algorithm's id. Each case:
    ``{"id", "receipt", "args", "set"}`` (``set``: flags whose value the case replaces,
    bytes for a file's content)."""
    if not route.startswith("p256-"):
        return
    base = S.passing(route, fmt)
    passing = S.assemble(base)
    ed25519 = {"gate": S.GATE, "plane": S.PLANE, "witness": S.WITNESS}

    def made(name: str, data: bytes, set_: dict | None = None) -> dict:
        return {"id": f"{route}/p256/{name}", "receipt": data, "args": [], "set": set_ or {}}

    for kind in KINDS:
        if base.get(kind) is None or S.algorithm(S.case_key(base, _role(kind))) != "ecdsa-p256":
            continue
        for name, (_what, change) in S.P256_SIGNATURE_FAULTS.items():
            yield made(f"{kind}/signature/{name}",
                       S.assemble(base, edit={kind: _p256_resigned(change)}))
            yield made(f"{kind}/signature/{name}/beside-valid",
                       S.assemble(base, edit={kind: _p256_beside_valid(change)}))
        yield made(f"{kind}/signed-by-ed25519-key",
                   S.assemble(base, signers={kind: (ed25519[_role(kind)],)}))
        yield made(f"{kind}/signed-by-p256-stranger",
                   S.assemble(base, signers={kind: (S.STRANGER_P256,)}))
    bad = S.bad_p256_keys()
    gate = S.case_key(base, "gate")
    if base.get("enrollment") is not None:
        for name, (_what, raw) in bad.items():
            case = copy.deepcopy(base)
            _name_raw(case, "ecdsa-p256", raw)
            yield made(f"enrollment/key/{name}", S.assemble(case))
        for name, algorithm, raw, prefix in (
                ("p256-key-as-ed25519", "ed25519", S.public(S.GATE_P256), "ed25519"),
                ("ed25519-key-as-p256", "ecdsa-p256", S.public(S.GATE), "ecdsa-p256"),
                ("p256-key-ed25519-id", "ecdsa-p256", S.public(S.GATE_P256), "ed25519"),
                ("ed25519-key-p256-id", "ed25519", S.public(S.GATE), "ecdsa-p256"),
                ("p256-key-old-id", "ecdsa-p256", S.public(S.GATE_P256), "")):
            case = copy.deepcopy(base)
            key_id = (f"{prefix}:" if prefix else "") + "SHA256:" + S.sha256(raw)
            _name_raw(case, algorithm, raw, key_id)
            signer = S.GATE_P256 if raw == S.public(S.GATE_P256) else S.GATE
            yield made(f"enrollment/key/{name}",
                       S.assemble(case, signers={"completion": (signer,)}))
        if gate == S.GATE_P256:
            case = copy.deepcopy(base)
            yield made("enrollment/gate-signs-with-ed25519",
                       S.assemble(case, signers={"completion": (S.GATE,)}))
    if base.get("witness") is not None:
        witness = S.case_key(base, "witness")
        for prefix in ("ed25519", "ecdsa-p256", ""):
            case = copy.deepcopy(base)
            key_id = (f"{prefix}:" if prefix else "") + "SHA256:" + S.sha256(S.public(witness))
            if key_id == S.key_id(witness):
                continue
            case["witness"]["predicate"]["witness"]["keyId"] = key_id
            yield made(f"witness/key-id/{prefix or 'old-form'}", S.assemble(case))
    roles = [("plane", "--plane-key")] + (
        [("witness", "--witness-key")] if base.get("witness") is not None else [])
    for role, flag in roles:
        key = S.case_key(base, role)
        if S.algorithm(key) != "ecdsa-p256":
            continue
        for name, (_what, raw) in bad.items():
            key_id = "ecdsa-p256:SHA256:" + S.sha256(raw)
            yield made(f"{role}-key-file/pem/{name}", passing,
                       {flag: S.pem(raw), flag + "-id": key_id})
            yield made(f"{role}-key-file/raw-line/{name}", passing,
                       {flag: S.b64(raw).encode() + b"\n", flag + "-id": key_id})
        for prefix in ("ed25519", "ecdsa-p384", "ECDSA-P256", ""):
            key_id = (f"{prefix}:" if prefix else "") + "SHA256:" + S.sha256(S.public(key))
            yield made(f"{role}-key-file/id/{prefix or 'old-form'}", passing,
                       {flag: S.public_pem(key), flag + "-id": key_id})
        yield made(f"{role}-key-file/raw-line", passing,
                   {flag: S.b64(S.public(key)).encode() + b"\n"})


__all__ = ["ROUTES", "KINDS", "STRING_FAULTS", "MEMBER_FAULTS", "BASE64_FAULTS",
           "INTEGER_FAULTS",
           "KEYID_FAULTS", "LINE_FAULTS", "cases", "bundle_cases", "row_cases", "root_cases",
           "pairs", "receipt", "link_cases", "chain_cases", "key_history_cases",
           "chain_break_cases", "p256_cases",
           "standard_base64"]


#: The small histories of :func:`history_order_cases`, by name: each a list of records,
#: ``(kind, old, new, era, seq, extra)`` with keys named "A", "M", "L" (plane keys the
#: verifier did not pin), "P" (the pinned key), "S" (a stranger's Ed25519 key) and "T" (a
#: stranger's P-256 key). "H" is the honest break from L to P at seq 3 that the receipt, at
#: era 1 seq 0, names; "H2" the same break signed again by P and L (another envelope).
HISTORY_ORDER_BASES = {
    "honest": ["A>M@1", "M>L@2", "H"],
    "idle-same-seq": ["A>M@2", "M>L@2", "H"],
    "forged-before": ["A>M@1", "M>L@2", "H", "brk A>S@1"],
    "forged-same-old": ["A>L@2", "H", "brk L>S@3"],
    "forged-p256": ["A>L@2", "H", "brk A>T@2"],
    "forged-from-pinned": ["A>L@2", "H", "brk P>S@1.0"],
    "trusted-fork": ["A>L@2", "H", "L>M@3"],
    "trusted-fork-and-forged": ["A>L@2", "H", "L>M@3", "brk A>S@2"],
    "copies": ["A>L@2", "H", "H2"],
    "copies-second-named": ["A>L@2", "H", "H2", "name H2"],
    "broken": ["A>L@2", "S>M@2", "H"],
    "loop-beside": ["A>M@1", "M>A@2", "H"],
}


def history_order_cases(route: str, fmt: str = "sha1") -> Iterator[dict]:
    """``route``'s passing receipt at era 1 seq 0, signed by the pinned key P, with each small
    history of :data:`HISTORY_ORDER_BASES` given in every order of its lines (AC-5, AC-14:
    the order of a key history's lines never changes a verdict). The receipt names the honest
    break's line digest (or, for ``copies-second-named``, its second envelope's). Each case:
    ``{"id", "group", "receipt", "args", "files"}``; the cases of one ``group`` must all be
    judged alike."""
    import itertools
    case = S.passing(route, fmt)
    pinned = S.case_key(case, "plane")
    others = [k for k in (S.PLANE, S.PLANE_NEXT, S.PLANE_THIRD, S.PLANE_FOURTH)
              if k != pinned]
    keys = {"A": others[0], "M": others[1], "L": others[2], "P": pinned,
            "S": S.STRANGER, "T": S.STRANGER_P256}
    marker = {n: S.sha256(f"ztip test only: era 0 seq {n}".encode()) for n in range(6)}
    honest = S.chain_break(keys["L"], pinned, 3, last=marker[2])
    again = S.chain_break(keys["L"], pinned, 3, last=marker[2], signers=(pinned, keys["L"]))
    started = S.sha256(honest.split(b"\n")[0])

    def line(item: str) -> bytes:
        if item == "H":
            return honest
        if item == "H2":
            return again
        kind, _, item = item.rpartition(" ")
        pair, _, at = item.partition("@")
        old, new = (keys[k] for k in pair.split(">"))
        era, _, seq = at.partition(".") if "." in at else ("0", "", at)
        era, seq = int(era), int(seq)
        last = started if (era, seq) == (1, 0) else marker[seq - 1]
        if kind == "brk":
            return S.chain_break(old, new, seq, last=last, era=era)
        return S.key_change(old, new, seq, last=last, era=era)

    for name, items in HISTORY_ORDER_BASES.items():
        names = S.sha256(again.split(b"\n")[0]) if "name H2" in items else started
        lines = [line(i) for i in items if not i.startswith("name ")]
        one = copy.deepcopy(case)
        S.set_chain(one, 0, names, era=1)
        receipt = S.assemble(one)
        for order in itertools.permutations(range(len(lines))):
            yield {"id": f"{route}/history-order/{name}/" + "".join(str(i) for i in order),
                   "group": f"{route}/history-order/{name}", "receipt": receipt, "args": [],
                   "files": {"--key-history": b"".join(lines[i] for i in order)}}


def long_line_case(route: str, eras: int, *, per_era: int = 16, fmt: str = "sha1",
                   forged: bool = False) -> dict:
    """Conformance review 28's long lines: a line of ``eras`` eras, one key history file an
    era, and ``route``'s passing receipt in the last era, signed by the line's newest key, the
    pinned one. Era 0 holds ``per_era`` key changes at seqs 1 onward; each later era holds the
    break that starts it (ending the era before at the seq above that era's last change), then
    ``per_era - 1`` key changes, so every era's history holds ``per_era`` records.

    ``forged``: whoever holds the key a published ``KEY_COMPROMISED`` break hands over from
    made every record before that break, in made-up eras; the break itself, the last era's
    only record, ends era 0 as the real one did, so the made-up eras do not line up with it
    (``KEY_INVALID``). Returns ``{"receipt", "files": {"--key-history": [one file an era]}}``."""
    case = S.passing(route, fmt)
    pinned = S.case_key(case, "plane")
    steps = []                            # (kind, era, seq, reason) in the line's order
    for era in range(eras):
        last = era == eras - 1
        if era:
            ended = per_era + 1 if era == 1 else per_era
            steps.append(("break", 0 if forged and last else era - 1, ended,
                          "KEY_COMPROMISED" if forged and last else "KEY_LOST"))
        changes = per_era if era == 0 else (0 if forged and last else per_era - 1)
        steps += [("change", era, seq, None) for seq in range(1, changes + 1)]
    keys = [bytes.fromhex(S.sha256(b"ztip test only: long line key %d" % i))
            for i in range(len(steps))] + [pinned]
    files: list[list[bytes]] = [[] for _ in range(eras)]
    era_of = 0
    for i, (kind, era, seq, reason) in enumerate(steps):
        last = S.sha256(f"ztip test only: long line era {era} seq {seq - 1}".encode())
        if kind == "break":
            era_of += 1
            files[era_of].append(S.chain_break(keys[i], keys[i + 1], seq, last=last,
                                               reason=reason, era=era))
        else:
            files[era_of].append(S.key_change(keys[i], keys[i + 1], seq, last=last, era=era))
    kind, era, seq, _ = steps[-1]
    one = copy.deepcopy(case)
    if kind == "break":
        S.set_chain(one, 0, S.sha256(files[-1][-1].split(b"\n")[0]), era=era + 1)
    else:
        # Its link names the acceptance the last key change names as the old key's last.
        S.set_chain(one, seq, S.sha256(f"ztip test only: long line era {era} seq {seq - 1}"
                                       .encode()), era=era)
    return {"receipt": S.assemble(one),
            "files": {"--key-history": [b"".join(lines) for lines in files]}}
