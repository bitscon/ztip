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

:func:`assemble` then links every digest again and signs every line with the
published test keys, as the vectors are built, so each case differs from the
passing receipt in exactly one place. The differential check
(``scripts/v2-differential.py``) judges every case with two verifiers and fails
on any difference in verdict or codes; ``scripts/build-v2-vectors.py`` pins a
subset as normative vectors.
"""

from __future__ import annotations

import copy
from typing import Any, Callable, Iterator

import v2_test_signing as S

#: The passing cases the sweep starts from, by the pass vector whose arguments it uses.
ROUTES = {"level-1": "pass-level-1-sha1", "plane-witnessed": "pass-plane-witnessed-sha1"}
KINDS = ("enrollment", "completion", "witness", "acceptance")
_GONE = object()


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


def _set(doc: Any, path: tuple, value: Any) -> None:
    parent = _get(doc, path[:-1])
    if value is _GONE:
        del parent[path[-1]]
    else:
        parent[path[-1]] = value


def _label(path: tuple) -> str:
    return "/".join(str(step) for step in path) or "(top)"


#: Faults of a whole line, by name: each changes the statement or its signing.
LINE_FAULTS = ("name-outside-ascii", "extra-top-level-member", "signed-by-stranger")


def _line_fault(case: dict, kind: str, name: str) -> dict:
    changed = copy.deepcopy(case)
    statement = changed[kind]
    if name == "name-outside-ascii":
        statement["predicate"]["note\x01"] = 1
    elif name == "extra-top-level-member":
        statement["extra"] = 1
    else:
        changed["_signers"] = {kind: (S.STRANGER,)}
    return changed


def cases(route: str, fmt: str = "sha1") -> Iterator[dict]:
    """Every case of the sweep for one passing route: ``{"id", "kind", "path",
    "fault", "case"}`` (``case`` is the changed case, ready for :func:`receipt`).
    A change that leaves the value as it was is skipped."""
    base = S.passing(route, fmt)
    for kind in KINDS:
        statement = base.get(kind)
        if not isinstance(statement, dict):
            continue
        changed = copy.deepcopy(base)
        changed[kind] = None
        yield {"id": f"{route}/{kind}/line-left-out", "kind": kind, "path": (),
               "fault": "line-left-out", "case": changed}
        for name in LINE_FAULTS:
            yield {"id": f"{route}/{kind}/line/{name}", "kind": kind, "path": (),
                   "fault": name, "case": _line_fault(base, kind, name)}
        for where, path in _places(statement):
            faults = STRING_FAULTS if where == "string" else MEMBER_FAULTS
            for name, how in faults.items():
                old = _get(statement, path)
                new = how(old) if where == "string" else how if how is _GONE else copy.deepcopy(how)
                if new is not _GONE and type(new) is type(old) and new == old:
                    continue
                changed = copy.deepcopy(base)
                _set(changed[kind], path, new)
                yield {"id": f"{route}/{kind}/{_label(path)}/{name}", "kind": kind,
                       "path": path, "fault": name, "case": changed}


def receipt(case: dict) -> bytes:
    """The receipt file of a sweep case: re-linked and re-signed. A line left out (its
    statement ``None``) is not written; the others are as :func:`assemble` writes them."""
    signers = case.get("_signers")
    if signers:
        case = {key: value for key, value in case.items() if key != "_signers"}
        return S.assemble(case, signers=signers)
    order = [kind for kind in KINDS if kind in ("completion", "acceptance")
             or case.get(kind) is not None]
    gone = [kind for kind in ("completion", "acceptance") if case.get(kind) is None]
    if not gone:
        return S.assemble(case)
    stand_in = {"predicate": {"repository": {"binding": {}}}}
    whole = dict(case, **{kind: stand_in for kind in gone})
    lines = S.assemble(whole).splitlines(keepends=True)
    return b"".join(line for line, kind in zip(lines, order) if kind not in gone)


__all__ = ["ROUTES", "KINDS", "STRING_FAULTS", "MEMBER_FAULTS", "LINE_FAULTS", "cases",
           "receipt"]
