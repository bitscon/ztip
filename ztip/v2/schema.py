"""Strict structural validation of ZTIP 2.0 statements, with no dependency.

Rule R0 runs before every other rule: each statement of a receipt and each
contract text in hand must match its JSON Schema (``schemas/v2/``). The schemas
are the one definition of the shapes. This module reads them (the copies shipped
in the package, ``ztip/v2/schemas/``, kept byte-identical to ``schemas/v2/`` by a
test) and applies them with a small interpreter for exactly the JSON Schema
2020-12 keywords they use. A schema that uses any other keyword is refused when
it is loaded, so a keyword can never be silently ignored.

One deliberate difference from JSON Schema: ``"type": "integer"`` accepts only a
number written without a fraction or exponent (a Python ``int``). JSON Schema
2020-12 also accepts ``1.0``; ZTIP does not, and says so in the documents. The
equivalence test runs the reference validator with the same integer rule.

A test runs a large corpus of mutated statements through this module and through
the ``jsonschema`` reference implementation and requires the same answer.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from functools import lru_cache
from importlib import resources
from typing import Any, Iterator

from . import jsonio

#: The schema for each document kind.
SCHEMA_FILES = {
    "completion": "completion-v1.schema.json",
    "enrollment": "gate-key-v1.schema.json",
    "acceptance": "acceptance-v1.schema.json",
    "contract": "contract-terms-v1.schema.json",
    "witness": "witness-v1.schema.json",
    "revocations": "revocations-v1.schema.json",
    "key-change": "key-change-v1.schema.json",
    "chain-break": "chain-break-v1.schema.json",
}

SUPPORTED_KEYWORDS = frozenset({
    "$schema", "$id", "$comment", "title", "description", "$defs", "$ref",
    "type", "const", "enum",
    "required", "properties", "additionalProperties", "propertyNames", "minProperties",
    "maxProperties",
    "items", "minItems", "maxItems", "uniqueItems", "contains",
    "pattern", "minLength", "maxLength", "format",
    "minimum", "maximum",
    "anyOf", "not", "if", "then",
})

#: Nesting deeper than this many arrays and objects is refused before any
#: keyword is applied: the same exact limit as the strict JSON reader.
MAX_DEPTH = jsonio.MAX_DEPTH

_DATE_TIME = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:[.][0-9]+)?Z")


class SchemaError(Exception):
    """A schema uses something this interpreter does not implement."""


@lru_cache(maxsize=None)
def _documents() -> dict[str, dict]:
    docs = {}
    folder = resources.files(__package__).joinpath("schemas")
    for entry in folder.iterdir():
        if entry.name.endswith(".schema.json"):
            doc = json.loads(entry.read_text("utf-8"))
            _check_keywords(doc, entry.name)
            docs[doc["$id"]] = doc
    return docs


def _check_keywords(node: Any, where: str) -> None:
    if isinstance(node, dict):
        unknown = set(node) - SUPPORTED_KEYWORDS
        if unknown:
            raise SchemaError(f"{where}: unsupported keywords {sorted(unknown)}")
        for key, value in node.items():
            if key in ("properties", "$defs"):
                for name, sub in value.items():
                    _check_keywords(sub, f"{where}/{key}/{name}")
            elif key in ("additionalProperties", "propertyNames", "items", "contains",
                         "not", "if", "then"):
                _check_keywords(value, f"{where}/{key}")
            elif key == "anyOf":
                for i, sub in enumerate(value):
                    _check_keywords(sub, f"{where}/anyOf/{i}")
            elif key == "format" and value != "date-time":
                raise SchemaError(f"{where}: unsupported format {value!r}")
    elif not isinstance(node, bool):
        raise SchemaError(f"{where}: a schema must be an object or a boolean")


def validate(kind: str, document: Any) -> list[str]:
    """Every problem with ``document`` as a ``kind`` (see :data:`SCHEMA_FILES`).

    An empty list means it matches its schema. Never raises on any JSON value.
    """
    docs = _documents()
    root_id = SCHEMA_FILES[kind]
    if jsonio.deeper_than(document, MAX_DEPTH):
        return [f"$: nested deeper than {MAX_DEPTH} levels"]
    return list(_errors(docs[root_id], document, "$", root_id, docs))


def _resolve(ref: str, base: str, docs: dict) -> tuple[Any, str]:
    target, _, pointer = ref.partition("#")
    doc_id = target or base
    node: Any = docs[doc_id]
    for part in [p for p in pointer.split("/") if p]:
        node = node[part.replace("~1", "/").replace("~0", "~")]
    return node, doc_id


def _type_ok(name: str, value: Any) -> bool:
    if name == "object":
        return isinstance(value, dict)
    if name == "array":
        return isinstance(value, list)
    if name == "string":
        return isinstance(value, str)
    if name == "boolean":
        return isinstance(value, bool)
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if name == "null":
        return value is None
    raise SchemaError(f"unsupported type {name!r}")


def json_equal(a: Any, b: Any) -> bool:
    """Equality as JSON means it: ``true`` is not ``1``; ``1`` equals ``1.0``."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(json_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(json_equal(a[k], b[k]) for k in a)
    if type(a) is not type(b):
        return False
    return a == b


def _canonical(value: Any) -> Any:
    """A hashable key that is equal for two values exactly when :func:`json_equal`
    says they are: ``1`` and ``1.0`` share a key, ``true`` and ``1`` do not, and
    member order does not matter."""
    if isinstance(value, bool):
        return ("b", value)
    if isinstance(value, (int, float)):
        return ("n", value)
    if isinstance(value, str):
        return ("s", value)
    if value is None:
        return ("z",)
    if isinstance(value, list):
        return ("l", tuple(_canonical(item) for item in value))
    if isinstance(value, dict):
        return ("d", frozenset((key, _canonical(item)) for key, item in value.items()))
    return ("?", id(value))


def all_unique(items: list) -> bool:
    """True when no two items are equal as JSON. Linear in the size of ``items``:
    each item is reduced once to a hashable key, never compared pairwise."""
    seen = set()
    for item in items:
        key = _canonical(item)
        if key in seen:
            return False
        seen.add(key)
    return True


def _date_time_ok(value: str) -> bool:
    match = _DATE_TIME.fullmatch(value)
    if not match:
        return False
    try:
        datetime(*(int(g) for g in match.groups()))
    except ValueError:
        return False
    return True


def _errors(schema: Any, value: Any, path: str, base: str, docs: dict) -> Iterator[str]:
    if schema is True:
        return
    if schema is False:
        yield f"{path}: not allowed"
        return
    if "$ref" in schema:
        target, target_base = _resolve(schema["$ref"], base, docs)
        yield from _errors(target, value, path, target_base, docs)
    if "type" in schema and not _type_ok(schema["type"], value):
        yield f"{path}: not of type {schema['type']}"
        return
    if "const" in schema and not json_equal(schema["const"], value):
        yield f"{path}: not the required value"
    if "enum" in schema and not any(json_equal(option, value) for option in schema["enum"]):
        yield f"{path}: not one of the allowed values"
    if isinstance(value, str):
        too_long = "maxLength" in schema and len(value) > schema["maxLength"]
        if "minLength" in schema and len(value) < schema["minLength"]:
            yield f"{path}: too short"
        if too_long:
            # Refused on its length; a pattern is never run over an overlong string.
            yield f"{path}: too long"
        elif "pattern" in schema and re.search(schema["pattern"], value) is None:
            yield f"{path}: does not match its pattern"
        if not too_long and schema.get("format") == "date-time" and not _date_time_ok(value):
            yield f"{path}: not a date-time"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            yield f"{path}: below the minimum"
        if "maximum" in schema and value > schema["maximum"]:
            yield f"{path}: above the maximum"
    if isinstance(value, dict):
        for name in schema.get("required", ()):
            if name not in value:
                yield f"{path}: missing {name}"
        if "minProperties" in schema and len(value) < schema["minProperties"]:
            yield f"{path}: too few members"
        if "maxProperties" in schema and len(value) > schema["maxProperties"]:
            yield f"{path}: too many members"
        properties = schema.get("properties", {})
        for name, item in value.items():
            where = f"{path}.{json.dumps(name)}"
            if name in properties:
                yield from _errors(properties[name], item, where, base, docs)
            elif "additionalProperties" in schema:
                yield from _errors(schema["additionalProperties"], item, where, base, docs)
            if "propertyNames" in schema:
                for problem in _errors(schema["propertyNames"], name, where, base, docs):
                    yield f"{where}: member name: {problem}"
    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            yield f"{path}: too few items"
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            yield f"{path}: too many items"
        if schema.get("uniqueItems") and not all_unique(value):
            yield f"{path}: items are not unique"
        if "items" in schema:
            for i, item in enumerate(value):
                yield from _errors(schema["items"], item, f"{path}[{i}]", base, docs)
        if "contains" in schema and not any(
                _valid(schema["contains"], item, base, docs) for item in value):
            yield f"{path}: no item matches what it must contain"
    if "anyOf" in schema and not any(_valid(sub, value, base, docs) for sub in schema["anyOf"]):
        yield f"{path}: matches none of the allowed forms"
    if "not" in schema and _valid(schema["not"], value, base, docs):
        yield f"{path}: matches a form that is not allowed"
    if "if" in schema and _valid(schema["if"], value, base, docs) and "then" in schema:
        yield from _errors(schema["then"], value, path, base, docs)


def _valid(schema: Any, value: Any, base: str, docs: dict) -> bool:
    return next(_errors(schema, value, "$", base, docs), None) is None
