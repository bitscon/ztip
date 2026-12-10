"""Find every dictionary or set lookup in the verifier whose key is not known to be
a string.

A value read from a statement, a contract, a revocation list or a certificate
can be any JSON type. Used as a key in a ``dict`` or ``set`` lookup, a list or
an object raises ``TypeError`` (unhashable), and the verifier reaches its
internal-error path from a receipt: that is a fault of its own, not a verdict.
Every such lookup must go through the guard (``ztip.v2.guard.member`` or
``lookup``), or the key must be shown to be a string where it is used.

:func:`lookups` lists every lookup site that is not plainly safe. A site is
plainly safe when its key is

* a literal, or a module constant (an upper-case name such as ``LEVEL_RANK`` or
  ``C.TIME_INVALID``);
* checked where it is used: an earlier ``isinstance(key, str)`` (or ``int`` or
  ``bytes``) or ``member(key, ...)`` in the same ``and`` chain, in the test of an
  enclosing ``if`` or conditional expression, after a ``not ...`` in the same
  ``or`` chain, or in an earlier ``if not isinstance(key, str): return`` (or
  ``continue``, ``break``, ``raise``) in the same block;
* a loop variable over a literal tuple or list, or over a module constant.

A lookup is a call of ``.get``, ``.setdefault`` or ``.pop`` with a key, ``key in
X`` or ``key not in X`` (not against a literal tuple or list, which compares
with ``==`` and never hashes), ``X[key]``, and every path step after the first
argument of the package's ``_get`` helper. It is also every place that hashes a
key to store it: a set display (``{key}``, ``{'a', key}``, ``{*keys}``), ``X.add(key)``
and ``X.discard(key)``, ``set([key])`` and ``frozenset((key,))`` (a list or tuple
display handed to a set builder), and ``dict.fromkeys([key])``. :data:`FORMS`
names every form, and the self-test plants each one.

A check counts only where it must hold. ``isinstance(key, str) or other`` shows
nothing about the key, nor does a check under ``not`` inside an ``and``: neither
is taken for a guard.

Not covered: a set or key builder whose argument is not a display (``set(values)``,
``{v for v in values}``, ``dict.fromkeys(values)``) and a dictionary display
(``{key: 1}``). Their keys are not written where the builder is called, so each
needs a review of where the elements come from; the runtime type test (every
JSON type at every member, tests/test_v2_lookups_and_output_failures.py) is what covers them.

Every other site is listed with the function it is in and its source text; the
test holds a reviewed register of them, each with the reason its key is a
string, and fails on any site that is neither safe nor registered, and on any
register entry that no longer matches a site.
"""

from __future__ import annotations

import ast

LOOKUP_METHODS = ("get", "setdefault", "pop")
#: Methods that hash their one argument to store or remove it: ``seen.add(key)``.
STORE_METHODS = ("add", "discard")
#: Builders that hash every element of their argument: ``set([key])``.
SET_BUILDERS = ("set", "frozenset")
#: ``dict.fromkeys(keys)`` hashes every element of its first argument.
KEY_BUILDER_METHODS = ("fromkeys",)
#: Every form of lookup :func:`lookups` sees. tests/test_v2_lookup_guard_forms.py
#: plants each one, unguarded, and requires that it is found.
FORMS = (
    "method",            # X.get(key), X.setdefault(key, ...), X.pop(key)
    "membership",        # key in X, key not in X
    "subscript",         # X[key]
    "path helper",       # _get(X, 'a', key)
    "set display",       # {key}, {'a', key}, {*keys}
    "store method",      # X.add(key), X.discard(key)
    "set builder",       # set([key]), set((key,)), frozenset([key])
    "fromkeys",          # dict.fromkeys([key]), {}.fromkeys((key,), 0)
    "isinstance-or",     # isinstance(key, str) or other: shows nothing about key
)
#: Calls whose first argument is checked to be a string (or the lookup refused).
MEMBER_GUARDS = ("member", "_member")
#: The package's path helper: every argument after the first is a lookup key.
PATH_HELPERS = ("_get",)
SAFE_TYPES = ("str", "int", "bytes")


def _parents(tree: ast.AST) -> dict:
    parent = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parent[child] = node
    return parent


def _annotation_ids(tree: ast.AST) -> set:
    ids = set()
    for node in ast.walk(tree):
        found = []
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            found.append(node.returns)
            a = node.args
            for arg in a.args + a.kwonlyargs + a.posonlyargs + [a.vararg, a.kwarg]:
                if arg is not None:
                    found.append(arg.annotation)
        elif isinstance(node, ast.AnnAssign):
            found.append(node.annotation)
        for annotation in found:
            if annotation is not None:
                ids.update(id(n) for n in ast.walk(annotation))
    return ids


def _constant(key: ast.AST) -> bool:
    if isinstance(key, ast.Constant):
        return True
    if isinstance(key, ast.Name) and key.id.isupper():
        return True
    if isinstance(key, ast.Attribute) and key.attr.isupper():
        return True
    return False


def _is_check(node: ast.AST, src: str) -> bool:
    """``node`` is itself a check that ``src`` is a string (or int, or bytes)."""
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.args
            and ast.unparse(node.args[0]) == src):
        return False
    if node.func.id in MEMBER_GUARDS:
        return True
    if node.func.id == "isinstance" and len(node.args) == 2:
        kinds = node.args[1]
        names = [ast.unparse(e) for e in (kinds.elts if isinstance(kinds, ast.Tuple)
                                          else [kinds])]
        return bool(names) and all(n in SAFE_TYPES for n in names)
    return False


def _checks(expr: ast.AST, src: str) -> bool:
    """``expr`` being true shows that ``src`` is a string (or int, or bytes): it is
    the check itself, or an ``and`` chain with such a part. A check under ``or``
    (``isinstance(key, str) or other``), under ``not`` or inside any other
    expression shows nothing about the key and does not count."""
    if _is_check(expr, src):
        return True
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.And):
        return any(_checks(value, src) for value in expr.values)
    return False


def _negated(test: ast.AST, src: str) -> bool:
    """``not <check of src>`` is the test or one of its ``or`` parts."""
    parts = test.values if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or) \
        else [test]
    return any(isinstance(p, ast.UnaryOp) and isinstance(p.op, ast.Not)
               and _checks(p.operand, src) for p in parts)


def _exits(body: list) -> bool:
    return bool(body) and isinstance(body[-1], (ast.Return, ast.Continue, ast.Raise,
                                                ast.Break))


def _loop_over_constants(target_src: str, loop: ast.AST) -> bool:
    if isinstance(loop, (ast.For, ast.comprehension)):
        names = {ast.unparse(n) for n in ast.walk(loop.target) if isinstance(n, ast.Name)}
        if target_src in names:
            it = loop.iter
            if isinstance(it, (ast.Tuple, ast.List)) and all(
                    isinstance(e, (ast.Constant, ast.Tuple)) for e in it.elts):
                return True
            if _constant(it):
                return True
    return False


def _guarded(node: ast.AST, key: ast.AST, parent: dict) -> bool:
    src = ast.unparse(key)
    child, cur = node, parent.get(node)
    while cur is not None:
        if isinstance(cur, ast.BoolOp):
            index = next(i for i, v in enumerate(cur.values) if v is child)
            earlier = cur.values[:index]
            if isinstance(cur.op, ast.And) and any(_checks(v, src) for v in earlier):
                return True
            if isinstance(cur.op, ast.Or) and any(_negated(v, src) for v in earlier):
                return True
        if isinstance(cur, (ast.If, ast.While)) and child in cur.body \
                and _checks(cur.test, src) and not _negated(cur.test, src):
            return True
        if isinstance(cur, ast.IfExp) and child is cur.body \
                and _checks(cur.test, src) and not _negated(cur.test, src):
            return True
        if isinstance(cur, (ast.For, ast.comprehension)) and _loop_over_constants(src, cur):
            return True
        if isinstance(cur, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            if any(_loop_over_constants(src, gen) for gen in cur.generators):
                return True
            if any(_checks(test, src) for gen in cur.generators for test in gen.ifs):
                return True
        block = getattr(cur, "body", None)
        if isinstance(block, list) and child in block:
            for stmt in block[:block.index(child)]:
                if isinstance(stmt, ast.If) and _negated(stmt.test, src) and _exits(stmt.body):
                    return True
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            return False
        child, cur = cur, parent.get(cur)
    return False


def _function(node: ast.AST, parent: dict) -> str:
    names = []
    cur = parent.get(node)
    while cur is not None:
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.append(cur.name)
        cur = parent.get(cur)
    return ".".join(reversed(names)) or "<module>"


def _elements(arg: ast.AST) -> list:
    """The keys a set or key builder hashes when its argument is a list or tuple
    display: ``set([key])``, ``dict.fromkeys((a, key))``. A set display as the
    argument reports itself. Any other argument is not covered (see the module
    text): its elements are not written where the builder is called."""
    if isinstance(arg, (ast.List, ast.Tuple)):
        return [(e.value if isinstance(e, ast.Starred) else e, None) for e in arg.elts]
    return []


def _keys(node: ast.AST):
    """The lookup keys at ``node``, if it is a lookup: ``(key, where)`` pairs, where
    ``where`` is the node the search for a guard starts from (``None``: ``node``)."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
            and node.func.attr in LOOKUP_METHODS and node.args:
        return [(node.args[0], None)]
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
            and node.func.attr in STORE_METHODS and len(node.args) == 1:
        return [(node.args[0], None)]
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
            and node.func.attr in KEY_BUILDER_METHODS and node.args:
        return _elements(node.args[0])
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
            and node.func.id in SET_BUILDERS and len(node.args) == 1:
        return _elements(node.args[0])
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
            and node.func.id in PATH_HELPERS:
        return [(key, None) for key in node.args[1:]]
    if isinstance(node, ast.Set):
        return [(e.value if isinstance(e, ast.Starred) else e, None) for e in node.elts]
    if isinstance(node, ast.Compare) and len(node.ops) == 1 \
            and isinstance(node.ops[0], (ast.In, ast.NotIn)) \
            and not isinstance(node.comparators[0], (ast.Tuple, ast.List)):
        return [(node.left, None)]
    if isinstance(node, ast.Subscript) and not isinstance(node.slice, ast.Slice):
        return [(node.slice, None)]
    return []


def lookups(source: str) -> list[tuple[str, str, int]]:
    """Every lookup in ``source`` whose key is not plainly a string:
    ``(function, site source, line)``."""
    tree = ast.parse(source)
    parent = _parents(tree)
    annotations = _annotation_ids(tree)
    found = []
    for node in ast.walk(tree):
        if id(node) in annotations:
            continue
        for key, where in _keys(node):
            if _constant(key) or _guarded(where or node, key, parent):
                continue
            found.append((_function(node, parent), ast.unparse(node), node.lineno))
            break
    return sorted(set(found), key=lambda item: (item[2], item[1]))
