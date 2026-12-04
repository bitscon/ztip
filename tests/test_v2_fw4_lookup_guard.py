"""Fix wave 4: the structural lookup test sees every form that hashes a key.

Each form :data:`_lookup_guard.FORMS` names is planted here unguarded, keyed by a
value read from an input, and must be found; the guarded twin of each must pass.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _lookup_guard  # noqa: E402

READ = "def f(statement, table, seen, flag):\n    value = _get(statement, 'a')\n"

#: form -> sources with an unguarded lookup of that form
PLANTS = {
    "method": [READ + "    return table.get(value)\n",
               READ + "    return table.setdefault(value, 0)\n",
               READ + "    return table.pop(value)\n"],
    "membership": [READ + "    return value in table\n",
                   READ + "    return value not in table\n"],
    "subscript": [READ + "    return table[value]\n"],
    "path helper": ["def f(statement, value):\n    return _get(statement, 'a', value)\n"],
    "set display": [READ + "    return {value}\n",
                    READ + "    return {'a', value}\n",
                    READ + "    return 'a' in {value, 'b'}\n",
                    "def f(values):\n    return {*values}\n"],
    "store method": [READ + "    seen.add(value)\n",
                     READ + "    seen.discard(value)\n"],
    "set builder": [READ + "    return set([value])\n",
                    READ + "    return set((value,))\n",
                    READ + "    return frozenset([value, 'a'])\n",
                    READ + "    return frozenset({value})\n"],
    "fromkeys": [READ + "    return dict.fromkeys([value])\n",
                 READ + "    return {}.fromkeys((value,), 0)\n"],
    "isinstance-or": [
        READ + "    if isinstance(value, str) or flag:\n        return table[value]\n",
        READ + "    return (isinstance(value, str) or flag) and value in table\n",
        READ + "    return table.get(value) if isinstance(value, str) or flag else None\n",
        READ + "    if flag and not isinstance(value, str):\n        return table.get(value)\n",
        READ + "    if not (isinstance(value, str) or flag):\n        return None\n"
               "    return table[value]\n",
        READ + "    if isinstance(value, (str, list)) or flag:\n        seen.add(value)\n",
    ],
}

GUARDED = [
    READ + "    if isinstance(value, str):\n        seen.add(value)\n",
    READ + "    if not isinstance(value, str):\n        return None\n    seen.add(value)\n",
    READ + "    if not isinstance(value, str):\n        return None\n    return {value}\n",
    READ + "    return isinstance(value, str) and flag and value in table\n",
    READ + "    if isinstance(value, str) and flag:\n        return table[value]\n",
    READ + "    if not isinstance(value, str) or flag:\n        return None\n"
           "    return set([value])\n",
    READ + "    return dict.fromkeys([value]) if isinstance(value, str) else None\n",
    "def f():\n    return {'a', 'b'} | set(('c',)) | frozenset(['d'])\n",
    "def f(seen):\n    seen.add('a')\n    return dict.fromkeys(['a', KNOWN])\n",
    "def f(seen):\n    for name in ('a', 'b'):\n        seen.add(name)\n",
    "def f(values, seen):\n    return [seen.add(v) for v in values if isinstance(v, str)]\n",
]


def test_every_form_the_guard_names_is_planted():
    assert sorted(PLANTS) == sorted(_lookup_guard.FORMS)
    assert all(PLANTS[form] for form in PLANTS)


@pytest.mark.parametrize("form, source", [(form, source) for form in sorted(PLANTS)
                                          for source in PLANTS[form]])
def test_the_structural_test_finds_each_planted_form(form, source):
    compile(source, "<plant>", "exec")
    assert _lookup_guard.lookups(source), (form, source)


@pytest.mark.parametrize("source", GUARDED)
def test_the_structural_test_passes_each_guarded_twin(source):
    compile(source, "<twin>", "exec")
    assert not _lookup_guard.lookups(source), source
