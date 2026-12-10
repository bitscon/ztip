"""The guard for lookups keyed by a value read from an input.

A value read from a statement, a contract, a revocation list or a certificate
can be any JSON type. Used as the key of a ``dict`` or ``set`` lookup, a list or
an object raises ``TypeError`` (it cannot be hashed), and a receipt would reach
the verifier's internal-error path instead of a verdict. Every such lookup goes
through :func:`member` or :func:`lookup`, which never hash anything but a string.
``tests/test_v2_lookups_and_output_failures.py`` checks the whole package for lookups that do not.
"""

from __future__ import annotations

from typing import Any


def member(value: Any, collection: Any) -> bool:
    """``value in collection`` for a string ``value``; False for anything else."""
    return isinstance(value, str) and value in collection


def lookup(table: Any, key: Any, default: Any = None) -> Any:
    """``table.get(key, default)`` for a string ``key``; ``default`` for anything else."""
    return table.get(key, default) if isinstance(key, str) else default


__all__ = ["member", "lookup"]
