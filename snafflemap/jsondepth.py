"""A nesting limit for the JSON SnaffleMap reads.

Up to Python 3.13 ``json`` raised :class:`RecursionError` on deeply nested input; from
3.14 it returns the value, which recursive code further on would choke on. Every reader
therefore checks the decoded value with :func:`check_depth`; its :class:`JsonTooDeep` is
a :class:`RecursionError`, so one ``except`` covers both. No Snaffler, JSONL or sidecar
record nests anywhere near :data:`MAX_DEPTH`.
"""

from __future__ import annotations

from typing import Any

__all__ = ["MAX_DEPTH", "JsonTooDeep", "check_depth"]

#: A top-level object is 1.
MAX_DEPTH = 100


class JsonTooDeep(RecursionError):
    """A decoded JSON value nests deeper than :data:`MAX_DEPTH`."""


def check_depth[T](value: T, limit: int = MAX_DEPTH) -> T:
    """Return *value* if its arrays and objects nest at most *limit* deep; raise
    :class:`JsonTooDeep` otherwise. Iterative, so any depth is safe.
    """
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict):
            children: Any = node.values()
        elif isinstance(node, list):
            children = node
        else:
            continue
        if depth > limit:
            raise JsonTooDeep(f"JSON nested deeper than {limit} levels")
        stack.extend((child, depth + 1) for child in children)
    return value
