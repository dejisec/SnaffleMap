from __future__ import annotations


def plural(count: int, noun: str) -> str:
    """``"1 result"``, ``"2 results"``."""
    return f"{count} {noun}" + ("" if count == 1 else "s")
