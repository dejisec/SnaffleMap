"""The one glob matcher of SnaffleMap: ``*`` and ``?`` over whole strings.

Used by the query language (:mod:`snafflemap.query`) and by path suppressions
(:mod:`snafflemap.suppress`). The report's JavaScript must port this algorithm, not
translate globs into regular expressions: ``*a*a*a*b`` turned into ``.*a.*a.*a.*b``
backtracks polynomially (minutes on one 400-character name an attacker can plant on a
share), while this matcher is linear in the text for each literal segment.

Semantics: the pattern matches the *whole* text. ``*`` matches any run of characters
(none included; separators and newlines too), ``?`` exactly one character, every other
character itself (``[`` and ``\\`` are literal). Characters are Unicode code points: a
JavaScript port must iterate with ``Array.from`` (or regexes with the ``u`` flag), never
UTF-16 code units. Callers normalise case (and, for paths, separators) before matching.

Algorithm (segment matching, no backtracking): split the pattern on ``*`` into segments.
Without a ``*`` the single segment must match the whole text. Otherwise the first
segment must match at the start, the last at the end, and each middle segment, left to
right, at its leftmost position after the previous one and before the last segment. The
leftmost match is always safe because a later middle segment can only gain room.
"""

from __future__ import annotations

from collections.abc import Callable

__all__ = ["compile_glob", "glob_match", "has_wildcards"]


def has_wildcards(text: str) -> bool:
    return "*" in text or "?" in text


def _segment_at(segment: str, text: str, start: int) -> bool:
    """Whether *segment* (``?`` wildcards, no ``*``) matches *text* at *start*."""
    if "?" not in segment:
        return text.startswith(segment, start)
    if start + len(segment) > len(text):
        return False
    return all(c == "?" or c == text[start + k] for k, c in enumerate(segment))


def _find_segment(segment: str, text: str, start: int, end: int) -> int:
    """The leftmost index ``i`` in ``[start, end - len(segment)]`` where *segment*
    matches, or ``-1``.
    """
    if "?" not in segment:
        return text.find(segment, start, end)
    # Anchor on the longest literal run so the scan uses str.find.
    pieces = segment.split("?")
    offset, anchor = 0, ""
    pos = 0
    for piece in pieces:
        if len(piece) > len(anchor):
            offset, anchor = pos, piece
        pos += len(piece) + 1
    last = end - len(segment)
    i = start
    while i <= last:
        if anchor:
            hit = text.find(anchor, i + offset, last + offset + len(anchor))
            if hit < 0:
                return -1
            i = hit - offset
        if _segment_at(segment, text, i):
            return i
        i += 1
    return -1


def compile_glob(pattern: str) -> Callable[[str], bool]:
    """A predicate: does *pattern* match the whole of its argument?"""
    if "*" not in pattern:
        size = len(pattern)
        return lambda text: len(text) == size and _segment_at(pattern, text, 0)
    segments = pattern.split("*")
    first, last = segments[0], segments[-1]
    middles = tuple(s for s in segments[1:-1] if s)
    fixed = len(first) + len(last)

    def match(text: str) -> bool:
        if len(text) < fixed:
            return False
        end = len(text) - len(last)
        if not _segment_at(first, text, 0) or not _segment_at(last, text, end):
            return False
        pos = len(first)
        for segment in middles:
            hit = _find_segment(segment, text, pos, end)
            if hit < 0:
                return False
            pos = hit + len(segment)
        return True

    return match


def glob_match(pattern: str, text: str) -> bool:
    return compile_glob(pattern)(text)
