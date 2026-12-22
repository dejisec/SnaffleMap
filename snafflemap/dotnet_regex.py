"""Port of the .NET regex behaviour Snaffler's output depends on: ``Regex.Escape`` and
its inverse, and running a rule's .NET pattern in Python.
"""

from __future__ import annotations

import re
from functools import lru_cache

#: The second character of every pair ``Regex.Escape`` writes, verified against
#: .NET over code points 0-127. ``]``, ``}`` and VT are not escaped.
_UNESCAPE = {"t": "\t", "n": "\n", "f": "\f", "r": "\r"} | {
    c: c for c in " #$()*+.?[\\^{|"
}
#: Characters ``Regex.Escape`` never leaves bare.
ALWAYS_ESCAPED = frozenset(" #$()*+.?[^{|\t\n\f\r")
#: An escape pair or a character ``Regex.Escape`` leaves bare. Possessive, so a
#: mismatch fails at the first bad token.
_ESCAPE_TOKENS = re.compile(
    r"(?:\\[tnfr #$()*+.?\[\\^{|]|[^\\ #$()*+.?\[^{|\t\n\f\r])*+"
)
#: Pairs a raw Windows path or command line rarely produces, so one is evidence
#: of ``Regex.Escape`` (``\\t``/``\\n``/``\\r``/``\\f`` are also path
#: separators followed by a letter, as in ``C:\\temp``).
_STRONG_PAIR = re.compile(r"\\[ #$()*+.?\[\\^{|]")


def could_be_escaped(text: str, pos: int = 0) -> bool:
    """Whether ``text[pos:]`` tokenizes as ``Regex.Escape`` output: every backslash
    starts a pair it emits and no character it always escapes is bare. Raw text
    without spaces or punctuation passes too.
    """
    return _ESCAPE_TOKENS.fullmatch(text, pos) is not None


def is_escaped_form(text: str, pos: int = 0) -> bool:
    """Whether ``text[pos:]`` is ``Regex.Escape`` output.

    It must pass :func:`could_be_escaped` and hold positive evidence: a non-letter pair
    (``\\ ``, ``\\.``, ``\\\\``...) or an escaped CRLF (``\\r\\n``), which the text
    writers never produce from a raw context because they rewrite raw CRLF as ``\\n``.
    ``CORP\\admin`` (``\\a``) and ``\\\\fs\\share\\.ssh`` (``\\s``) are therefore raw,
    and so is ``C:\\temp`` (no evidence).
    """
    return could_be_escaped(text, pos) and (
        text.find("\\r\\n", pos) >= 0 or _STRONG_PAIR.search(text, pos) is not None
    )


_ESCAPE = {raw: "\\" + pair for pair, raw in _UNESCAPE.items()}


def regex_escape(text: str) -> str:
    """Port of .NET ``Regex.Escape`` (applied to the context window at
    TextClassifier.cs:97 and :102): the characters of :data:`ALWAYS_ESCAPED` and
    ``\\`` get a backslash, TAB/LF/FF/CR become ``\\t \\n \\f \\r``; everything
    else, non-ASCII included, is left as is.
    """
    return "".join(_ESCAPE.get(char, char) for char in text)


def regex_unescape(text: str) -> str:
    """Inverse of :func:`regex_escape`, for text that :func:`is_escaped_form`
    accepted.
    """
    out: list[str] = []
    i = 0
    end = len(text)
    while i < end:
        char = text[i]
        if char == "\\" and i + 1 < end:
            out.append(_UNESCAPE.get(text[i + 1], text[i + 1]))
            i += 2
        else:
            out.append(char)
            i += 1
    return "".join(out)


_INLINE_FLAGS = re.compile(r"\(\?([imsx]+)\)")
_NAMED_GROUP = re.compile(r"\(\?<(?![=!])")


@lru_cache(maxsize=1024)
def compile_rule_pattern(pattern: str) -> re.Pattern[str] | None:
    """Compile a Snaffler rule regex for Python, or ``None`` if it cannot be.

    ClassifierOptions.cs:31-72 compiles every pattern with ``IgnoreCase |
    CultureInvariant``. .NET-only syntax is translated where possible: named groups
    ``(?<name>...)`` become ``(?P<name>...)`` and inline flag groups such as ``(?s)``
    are hoisted to the front (Python rejects global flags elsewhere).
    """
    flags = "".join(_INLINE_FLAGS.findall(pattern))
    body = _NAMED_GROUP.sub("(?P<", _INLINE_FLAGS.sub("", pattern))
    if flags:
        body = f"(?{''.join(sorted(set(flags)))}){body}"
    try:
        return re.compile(body, re.IGNORECASE)
    except (re.error, OverflowError, RecursionError, ValueError):
        # A huge repetition count (a{99999999999}) raises OverflowError, deep nesting
        # RecursionError.
        return None


def search_rule(
    regex: re.Pattern[str], text: str, *, raw: bool
) -> tuple[int, int] | None:
    """The span of *regex*'s first match in the context *text*.

    In a *raw* context from Snaffler's text output, SnaffleRunner.cs:454 wrote each line
    break as the two characters ``\\n``, but Snaffler matched the file text, where ``.``
    never crosses a line. So the pair is read as a line break first (``\\r\\n``: same
    length, the span holds), and the text as given is searched only when that finds
    nothing (the pair may also start a path segment, as in ``\\\\FS01\\netlogon``). A
    context holding real line breaks was not rewritten and is searched as is.
    """
    if raw and "\\n" in text and "\n" not in text:
        found = regex.search(text.replace("\\n", "\r\n"))
        if found is not None:
            return found.span()
    found = regex.search(text)
    return found.span() if found is not None else None
