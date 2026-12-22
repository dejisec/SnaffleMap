"""Which spans of a text to mask."""

from __future__ import annotations

import bisect
import dataclasses
import re
from collections.abc import Iterable, Sequence

from snafflemap.dotnet_regex import ALWAYS_ESCAPED, regex_escape
from snafflemap.redact.patterns import pattern_spans

#: A quoted string literal on one line: it opens after no word character or
#: quote (or after a one-letter prefix such as SQL's ``N'...'``, C#'s
#: ``@"..."``) and closes before none, so the quotes of a window cut inside a
#: literal do not pair up the wrong way round. The raw reading also stops at a
#: literal "\n", as Snaffler writes a raw line break (SnaffleRunner.cs:454).
_OPEN = r"""(?:(?<![\w"'])|(?<=(?<!\w)[NLubrf@]))"""
_LITERAL = re.compile(
    _OPEN + r"""(?:"(?P<v1>[^"\r\n]*)"|'(?P<v2>[^'\r\n]*)')(?![\w"'])"""
)
_RAW_LITERAL = re.compile(
    _OPEN
    + r"""(?:"(?P<v1>(?:(?!\\[nr])[^"\r\n])*)"|'(?P<v2>(?:(?!\\[nr])[^'\r\n])*)')"""
    + r"""(?![\w"'])"""
)
#: A token after a rule's match, and the end of that line.
_TOKEN = re.compile(r"(?:(?!\\[nr])\S)+")
_LINE_END = re.compile(r"\\[nr]|[\r\n]")
#: Tokens after a match that are no value: switches, variables, punctuation.
_NOT_A_VALUE = re.compile(r"(?:-{1,2}|/)[A-Za-z][\w-]*:?|\$[A-Za-z_][\w:]*|\W*")

#: The inverse of :func:`regex_escape`, e.g. ``n`` -> LF, `` `` -> space.
_UNESCAPE_PAIR = {regex_escape(c)[1]: c for c in (*ALWAYS_ESCAPED, "\\")}


@dataclasses.dataclass(frozen=True, slots=True)
class ContentRule:
    """A file-content rule's context: its quoted literals and what follows the rule's
    match (*rule*, ``None`` when the pattern does not compile in Python) are
    masked as well.
    """

    rule: re.Pattern[str] | None


def _unescaped_reading(text: str) -> tuple[str, list[int]]:
    """*text* read as ``Regex.Escape`` output, and the index in *text* where each
    character of the reading starts.

    Every pair ``Regex.Escape`` writes is read as the character it escapes, whether or
    not *text* was really escaped: masking extra text is harmless, missing an escaped
    secret is not. A backslash before anything else (``C:\\Windows``) is kept, so a path
    is not read as one long word.
    """
    out: list[str] = []
    starts: list[int] = []
    i = 0
    while i < len(text):
        starts.append(i)
        pair = (
            _UNESCAPE_PAIR.get(text[i + 1])
            if text[i] == "\\" and i + 1 < len(text)
            else None
        )
        if pair is not None:
            out.append(pair)
            i += 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out), starts


def _occurrences(text: str, needle: str) -> Iterable[tuple[int, int]]:
    start = text.find(needle)
    while start >= 0:
        yield start, start + len(needle)
        start = text.find(needle, start + 1)


def _content_spans(
    text: str, content: ContentRule, masked: Sequence[tuple[int, int]], raw_lines: bool
) -> list[tuple[int, int]]:
    """The spans of a file-content context to mask beyond the known shapes
    (*masked*), on every line a match of the rule covers: the whole text when the
    rule does not compile or match (fail-safe). Snaffler reports the first match
    only (TextClassifier.cs:75-110), but a window often holds the same statement
    twice, and the second is as secret as the first.

    * Every quoted literal there, unless *masked* already touches it (the generic masker
      read its structure: a connection string keeps its keys) or it is followed by ``:``
      (a JSON/YAML key, not a value).
    * Every token after a match to the end of its line, switches and variables excepted,
      unless *masked* already touches that stretch (a known shape such as ``net user
      <name> <password>`` was read there, so the user name stays visible).

    *raw_lines*: the text may be a raw context whose line breaks Snaffler wrote as
    ``\\n`` (SnaffleRunner.cs:454).
    """
    line_end = _LINE_END if raw_lines else _NEWLINE
    found = list(content.rule.finditer(text)) if content.rule is not None else []
    starts = [0, *(m.end() for m in line_end.finditer(text))]

    def line_end_at(pos: int) -> int:
        eol = line_end.search(text, pos)
        return eol.start() if eol is not None else len(text)

    # (first, last): from the start of a match's first line to the end of its last.
    lines = sorted(
        {
            (starts[bisect.bisect_right(starts, m.start()) - 1], line_end_at(m.end()))
            for m in found
        }
    ) or [(0, len(text))]

    def touched(s: int, e: int) -> bool:
        return any(ms < e and me > s for ms, me in masked)

    spans: list[tuple[int, int]] = []
    literal = _RAW_LITERAL if raw_lines else _LITERAL
    for first, last in merge_spans(lines):
        for match in literal.finditer(text, first, last):
            s, e = match.span("v1" if match.group("v1") is not None else "v2")
            if s < e and not touched(s, e) and not _KEY_COLON.match(text, match.end()):
                spans.append((s, e))
    for match in found:
        last = line_end_at(match.end())
        if not touched(match.end(), last):
            spans.extend(
                token.span()
                for token in _TOKEN.finditer(text, match.end(), last)
                if not _NOT_A_VALUE.fullmatch(token.group())
            )
    return spans


_NEWLINE = re.compile(r"[\r\n]")
#: What follows a quoted key: ``"name": value`` (not ``:=``).
_KEY_COLON = re.compile(r"[ \t]*:(?!=)")


def _direct_spans(
    text: str,
    secrets: Sequence[str],
    content: ContentRule | None = None,
    *,
    raw_lines: bool = True,
) -> list[tuple[int, int]]:
    spans = list(pattern_spans(text))
    for secret in secrets:
        spans.extend(_occurrences(text, secret))
        escaped = regex_escape(secret)
        if escaped != secret:
            spans.extend(_occurrences(text, escaped))
    if content is not None:
        spans.extend(_content_spans(text, content, spans, raw_lines))
    return spans


def mask_spans(
    text: str,
    secrets: Sequence[str],
    escaped: bool | None = None,
    content: ContentRule | None = None,
) -> list[tuple[int, int]]:
    """The spans of *text* to mask, merged and sorted.

    *escaped* says what *text* is: ``Regex.Escape`` output (``True``: the masker reads
    its unescaped form, mapped back, plus escaped occurrences of *secrets*), literal
    decoded text (``False``: read as is) or unknown (``None``: both readings, the text
    as given possibly a raw context with Snaffler's ``\\n`` line breaks). *content*:
    *text* is a file-content rule's context (:func:`_content_spans`).
    """
    if escaped:
        spans = [
            s for secret in secrets for s in _occurrences(text, regex_escape(secret))
        ]
    else:
        spans = _direct_spans(text, secrets, content, raw_lines=escaped is None)
    reading, starts = _unescaped_reading(text)
    if escaped or (escaped is None and reading != text):
        ends = [*starts[1:], len(text)]
        spans.extend(
            (starts[s], ends[e - 1])
            for s, e in _direct_spans(reading, secrets, content, raw_lines=False)
        )
    return merge_spans(spans)


def merge_spans(spans: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for s, e in sorted(spans):
        if merged and s <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(e, merged[-1][1]))
        else:
            merged.append((s, e))
    return merged
