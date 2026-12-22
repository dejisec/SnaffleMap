"""Plumbing shared by the input readers: errors, warnings, lines and dates."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from typing import Any

from snafflemap.text import plural

#: Logged on Finish (Snaffler/SnaffleRunner.cs:304, :359); ``"Done."`` in
#: Invoke-Scramble builds (build_scrambled_local/ScrambTool/ScrambRun.cs:304,
#: :359).
FINISH_MARKERS = frozenset({"Snaffler out.", "Done."})
#: Logged after the finish marker in ``-t json`` runs (SnaffleRunner.cs:368).
NORMALISING_MARKER = "Normalising output, please wait..."
#: Anywhere in a line, for telling a lost result from noise.
RESULT_TAG_TEXT = re.compile(r"\[(File|Share|Dir)\]")

_LONE_SURROGATE = re.compile("[\ud800-\udfff]")
_ESCAPED_SURROGATE = re.compile(r"\\u[dD][89a-fA-F]")


class ParseError(Exception):
    """An input that cannot be read, or (with ``strict``) a malformed record.

    *source* is the input label and *line_number* the 1-based physical line,
    when known.
    """

    def __init__(
        self,
        message: str,
        line_number: int | None = None,
        source: str | None = None,
    ) -> None:
        super().__init__(message)
        self.line_number = line_number
        self.source = source


class Diagnostics:
    """Warnings for one input, or a :class:`ParseError` under ``strict``.

    Per-line warnings are capped at :attr:`LINE_WARNING_LIMIT` and the remainder
    summarised by :meth:`close`.
    """

    LINE_WARNING_LIMIT = 25

    def __init__(
        self, source: str, *, strict: bool, decode_warnings: Iterable[str] = ()
    ) -> None:
        self.source = source
        self.strict = strict
        self.warnings: list[str] = [f"{source}: {w}" for w in decode_warnings]
        self._line_warnings = 0
        self._suppressed = 0

    def line(self, line: int | None, message: str, *, fatal: bool = True) -> None:
        """Report a problem at *line*; raises under ``strict`` when *fatal*."""
        where = self.source if line is None else f"{self.source}:{line}"
        if self.strict and fatal:
            raise ParseError(f"{where}: {message}", line, self.source)
        if self._line_warnings < self.LINE_WARNING_LIMIT:
            self.warnings.append(f"{where}: {message}")
            self._line_warnings += 1
        else:
            self._suppressed += 1

    def note(self, message: str) -> None:
        self.warnings.append(f"{self.source}: {message}")

    def note_surrogates(self, cleaner: TextCleaner) -> None:
        if cleaner.replaced:
            self.note(
                plural(cleaner.replaced, "unpaired UTF-16 surrogate")
                + " replaced with U+FFFD"
            )

    def close(self) -> list[str]:
        if self._suppressed:
            self.note(f"{self._suppressed} more line warnings not shown")
            self._suppressed = 0
        return self.warnings


def iter_lines(text: str) -> Iterator[tuple[int, str]]:
    """Yield ``(line_number, line)`` for each physical line of *text*.

    Lines end at LF only and one trailing CR is dropped: NLog writes CRLF after every
    record, while multi-line messages carry bare LFs inside (SnaffCon.cs:436-492). Other
    separators ``str.splitlines`` honours (VT, FF, U+0085, U+2028...) can occur inside
    paths and raw contexts and must not split a record.
    """
    start = 0
    number = 1
    end = len(text)
    while start < end:
        stop = text.find("\n", start)
        if stop < 0:
            stop = end
        line = text[start:stop]
        yield number, line[:-1] if line.endswith("\r") else line
        start = stop + 1
        number += 1


def parse_utc(text: str) -> datetime:
    """Parse a Snaffler or NLog timestamp into an aware UTC datetime.

    Snaffler writes the .NET ``"u"`` format (``2024-01-15 08:30:12Z``,
    SnaffleRunner.cs:67, :271) and NLog's JSON serializer ISO 8601 with up to seven
    fraction digits. Naive values are taken as UTC. A time whose UTC conversion leaves
    ``datetime``'s range (``9999-12-31T23:59:59-01:00``) raises :class:`ValueError`,
    like any other unreadable time.
    """
    value = datetime.fromisoformat(text)
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    try:
        return value.astimezone(UTC)
    except OverflowError:
        raise ValueError(f"date out of range in UTC: {text!r}") from None


class TextCleaner:
    """Replaces lone UTF-16 surrogates with U+FFFD and counts them.

    NLog's JSON writer escapes every UTF-16 code unit, so a name holding an
    unpaired surrogate, or a context window that ``Substring`` cut through a
    pair (TextClassifier.cs:95-102), decodes to a ``str`` that cannot be
    encoded as UTF-8.
    """

    def __init__(self) -> None:
        self.replaced = 0

    def __call__(self, text: str) -> str:
        cleaned, count = _LONE_SURROGATE.subn("�", text)
        self.replaced += count
        return cleaned

    def json_value(self, value: Any, raw: str) -> Any:
        """*value*, decoded from the JSON text *raw*, with every string cleaned;
        returned as is when *raw* escapes no surrogate.
        """
        if _ESCAPED_SURROGATE.search(raw) is None:
            return value
        return self._deep(value)

    def _deep(self, value: Any) -> Any:
        if isinstance(value, str):
            return self(value)
        if isinstance(value, list):
            return [self._deep(item) for item in value]
        if isinstance(value, dict):
            return {key: self._deep(item) for key, item in value.items()}
        return value
