"""Reading Snaffler output and SnaffleMap JSONL into findings.

:func:`parse_iter` and :func:`parse` accept every format Snaffler writes
(plain and TSV ``-o`` logs and console captures, ``-t json`` logs in any
state) and SnaffleMap's own JSONL, recognised by content.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path
from typing import Protocol

from snafflemap.input.common import ParseError
from snafflemap.input.decode import (
    DEFAULT_FALLBACK,
    STDIN_LABEL,
    check_encoding,
    decode_input,
    read_input,
    source_label,
)
from snafflemap.input.detect import FORMATS, detect_format
from snafflemap.input.jsonl import JsonlReader, iter_jsonl_lines
from snafflemap.input.snaffler_json import SnafflerJsonReader
from snafflemap.input.text_log import TextLogReader
from snafflemap.models import Finding, ResultSet, RunInfo

__all__ = [
    "DEFAULT_FALLBACK",
    "DEFAULT_GREP_CONTEXT",
    "FORMATS",
    "FindingStream",
    "ParseError",
    "check_encoding",
    "detect_format",
    "iter_jsonl_lines",
    "parse",
    "parse_iter",
]

#: From SnaffCore/Config/Options.cs:128.
DEFAULT_GREP_CONTEXT = 200


class _Reader(Protocol):
    run: RunInfo | None
    warnings: list[str]

    def __iter__(self) -> Iterator[Finding]: ...


class FindingStream:
    """The findings of one input, parsed as they are iterated.

    The input is read, decoded and recognised when the stream is created, so an
    unreadable or unrecognised input fails at once. :attr:`run` and the complete
    :attr:`warnings` are available once the stream is exhausted.
    """

    def __init__(self, reader: _Reader) -> None:
        self._reader = reader

    def __iter__(self) -> Iterator[Finding]:
        return iter(self._reader)

    @property
    def run(self) -> RunInfo | None:
        """``None`` until exhausted."""
        return self._reader.run

    @property
    def runs(self) -> list[RunInfo]:
        """:attr:`run`, then, for SnaffleMap JSONL, the runs its header records
        (those of the Snaffler logs its findings came from); empty until
        exhausted.
        """
        if self._reader.run is None:
            return []
        upstream = (
            self._reader.upstream_runs if isinstance(self._reader, JsonlReader) else []
        )
        return [self._reader.run, *upstream]

    @property
    def warnings(self) -> list[str]:
        return self._reader.warnings


def parse_iter(
    source: str | os.PathLike[str],
    *,
    data: bytes | None = None,
    format: str | None = None,
    strict: bool = False,
    encoding: str = DEFAULT_FALLBACK,
    separator: str | None = None,
    grep_context: int = DEFAULT_GREP_CONTEXT,
) -> FindingStream:
    """Stream the findings of one input.

    *source* is a path, or ``-`` for standard input; *data*, when given, is its content
    and *source* only names it. *format* forces one of :data:`FORMATS` instead of
    recognising it. *encoding* is the code page assumed for text that is not UTF-8 or
    UTF-16 (Snaffler writes ``-o`` logs in the machine's ANSI code page). *separator*
    fixes Snaffler's ``Options.Separator`` instead of reading it from each line.
    *grep_context* is the run's ``-j`` (MatchContextBytes), which tells escaped contexts
    from raw ones. With *strict*, a malformed record or undecodable bytes raise
    :class:`ParseError` instead of a warning.
    """
    if format is not None and format not in FORMATS:
        raise ValueError(f"unknown format {format!r}; expected one of {FORMATS}")
    if separator is not None and len(separator) != 1:
        raise ValueError(f"separator must be one character, not {separator!r}")
    if grep_context < 0:
        raise ValueError(f"grep_context must not be negative, not {grep_context}")
    check_encoding(encoding)
    label = source_label(source)
    decoded = decode_input(
        read_input(source) if data is None else data, fallback=encoding
    )
    if strict and decoded.damaged:
        raise ParseError(f"{label}: {decoded.warnings[-1]}", source=label)
    fmt = format or detect_format(decoded.text, source=label)
    reader: _Reader
    if fmt == "jsonl":
        reader = JsonlReader(decoded, source=label, strict=strict)
    elif fmt == "json":
        # FixJSONOutput renames the log to <log>.tmp while rewriting it
        # (SnaffleRunner.cs:586); a leftover means the rewrite failed. The CLI passes
        # the bytes it read as *data*, so look next to *source* either way.
        reader = SnafflerJsonReader(
            decoded,
            source=label,
            separator=separator,
            grep_context=grep_context,
            strict=strict,
            tmp_exists=label != STDIN_LABEL and Path(f"{label}.tmp").is_file(),
        )
    else:
        reader = TextLogReader(
            decoded,
            source=label,
            format=fmt,
            format_forced=format is not None,
            separator=separator,
            grep_context=grep_context,
            strict=strict,
        )
    return FindingStream(reader)


def parse(
    source: str | os.PathLike[str],
    *,
    data: bytes | None = None,
    format: str | None = None,
    strict: bool = False,
    encoding: str = DEFAULT_FALLBACK,
    separator: str | None = None,
    grep_context: int = DEFAULT_GREP_CONTEXT,
) -> ResultSet:
    """Parse one input into a :class:`ResultSet` with its :class:`RunInfo`.

    Takes the arguments of :func:`parse_iter`.
    """
    stream = parse_iter(
        source,
        data=data,
        format=format,
        strict=strict,
        encoding=encoding,
        separator=separator,
        grep_context=grep_context,
    )
    findings = list(stream)
    # The stream knows its warnings and runs only once it is exhausted.
    return ResultSet.from_findings(
        findings, warnings=stream.warnings or None, runs=stream.runs
    )
