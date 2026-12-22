"""SnaffleMap's own JSONL export (schema ``snafflemap-jsonl/4``).

As written by :mod:`snafflemap.exporters.jsonl`: UTF-8, one JSON object per
line, lines ending in LF. U+2028, U+2029 and U+0085 inside strings are
written as ``\\u`` escapes, so splitting on any line break is safe; a lone
surrogate (from a file name that is not valid UTF-16) is written as its
``\\udcXX`` escape.

* First, the meta header::

    {"type": "meta", "schema": "snafflemap-jsonl/4",
     "tool_version": <SnaffleMap version>,
     "generated_at": <UTC ISO 8601>,
     "inputs": [{"path": <as given, "-" for stdin>, "sha256": <hex>,
                 "size": <bytes>, "format": <tsv|plain|json|jsonl|null>,
                 "encoding": <codec|null>, "completed": <true|false|null>,
                 "upstream": [{"path", "sha256", "size"}]}],
     "runs": [<RunInfo: source, format, layout, encoding, separator,
               scanner, started_at, finished_at, segments, completed,
               fatal, error_count, skipped_lines, unrecognized_lines,
               recovered_from_message, tree_walks, dfs_targets,
               dfs_skipped, walk_roots>],
     "query": <effective filter query, "" for none>,
     "suppressed": <selected findings a suppression matched>,
     "show_suppressed": <bool>,
     "redaction": "none",
     "catalog": <"builtin" or the --catalog path>,
     "catalog_hash": <SHA-256 of the catalog definitions>}

  ``redaction`` is always ``none``: JSONL is the raw machine baseline and
  ``--redact`` never applies to it. ``upstream`` lists, for an input that
  was itself SnaffleMap JSONL, the Snaffler logs it was made from (followed
  through every JSONL generation; empty for a Snaffler log). ``runs`` holds
  the runs of those Snaffler logs too, each under its own ``source``, which
  the findings' ``sources`` name. Only ``type`` and ``schema`` are required
  by the reader; it reads ``runs`` back (:attr:`JsonlReader.upstream_runs`),
  so a re-read JSONL still knows that a run was killed, and
  :func:`snafflemap.provenance.jsonl_upstream` reads ``inputs``.
* Then one record per finding, ``"type"`` ``file``, ``share`` or ``dir``,
  with an ``id``, the finding's fields and, when known, ``dfs_namespace``
  and ``dfs_target`` (both ``null`` otherwise; absent counts as ``null``),
  plus ``enrichment``, ``delta_status``, ``suppressed`` and ``mirror_path``
  when the run produced them.
* Then, after a ``--delta`` run, one record per baseline finding no longer
  present: ``{"type": "gone", "delta_status": "resolved" | "unverified",
  "reason": <why unverified, or null>, "finding": <finding record>}``
  (plus ``suppressed`` when a suppression matches it).

Gone records describe nothing in the current input: the reader skips them,
and :func:`snafflemap.delta.load_baseline` reads them with :func:`iter_gone`.
Version 3 added the ``gone`` record type and the DFS fields; version 4 the
provenance fields of the header. Only the current schema is read.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

from snafflemap.input.common import (
    Diagnostics,
    ParseError,
    TextCleaner,
    iter_lines,
    parse_utc,
)
from snafflemap.input.decode import DecodedInput, decode_input, read_input
from snafflemap.jsondepth import check_depth
from snafflemap.models import (
    JSONL_SCHEMA,
    MAX_FILE_SIZE,
    DirResult,
    FileResult,
    Finding,
    RunInfo,
    Severity,
    ShareResult,
    Source,
)

_NULL = type(None)

#: A baseline finding absent from a delta run's input.
GONE_TYPE = "gone"


def _header(line: str) -> dict[str, Any] | None:
    """*line* as a header record of the current JSONL schema, else ``None``."""
    try:
        header = check_depth(json.loads(line))
    except (ValueError, RecursionError):  # ValueError: also over-long integers
        return None
    if (
        isinstance(header, dict)
        and header.get("type") == "meta"
        and header.get("schema") == JSONL_SCHEMA
    ):
        return header
    return None


def is_jsonl_header(line: str) -> bool:
    return _header(line) is not None


def jsonl_header(text: str) -> dict[str, Any]:
    """The header record of the JSONL *text* (``{}`` when it has none)."""
    for _, line in iter_lines(text):
        if line.strip():
            return _header(line.strip()) or {}
    return {}


def jsonl_records(text: str, source: str) -> Iterator[tuple[int, str]]:
    """Yield ``(line_number, text)`` for each record after the header.

    Raises :class:`ParseError` unless the first non-blank line is the header of the
    current schema (:data:`~snafflemap.models.JSONL_SCHEMA`); older schemas are not
    supported.
    """
    lines = ((n, line.strip()) for n, line in iter_lines(text))
    records = ((n, line) for n, line in lines if line)
    first = next(records, None)
    if first is None or not is_jsonl_header(first[1]):
        raise ParseError(
            f"{source}: not a SnaffleMap JSONL file with schema {JSONL_SCHEMA!r} "
            "(files written by older versions must be re-exported)",
            line_number=first[0] if first else None,
            source=source,
        )
    yield from records


def iter_jsonl_lines(path: str | os.PathLike[str]) -> Iterator[tuple[int, str]]:
    label = os.fspath(path)
    return jsonl_records(decode_input(read_input(Path(path))).text, label)


def _json_type(kind: type) -> str:
    return "null" if kind is _NULL else kind.__name__


def _typed(rec: dict[str, Any], key: str, *kinds: type) -> Any:
    """``rec[key]``, which must be exactly one of the JSON types *kinds* (so ``true``
    is not taken for an int).
    """
    value = rec[key]
    if type(value) not in kinds:
        allowed = " or ".join(map(_json_type, kinds))
        raise ValueError(
            f"field {key!r} must be {allowed}, not {_json_type(type(value))}"
        )
    return value


def _size(rec: dict[str, Any]) -> int:
    """``rec["file_size"]``: a size .NET's ``FileInfo.Length`` can hold."""
    size = _typed(rec, "file_size", int)
    if not 0 <= size <= MAX_FILE_SIZE:
        raise ValueError(f"field 'file_size' out of range: {size}")
    return size


def _optional(rec: dict[str, Any], key: str) -> str | None:
    """``rec[key]`` when present: a string or ``null``; ``None`` if absent."""
    return _typed(rec, key, str, _NULL) if key in rec else None


def _sources(rec: dict[str, Any]) -> tuple[Source, ...]:
    sources = _typed(rec, "sources", list)
    if not all(type(s) is dict for s in sources):
        raise ValueError("field 'sources' must be a list of objects")
    return tuple(
        Source(
            file=_typed(s, "file", str),
            line=_typed(s, "line", int, _NULL),
            scanner=_typed(s, "scanner", str, _NULL) if "scanner" in s else None,
        )
        for s in sources
    )


def _finding(rec: dict[str, Any]) -> Finding:
    found_at = _typed(rec, "found_at", str, _NULL)
    common = {
        "severity": Severity.from_string(_typed(rec, "severity", str)),
        "scanner": _typed(rec, "scanner", str, _NULL),
        "found_at": parse_utc(found_at) if found_at is not None else None,
        "sources": _sources(rec),
        "dfs_namespace": _optional(rec, "dfs_namespace"),
        "dfs_target": _optional(rec, "dfs_target"),
    }
    match _typed(rec, "type", str):
        case "file":
            return FileResult(
                **common,
                rule_name=_typed(rec, "rule_name", str),
                rule_pattern=_typed(rec, "rule_pattern", str),
                file_path=_typed(rec, "file_path", str),
                file_size=_size(rec),
                size_exact=_typed(rec, "size_exact", bool),
                path_uncertain=_typed(rec, "path_uncertain", bool),
                modified_date=parse_utc(_typed(rec, "modified_date", str)),
                can_read=_typed(rec, "can_read", bool),
                can_write=_typed(rec, "can_write", bool),
                can_modify=_typed(rec, "can_modify", bool),
                alt_path=_typed(rec, "alt_path", str, _NULL),
                match_context=_typed(rec, "match_context", str),
                context=_typed(rec, "context", str, _NULL),
                context_escaped=_typed(rec, "context_escaped", bool, _NULL),
                match_text=_typed(rec, "match_text", str, _NULL),
            )
        case "share":
            return ShareResult(
                **common,
                share_path=_typed(rec, "share_path", str),
                can_read=_typed(rec, "can_read", bool),
                can_write=_typed(rec, "can_write", bool),
                can_modify=_typed(rec, "can_modify", bool),
                comment=_typed(rec, "comment", str, _NULL),
            )
        case "dir":
            return DirResult(**common, dir_path=_typed(rec, "dir_path", str))
        case other:
            raise ValueError(f"unknown record type {other!r}")


def _run(rec: Any) -> RunInfo:
    """The inverse of :func:`snafflemap.provenance.run_record`."""
    if type(rec) is not dict:
        raise ValueError("run must be an object")

    def time(key: str) -> datetime | None:
        value = _typed(rec, key, str, _NULL)
        return parse_utc(value) if value is not None else None

    fatal = _typed(rec, "fatal", list)
    targets = _typed(rec, "dfs_targets", dict)
    skipped = _typed(rec, "dfs_skipped", list)
    roots = _typed(rec, "walk_roots", list)
    if not all(type(v) is str for v in (*fatal, *targets.values(), *skipped, *roots)):
        raise ValueError(
            "fields 'fatal', 'dfs_targets', 'dfs_skipped' and 'walk_roots' must "
            "hold strings"
        )
    return RunInfo(
        source=_typed(rec, "source", str),
        format=_typed(rec, "format", str),
        layout=_typed(rec, "layout", str, _NULL),
        encoding=_typed(rec, "encoding", str, _NULL),
        separator=_typed(rec, "separator", str, _NULL),
        scanner=_typed(rec, "scanner", str, _NULL),
        started_at=time("started_at"),
        finished_at=time("finished_at"),
        segments=_typed(rec, "segments", int),
        completed=_typed(rec, "completed", bool, _NULL),
        fatal=tuple(fatal),
        error_count=_typed(rec, "error_count", int),
        skipped_lines=_typed(rec, "skipped_lines", int),
        unrecognized_lines=_typed(rec, "unrecognized_lines", int),
        recovered_from_message=_typed(rec, "recovered_from_message", int),
        tree_walks=_typed(rec, "tree_walks", int, _NULL),
        dfs_targets=dict(targets),
        dfs_skipped=tuple(skipped),
        walk_roots=tuple(roots),
    )


def _reason(exc: Exception) -> str:
    match exc:
        case KeyError():
            return f"missing field {exc}"
        case RecursionError():
            return "JSON nested too deeply"
        case _:
            return str(exc)


class JsonlReader:
    """Iterates the findings of a SnaffleMap JSONL file.

    Findings keep the Snaffler sources recorded in the file. A record with a missing or
    mistyped field is reported (a :class:`ParseError` under ``strict``) and skipped.
    """

    def __init__(self, decoded: DecodedInput, *, source: str, strict: bool) -> None:
        self._decoded = decoded
        self._source = source
        self._diag = Diagnostics(
            source, strict=strict, decode_warnings=decoded.warnings
        )
        self._skipped = 0
        self._cleaner = TextCleaner()
        self.run: RunInfo | None = None
        #: The Snaffler (and earlier JSONL) runs the header records, which own the
        #: findings' sources.
        self.upstream_runs: list[RunInfo] = []
        self.warnings: list[str] = self._diag.warnings

    def __iter__(self) -> Iterator[Finding]:
        header = jsonl_header(self._decoded.text)
        for index, item in enumerate(header.get("runs") or []):
            try:
                self.upstream_runs.append(_run(item))
            except (ValueError, KeyError, TypeError) as exc:
                self._diag.line(1, f"header run {index} ignored: {_reason(exc)}")
        for number, raw in jsonl_records(self._decoded.text, self._source):
            try:
                rec = self._cleaner.json_value(check_depth(json.loads(raw)), raw)
                if type(rec) is not dict:
                    raise ValueError(
                        f"record must be an object, not {type(rec).__name__}"
                    )
                if rec.get("type") in ("meta", GONE_TYPE):
                    continue
                finding = _finding(rec)
            except (ValueError, KeyError, RecursionError) as exc:
                self._skipped += 1
                self._diag.line(number, _reason(exc))
                continue
            yield finding
        self._diag.note_surrogates(self._cleaner)
        self.run = RunInfo(
            source=self._source,
            format="jsonl",
            encoding=self._decoded.encoding,
            skipped_lines=self._skipped,
        )
        self.warnings = self._diag.close()


def iter_gone(text: str, source: str) -> Iterator[tuple[str, Finding]]:
    """``(delta_status, finding)`` of every ``gone`` record of the JSONL *text*.

    Raises :class:`ParseError` for a gone record that cannot be read; other
    records are left to :class:`JsonlReader`.
    """
    cleaner = TextCleaner()
    for number, raw in jsonl_records(text, source):
        try:
            rec = check_depth(json.loads(raw))
        except (ValueError, RecursionError):
            continue
        if type(rec) is not dict or rec.get("type") != GONE_TYPE:
            continue
        try:
            rec = cleaner.json_value(rec, raw)
            status = _typed(rec, "delta_status", str)
            finding = _finding(_typed(rec, "finding", dict))
        except (ValueError, KeyError, RecursionError) as exc:
            raise ParseError(
                f"{source}: line {number}: unreadable gone record: {_reason(exc)}",
                line_number=number,
                source=source,
            ) from None
        yield status, finding
