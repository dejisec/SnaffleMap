"""What a run's outputs were made from: tool version, time, inputs, selection.

Deliverables carry it so a filtered or redacted export can be told apart from a complete
one and traced back to the Snaffler logs it came from.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from snafflemap import __version__
from snafflemap.analysis.models import Catalog, Detector, Extractor
from snafflemap.input.decode import source_label
from snafflemap.models import RunInfo

__all__ = [
    "InputFile",
    "Provenance",
    "catalog_fingerprint",
    "input_file",
    "jsonl_upstream",
    "run_record",
]


@dataclass(frozen=True, kw_only=True)
class InputFile:
    """One input as given (*path*; ``-`` for standard input), with the SHA-256 and
    size of the exact bytes that were parsed. For SnaffleMap JSONL, *upstream* are
    the Snaffler logs it was made from; empty for a Snaffler log.
    """

    path: str
    sha256: str
    size: int
    upstream: tuple[InputFile, ...] = ()

    @property
    def snaffler_logs(self) -> tuple[InputFile, ...]:
        """*upstream*, or the input itself when it records none."""
        return self.upstream or (self,)


def input_file(
    path: str, data: bytes, upstream: tuple[InputFile, ...] = ()
) -> InputFile:
    return InputFile(
        path=path,
        sha256=hashlib.sha256(data).hexdigest(),
        size=len(data),
        upstream=upstream,
    )


def jsonl_upstream(header: Mapping[str, Any]) -> tuple[InputFile, ...]:
    """The Snaffler logs a SnaffleMap JSONL file with meta *header* was made from:
    each input's own ``upstream`` when it lists one (it was JSONL itself), else
    the input. Malformed entries are skipped: this is provenance, not data.
    """
    logs: dict[str, InputFile] = {}
    for item in header.get("inputs") or []:
        if not isinstance(item, dict):
            continue
        nested = item.get("upstream")
        for entry in nested if isinstance(nested, list) and nested else [item]:
            if not isinstance(entry, dict):
                continue
            path, sha, size = entry.get("path"), entry.get("sha256"), entry.get("size")
            if type(path) is str and type(sha) is str and type(size) is int:
                logs.setdefault(sha, InputFile(path=path, sha256=sha, size=size))
    return tuple(logs.values())


def _file_record(item: InputFile) -> dict[str, Any]:
    return {"path": item.path, "sha256": item.sha256, "size": item.size}


def catalog_fingerprint(catalog: Catalog) -> str:
    """SHA-256 of the detectors' and extractors' definitions (every init field, in
    catalog order): equal for equal catalogs, whichever file or build they came
    from.
    """

    def definition(item: Detector | Extractor) -> dict[str, Any]:
        return {
            f.name: getattr(item, f.name) for f in dataclasses.fields(item) if f.init
        }

    doc = {
        "detectors": [definition(d) for d in catalog.detectors],
        "extractors": [definition(e) for e in catalog.extractors],
    }
    text = json.dumps(doc, sort_keys=True, ensure_ascii=True)
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def run_record(run: RunInfo) -> dict[str, Any]:
    return {
        "source": run.source,
        "format": run.format,
        "layout": run.layout,
        "encoding": run.encoding,
        "separator": run.separator,
        "scanner": run.scanner,
        "started_at": _iso(run.started_at),
        "finished_at": _iso(run.finished_at),
        "segments": run.segments,
        "completed": run.completed,
        "fatal": list(run.fatal),
        "error_count": run.error_count,
        "skipped_lines": run.skipped_lines,
        "unrecognized_lines": run.unrecognized_lines,
        "recovered_from_message": run.recovered_from_message,
        "tree_walks": run.tree_walks,
        "dfs_targets": dict(run.dfs_targets),
        "dfs_skipped": list(run.dfs_skipped),
        "walk_roots": list(run.walk_roots),
    }


@dataclass(frozen=True, kw_only=True)
class Provenance:
    """How an export was produced.

    *runs* are what the parser learned about each of the *inputs*, matched by
    :meth:`run_of`. *query* is the effective filter query (canonical, ``""`` for none);
    *suppressed* how many selected findings a suppression matched and *show_suppressed*
    whether formats that drop them kept them. *redaction* is the ``--redact`` mode;
    *catalog* names the detector catalog (``builtin`` or the ``--catalog`` path) and
    *catalog_hash* is its :func:`catalog_fingerprint`.
    """

    generated_at: datetime
    tool_version: str = __version__
    inputs: tuple[InputFile, ...] = ()
    runs: tuple[RunInfo, ...] = ()
    query: str = ""
    suppressed: int = 0
    show_suppressed: bool = False
    redaction: str = "none"
    catalog: str = "builtin"
    catalog_hash: str = ""

    def __post_init__(self) -> None:
        if self.generated_at.utcoffset() is None:
            raise ValueError("generated_at must be timezone-aware")

    @classmethod
    def now(cls, **fields: Any) -> Provenance:
        return cls(generated_at=datetime.now(UTC).replace(microsecond=0), **fields)

    def run_of(self, item: InputFile) -> RunInfo | None:
        label = source_label(item.path)
        return next((r for r in self.runs if r.source == label), None)

    def to_record(self) -> dict[str, Any]:
        inputs = []
        for item in self.inputs:
            run = self.run_of(item)
            inputs.append(
                _file_record(item)
                | {
                    "format": run.format if run else None,
                    "encoding": run.encoding if run else None,
                    "completed": run.completed if run else None,
                    "upstream": [_file_record(u) for u in item.upstream],
                }
            )
        return {
            "tool_version": self.tool_version,
            "generated_at": _iso(self.generated_at),
            "inputs": inputs,
            "runs": [run_record(r) for r in self.runs],
            "query": self.query,
            "suppressed": self.suppressed,
            "show_suppressed": self.show_suppressed,
            "redaction": self.redaction,
            "catalog": self.catalog,
            "catalog_hash": self.catalog_hash,
        }
