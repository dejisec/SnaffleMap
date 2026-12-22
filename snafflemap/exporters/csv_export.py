"""CSV export: one row per finding with every field, for spreadsheets.

UTF-8 with a BOM (so Excel detects the encoding) and RFC 4180 quoting. One header serves
every row type; a column a type does not have is empty. The columns
(:data:`FIELDNAMES`):

* identity and triage: ``id`` (the finding id the report, triage sidecars and JSONL
  use), ``type`` (file, share, dir), ``severity``, ``delta_status`` and ``delta_reason``
  (``--delta``; gone baseline findings are rows of their own with status
  ``resolved``/``unverified``), ``suppressed`` (the matching suppression, for findings
  kept with ``--show-suppressed``), ``score``, ``tier``, ``detectors`` (ids,
  ``;``-joined);
* what Snaffler reported: ``rule_name``, ``rule_pattern`` (the rule's regex, not the
  matched text), ``path``, ``alt_path`` (the SCCM original name), ``logical_path`` (the
  path Snaffler classified by), ``server_path`` (the file server path of a DFS-reached
  finding), ``hostname``, ``share_name``, ``can_read``, ``can_write``/``can_modify``
  (shares only: Snaffler never assesses them for files, FileResult.cs:22-31),
  ``size_bytes``, ``size_exact`` (``False`` when the log gave only a rounded size),
  ``size`` (Snaffler's ``BytesToString`` text), ``modified_utc``, ``found_at_utc``
  (:func:`~snafflemap.exporters.text.sheet_utc`), ``extension``,
  ``effective_extension``, ``comment`` (share remark), ``scanner``, ``sources``
  (``file:line``, ``;``-joined);
* content: ``context`` (decoded), ``raw_context`` (exactly as logged),
  ``context_escaped`` (whether Snaffler had ``Regex.Escape``\\ d it; empty when
  unknown), ``match_text``;
* credentials: ``credential_count`` and ``credentials`` (``type user: secret``,
  ``;``-joined). The CLI hands this exporter findings already redacted per ``--redact``.

Every text cell goes through :func:`~snafflemap.exporters.text.csv_safe`, which stops
a spreadsheet evaluating it. When reading the CSV as data, strip the ``'`` it puts
before ``=``, ``+``, ``-``, ``@``, TAB or CR, or write it with ``raw=True``
(``--csv-raw``).
"""

from __future__ import annotations

import csv
from collections.abc import Mapping, Sequence
from pathlib import Path

from snafflemap.analysis.models import Enrichment
from snafflemap.delta import GoneFinding
from snafflemap.exporters.rows import Row, rows
from snafflemap.exporters.text import csv_safe, human_size, sheet_utc
from snafflemap.models import FileResult, ResultSet, ShareResult
from snafflemap.suppress import Suppression

__all__ = ["FIELDNAMES", "export"]

FIELDNAMES: tuple[str, ...] = (
    "id",
    "type",
    "severity",
    "delta_status",
    "delta_reason",
    "suppressed",
    "score",
    "tier",
    "detectors",
    "rule_name",
    "rule_pattern",
    "path",
    "alt_path",
    "logical_path",
    "server_path",
    "hostname",
    "share_name",
    "can_read",
    "can_write",
    "can_modify",
    "size_bytes",
    "size_exact",
    "size",
    "modified_utc",
    "found_at_utc",
    "extension",
    "effective_extension",
    "comment",
    "context",
    "raw_context",
    "context_escaped",
    "match_text",
    "credential_count",
    "credentials",
    "scanner",
    "sources",
)

Cell = str | int | bool


def _credentials(enr: Enrichment | None) -> dict[str, Cell]:
    if enr is None:
        return {}
    return {
        "credential_count": len(enr.credentials),
        "credentials": "; ".join(
            f"{c.type} {c.username}: {c.secret}"
            if c.username
            else f"{c.type}: {c.secret}"
            for c in enr.credentials
        ),
    }


def _record(row: Row, *, raw: bool = False) -> dict[str, Cell]:
    f = row.finding
    enr = row.enrichment
    record: dict[str, Cell] = {
        "id": f.finding_id,
        "type": f.kind,
        "severity": f.severity.value,
        "delta_status": row.delta_status,
        "delta_reason": row.delta_reason,
        "suppressed": row.suppressed,
        "path": f.path,
        "logical_path": f.logical_path,
        "server_path": f.server_path,
        "hostname": f.hostname,
        "share_name": f.share_name,
        "found_at_utc": sheet_utc(f.found_at),
        "scanner": f.scanner or "",
        "sources": ";".join(s.label for s in f.sources),
        **_credentials(enr),
    }
    if enr is not None:
        record.update(
            score=enr.score.value, tier=enr.score.tier, detectors=row.detectors
        )
    if isinstance(f, FileResult):
        record.update(
            rule_name=f.rule_name,
            rule_pattern=f.rule_pattern,
            alt_path=f.alt_path or "",
            can_read=f.can_read,
            size_bytes=f.file_size,
            size_exact=f.size_exact,
            size=human_size(f.file_size),
            modified_utc=sheet_utc(f.modified_date),
            extension=f.extension,
            effective_extension=f.effective_extension,
            context=f.context if f.context is not None else "",
            raw_context=f.match_context,
            context_escaped="" if f.context_escaped is None else f.context_escaped,
            match_text=f.match_text or "",
        )
    elif isinstance(f, ShareResult):
        record.update(
            can_read=f.can_read,
            can_write=f.can_write,
            can_modify=f.can_modify,
            comment=f.comment or "",
        )
    return {
        name: csv_safe(value, formulas=not raw) if isinstance(value, str) else value
        for name, value in record.items()
    }


def export(
    result_set: ResultSet,
    path: str | Path,
    *,
    enrichment: Mapping[str, Enrichment] | None = None,
    delta: Mapping[str, str] | None = None,
    gone: Sequence[GoneFinding] = (),
    suppressed: Mapping[str, Suppression] | None = None,
    raw: bool = False,
) -> None:
    """Write *result_set* to *path* as CSV: files, shares, directories (each in the
    order given), then the *gone* baseline findings.

    *delta* maps finding id to status, *suppressed* finding id to matching suppression.
    *raw* leaves out the formula neutralisation (for data tools only).
    """
    current, gone_rows = rows(
        result_set,
        enrichment=enrichment or {},
        delta=delta,
        suppressed=suppressed or {},
        gone=gone,
    )
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # A lone surrogate (an undecodable file name) becomes a \udcXX escape instead
    # of aborting the export.
    with path.open(
        "w", encoding="utf-8-sig", errors="backslashreplace", newline=""
    ) as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES, restval="")
        writer.writeheader()
        for row in (*current, *gone_rows):
            writer.writerow(_record(row, raw=raw))
