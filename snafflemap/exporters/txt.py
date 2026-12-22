"""Plain-text export: tables of the selected findings for reading or pasting.

Every section is written, ``(none)`` when empty. Every cell is shown as text: tabulate's
number parsing is off, so a context of ``000123`` or ``1e3`` prints as found. Tabs, line
breaks and other invisible characters are written as escapes, so no cell breaks the
table's layout.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from tabulate import tabulate

from snafflemap.analysis.models import Enrichment
from snafflemap.delta import GoneFinding
from snafflemap.exporters.describe import provenance_rows
from snafflemap.exporters.markup import write_text
from snafflemap.exporters.match import match_range
from snafflemap.exporters.rows import Row, by_severity, rows
from snafflemap.exporters.text import human_size, perms, snaffler_utc, visible
from snafflemap.models import DirResult, FileResult, ResultSet, ShareResult
from snafflemap.provenance import Provenance
from snafflemap.suppress import Suppression
from snafflemap.text import plural

__all__ = ["excerpt", "export", "truncate"]

_ELLIPSIS = "…"


def truncate(text: str, width: int) -> str:
    """*text* cut to at most *width* (at least 1) characters, the last being ``…``
    when anything was cut.
    """
    if width < 1:
        raise ValueError(f"width must be at least 1, got {width}")
    if len(text) <= width:
        return text
    return text[: width - 1] + _ELLIPSIS


def excerpt(text: str, width: int, span: tuple[int, int] | None) -> str:
    """*text* cut to at most *width* characters around *span* (the match): from the
    start when the match fits there (or is unknown), else a window that starts at
    the match, or centres it when it is shorter than the window, with ``…`` at
    each cut end. Snaffler's context puts the match up to ``-j`` (200) characters
    in (TextClassifier.cs:85-102), past a narrow column.
    """
    if len(text) <= width or span is None or span[1] <= width - 1 or width < 3:
        return truncate(text, width)
    room = width - 2
    start, end = span
    start = max(1, start - max(0, room - (end - start)) // 2)
    if start + width - 1 >= len(text):
        return _ELLIPSIS + text[len(text) - (width - 1) :]
    return _ELLIPSIS + text[start : start + room] + _ELLIPSIS


def _snippet(f: FileResult, width: int, redaction: str) -> str:
    context = f.display_context
    span = match_range(f, redaction=redaction)
    shown = (
        None
        if span is None
        else (len(visible(context[: span[0]])), len(visible(context[: span[1]])))
    )
    return excerpt(visible(context), width, shown)


def _hits_on_files(items: Sequence[Row]) -> str:
    keys = {r.finding.file_key for r in items if isinstance(r.finding, FileResult)}
    return f"{plural(len(items), 'rule hit')} on {plural(len(keys), 'file')}"


def _table(headers: list[str], body: list[list[str]]) -> str:
    return tabulate(body, headers=headers, tablefmt="simple", disable_numparse=True)


def _heading(title: str, rule: str = "=") -> list[str]:
    line = rule * max(len(title), 30)
    return [line, title, line, ""] if rule == "=" else [title, rule * len(title), ""]


def _path_cell(row: Row) -> str:
    """The path, with the SCCM original name Snaffler classified the file by and the
    file server path of a DFS-reached finding on lines of their own.
    """
    f = row.finding
    lines = [visible(f.path)]
    if isinstance(f, FileResult) and f.alt_path:
        lines.append(f"as: {visible(f.alt_path)}")
    if f.via_dfs:
        lines.append(f"server: {visible(f.server_path)}")
    return "\n".join(lines)


def _with_optional(
    headers: list[str], body: list[list[str]], items: Sequence[Row], at: int
) -> tuple[list[str], list[list[str]]]:
    """*headers* and *body* with the Score and Status columns that have anything to
    show inserted before column *at*.
    """
    columns = [
        (head, cell)
        for head, cell in (
            ("Score", lambda r: r.score),
            ("Status", lambda r: visible(r.status)),
        )
        if any(cell(r) for r in items)
    ]
    extra_heads = [head for head, _ in columns]
    extra = [[cell(r) for _, cell in columns] for r in items]
    return (
        [*headers[:at], *extra_heads, *headers[at:]],
        [
            [*cells[:at], *more, *cells[at:]]
            for cells, more in zip(body, extra, strict=True)
        ],
    )


def _file_table(items: Sequence[Row], snippet_width: int, redaction: str) -> str:
    body = []
    for r in items:
        f = r.finding
        assert isinstance(f, FileResult)
        size = (
            human_size(f.file_size) if f.size_exact else f"~{human_size(f.file_size)}"
        )
        body.append(
            [
                f.finding_id,
                visible(f.rule_name),
                perms(f),
                _path_cell(r),
                size,
                snaffler_utc(f.modified_date),
                _snippet(f, snippet_width, redaction),
            ]
        )
    headers, body = _with_optional(
        ["ID", "Rule", "Perms", "Path", "Size", "Modified (UTC)", "Snippet"],
        body,
        items,
        at=6,
    )
    return _table(headers, body)


def _share_table(items: Sequence[Row]) -> str:
    body = []
    for r in items:
        s = r.finding
        assert isinstance(s, ShareResult)
        body.append(
            [
                s.finding_id,
                s.severity.value,
                perms(s),
                _path_cell(r),
                visible(s.comment or ""),
            ]
        )
    headers, body = _with_optional(
        ["ID", "Severity", "Perms", "Share", "Comment"], body, items, at=5
    )
    return _table(headers, body)


def _dir_table(items: Sequence[Row]) -> str:
    body = [
        [r.finding.finding_id, r.finding.severity.value, _path_cell(r)] for r in items
    ]
    headers, body = _with_optional(["ID", "Severity", "Directory"], body, items, at=3)
    return _table(headers, body)


def _gone_table(items: Sequence[Row]) -> str:
    body = []
    for r in items:
        f = r.finding
        body.append(
            [
                f.finding_id,
                r.delta_status,
                f.severity.value,
                f.kind,
                visible(f.rule_name) if isinstance(f, FileResult) else "",
                _path_cell(r),
                visible(r.delta_reason),
            ]
        )
    return _table(["ID", "Status", "Severity", "Type", "Rule", "Path", "Reason"], body)


def export(
    result_set: ResultSet,
    path: str | Path,
    *,
    enrichment: Mapping[str, Enrichment] | None = None,
    delta: Mapping[str, str] | None = None,
    gone: Sequence[GoneFinding] = (),
    suppressed: Mapping[str, Suppression] | None = None,
    provenance: Provenance | None = None,
    snippet_width: int = 80,
) -> None:
    """Write *result_set* as text tables to *path* (UTF-8).

    *enrichment* adds a Score column, *delta* (finding id -> status) and *suppressed*
    (finding id -> matching suppression) a Status column. *gone* (``--delta``: baseline
    findings absent now) gets a section of its own. *snippet_width* (at least 1) caps
    the snippet column.
    """
    if snippet_width < 1:
        raise ValueError(f"snippet_width must be at least 1, got {snippet_width}")
    current, gone_rows = rows(
        result_set,
        enrichment=enrichment or {},
        delta=delta,
        suppressed=suppressed or {},
        gone=gone,
    )
    provenance = provenance or Provenance.now()
    header = provenance_rows(provenance)
    lines = _heading("SnaffleMap findings")
    width = max(len(label) for label, _ in header) + 1
    for label, value in header:
        lines.append(f"{label + ':':<{width}} {value}")
    lines += [
        "",
        "Times are UTC; sizes are Snaffler's (1kB = 1024 bytes, ~ when rounded "
        "in the log). Files show only R: Snaffler does not assess write access "
        "to files.",
        "",
    ]

    files = [r for r in current if isinstance(r.finding, FileResult)]
    shares = [r for r in current if isinstance(r.finding, ShareResult)]
    dirs = [r for r in current if isinstance(r.finding, DirResult)]
    lines += _heading(f"FILES ({_hits_on_files(files) if files else 0})")
    if not files:
        lines += ["(none)", ""]
    for sev, group in by_severity(files):
        lines += _heading(f"{sev.value} ({_hits_on_files(group)})", "-")
        lines += [_file_table(group, snippet_width, provenance.redaction), ""]
    for title, items, table in (
        ("SHARES", shares, _share_table),
        ("DIRECTORIES", dirs, _dir_table),
    ):
        lines += _heading(f"{title} ({len(items)})")
        lines += [table(items) if items else "(none)", ""]
    if gone_rows:
        lines += _heading(f"GONE SINCE BASELINE ({len(gone_rows)})")
        lines += [_gone_table(gone_rows), ""]
    write_text(Path(path), "\n".join(lines))
