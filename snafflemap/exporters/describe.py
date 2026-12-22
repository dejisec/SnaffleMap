"""How an export was made, as the header lines of the human-facing formats."""

from __future__ import annotations

from snafflemap.exporters.text import snaffler_utc, visible
from snafflemap.models import RunInfo
from snafflemap.provenance import InputFile, Provenance

_REDACTION_NOTE = {
    "none": "none: contexts and secrets are shown in clear",
    "partial": (
        "partial: extracted secrets, known secret shapes and the values on each "
        "content match's line are masked; the rest of each context is shown"
    ),
    "full": (
        "full: every content context and share comment is replaced by a "
        "placeholder and every extracted secret is masked"
    ),
}


def redaction_note(mode: str) -> str:
    return _REDACTION_NOTE.get(mode, visible(mode))


def _file_line(item: InputFile) -> str:
    return f"{visible(item.path)} (SHA-256 {item.sha256}, {item.size:,} bytes)"


def _run_line(run: RunInfo) -> str:
    what = visible(run.format) + (f", {visible(run.encoding)}" if run.encoding else "")
    if run.format == "jsonl":
        state = "SnaffleMap JSONL"
    else:
        state = {
            True: "complete",
            False: "INTERRUPTED or aborted",
            None: "completeness unknown",
        }[run.completed]
    parts = [f"{visible(run.source)}: {what}, {state}"]
    if run.scanner:
        parts.append(f"scanned by {visible(run.scanner)}")
    if run.started_at or run.finished_at:
        parts.append(
            f"{snaffler_utc(run.started_at) or '?'} to "
            f"{snaffler_utc(run.finished_at) or '?'}"
        )
    problems = [
        f"{n} {what}"
        for n, what in (
            (len(run.fatal), "fatal"),
            (run.error_count, "errors"),
            (run.skipped_lines, "unreadable records"),
        )
        if n
    ]
    if problems:
        parts.append("problems: " + ", ".join(problems))
    return "; ".join(parts)


def provenance_rows(provenance: Provenance) -> list[tuple[str, str]]:
    """``(label, value)`` lines describing how an export was made, the same in every
    human-facing format. Values are :func:`visible`.
    """
    lines = [
        ("SnaffleMap", visible(provenance.tool_version)),
        ("Generated", snaffler_utc(provenance.generated_at)),
        ("Redaction", redaction_note(provenance.redaction)),
    ]
    for item in provenance.inputs:
        lines.append(("Input", _file_line(item)))
        lines.extend(("Made from", _file_line(log)) for log in item.upstream)
    lines.extend(("Run", _run_line(run)) for run in provenance.runs)
    lines.append(("Query", visible(provenance.query) or "none (every finding)"))
    if provenance.suppressed:
        shown = "shown" if provenance.show_suppressed else "omitted"
        lines.append(
            ("Suppressed", f"{provenance.suppressed} selected finding(s), {shown}")
        )
    catalog = visible(provenance.catalog)
    if provenance.catalog_hash:
        catalog += f" (SHA-256 {provenance.catalog_hash})"
    lines.append(("Catalog", catalog))
    return lines
