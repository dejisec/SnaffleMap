"""The registry of export formats."""

from __future__ import annotations

from snafflemap.delta import GONE_STATUSES, DeltaStatus
from snafflemap.exporters import csv_export, evidence, html, jsonl, report, txt
from snafflemap.exporters.base import FormatSpec, Render


def _write_txt(r: Render) -> None:
    txt.export(
        r.findings,
        r.path,
        enrichment=r.job.enrichment,
        delta=r.job.delta,
        gone=r.gone,
        suppressed=r.job.suppressed,
        provenance=r.provenance,
        snippet_width=r.job.snippet_width,
    )


def _write_csv(r: Render) -> None:
    csv_export.export(
        r.findings,
        r.path,
        enrichment=r.job.enrichment,
        delta=r.job.delta,
        gone=r.gone,
        suppressed=r.job.suppressed,
        raw=r.job.csv_raw,
    )


def _write_html(r: Render) -> None:
    html.export(
        r.findings,
        r.path,
        enrichment=r.job.enrichment,
        delta=r.job.delta,
        gone=r.gone,
        suppressed=r.job.suppressed,
        provenance=r.provenance,
    )


def _write_jsonl(r: Render) -> None:
    jsonl.export(
        r.findings,
        r.path,
        enrichment=r.job.enrichment,
        delta=r.job.delta,
        gone=r.gone,
        suppressed=r.flagged,
        mirror=r.job.mirror,
        provenance=r.provenance,
    )


def _write_report(r: Render) -> None:
    job = r.job
    report.export(
        r.findings,
        r.path,
        enrichment=job.enrichment,
        report_name=job.report_name,
        report_id=job.report_id,
        provenance=r.provenance,
        sort=job.sort,
        triage=job.triage,
        suppressions=job.suppressions,
        delta=job.delta,
        gone=r.gone,
        suppressed=r.flagged,
        mirror=job.mirror,
        mirror_enabled=job.mirror_dir is not None,
        link_base=r.out_dir,
    )


def _write_evidence(r: Render) -> None:
    (html_path,) = r.planned.extra_files
    evidence.export(
        r.findings,
        r.path,
        html_path=html_path,
        enrichment=r.job.enrichment,
        provenance=r.provenance,
        mirror=r.job.mirror,
        split_dir=r.planned.directory,
        link_base=r.out_dir,
    )


_BOTH_GONE = frozenset(GONE_STATUSES)

#: In ``-f`` order.
FORMATS: dict[str, FormatSpec] = {
    spec.name: spec
    for spec in (
        FormatSpec(
            name="txt",
            suffix=".txt",
            splittable=True,
            gone_statuses=_BOTH_GONE,
            redacts=True,
            description="plain-text tables by severity",
            writer=_write_txt,
        ),
        FormatSpec(
            name="csv",
            suffix=".csv",
            splittable=True,
            gone_statuses=_BOTH_GONE,
            redacts=True,
            description="one row per finding, safe to open in a spreadsheet",
            writer=_write_csv,
        ),
        FormatSpec(
            name="html",
            suffix=".html",
            splittable=True,
            gone_statuses=_BOTH_GONE,
            redacts=True,
            description="static tables, no scripts",
            writer=_write_html,
        ),
        FormatSpec(
            name="report",
            suffix="-report.html",
            splittable=False,
            # The report's "Resolved" section cannot label unverified records yet.
            gone_statuses=frozenset({DeltaStatus.RESOLVED}),
            keeps_suppressed=True,
            redacts=True,
            description="interactive page for triage, works offline",
            writer=_write_report,
        ),
        FormatSpec(
            name="jsonl",
            suffix=".jsonl",
            splittable=True,
            gone_statuses=_BOTH_GONE,
            keeps_suppressed=True,
            description="one record per finding, for scripts and --delta; never redacted",
            writer=_write_jsonl,
        ),
        FormatSpec(
            name="evidence",
            suffix="-evidence.md",
            extra_suffixes=("-evidence.html",),
            section_dir="-evidence",
            splittable=False,
            gone_statuses=frozenset(),
            redacts=True,
            # A deliverable, written only when asked for.
            in_all=False,
            description="Markdown and HTML evidence pack",
            writer=_write_evidence,
        ),
    )
}

ALL_FORMATS: tuple[str, ...] = tuple(n for n, s in FORMATS.items() if s.in_all)
