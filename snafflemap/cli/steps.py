"""The steps of a run once its options are checked: load, analyse, select, export."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import click

from snafflemap.analysis.catalog import builtin_catalog, load_catalog
from snafflemap.analysis.enrich import enrich
from snafflemap.analysis.models import Catalog, Enrichment
from snafflemap.cli.console import Console, safe
from snafflemap.cli.options import Options
from snafflemap.cli.summary import report_input
from snafflemap.delta import (
    Baseline,
    DeltaStatus,
    GoneFinding,
    compute_delta,
    load_baseline,
)
from snafflemap.exporters import ExportJob, write
from snafflemap.exporters.plan import OutputPlan, remove_stale
from snafflemap.exporters.report_data import default_report_id
from snafflemap.input import parse
from snafflemap.input.decode import decode_input, read_input
from snafflemap.input.jsonl import jsonl_header
from snafflemap.merge import merge
from snafflemap.models import ResultSet, Severity
from snafflemap.provenance import (
    InputFile,
    Provenance,
    catalog_fingerprint,
    jsonl_upstream,
)
from snafflemap.provenance import input_file as provenance_input
from snafflemap.query import Query, QueryContext
from snafflemap.sorters import SortKey, apply_sort, sort_findings
from snafflemap.suppress import Suppression, Suppressor, drop_suppressed
from snafflemap.text import plural
from snafflemap.triage import Sidecar, load_sidecar, merge_suppressions


def load_sidecars(
    options: Options, out: Console
) -> tuple[Sidecar | None, list[dict[str, str]]]:
    triage_doc = None
    records: list = []
    if options.triage_path:
        triage_doc = load_sidecar(options.triage_path)
        records = triage_doc["suppressions"]
    if options.suppress_path:
        doc = load_sidecar(options.suppress_path)
        if doc["triage"]:
            out.warn(
                f"{options.suppress_path} has {len(doc['triage'])} triage "
                "entries; --suppress uses only its suppressions (pass it with "
                "--triage to apply them)"
            )
        records = merge_suppressions(records, doc["suppressions"])
    return triage_doc, records


def parse_inputs(options: Options, out: Console) -> tuple[ResultSet, list[InputFile]]:
    """Every input, parsed and merged, and the SHA-256 of each."""
    parsed = []
    inputs = []
    for input_file in options.input_files:
        shown = "standard input" if input_file == "-" else safe(input_file)
        out.info(f"Reading {shown}")
        data = read_input(input_file)
        try:
            rs = parse(
                input_file,
                data=data,
                format=options.input_format,
                strict=options.strict,
                encoding=options.encoding,
                separator=options.separator,
                grep_context=options.grep_context,
            )
        except OSError as exc:
            raise click.ClickException(
                f"cannot read {input_file}: {exc.strerror or exc}"
            ) from None
        report_input(rs, out)
        parsed.append(rs)
        upstream: tuple[InputFile, ...] = ()
        if rs.runs and rs.runs[0].format == "jsonl":
            upstream = jsonl_upstream(jsonl_header(decode_input(data).text))
        inputs.append(provenance_input(input_file, data, upstream))
    return merge(parsed), inputs


@dataclass(frozen=True, kw_only=True)
class Loaded:
    """Everything a run reads: *results* are the merged *inputs*."""

    catalog: Catalog
    triage_doc: Sidecar | None
    suppressions: list[dict[str, str]]
    baseline: Baseline | None
    results: ResultSet
    inputs: list[InputFile]


def load(options: Options, out: Console) -> Loaded:
    """The small files first, so that a mistake in one shows before a long parse."""
    catalog = (
        load_catalog(options.catalog_path)
        if options.catalog_path
        else builtin_catalog()
    )
    triage_doc, suppressions = load_sidecars(options, out)
    baseline = load_baseline(options.delta_path) if options.delta_path else None
    results, inputs = parse_inputs(options, out)
    return Loaded(
        catalog=catalog,
        triage_doc=triage_doc,
        suppressions=suppressions,
        baseline=baseline,
        results=results,
        inputs=inputs,
    )


def warn_other_report(loaded: Loaded, options: Options, out: Console) -> None:
    """Warn when the ``--triage`` sidecar came from a report of other inputs."""
    if loaded.triage_doc is None:
        return
    report_id = options.report_id or default_report_id(loaded.inputs, ())
    if loaded.triage_doc["report_id"] != report_id:
        out.warn(
            f"{options.triage_path} was exported from report "
            f"{loaded.triage_doc['report_id']!r}, not {report_id!r}; its entries "
            "still apply by finding id"
        )


@dataclass(frozen=True, kw_only=True)
class Analysis:
    """What is known about every finding before any filter, current or *gone* since
    the baseline. *delta* holds the statuses of the current findings, ``None``
    without ``--delta``.
    """

    enrichment: dict[str, Enrichment]
    delta: dict[str, DeltaStatus] | None
    gone: list[GoneFinding]
    suppressed: dict[str, Suppression]


def analyse(loaded: Loaded, out: Console) -> Analysis:
    """Enrich, compare with the baseline and match suppressions, on the full set."""
    enrichment = enrich(loaded.results, loaded.catalog)
    suppressor = Suppressor(Suppression.from_record(r) for r in loaded.suppressions)
    statuses: dict[str, DeltaStatus] | None = None
    gone: list[GoneFinding] = []
    if loaded.baseline is not None:
        delta = compute_delta(loaded.results, loaded.baseline)
        for warning in (*loaded.baseline.warnings, *delta.warnings):
            out.warn(warning)
        out.info(delta.summary())
        statuses, gone = delta.statuses, delta.gone
    gone_results = ResultSet.from_findings(g.finding for g in gone)
    enrichment.update(enrich(gone_results, loaded.catalog))
    return Analysis(
        enrichment=enrichment,
        delta=statuses,
        gone=gone,
        suppressed={
            **suppressor.suppressed(loaded.results, enrichment),
            **suppressor.suppressed(gone_results, enrichment),
        },
    )


def select(
    query: Query, loaded: Loaded, analysis: Analysis, keys: tuple[SortKey, ...]
) -> tuple[ResultSet, list[GoneFinding]]:
    """The current and the gone findings *query* selects, sorted by *keys*."""
    delta: dict[str, str] | None = None
    if analysis.delta is not None:
        gone_statuses = {g.finding.finding_id: g.status for g in analysis.gone}
        delta = {**analysis.delta, **gone_statuses}
    context = QueryContext(
        enrichment=analysis.enrichment,
        triage=loaded.triage_doc["triage"] if loaded.triage_doc else None,
        delta=delta,
    )
    selected = query.filter(loaded.results, context)
    gone = [g for g in analysis.gone if query.matches(g.finding, context)]
    return (
        apply_sort(selected, keys, analysis.enrichment),
        sort_gone(gone, keys, analysis.enrichment),
    )


def sort_gone(
    gone: list[GoneFinding], keys: tuple[SortKey, ...], enrichment: dict
) -> list[GoneFinding]:
    by_id = {g.finding.finding_id: g for g in gone}
    ordered = sort_findings([g.finding for g in gone], keys, enrichment)
    return [by_id[f.finding_id] for f in ordered]


def export_job(
    options: Options,
    loaded: Loaded,
    analysis: Analysis,
    *,
    selected: ResultSet,
    gone: list[GoneFinding],
    mirror: dict[str, Path],
    query: str,
    stem: str,
) -> ExportJob:
    return ExportJob(
        findings=selected,
        enrichment=analysis.enrichment,
        suppressed=analysis.suppressed,
        show_suppressed=options.show_suppressed,
        delta=None
        if analysis.delta is None
        else {fid: str(status) for fid, status in analysis.delta.items()},
        gone=gone,
        triage=loaded.triage_doc["triage"] if loaded.triage_doc else {},
        suppressions=loaded.suppressions,
        query=query,
        report_name=stem,
        report_id=options.report_id,
        sort=options.sort,
        mirror=mirror,
        mirror_dir=Path(options.mirror_dir) if options.mirror_dir else None,
        redact=options.redact,
        snippet_width=options.snippet_width,
        csv_raw=options.csv_raw,
        provenance=Provenance.now(
            inputs=tuple(loaded.inputs),
            runs=tuple(loaded.results.runs),
            query=query,
            suppressed=sum(
                f.finding_id in analysis.suppressed for f in selected.all_findings
            ),
            show_suppressed=options.show_suppressed,
            redaction=options.redact,
            catalog=options.catalog_path or "builtin",
            catalog_hash=catalog_fingerprint(loaded.catalog),
        ),
    )


def warn_omitted(plan: OutputPlan, job: ExportJob, out: Console) -> None:
    """Name the formats that cannot list some of the gone findings."""
    for planned in plan.formats:
        omitted = [g for g in job.gone if g.status not in planned.spec.gone_statuses]
        if omitted:
            out.warn(
                f"{planned.spec.name} output does not list "
                f"{plural(len(omitted), 'gone finding')} "
                f"({', '.join(sorted({g.status.value for g in omitted}))})"
            )


def write_outputs(plan: OutputPlan, job: ExportJob, out: Console) -> None:
    """Write every planned output, naming each file once it is there; what was removed
    is named too when a later format fails.
    """
    warn_omitted(plan, job, out)
    notes: list[str] = []
    old: list[str] = []
    listing = False

    def wrote(what: str) -> None:
        nonlocal listing
        if not listing:
            out.info("\nWrote:")
            listing = True
        out.info(f"  {what}")

    try:
        plan.out_dir.mkdir(parents=True, exist_ok=True)
        for planned in plan.formats:
            written = write(planned, job)
            removed = remove_stale(planned, written)
            directory, stale_dir = planned.directory, planned.stale_dir
            for path in written:
                if directory is None or path.parent != directory:
                    wrote(safe(str(path)))
            if planned.split_paths and not written:
                notes.append(f"{planned.spec.name}: no findings, no split file written")
            for path in removed:
                if path.parent not in (directory, stale_dir):
                    old.append(safe(str(path)))
            sections = sum(p.parent == stale_dir for p in removed)
            if sections:
                old.append(
                    f"{safe(str(stale_dir))}{os.sep} "
                    f"({plural(sections, 'per-section file')})"
                )
            if directory is not None:
                per_section = sum(p.parent == directory for p in written)
                stale = sum(p.parent == directory for p in removed)
                wrote(
                    f"{safe(str(directory))}{os.sep} "
                    f"({plural(per_section, 'per-section file')}"
                    + (f", {stale} old removed)" if stale else ")")
                )
    except OSError as exc:
        where = exc.filename or plan.out_dir
        raise click.ClickException(
            f"cannot write {where}: {exc.strerror or exc}"
        ) from None
    except UnicodeError as exc:
        # Text that is not well-formed Unicode, e.g. from an input file name the locale
        # cannot decode.
        raise click.ClickException(
            f"cannot write the outputs: they would contain text that is not "
            f"valid Unicode ({getattr(exc, 'reason', exc)}); rename the input or pass -n/--report-id"
        ) from None
    finally:
        for note in notes:
            out.info(note)
        if old:
            out.info("\nRemoved old:")
            for name in old:
                out.info(f"  {name}")


def check_fail_on(
    options: Options,
    selected: ResultSet,
    suppressed: dict[str, Suppression],
    out: Console,
) -> bool:
    """Whether ``--fail-on`` finds a selected, unsuppressed finding at its levels;
    says how many when it does.
    """
    levels = options.fail_on
    if levels is None:
        return False
    hits = [
        f
        for f in drop_suppressed(selected, suppressed).all_findings
        if f.severity in levels
    ]
    if hits:
        shown = ", ".join(s.value for s in Severity if s in levels)
        out.info(f"--fail-on: {plural(len(hits), 'finding')} at {shown}")
    return bool(hits)
