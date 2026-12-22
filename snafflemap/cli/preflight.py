"""What a run decides from its options before it reads anything."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import click

from snafflemap.cli.console import SURROGATE, Console
from snafflemap.cli.options import DEFAULT_SNIPPET_WIDTH, Options, show_query_error
from snafflemap.delta import GONE_STATUSES, DeltaStatus
from snafflemap.exporters import ALL_FORMATS, FORMATS
from snafflemap.filters import FilterChain
from snafflemap.query import Query, QueryError
from snafflemap.query import parse as parse_query


def check_usage(options: Options) -> None:
    if options.input_files.count("-") > 1:
        raise click.UsageError("standard input ('-') can be read only once")
    if options.delta_only and not options.delta_path:
        raise click.UsageError("--delta-only requires --delta")


def choose_formats(
    fmts: Sequence[str], delta_only: tuple[DeltaStatus, ...] | None, out: Console
) -> list[str]:
    """The formats to write: each ``-f`` once, in registry order. ``--delta-only``
    with only gone statuses cannot be shown by every format: an explicit one is a
    usage error, one that only ``all`` brought in is left out with a warning.
    """
    explicit = {f for f in fmts if f != "all"}
    wanted_names = explicit | (set(ALL_FORMATS) if "all" in fmts else set())
    names = [n for n in FORMATS if n in wanted_names]
    if not delta_only or not set(delta_only) <= set(GONE_STATUSES):
        return names
    wanted = ", ".join(delta_only)
    able = [n for n in FORMATS if set(delta_only) & FORMATS[n].gone_statuses]
    kept = []
    for name in names:
        if set(delta_only) & FORMATS[name].gone_statuses:
            kept.append(name)
        elif name not in explicit:
            out.warn(f"{name} output cannot list {wanted} findings; not written")
        else:
            raise click.UsageError(
                f"-f {name} cannot list {wanted} findings (they are gone since the "
                f"baseline); use -f {', '.join(able)}"
            )
    return kept


def default_stem(first_input: str) -> str:
    """The first input's stem, with bytes the locale cannot decode (lone surrogates)
    replaced by ``_``, since it is written into the outputs.
    """
    if first_input == "-":
        return "stdin"
    return SURROGATE.sub("_", Path(first_input).stem) or "snafflemap"


def warn_ignored(out: Console, formats: list[str], options: Options) -> None:
    if options.snippet_width != DEFAULT_SNIPPET_WIDTH and "txt" not in formats:
        out.warn("--snippet-width only affects txt output")
    if options.evidence_split and "evidence" not in formats:
        out.warn("--evidence-split only affects -f evidence")
    if options.csv_raw and "csv" not in formats:
        out.warn("--csv-raw only affects csv output")
    if options.split:
        for name in formats:
            if not FORMATS[name].splittable:
                hint = "; use --evidence-split" if name == "evidence" else ""
                out.warn(f"--split is not supported for {name} output{hint}")
    if options.redact != "none" and "jsonl" in formats:
        out.warn(
            "--redact does not apply to JSONL, which stays raw as the "
            "machine-readable baseline"
        )
    if options.show_suppressed and not (options.triage_path or options.suppress_path):
        out.warn("--show-suppressed has no effect without --triage or --suppress")
    if (
        options.report_id is not None
        and "report" not in formats
        and not options.triage_path
    ):
        out.warn("--report-id only affects the report (-f report or all)")
    if options.mirror_dir and not ({"jsonl", "evidence", "report"} & set(formats)):
        out.warn("--mirror-dir only affects jsonl, evidence and report output")


def build_query(options: Options) -> Query:
    chain = FilterChain()
    try:
        if options.severity:
            chain.severity(*options.severity)
        if options.exclude_severity:
            chain.exclude_severity(*options.exclude_severity)
        if options.min_severity:
            chain.min_severity(options.min_severity)
        if options.host:
            chain.hostname(*options.host)
        if options.share:
            chain.share(*options.share)
        if options.rule:
            chain.rule(*options.rule)
        if options.ext:
            chain.extension(*options.ext)
        if options.keyword:
            chain.keyword(options.keyword)
        if options.min_size or options.max_size:
            chain.size(options.min_size, options.max_size)
        if options.modified_after or options.modified_before:
            chain.date(options.modified_after, options.modified_before)
        if options.min_score is not None:
            chain.term("score", str(options.min_score), op=">=")
        if options.tier:
            chain.term("tier", *options.tier)
        if options.delta_only:
            chain.term("delta", *options.delta_only)
        shorthand = chain.to_string()
    except ValueError as exc:  # includes QueryError
        raise click.UsageError(str(exc)) from None
    text = " ".join(t for t in (*options.query, shorthand) if t)
    try:
        return parse_query(text)
    except QueryError as exc:
        raise click.UsageError(show_query_error(text, exc)) from None


def check_query_needs(query: Query, options: Options, out: Console) -> None:
    """Refuse, or warn about, a query on data that no option supplies."""
    if "delta" in query.requires and not options.delta_path:
        raise click.UsageError("the query uses delta: but no --delta baseline is given")
    if "triage" in query.requires and not options.triage_path:
        out.warn(
            "the query reads triage fields but no --triage sidecar is given: "
            "every finding is status new and unstarred"
        )


def protected_files(options: Options) -> list[tuple[str, Path]]:
    """The files this run reads, which no output may replace."""
    files = [("input file", p) for p in options.input_files if p != "-"]
    for what, path in (
        ("--delta baseline", options.delta_path),
        ("--triage sidecar", options.triage_path),
        ("--suppress sidecar", options.suppress_path),
        ("--catalog file", options.catalog_path),
    ):
        if path:
            files.append((what, path))
    return [(what, Path(path)) for what, path in files]
