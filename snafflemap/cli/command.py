"""The ``snafflemap`` command: its options and the order of its steps."""

from __future__ import annotations

import sys
from collections.abc import Sequence
from functools import partial
from pathlib import Path
from typing import Any

import click
from click.core import ParameterSource

from snafflemap import __version__
from snafflemap.analysis.catalog import CatalogError
from snafflemap.analysis.score import TIER_NAMES
from snafflemap.cli.console import Console, safe
from snafflemap.cli.help import (
    EXIT_FAIL_ON,
    MESSAGES,
    SECTIONS,
    HelpfulCommand,
    HelpfulOption,
    show_full_help,
    show_short_help,
)
from snafflemap.cli.options import (
    DEFAULT_SNIPPET_WIDTH,
    DEFAULT_SORT,
    Options,
    date_option,
    delta_only_option,
    encoding_option,
    ext_option,
    level_option,
    levels_option,
    name_option,
    output_dir_option,
    query_option,
    separator_option,
    size_option,
    sort_option,
    term_option,
    text_option,
    tiers_option,
)
from snafflemap.cli.preflight import (
    build_query,
    check_query_needs,
    check_usage,
    choose_formats,
    default_stem,
    protected_files,
    warn_ignored,
)
from snafflemap.cli.steps import (
    analyse,
    check_fail_on,
    export_job,
    load,
    select,
    warn_other_report,
    write_outputs,
)
from snafflemap.cli.summary import report_dfs, report_mirror, report_results
from snafflemap.delta import BaselineError, DeltaStatus
from snafflemap.exporters import ALL_FORMATS, FORMATS
from snafflemap.exporters.plan import OutputError, check_plan, plan_outputs
from snafflemap.input import DEFAULT_FALLBACK, DEFAULT_GREP_CONTEXT, ParseError
from snafflemap.input import FORMATS as INPUT_FORMATS
from snafflemap.mirror import mirror_map
from snafflemap.models import Severity
from snafflemap.redact import REDACT_MODES
from snafflemap.sorters import SORT_KEYS
from snafflemap.triage import SidecarError

#: Each declares an option of one section of the help.
_output, _filter, _sort, _triage, _delta, _automation, _input, _messages = (
    partial(click.option, cls=HelpfulOption, section=section) for section in SECTIONS
)

_LEVELS = ", ".join(s.value for s in Severity)


def _listed(names: Sequence[str], last: str) -> str:
    return f"{', '.join(names[:-1])} {last} {names[-1]}"


@click.command(cls=HelpfulCommand, add_help_option=False)
@click.argument(
    "input_files",
    type=click.Path(exists=True, dir_okay=False, allow_dash=True),
    nargs=-1,
    required=True,
)
@_output(
    "-f",
    "--format",
    "fmt",
    type=click.Choice([*FORMATS, "all"]),
    multiple=True,
    default=("txt",),
    metavar="FORMAT",
    common=True,
    default_note="txt",
    help="Format to write. Repeat for several: -f txt -f csv.",
    brief=f"{_listed([*FORMATS, 'all'], 'or')}. Repeat for several.",
    choices=(
        *((name, spec.description) for name, spec in FORMATS.items()),
        ("all", _listed(ALL_FORMATS, "and")),
    ),
)
@_output(
    "-o",
    "--output-dir",
    type=click.Path(file_okay=False),
    default=".",
    metavar="DIR",
    callback=output_dir_option,
    common=True,
    default_note=".",
    help="Write files here. Created if missing.",
)
@_output(
    "-n",
    "--name",
    "name",
    metavar="NAME",
    callback=name_option,
    common=True,
    default_note="the first input's name without its extension, or 'stdin'",
    help="Base name for output files.",
)
@_output(
    "--split",
    is_flag=True,
    help="Write one file per severity ("
    + ", ".join(n for n, spec in FORMATS.items() if spec.splittable)
    + ").",
)
@_output(
    "--evidence-split",
    is_flag=True,
    help="With -f evidence, also write one Markdown file per section, in NAME-evidence/.",
)
@_output(
    "--no-clobber",
    is_flag=True,
    help="Stop if a run would replace or remove existing output.",
)
@_output(
    "--redact",
    type=click.Choice(REDACT_MODES),
    default="none",
    metavar="MODE",
    common=True,
    default_note="none",
    help="Mask secrets: none, partial (recognised values, can miss some) or full (all match context). JSONL is never redacted.",
)
@_output(
    "--snippet-width",
    type=click.IntRange(min=1),
    default=DEFAULT_SNIPPET_WIDTH,
    metavar="COLS",
    default_note=str(DEFAULT_SNIPPET_WIDTH),
    help="Longest match snippet in txt output.",
)
@_output(
    "--csv-raw",
    is_flag=True,
    help="Write CSV cells unescaped, for data tools only. Don't open the file in a spreadsheet: cells starting with =, +, - or @ can run as formulas, and invisible characters stay hidden.",
)
@_output(
    "--report-id",
    metavar="ID",
    callback=text_option,
    help="ID that ties a report to its saved browser triage. By default it comes from the input contents, so rebuilding a report from the same logs keeps your triage.",
)
@_filter(
    "--query",
    multiple=True,
    callback=query_option,
    metavar="EXPR",
    common=True,
    help="Filter with the report's query language, e.g. 'sev:>=red -path:*\\Windows\\*'. Repeat to add conditions.",
)
@_filter(
    "-s",
    "--severity",
    callback=levels_option,
    metavar="LEVELS",
    common=True,
    help=f"Keep these severities: {_LEVELS}. Comma-separated.",
)
@_filter(
    "--exclude-severity",
    callback=levels_option,
    metavar="LEVELS",
    help="Drop these severities.",
)
@_filter(
    "--min-severity",
    callback=level_option,
    metavar="LEVEL",
    common=True,
    brief="Keep this severity and anything worse (Black is worst).",
    help="Keep this severity and anything worse (Black is worst). Unlike Snaffler's -b, this also drops Gray unless LEVEL is Gray.",
)
@_filter(
    "--host",
    multiple=True,
    callback=term_option("host"),
    metavar="PATTERN",
    help="Keep hosts containing PATTERN. With * or ?, the whole name must match. Repeat to allow several. DFS paths may show the domain name instead of the server; see docs/cli.md.",
)
@_filter(
    "--share",
    multiple=True,
    callback=term_option("share"),
    metavar="PATTERN",
    help="Keep matching share names. PATTERN works as in --host.",
)
@_filter(
    "--rule",
    multiple=True,
    callback=term_option("rule"),
    metavar="PATTERN",
    help="Keep matching Snaffler rule names. PATTERN works as in --host.",
)
@_filter(
    "--ext",
    callback=ext_option,
    metavar="EXTS",
    help="Keep these file extensions, e.g. .kdbx,.pfx. Backups count as the original type, so vault.kdbx.bak is .kdbx.",
)
@_filter(
    "--keyword",
    callback=term_option(None),
    metavar="TEXT",
    help="Keep findings with TEXT in the path, match context, rule name or share comment. Ignores case; * and ? are wildcards.",
)
@_filter(
    "--min-size",
    callback=size_option,
    metavar="SIZE",
    help="Keep files of at least SIZE, e.g. 500kb or 1.5mb (1kb is 1024 bytes).",
)
@_filter(
    "--max-size",
    callback=size_option,
    metavar="SIZE",
    help="Keep files of at most SIZE.",
)
@_filter(
    "--modified-after",
    callback=date_option,
    metavar="DATE",
    help="Keep files modified on or after DATE: 2026-01-01 or 2026-01-01T08:00+02:00. UTC unless you give an offset.",
)
@_filter(
    "--modified-before",
    callback=date_option,
    metavar="DATE",
    help="Keep files modified on or before DATE. A date without a time includes that whole day.",
)
@_filter(
    "--min-score",
    type=click.IntRange(0, 100),
    metavar="N",
    help="Keep findings that score at least N for exploitability (0-100).",
)
@_filter(
    "--tier",
    callback=tiers_option,
    metavar="TIERS",
    help=f"Keep these score tiers: {', '.join(TIER_NAMES)}. Comma-separated.",
)
@_sort(
    "--sort",
    default=DEFAULT_SORT,
    callback=sort_option,
    metavar="KEYS",
    default_note=DEFAULT_SORT,
    help=f"Sort by these comma-separated keys, most important first. Put - before a key to reverse it. Keys: {', '.join(SORT_KEYS)}.",
)
@_triage(
    "--triage",
    "triage_path",
    type=click.Path(exists=True, dir_okay=False),
    metavar="FILE",
    help="Load triage exported from a report: statuses, stars, notes and suppressions.",
)
@_triage(
    "--suppress",
    "suppress_path",
    type=click.Path(exists=True, dir_okay=False),
    metavar="FILE",
    help="Hide findings using only the suppressions in a triage file. The report and JSONL keep them, marked as suppressed.",
)
@_triage(
    "--show-suppressed",
    is_flag=True,
    help="Include suppressed findings in every format. They still don't trigger --fail-on.",
)
@_delta(
    "--delta",
    "delta_path",
    type=click.Path(exists=True, dir_okay=False),
    metavar="FILE",
    common=True,
    brief="Compare with JSONL from an earlier run.",
    help="Compare with JSONL from an earlier run. Marks findings new, persisted, escalated or changed, and lists missing ones as resolved or unverified.",
)
@_delta(
    "--delta-only",
    callback=delta_only_option,
    metavar="STATUSES",
    help=f"Keep only these delta statuses: {', '.join(DeltaStatus)}. Comma-separated. Needs --delta.",
)
@_automation(
    "--fail-on",
    callback=levels_option,
    metavar="LEVELS",
    help=f"Exit {EXIT_FAIL_ON} if any selected finding has one of these severities. Suppressed findings and those gone since the --delta baseline don't count. Files are still written.",
)
@_input(
    "--input-format",
    type=click.Choice(INPUT_FORMATS),
    metavar="FORMAT",
    help=f"Skip detection and read the input as {_listed(INPUT_FORMATS, 'or')}.",
)
@_input(
    "--encoding",
    default=DEFAULT_FALLBACK,
    callback=encoding_option,
    metavar="CODEC",
    default_note=DEFAULT_FALLBACK,
    help="Code page for input that isn't UTF-8 or UTF-16. Use the scanning machine's ANSI code page (e.g. cp1251), or its OEM one for a cmd.exe redirect (e.g. cp437).",
)
@_input(
    "--separator",
    callback=separator_option,
    metavar="CHAR",
    default_note="detected on each line",
    help="Separator from Snaffler's TOML config: a character, 'tab', 'space' or a character code.",
)
@_input(
    "--grep-context",
    type=click.IntRange(min=0),
    default=DEFAULT_GREP_CONTEXT,
    metavar="BYTES",
    default_note=str(DEFAULT_GREP_CONTEXT),
    help="The -j value Snaffler ran with. Match text can be decoded wrongly if this differs.",
)
@_input(
    "--strict",
    is_flag=True,
    help="Stop at a malformed record instead of skipping it. A cut-off last entry is still only a warning.",
)
@_input(
    "--mirror-dir",
    type=click.Path(exists=True, file_okay=False),
    metavar="DIR",
    help="Folder Snaffler copied files into with -m. Links findings to their local copies in jsonl, report and evidence.",
)
@_input(
    "--catalog",
    "catalog_path",
    type=click.Path(exists=True, dir_okay=False),
    metavar="FILE",
    help="TOML file of detectors and extractors to add to or override the built-in ones.",
)
@_messages(
    "-v",
    "--verbose",
    is_flag=True,
    common=True,
    help="Show each parse warning and other details.",
)
@_messages(
    "-q",
    "--quiet",
    is_flag=True,
    common=True,
    help="Show errors only.",
)
@_messages(
    "-h",
    "short_help",
    callback=show_short_help,
    help="Show the common options.",
    is_flag=True,
    is_eager=True,
    expose_value=False,
    common=True,
)
@_messages(
    "--help",
    "full_help",
    callback=show_full_help,
    help="Show every option.",
    is_flag=True,
    is_eager=True,
    expose_value=False,
    common=True,
)
@click.version_option(
    __version__,
    "--version",
    prog_name="snafflemap",
    cls=HelpfulOption,
    section=MESSAGES,
    common=True,
    help="Show the version.",
)
@click.pass_context
def main(ctx: click.Context, **values: Any) -> None:
    """Turn Snaffler logs into reports you can search, sort and share."""
    options = Options(**values)
    out = Console(quiet=options.quiet, verbose=options.verbose)

    check_usage(options)
    query = build_query(options)
    check_query_needs(query, options, out)
    formats = choose_formats(options.fmt, options.delta_only, out)
    warn_ignored(out, formats, options)
    stem = options.name or default_stem(options.input_files[0])
    plan = plan_outputs(
        formats,
        Path(options.output_dir),
        stem,
        split=options.split,
        evidence_split=options.evidence_split,
    )
    try:
        check_plan(plan, protected_files(options), no_clobber=options.no_clobber)
        loaded = load(options, out)
    except CatalogError as exc:
        raise click.ClickException(f"invalid catalog: {exc}") from None
    except (OutputError, SidecarError, BaselineError, ParseError) as exc:
        raise click.ClickException(str(exc)) from None
    warn_other_report(loaded, options, out)

    analysis = analyse(loaded, out)
    selected, gone = select(query, loaded, analysis, options.sort)

    canonical = query.to_string()
    if canonical:
        out.info(f"Query: {safe(canonical)}")
    report_dfs(out, loaded.results.all_findings)
    mirror: dict[str, Path] = {}
    if options.mirror_dir:
        mirror = mirror_map(loaded.results.files, Path(options.mirror_dir))
        report_mirror(out, options.mirror_dir, loaded.results.files, mirror)
    report_results(
        out,
        selected,
        analysis.suppressed,
        gone,
        options.show_suppressed,
        read=loaded.results.total_findings,
    )

    job = export_job(
        options,
        loaded,
        analysis,
        selected=selected,
        gone=gone,
        mirror=mirror,
        query=canonical,
        stem=stem,
    )
    write_outputs(plan, job, out)
    default_format = ctx.get_parameter_source("fmt") is ParameterSource.DEFAULT
    if default_format and selected.total_findings and sys.stderr.isatty():
        out.info("\nFor the interactive report, add -f report.")
    if check_fail_on(options, selected, analysis.suppressed, out):
        ctx.exit(EXIT_FAIL_ON)
