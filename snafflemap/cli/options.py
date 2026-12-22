"""Option values: checking and converting what the user typed."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import click

from snafflemap.analysis.score import TIER_NAMES
from snafflemap.cli.console import SURROGATE, UNPRINTABLE, safe
from snafflemap.delta import DeltaStatus
from snafflemap.exporters.plan import validate_stem
from snafflemap.filters import FilterChain
from snafflemap.input import check_encoding
from snafflemap.models import Severity
from snafflemap.query import QueryError, parse_date, parse_size
from snafflemap.query import parse as parse_query
from snafflemap.sorters import SortError, SortKey, parse_sort_keys

DEFAULT_SORT = "severity,-score"
DEFAULT_SNIPPET_WIDTH = 80


@dataclass(frozen=True, kw_only=True)
class Options:
    """The command line as the callbacks below converted it; one field per parameter
    of :func:`snafflemap.cli.command.main`.
    """

    input_files: tuple[str, ...]
    input_format: str | None
    encoding: str
    separator: str | None
    grep_context: int
    strict: bool

    output_dir: str
    name: str | None
    fmt: tuple[str, ...]
    no_clobber: bool
    split: bool
    evidence_split: bool
    redact: str
    snippet_width: int
    csv_raw: bool
    report_id: str | None
    mirror_dir: str | None

    query: tuple[str, ...]
    severity: tuple[Severity, ...] | None
    exclude_severity: tuple[Severity, ...] | None
    min_severity: Severity | None
    host: tuple[str, ...]
    share: tuple[str, ...]
    rule: tuple[str, ...]
    ext: tuple[str, ...] | None
    keyword: str | None
    min_size: str | None
    max_size: str | None
    modified_after: str | None
    modified_before: str | None
    min_score: int | None
    tier: tuple[str, ...] | None
    sort: tuple[SortKey, ...]

    catalog_path: str | None
    triage_path: str | None
    suppress_path: str | None
    show_suppressed: bool
    delta_path: str | None
    delta_only: tuple[DeltaStatus, ...] | None
    fail_on: tuple[Severity, ...] | None

    verbose: bool
    quiet: bool


def _items(value: str) -> list[str]:
    items = [item.strip() for item in value.split(",")]
    if any(not item for item in items):
        raise click.BadParameter(f"empty item in {value!r}")
    return items


def levels_option(
    ctx: click.Context, param: click.Parameter, value: str | None
) -> tuple[Severity, ...] | None:
    if value is None:
        return None
    try:
        return tuple(Severity.from_string(item) for item in _items(value))
    except ValueError:
        raise click.BadParameter(
            f"{value!r}: use {', '.join(s.value for s in Severity)}"
        ) from None


def level_option(
    ctx: click.Context, param: click.Parameter, value: str | None
) -> Severity | None:
    if value is None:
        return None
    try:
        return Severity.from_string(value)
    except ValueError:
        raise click.BadParameter(
            f"{value!r}: use one of {', '.join(s.value for s in Severity)}"
        ) from None


def tiers_option(
    ctx: click.Context, param: click.Parameter, value: str | None
) -> tuple[str, ...] | None:
    if value is None:
        return None
    by_name = {name.lower(): name for name in TIER_NAMES}
    tiers = []
    for item in _items(value):
        if item.lower() not in by_name:
            raise click.BadParameter(f"{item!r}: use {', '.join(TIER_NAMES)}")
        tiers.append(by_name[item.lower()])
    return tuple(tiers)


def delta_only_option(
    ctx: click.Context, param: click.Parameter, value: str | None
) -> tuple[DeltaStatus, ...] | None:
    if value is None:
        return None
    statuses = []
    for item in _items(value):
        try:
            statuses.append(DeltaStatus(item.lower()))
        except ValueError:
            raise click.BadParameter(
                f"{item!r}: use {', '.join(s.value for s in DeltaStatus)}"
            ) from None
    return tuple(statuses)


def ext_option(
    ctx: click.Context, param: click.Parameter, value: str | None
) -> tuple[str, ...] | None:
    if value is None:
        return None
    return term_option("ext")(ctx, param, tuple(_items(value)))


def show_query_error(text: str, exc: QueryError) -> str:
    """*exc* with the query and a caret under the position.

    Tab, CR and LF are shown as one space each, and other control characters as ``?``,
    so the caret column equals the position.
    """
    shown = "".join(
        " " if c in "\t\r\n" else "?" if UNPRINTABLE.match(c) else c for c in text
    )
    return (
        f"{exc.message} at position {exc.position}:\n  {shown}\n  {' ' * exc.position}^"
    )


def _text(value: str) -> str:
    """*value* (from the command line) if it is well-formed Unicode: arguments not
    valid in the locale's encoding arrive as lone surrogates, which no output can
    encode.
    """
    found = SURROGATE.search(value)
    if found:
        raise click.BadParameter(
            f"{safe(value)!s} is not valid text in this locale's encoding "
            f"(undecodable byte at character {found.start()})"
        )
    return value


def query_option(
    ctx: click.Context, param: click.Parameter, value: tuple[str, ...]
) -> tuple[str, ...]:
    for text in value:
        _text(text)
        try:
            parse_query(text)
        except QueryError as exc:
            raise click.BadParameter(show_query_error(text, exc)) from None
    return value


def term_option(field: str | None):
    """Callback checking that each value of a shorthand flag is a valid value of the
    query *field* (free text when ``None``), so an error names the flag instead of
    a position in a query the user never typed.
    """

    def check(ctx: click.Context, param: click.Parameter, value: Any) -> Any:
        if value is None:
            return None
        values = value if isinstance(value, tuple) else (value,)
        for item in values:
            _text(item)
            try:
                FilterChain().term(field, item).to_query()
            except QueryError as exc:
                raise click.BadParameter(f"{item!r}: {exc.message}") from None
            except ValueError as exc:
                raise click.BadParameter(f"{item!r}: {exc}") from None
        return value

    return check


def text_option(
    ctx: click.Context, param: click.Parameter, value: str | None
) -> str | None:
    return None if value is None else _text(value)


def size_option(
    ctx: click.Context, param: click.Parameter, value: str | None
) -> str | None:
    if value is not None:
        try:
            parse_size(value.strip())
        except ValueError as exc:
            raise click.BadParameter(str(exc)) from None
        return value.strip()
    return None


def date_option(
    ctx: click.Context, param: click.Parameter, value: str | None
) -> str | None:
    if value is not None:
        try:
            parse_date(value.strip())
        except ValueError as exc:
            raise click.BadParameter(str(exc)) from None
        return value.strip()
    return None


def sort_option(
    ctx: click.Context, param: click.Parameter, value: str
) -> tuple[SortKey, ...]:
    try:
        return parse_sort_keys(value)
    except SortError as exc:
        raise click.BadParameter(str(exc)) from None


def name_option(
    ctx: click.Context, param: click.Parameter, value: str | None
) -> str | None:
    if value is None:
        return None
    try:
        return validate_stem(_text(value))
    except ValueError as exc:
        raise click.BadParameter(str(exc)) from None


def output_dir_option(ctx: click.Context, param: click.Parameter, value: str) -> str:
    if value == "-":
        raise click.BadParameter("outputs are files; give a directory, not '-'")
    return value


_NAMED_SEPARATORS = {"tab": "\t", "\\t": "\t", "space": " "}


def separator_option(
    ctx: click.Context, param: click.Parameter, value: str | None
) -> str | None:
    """``--separator``: one character, ``tab``/``\\t``, ``space``, or a character
    code as in a Snaffler TOML config (``Separator = 124``).
    """
    if value is None or len(value) == 1:
        return value
    named = _NAMED_SEPARATORS.get(value.lower())
    if named is not None:
        return named
    if value.isdigit() and 0 < int(value) <= 0x10FFFF and int(value) not in (10, 13):
        return chr(int(value))
    raise click.BadParameter(
        "expected one character, 'tab', 'space' or a character code (e.g. 124)"
    )


def encoding_option(ctx: click.Context, param: click.Parameter, value: str) -> str:
    try:
        return check_encoding(value)
    except ValueError as exc:
        raise click.BadParameter(str(exc)) from None
