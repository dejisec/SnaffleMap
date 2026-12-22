"""The query fields: what each reads from a finding, and what its values may be."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal

from snafflemap.analysis.models import Enrichment
from snafflemap.analysis.score import TIER_NAMES
from snafflemap.delta import DeltaStatus
from snafflemap.models import FileResult, Finding, Severity, ShareResult, finding_rule
from snafflemap.triage import STATUSES

Kind = Literal[
    "text", "ext", "enum", "severity", "tier", "bool", "number", "size", "date"
]
Requirement = Literal["enrichment", "triage", "delta"]


@dataclass(frozen=True, kw_only=True)
class QueryContext:
    """Per-finding data a query may read, each keyed by ``finding_id``.

    *enrichment* is :func:`snafflemap.analysis.enrich.enrich` output. *triage* is a
    triage sidecar's ``triage`` object (:class:`snafflemap.triage.TriageEntry` values).
    *delta* maps a finding to its :class:`snafflemap.delta.DeltaStatus`.
    """

    enrichment: Mapping[str, Enrichment] | None = None
    triage: Mapping[str, Mapping[str, Any]] | None = None
    delta: Mapping[str, str] | None = None


_Getter = Callable[[Finding, QueryContext], Any]


def _enrichment(f: Finding, ctx: QueryContext) -> Enrichment | None:
    return ctx.enrichment.get(f.finding_id) if ctx.enrichment is not None else None


def _triage_entry(f: Finding, ctx: QueryContext) -> Mapping[str, Any]:
    if ctx.triage is None:
        return {}
    entry = ctx.triage.get(f.finding_id)
    return entry if isinstance(entry, Mapping) else {}


def _note_texts(f: Finding, ctx: QueryContext) -> tuple[str, ...]:
    notes = _triage_entry(f, ctx).get("notes") or ()
    return tuple(str(n.get("text") or "") for n in notes if isinstance(n, Mapping))


def _paths(f: Finding, _ctx: QueryContext) -> tuple[str, ...]:
    """The logical path, the reported one when it differs (an SCCM blob) and the file
    server path of a finding reached through DFS.
    """
    paths = (f.logical_path,) if f.logical_path == f.path else (f.logical_path, f.path)
    return (*paths, f.server_path) if f.via_dfs else paths


def free_text(f: Finding, ctx: QueryContext) -> tuple[str | None, ...]:
    match f:
        case FileResult():
            return (*_paths(f, ctx), f.display_context, f.rule_name)
        case ShareResult():
            return (*_paths(f, ctx), f.comment, finding_rule(f))
        case _:
            return _paths(f, ctx)


def _score(f: Finding, ctx: QueryContext) -> int | None:
    e = _enrichment(f, ctx)
    return e.score.value if e is not None else None


def _tier_level(f: Finding, ctx: QueryContext) -> int | None:
    e = _enrichment(f, ctx)
    return TIER_LEVEL.get(e.score.tier.lower()) if e is not None else None


def _detectors(f: Finding, ctx: QueryContext) -> tuple[str, ...]:
    e = _enrichment(f, ctx)
    return tuple(h.id for h in e.detectors) if e is not None else ()


def _crackable(f: Finding, ctx: QueryContext) -> bool | None:
    e = _enrichment(f, ctx)
    return e.crackable if e is not None else None


def _status(f: Finding, ctx: QueryContext) -> str:
    return str(_triage_entry(f, ctx).get("status") or "new").lower()


def _delta(f: Finding, ctx: QueryContext) -> str | None:
    if ctx.delta is None:
        return None
    status = ctx.delta.get(f.finding_id)
    return status.lower() if status else None


#: Higher = more severe.
SEVERITY_LEVEL: dict[str, int] = {s.value.lower(): 4 - s.sort_key for s in Severity}
TIER_LEVEL: dict[str, int] = {
    name.lower(): level for level, name in enumerate(reversed(TIER_NAMES))
}


@dataclass(frozen=True)
class QueryField:
    name: str
    kind: Kind
    getter: _Getter
    #: Matches files only, negated or not.
    file_only: bool = False
    #: A negated term matches only findings that have the field (``-rule:X`` is "a
    #: rule other than X": never a directory or a ShareFinder share).
    with_value: bool = False
    requires: Requirement | None = None
    values: tuple[str, ...] = ()


def _file_attr(name: str) -> _Getter:
    return lambda f, _ctx: getattr(f, name)


_FIELDS: tuple[QueryField, ...] = (
    QueryField(
        "sev",
        "severity",
        lambda f, _ctx: SEVERITY_LEVEL[f.severity.value.lower()],
        values=tuple(SEVERITY_LEVEL),
    ),
    QueryField("type", "enum", lambda f, _ctx: f.kind, values=("file", "share", "dir")),
    QueryField("host", "text", lambda f, _ctx: f.hostname),
    QueryField("share", "text", lambda f, _ctx: f.share_name),
    QueryField("path", "text", _paths),
    QueryField("name", "text", lambda f, _ctx: f.name, file_only=True),
    QueryField("rule", "text", lambda f, _ctx: finding_rule(f), with_value=True),
    QueryField("pattern", "text", _file_attr("rule_pattern"), file_only=True),
    QueryField("ctx", "text", _file_attr("display_context"), file_only=True),
    QueryField("alt", "text", _file_attr("alt_path"), file_only=True),
    QueryField("ext", "ext", _file_attr("effective_extension"), file_only=True),
    QueryField("size", "size", _file_attr("file_size"), file_only=True),
    QueryField("modified", "date", _file_attr("modified_date"), file_only=True),
    QueryField("found", "date", lambda f, _ctx: f.found_at),
    QueryField("source", "text", lambda f, _ctx: tuple(s.file for s in f.sources)),
    QueryField("score", "number", _score, requires="enrichment"),
    QueryField(
        "tier",
        "tier",
        _tier_level,
        requires="enrichment",
        values=tuple(name.lower() for name in reversed(TIER_NAMES)),
    ),
    QueryField("detector", "text", _detectors, requires="enrichment"),
    QueryField("crackable", "bool", _crackable, requires="enrichment"),
    QueryField(
        "status",
        "enum",
        _status,
        requires="triage",
        values=STATUSES,
    ),
    QueryField(
        "star",
        "bool",
        lambda f, ctx: bool(_triage_entry(f, ctx).get("starred")),
        requires="triage",
    ),
    QueryField("note", "text", _note_texts, requires="triage"),
    QueryField(
        "delta",
        "enum",
        _delta,
        requires="delta",
        values=tuple(s.value for s in DeltaStatus),
    ),
)

FIELD_BY_NAME: dict[str, QueryField] = {f.name: f for f in _FIELDS}
ALIASES: dict[str, str] = {"severity": "sev", "context": "ctx"}

#: In documentation order.
FIELD_NAMES: tuple[str, ...] = tuple(f.name for f in _FIELDS)
