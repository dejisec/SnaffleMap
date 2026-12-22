"""Sorting of SnaffleMap findings.

A sort specification is a list of keys, primary first, each optionally
prefixed with ``-`` for descending order: ``severity,-score,path``. Keys:

* ``severity``: Snaffler's order, Black first (``-severity``: Gray first);
* ``score``: enrichment score, lowest first (``-score``: highest first);
* ``path`` (logical path), ``host``, ``share``, ``rule``: case-insensitive;
* ``size``, ``modified``: files only; ``found``: Snaffler's log time;
* ``type``: files, then shares, then dirs.

A finding without a value for a key (a share's size, an unenriched score)
sorts after those with one, in either direction. Sorting is stable, and
severity, path and finding id (ascending) break remaining ties, so the order
does not depend on input order.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any, TypeVar

from snafflemap.analysis.models import Enrichment
from snafflemap.models import FileResult, Finding, ResultSet, finding_rule

__all__ = [
    "SORT_KEYS",
    "SortError",
    "SortKey",
    "apply_sort",
    "parse_sort_keys",
    "sort_findings",
]

_F = TypeVar("_F", bound=Finding)
_Extractor = Callable[[Finding, Mapping[str, Enrichment] | None], Any]

_TYPE_RANK = {"file": 0, "share": 1, "dir": 2}


def _text(value: str | None) -> str | None:
    return value.lower() if value else None


def _file_attr(name: str) -> _Extractor:
    return lambda f, _e: getattr(f, name) if isinstance(f, FileResult) else None


def _score(f: Finding, enrichment: Mapping[str, Enrichment] | None) -> int | None:
    e = enrichment.get(f.finding_id) if enrichment is not None else None
    return e.score.value if e is not None else None


_EXTRACTORS: dict[str, _Extractor] = {
    "severity": lambda f, _e: f.severity.sort_key,
    "score": _score,
    "path": lambda f, _e: _text(f.logical_path),
    "host": lambda f, _e: _text(f.hostname),
    "share": lambda f, _e: _text(f.share_name),
    "rule": lambda f, _e: _text(finding_rule(f)),
    "size": _file_attr("file_size"),
    "modified": _file_attr("modified_date"),
    "found": lambda f, _e: f.found_at,
    "type": lambda f, _e: _TYPE_RANK[f.kind],
}

SORT_KEYS: tuple[str, ...] = tuple(_EXTRACTORS)

_TIE_BREAKERS = ("severity", "path")


class SortError(ValueError):
    """An invalid sort specification."""


@dataclass(frozen=True)
class SortKey:
    name: str
    descending: bool = False

    def __str__(self) -> str:
        return ("-" if self.descending else "") + self.name


def parse_sort_keys(spec: str | Iterable[str]) -> tuple[SortKey, ...]:
    """Parse ``"severity,-score"`` (or its items) into keys.

    A blank item or an unknown key raises :class:`SortError`.
    """
    items = spec.split(",") if isinstance(spec, str) else spec
    keys: list[SortKey] = []
    for item in items:
        token = item.strip()
        if not token:
            raise SortError(f"empty sort key in {spec!r}")
        descending = token.startswith("-")
        name = token.removeprefix("-").strip().lower()
        if name not in _EXTRACTORS:
            raise SortError(
                f"unknown sort key {token!r}; use {', '.join(SORT_KEYS)} "
                "(prefix '-' for descending)"
            )
        keys.append(SortKey(name, descending))
    return tuple(keys)


def _coerce(keys: str | Iterable[str | SortKey]) -> tuple[SortKey, ...]:
    if isinstance(keys, str):
        return parse_sort_keys(keys)
    out: list[SortKey] = []
    for key in keys:
        out.extend((key,) if isinstance(key, SortKey) else parse_sort_keys([key]))
    return tuple(out)


def sort_findings(
    findings: Iterable[_F],
    keys: str | Iterable[str | SortKey],
    enrichment: Mapping[str, Enrichment] | None = None,
) -> list[_F]:
    """*findings* sorted by *keys*, a specification string or its items.

    *enrichment* (``finding_id -> Enrichment``) is required for ``score``.
    """
    parsed = _coerce(keys)
    if enrichment is None and any(k.name == "score" for k in parsed):
        raise SortError("sorting by score needs enrichment")
    named = {k.name for k in parsed}
    passes = [*parsed, *(SortKey(n) for n in _TIE_BREAKERS if n not in named)]
    # Stable passes from the least significant key up; the initial sort makes the
    # finding id the final tie-breaker. The flag sorts missing values (None) last
    # in both directions.
    out = sorted(findings, key=lambda f: f.finding_id)
    for key in reversed(passes):
        extract = _EXTRACTORS[key.name]

        def sort_key(
            f: Finding, x: _Extractor = extract, desc: bool = key.descending
        ) -> tuple[bool, Any]:
            v = x(f, enrichment)
            return ((v is None) != desc, 0 if v is None else v)

        out.sort(key=sort_key, reverse=key.descending)
    return out


def apply_sort(
    result_set: ResultSet,
    keys: str | Iterable[str | SortKey],
    enrichment: Mapping[str, Enrichment] | None = None,
) -> ResultSet:
    """A copy of *result_set* with files, shares and dirs each sorted by *keys*."""
    parsed = _coerce(keys)
    return dataclasses.replace(
        result_set,
        files=sort_findings(result_set.files, parsed, enrichment),
        shares=sort_findings(result_set.shares, parsed, enrichment),
        dirs=sort_findings(result_set.dirs, parsed, enrichment),
    )
