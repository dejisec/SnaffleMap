"""Compiled queries."""

from __future__ import annotations

import dataclasses
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from snafflemap.models import FileResult, Finding, ResultSet
from snafflemap.query.fields import FIELD_BY_NAME, QueryContext, Requirement, free_text
from snafflemap.query.syntax import QueryError, Term, render_term, scan
from snafflemap.query.values import Matcher, alternative_matcher

_EMPTY_CONTEXT = QueryContext()
_Predicate = Callable[[Finding, QueryContext], bool]


def _values(raw: Any) -> Iterable[Any]:
    """The non-empty values of a field (absent and ``""`` never match)."""
    if isinstance(raw, tuple):
        return [v for v in raw if v is not None and v != ""]
    if raw is None or raw == "":
        return ()
    return (raw,)


def _compile_term(term: Term) -> _Predicate:
    field_ = FIELD_BY_NAME[term.field] if term.field else None
    matchers: list[Matcher] = []
    for alt in term.alternatives:
        try:
            matchers.append(alternative_matcher(field_, alt))
        except ValueError as exc:
            label = f"'{term.field}'" if term.field else "text"
            raise QueryError(
                f"invalid value {alt.text!r} for {label}: {exc}", alt.position
            ) from None
    getter = field_.getter if field_ is not None else free_text

    def any_match(f: Finding, ctx: QueryContext) -> bool:
        return any(m(v) for v in _values(getter(f, ctx)) for m in matchers)

    negated = term.negated
    if field_ is not None and field_.file_only:
        if negated:
            return lambda f, ctx: isinstance(f, FileResult) and not any_match(f, ctx)
        return lambda f, ctx: isinstance(f, FileResult) and any_match(f, ctx)
    if field_ is not None and field_.with_value and negated:
        get = field_.getter
        return lambda f, ctx: get(f, ctx) is not None and not any_match(f, ctx)
    if negated:
        return lambda f, ctx: not any_match(f, ctx)
    return any_match


@dataclass(frozen=True, eq=False)
class Query:
    terms: tuple[Term, ...]
    _predicates: tuple[_Predicate, ...] = dataclasses.field(repr=False)

    @property
    def requires(self) -> frozenset[Requirement]:
        out: set[Requirement] = set()
        for term in self.terms:
            if term.field is not None:
                req = FIELD_BY_NAME[term.field].requires
                if req is not None:
                    out.add(req)
        return frozenset(out)

    def matches(self, finding: Finding, ctx: QueryContext = _EMPTY_CONTEXT) -> bool:
        return all(p(finding, ctx) for p in self._predicates)

    def filter(
        self, result_set: ResultSet, ctx: QueryContext = _EMPTY_CONTEXT
    ) -> ResultSet:
        if not self._predicates:
            return dataclasses.replace(result_set)

        def keep(items: list[Any]) -> list[Any]:
            return [x for x in items if self.matches(x, ctx)]

        return dataclasses.replace(
            result_set,
            files=keep(result_set.files),
            shares=keep(result_set.shares),
            dirs=keep(result_set.dirs),
        )

    def to_string(self) -> str:
        return " ".join(render_term(t) for t in self.terms)

    def __str__(self) -> str:
        return self.to_string()

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Query) and self.to_string() == other.to_string()

    def __hash__(self) -> int:
        return hash(self.to_string())


def parse(query: str) -> Query:
    """Raises :class:`QueryError` on bad input."""
    terms = tuple(scan(query))
    return Query(terms, tuple(_compile_term(t) for t in terms))
