"""FilterChain: build a :mod:`snafflemap.query` query from CLI-style options.

Every method appends one query term, so the CLI's shorthand flags and ``--query`` share
one set of semantics, and the applied filter can be shown as a query string.
"""

from __future__ import annotations

from datetime import UTC, datetime

from snafflemap.glob import has_wildcards
from snafflemap.models import ResultSet, Severity
from snafflemap.query import Query, QueryContext, parse, parse_date, parse_size, quote


def _date_value(value: datetime | str) -> str:
    """A query date value for *value*.

    A string is passed through as written. A datetime is its millisecond (the finest
    precision of the query language); a naive one is taken to be UTC.
    """
    if isinstance(value, str):
        return value
    if value.utcoffset() is None:
        value = value.replace(tzinfo=UTC)
    return (
        value.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    )


class FilterChain:
    """Fluent builder of a :class:`~snafflemap.query.Query`; terms are ANDed.

    Methods raise :class:`ValueError` for a value the query language cannot express
    (:class:`~snafflemap.query.QueryError` for an invalid one when the query is built).
    """

    def __init__(self) -> None:
        self._terms: list[str] = []

    def term(
        self,
        field: str | None,
        *values: str,
        negate: bool = False,
        op: str = "",
    ) -> FilterChain:
        """Add ``[-]field:<op>v1|<op>v2...`` (free text when *field* is None).

        Values are quoted as needed, so whitespace, ``|`` and ``:`` lose their query
        meaning (``*`` and ``?`` stay wildcards).
        """
        if not values:
            raise ValueError("at least one value is needed")
        alts = "|".join(op + quote(v) for v in values)
        prefix = f"{field}:" if field else ""
        self._terms.append(("-" if negate else "") + prefix + alts)
        return self

    def severity(self, *levels: Severity) -> FilterChain:
        return self.term("sev", *(lv.value for lv in levels))

    def exclude_severity(self, *levels: Severity) -> FilterChain:
        return self.term("sev", *(lv.value for lv in levels), negate=True)

    def min_severity(self, level: Severity) -> FilterChain:
        """Keep results at least as severe as *level* (Snaffler's ``-b`` interest
        level).
        """
        return self.term("sev", level.value, op=">=")

    def hostname(self, *patterns: str) -> FilterChain:
        """Keep results whose UNC host matches any of *patterns*.

        ``dc01`` matches ``DC01.corp.local`` (substring); ``dc01*`` is an anchored glob.
        """
        return self.term("host", *patterns)

    def share(self, *names: str) -> FilterChain:
        return self.term("share", *names)

    def rule(self, *names: str) -> FilterChain:
        return self.term("rule", *names)

    def extension(self, *exts: str) -> FilterChain:
        """Keep files whose effective extension (``vault.kdbx.bak`` is ``.kdbx``) is
        one of *exts*; the leading dot is optional.
        """
        return self.term("ext", *exts)

    def keyword(self, text: str) -> FilterChain:
        """Keep results where *text* appears in what the operator sees: the logical
        and reported paths, decoded context, rule name or share comment (never the
        rule regex or the escaped raw context).

        Always a "contains" test: *text* with ``*`` or ``?`` (``pass*word``) becomes the
        glob ``*text*``, as a query glob is anchored on the whole field.
        """
        if has_wildcards(text):
            text = f"*{text.strip('*')}*"
        return self.term(None, text)

    def size(
        self, min: int | str | None = None, max: int | str | None = None
    ) -> FilterChain:
        """Keep files whose size is within [*min*, *max*], each a byte count or a
        query size value (``500k``, ``1.5MB``; 1024-based units).
        """
        bounds: dict[str, float] = {}
        for name, bound in (("minimum", min), ("maximum", max)):
            if bound is None:
                continue
            value = parse_size(bound) if isinstance(bound, str) else bound
            if value < 0:
                raise ValueError(f"the {name} size cannot be negative")
            bounds[name] = value
        if len(bounds) == 2 and bounds["minimum"] > bounds["maximum"]:
            raise ValueError(f"the minimum size {min} exceeds the maximum {max}")
        if min is not None:
            self.term("size", str(min), op=">=")
        if max is not None:
            self.term("size", str(max), op="<=")
        return self

    def date(
        self,
        after: datetime | str | None = None,
        before: datetime | str | None = None,
    ) -> FilterChain:
        """Keep files modified within [*after*, *before*] (both inclusive).

        Strings are query date values (``2024-06-15`` covers that whole UTC day; offsets
        such as ``+05:00`` are honoured); naive datetimes are UTC.
        """
        lo = _date_value(after) if after is not None else None
        hi = _date_value(before) if before is not None else None
        if lo is not None and hi is not None and parse_date(lo)[0] >= parse_date(hi)[1]:
            raise ValueError(f"the date range {lo} .. {hi} is empty")
        if lo is not None:
            self.term("modified", lo, op=">=")
        if hi is not None:
            self.term("modified", hi, op="<=")
        return self

    def to_string(self) -> str:
        return self.to_query().to_string()

    def to_query(self) -> Query:
        return parse(" ".join(self._terms))

    def apply(self, data: ResultSet, ctx: QueryContext | None = None) -> ResultSet:
        """A new ResultSet with the results matching every term.

        File-only terms (rule, extension, size, date) drop shares and dirs.
        """
        return self.to_query().filter(data, ctx or QueryContext())
