"""Query text to terms and back."""

from __future__ import annotations

import dataclasses
import re
from dataclasses import dataclass

from snafflemap.query.fields import ALIASES, FIELD_BY_NAME, FIELD_NAMES


class QueryError(ValueError):
    """A query that cannot be parsed: *message* at 0-based *position*."""

    def __init__(self, message: str, position: int) -> None:
        super().__init__(f"{message} (at position {position})")
        self.message = message
        self.position = position


@dataclass(frozen=True)
class Alternative:
    """One ``|``-separated alternative: optional *op* and literal *text*; *position*
    is where it starts in the query string.
    """

    op: str | None
    text: str
    position: int = dataclasses.field(default=0, compare=False)


@dataclass(frozen=True)
class Term:
    """*field* is the canonical field name, ``None`` for free text; *position* is
    where the term starts in the query string.
    """

    field: str | None
    negated: bool
    alternatives: tuple[Alternative, ...]
    position: int


_WHITESPACE = frozenset(" \t\r\n")
_FIELD_PREFIX = re.compile(r"([A-Za-z][A-Za-z_]+):")
_OPS = (">=", "<=", ">", "<", "=")
_QUOTE_START = ("-", "=", "<", ">", '"')


def quote(text: str) -> str:
    """Render *text* as one alternative that parses back to exactly *text*.

    Raises :class:`ValueError` for text that needs quoting but contains ``"`` (the
    grammar has no escapes).
    """
    needs = (
        text == ""
        or text.startswith(_QUOTE_START)
        or any(c in _WHITESPACE or c in "|:" for c in text)
    )
    if not needs:
        return text
    if '"' in text:
        raise ValueError(f"cannot express {text!r} in a query: it needs quoting")
    return f'"{text}"'


def render_alternative(alt: Alternative) -> str:
    if '"' in alt.text:  # it was a bare token
        return (alt.op or "") + alt.text
    return (alt.op or "") + quote(alt.text)


def render_term(term: Term) -> str:
    field_ = FIELD_BY_NAME[term.field] if term.field else None
    lower = field_ is not None and field_.kind in (
        "enum",
        "severity",
        "tier",
        "bool",
    )
    alts = "|".join(
        render_alternative(Alternative(a.op, a.text.lower()) if lower else a)
        for a in term.alternatives
    )
    prefix = f"{term.field}:" if term.field else ""
    return ("-" if term.negated else "") + prefix + alts


def _levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _suggest(name: str) -> str | None:
    best: tuple[int, str] | None = None
    for candidate in (*FIELD_NAMES, *ALIASES):
        d = _levenshtein(name, candidate)
        if d <= 2 and (best is None or d < best[0]):
            best = (d, candidate)
    return best[1] if best else None


def _resolve_field(name: str, position: int) -> str:
    key = name.lower()
    key = ALIASES.get(key, key)
    if key in FIELD_BY_NAME:
        return key
    hint = _suggest(name.lower())
    tail = f"; did you mean '{hint}'?" if hint else ""
    raise QueryError(
        f"unknown field '{name}'{tail} (quote the term to search for text "
        "containing ':')",
        position,
    )


def scan(query: str) -> list[Term]:
    terms: list[Term] = []
    n = len(query)
    i = 0
    while True:
        while i < n and query[i] in _WHITESPACE:
            i += 1
        if i >= n:
            return terms
        start = i
        negated = query[i] == "-"
        if negated:
            i += 1
            if i >= n or query[i] in _WHITESPACE:
                raise QueryError("'-' must be followed by a term", start)
        field: str | None = None
        m = _FIELD_PREFIX.match(query, i)
        if m:
            field = _resolve_field(m.group(1), i)
            i = m.end()
        alternatives: list[Alternative] = []
        while True:
            alt_start = i
            op = None
            if field is not None:
                op = next((o for o in _OPS if query.startswith(o, i)), None)
                if op:
                    i += len(op)
            if i < n and query[i] == '"':
                close = query.find('"', i + 1)
                if close < 0:
                    raise QueryError("unterminated quote", i)
                text = query[i + 1 : close]
                i = close + 1
                if i < n and query[i] not in _WHITESPACE and query[i] != "|":
                    raise QueryError("expected whitespace or '|' after a quote", i)
            else:
                j = i
                while j < n and query[j] not in _WHITESPACE and query[j] != "|":
                    j += 1
                text = query[i:j]
                i = j
            if text == "":
                what = "value" if field and not alternatives else "alternative"
                where = f" for '{field}'" if field else ""
                raise QueryError(f"empty {what}{where}", alt_start)
            alternatives.append(Alternative(op, text, alt_start))
            if i < n and query[i] == "|":
                i += 1
                continue
            break
        terms.append(Term(field, negated, tuple(alternatives), start))
