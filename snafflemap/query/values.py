"""Reading the values of query terms, and matching a field's values against them."""

from __future__ import annotations

import calendar
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

from snafflemap.glob import compile_glob, has_wildcards
from snafflemap.query.fields import SEVERITY_LEVEL, TIER_LEVEL, QueryField
from snafflemap.query.syntax import Alternative

_BOOL_VALUES: dict[str, bool] = {
    "true": True,
    "yes": True,
    "1": True,
    "false": False,
    "no": False,
    "0": False,
}

_ORDERED_KINDS = frozenset({"severity", "tier", "number", "size", "date"})
_SIZE_UNITS: dict[str, int] = {
    "": 1,
    "b": 1,
    **{u: 1024 for u in ("k", "kb", "kib")},
    **{u: 1024**2 for u in ("m", "mb", "mib")},
    **{u: 1024**3 for u in ("g", "gb", "gib")},
    **{u: 1024**4 for u in ("t", "tb", "tib")},
}

Matcher = Callable[[Any], bool]


def _text_matcher(op: str | None, text: str) -> Matcher:
    value = text.lower()
    if op == "=":
        return lambda s: s.lower() == value
    if has_wildcards(value):
        glob = compile_glob(value)
        return lambda s: glob(s.lower())
    return lambda s: value in s.lower()


def _ext_matcher(op: str | None, text: str) -> Matcher:
    value = text.lower()
    value = "." + (value[1:] if value.startswith(".") else value)
    if value == ".":
        raise ValueError("an extension is needed")
    if op != "=" and has_wildcards(value):
        return compile_glob(value)
    return lambda s: s == value


def _compare(op: str | None, x: Any, lo: Any, hi: Any) -> bool:
    """Compare *x* with the half-open interval [lo, hi)."""
    match op:
        case ">":
            return x >= hi
        case ">=":
            return x >= lo
        case "<":
            return x < lo
        case "<=":
            return x < hi
        case _:
            return lo <= x < hi


def _no_wildcards(text: str) -> None:
    if "*" in text or "?" in text:
        raise ValueError("wildcards are not allowed here")


def _level_matcher(op: str | None, text: str, levels: dict[str, int]) -> Matcher:
    key = text.lower()
    if key not in levels:
        raise ValueError(f"expected one of {', '.join(levels)}")
    level = levels[key]
    return lambda x: _compare(op, x, level, level + 1)


def _enum_matcher(text: str, values: tuple[str, ...]) -> Matcher:
    key = text.lower()
    if key not in values:
        raise ValueError(f"expected one of {', '.join(values)}")
    return lambda x: x == key


def _bool_matcher(text: str) -> Matcher:
    key = text.lower()
    if key not in _BOOL_VALUES:
        raise ValueError("expected true, false, yes, no, 1 or 0")
    want = _BOOL_VALUES[key]
    return lambda x: x is want


_NUMBER = re.compile(r"[0-9]+")
_SIZE = re.compile(r"([0-9]+(?:\.[0-9]+)?)([a-z]*)")


def _number_matcher(op: str | None, text: str) -> Matcher:
    if not _NUMBER.fullmatch(text):
        raise ValueError("expected a whole number")
    n = int(text)
    if n > 100:
        raise ValueError("scores range from 0 to 100")
    return lambda x: _compare(op, x, n, n + 1)


def parse_size(text: str) -> float:
    """Bytes denoted by a size value (``500``, ``4kb``, ``1.5MiB``; units
    1024-based). Raises :class:`ValueError`.
    """
    m = _SIZE.fullmatch(text.lower())
    if not m or m.group(2) not in _SIZE_UNITS:
        raise ValueError(
            "expected a size such as 500, 4kb or 1.5mb (units b, kb, mb, gb, tb)"
        )
    return float(m.group(1)) * _SIZE_UNITS[m.group(2)]


def _size_matcher(op: str | None, text: str) -> Matcher:
    n = parse_size(text)
    match op:
        case ">":
            return lambda x: x > n
        case ">=":
            return lambda x: x >= n
        case "<":
            return lambda x: x < n
        case "<=":
            return lambda x: x <= n
        case _:
            return lambda x: x == n


_DATE = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})"
    r"(?:[Tt ]([0-9]{2}):([0-9]{2})(?::([0-9]{2})(?:\.([0-9]{1,3}))?)?"
    r"([Zz]|[+-][0-9]{2}:?[0-9]{2})?)?"
)


def parse_date(text: str) -> tuple[datetime, datetime]:
    """The UTC interval ``[start, end)`` a date value denotes. Raises
    :class:`ValueError` for anything else.
    """
    m = _DATE.fullmatch(text)
    if not m:
        raise ValueError("expected a date such as 2024-01-31 or 2024-01-31T08:00Z")
    year, month, day, hour, minute, second, frac, offset = m.groups()
    tz = UTC
    if offset and offset.upper() != "Z":
        digits = offset[1:].replace(":", "")
        if int(digits[:2]) > 23 or int(digits[2:]) > 59:
            raise ValueError(f"offset {offset} out of range")
        delta = timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
        tz = timezone(-delta if offset[0] == "-" else delta)
    if hour is None:
        step = timedelta(days=1)
    elif second is None:
        step = timedelta(minutes=1)
    elif frac is None:
        step = timedelta(seconds=1)
    else:
        step = timedelta(microseconds=10 ** (6 - len(frac)))
    # Fixed messages, shared with the report's port: datetime's own error text
    # differs between Python versions.
    y, mo, d = int(year), int(month), int(day)
    if not 1 <= y <= 9999:
        raise ValueError(f"not a valid date: year {y} is out of range")
    if not 1 <= mo <= 12:
        raise ValueError("not a valid date: month must be in 1..12")
    if not 1 <= d <= calendar.monthrange(y, mo)[1]:
        raise ValueError("not a valid date: day is out of range for month")
    if int(hour or 0) > 23:
        raise ValueError("not a valid date: hour must be in 0..23")
    if int(minute or 0) > 59:
        raise ValueError("not a valid date: minute must be in 0..59")
    if int(second or 0) > 59:
        raise ValueError("not a valid date: second must be in 0..59")
    try:
        start = datetime(
            int(year),
            int(month),
            int(day),
            int(hour or 0),
            int(minute or 0),
            int(second or 0),
            int((frac or "0").ljust(6, "0")),
            tzinfo=tz,
        ).astimezone(UTC)
        end = start + step
    except ValueError as exc:
        raise ValueError(f"not a valid date: {exc}") from None
    except OverflowError:
        raise ValueError("date out of range (years 0001-9999 in UTC)") from None
    return start, end


def _date_matcher(op: str | None, text: str) -> Matcher:
    lo, hi = parse_date(text)
    return lambda x: _compare(op, x, lo, hi)


def alternative_matcher(field_: QueryField | None, alt: Alternative) -> Matcher:
    kind = field_.kind if field_ is not None else "text"
    if alt.op not in (None, "=") and kind not in _ORDERED_KINDS:
        raise ValueError(f"'{alt.op}' only applies to ordered fields")
    match kind:
        case "text":
            return _text_matcher(alt.op, alt.text)
        case "ext":
            return _ext_matcher(alt.op, alt.text)
    _no_wildcards(alt.text)
    match kind:
        case "severity":
            return _level_matcher(alt.op, alt.text, SEVERITY_LEVEL)
        case "tier":
            return _level_matcher(alt.op, alt.text, TIER_LEVEL)
        case "enum":
            assert field_ is not None
            return _enum_matcher(alt.text, field_.values)
        case "bool":
            return _bool_matcher(alt.text)
        case "number":
            return _number_matcher(alt.op, alt.text)
        case "size":
            return _size_matcher(alt.op, alt.text)
        case _:
            return _date_matcher(alt.op, alt.text)
