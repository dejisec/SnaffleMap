"""Which of the facts Snaffler observed differ between two records of one finding."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime

from snafflemap.delta.model import DeltaStatus
from snafflemap.models import FileResult, Finding, ShareResult


def _size_place(size: int) -> int:
    """BytesToString's unit index for *size* (SnaffleRunner.cs:518-527)."""
    place = 0
    while size >= 1024 ** (place + 1):
        place += 1
    return place


def _sizes_differ(a: FileResult, b: FileResult) -> bool:
    """Whether two file sizes differ beyond what their precision allows.

    A plain log's size is rounded to one decimal, within 0.05 of its unit of the true
    size, so an inexact side only differs once the gap exceeds that.
    """
    if a.size_exact and b.size_exact:
        return a.file_size != b.file_size
    slack = 1024 ** _size_place(max(a.file_size, b.file_size)) // 20 + 1
    return abs(a.file_size - b.file_size) > slack


_RAW_NEWLINE = re.compile(r"\r\n?|\n")


def _context_digest(f: FileResult) -> str:
    """SHA-256 of the context as Snaffler's text writers print it.

    They rewrite raw newlines as a literal ``\\n`` (SnaffleRunner.cs:454), while ``-t
    json`` keeps them, so contexts compare equal across formats only in that form.
    """
    printed = _RAW_NEWLINE.sub(r"\\n", f.match_context)
    return hashlib.sha256(printed.encode("utf-8", "surrogatepass")).hexdigest()


def _second(value: datetime) -> datetime:
    return value.replace(microsecond=0)


def changed_facts(old: Finding, new: Finding) -> tuple[str, ...]:
    changed: list[str] = []
    if old.severity is not new.severity:
        changed.append("severity")
    match old, new:
        case FileResult(), FileResult():
            if old.can_read != new.can_read:
                changed.append("can_read")
            if _sizes_differ(old, new):
                changed.append("file_size")
            if _second(old.modified_date) != _second(new.modified_date):
                changed.append("modified_date")
            if _context_digest(old) != _context_digest(new):
                changed.append("match_context")
            if old.rule_pattern != new.rule_pattern:
                changed.append("rule_pattern")
        case ShareResult(), ShareResult():
            if old.can_read != new.can_read:
                changed.append("can_read")
            if old.can_write != new.can_write:
                changed.append("can_write")
            if (
                old.comment is not None
                and new.comment is not None
                and old.comment != new.comment
            ):
                changed.append("comment")
    return tuple(changed)


def classify_change(
    old: Finding, new: Finding, changed: tuple[str, ...]
) -> DeltaStatus:
    if not changed:
        return DeltaStatus.PERSISTED
    rose = new.severity.sort_key < old.severity.sort_key
    read_gained = (
        isinstance(old, (FileResult, ShareResult))
        and isinstance(new, (FileResult, ShareResult))
        and new.can_read
        and not old.can_read
    )
    return DeltaStatus.ESCALATED if rose or read_gained else DeltaStatus.CHANGED
