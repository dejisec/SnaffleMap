"""Turning parsed result fields into findings."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime

from snafflemap.input.common import Diagnostics
from snafflemap.input.context import decode_context, match_text
from snafflemap.input.grammar import DirFields, Fields, FileFields, ShareFields
from snafflemap.models import (
    DirResult,
    FileResult,
    Finding,
    Severity,
    ShareResult,
    Source,
    share_readable,
)
from snafflemap.snaffler_rules import rule_info


def build_finding(
    fields: Fields,
    severity: Severity,
    *,
    scanner: str | None,
    found_at: datetime | None,
    source: Source,
    grep_context: int,
    location: str | None = None,
    action: str | None = None,
) -> Finding:
    """The finding for parsed *fields*.

    For files, *location* and *action* are the rule's MatchLocation and MatchAction
    (looked up by rule name when not given) and decide how the context is decoded.
    """
    common = {
        "severity": severity,
        "scanner": scanner,
        "found_at": found_at,
        "sources": (source,),
    }
    if isinstance(fields, ShareFields):
        return ShareResult(
            **common,
            share_path=fields.share_path,
            can_read=share_readable(severity, fields.can_read),
            can_write=fields.can_write,
            can_modify=fields.can_modify,
            comment=fields.comment,
        )
    if isinstance(fields, DirFields):
        return DirResult(**common, dir_path=fields.dir_path)
    if location is None and action is None:
        info = rule_info(fields.rule_name)
        if info is not None:
            location, action = info.match_location, info.match_action
    context, escaped = decode_context(
        fields.match_context,
        location=location,
        action=action,
        path=fields.file_path,
        alt_path=fields.alt_path,
        file_size=fields.file_size,
        size_exact=fields.size_exact,
        grep_context=grep_context,
    )
    result = FileResult(
        **common,
        rule_name=fields.rule_name,
        rule_pattern=fields.rule_pattern,
        file_path=fields.file_path,
        file_size=fields.file_size,
        modified_date=fields.modified,
        can_read=fields.can_read,
        can_write=fields.can_write,
        can_modify=fields.can_modify,
        size_exact=fields.size_exact,
        path_uncertain=fields.path_uncertain,
        alt_path=fields.alt_path,
        match_context=fields.match_context,
        context=context,
        context_escaped=escaped,
    )
    found = match_text(
        fields.rule_pattern,
        context,
        location=location,
        name=result.name,
        logical_path=result.logical_path,
        extension=result.effective_extension,
        raw=not escaped,
    )
    return result if found is None else replace(result, match_text=found)


def warn_uncertain(diagnostics: Diagnostics, line: int, fields: Fields) -> None:
    if isinstance(fields, FileFields) and fields.path_uncertain:
        diagnostics.line(
            line,
            f"path end is ambiguous; read as {fields.file_path!r} "
            "(flagged path_uncertain)",
            fatal=False,
        )
