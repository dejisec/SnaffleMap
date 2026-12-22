"""Where the rule matched in a file's context, and which file section a hit is in."""

from __future__ import annotations

import hashlib
import re

from snafflemap.dotnet_regex import compile_rule_pattern, search_rule
from snafflemap.models import FileResult
from snafflemap.redact import MASK

_MASK = re.compile(re.escape(MASK))


def match_range(
    finding: FileResult, *, redaction: str = "none"
) -> tuple[int, int] | None:
    """Where the rule matched in the finding's decoded context (``display_context``
    indices); ``None`` when it cannot be located.

    The parser's ``match_text`` is looked up first. When redaction masked part of it,
    the rule regex is run on the context as given
    (:func:`~snafflemap.dotnet_regex.search_rule`), so the span covers what is left of
    the match; a span that ends or starts inside a :data:`~snafflemap.redact.MASK` is
    widened to the whole mask. A ``full``-redacted context is a placeholder and has no
    match.
    """
    context = finding.display_context
    if redaction == "full" or not context:
        return None
    span: tuple[int, int] | None = None
    if finding.match_text:
        at = context.find(finding.match_text)
        if at >= 0:
            span = (at, at + len(finding.match_text))
    if span is None and finding.rule_pattern:
        regex = compile_rule_pattern(finding.rule_pattern)
        found = (
            search_rule(regex, context, raw=finding.context_escaped is not True)
            if regex is not None
            else None
        )
        if found is not None and found[1] > found[0]:
            span = found
    if span is None:
        return None
    if redaction != "none":
        for mask in _MASK.finditer(context):
            if mask.start() < span[1] and mask.end() > span[0]:
                span = (min(mask.start(), span[0]), max(mask.end(), span[1]))
    return span


def file_section_id(f: FileResult) -> str:
    """16 hex digits naming a file's evidence section (and its ``--evidence-split``
    file) and the report's file group: stable for the file whichever rules hit it.
    """
    digest = hashlib.sha1(
        f"evidence-file\0{f.file_key}".encode("utf-8", "surrogatepass")
    )
    return digest.hexdigest()[:16]
