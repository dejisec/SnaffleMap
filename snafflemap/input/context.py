"""Decoding Snaffler's match context and deriving the matched text.

Snaffler's ``TextResult.MatchContext`` is one of (TextClassifier.cs:75-110,
FileClassifier.cs:93-175):

* ``""`` with ``-j 0`` (``MatchContextBytes == 0``) or a rule without a TextResult
  (FileLength, FileMD5, byte rules);
* the RAW input when it is shorter than 6 or ``2 * MatchContextBytes`` characters: the
  file name, extension or full path for name rules (almost always short) and the whole
  file for content files under 400 characters with the default ``-j 200``;
* ``Regex.Escape`` of a ``2 * MatchContextBytes`` window around the match otherwise,
  which includes FileName/FilePath inputs that long;
* the comma-joined certificate reasons for CheckForKeys rules, never escaped.

The text and TSV writers then replace every raw CR/LF with the two characters ``\\n``
(SnaffleRunner.cs:454). That cannot be undone, so raw contexts are kept verbatim; only
escaped ones are decoded.
"""

from __future__ import annotations

from snafflemap.dotnet_regex import (
    compile_rule_pattern,
    is_escaped_form,
    regex_unescape,
    search_rule,
)
from snafflemap.snaffler_rules import (
    CHECK_FOR_KEYS,
    MATCH_LOCATION_FILE_CONTENT_AS_STRING,
    MATCH_LOCATION_FILE_EXTENSION,
    MATCH_LOCATION_FILE_NAME,
    MATCH_LOCATION_FILE_PATH,
)

NAME_LOCATIONS = frozenset(
    {MATCH_LOCATION_FILE_NAME, MATCH_LOCATION_FILE_PATH, MATCH_LOCATION_FILE_EXTENSION}
)
#: Below this many bytes ``BytesToString`` prints the exact count
#: (SnaffleRunner.cs:518-527: ``place`` is 0, ``Math.Round(n, 1) == n``).
_EXACT_TEXT_SIZE = 1024


def _max_size(file_size: int, size_exact: bool) -> int:
    """The largest byte count *file_size* can stand for.

    ``BytesToString`` (SnaffleRunner.cs:518-527) prints one decimal, so an approximate
    size is within 0.05 of its unit of the truth.
    """
    if size_exact or file_size < _EXACT_TEXT_SIZE:
        return file_size
    unit = 1024 ** ((file_size.bit_length() - 1) // 10)
    return file_size + -(-unit // 20)


def _name_of(path: str) -> str:
    return path.replace("/", "\\").rstrip("\\").rpartition("\\")[2]


def is_name_context(context: str, path: str, alt_path: str | None) -> bool:
    """Whether *context* is the raw string a name rule matched against.

    FileClassifier.cs:47-101 matches FileName rules against the name, FilePath rules
    against the full name and FileExtension rules against the extension, all of the SCCM
    original when there is one, and an extension of ``.bak`` is replaced by the inner
    one (``vault.kdbx.bak`` -> ``.kdbx``).
    """
    logical = alt_path or path
    ctx = context.casefold()
    full = logical.casefold()
    name = _name_of(full)
    if ctx in (name, full):
        return True
    return ctx.startswith(".") and (name.endswith(ctx) or name.endswith(ctx + ".bak"))


def decode_context(
    match_context: str,
    *,
    location: str | None,
    action: str | None,
    path: str,
    alt_path: str | None,
    file_size: int,
    size_exact: bool,
    grep_context: int,
) -> tuple[str, bool]:
    """Return ``(context, escaped)`` for one finding.

    *location*/*action* are the rule's MatchLocation and MatchAction (from the
    JSON ``MatchedRule`` or :func:`snafflemap.snaffler_rules.rule_info`;
    ``None`` for unknown custom rules) and *grep_context* is the run's ``-j``.
    Raw contexts are returned verbatim, escaped ones decoded.
    """
    raw = (match_context, False)
    if not match_context or action == CHECK_FOR_KEYS:
        return raw
    name_rule = location in NAME_LOCATIONS
    if (name_rule or location is None) and is_name_context(
        match_context, path, alt_path
    ):
        return raw
    escaped = is_escaped_form(match_context)
    if name_rule:
        # Only a name or path of at least 2*-j characters is escaped
        # (TextClassifier.cs:85-102), and its window lies within the path.
        decoded = regex_unescape(match_context)
        inside = decoded.casefold() in (alt_path or path).casefold()
        return (decoded, True) if escaped and inside else raw
    # Content shorter than 6 or 2*-j characters is returned raw
    # (TextClassifier.cs:85-88); a file has at least as many bytes as characters.
    content = location in (MATCH_LOCATION_FILE_CONTENT_AS_STRING, None)
    if content and _max_size(file_size, size_exact) < max(6, 2 * grep_context):
        return raw
    return (regex_unescape(match_context), True) if escaped else raw


def match_text(
    pattern: str,
    context: str,
    *,
    location: str | None,
    name: str,
    logical_path: str,
    extension: str,
    raw: bool = False,
) -> str | None:
    """The text *pattern* matched, searched for in the decoded *context*
    (:func:`search_rule`; *raw*: the context is a raw one, not decoded).

    When a name rule's context is empty (``-j 0``) the corresponding part of the path is
    searched instead. ``None`` when there is no pattern (certificate, length and hash
    rules), it does not compile in Python, or it matches nothing.
    """
    if not pattern:
        return None
    regex = compile_rule_pattern(pattern)
    if regex is None:
        return None
    target = context or {
        MATCH_LOCATION_FILE_NAME: name,
        MATCH_LOCATION_FILE_PATH: logical_path,
        MATCH_LOCATION_FILE_EXTENSION: extension,
    }.get(location or "", "")
    span = search_rule(regex, target, raw=raw and bool(context)) if target else None
    return (target[span[0] : span[1]] or None) if span is not None else None
