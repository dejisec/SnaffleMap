"""What the analysis engine may read from a finding, and as what.

Analysis reads decoded text only: :attr:`FileResult.display_context` and
:attr:`FileResult.match_text`, plus the finding's name, path, extension and rule. It
never reads :attr:`FileResult.rule_pattern` as text: that is the rule's regex
(SnaffCore/Classifiers/TextClassifier.cs:28-31), or ``""`` for a CheckForKeys result
(FileClassifier.cs:166-174).

What a context *is* depends on the rule that produced it:

* FileContentAsString rules: a window of the file's content (TextClassifier.cs:75-110).
  This is the only context that is file content.
* FileName/FilePath/FileExtension rules: the name, path or extension Snaffler matched
  (FileClassifier.cs:66-128), so it says nothing about the content.
* CheckForKeys (RelayCertByExtension): Snaffler's x509 check results joined with ``,``
  (FileClassifier.cs:159-181).

An empty context is unknown (``-j 0``, or a rule without a TextResult), never evidence
that something is absent.
"""

from __future__ import annotations

from snafflemap.models import FileResult
from snafflemap.snaffler_rules import (
    CHECK_FOR_KEYS,
    MATCH_LOCATION_FILE_CONTENT_AS_STRING,
    rule_info,
)


def content_text(finding: FileResult) -> str | None:
    """The decoded file content Snaffler matched, or ``None`` when unknown.

    For a default rule the rule table decides. A custom rule is taken to have matched
    content unless it carries no rule pattern (no TextResult, or CheckForKeys) or its
    context merely repeats the file's name, extension or path, which is what a
    name/path/extension rule reports.
    """
    context = finding.display_context
    if not context:
        return None
    info = rule_info(finding.rule_name)
    if info is not None:
        if info.match_location == MATCH_LOCATION_FILE_CONTENT_AS_STRING:
            return context
        return None
    if not finding.rule_pattern:
        return None
    folded = context.casefold()
    names = {
        finding.name.casefold(),
        finding.extension,
        finding.effective_extension,
        finding.logical_path.casefold(),
        finding.file_path.casefold(),
    }
    return None if folded in names else context


def x509_reasons(finding: FileResult) -> str | None:
    """Snaffler's comma-joined x509 check results, or ``None`` when the finding is
    not a CheckForKeys result. ``""`` is a real (empty) result.
    """
    info = rule_info(finding.rule_name)
    if info is not None:
        if info.match_action != CHECK_FOR_KEYS:
            return None
    elif finding.rule_pattern:
        return None
    return finding.display_context


def extraction_texts(finding: FileResult) -> tuple[str, ...]:
    """The decoded texts credential extractors run over: the content, plus the
    matched text when the content lacks it.
    """
    content = content_text(finding)
    if content is None:
        return ()
    match_text = finding.match_text
    if match_text and match_text not in content:
        return (content, match_text)
    return (content,)
