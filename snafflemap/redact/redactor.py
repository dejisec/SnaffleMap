"""Redacted copies of findings, their enrichment and the query."""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Literal, TypeVar, cast, get_args

from snafflemap.analysis.models import Credential, DetectorHit, Enrichment
from snafflemap.delta import GoneFinding
from snafflemap.dotnet_regex import compile_rule_pattern, regex_escape, regex_unescape
from snafflemap.models import FileResult, Finding, ResultSet, ShareResult
from snafflemap.query import Alternative, QueryError, Term
from snafflemap.query import parse as parse_query
from snafflemap.query.syntax import render_alternative
from snafflemap.redact.spans import ContentRule, mask_spans, merge_spans
from snafflemap.snaffler_rules import (
    CHECK_FOR_KEYS,
    MATCH_LOCATION_FILE_CONTENT_AS_STRING,
    rule_info,
)

RedactMode = Literal["none", "partial", "full"]
#: Weakest first.
REDACT_MODES: tuple[RedactMode, ...] = get_args(RedactMode)
MASK = "[REDACTED]"
#: Query fields whose values :meth:`Redactor.query` keeps: a compiled query can
#: only hold a severity, type, size, date, number, tier, boolean, triage status
#: or delta status there. Any other field (a new one included) is masked.
QUERY_KEPT_FIELDS: frozenset[str] = frozenset(
    {
        "sev",
        "type",
        "size",
        "modified",
        "found",
        "score",
        "tier",
        "crackable",
        "status",
        "star",
        "delta",
    }
)

#: An ``ext:`` value :meth:`Redactor.query` keeps.
_PLAIN_EXT = re.compile(r"\.?[A-Za-z0-9_-]{1,16}")

_F = TypeVar("_F", bound=Finding)


def context_placeholder(rule_name: str, length: int) -> str:
    return f"[REDACTED: {length} characters of context matched by rule {rule_name}]"


def comment_placeholder(length: int) -> str:
    return f"[REDACTED: {length} characters of share comment]"


def _content(finding: FileResult) -> ContentRule | None:
    """The finding's rule as a file-content rule, or ``None`` for a name, path,
    extension or certificate rule. An unknown (custom) rule counts as a content
    rule: the fail-safe reading.
    """
    info = rule_info(finding.rule_name)
    if info is not None and (
        info.match_location != MATCH_LOCATION_FILE_CONTENT_AS_STRING
        or info.match_action == CHECK_FOR_KEYS
    ):
        return None
    pattern = finding.rule_pattern
    return ContentRule(compile_rule_pattern(pattern) if pattern else None)


def _is_path_text(finding: FileResult) -> bool:
    """Whether the finding's context shows only part of its own path: the name, path
    or extension a name rule matched (FileClassifier.cs:47-101), raw or
    ``Regex.Escape``\\ d.
    """
    context = finding.display_context
    if not context:
        return True
    if finding.match_context not in (context, regex_escape(context)):
        return False
    folded = context.casefold()
    return any(
        folded in p.casefold() for p in (finding.file_path, finding.alt_path) if p
    )


class Redactor:
    """Redacted copies of findings and their enrichment for one *mode*.

    An unknown mode raises :class:`ValueError` rather than falling back to no redaction.
    """

    def __init__(self, mode: str) -> None:
        if mode not in REDACT_MODES:
            raise ValueError(
                f"unknown redaction mode {mode!r}; use {', '.join(REDACT_MODES)}"
            )
        self.mode = cast(RedactMode, mode)

    @property
    def active(self) -> bool:
        return self.mode != "none"

    def mask_secret(self, secret: str) -> str:
        """*secret* masked. A blank secret stays blank (Snaffler's ``PasswordBlank``
        is a fact, not a secret).
        """
        if not self.active or not secret:
            return secret
        keep = min(2, len(secret) // 12) if self.mode == "partial" else 0
        if not keep:
            return MASK
        return secret[:keep] + MASK + secret[-keep:]

    def mask_text(
        self, text: str, secrets: Iterable[str] = (), *, escaped: bool | None = None
    ) -> str:
        """*text* with every occurrence of *secrets* and every value the generic
        masker recognises masked. *escaped*: whether *text* is ``Regex.Escape``
        output (``True``), literal (``False``) or not known (``None``, the
        fail-safe default: both are tried).
        """
        if not self.active or not text:
            return text
        return self._apply(
            text, mask_spans(text, _secret_list(secrets), escaped), escaped
        )

    def _apply(
        self, text: str, spans: Sequence[tuple[int, int]], escaped: bool | None
    ) -> str:
        """*text* with each span masked. Unless *text* is known to be literal, the
        ends ``partial`` keeps are sized by the span's unescaped length, so
        ``Regex.Escape`` (up to twice as long) never reveals more.
        """
        out: list[str] = []
        pos = 0
        for s, e in spans:
            value = text[s:e]
            masked = self.mask_secret(
                value if escaped is False else regex_unescape(value)
            )
            keep = (len(masked) - len(MASK)) // 2
            out += [text[pos:s], value[:keep] + MASK + value[-keep:] if keep else MASK]
            pos = e
        out.append(text[pos:])
        return "".join(out)

    def _contained(
        self,
        inner: str,
        outer: str,
        secrets: Sequence[str],
        escaped: bool | None,
        content: ContentRule | None,
    ) -> str:
        """*inner* masked with the spans of *outer* (the text it was cut from) that
        overlap it, so a secret cut short in *inner* (a rule's matched text often
        ends inside the value) is masked too, plus its own spans; read as a
        context of its own when it is not in *outer*.
        """
        at = outer.find(inner)
        if at < 0:
            return self._apply(
                inner, mask_spans(inner, secrets, escaped, content), escaped
            )
        end = at + len(inner)
        spans = mask_spans(inner, secrets, escaped)
        spans.extend(
            (max(s, at) - at, min(e, end) - at)
            for s, e in mask_spans(outer, secrets, escaped, content)
            if s < end and e > at
        )
        return self._apply(inner, merge_spans(spans), escaped)

    def finding(self, finding: _F, enrichment: Enrichment | None = None) -> _F:
        """A redacted copy of *finding*; *enrichment* supplies the extracted secrets
        to mask (the generic masker runs without it too).
        """
        if not self.active:
            return finding
        secrets = _secrets(enrichment)
        if isinstance(finding, ShareResult) and finding.comment:
            comment = (
                comment_placeholder(len(finding.comment))
                if self.mode == "full"
                else self.mask_text(finding.comment, secrets)
            )
            return dataclasses.replace(finding, comment=comment)
        if not isinstance(finding, FileResult) or _is_path_text(finding):
            return finding
        if self.mode == "full":
            return self._full_file(finding)
        content = _content(finding)
        if finding.context_escaped is True and finding.context is not None:
            # Mask the decoded text, and show the raw one as its Regex.Escape, as
            # Snaffler would have written the masked text.
            context = self._apply(
                finding.context,
                mask_spans(finding.context, secrets, False, content),
                False,
            )
            return dataclasses.replace(
                finding,
                match_context=regex_escape(context),
                context=context,
                match_text=self._masked_match(finding, secrets, False, content),
            )
        # Either reading of the raw context may be the real one.
        return dataclasses.replace(
            finding,
            match_context=self._masked_context(finding.match_context, secrets, content),
            context=None
            if finding.context is None
            else self._masked_context(finding.context, secrets, content),
            match_text=self._masked_match(finding, secrets, None, content),
        )

    def _masked_context(
        self, text: str, secrets: Sequence[str], content: ContentRule | None
    ) -> str:
        return self._apply(text, mask_spans(text, secrets, None, content), None)

    def _masked_match(
        self,
        finding: FileResult,
        secrets: Sequence[str],
        escaped: bool | None,
        content: ContentRule | None,
    ) -> str | None:
        if finding.match_text is None:
            return None
        return self._contained(
            finding.match_text, finding.display_context, secrets, escaped, content
        )

    def _full_file(self, finding: FileResult) -> FileResult:
        placeholder = context_placeholder(
            finding.rule_name, len(finding.display_context)
        )
        return dataclasses.replace(
            finding,
            match_context=placeholder,
            context=placeholder,
            context_escaped=False,
            match_text=None,
        )

    def enrichment(self, enrichment: Enrichment) -> Enrichment:
        """A redacted copy of *enrichment*. Scores and detector facts are unchanged."""
        if not self.active:
            return enrichment
        secrets = _secrets(enrichment)
        return dataclasses.replace(
            enrichment,
            credentials=tuple(
                self._credential(c, secrets) for c in enrichment.credentials
            ),
            detectors=tuple(self._hit(h, secrets) for h in enrichment.detectors),
        )

    def _credential(self, cred: Credential, secrets: Sequence[str]) -> Credential:
        return dataclasses.replace(
            cred,
            secret=self.mask_secret(cred.secret),
            note=None if cred.note is None else self.mask_text(cred.note, secrets),
        )

    def _hit(self, hit: DetectorHit, secrets: Sequence[str]) -> DetectorHit:
        secret = hit.action_values.secret
        masked = None if secret is None else self.mask_secret(secret)
        return dataclasses.replace(
            hit,
            action=hit.action_with_secret(masked),
            action_values=dataclasses.replace(hit.action_values, secret=masked),
            notes=tuple(self.mask_text(n, secrets) for n in hit.notes),
        )

    def query(self, text: str, secrets: Iterable[str] = ()) -> str:
        """The filter query *text* (canonical form) as redacted outputs show it (see
        the package docstring); *secrets* are the run's extracted secrets. Text
        that does not parse is masked whole.
        """
        if not self.active or not text:
            return text
        known = _secret_list(secrets)
        try:
            terms = parse_query(text).terms
        except QueryError:
            return MASK if self.mode == "full" else self.mask_text(text, known)

        def value(alt: Alternative) -> str:
            if self.mode == "full":
                return MASK
            return self.mask_text(alt.text, known, escaped=False)

        def kept(field: str | None, alt: Alternative) -> bool:
            if field == "ext":
                low = alt.text.lower()
                return _PLAIN_EXT.fullmatch(alt.text) is not None and not any(
                    k.lower() in low for k in known
                )
            return field in QUERY_KEPT_FIELDS

        def render(term: Term) -> str:
            alts = []
            for alt in term.alternatives:
                masked = alt.text if kept(term.field, alt) else value(alt)
                alts.append(render_alternative(dataclasses.replace(alt, text=masked)))
            prefix = f"{term.field}:" if term.field else ""
            return ("-" if term.negated else "") + prefix + "|".join(alts)

        return " ".join(render(t) for t in terms)

    def result_set(
        self, result_set: ResultSet, enrichment: Mapping[str, Enrichment]
    ) -> tuple[ResultSet, dict[str, Enrichment]]:
        """*result_set* with every finding redacted, and every entry of *enrichment*
        redacted (those of findings outside *result_set*, such as gone ones,
        included).
        """
        redacted = {fid: self.enrichment(e) for fid, e in enrichment.items()}
        if not self.active:
            return result_set, redacted

        def each(findings: Sequence[_F]) -> list[_F]:
            return [self.finding(f, enrichment.get(f.finding_id)) for f in findings]

        return (
            dataclasses.replace(
                result_set,
                files=each(result_set.files),
                shares=each(result_set.shares),
                dirs=each(result_set.dirs),
            ),
            redacted,
        )

    def gone(
        self, gone: Sequence[GoneFinding], enrichment: Mapping[str, Enrichment]
    ) -> list[GoneFinding]:
        return [
            dataclasses.replace(
                g, finding=self.finding(g.finding, enrichment.get(g.finding.finding_id))
            )
            for g in gone
        ]


def _secret_list(secrets: Iterable[str]) -> list[str]:
    return sorted({s for s in secrets if s})


def run_secrets(enrichment: Mapping[str, Enrichment]) -> list[str]:
    return _secret_list(s for e in enrichment.values() for s in _secrets(e))


def _secrets(enrichment: Enrichment | None) -> list[str]:
    """Every secret *enrichment* extracted or fills into an action."""
    if enrichment is None:
        return []
    values = [c.secret for c in enrichment.credentials]
    values.extend(
        h.action_values.secret for h in enrichment.detectors if h.action_values.secret
    )
    return _secret_list(values)
