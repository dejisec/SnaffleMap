"""Data model of the analysis engine.

Catalog entries (:class:`Detector`, :class:`Extractor`) validate and compile their
patterns when they are built, so a bad pattern fails at catalog load instead of mid-run.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from typing import Literal

from snafflemap.analysis.actions import (
    ActionValues,
    render_action,
    template_placeholders,
)

#: Implemented in ``analysis/analyzers.py``.
ANALYZER_NAMES: frozenset[str] = frozenset({"x509", "private-key"})
#: Implemented in ``analysis/credentials.py``.
POST_PROCESSOR_NAMES: frozenset[str] = frozenset(
    {"base64", "unattend", "cisco7", "private-key"}
)

#: What made a detector fire: the finding's Snaffler rule (primary), or a
#: secondary signal on its logical file name, effective extension or path.
Signal = Literal["rule", "filename", "ext", "path"]
#: ``confirmed``: a context pattern matched the decoded content. ``signal``:
#: fired on rule/name signals alone (content absent or unchecked).
Confidence = Literal["confirmed", "signal"]

_ID = re.compile(r"[a-z0-9][a-z0-9-]*\Z")


def _check_id(kind: str, value: str) -> None:
    if not _ID.match(value):
        raise ValueError(
            f"{kind} id {value!r} must be lower-case letters, digits and '-'"
        )


def _compile(
    field_name: str, patterns: tuple[str, ...], *, nonempty: bool
) -> tuple[re.Pattern[str], ...]:
    """Compile *patterns* case-insensitively, as Snaffler does
    (SnaffCore/Config/ClassifierOptions.cs:36-71).

    With *nonempty*, a pattern that matches the empty string is rejected: it would match
    everything (a classic TOML slip is a bare string where a list was meant).
    """
    compiled = []
    for i, pattern in enumerate(patterns):
        try:
            rx = re.compile(pattern, re.IGNORECASE)
        # From a huge repeat count and from deep nesting.
        except (re.error, OverflowError, RecursionError) as exc:
            raise ValueError(
                f"{field_name}[{i}] {pattern!r} is not a valid regex: {exc}"
            ) from exc
        if nonempty and rx.search("") is not None:
            raise ValueError(
                f"{field_name}[{i}] {pattern!r} matches the empty string, "
                "so it would match everything"
            )
        compiled.append(rx)
    return tuple(compiled)


def _normalise_exts(field_name: str, exts: tuple[str, ...]) -> frozenset[str]:
    for i, ext in enumerate(exts):
        if not ext.startswith(".") or len(ext) < 2:
            raise ValueError(
                f"{field_name}[{i}] {ext!r} must be an extension like '.kdbx'"
            )
    return frozenset(e.lower() for e in exts)


@dataclass(frozen=True, kw_only=True)
class Detector:
    """A kind of finding worth chasing, and what to do about it.

    Signals (any one fires the detector):

    * *rule_names*: Snaffler RuleNames, compared exactly and case-insensitively (the
      primary signal; RuleNames are identifiers, ClassifierRule.cs:18);
    * *filename_patterns*: regexes searched in the logical file/share name (the SCCM
      original name when there is one, FileClassifier.cs:48-63);
    * *ext*: exact extensions, compared with the extension Snaffler's FileExtension
      rules see (``.bak`` unwrapped, FileClassifier.cs:70-85);
    * *path_patterns*: regexes searched in the logical path.

    *context_patterns* are searched in the decoded file content, only when Snaffler
    matched on content (a name/path/extension rule's context is just that name). A match
    marks the hit ``confirmed``. With *require_context*, known content that matches none
    of them suppresses the detector; unknown content (``-j 0``, name rules) never does.
    A firing detector drops the detectors listed in *supersedes*. *crackable* means the
    material needs offline cracking; *usable* that it grants access as found. *analyzer*
    names built-in logic that refines a hit (``x509`` for Snaffler certificate checks,
    ``private-key`` for PEM/PPK headers). *secret_types* are the credential types that
    may fill ``{secret}`` and ``{user}`` in *action*: the first usable credential of
    those types (of any type when empty), else the first of them.
    """

    id: str
    label: str
    category: str
    why: str
    action: str
    remediation: str | None = None
    weight: int = 10
    crackable: bool = False
    usable: bool = False
    rule_names: tuple[str, ...] = ()
    filename_patterns: tuple[str, ...] = ()
    ext: tuple[str, ...] = ()
    path_patterns: tuple[str, ...] = ()
    context_patterns: tuple[str, ...] = ()
    require_context: bool = False
    supersedes: tuple[str, ...] = ()
    analyzer: str | None = None
    secret_types: tuple[str, ...] = ()

    rule_keys: frozenset[str] = field(init=False, repr=False, compare=False)
    ext_keys: frozenset[str] = field(init=False, repr=False, compare=False)
    filename_res: tuple[re.Pattern[str], ...] = field(
        init=False, repr=False, compare=False
    )
    path_res: tuple[re.Pattern[str], ...] = field(init=False, repr=False, compare=False)
    context_res: tuple[re.Pattern[str], ...] = field(
        init=False, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        _check_id("detector", self.id)
        if not 0 <= self.weight <= 100:
            raise ValueError(f"weight {self.weight} must be between 0 and 100")
        if self.crackable and self.usable:
            raise ValueError("crackable and usable are mutually exclusive")
        if not (
            self.rule_names or self.filename_patterns or self.ext or self.path_patterns
        ):
            raise ValueError(
                "needs at least one signal: rule_names, filename_patterns, "
                "ext or path_patterns"
            )
        if self.require_context and not self.context_patterns:
            raise ValueError("require_context needs context_patterns")
        if self.analyzer is not None and self.analyzer not in ANALYZER_NAMES:
            raise ValueError(
                f"unknown analyzer {self.analyzer!r}; "
                f"use one of {', '.join(sorted(ANALYZER_NAMES))}"
            )
        if self.id in self.supersedes:
            raise ValueError("a detector cannot supersede itself")
        try:
            template_placeholders(self.action)
        except ValueError as exc:
            raise ValueError(f"action: {exc}") from exc
        set_ = object.__setattr__
        set_(self, "rule_keys", frozenset(r.casefold() for r in self.rule_names))
        set_(self, "ext_keys", _normalise_exts("ext", self.ext))
        set_(
            self,
            "filename_res",
            _compile("filename_patterns", self.filename_patterns, nonempty=True),
        )
        set_(
            self,
            "path_res",
            _compile("path_patterns", self.path_patterns, nonempty=True),
        )
        set_(
            self,
            "context_res",
            _compile("context_patterns", self.context_patterns, nonempty=True),
        )


@dataclass(frozen=True, kw_only=True)
class Extractor:
    """A regex that pulls a credential out of decoded file content.

    *regex* must define a ``secret`` group and may define ``user`` and ``key`` (the
    setting name, checked against a denylist of UI/policy settings such as
    ``ShowPassword``). It is compiled case-insensitively like Snaffler's own rules; use
    ``(?-i:...)`` for case-sensitive parts. When several extractors capture overlapping
    text or the same secret, the highest *priority* wins. *exclude_ext* skips files with
    these effective extensions (e.g. source code, where an unquoted value is an
    expression). *post* names a built-in decoder applied to the match. *note* is
    attached to every credential it finds unless the decoder sets its own.
    """

    id: str
    type: str
    regex: str
    priority: int = 50
    crackable: bool = False
    usable: bool = True
    exclude_ext: tuple[str, ...] = ()
    post: str | None = None
    note: str | None = None

    pattern: re.Pattern[str] = field(init=False, repr=False, compare=False)
    exclude_keys: frozenset[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        _check_id("extractor", self.id)
        if not self.type:
            raise ValueError("type must not be empty")
        if not 0 <= self.priority <= 100:
            raise ValueError(f"priority {self.priority} must be between 0 and 100")
        if self.crackable and self.usable:
            raise ValueError("crackable and usable are mutually exclusive")
        if self.post is not None and self.post not in POST_PROCESSOR_NAMES:
            raise ValueError(
                f"unknown post {self.post!r}; "
                f"use one of {', '.join(sorted(POST_PROCESSOR_NAMES))}"
            )
        (pattern,) = _compile("regex", (self.regex,), nonempty=False)
        if "secret" not in pattern.groupindex:
            raise ValueError("regex needs a named group (?P<secret>...)")
        object.__setattr__(self, "pattern", pattern)
        object.__setattr__(
            self, "exclude_keys", _normalise_exts("exclude_ext", self.exclude_ext)
        )


@dataclass(frozen=True, kw_only=True)
class DetectorHit:
    """One detector firing on one finding.

    *weight*, *crackable* and *usable* start from the detector and may be refined by its
    analyzer; *weight_reason* says why the weight differs. *action* is the detector's
    template rendered for this finding. *notes* are facts the analyzer established.
    *action_template* and *action_values* let *action* be rendered again with the secret
    masked (:meth:`action_with_secret`).
    """

    detector: Detector
    signal: Signal
    confidence: Confidence
    weight: int
    crackable: bool
    usable: bool
    action: str
    action_template: str
    action_values: ActionValues
    notes: tuple[str, ...] = ()
    weight_reason: str | None = None

    def action_with_secret(self, secret: str | None) -> str:
        """The action rendered with *secret* in place of the finding's own (e.g. a
        redacted one).
        """
        return render_action(
            self.action_template, replace(self.action_values, secret=secret)
        )

    @property
    def id(self) -> str:
        return self.detector.id

    @property
    def label(self) -> str:
        return self.detector.label

    @property
    def category(self) -> str:
        return self.detector.category

    @property
    def why(self) -> str:
        return self.detector.why

    @property
    def remediation(self) -> str | None:
        return self.detector.remediation


@dataclass(frozen=True, kw_only=True)
class Credential:
    """A secret recovered from a finding.

    *usable*: works as found (a plaintext password, a complete unencrypted key).
    *crackable*: needs offline cracking first. Neither: an identifier or a fragment (an
    AWS key id, a partial key body). *extractor* is the id of the extractor that found
    it, or ``x509`` for a password Snaffler cracked.
    """

    type: str
    secret: str
    username: str | None = None
    crackable: bool = False
    usable: bool = True
    extractor: str
    note: str | None = None


@dataclass(frozen=True)
class Score:
    """An exploitability score: *value* 0-100, its *tier*, and the ``(reason,
    points)`` *breakdown* whose points sum to *value*.
    """

    value: int
    tier: str
    breakdown: tuple[tuple[str, int], ...] = ()


@dataclass(frozen=True, kw_only=True)
class Enrichment:
    """Analysis of one finding. *detectors* are ordered by weight, highest first, so
    the first is the primary one.
    """

    detectors: tuple[DetectorHit, ...] = ()
    credentials: tuple[Credential, ...] = ()
    score: Score

    @property
    def primary(self) -> DetectorHit | None:
        return self.detectors[0] if self.detectors else None

    @property
    def crackable(self) -> bool:
        """Whether any hit or credential needs offline cracking (as the score applies
        it).
        """
        return any(h.crackable for h in self.detectors) or any(
            c.crackable for c in self.credentials
        )


@dataclass(frozen=True)
class Catalog:
    """The detectors and extractors in force, in evaluation order.

    Ids are unique within each kind and every ``supersedes`` entry names a detector in
    the catalog.
    """

    detectors: tuple[Detector, ...] = ()
    extractors: tuple[Extractor, ...] = ()

    def __post_init__(self) -> None:
        for kind, ids in (
            ("detector", [d.id for d in self.detectors]),
            ("extractor", [e.id for e in self.extractors]),
        ):
            seen: set[str] = set()
            for item_id in ids:
                if item_id in seen:
                    raise ValueError(f"duplicate {kind} id {item_id!r}")
                seen.add(item_id)
        known = {d.id for d in self.detectors}
        for d in self.detectors:
            missing = [s for s in d.supersedes if s not in known]
            if missing:
                raise ValueError(
                    f"detector {d.id!r} supersedes unknown detector(s) "
                    f"{', '.join(map(repr, missing))}"
                )
