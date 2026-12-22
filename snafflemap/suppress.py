"""Suppressions: operator decisions to hide known noise.

A suppression is a record of a triage sidecar (:mod:`snafflemap.triage`)::

    {"kind": "rule" | "path" | "detector" | "finding",
     "value": "<non-empty string>", "reason": "<optional>",
     "created_at": "<timestamp>"}

Matching semantics
------------------
This specification is shared by this module and the report's JavaScript;
``tests/conformance/suppress_vectors.json`` holds vectors both must pass.
A finding is reduced to a :class:`MatchSubject`:

* *rule_name*: the Snaffler rule of a file result, or of a share rule hit
  (:func:`~snafflemap.models.finding_rule`: Snaffler's share message names
  no rule, but the rule's level and share name give it away); directories
  and ShareFinder shares carry none;
* *path*: the logical path, i.e. the SCCM original name (``alt_path``) when
  Snaffler classified a ContentLib blob by it, else the file, share or
  directory path;
* *server_path*: for a finding Snaffler reached through a DFS namespace
  whose file server the log shows, the reported path on that file server
  (:attr:`~snafflemap.models.Finding.server_path`), else ``None``;
* *finding_id*: the finding's identity;
* *detector_ids*: the ids of the detectors enrichment attached to it.

"Lowered" means Unicode default lower-casing (Python ``str.lower``,
JavaScript ``String.prototype.toLowerCase``).

* ``rule``: the lowered value equals the lowered *rule_name*. Never matches
  a directory or a share no share rule reported.
* ``path``: the value is a glob matched against the whole *path*, and
  against the whole *server_path* when there is one (a DFS-reached file is
  the same file under its server's name: ``\\\\fs03\\finance$\\*`` hides
  it as well as ``\\\\corp.local\\dfs\\finance\\*`` does). Both are
  lowered and every ``/`` is replaced by ``\\``, so the two separators are
  equivalent (query ``path:`` globs do not do this: they match the text as
  Snaffler printed it). ``*`` matches any run of characters, separators
  included, ``?`` matches exactly one character (one Unicode code point) and
  every other character, ``[`` included, matches itself. The matcher is
  :mod:`snafflemap.glob`, the same as the query language's, which must be
  ported as an algorithm, never as a regular expression. A value ending in
  ``\\*`` also matches the path its ``\\*`` hangs off: ``\\\\fs01\\it\\*``
  hides the share ``\\\\fs01\\it`` as well as everything under it (but
  not ``\\\\fs01\\itx``).
* ``detector``: the lowered value equals one of the lowered *detector_ids*.
* ``finding``: the lowered value equals *finding_id*.

When several suppressions match, the first in list order is reported.
Two suppressions are duplicates when their kinds and normalised values
(:func:`normalise_value`) are equal.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from snafflemap.analysis.models import Enrichment
from snafflemap.glob import compile_glob
from snafflemap.models import Finding, ResultSet, finding_rule

SuppressionKind = Literal["rule", "path", "detector", "finding"]

#: In documentation order.
SUPPRESSION_KINDS: tuple[SuppressionKind, ...] = ("rule", "path", "detector", "finding")


def _path_form(text: str) -> str:
    return text.lower().replace("/", "\\")


def normalise_value(kind: str, value: str) -> str:
    return _path_form(value) if kind == "path" else value.lower()


@dataclass(frozen=True, kw_only=True)
class Suppression:
    kind: SuppressionKind
    value: str
    created_at: str
    reason: str | None = None

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> Suppression:
        """Build from a record already checked by
        :func:`snafflemap.triage.validate_sidecar`.
        """
        return cls(
            kind=record["kind"],
            value=record["value"],
            created_at=record["created_at"],
            reason=record.get("reason"),
        )

    def to_record(self) -> dict[str, str]:
        record = {"kind": self.kind, "value": self.value}
        if self.reason is not None:
            record["reason"] = self.reason
        record["created_at"] = self.created_at
        return record

    @property
    def key(self) -> tuple[str, str]:
        """Equal for duplicate suppressions."""
        return self.kind, normalise_value(self.kind, self.value)

    @property
    def label(self) -> str:
        """E.g. ``rule KeepConfigRegexRed``."""
        text = f"{self.kind} {self.value}"
        return f"{text} ({self.reason})" if self.reason else text


@dataclass(frozen=True, kw_only=True)
class MatchSubject:
    """What suppressions are matched against (see the module docstring)."""

    rule_name: str | None
    path: str
    finding_id: str
    detector_ids: frozenset[str] = frozenset()
    server_path: str | None = None

    @classmethod
    def of(cls, finding: Finding, enrichment: Enrichment | None = None) -> MatchSubject:
        return cls(
            rule_name=finding_rule(finding),
            path=finding.logical_path,
            server_path=finding.server_path if finding.via_dfs else None,
            finding_id=finding.finding_id,
            detector_ids=frozenset(h.id for h in enrichment.detectors)
            if enrichment is not None
            else frozenset(),
        )


class Suppressor:
    """Matches findings against a list of suppressions.

    A finding costs a few dictionary lookups plus one linear glob match per path
    suppression whose longest literal run occurs in its path, so large suppression files
    stay cheap on large result sets.
    """

    def __init__(self, suppressions: Iterable[Suppression]) -> None:
        self.suppressions: tuple[Suppression, ...] = tuple(suppressions)
        self._by_value: dict[str, dict[str, int]] = {
            "rule": {},
            "detector": {},
            "finding": {},
        }
        self._paths: list[tuple[int, str, Callable[[str], bool]]] = []
        for index, supp in enumerate(self.suppressions):
            value = supp.key[1]
            if supp.kind == "path":
                self._paths.append((index, *_path_matcher(value)))
            else:
                self._by_value[supp.kind].setdefault(value, index)

    def __bool__(self) -> bool:
        return bool(self.suppressions)

    def match(self, subject: MatchSubject) -> Suppression | None:
        """The first suppression (in list order) that matches *subject*."""
        found: list[int] = []
        if subject.rule_name is not None:
            hit = self._by_value["rule"].get(subject.rule_name.lower())
            if hit is not None:
                found.append(hit)
        hit = self._by_value["finding"].get(subject.finding_id)
        if hit is not None:
            found.append(hit)
        detectors = self._by_value["detector"]
        if detectors:
            found.extend(
                detectors[d.lower()]
                for d in subject.detector_ids
                if d.lower() in detectors
            )
        best = min(found, default=len(self.suppressions))
        if self._paths:
            # Hot loop (findings x path globs): no per-pair list or generator.
            path = _path_form(subject.path)
            server = (
                None if subject.server_path is None else _path_form(subject.server_path)
            )
            for index, literal, matches in self._paths:
                if index >= best:
                    break
                if (literal in path and matches(path)) or (
                    server is not None and literal in server and matches(server)
                ):
                    best = index
                    break
        return self.suppressions[best] if best < len(self.suppressions) else None

    def suppressed(
        self,
        result_set: ResultSet,
        enrichment: Mapping[str, Enrichment] | None = None,
    ) -> dict[str, Suppression]:
        """The suppression matching each suppressed finding, by finding_id.

        *enrichment* (keyed by finding_id) supplies the detector ids; without it
        ``detector`` suppressions match nothing.
        """
        out: dict[str, Suppression] = {}
        if not self.suppressions:
            return out
        enr = enrichment or {}
        for finding in result_set.all_findings:
            fid = finding.finding_id
            hit = self.match(MatchSubject.of(finding, enr.get(fid)))
            if hit is not None:
                out[fid] = hit
        return out


def _path_matcher(value: str) -> tuple[str, Callable[[str], bool]]:
    """A literal every path *value* matches contains, and the matcher of *value* (a
    glob; one ending in ``\\*`` matches its parent too).
    """
    glob = compile_glob(value)
    if not value.endswith("\\*"):
        return _longest_literal(value), glob
    parent = compile_glob(value[:-2])
    return _longest_literal(value[:-2]), lambda text: glob(text) or parent(text)


def _longest_literal(pattern: str) -> str:
    """The longest wildcard-free run of *pattern*: a cheap substring test for it
    rules most paths out.
    """
    return max(pattern.replace("?", "*").split("*"), key=len)


def drop_suppressed(
    result_set: ResultSet, suppressed: Mapping[str, object]
) -> ResultSet:
    def keep[F: Finding](items: Sequence[F]) -> list[F]:
        return [f for f in items if f.finding_id not in suppressed]

    return ResultSet(
        files=keep(result_set.files),
        shares=keep(result_set.shares),
        dirs=keep(result_set.dirs),
        warnings=result_set.warnings,
        runs=result_set.runs,
    )
