"""SnaffleMap finding model (v2).

One frozen record per Snaffler result kind, sharing a :class:`Finding` base.
"""

from __future__ import annotations

import enum
import hashlib
from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from datetime import datetime
from functools import cached_property
from typing import ClassVar

from snafflemap.snaffler_rules import share_rule
from snafflemap.winpath import (
    dfs_resolve,
    dotnet_extension,
    last_component,
    location_key,
    scanner_host,
    split_unc,
)

# Version 2 carried identity v2 ids, ``rule_pattern`` and structured
# ``sources``; version 3 added the ``gone`` record type of a delta run and the
# ``dfs_namespace``/``dfs_target`` finding fields; version 4 makes the header
# a provenance record.
JSONL_SCHEMA = "snafflemap-jsonl/4"

_SEVERITY_ORDER = {"Black": 0, "Red": 1, "Yellow": 2, "Green": 3, "Gray": 4}


class Severity(enum.Enum):
    """Snaffler's Triage enum (SnaffCore/Classifiers/ClassifierRule.cs:71-78)."""

    BLACK = "Black"
    RED = "Red"
    YELLOW = "Yellow"
    GREEN = "Green"
    GRAY = "Gray"

    @property
    def sort_key(self) -> int:
        """0 for the most severe (Black) up to 4 for Gray."""
        return _SEVERITY_ORDER[self.value]

    @classmethod
    def from_string(cls, s: str) -> Severity:
        for member in cls:
            if member.value.lower() == s.strip().lower():
                return member
        raise ValueError(f"Unknown severity: {s!r}")


#: ``FileInfo.Length`` is a .NET ``long``: a larger size is not Snaffler
#: output.
MAX_FILE_SIZE = 2**63 - 1


def _hash_id(*parts: str) -> str:
    joined = "\0".join(parts).encode("utf-8", "surrogatepass")
    return hashlib.sha1(joined).hexdigest()[:16]


def _require_aware(name: str, value: datetime | None) -> None:
    if value is not None and value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware, got {value!r}")


def _rw_flags(read: bool, write: bool, modify: bool) -> str:
    """The letters of the flags that are set, as Snaffler prints them
    (SnaffleRunner.cs:381-393 for shares, 413-429 for files).
    """
    return ("R" if read else "") + ("W" if write else "") + ("M" if modify else "")


def share_readable(severity: Severity, root_readable: bool) -> bool:
    """Whether Snaffler had verified a reported share readable: any non-Gray one.

    A share rule with MatchAction Snaffle (KeepDollarShares, KeepSCCMShares) reports its
    triage only after ``IsShareReadable`` succeeds, yet never sets RootReadable
    (ShareClassifier.cs:31-41), so those records carry no R. ShareFinder reports
    readable shares as Green with RootReadable set and unreadable ones
    (``LogDeniedShares``) with the default Gray triage (ShareFinder.cs:156-200,
    ShareClassifier.cs:82).
    """
    return root_readable or severity is not Severity.GRAY


# ---- Findings


@dataclass(frozen=True, kw_only=True)
class Source:
    """An input location a finding was read from.

    *file* is the input path exactly as given (not its basename, so that
    ``hostA/snaffler.log`` and ``hostB/snaffler.log`` stay distinct); *line* is the
    1-based physical line, or ``None`` when the reader cannot tell. *scanner* is the
    ``DOMAIN\\user@HOST`` that logged that line, so a merge of runs under different
    accounts still says which accounts saw a finding.
    """

    file: str
    line: int | None
    scanner: str | None = None

    @property
    def label(self) -> str:
        return self.file if self.line is None else f"{self.file}:{self.line}"


@dataclass(frozen=True, kw_only=True)
class Finding(ABC):
    """Fields and derived properties common to every Snaffler result.

    *scanner* is the ``DOMAIN\\user@HOST`` identity Snaffler prefixes to every log line
    and *found_at* that line's UTC timestamp (SnaffleRunner.cs:31-38, 271).
    """

    kind: ClassVar[str]

    severity: Severity
    scanner: str | None = None
    found_at: datetime | None = None
    sources: tuple[Source, ...] = ()
    dfs_namespace: str | None = None
    dfs_target: str | None = None

    @property
    def scanners(self) -> tuple[str, ...]:
        """Every account that logged this finding, in source order: the scanners of
        its :attr:`sources`, or :attr:`scanner` when they name none. A merge keeps
        only the latest instance's :attr:`scanner`.
        """
        seen = dict.fromkeys(s.scanner for s in self.sources if s.scanner)
        if not seen and self.scanner:
            return (self.scanner,)
        return tuple(seen)

    def __post_init__(self) -> None:
        _require_aware("found_at", self.found_at)
        if (self.dfs_namespace is None) != (self.dfs_target is None):
            raise ValueError("dfs_namespace and dfs_target must be given together")
        if self.dfs_namespace is not None and self.dfs_target is not None:
            if dfs_resolve(self.path, self.dfs_namespace, self.dfs_target) is None:
                raise ValueError(
                    f"path {self.path!r} is not under DFS namespace "
                    f"{self.dfs_namespace!r}"
                )

    @property
    @abstractmethod
    def path(self) -> str:
        """The path Snaffler reported."""

    @abstractmethod
    def _identity(self) -> tuple[str, ...]:
        """Versioned parts hashed into :attr:`finding_id`."""

    @abstractmethod
    def _path_fields(self) -> dict[str, str | None]:
        """The path-valued fields, by name (for :attr:`server_id`)."""

    @property
    def via_dfs(self) -> bool:
        """Whether Snaffler reached the finding through a DFS namespace whose file
        server is known (its ``[Degub] Matched host path`` line).
        """
        return self.dfs_target is not None

    def _server(self, path: str) -> str:
        if self.dfs_namespace is None or self.dfs_target is None:
            return path
        return dfs_resolve(path, self.dfs_namespace, self.dfs_target) or path

    @property
    def server_path(self) -> str:
        """:attr:`path` on the file server: the DFS namespace prefix replaced by the
        ``\\\\server\\share`` it resolved to, when known.
        """
        return self._server(self.path)

    @property
    def logical_path(self) -> str:
        """The path Snaffler classified the finding by."""
        return self.path

    @cached_property
    def name(self) -> str:
        return last_component(self.logical_path)

    @cached_property
    def _unc(self) -> tuple[str, str, str]:
        return split_unc(self.server_path)

    @property
    def scan_host(self) -> str:
        """The machine Snaffler ran on, ``""`` if unknown."""
        return scanner_host(self.scanner)

    @property
    def hostname(self) -> str:
        """UNC host of :attr:`server_path` (the file server, not the DFS namespace's
        domain name, when the mapping is known). For a local path
        :attr:`scan_host`, ``""`` when that is unknown too.
        """
        return self._unc[0] or self.scan_host

    @property
    def share_name(self) -> str:
        """UNC share of :attr:`server_path`; ``""`` for local paths."""
        return self._unc[1]

    @cached_property
    def finding_id(self) -> str:
        """Stable identity (v2) used for triage, delta and merging.

        It keys on the path as Snaffler reported it, so a DFS-reached finding keeps one
        id whether or not its log shows the DFS mapping.
        """
        return _hash_id(*self._identity())

    @cached_property
    def server_id(self) -> str:
        """The :attr:`finding_id` the finding has when reported under its file
        server's path, as a run targeted with ``-n`` reports it (no DFS lookup is
        done for computer targets, SnaffCon.cs:108-114); the :attr:`finding_id`
        itself when not :attr:`via_dfs`.
        """
        if not self.via_dfs:
            return self.finding_id
        resolved = {
            name: None if value is None else self._server(value)
            for name, value in self._path_fields().items()
        }
        return replace(self, dfs_namespace=None, dfs_target=None, **resolved).finding_id


@dataclass(frozen=True, kw_only=True)
class FileResult(Finding):
    """A ``[File]`` result (SnaffCore/Classifiers/FileResult.cs).

    *rule_pattern* is ``TextResult.MatchedStrings[0]``: the rule regex that matched
    (``regex.ToString()``, TextClassifier.cs:28-29), not the matched text, and ``""``
    for rules without a TextResult. Snaffler only ever sets *can_read*
    (FileResult.cs:22-31); *can_write*/*can_modify* are kept for fidelity only.
    *alt_path* is the SCCM ContentLib original name
    (``AlternativeFileInfo.AlternativeFullFileName``, without the ``#_as_#`` log prefix)
    that Snaffler classified the FileLib blob by (FileClassifier.cs:48-63).
    *match_context* is the context exactly as emitted; *context* is its decoded form
    when known, *context_escaped* whether Snaffler had ``Regex.Escape``d it and
    *match_text* the text the pattern matched. *size_exact* is ``False`` when
    *file_size* was recovered from a human-readable size. *path_uncertain* is ``True``
    when the reader had to guess where *file_path* stops (a plain log whose path and raw
    context both contain ``") "``, or a TSV whose separator can occur in paths).
    """

    kind: ClassVar[str] = "file"

    rule_name: str
    rule_pattern: str
    file_path: str
    file_size: int
    modified_date: datetime
    can_read: bool = False
    can_write: bool = False
    can_modify: bool = False
    size_exact: bool = True
    path_uncertain: bool = False
    alt_path: str | None = None
    match_context: str = ""
    context: str | None = None
    context_escaped: bool | None = None
    match_text: str | None = None

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_aware("modified_date", self.modified_date)

    @property
    def path(self) -> str:
        return self.file_path

    @property
    def logical_path(self) -> str:
        """*alt_path* when Snaffler classified by an SCCM original name."""
        return self.alt_path or self.file_path

    @cached_property
    def extension(self) -> str:
        """Lower-cased .NET ``Path.GetExtension`` of :attr:`name`."""
        return dotnet_extension(self.name).lower()

    @cached_property
    def effective_extension(self) -> str:
        """The extension Snaffler's FileExtension rules match, lower-cased.

        Mirrors FileClassifier.cs:70-85: an extension of exactly ``.bak``
        (case-sensitive) is replaced by the extension of the name without its last four
        characters, falling back to ``.bak`` when that has none (``vault.kdbx.bak`` ->
        ``.kdbx``).
        """
        raw = dotnet_extension(self.name)
        if raw == ".bak":
            raw = dotnet_extension(self.name[:-4]) or ".bak"
        return raw.lower()

    @cached_property
    def file_key(self) -> str:
        """Groups the results of every rule that hit the same file."""
        return location_key(self.logical_path, self.scan_host)

    @property
    def rw_flags(self) -> str:
        return _rw_flags(self.can_read, self.can_write, self.can_modify)

    @property
    def display_context(self) -> str:
        return self.context if self.context is not None else self.match_context

    def _path_fields(self) -> dict[str, str | None]:
        return {"file_path": self.file_path, "alt_path": self.alt_path}

    def _identity(self) -> tuple[str, ...]:
        # Snaffler emits at most one result per (file, rule): TextMatch stops at the
        # first matching regex (TextClassifier.cs:22-40), so neither the pattern nor
        # the context belongs in the identity.
        return ("File/2", self.file_key, self.rule_name.casefold())


@dataclass(frozen=True, kw_only=True)
class ShareResult(Finding):
    """A ``[Share]`` result (ShareResult in ShareClassifier.cs).

    *comment* is the server's share remark (``ShareComment``). ShareFinder hard-codes
    RootWritable and RootModifyable to false (ShareFinder.cs:168-169), so
    *can_write*/*can_modify* are kept for fidelity only.
    """

    kind: ClassVar[str] = "share"

    share_path: str
    can_read: bool = False
    can_write: bool = False
    can_modify: bool = False
    comment: str | None = None

    @property
    def path(self) -> str:
        return self.share_path

    @property
    def rw_flags(self) -> str:
        return _rw_flags(self.can_read, self.can_write, self.can_modify)

    def _path_fields(self) -> dict[str, str | None]:
        return {"share_path": self.share_path}

    def _identity(self) -> tuple[str, ...]:
        # A run reports at most one SYSVOL and one NETLOGON share, from whichever DC it
        # reached first (ShareFinder.cs:51-72), so those are keyed by domain like the
        # paths under them.
        return ("Share/2", location_key(self.share_path, self.scan_host))


@dataclass(frozen=True, kw_only=True)
class DirResult(Finding):
    """A ``[Dir]`` result (DirClassifier.cs; only custom Snaffle rules emit it)."""

    kind: ClassVar[str] = "dir"

    dir_path: str

    @property
    def path(self) -> str:
        return self.dir_path

    def _path_fields(self) -> dict[str, str | None]:
        return {"dir_path": self.dir_path}

    def _identity(self) -> tuple[str, ...]:
        return ("Dir/2", location_key(self.dir_path, self.scan_host))


# ---- Result set


@dataclass(kw_only=True)
class RunInfo:
    """What is known about one parsed input.

    * *source*: the input as given (``"<stdin>"`` for ``-``); *format*: ``tsv``,
      ``plain``, ``json`` or ``jsonl``; *encoding*: the codec the bytes were decoded
      with; *separator*: Snaffler's ``Options.Separator`` as read from the line prefix.
    * *layout*: the ``[File]`` column layout, ``current`` (1.0.244+, altname column),
      ``legacy`` (0.9.14-1.0.234), ``pre-0.9.12`` (no M column) or ``mixed``; ``None``
      when the input does not show it.
    * *scanner*: the first ``DOMAIN\\user@HOST`` seen; *started_at* and *finished_at*:
      the first and last record timestamps.
    * *segments*: how many Snaffler runs the input holds (NLog appends re-runs to the
      same ``-o`` file); *completed*: ``True`` when every run reached its end-of-run
      marker, ``False`` when one was killed or aborted, ``None`` when the input cannot
      tell (``-v data`` logs, JSONL).
    * *fatal*: the ``[Fatal]`` messages; *error_count*: ``[Error]`` records.
    * *tree_walks*: directory walks Snaffler completed, from the last status update of
      each run (``TreeWalker Tasks Completed: N``), summed; ``0`` for a shares-only
      (``-a``) run, ``None`` when no status update was logged (``-v data``, JSONL, a run
      killed before its first update).
    * *dfs_targets*: DFS namespace path -> the ``\\\\server\\share`` Snaffler resolved
      it to, from the debug-level ``Matched host path X to DFS Y`` lines confirmed by
      ``Will scan Y using DFS referral`` (ShareFinder.cs:135-140); empty unless Snaffler
      ran with ``-v debug`` or ``-v trace``.
    * *dfs_skipped*: server shares (``\\\\server\\share``) with a ``Matched`` line but
      no ``Will scan Y`` after it: another replica had already taken Y, and
      ShareFinder's ``break`` (ShareFinder.cs:148-153) left that server's share list
      there, so its shares listed after X were neither walked nor reported. Debug level
      only.
    * *walk_roots*: the paths FileDiscovery started a TreeWalker on, from the Info-level
      ``Creating a TreeWalker task for X`` lines (SnaffCon.cs:391-396): the ``-i``
      targets, or the DFS paths of a ``--dfs-only`` run. Empty for a share-discovery run
      (ShareFinder logs its own walks at Trace level, ShareFinder.cs:185) and for ``-v
      data`` logs.
    * *skipped_lines*: result records that could not be parsed; *unrecognized_lines*:
      non-blank lines matching no Snaffler grammar; *recovered_from_message*: JSON
      results rebuilt from the ``message`` text because NLog captured no
      ``eventProperties`` for them.
    """

    source: str
    format: str
    layout: str | None = None
    encoding: str | None = None
    separator: str | None = None
    scanner: str | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    segments: int = 0
    completed: bool | None = None
    fatal: tuple[str, ...] = ()
    error_count: int = 0
    skipped_lines: int = 0
    unrecognized_lines: int = 0
    recovered_from_message: int = 0
    tree_walks: int | None = None
    dfs_targets: dict[str, str] = field(default_factory=dict)
    dfs_skipped: tuple[str, ...] = ()
    walk_roots: tuple[str, ...] = ()


def finding_rule(finding: Finding) -> str | None:
    """The Snaffler rule that reported *finding*: a file's
    :attr:`~FileResult.rule_name`, the default share rule a share rule hit came
    from (:func:`snafflemap.snaffler_rules.share_rule`, e.g. KeepDollarShares),
    else ``None`` (directories, ShareFinder shares).
    """
    if isinstance(finding, FileResult):
        return finding.rule_name
    if isinstance(finding, ShareResult):
        return share_rule(finding.share_path, finding.severity.value)
    return None


@dataclass
class ResultSet:
    files: list[FileResult]
    shares: list[ShareResult]
    dirs: list[DirResult]
    warnings: list[str] | None = None
    runs: list[RunInfo] = field(default_factory=list)

    @classmethod
    def from_findings(
        cls,
        findings: Iterable[Finding],
        *,
        warnings: list[str] | None = None,
        runs: Iterable[RunInfo] = (),
    ) -> ResultSet:
        """*findings* of any kind, in the order given within each kind."""
        items = list(findings)
        return cls(
            files=[f for f in items if isinstance(f, FileResult)],
            shares=[f for f in items if isinstance(f, ShareResult)],
            dirs=[f for f in items if isinstance(f, DirResult)],
            warnings=warnings,
            runs=list(runs),
        )

    @property
    def all_findings(self) -> tuple[Finding, ...]:
        """Files, then shares, then directories."""
        return (*self.files, *self.shares, *self.dirs)

    @property
    def file_count(self) -> int:
        return len(self.files)

    @property
    def share_count(self) -> int:
        return len(self.shares)

    @property
    def dir_count(self) -> int:
        return len(self.dirs)

    @property
    def total_findings(self) -> int:
        return self.file_count + self.share_count + self.dir_count

    @property
    def severity_counts(self) -> dict[Severity, int]:
        counts: dict[Severity, int] = {s: 0 for s in Severity}
        for result in self.all_findings:
            counts[result.severity] += 1
        return counts

    def by_file(self) -> dict[str, list[FileResult]]:
        """File results grouped by :attr:`FileResult.file_key`, in first-appearance
        order.

        Snaffler keeps classifying a file after a match and relay rules fan out, so one
        file can carry several rule hits.
        """
        groups: dict[str, list[FileResult]] = {}
        for f in self.files:
            groups.setdefault(f.file_key, []).append(f)
        return groups
