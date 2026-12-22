"""What the log records around the results say about a Snaffler run: start and end,
errors, tree walks, walk roots and DFS mappings.
"""

from __future__ import annotations

import dataclasses
import re
from datetime import datetime

from snafflemap.models import Finding, RunInfo
from snafflemap.winpath import canonical_path

#: First message of every run (Snaffler/Config.cs:68).
RUN_START_TEXT = "Parsing args..."
#: The tree-walk counter of a status update (SnaffCon.cs:440, identical in
#: build_scrambled_local/ScrambLib/ScrambControls.cs:440); the last update of
#: a run is logged just before the finish marker (SnaffCon.cs:154).
TREE_WALKS_TEXT = re.compile(r"^TreeWalker Tasks Completed: ([0-9]+)[ \t]*$", re.M)
#: Debug-level record tags: upstream ``[Degub]``, ``[Debug]`` in
#: Invoke-Scramble builds.
DEBUG_TAGS = frozenset({"Degub", "Debug"})
#: A file server share ShareFinder found in the DFS dictionary
#: (ShareFinder.cs:135;
#: build_scrambled_local/ScrambLib/ShareFind/ShareFinder.cs:134): ``Matched
#: host path \\fs01\data to DFS \\corp.local\ns\data``.
DFS_MATCHED_TEXT = re.compile(r"^Matched host path (\\\\.+) to DFS (\\\\.+)$")
#: Logged right after :data:`DFS_MATCHED_TEXT` when ShareFinder swaps the share
#: for its namespace path (ShareFinder.cs:140); without it the share was
#: skipped as already scanned through another server.
DFS_WILL_SCAN_TEXT = re.compile(
    r"^Will scan (\\\\.+) using DFS referral instead of explicit host$"
)
#: FileDiscovery starting a walk of a path target (SnaffCon.cs:391-396,
#: identical in build_scrambled_local/ScrambLib/ScrambControls.cs:396), at
#: Info level; ShareFinder logs the same words at Trace level for each share.
WALK_ROOT_TEXT = re.compile(r"^Creating a TreeWalker task for (.+)$")


def is_run_start(tag: str, text: str) -> bool:
    return tag == "Info" and text == RUN_START_TEXT


class RunTracker:
    """Collects run metadata from timestamped records and end-of-run markers.

    A run (segment) opens with its first record and closes as ``complete`` at the finish
    marker, as ``fatal`` at a ``[Fatal]`` record (HandleOutput stops at the first Fatal,
    SnaffleRunner.cs:255-263) or as ``interrupted`` when another run's ``Parsing
    args...`` follows, since NLog appends to an existing ``-o`` file.
    """

    def __init__(self) -> None:
        self.scanner: str | None = None
        self.separator: str | None = None
        self.started_at: datetime | None = None
        self.finished_at: datetime | None = None
        self.error_count = 0
        self.fatal: list[str] = []
        self._log_seen = False
        self._open = False
        self._completed: list[bool] = []
        self._walks: int | None = None
        self._walks_total: int | None = None
        self._dfs = DfsTargets()
        self._walk_roots: dict[str, None] = {}

    def record(
        self, when: datetime, scanner: str, separator: str, tag: str, text: str
    ) -> None:
        """Account for one ``[user@host]SEP{date:u}SEP[Tag]SEP`` record.

        *text* is the record's message (its first line for multi-line ones).
        """
        if is_run_start(tag, text) and self._open:
            self._close(complete=False)
        if self.scanner is None:
            self.scanner, self.separator = scanner, separator
        if self.started_at is None:
            self.started_at = when
        self.finished_at = when
        self._open = True
        if tag in ("File", "Share", "Dir"):
            return
        self._log_seen = True
        if tag == "Error":
            self.error_count += 1
        elif tag == "Fatal":
            self.fatal.append(text)
            self._close(complete=False)
        elif tag in DEBUG_TAGS:
            self._dfs.debug_text(text)
        elif tag == "Info" and (found := WALK_ROOT_TEXT.match(text)) is not None:
            self._walk_roots.setdefault(found[1].rstrip("\r"), None)

    def attach_dfs[F: Finding](self, finding: F) -> F:
        return self._dfs.attach(finding)

    def status_text(self, text: str) -> None:
        found = TREE_WALKS_TEXT.findall(text)
        if found:
            self._walks = int(found[-1])

    def append_fatal(self, text: str) -> None:
        """Add a continuation line to the last ``[Fatal]`` message."""
        self.fatal[-1] += "\n" + text

    def finish(self) -> None:
        self._log_seen = True
        self._close(complete=True)

    def _close(self, *, complete: bool) -> None:
        self._completed.append(complete)
        self._open = False
        self._add_walks()

    def _add_walks(self) -> None:
        if self._walks is not None:
            self._walks_total = (self._walks_total or 0) + self._walks
            self._walks = None

    def build(self, *, wrapped: bool = False, **fields: object) -> RunInfo:
        """The :class:`RunInfo` for the records seen.

        A run still open at the end was killed, unless *wrapped* (a ``-t json`` log
        carrying the ``{"entries": [`` wrapper, which FixJSONOutput writes only after
        Finish, SnaffleRunner.cs:366-370, 583-608). An input with result records only
        cannot tell: ``-v data`` filters every Info line, the finish marker included
        (SnaffleRunner.cs:144-151).
        """
        runs = list(self._completed)
        self._add_walks()
        undecidable = self._open and not (wrapped or self._log_seen)
        if self._open and not undecidable:
            runs.append(wrapped)
        return RunInfo(
            scanner=self.scanner,
            separator=self.separator,
            started_at=self.started_at,
            finished_at=self.finished_at,
            segments=len(runs) + undecidable,
            completed=None if undecidable or not runs else all(runs),
            fatal=tuple(self.fatal),
            error_count=self.error_count,
            tree_walks=self._walks_total,
            dfs_targets=self._dfs.targets,
            dfs_skipped=self._dfs.skipped,
            walk_roots=tuple(self._walk_roots),
            **fields,  # type: ignore[arg-type]
        )


class DfsTargets:
    """DFS namespace paths and the file server shares they resolved to.

    Snaffler logs the pair at debug level only: ``Matched host path X to DFS Y`` for
    every server share listed in the DFS dictionary, then ``Will scan Y using DFS
    referral instead of explicit host`` when it scans the share under Y
    (ShareFinder.cs:131-147). Only the second line confirms a pair; it is matched to the
    latest ``Matched`` line naming Y, since several replicas (and both the short and
    FQDN server names, AdData.cs:195-213) map to one namespace path and other threads'
    lines may come in between.

    A ``Matched`` line that no ``Will scan`` follows marks a server whose share list
    ShareFinder abandoned (:attr:`skipped`). Without a thread id, two servers matching
    one namespace path at once cannot be told apart, so a ``Matched`` line followed by
    another for the same path also counts as skipped: that only makes a delta say
    ``unverified``.
    """

    def __init__(self) -> None:
        self._pending: dict[str, str] = {}
        # canonical namespace -> server of its latest unconfirmed Matched line
        self._unconfirmed: dict[str, str] = {}
        self._skipped: dict[str, None] = {}
        # canonical namespace -> (namespace as logged, server share)
        self._pairs: dict[str, tuple[str, str]] = {}
        # (host, first component) of a namespace -> its canonical components, longest
        # first
        self._index: dict[tuple[str, str], list[list[str]]] = {}

    @property
    def targets(self) -> dict[str, str]:
        """Namespace path (as logged) -> file server share."""
        return dict(self._pairs.values())

    @property
    def skipped(self) -> tuple[str, ...]:
        """Server shares (as logged) whose DFS path another server had already taken:
        ShareFinder stopped listing that server's shares at them
        (ShareFinder.cs:148-153).
        """
        skipped = dict(self._skipped)
        for server in self._unconfirmed.values():
            skipped.setdefault(server, None)
        return tuple(skipped)

    def debug_text(self, text: str) -> None:
        if (found := DFS_MATCHED_TEXT.match(text)) is not None:
            canon = canonical_path(found[2])
            self._pending[canon] = found[1]
            earlier = self._unconfirmed.get(canon)
            if earlier is not None:
                self._skipped.setdefault(earlier, None)
            self._unconfirmed[canon] = found[1]
        elif (found := DFS_WILL_SCAN_TEXT.match(text)) is not None:
            canon = canonical_path(found[1])
            self._unconfirmed.pop(canon, None)
            server = self._pending.get(canon)
            parts = canon[2:].split("\\")
            if server is None or len(parts) < 2:
                return
            if canon not in self._pairs:
                entries = self._index.setdefault((parts[0], parts[1]), [])
                entries.append(parts)
                entries.sort(key=len, reverse=True)
            self._pairs[canon] = (found[1], server)

    def attach[F: Finding](self, finding: F) -> F:
        """*finding* with its DFS fields set from the longest namespace path that
        holds its path; *finding* itself when none does.
        """
        if not self._pairs or finding.via_dfs:
            return finding
        canon = canonical_path(finding.path)
        parts = canon[2:].split("\\")
        if not canon.startswith("\\\\") or len(parts) < 2:
            return finding
        for prefix in self._index.get((parts[0], parts[1]), ()):
            if parts[: len(prefix)] == prefix:
                namespace, server = self._pairs["\\\\" + "\\".join(prefix)]
                return dataclasses.replace(
                    finding, dfs_namespace=namespace, dfs_target=server
                )
        return finding
