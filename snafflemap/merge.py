"""Fold parsed inputs into one finding per finding_id."""

from __future__ import annotations

import dataclasses
from collections.abc import Callable, Iterable
from datetime import UTC, datetime

from snafflemap.models import (
    DirResult,
    FileResult,
    Finding,
    ResultSet,
    Severity,
    ShareResult,
    Source,
)

_NEVER = datetime.min.replace(tzinfo=UTC)


def _source_order(source: Source) -> tuple[str, int]:
    return source.file, -1 if source.line is None else source.line


def _union_sources(group: Iterable[Finding]) -> tuple[Source, ...]:
    unique = {s for f in group for s in f.sources}
    return tuple(sorted(unique, key=_source_order))


def _most_severe(group: Iterable[Finding]) -> Severity:
    return min((f.severity for f in group), key=lambda s: s.sort_key)


def _dfs(group: Iterable[Finding]) -> dict[str, str | None]:
    """The first known DFS mapping of a group: a run logged at debug level shows it,
    the same scan at info level does not.
    """
    known = next((f for f in group if f.via_dfs), None)
    return {
        "dfs_namespace": known.dfs_namespace if known else None,
        "dfs_target": known.dfs_target if known else None,
    }


def _latest[F: Finding](group: list[F]) -> F:
    """The instance with the latest ``found_at``, unknown counting as oldest, ties
    going to the one seen last.
    """
    return max(reversed(group), key=lambda f: f.found_at or _NEVER)


def _merge_files(group: list[FileResult]) -> FileResult:
    """Fold a file finding's duplicates.

    The latest instance supplies what can change between scans; severity is the most
    severe, permissions are OR-ed, the first known SCCM alternative path and DFS mapping
    are kept and sources are unioned.
    """
    return dataclasses.replace(
        _latest(group),
        severity=_most_severe(group),
        can_read=any(f.can_read for f in group),
        can_write=any(f.can_write for f in group),
        can_modify=any(f.can_modify for f in group),
        alt_path=next((f.alt_path for f in group if f.alt_path), None),
        sources=_union_sources(group),
        **_dfs(group),
    )


def _merge_shares(group: list[ShareResult]) -> ShareResult:
    """Fold a share's duplicates.

    Snaffler reports a share matched by a Snaffle share rule twice: once with the rule's
    triage and no R flag or comment (ShareClassifier.cs:31-41), then as Green with
    RootReadable and the comment (ShareFinder.cs:156-200). The merge keeps the most
    severe triage, ORs the permissions and keeps the first non-empty comment.
    """
    return dataclasses.replace(
        _latest(group),
        severity=_most_severe(group),
        can_read=any(s.can_read for s in group),
        can_write=any(s.can_write for s in group),
        can_modify=any(s.can_modify for s in group),
        comment=next((s.comment for s in group if s.comment), None),
        sources=_union_sources(group),
        **_dfs(group),
    )


def _merge_dirs(group: list[DirResult]) -> DirResult:
    return dataclasses.replace(
        _latest(group),
        severity=_most_severe(group),
        sources=_union_sources(group),
        **_dfs(group),
    )


def _collapse[F: Finding](items: Iterable[F], fold: Callable[[list[F]], F]) -> list[F]:
    """Fold items sharing a finding_id, in order of first appearance."""
    groups: dict[str, list[F]] = {}
    for item in items:
        groups.setdefault(item.finding_id, []).append(item)
    return [group[0] if len(group) == 1 else fold(group) for group in groups.values()]


def merge(result_sets: Iterable[ResultSet]) -> ResultSet:
    """Combine parsed inputs into one ResultSet with one finding per finding_id.

    Duplicates are the same file and rule across runs or DC replicas, and Snaffler's
    share twins. Warnings and runs are concatenated.
    """
    sets = list(result_sets)
    return ResultSet(
        files=_collapse((f for rs in sets for f in rs.files), _merge_files),
        shares=_collapse((s for rs in sets for s in rs.shares), _merge_shares),
        dirs=_collapse((d for rs in sets for d in rs.dirs), _merge_dirs),
        warnings=[w for rs in sets for w in rs.warnings or []] or None,
        runs=[run for rs in sets for run in rs.runs],
    )
