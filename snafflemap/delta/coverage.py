"""What the complete current runs scanned, and so which absent findings are resolved."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

from snafflemap.models import Finding, ResultSet, RunInfo, ShareResult
from snafflemap.winpath import location_key, scanner_host


def _share_root(key: str) -> str:
    """The share-level root the :func:`location_key` *key* lies under.

    ``\\\\host\\share`` for a UNC path, ``sysvol:<domain>`` or ``netlogon:<domain>`` for
    the replicated shares, ``local:<scan host>|<drive>`` for a path on the machine
    Snaffler ran on. It stands in for the root a run walked only when nothing the run
    logged names a closer one.
    """
    if key.startswith("\\\\"):
        host, _, rest = key[2:].partition("\\")
        share = rest.partition("\\")[0]
        return f"\\\\{host}\\{share}"
    return key.partition("\\")[0]


def _keys(finding: Finding) -> tuple[str, ...]:
    """The :func:`location_key` of *finding*'s reported path and, when it was reached
    through DFS, of its file server path, so that a run that walked the share
    either way covers it.
    """
    key = location_key(finding.path, finding.scan_host)
    if not finding.via_dfs:
        return (key,)
    return key, location_key(finding.server_path, finding.scan_host)


def _ancestors(key: str) -> Iterator[str]:
    """*key* and every root above it, deepest first, down to its share
    (``\\\\host\\share``) or its first component (``sysvol:<domain>``,
    ``local:<host>|<drive>``).
    """
    unc = key.startswith("\\\\")
    parts = (key[2:] if unc else key).split("\\")
    lowest = 2 if unc else 1
    for n in range(len(parts), lowest - 1, -1):
        joined = "\\".join(parts[:n])
        yield f"\\\\{joined}" if unc else joined


def _parent(key: str) -> str:
    """The directory a :func:`location_key` lies in (itself at share level)."""
    roots = list(_ancestors(key))
    return roots[1] if len(roots) > 1 else roots[0]


def _server_host(key: str) -> str | None:
    """The host of a ``\\\\host\\share`` key; ``None`` for other keys. A deeper share
    is a DFS namespace path (``\\\\<domain>\\<namespace>\\<folder>``,
    AdData.cs:183), whose first component is the domain, which ShareFinder never
    enumerates.
    """
    if not key.startswith("\\\\"):
        return None
    host, _, rest = key[2:].partition("\\")
    return None if "\\" in rest else host


def _servers(finding: Finding, *, share_level: bool) -> set[str]:
    """The file servers *finding* is on: the host of its file server path, and of its
    reported path unless that is a DFS namespace path. With *share_level*, of the
    share each lies under.
    """
    keys = _keys(finding)
    if finding.via_dfs:
        keys = keys[1:]
    hosts = {_server_host(_share_root(k) if share_level else k) for k in keys}
    hosts.discard(None)
    return hosts  # type: ignore[return-value]


def is_incomplete(run: RunInfo) -> bool:
    return run.completed is False or bool(run.fatal)


@dataclass
class _Coverage:
    """What the complete current runs show was scanned.

    *walked_roots*: :func:`location_key` roots a complete run walked (a share it listed
    while walking shares, an ``-i`` target, or failing both the share of a file or
    directory it reported); *walked_hosts*: servers ShareFinder listed every share of in
    a complete run that walked them; *discovered_hosts*: the same in any complete run.
    """

    walked_roots: set[str] = field(default_factory=set)
    walked_hosts: set[str] = field(default_factory=set)
    discovered_hosts: set[str] = field(default_factory=set)
    incomplete: list[str] = field(default_factory=list)

    def explains(self, gone: Finding) -> bool:
        """Whether a complete run would have reported *gone* had it still been there.

        A file or directory: a walked root holds it, or ShareFinder listed its server in
        such a run and no longer lists the share. A share: ShareFinder listed its
        server.
        """
        if isinstance(gone, ShareResult):
            hosts = self.discovered_hosts
        else:
            keys = _keys(gone)
            if any(a in self.walked_roots for k in keys for a in _ancestors(k)):
                return True
            hosts = self.walked_hosts
        return not hosts.isdisjoint(_servers(gone, share_level=True))

    def reason(self, gone: Finding) -> str:
        if self.incomplete:
            return (
                f"not covered by a complete current run ({', '.join(self.incomplete)} "
                "did not finish)"
            )
        if isinstance(gone, ShareResult):
            hosts = sorted(_servers(gone, share_level=True))
            return "no complete current run is known to have listed the shares of " + (
                " or ".join(hosts) if hosts else gone.path
            )
        return (
            f"no complete current run is known to have walked {_parent(_keys(gone)[0])}"
        )


def _walks(runs: list[RunInfo], findings: list[Finding]) -> bool:
    """Whether the runs of one input label walked the shares they listed.

    The final status update counts completed tree walks (0 for a shares-only ``-a``
    run); without one, only a file or directory result shows a walk.
    """
    counts = [run.tree_walks for run in runs if run.tree_walks is not None]
    if runs and len(counts) == len(runs):
        return any(n > 0 for n in counts)
    return any(not isinstance(f, ShareResult) for f in findings)


def run_coverage(current: ResultSet) -> tuple[_Coverage, list[str]]:
    """The coverage of *current*'s complete runs, and warnings about input labels
    several differing runs share (their findings cannot be told apart, so the
    label counts as incomplete when any of them is).
    """
    runs_of: dict[str, list[RunInfo]] = {}
    for run in current.runs:
        same = runs_of.setdefault(run.source, [])
        if run not in same:
            same.append(run)
    findings_by_label: dict[str | None, list[Finding]] = {}
    for f in current.all_findings:
        owners = {s.file for s in f.sources if s.file in runs_of} or {None}
        for owner in owners:
            findings_by_label.setdefault(owner, []).append(f)

    cov = _Coverage()
    for label, findings in findings_by_label.items():
        runs = runs_of.get(label, []) if label is not None else []
        if any(is_incomplete(run) for run in runs):
            continue
        walks = _walks(runs, findings)
        roots: set[str] = set()
        for run in runs:
            host = scanner_host(run.scanner)
            roots.update(location_key(p, host) for p in run.walk_roots)
        shares = [f for f in findings if isinstance(f, ShareResult)]
        if walks:
            for share in shares:
                roots.update(_keys(share))
        # A result outside every root its run logged still shows its share was walked
        # (-v data logs carry no Info lines and -i runs no shares).
        for f in findings:
            if isinstance(f, ShareResult):
                continue
            for key in _keys(f):
                if not any(a in roots for a in _ancestors(key)):
                    cov.walked_roots.add(_share_root(key))
        cov.walked_roots |= roots

        # ShareFinder stops part-way through a server whose share mapped to a DFS path
        # already taken.
        listed: set[str] = set()
        for share in shares:
            listed |= _servers(share, share_level=False)
        for run in runs:
            for server in run.dfs_skipped:
                listed.discard(_server_host(_share_root(location_key(server))) or "")
        cov.discovered_hosts |= listed
        if walks:
            cov.walked_hosts |= listed
    cov.incomplete = [r.source for r in current.runs if is_incomplete(r)]
    warnings = [
        f"{label} names both a complete and an incomplete Snaffler run (a "
        "Snaffler log and a SnaffleMap JSONL made from another log of that "
        "name?); baseline findings they could explain are reported unverified"
        for label, runs in runs_of.items()
        if len({is_incomplete(run) for run in runs}) > 1
    ]
    return cov, warnings
