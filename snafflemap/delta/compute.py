"""Classifying the current findings against a baseline."""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from snafflemap.delta.baseline import Baseline
from snafflemap.delta.coverage import is_incomplete, run_coverage
from snafflemap.delta.fingerprint import changed_facts, classify_change
from snafflemap.delta.model import DeltaResult, DeltaStatus, GoneFinding
from snafflemap.merge import merge
from snafflemap.models import Finding, ResultSet, RunInfo


def _unc_hosts(findings: Iterable[Finding]) -> set[str]:
    return {f.hostname for f in findings if f.path.startswith("\\\\") and f.hostname}


def _host_form_warnings(
    current: Iterable[Finding], absent: Iterable[Finding]
) -> list[str]:
    """A host the baseline names one way (``FS01``) and this scan another
    (``FS01.corp.local``): ids hash the path as logged, so every finding on it
    shows as gone and new. Nothing proves the names are one machine, hence a
    warning.
    """
    now = _unc_hosts(current)
    now_lower = {h.lower() for h in now}
    by_label: dict[str, list[str]] = {}
    for host in sorted(now):
        by_label.setdefault(host.split(".")[0].lower(), []).append(host)
    warnings: list[str] = []
    for old in sorted(_unc_hosts(absent)):
        if old.lower() in now_lower:
            continue
        others = [h for h in by_label.get(old.split(".")[0].lower(), []) if h != old]
        if others:
            warnings.append(
                f"the baseline names host {old}, this scan {others[0]}: finding "
                "ids include the host name as Snaffler logged it, so their "
                "findings show as gone and new; scan with the same host names "
                "(-n with the FQDNs that domain discovery reports)"
            )
    return warnings


def _run_warnings(runs: Iterable[RunInfo], any_gone: bool) -> list[str]:
    warnings: list[str] = []
    for run in runs:
        if is_incomplete(run):
            why = (
                f"it logged [Fatal]: {run.fatal[0].splitlines()[0]}"
                if run.fatal
                else "it has no end-of-run marker (killed or still running?)"
            )
            warnings.append(
                f"{run.source} is an incomplete Snaffler run ({why}); baseline "
                "findings missing from it are reported unverified, not resolved"
            )
        # A SnaffleMap JSONL is no Snaffler run: the runs its header records follow it
        # in *runs*.
        elif run.completed is None and run.format != "jsonl" and any_gone:
            warnings.append(
                f"cannot tell whether {run.source} is a complete Snaffler run; "
                "baseline findings missing from where it scanned are reported "
                "resolved"
            )
    return warnings


def _match(
    current: Iterable[Finding], baseline: Mapping[str, Finding]
) -> dict[str, Finding]:
    """The baseline finding of each current one that has one, by current finding_id.

    A finding matches by finding_id first, else by :attr:`Finding.server_id`, so that a
    share reached through DFS in one run (``\\\\corp.local\\ns\\data``, its mapping
    known from a debug log) and through its file server in the other
    (``\\\\fs01\\data``, a run targeted with ``-n``) is one finding. Each baseline
    finding matches at most one current finding.
    """
    pending = list(current)
    matches = {
        f.finding_id: baseline[f.finding_id]
        for f in pending
        if f.finding_id in baseline
    }
    taken = set(matches)
    by_server: dict[str, Finding] = {}
    for fid, old in baseline.items():
        if fid not in taken:
            by_server.setdefault(old.server_id, old)
    for f in pending:
        if f.finding_id in matches:
            continue
        old = by_server.pop(f.server_id, None)
        if old is not None:
            matches[f.finding_id] = old
    return matches


def compute_delta(current: ResultSet, baseline: Baseline) -> DeltaResult:
    """Classify *current* against *baseline* (see the package docstring).

    *current* must be the full set, before any user filter, with the :class:`RunInfo` of
    its inputs.
    """
    # Folds the duplicate records of one finding (a share's rule and ShareFinder
    # records) a single parse returns; idempotent on a merged set.
    current = merge([current])
    statuses: dict[str, DeltaStatus] = {}
    changes: dict[str, tuple[str, ...]] = {}
    current_findings = current.all_findings
    matches = _match(current_findings, baseline.findings)
    for f in current_findings:
        fid = f.finding_id
        old = matches.get(fid)
        if old is None:
            statuses[fid] = DeltaStatus.NEW
            continue
        changed = changed_facts(old, f)
        statuses[fid] = classify_change(old, f, changed)
        if changed:
            changes[fid] = changed

    matched = {old.finding_id for old in matches.values()}
    absent = [f for fid, f in baseline.findings.items() if fid not in matched]
    cov, label_warnings = run_coverage(current)
    gone: list[GoneFinding] = []
    for f in absent:
        if cov.explains(f):
            gone.append(GoneFinding(finding=f, status=DeltaStatus.RESOLVED))
            continue
        gone.append(
            GoneFinding(finding=f, status=DeltaStatus.UNVERIFIED, reason=cov.reason(f))
        )
    return DeltaResult(
        statuses=statuses,
        changes=changes,
        gone=gone,
        warnings=[
            *_run_warnings(current.runs, bool(absent)),
            *label_warnings,
            *_host_form_warnings(current_findings, absent),
        ],
    )
