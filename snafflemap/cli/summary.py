"""What the command says about the inputs, the results, the mirror and DFS
namespaces.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence

import click

from snafflemap.cli.console import Console, safe
from snafflemap.delta import GONE_STATUSES, GoneFinding
from snafflemap.mirror import MAX_SIZE_TO_SNAFFLE
from snafflemap.models import FileResult, Finding, ResultSet, RunInfo, Severity
from snafflemap.suppress import Suppression, drop_suppressed
from snafflemap.text import plural

_SEVERITY_COLOURS = {
    Severity.BLACK: "magenta",
    Severity.RED: "red",
    Severity.YELLOW: "yellow",
    Severity.GREEN: "green",
    Severity.GRAY: "bright_black",
}


def _run_summary(run: RunInfo, warning_count: int) -> str | None:
    """One line on what went wrong reading an input, or ``None``."""
    parts = []
    if run.fatal:
        reason = run.fatal[0].partition("\n")[0]
        parts.append(f"Snaffler aborted: {safe(reason)}")
    elif run.completed is False:
        parts.append("the Snaffler run did not finish")
    if run.skipped_lines:
        parts.append(plural(run.skipped_lines, "unreadable result") + " skipped")
    if run.unrecognized_lines:
        parts.append(plural(run.unrecognized_lines, "unrecognised line"))
    if run.recovered_from_message:
        parts.append(
            plural(run.recovered_from_message, "result") + " read from message text"
        )
    if warning_count:
        shows = "it" if warning_count == 1 else "them"
        parts.append(f"{plural(warning_count, 'warning')} (-v shows {shows})")
    return "; ".join(parts) or None


def report_input(rs: ResultSet, out: Console) -> None:
    """The parse summary of one input; its warnings with ``-v``."""
    warnings = rs.warnings or []
    for warning in warnings:
        out.detail(f"  Warning: {warning}")
    for run in rs.runs:
        summary = _run_summary(run, 0 if out.verbose else len(warnings))
        if summary is not None:
            # The line above names the input; its runs only need telling apart.
            source = f"{safe(run.source)}: " if len(rs.runs) > 1 else ""
            out.info(f"  {source}{summary}")


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def dfs_namespace_hosts(findings: Sequence[Finding]) -> dict[str, int]:
    """Hosts that look like a domain-based DFS namespace, with how many findings each
    has.

    With no ``-n``/``-i`` targets Snaffler reports every share reached through DFS as
    ``\\\\<domain>\\<namespace>\\...`` instead of the file server's
    ``\\\\server\\share`` (SnaffCon.cs:108-114, ShareFinder.cs:131-147). A host is taken
    for such a namespace when it is the DNS domain of another host in the same results
    (``corp.local`` beside ``fs01.corp.local``).
    """
    domains: set[str] = set()
    for host in {f.hostname.lower() for f in findings if f.hostname}:
        labels = host.split(".")
        if len(labels) > 2 and not _is_ip(host):
            domains.update(".".join(labels[i:]) for i in range(1, len(labels) - 1))
    counts: dict[str, int] = {}
    for f in findings:
        host = f.hostname.lower()
        if host in domains:
            counts[host] = counts.get(host, 0) + 1
    return counts


def report_results(
    out: Console,
    selected: ResultSet,
    suppressed: dict[str, Suppression],
    gone: list[GoneFinding],
    show_suppressed: bool,
    read: int,
) -> None:
    """What was selected, of *read* findings in the inputs."""
    all_selected = selected.all_findings
    hidden = [f for f in all_selected if f.finding_id in suppressed]
    visible = selected if show_suppressed else drop_suppressed(selected, suppressed)
    line = f"\nResults: {plural(visible.total_findings, 'finding')}"
    if visible.files:
        # One file can carry several rule hits.
        line += (
            f"; {plural(len(visible.files), 'file rule hit')} on "
            f"{plural(len(visible.by_file()), 'file')}"
        )
    if hidden:
        line += (
            f" ({len(hidden)} suppressed, shown)"
            if show_suppressed
            else f" (+{len(hidden)} suppressed; --show-suppressed lists them)"
        )
    out.info(line)
    counts = visible.severity_counts
    by_severity = [
        f"{click.style(sev.value, fg=_SEVERITY_COLOURS[sev])} {counts[sev]}"
        for sev in Severity
        if counts.get(sev)
    ]
    if by_severity:
        out.info("  " + "   ".join(by_severity))
    if read and not all_selected and not gone:
        out.info(
            f"  The filters dropped every finding ({plural(read, 'finding')} read)."
        )
    for f in hidden:
        out.detail(f"  Suppressed: {f.path} ({suppressed[f.finding_id].label})")
    if gone:
        by_status = {s: sum(g.status == s for g in gone) for s in GONE_STATUSES}
        out.info(
            "Gone since baseline: "
            + ", ".join(f"{n} {s}" for s, n in by_status.items() if n)
        )
        for g in gone:
            if g.reason:
                out.detail(f"  Unverified: {g.finding.path} ({g.reason})")


def report_dfs(out: Console, findings: Sequence[Finding]) -> None:
    """How many findings reached through DFS were attributed to their file server,
    and a note naming the hosts that look like DFS namespaces whose mapping the
    log does not show.
    """
    resolved = sum(f.via_dfs for f in findings)
    if resolved:
        out.info(
            f"DFS: {plural(resolved, 'finding')} reached through DFS namespaces; "
            "the file servers come from the log's debug-level 'Matched host path' "
            "lines"
        )
    namespaces = dfs_namespace_hosts(findings)
    if namespaces:
        listed = ", ".join(
            f"\\\\{safe(h)} ({n})" for h, n in sorted(namespaces.items())
        )
        out.info(
            f"Note: findings under {listed} look like DFS namespace paths, which "
            "name the domain instead of the file server. Host filters match the "
            "domain name, and a Snaffler run targeted with -n reports the same "
            "files under other ids. Snaffler logs the file servers only with -v debug."
        )


def report_mirror(
    out: Console, mirror_dir: str, files: Sequence[FileResult], mirror: dict
) -> None:
    """How many file findings have a copy in the mirror, and how many that Snaffler
    would have copied with its default ``-l`` have none.
    """
    missing = sum(
        f.can_read and f.file_size <= MAX_SIZE_TO_SNAFFLE and f.finding_id not in mirror
        for f in files
    )
    line = (
        f"Mirror: {len(mirror)} of {plural(len(files), 'file finding')} "
        f"copied in {safe(mirror_dir)}"
    )
    if missing:
        line += (
            f"; {missing} readable file(s) under Snaffler's default 10 MB -l limit "
            "have no copy"
        )
    out.info(line)
