"""Findings as rows of the tabular formats."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from snafflemap.analysis.models import Enrichment
from snafflemap.delta import GoneFinding
from snafflemap.models import Finding, ResultSet, Severity
from snafflemap.suppress import Suppression


@dataclass(frozen=True, kw_only=True)
class Row:
    """A finding with what the tabular formats show beside it: its *enrichment*, its
    *delta_status* (``""`` without ``--delta``), the *delta_reason* of an
    unverified gone finding, and the label of the suppression that matched it
    (``""`` for none).
    """

    finding: Finding
    enrichment: Enrichment | None
    delta_status: str = ""
    delta_reason: str = ""
    suppressed: str = ""

    @property
    def score(self) -> str:
        if self.enrichment is None:
            return ""
        return f"{self.enrichment.score.value} {self.enrichment.score.tier}"

    @property
    def detectors(self) -> str:
        if self.enrichment is None:
            return ""
        return ";".join(h.id for h in self.enrichment.detectors)

    @property
    def status(self) -> str:
        parts = [self.delta_status] if self.delta_status else []
        if self.delta_reason:
            parts.append(f"({self.delta_reason})")
        if self.suppressed:
            parts.append(f"suppressed: {self.suppressed}")
        return " ".join(parts)


def rows(
    result_set: ResultSet,
    *,
    enrichment: Mapping[str, Enrichment],
    delta: Mapping[str, str] | None,
    suppressed: Mapping[str, Suppression],
    gone: Sequence[GoneFinding] = (),
) -> tuple[list[Row], list[Row]]:
    """A :class:`Row` for every current finding (files, shares, dirs, each in the
    order given), then for every *gone* baseline finding.
    """

    def row(f: Finding, status: str = "", reason: str = "") -> Row:
        hit = suppressed.get(f.finding_id)
        return Row(
            finding=f,
            enrichment=enrichment.get(f.finding_id),
            delta_status=status,
            delta_reason=reason,
            suppressed=hit.label if hit is not None else "",
        )

    current = [
        row(f, (delta or {}).get(f.finding_id, "")) for f in result_set.all_findings
    ]
    return current, [row(g.finding, str(g.status), g.reason or "") for g in gone]


def by_severity(items: Sequence[Row]) -> list[tuple[Severity, list[Row]]]:
    """*items* grouped by severity in Snaffler's order (ClassifierRule.cs:71-78),
    keeping their order within a group; severities without rows are left out.
    """
    groups = {sev: [r for r in items if r.finding.severity is sev] for sev in Severity}
    return [
        (sev, group)
        for sev, group in sorted(groups.items(), key=lambda kv: kv[0].sort_key)
        if group
    ]
