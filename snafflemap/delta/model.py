"""The result of a delta."""

from __future__ import annotations

import enum
from collections import Counter
from dataclasses import dataclass, field

from snafflemap.models import Finding


class DeltaStatus(enum.StrEnum):
    NEW = "new"
    PERSISTED = "persisted"
    ESCALATED = "escalated"
    CHANGED = "changed"
    RESOLVED = "resolved"
    UNVERIFIED = "unverified"


#: Of baseline findings absent from the current set.
GONE_STATUSES = (DeltaStatus.RESOLVED, DeltaStatus.UNVERIFIED)


@dataclass(frozen=True, kw_only=True)
class GoneFinding:
    """A baseline finding absent from the current set.

    *status* is ``resolved`` or ``unverified``; *reason* says why it is unverified.
    """

    finding: Finding
    status: DeltaStatus
    reason: str | None = None


@dataclass
class DeltaResult:
    """The delta of a current set against a baseline.

    *statuses*: the status of every current finding, by finding_id; *changes*: for
    escalated and changed findings, the fingerprint facts that differ; *gone*: baseline
    findings absent now, in baseline order; *warnings*: why the delta may be less
    certain than it looks.
    """

    statuses: dict[str, DeltaStatus]
    changes: dict[str, tuple[str, ...]]
    gone: list[GoneFinding]
    warnings: list[str] = field(default_factory=list)

    def counts(self) -> Counter[DeltaStatus]:
        counts = Counter(self.statuses.values())
        counts.update(g.status for g in self.gone)
        return counts

    def summary(self) -> str:
        """One line, e.g. ``Delta: +2 new · 1 escalated · ... · 0 unverified``."""
        c = self.counts()
        return (
            f"Delta: +{c[DeltaStatus.NEW]} new · {c[DeltaStatus.ESCALATED]} escalated"
            f" · {c[DeltaStatus.CHANGED]} changed · {c[DeltaStatus.PERSISTED]} persisted"
            f" · {c[DeltaStatus.RESOLVED]} resolved"
            f" · {c[DeltaStatus.UNVERIFIED]} unverified"
        )
