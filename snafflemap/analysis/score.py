"""Exploitability score (0-100) and tier for one finding.

The score is the sum of:

* **triage**: Snaffler's own triage, Black 30 / Red 20 / Yellow 10 / Green 4 / Gray 0;
* **detector**: the weight of the strongest detector hit (0-100, built-ins stay at or
  below 30 plus an analyzer bonus);
* **exploitability**, the best of: a usable credential (a plaintext password, a complete
  unencrypted key) +40, usable material (hashes for pass-the-hash, a keytab, a readable
  admin share) +30, material that needs offline cracking +12;
* **share write**: +5 for a share Snaffler reported writable (today it only ever reports
  read access: ShareFinder.cs:166-170 hard-codes the write flags, and file results only
  assess read, FileResult.cs:21-31);
* **recency** of the file's modification time relative to when Snaffler found it: under
  30 days +5, under 365 days +2. A modification time after the scan (clock skew) counts
  as age 0;

then raised to the triage floor (Black at least 50 = High, Red at least 25 = Medium) and
capped at 100. Every point, floor and cap included, is a ``(reason, points)`` entry of
the breakdown, so it sums to the value. Tiers: Critical >= 75, High >= 50, Medium >= 25,
else Low.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from snafflemap.analysis.models import Credential, DetectorHit, Score
from snafflemap.models import FileResult, Finding, Severity, ShareResult

TRIAGE_POINTS: dict[Severity, int] = {
    Severity.BLACK: 30,
    Severity.RED: 20,
    Severity.YELLOW: 10,
    Severity.GREEN: 4,
    Severity.GRAY: 0,
}
TRIAGE_FLOOR: dict[Severity, int] = {Severity.BLACK: 50, Severity.RED: 25}
USABLE_CREDENTIAL_POINTS = 40
USABLE_POINTS = 30
CRACKABLE_POINTS = 12
SHARE_WRITE_POINTS = 5
RECENCY_POINTS: tuple[tuple[timedelta, int, str], ...] = (
    (timedelta(days=30), 5, "recency:<30d"),
    (timedelta(days=365), 2, "recency:<365d"),
)
TIERS: tuple[tuple[int, str], ...] = (
    (75, "Critical"),
    (50, "High"),
    (25, "Medium"),
    (0, "Low"),
)
TIER_NAMES: tuple[str, ...] = tuple(name for _, name in TIERS)


def tier_for(value: int) -> str:
    for threshold, name in TIERS:
        if value >= threshold:
            return name
    return TIERS[-1][1]


def as_utc(moment: datetime) -> datetime:
    """*moment* in UTC; a naive value is taken to be UTC."""
    if moment.utcoffset() is None:
        return moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC)


def _exploitability(
    hits: tuple[DetectorHit, ...], creds: tuple[Credential, ...]
) -> tuple[str, int] | None:
    if any(c.usable for c in creds):
        return ("credential:usable", USABLE_CREDENTIAL_POINTS)
    if any(h.usable for h in hits):
        return ("material:usable", USABLE_POINTS)
    if any(h.crackable for h in hits) or any(c.crackable for c in creds):
        return ("material:crackable", CRACKABLE_POINTS)
    return None


def _recency(modified: datetime, anchor: datetime) -> tuple[str, int] | None:
    age = max(as_utc(anchor) - modified, timedelta(0))
    for limit, points, label in RECENCY_POINTS:
        if age < limit:
            return (label, points)
    return None


def score(
    finding: Finding,
    hits: tuple[DetectorHit, ...],
    creds: tuple[Credential, ...],
    *,
    anchor: datetime,
) -> Score:
    """Score *finding* from its detector *hits* and credentials *creds*.

    *anchor* is the time recency is measured from when the finding has no ``found_at``.
    """
    breakdown: list[tuple[str, int]] = []
    triage = TRIAGE_POINTS[finding.severity]
    if triage:
        breakdown.append((f"triage:{finding.severity.value}", triage))
    if hits:
        best = max(hits, key=lambda h: h.weight)
        if best.weight:
            label = f"detector:{best.id}"
            if best.weight_reason:
                label += f"[{best.weight_reason}]"
            breakdown.append((label, best.weight))
    if exploit := _exploitability(hits, creds):
        breakdown.append(exploit)
    if isinstance(finding, ShareResult) and finding.can_write:
        breakdown.append(("share:writable", SHARE_WRITE_POINTS))
    if isinstance(finding, FileResult):
        recency = _recency(finding.modified_date, finding.found_at or anchor)
        if recency:
            breakdown.append(recency)

    total = sum(points for _, points in breakdown)
    floor = TRIAGE_FLOOR.get(finding.severity, 0)
    if total < floor:
        breakdown.append((f"floor:{finding.severity.value}", floor - total))
        total = floor
    if total > 100:
        breakdown.append(("cap:100", 100 - total))
        total = 100
    return Score(value=total, tier=tier_for(total), breakdown=tuple(breakdown))
