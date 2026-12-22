"""Delta v2: what changed between a baseline JSONL and the current findings.

Only what Snaffler observed is compared, never SnaffleMap's own score, tier or recency,
which move with the catalog and the clock. Each finding has a *fingerprint* of Snaffler
facts:

* file: triage, R flag, size, last-write time (to the second: TSV and plain logs print
  ``{date:u}``), SHA-256 of the raw context (as the text logs print it) and the rule
  pattern;
* share: triage, R and W flags and the comment;
* directory: triage.

A size read from a plain log is BytesToString-rounded, and a TSV log drops the share
comment, so those are compared only as far as both sides know them.

Statuses of current findings, by finding_id:

* ``new``: not in the baseline;
* ``escalated``: Snaffler's triage rose or the R flag was gained;
* ``changed``: another fingerprint fact differs;
* ``persisted``: the fingerprint is unchanged.

Baseline findings absent now are returned separately as :class:`GoneFinding` records:

* ``resolved``: a complete current run covered where it was: it walked a root holding it
  (a share it listed, each DFS folder being one, or an ``-i`` target), or ShareFinder
  listed its server's shares and no longer lists its share;
* ``unverified``: no complete run did (the run was scoped elsewhere, aborted, or ended
  with ``[Fatal]``), so its absence proves nothing.

The delta must be computed on the full parsed set: findings the user's filters drop are
still present and must not count as resolved.
"""

from __future__ import annotations

from snafflemap.delta.baseline import Baseline, BaselineError, load_baseline
from snafflemap.delta.compute import compute_delta
from snafflemap.delta.model import GONE_STATUSES, DeltaResult, DeltaStatus, GoneFinding

__all__ = [
    "Baseline",
    "BaselineError",
    "DeltaResult",
    "DeltaStatus",
    "GONE_STATUSES",
    "GoneFinding",
    "compute_delta",
    "load_baseline",
]
