"""Run classification, credential extraction and scoring over a result set."""

from __future__ import annotations

from datetime import UTC, datetime

from snafflemap.analysis.classify import classify
from snafflemap.analysis.credentials import extract_credentials
from snafflemap.analysis.models import Catalog, Enrichment
from snafflemap.analysis.score import as_utc, score
from snafflemap.models import Finding, ResultSet


def run_anchor(result_set: ResultSet) -> datetime | None:
    """The latest time Snaffler reported anything: the newest finding ``found_at``,
    else the newest run start/finish time.
    """
    times = [f.found_at for f in result_set.all_findings if f.found_at is not None]
    if not times:
        times = [
            t for run in result_set.runs for t in (run.started_at, run.finished_at) if t
        ]
    return max(times) if times else None


def analyze(finding: Finding, catalog: Catalog, *, anchor: datetime) -> Enrichment:
    creds = extract_credentials(finding, catalog.extractors)
    hits = classify(finding, catalog, creds)
    return Enrichment(
        detectors=hits,
        credentials=creds,
        score=score(finding, hits, creds, anchor=anchor),
    )


def enrich(
    result_set: ResultSet, catalog: Catalog, *, now: datetime | None = None
) -> dict[str, Enrichment]:
    """Return ``finding_id -> Enrichment`` for every finding, in result-set order.

    Recency is measured from each finding's ``found_at``, so re-rendering an old scan
    gives the same scores. A finding without one uses the run anchor
    (:func:`run_anchor`), then *now* (naive values are taken as UTC), then the current
    time.

    Raises ValueError when two findings share an id: enrichment, the report and delta
    are keyed by id, so merge first (:func:`snafflemap.merge.merge`).
    """
    anchor = run_anchor(result_set) or (as_utc(now) if now else datetime.now(UTC))
    out: dict[str, Enrichment] = {}
    for finding in result_set.all_findings:
        fid = finding.finding_id
        if fid in out:
            raise ValueError(
                f"duplicate finding id {fid} ({finding.path}); merge the result set first"
            )
        out[fid] = analyze(finding, catalog, anchor=anchor)
    return out
