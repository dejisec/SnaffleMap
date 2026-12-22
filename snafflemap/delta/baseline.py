"""Loading the ``--delta`` baseline."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field

from snafflemap.delta.model import DeltaStatus
from snafflemap.input import ParseError, parse_iter
from snafflemap.input.decode import decode_input, read_input
from snafflemap.input.jsonl import iter_gone, jsonl_header, jsonl_records
from snafflemap.merge import merge
from snafflemap.models import DirResult, FileResult, Finding, ResultSet, ShareResult

_FINDING_TYPES = (FileResult.kind, ShareResult.kind, DirResult.kind)

_MAX_LISTED_IDS = 5


class BaselineError(ValueError):
    """The ``--delta`` baseline cannot be read or is not a valid JSONL v2 file."""


@dataclass
class Baseline:
    """A loaded baseline: its findings by (recomputed) finding_id, in file order, and
    what was wrong with it but did not prevent loading.
    """

    source: str
    findings: Mapping[str, Finding]
    warnings: list[str] = field(default_factory=list)


def _stored_ids(text: str, source: str) -> Iterator[str | None]:
    """The ``id`` of every finding record, ``None`` where it has none."""
    for _, raw in jsonl_records(text, source):
        rec = json.loads(raw)
        if rec.get("type") not in _FINDING_TYPES:
            continue
        stored = rec.get("id")
        yield stored if isinstance(stored, str) else None


def load_baseline(path: str | os.PathLike[str]) -> Baseline:
    """Load a SnaffleMap JSONL baseline strictly.

    The header must name the current schema (:data:`snafflemap.models.JSONL_SCHEMA`) and
    every finding record must carry every field with the right type; otherwise
    :class:`BaselineError` says what and where. Identities are recomputed from the
    record fields: a record whose stored ``id`` differs (edited by hand, or written by
    another identity version) is reported in :attr:`Baseline.warnings` and matched by
    the recomputed id. Records of the same finding are merged as inputs are.

    The ``unverified`` gone records of a delta run's JSONL are baseline findings again,
    so chained deltas keep them until a run covers where they were; ``resolved`` ones
    are dropped. A baseline exported with a filter query holds only what the query
    selected; a warning names the query.
    """
    label = os.fspath(path)
    try:
        data = read_input(path)
        stream = parse_iter(path, data=data, format="jsonl", strict=True)
        found = list(stream)
        text = decode_input(data).text
        found.extend(
            f
            for status, f in iter_gone(text, label)
            if status == DeltaStatus.UNVERIFIED
        )
    except ParseError as exc:
        raise BaselineError(f"invalid baseline: {exc}") from exc

    merged = merge([ResultSet.from_findings(found)])
    findings = {f.finding_id: f for f in merged.all_findings}
    warnings = list(stream.warnings)
    query = jsonl_header(text).get("query")
    if isinstance(query, str) and query:
        warnings.append(
            f"{label} was exported with the query {query!r} and holds only the "
            "findings it selected; current findings outside it show as new"
        )
    stored = list(_stored_ids(text, label))
    mismatched = [s for s in stored if s not in findings]
    if mismatched:
        shown = ", ".join(s or "(none)" for s in mismatched[:_MAX_LISTED_IDS])
        more = len(mismatched) - _MAX_LISTED_IDS
        warnings.append(
            f"{label}: {len(mismatched)} record(s) carry an id that does not "
            f"match their fields ({shown}{f', +{more} more' if more > 0 else ''}); "
            "they are compared by the id recomputed from their fields"
        )
    if not findings:
        warnings.append(f"{label}: the baseline holds no findings")
    return Baseline(source=label, findings=findings, warnings=warnings)
