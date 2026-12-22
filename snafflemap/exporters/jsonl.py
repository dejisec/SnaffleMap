"""JSONL export: a meta header, then one finding per line.

The record format is specified in :mod:`snafflemap.input.jsonl`, which reads it back.
JSONL is the raw machine baseline: it is never redacted.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from snafflemap.analysis.models import Enrichment
from snafflemap.delta import GoneFinding
from snafflemap.exporters.text import iso_utc
from snafflemap.input.jsonl import GONE_TYPE
from snafflemap.models import (
    JSONL_SCHEMA,
    DirResult,
    FileResult,
    Finding,
    ResultSet,
    ShareResult,
)
from snafflemap.provenance import Provenance
from snafflemap.suppress import Suppression

#: Raw in JSON strings these are legal, but ``str.splitlines`` and other
#: line-oriented readers split on them.
_LINE_BREAKS = str.maketrans(
    {"\u2028": "\\u2028", "\u2029": "\\u2029", "\x85": "\\u0085"}
)


def _iso(value: datetime | None) -> str | None:
    return iso_utc(value) if value is not None else None


def _common(finding: Finding) -> dict:
    return {
        "id": finding.finding_id,
        "type": finding.kind,
        "severity": finding.severity.value,
        "hostname": finding.hostname,
        "share_name": finding.share_name,
        "dfs_namespace": finding.dfs_namespace,
        "dfs_target": finding.dfs_target,
        "scanner": finding.scanner,
        "found_at": _iso(finding.found_at),
        "sources": [
            {"file": s.file, "line": s.line, "scanner": s.scanner}
            for s in finding.sources
        ],
    }


def _file_record(fr: FileResult) -> dict:
    return {
        **_common(fr),
        "rule_name": fr.rule_name,
        "rule_pattern": fr.rule_pattern,
        "can_read": fr.can_read,
        "can_write": fr.can_write,
        "can_modify": fr.can_modify,
        "file_size": fr.file_size,
        "size_exact": fr.size_exact,
        "path_uncertain": fr.path_uncertain,
        "modified_date": iso_utc(fr.modified_date),
        "file_path": fr.file_path,
        "alt_path": fr.alt_path,
        "extension": fr.extension,
        "effective_extension": fr.effective_extension,
        "match_context": fr.match_context,
        "context": fr.context,
        "context_escaped": fr.context_escaped,
        "match_text": fr.match_text,
    }


def _share_record(sr: ShareResult) -> dict:
    return {
        **_common(sr),
        "share_path": sr.share_path,
        "can_read": sr.can_read,
        "can_write": sr.can_write,
        "can_modify": sr.can_modify,
        "comment": sr.comment,
    }


def _dir_record(dr: DirResult) -> dict:
    return {**_common(dr), "dir_path": dr.dir_path}


def _enrichment_block(enr: Enrichment) -> dict[str, Any]:
    return {
        "score": {
            "value": enr.score.value,
            "tier": enr.score.tier,
            "breakdown": [[name, pts] for name, pts in enr.score.breakdown],
        },
        "detectors": [
            {
                "id": h.id,
                "label": h.label,
                "category": h.category,
                "why": h.why,
                "action": h.action,
                "signal": h.signal,
                "confidence": h.confidence,
                "crackable": h.crackable,
                "usable": h.usable,
                "notes": list(h.notes),
                "remediation": h.remediation,
            }
            for h in enr.detectors
        ],
        "credentials": [
            {
                "type": c.type,
                "username": c.username,
                "secret": c.secret,
                "crackable": c.crackable,
                "usable": c.usable,
                "extractor": c.extractor,
                "note": c.note,
            }
            for c in enr.credentials
        ],
    }


def _record(finding: Finding) -> dict:
    match finding:
        case FileResult():
            return _file_record(finding)
        case ShareResult():
            return _share_record(finding)
        case DirResult():
            return _dir_record(finding)
    raise TypeError(f"not a finding: {finding!r}")


def export(
    result_set: ResultSet,
    path: str | Path,
    *,
    enrichment: Mapping[str, Enrichment] | None = None,
    delta: Mapping[str, str] | None = None,
    gone: Sequence[GoneFinding] = (),
    suppressed: Mapping[str, Suppression] | None = None,
    mirror: Mapping[str, Path] | None = None,
    provenance: Provenance | None = None,
) -> None:
    """Write the meta header (*provenance*, with ``redaction`` always ``none``), then
    each finding as one JSON object per line (UTF-8; lone surrogates from
    undecodable file names escaped as ``\\udcXX``).

    *enrichment* adds an ``enrichment`` block; *delta* (id -> status) a ``delta_status``
    field; *suppressed* (id -> matching suppression) ``suppressed``; *mirror* (id ->
    local copy, ``--mirror-dir``) ``mirror_path``. *gone* (``--delta``: baseline
    findings absent now) is written after the findings as records of their own type,
    never read back as current findings::

        {"type": "gone", "delta_status": "resolved" | "unverified",
         "reason": <why unverified, or null>, "finding": <finding record>}

    When the file is the next run's ``--delta`` baseline, its ``unverified`` findings
    (not seen, but not shown to be gone) are baseline findings again; ``resolved`` ones
    are not.
    """
    path = Path(path)

    def decorate(record: dict, finding: Finding) -> dict:
        fid = finding.finding_id
        if enrichment is not None:
            enr = enrichment.get(fid)
            if enr is not None:
                record["enrichment"] = _enrichment_block(enr)
        if delta is not None and fid in delta:
            record["delta_status"] = str(delta[fid])
        if suppressed and fid in suppressed:
            record["suppressed"] = suppressed[fid].to_record()
        if mirror and fid in mirror:
            record["mirror_path"] = str(mirror[fid])
        return record

    def write(record: dict) -> None:
        f.write(json.dumps(record, ensure_ascii=False).translate(_LINE_BREAKS) + "\n")

    meta = (provenance or Provenance.now()).to_record()
    meta["redaction"] = "none"
    with path.open("w", encoding="utf-8", errors="backslashreplace", newline="\n") as f:
        write({"type": "meta", "schema": JSONL_SCHEMA, **meta})
        for finding in result_set.all_findings:
            write(decorate(_record(finding), finding))
        for g in gone:
            record = {
                "type": GONE_TYPE,
                "delta_status": str(g.status),
                "reason": g.reason,
                "finding": _record(g.finding),
            }
            if suppressed and g.finding.finding_id in suppressed:
                record["suppressed"] = suppressed[g.finding.finding_id].to_record()
            write(record)
