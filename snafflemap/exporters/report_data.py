"""The data model of the interactive HTML report (:mod:`snafflemap.exporters.report`).

The report is one HTML file: the CSS and the JS application
(``templates/report/``) inlined, and the data in a
``<script id="sm-data" type="application/json">`` element that the
application parses (``SMData.buildModel`` in ``js/data.js``). This docstring
is the contract of that data, schema :data:`REPORT_SCHEMA`.

Top level
---------
``schema``
    ``"snafflemap-report/3"``. Version 3 moved each record's ``sources`` and
    ``rule_pattern`` into the ``source_files`` and ``patterns`` tables
    and added ``can_modify`` and ``mirror.sha256``.
``report_id``
    Namespace of the browser's saved triage, suppressions and views
    (localStorage keys ``snafflemap-<kind>-<report_id>``) and the
    ``report_id`` of triage sidecars. ``--report-id`` when given, else
    :func:`default_report_id`, derived from the content of the inputs.
``report_name``
    The display name (``-n``, else the first input's stem); the page title.
``generated_at``
    UTC, ISO 8601 with ``Z``. ``tool_version``: SnaffleMap's version.
    The application reads these two, ``query`` and ``redaction``;
    ``provenance`` repeats them as the record of the run, shown as is.
``provenance``
    :meth:`snafflemap.provenance.Provenance.to_record`: the inputs (path,
    SHA-256, size, format, encoding, completed), the runs Snaffler made
    (``runs[]``: scanner, start/finish, segments, completed, fatal messages,
    errors, skipped lines, tree walks, DFS targets), the canonical filter
    query, how many selected findings are suppressed, the redaction mode and
    the detector catalog with its hash.
``query``
    The CLI's effective filter query (canonical form, ``""`` for none),
    redacted per ``redaction`` (:meth:`snafflemap.redact.Redactor.query`).
    Only findings that matched it are embedded; the report shows it as a
    "CLI filter" label, not in the query bar (which starts empty), and its
    ``delta:`` terms decide whether gone rows are listed while the bar has
    none.
``sort``
    The ``--sort`` keys, primary first, ``-`` for descending (e.g.
    ``["severity", "-score"]``). ``findings`` is in this order, files, shares
    and directories interleaved; it is the initial sort.
``redaction``
    The ``--redact`` mode the data was produced with: ``none``, ``partial`` or
    ``full`` (:mod:`snafflemap.redact`). Every context, matched text,
    credential, analyzer note and action below is already redacted
    accordingly; operator text (``triage`` notes, suppression reasons) is
    embedded as written.
``mirror``
    ``null`` without ``--mirror-dir``; else ``{"max_size": 10000000,
    "copies": N}``: Snaffler's default ``-l`` (``MaxSizeToSnaffle``,
    Options.cs:123-124), above which it does not copy a file, and how many
    findings have a copy. A readable file within ``max_size`` without a
    ``mirror`` entry was expected in the mirror but is not there.
``triage``
    The ``--triage`` sidecar's entries (finding id -> entry,
    ``snafflemap-triage/2``, :mod:`snafflemap.triage`), ``{}`` without one.
``suppressions``
    The suppression records of ``--triage``/``--suppress`` (kind, value,
    reason, created_at).
``detectors``
    Detector id -> ``{"label", "category", "why", "remediation"?}`` for every
    detector that fired on an embedded finding.
``source_files``
    Every input file a finding was read from, once: the paths of
    ``provenance.inputs`` first, in that order (so an index below
    ``len(provenance.inputs)`` is also an index into it), then any other file
    named by a finding's sources (the Snaffler logs a SnaffleMap JSONL input
    was built from), in first-seen order. Records' ``sources`` index it.
``patterns``
    Every distinct rule pattern of the embedded file findings, once, in
    first-seen order; records' ``rule_pattern`` indexes it. A table of
    patterns, not a rule -> pattern map: one rule has many patterns and the
    record's is the one it matched with (``MatchedStrings[0]``).
``views?``
    Saved query views ``[{"name", "q"}]``. Only in a copy written by the
    report's own "Save HTML", which also replaces ``triage`` and
    ``suppressions`` with the browser's state at that moment (and adds
    ``saved_at``); never written by SnaffleMap.
``findings``
    The selected findings, suppressed ones included (flagged), in ``sort``
    order. Record layout below.
``gone``
    With ``--delta``: the baseline findings that are gone now and that the
    query selected, as finding records whose ``delta`` is ``resolved``, plus
    ``reason`` (why the absence is unverified, when it is). ``[]`` otherwise.

Finding records
---------------
Keys marked ``?`` are left out when they have their default (null, ``""``,
``[]``; ``false`` for flags; ``SMData.buildModel`` restores them); the
others are always present. All times are UTC, ISO 8601 with ``Z``. Keys are
short because every finding repeats them, and are the names the report's query
language and UI use; JSONL keeps the model's field names.

Every type:

``id``
    The finding id (identity v2), the key of triage and delta.
``type``
    ``file``, ``share`` or ``dir``. ``severity``: Black, Red, Yellow, Green
    or Gray.
``path``
    The path Snaffler reported (for an SCCM ContentLib hit, the FileLib blob).
``alt_path?``
    The SCCM original name Snaffler classified the blob by (``#_as_#``,
    FileClassifier.cs:48-63). The logical path, which path queries and path
    suppressions match and sorts use, is ``alt_path`` when present, else
    ``path``; it is not repeated in the data.
``name``
    The final component of the logical path.
``host``, ``share``
    UNC host and share of the file server (``share`` is ``""`` for a local
    path). For a finding reached through a DFS namespace whose mapping the log
    shows, these are the file server's, not the namespace's.
``server_path?``, ``dfs_namespace?``, ``dfs_target?``
    Only for a DFS-reached finding: ``path`` on the file server, and the
    namespace path and ``\\\\server\\share`` it resolved to (ShareFinder.cs:
    131-147).
``found?``
    When Snaffler logged the finding.
``sources``
    ``[[file, line, scanner], ...]``, one per input record merged into the
    finding: ``file`` indexes ``source_files``, ``line`` is the 1-based line
    or null when the reader cannot tell, ``scanner`` the ``DOMAIN\\user@HOST``
    that logged it or null.
``can_read?``
    Snaffler's R flag. Files only ever carry R (FileResult.cs:22-31).
``score``, ``tier``
    The exploitability score (0-100) and its tier. ``breakdown?``:
    ``[[reason, points], ...]`` summing to ``score``.
``crackable?``
    A detector hit or a credential needs offline cracking (the rule the score
    applies).
``hits?``
    The detectors that fired, primary (highest weight) first:
    ``{"id", "signal", "confidence", "weight", "crackable"?, "usable"?,
    "action", "notes"?, "weight_reason"?}``. ``id`` keys the top-level
    ``detectors`` table; ``action`` is the detector's command rendered for
    this finding, every value shell-quoted and the secret masked per
    ``redaction``.
``credentials?``
    ``{"type", "secret", "username"?, "crackable"?, "usable"?, "extractor",
    "note"?}`` recovered from the context; ``secret`` is masked per
    ``redaction`` (``""`` is a blank password, not a missing one).
``delta?``
    The ``--delta`` status (``new``, ``persisted``, ``escalated``,
    ``changed``; ``resolved``/``unverified`` in ``gone``).
``suppressed?``
    ``{"kind", "value"}`` of the suppression that matches the finding.

Files (``type`` ``file``) add:

``rule``, ``rule_pattern``
    The Snaffler rule, and the index in ``patterns`` of the regex it matched
    with (``MatchedStrings[0]``, a pattern, not the matched text; ``""`` for
    rules without one).
``ext?``
    The extension Snaffler's extension rules see (``.bak`` unwrapped, of the
    logical name).
``size``, ``size_human``, ``size_exact?``
    The size in bytes and as Snaffler's ``BytesToString`` writes it;
    ``size_exact`` is ``false`` when the size was read back from a rounded
    one (``1.2 MB``) and absent when it is exact. ``size_human`` is embedded
    to avoid a second port of ``BytesToString`` and its quirks (``1024kB``,
    SnaffleRunner.cs:518-527) in JS
    (:func:`~snafflemap.exporters.text.human_size`).
``modified``
    The file's last write time.
``path_uncertain?``
    The input did not show unambiguously where the path ends.
``context?``
    The match context, decoded (``Regex.Escape`` undone when Snaffler had
    escaped it) and redacted; under ``full`` a placeholder naming its length.
``context_escaped?``
    ``true`` when Snaffler had ``Regex.Escape``-d the context, ``false``
    when it is known raw, absent when unknown.
``raw_context?``
    The context exactly as Snaffler logged it (redacted), only when it
    cannot be derived: without it the raw context is ``Regex.Escape(context)``
    when ``context_escaped`` is ``true`` and ``context`` otherwise.
    ``Regex.Escape`` writes TAB, LF, FF and CR as ``\\t \\n \\f \\r`` and puts a
    backslash before space and ``# $ ( ) * + . ? [ \\ ^ { |``
    (:func:`snafflemap.dotnet_regex.regex_escape`; ``SMData.regexEscape``).
``match?``
    ``[start, end]`` of the matched text in ``context``, in UTF-16 code units
    (JavaScript string indices); absent when unknown, and always under
    ``full`` redaction.
``group``
    16 hex digits shared by every rule hit on the same file (same logical
    path and machine, :attr:`~snafflemap.models.FileResult.file_key`); also
    the name of the file's ``--evidence-split`` section.
``mirror?``
    The file's copy in Snaffler's ``-m`` mirror: ``{"href", "size"?,
    "size_match"?, "sha256"?}``; ``href`` is a URL-encoded link relative to
    the report's directory, ``size`` the copy's byte count and ``sha256`` its
    SHA-256 (both absent when it cannot be read), and ``size_match`` whether
    that is the logged size (absent when the logged size is not exact). A
    mismatch means the file changed after Snaffler classified it.

Shares add ``can_write?`` and ``can_modify?`` (Snaffler's W and M;
ShareFinder hard-codes them false today, ShareFinder.cs:168-169, so they show
only for logs that set them), ``comment?`` (the share's remark) and
``rule?``, the default share rule a share rule hit came from
(:func:`~snafflemap.models.finding_rule`; the log does not name it).
Directories add nothing.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from snafflemap.analysis.models import Credential, DetectorHit, Enrichment
from snafflemap.delta import GoneFinding
from snafflemap.dotnet_regex import regex_escape
from snafflemap.exporters.match import file_section_id, match_range
from snafflemap.exporters.text import human_size, iso_utc
from snafflemap.exporters.urls import relative_href
from snafflemap.mirror import MAX_SIZE_TO_SNAFFLE
from snafflemap.models import FileResult, Finding, ResultSet, ShareResult, finding_rule
from snafflemap.provenance import InputFile, Provenance
from snafflemap.sorters import SortKey, sort_findings
from snafflemap.suppress import Suppression

#: Described in the module docstring.
REPORT_SCHEMA = "snafflemap-report/3"


def default_report_id(inputs: Sequence[InputFile], finding_ids: Iterable[str]) -> str:
    """The report id when ``--report-id`` is not given: ``sm-`` and 16 hex digits of
    the SHA-256 of the sorted SHA-256 digests of the Snaffler logs behind the
    inputs (of the sorted *finding_ids* when there are none).

    Content, not file names or paths: rendering the same logs again keeps the browser's
    triage wherever they are, and two engagements' ``snaffler.log`` never share it. A
    SnaffleMap JSONL input counts as the Snaffler logs its header names
    (:attr:`~snafflemap.provenance.InputFile.snaffler_logs`), so a report rendered from
    it keeps the id of one rendered from the logs.
    """
    keys = sorted({log.sha256 for i in inputs for log in i.snaffler_logs}) or sorted(
        finding_ids
    )
    digest = hashlib.sha256("\n".join(keys).encode("ascii", "surrogatepass"))
    return f"sm-{digest.hexdigest()[:16]}"


def _utf16(text: str) -> int:
    """The length of *text* in UTF-16 code units (JavaScript's ``length``)."""
    return len(text.encode("utf-16-le", "surrogatepass")) // 2


def match_span(finding: FileResult, *, redaction: str = "none") -> list[int] | None:
    """:func:`~snafflemap.exporters.match.match_range` as ``[start, end]`` in UTF-16
    code units (JavaScript string offsets).
    """
    span = match_range(finding, redaction=redaction)
    if span is None:
        return None
    context = finding.display_context
    start = _utf16(context[: span[0]])
    return [start, start + _utf16(context[span[0] : span[1]])]


def _compact(record: dict[str, Any], required: frozenset[str]) -> dict[str, Any]:
    """*record* without the optional keys whose value is null or empty (booleans that
    default to false are given as :func:`_flag`).
    """
    return {
        k: v
        for k, v in record.items()
        if k in required or not (v is None or v == "" or v == [])
    }


def _flag(value: bool) -> bool | None:
    """``True``, or ``None`` (left out) for a flag that defaults to false."""
    return True if value else None


_REQUIRED = frozenset({"id", "type", "severity", "path", "name", "host", "share"})
_REQUIRED_SCORE = frozenset({"score", "tier"})
_REQUIRED_FILE = frozenset(
    {"rule", "rule_pattern", "size", "size_human", "modified", "group"}
)
_REQUIRED_HIT = frozenset({"id", "signal", "confidence", "weight", "action"})
_REQUIRED_CREDENTIAL = frozenset({"type", "secret", "extractor"})


def _hit(hit: DetectorHit) -> dict[str, Any]:
    return _compact(
        {
            "id": hit.id,
            "signal": hit.signal,
            "confidence": hit.confidence,
            "weight": hit.weight,
            "crackable": _flag(hit.crackable),
            "usable": _flag(hit.usable),
            "action": hit.action,
            "notes": list(hit.notes),
            "weight_reason": hit.weight_reason,
        },
        _REQUIRED_HIT,
    )


def _credential(cred: Credential) -> dict[str, Any]:
    return _compact(
        {
            "type": cred.type,
            "secret": cred.secret,
            "username": cred.username,
            "crackable": _flag(cred.crackable),
            "usable": _flag(cred.usable),
            "extractor": cred.extractor,
            "note": cred.note,
        },
        _REQUIRED_CREDENTIAL,
    )


def _enrichment_fields(enr: Enrichment | None) -> dict[str, Any]:
    if enr is None:
        return {"score": 0, "tier": "Low"}
    return {
        "score": enr.score.value,
        "tier": enr.score.tier,
        "breakdown": [[reason, points] for reason, points in enr.score.breakdown],
        "crackable": _flag(enr.crackable),
        "hits": [_hit(h) for h in enr.detectors],
        "credentials": [_credential(c) for c in enr.credentials],
    }


class _Tables:
    """The ``source_files`` and ``patterns`` tables records index."""

    def __init__(self, inputs: Iterable[str]) -> None:
        self.source_files: list[str] = []
        self._source_index: dict[str, int] = {}
        for path in inputs:
            self.source(path)
        self.patterns: list[str] = []
        self._pattern_index: dict[str, int] = {}

    def source(self, path: str) -> int:
        index = self._source_index.get(path)
        if index is None:
            index = self._source_index[path] = len(self.source_files)
            self.source_files.append(path)
        return index

    def pattern(self, pattern: str) -> int:
        index = self._pattern_index.get(pattern)
        if index is None:
            index = self._pattern_index[pattern] = len(self.patterns)
            self.patterns.append(pattern)
        return index


def _mirror_copy(f: FileResult, local: Path, link_base: Path) -> dict[str, Any]:
    copy: dict[str, Any] = {"href": relative_href(local, link_base)}
    try:
        with local.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        size = local.stat().st_size
    except OSError:
        return copy
    copy["size"] = size
    copy["sha256"] = digest
    if f.size_exact:
        copy["size_match"] = size == f.file_size
    return copy


def _file_fields(
    f: FileResult,
    redaction: str,
    mirror_copy: dict[str, Any] | None,
    tables: _Tables,
) -> dict[str, Any]:
    raw = f.match_context
    context = f.display_context
    derived = regex_escape(context) if f.context_escaped else context
    return {
        "rule": f.rule_name,
        "rule_pattern": tables.pattern(f.rule_pattern),
        "ext": f.effective_extension,
        "size": f.file_size,
        "size_human": human_size(f.file_size),
        "size_exact": None if f.size_exact else False,
        "modified": iso_utc(f.modified_date),
        "path_uncertain": _flag(f.path_uncertain),
        "context": context,
        "raw_context": raw if raw != derived else None,
        "context_escaped": f.context_escaped,
        "match": match_span(f, redaction=redaction),
        "group": file_section_id(f),
        "mirror": mirror_copy,
    }


def _record(
    f: Finding,
    enr: Enrichment | None,
    *,
    delta: str | None,
    suppression: Suppression | None,
    redaction: str,
    tables: _Tables,
    mirror_copy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    alt = f.alt_path if isinstance(f, FileResult) else None
    record: dict[str, Any] = {
        "id": f.finding_id,
        "type": f.kind,
        "severity": f.severity.value,
        "path": f.path,
        "alt_path": alt,
        "name": f.name,
        "host": f.hostname,
        "share": f.share_name,
        "server_path": f.server_path if f.via_dfs else None,
        "dfs_namespace": f.dfs_namespace,
        "dfs_target": f.dfs_target,
        "found": iso_utc(f.found_at),
        "sources": [[tables.source(s.file), s.line, s.scanner] for s in f.sources],
        **_enrichment_fields(enr),
        "delta": delta,
        "suppressed": None
        if suppression is None
        else {"kind": suppression.kind, "value": suppression.value},
    }
    required = _REQUIRED | _REQUIRED_SCORE
    match f:
        case FileResult():
            record["can_read"] = _flag(f.can_read)
            record.update(_file_fields(f, redaction, mirror_copy, tables))
            required |= _REQUIRED_FILE
        case ShareResult():
            record["can_read"] = _flag(f.can_read)
            record["can_write"] = _flag(f.can_write)
            record["can_modify"] = _flag(f.can_modify)
            record["comment"] = f.comment
            record["rule"] = finding_rule(f)
    return _compact(record, required)


def _detector_table(enrichments: Iterable[Enrichment | None]) -> dict[str, Any]:
    table: dict[str, Any] = {}
    for enr in enrichments:
        if enr is None:
            continue
        for hit in enr.detectors:
            if hit.id not in table:
                table[hit.id] = _compact(
                    {
                        "label": hit.label,
                        "category": hit.category,
                        "why": hit.why,
                        "remediation": hit.remediation,
                    },
                    frozenset({"label", "category", "why"}),
                )
    return table


def build_data(
    result_set: ResultSet,
    *,
    enrichment: Mapping[str, Enrichment] | None = None,
    report_name: str = "report",
    report_id: str | None = None,
    provenance: Provenance | None = None,
    sort: Sequence[SortKey] = (),
    triage: Mapping[str, object] | None = None,
    suppressions: Sequence[Mapping[str, str]] = (),
    delta: Mapping[str, str] | None = None,
    gone: Sequence[GoneFinding] = (),
    suppressed: Mapping[str, Suppression] | None = None,
    mirror: Mapping[str, Path] | None = None,
    mirror_enabled: bool = False,
    link_base: Path | None = None,
) -> dict[str, Any]:
    """The report data (module docstring) of *result_set*, whose findings are already
    redacted per *provenance*'s mode.

    *sort* holds the ``--sort`` keys; without keys the result-set order is kept.
    *mirror* maps file findings to their copy in Snaffler's mirror, linked relative to
    *link_base* (the directory the report is written to); *mirror_enabled* says that a
    mirror was given at all, even one that holds no copy.
    """
    prov = provenance or Provenance.now()
    enrichment = enrichment or {}
    delta = delta or {}
    suppressed = suppressed or {}
    mirror = mirror or {}
    base = link_base if link_base is not None else Path.cwd()
    redaction = prov.redaction
    tables = _Tables(i.path for i in prov.inputs)
    current: list[Finding] = list(result_set.all_findings)
    if sort:
        # One order across files, shares and dirs (a result set sorts each list on its
        # own).
        current = sort_findings(current, sort, enrichment)
    findings = []
    for f in current:
        local = mirror.get(f.finding_id)
        copy = (
            _mirror_copy(f, local, base)
            if local is not None and isinstance(f, FileResult)
            else None
        )
        findings.append(
            _record(
                f,
                enrichment.get(f.finding_id),
                delta=delta.get(f.finding_id),
                suppression=suppressed.get(f.finding_id),
                redaction=redaction,
                tables=tables,
                mirror_copy=copy,
            )
        )
    gone_records = []
    for g in gone:
        record = _record(
            g.finding,
            enrichment.get(g.finding.finding_id),
            delta=str(g.status),
            suppression=suppressed.get(g.finding.finding_id),
            redaction=redaction,
            tables=tables,
        )
        if g.reason:
            record["reason"] = g.reason
        gone_records.append(record)
    everything = [*current, *(g.finding for g in gone)]
    return {
        "schema": REPORT_SCHEMA,
        "report_id": report_id
        or default_report_id(prov.inputs, (f.finding_id for f in current)),
        "report_name": report_name,
        "generated_at": iso_utc(prov.generated_at),
        "tool_version": prov.tool_version,
        "provenance": prov.to_record(),
        "query": prov.query,
        "sort": [str(k) for k in sort],
        "redaction": redaction,
        "mirror": {
            "max_size": MAX_SIZE_TO_SNAFFLE,
            "copies": sum(1 for f in current if f.finding_id in mirror),
        }
        if mirror_enabled or mirror
        else None,
        "triage": dict(triage or {}),
        "suppressions": [dict(s) for s in suppressions],
        "detectors": _detector_table(enrichment.get(f.finding_id) for f in everything),
        "source_files": tables.source_files,
        "patterns": tables.patterns,
        "findings": findings,
        "gone": gone_records,
    }
