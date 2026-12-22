"""Evidence pack: a deliverable Markdown file and its print-ready HTML twin.

One section per file (:meth:`ResultSet.by_file`: every rule that hit the same file, SCCM
original name and replicated SYSVOL copies included), then one per share and per
directory. A provenance block heads the pack and every per-section file.

The findings and enrichment given are already redacted; *provenance.redaction* says how.
Every value from the scan is escaped for Markdown (code spans and fences sized to their
content, punctuation backslash-escaped, no raw HTML) and autoescaped in HTML; control
and bidi characters are shown as ``\\xNN``/``\\uNNNN`` escapes.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from snafflemap.analysis.models import Credential, DetectorHit, Enrichment
from snafflemap.exporters.describe import provenance_rows
from snafflemap.exporters.markup import template_env, write_text
from snafflemap.exporters.match import file_section_id
from snafflemap.exporters.text import human_size, snaffler_utc, visible
from snafflemap.exporters.urls import relative_href
from snafflemap.models import (
    DirResult,
    FileResult,
    Finding,
    ResultSet,
    Severity,
    ShareResult,
)
from snafflemap.provenance import Provenance

__all__ = [
    "export",
    "md_code_span",
    "md_fence",
    "md_text",
    "section_file_names",
]

_CATEGORY_REMEDIATION = {
    "credentials": "Rotate the exposed credential and restrict read access to the file/share.",
    "key": "Revoke and reissue the key material; restrict access to the keystore.",
    "config": "Remove secrets from configuration; use a secrets manager and tighten ACLs.",
    "database": "Rotate the database credentials and restrict access to the data file/share.",
    "cloud": "Revoke the exposed cloud credentials/tokens and rotate affected keys.",
    "backup": "Restrict access to backups and ensure they do not contain plaintext secrets.",
    "source-control": "Purge secrets from the repository/history and rotate any exposed credentials.",
}
_GENERIC_REMEDIATION = (
    "Restrict access to this resource and remove or rotate any exposed secrets."
)
# ---- Text safety

#: Inline Markdown syntax: CommonMark emphasis, code, links, autolinks, raw
#: HTML, entities, tables, strikethrough; pandoc math, super- and subscript,
#: citations.
_MD_SPECIAL = re.compile(r"[\\`*_\[\]<>|~&$^@#]")
_LINE_BREAK = re.compile(r"\r\n?|\n")
_BACKTICKS = re.compile(r"`+")


def _visible(text: str) -> str:
    """*text* with invisible characters as escapes, except tabs and line breaks,
    which code blocks and ``<pre>`` show.
    """
    return visible(text, keep="\t\r\n")


def _one_line(text: str) -> str:
    return _LINE_BREAK.sub(" \u21b5 ", text)


def md_text(text: str) -> str:
    """*text* as literal inline Markdown on one line."""
    return _MD_SPECIAL.sub(lambda m: "\\" + m.group(), _one_line(_visible(text)))


def _longest_backticks(text: str) -> int:
    return max((len(run) for run in _BACKTICKS.findall(text)), default=0)


def md_code_span(text: str) -> str:
    """*text* as a code span on one line, delimited by a backtick run longer than any
    inside it and padded with a space (which CommonMark strips).
    """
    text = _one_line(_visible(text))
    fence = "`" * (_longest_backticks(text) + 1)
    return f"{fence} {text} {fence}"


def md_fence(text: str, indent: str = "") -> list[str]:
    """*text* as a fenced code block: the fence is longer than any backtick run in
    *text* (so no line can close it) and every line is indented by *indent* (to
    stay inside a list item).
    """
    text = _visible(text)
    fence = "`" * max(3, _longest_backticks(text) + 1)
    lines = _LINE_BREAK.split(text)
    return [indent + fence, *(indent + line for line in lines), indent + fence]


# ---- Views


@dataclass(frozen=True, kw_only=True)
class _Row:
    """A labelled value: plain text, code, or a link (*href*)."""

    label: str
    value: str
    code: bool = False
    href: str | None = None


@dataclass(frozen=True, kw_only=True)
class _Block:
    label: str
    text: str


@dataclass(frozen=True, kw_only=True)
class _Detector:
    label: str
    rows: tuple[_Row, ...]
    notes: tuple[str, ...]


@dataclass(frozen=True, kw_only=True)
class _Hit:
    heading: str
    rows: tuple[_Row, ...]
    blocks: tuple[_Block, ...]


@dataclass(frozen=True, kw_only=True)
class _Section:
    """One file, share or directory: its rule hits, and their detectors and
    credentials, each listed once (two rules on one ``web.config`` fire the same
    detector on the same credential).
    """

    id: str
    kind: str
    title: str
    severity: str
    score: int
    tier: str
    rows: tuple[_Row, ...]
    hits: tuple[_Hit, ...]
    detectors: tuple[_Detector, ...]
    credentials: tuple[_Row, ...]
    remediation: str | None


@dataclass(frozen=True, kw_only=True)
class _Copy:
    """A file's copy in Snaffler's ``-m`` mirror, read once: its SHA-256 and size, or
    why it could not be read.
    """

    path: Path
    sha256: str | None
    size: int | None
    error: str | None = None


def _read_copy(path: Path) -> _Copy:
    """Hash *path* in chunks: a mirror made with a raised ``-l`` can hold files of
    many gigabytes.
    """
    try:
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        return _Copy(path=path, sha256=digest, size=path.stat().st_size)
    except OSError as exc:
        return _Copy(path=path, sha256=None, size=None, error=str(exc))


def _remediation(hit: DetectorHit) -> str:
    if hit.remediation:
        return hit.remediation
    return _CATEGORY_REMEDIATION.get(hit.category, _GENERIC_REMEDIATION)


def _detector(hit: DetectorHit) -> _Detector:
    rows = [_Row(label="Why it matters", value=_visible(hit.why))]
    if hit.action:
        rows.append(_Row(label="Action", value=_visible(hit.action), code=True))
    flags = [
        name
        for name, on in (("usable as found", hit.usable), ("crackable", hit.crackable))
        if on
    ]
    if flags:
        rows.append(_Row(label="Assessment", value=", ".join(flags)))
    rows.append(_Row(label="Remediation", value=_visible(_remediation(hit))))
    return _Detector(
        label=_visible(f"{hit.label} ({hit.confidence}, by {hit.signal})"),
        rows=tuple(rows),
        notes=tuple(_visible(n) for n in hit.notes),
    )


def _credential(cred: Credential) -> _Row:
    who = f"{cred.username} : " if cred.username else ""
    state = (
        "usable as found"
        if cred.usable
        else "needs cracking"
        if cred.crackable
        else "partial or identifier"
    )
    note = f"; {cred.note}" if cred.note else ""
    return _Row(
        label=_visible(f"{cred.type} ({state}{note})"),
        value=_visible(who + cred.secret),
        code=True,
    )


def _detectors_and_credentials(
    findings: Sequence[Finding], enrichment: Mapping[str, Enrichment]
) -> tuple[tuple[_Detector, ...], tuple[_Row, ...]]:
    """The detectors and credentials of *findings*, each rendered block once, in
    order (a detector that renders differently for two hits is listed for each).
    """
    enrs = [e for f in findings if (e := enrichment.get(f.finding_id)) is not None]
    detectors = dict.fromkeys(_detector(h) for e in enrs for h in e.detectors)
    credentials = dict.fromkeys(_credential(c) for e in enrs for c in e.credentials)
    return tuple(detectors), tuple(credentials)


def _score_row(enr: Enrichment) -> _Row:
    parts = ", ".join(f"{name} {points:+d}" for name, points in enr.score.breakdown)
    return _Row(
        label="Score",
        value=f"{enr.score.value}/100 ({enr.score.tier})"
        + (f": {_visible(parts)}" if parts else ""),
    )


def _provenance_rows(finding: Finding, enr: Enrichment | None) -> list[_Row]:
    """Score, when and by whom Snaffler reported *finding*, and its sources."""
    rows = [_score_row(enr)] if enr is not None else []
    if finding.found_at is not None:
        found = snaffler_utc(finding.found_at)
        if finding.scanner:
            found += f" by {_visible(finding.scanner)}"
        rows.append(_Row(label="Reported", value=found))
    if len(finding.scanners) > 1:
        rows.append(_Row(label="Scanners", value=_visible(", ".join(finding.scanners))))
    if finding.sources:
        rows.append(
            _Row(
                label="Sources",
                value=_visible(", ".join(s.label for s in finding.sources)),
            )
        )
    rows.append(_Row(label="Finding ID", value=finding.finding_id, code=True))
    return rows


def _context_blocks(f: FileResult) -> list[_Block]:
    if not f.match_context and not f.context:
        return []
    if f.context_escaped and f.context is not None and f.context != f.match_context:
        return [
            _Block(label="Context (decoded)", text=f.context),
            _Block(label="Context as logged (Regex.Escape)", text=f.match_context),
        ]
    return [_Block(label="Context", text=f.display_context)]


def _file_hit(f: FileResult, enr: Enrichment | None) -> _Hit:
    rows = []
    if f.rule_pattern:
        rows.append(
            _Row(
                label="Rule pattern (regex)", value=_visible(f.rule_pattern), code=True
            )
        )
    if f.match_text:
        rows.append(_Row(label="Matched text", value=_visible(f.match_text), code=True))
    rows.extend(_provenance_rows(f, enr))
    return _Hit(
        heading=_visible(f"Rule {f.rule_name} ({f.severity.value})"),
        rows=tuple(rows),
        blocks=tuple(
            _Block(label=b.label, text=_visible(b.text)) for b in _context_blocks(f)
        ),
    )


def _other_hit(f: ShareResult | DirResult, enr: Enrichment | None) -> _Hit:
    return _Hit(
        heading=f"{f.kind.capitalize()} ({f.severity.value})",
        rows=tuple(_provenance_rows(f, enr)),
        blocks=(),
    )


def _location_rows(f: Finding) -> list[_Row]:
    rows = [_Row(label="Path", value=_visible(f.path), code=True)]
    if f.via_dfs:
        rows.append(
            _Row(
                label="File server path (DFS)", value=_visible(f.server_path), code=True
            )
        )
    if f.hostname:
        rows.append(_Row(label="Host", value=_visible(f.hostname)))
    if f.share_name:
        rows.append(_Row(label="Share", value=_visible(f.share_name)))
    return rows


def _mirror_rows(f: FileResult, copy: _Copy, base: Path) -> list[_Row]:
    """The copy in Snaffler's ``-m`` mirror (FileResult.cs:36-67): a link, its
    SHA-256, and whether its size matches the logged one.
    """
    rows = [
        _Row(
            label="Local copy",
            value=_visible(str(copy.path)),
            href=relative_href(copy.path, base),
        )
    ]
    if copy.sha256 is None:
        return [
            *rows,
            _Row(label="Local copy SHA-256", value=f"unreadable: {copy.error}"),
        ]
    rows.append(_Row(label="Local copy SHA-256", value=copy.sha256, code=True))
    if f.size_exact and copy.size != f.file_size:
        rows.append(
            _Row(
                label="Local copy size",
                value=(
                    f"{copy.size:,} bytes, not the {f.file_size:,} Snaffler logged: "
                    "the file may have changed after it was classified"
                ),
            )
        )
    return rows


def _size(f: FileResult) -> str:
    if f.size_exact:
        return f"{f.file_size:,} bytes"
    return f"about {human_size(f.file_size)} (rounded in the log)"


def _best(
    findings: Sequence[Finding], enrichment: Mapping[str, Enrichment]
) -> tuple[Severity, int, str, DetectorHit | None]:
    """The most severe triage, the highest score, its tier and the primary detector
    of the highest-scored finding.
    """
    severity = min((f.severity for f in findings), key=lambda s: s.sort_key)
    scored = [(enrichment.get(f.finding_id), f) for f in findings]
    top = max(
        scored, key=lambda pair: pair[0].score.value if pair[0] is not None else -1
    )[0]
    if top is None:
        return severity, 0, "", None
    return severity, top.score.value, top.score.tier, top.primary


def _file_section(
    group: Sequence[FileResult],
    enrichment: Mapping[str, Enrichment],
    copies: Mapping[str, _Copy],
    link_base: Path,
) -> _Section:
    first = group[0]
    severity, score, tier, primary = _best(group, enrichment)
    rows = _location_rows(first)
    if first.alt_path:
        rows.insert(
            1,
            _Row(label="SCCM original name", value=_visible(first.alt_path), code=True),
        )
    rows.append(_Row(label="Size", value=_size(first)))
    rows.append(_Row(label="Modified", value=snaffler_utc(first.modified_date)))
    rows.append(
        _Row(label="Access", value="readable" if first.can_read else "not verified")
    )
    copy = next((copies[f.finding_id] for f in group if f.finding_id in copies), None)
    if copy is not None:
        rows.extend(_mirror_rows(first, copy, link_base))
    detectors, credentials = _detectors_and_credentials(group, enrichment)
    return _Section(
        id=file_section_id(first),
        kind="file",
        title=_visible(primary.label if primary else first.rule_name),
        severity=severity.value,
        score=score,
        tier=tier,
        rows=tuple(rows),
        hits=tuple(_file_hit(f, enrichment.get(f.finding_id)) for f in group),
        detectors=detectors,
        credentials=credentials,
        remediation=None if primary else _GENERIC_REMEDIATION,
    )


def _other_section(
    f: ShareResult | DirResult, enrichment: Mapping[str, Enrichment]
) -> _Section:
    severity, score, tier, primary = _best([f], enrichment)
    rows = _location_rows(f)
    if isinstance(f, ShareResult):
        if f.comment:
            rows.append(_Row(label="Comment", value=_visible(f.comment)))
        rows.append(_Row(label="Access", value=f.rw_flags or "not verified readable"))
    detectors, credentials = _detectors_and_credentials([f], enrichment)
    return _Section(
        id=f.finding_id,
        kind=f.kind,
        title=_visible(primary.label if primary else f"{f.kind.capitalize()} {f.name}"),
        severity=severity.value,
        score=score,
        tier=tier,
        rows=tuple(rows),
        hits=(_other_hit(f, enrichment.get(f.finding_id)),),
        detectors=detectors,
        credentials=credentials,
        remediation=None if primary else _GENERIC_REMEDIATION,
    )


def _sections(
    result_set: ResultSet,
    enrichment: Mapping[str, Enrichment],
    copies: Mapping[str, _Copy],
    link_base: Path,
) -> list[_Section]:
    sections = [
        _file_section(group, enrichment, copies, link_base)
        for group in result_set.by_file().values()
    ]
    sections.extend(_other_section(s, enrichment) for s in result_set.shares)
    sections.extend(_other_section(d, enrichment) for d in result_set.dirs)
    return sections


def section_file_names(result_set: ResultSet) -> list[str]:
    """The ``--evidence-split`` file name of each section of *result_set*."""
    names = [
        f"{file_section_id(group[0])}.md" for group in result_set.by_file().values()
    ]
    names.extend(f"{f.finding_id}.md" for f in (*result_set.shares, *result_set.dirs))
    return names


def _header_rows(provenance: Provenance, sections: Sequence[_Section]) -> list[_Row]:
    files = [s for s in sections if s.kind == "file"]
    hits = sum(len(s.hits) for s in files)
    rows = [
        _Row(label=label, value=value) for label, value in provenance_rows(provenance)
    ]
    rows.append(
        _Row(
            label="Contents",
            value=f"{len(files)} file(s) with {hits} rule hit(s), "
            f"{sum(s.kind == 'share' for s in sections)} share(s), "
            f"{sum(s.kind == 'dir' for s in sections)} directory(ies)",
        )
    )
    return rows


# ---- Rendering


def _md_row(row: _Row, indent: str = "") -> str:
    label = f"{indent}- **{md_text(row.label)}:** "
    if row.href is not None:
        return f"{label}[{md_text(row.value)}]({row.href})"
    return label + (md_code_span(row.value) if row.code else md_text(row.value))


def _md_section(number: int, section: _Section) -> list[str]:
    score = f", {section.tier} {section.score}" if section.tier else ""
    lines = [
        f"## {number}. {md_text(section.title)} ({section.severity}{score})",
        "",
        *(_md_row(r) for r in section.rows),
    ]
    if section.remediation:
        lines.append(_md_row(_Row(label="Remediation", value=section.remediation)))
    for det in section.detectors:
        lines.append(f"- **Detector:** {md_text(det.label)}")
        lines += [_md_row(r, "  ") for r in det.rows]
        lines += [f"  - {md_text(n)}" for n in det.notes]
    if section.credentials:
        lines.append("- **Credentials:**")
        lines += [_md_row(r, "  ") for r in section.credentials]
    for hit in section.hits:
        lines += ["", f"### {md_text(hit.heading)}", ""]
        lines += [_md_row(r) for r in hit.rows]
        for block in hit.blocks:
            lines += [f"- **{md_text(block.label)}:**", "", *md_fence(block.text, "  ")]
    return [*lines, ""]


def _render_markdown(header: Sequence[_Row], sections: Iterable[_Section]) -> str:
    lines = ["# SnaffleMap evidence pack", "", *(_md_row(r) for r in header), ""]
    for number, section in enumerate(sections, 1):
        lines += _md_section(number, section)
    return "\n".join(lines)


def export(
    result_set: ResultSet,
    path: str | Path,
    *,
    html_path: str | Path,
    enrichment: Mapping[str, Enrichment] | None = None,
    provenance: Provenance | None = None,
    mirror: Mapping[str, Path] | None = None,
    split_dir: str | Path | None = None,
    link_base: str | Path | None = None,
) -> None:
    """Write the evidence pack: Markdown to *path*, print-ready HTML to *html_path*
    and, with *split_dir*, one Markdown file per section
    (:func:`section_file_names`) into it.

    *mirror* maps file findings to their copy in Snaffler's ``-m`` mirror, linked
    relative to *link_base* (the directory the pack ends up in; *path*'s by default).
    """
    path = Path(path)
    base = Path(link_base) if link_base is not None else path.parent
    provenance = provenance or Provenance.now()
    enr = enrichment or {}
    # Read and hashed once, for the pack and the split files alike.
    wanted = {f.finding_id for f in result_set.files}
    read: dict[Path, _Copy] = {}
    copies: dict[str, _Copy] = {}
    for fid, local in (mirror or {}).items():
        if fid in wanted:
            if local not in read:
                read[local] = _read_copy(local)
            copies[fid] = read[local]
    sections = _sections(result_set, enr, copies, base)
    header = _header_rows(provenance, sections)
    write_text(path, _render_markdown(header, sections))
    html = (
        template_env()
        .get_template("evidence.html.j2")
        .render(header=header, sections=sections)
    )
    write_text(Path(html_path), html)

    if split_dir is None:
        return
    out_dir = Path(split_dir)
    split_base = base / out_dir.name
    for section in _sections(result_set, enr, copies, split_base):
        write_text(out_dir / f"{section.id}.md", _render_markdown(header, [section]))
