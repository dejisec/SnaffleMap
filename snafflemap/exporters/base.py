"""What the export machinery passes around: a format, the paths planned for it, what
to export, and one file to render.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path

from snafflemap.analysis.models import Enrichment
from snafflemap.delta import DeltaStatus, GoneFinding
from snafflemap.models import ResultSet, Severity
from snafflemap.provenance import Provenance
from snafflemap.redact import Redactor, run_secrets
from snafflemap.sorters import SortKey
from snafflemap.suppress import Suppression, drop_suppressed


@dataclass(frozen=True, kw_only=True)
class ExportJob:
    """What the CLI selected for export.

    *findings*: the selected current findings, sorted, suppressed ones included;
    *suppressed*: the matching suppression of each suppressed finding (current or gone);
    *show_suppressed*: keep them in every format instead of dropping them from those
    that do not flag them; *gone*: the selected baseline findings absent now. *query* is
    the effective filter query (canonical form) and *sort* the sort keys *findings* are
    in. *report_id* names the report's browser storage and sidecars (derived from the
    inputs when ``None``, :func:`~snafflemap.exporters.report_data.default_report_id`).
    *mirror* maps file findings to their copy in Snaffler's ``-m`` mirror *mirror_dir*.
    *redact* is the ``--redact`` mode. *csv_raw* writes CSV cells without formula
    neutralisation. *provenance* describes the run; formats that embed it build a minimal
    one when it is ``None``.
    """

    findings: ResultSet
    enrichment: Mapping[str, Enrichment]
    suppressed: Mapping[str, Suppression] = field(default_factory=dict)
    show_suppressed: bool = False
    delta: Mapping[str, str] | None = None
    gone: Sequence[GoneFinding] = ()
    triage: Mapping[str, object] = field(default_factory=dict)
    suppressions: Sequence[Mapping[str, str]] = ()
    query: str = ""
    report_name: str = "report"
    report_id: str | None = None
    sort: Sequence[SortKey] = ()
    mirror: Mapping[str, Path] = field(default_factory=dict)
    mirror_dir: Path | None = None
    redact: str = "none"
    snippet_width: int = 80
    csv_raw: bool = False
    provenance: Provenance | None = None

    @cached_property
    def redacted(self) -> ExportJob:
        """This job redacted per *redact*; itself for ``none``. Computed once and
        shared by every redacting format.
        """
        redactor = Redactor(self.redact)
        if not redactor.active:
            return self
        findings, enrichment = redactor.result_set(self.findings, self.enrichment)
        # The --query text is shown too and can name a secret.
        secrets = run_secrets(self.enrichment)
        provenance = self.effective_provenance()
        return dataclasses.replace(
            self,
            findings=findings,
            enrichment=enrichment,
            gone=redactor.gone(self.gone, self.enrichment),
            query=redactor.query(self.query, secrets),
            provenance=dataclasses.replace(
                provenance, query=redactor.query(provenance.query, secrets)
            ),
        )

    def effective_provenance(self) -> Provenance:
        return self.provenance or Provenance.now(
            query=self.query, redaction=self.redact
        )

    def keeps_suppressed(self, planned: PlannedFormat) -> bool:
        return self.show_suppressed or planned.spec.keeps_suppressed

    def findings_for(self, planned: PlannedFormat) -> ResultSet:
        if self.keeps_suppressed(planned) or not self.suppressed:
            return self.findings
        return drop_suppressed(self.findings, self.suppressed)

    def gone_for(self, planned: PlannedFormat) -> list[GoneFinding]:
        keep_suppressed = self.keeps_suppressed(planned)
        return [
            g
            for g in self.gone
            if g.status in planned.spec.gone_statuses
            and (keep_suppressed or g.finding.finding_id not in self.suppressed)
        ]


@dataclass(frozen=True, kw_only=True)
class Render:
    """One file a writer renders: *findings* and *gone* (already selected for
    *planned*: suppressed ones dropped or kept, one severity of a split) to
    *path*. *out_dir* is the directory the file ends up in (it is rendered
    elsewhere first), for relative links.
    """

    planned: PlannedFormat
    job: ExportJob
    findings: ResultSet
    gone: list[GoneFinding]
    path: Path
    out_dir: Path
    split: Severity | None = None

    @property
    def provenance(self) -> Provenance:
        """The job's provenance as this format states it: *show_suppressed* is true
        where the format keeps suppressed findings, so its header never says they
        were left out when they are in it. A ``--split`` file's query names its
        severity, so that it never passes for the whole set (as a ``--delta``
        baseline, say).
        """
        prov = self.job.effective_provenance()
        query = prov.query
        if self.split is not None:
            query = f"{query} sev:{self.split.value.lower()}".strip()
        return dataclasses.replace(
            prov,
            show_suppressed=self.job.keeps_suppressed(self.planned),
            query=query,
        )

    @property
    def flagged(self) -> Mapping[str, Suppression] | None:
        """The suppressions to flag findings with, for formats that keep suppressed
        findings; ``None`` for the others.
        """
        return self.job.suppressed if self.planned.spec.keeps_suppressed else None


@dataclass(frozen=True, kw_only=True)
class FormatSpec:
    """An export format: one row of :data:`~snafflemap.exporters.formats.FORMATS`.

    *suffix* is appended to the output stem; *extra_suffixes* name files written beside
    it; *section_dir* (a suffix too) names the directory of per-section files an option
    asks for (``--evidence-split``). *splittable*: ``--split`` writes one file per
    severity. *gone_statuses*: which gone baseline findings (``--delta``) the format
    lists. *keeps_suppressed*: suppressed findings stay in the output, flagged.
    *redacts*: ``--redact`` masks secrets in it (every human-facing format; JSONL stays
    raw as the machine baseline). *in_all*: ``-f all`` writes it. *description* is its
    ``--help`` text and *writer* renders one file of it.
    """

    name: str
    suffix: str
    splittable: bool
    gone_statuses: frozenset[DeltaStatus]
    description: str
    writer: Callable[[Render], None] = field(repr=False, compare=False)
    extra_suffixes: tuple[str, ...] = ()
    section_dir: str | None = None
    keeps_suppressed: bool = False
    redacts: bool = False
    in_all: bool = True


@dataclass(frozen=True, kw_only=True)
class PlannedFormat:
    """The paths one format writes.

    *path* is the single output, or ``None`` when split; *split_paths* maps every
    severity to its file when split. *extra_files* are written beside *path* (the
    evidence HTML); *directory* is the evidence split directory. *stale_files* and
    *stale_dir* are the format's outputs in the layout this run does not write, removed
    if an earlier run left them.
    """

    spec: FormatSpec
    path: Path | None
    split_paths: dict[Severity, Path] = field(default_factory=dict)
    extra_files: tuple[Path, ...] = ()
    directory: Path | None = None
    stale_files: tuple[Path, ...] = ()
    stale_dir: Path | None = None

    def files(self) -> Iterator[Path]:
        """Every file this format may write."""
        if self.path is not None:
            yield self.path
        yield from self.split_paths.values()
        yield from self.extra_files
