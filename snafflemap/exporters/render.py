"""Rendering a planned format into place."""

from __future__ import annotations

import dataclasses
import os
import shutil
import tempfile
from pathlib import Path

from snafflemap.exporters import evidence
from snafflemap.exporters.base import ExportJob, PlannedFormat, Render
from snafflemap.models import ResultSet, Severity


def _severity_slice(rs: ResultSet, sev: Severity) -> ResultSet:
    return dataclasses.replace(
        rs,
        files=[f for f in rs.files if f.severity == sev],
        shares=[s for s in rs.shares if s.severity == sev],
        dirs=[d for d in rs.dirs if d.severity == sev],
    )


def write(planned: PlannedFormat, job: ExportJob) -> list[Path]:
    """Render *planned* from *job*; returns the files written, per-section evidence
    files included (a split writes only the severities that have current or gone
    findings).

    Every file is rendered into a private staging directory beside the outputs and moved
    into place (``os.replace``) only once the whole format has rendered, so a failed
    export never leaves a truncated file or destroys the previous run's output.
    """
    if planned.spec.redacts:
        job = job.redacted
    out_dir = next(planned.files()).parent
    stage = Path(tempfile.mkdtemp(prefix=".snafflemap-", dir=out_dir))
    try:

        def staged(path: Path) -> Path:
            return stage / path.relative_to(out_dir)

        staged_plan = dataclasses.replace(
            planned,
            path=staged(planned.path) if planned.path is not None else None,
            split_paths={s: staged(p) for s, p in planned.split_paths.items()},
            extra_files=tuple(staged(p) for p in planned.extra_files),
            directory=staged(planned.directory)
            if planned.directory is not None
            else None,
        )
        written = []
        for path in _render_all(staged_plan, job, out_dir):
            target = out_dir / path.relative_to(stage)
            target.parent.mkdir(parents=True, exist_ok=True)
            os.replace(path, target)
            written.append(target)
        return written
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def _render_all(planned: PlannedFormat, job: ExportJob, out_dir: Path) -> list[Path]:
    findings = job.findings_for(planned)
    gone = job.gone_for(planned)
    if planned.path is not None:
        planned.spec.writer(
            Render(
                planned=planned,
                job=job,
                findings=findings,
                gone=gone,
                path=planned.path,
                out_dir=out_dir,
            )
        )
        written = [planned.path, *planned.extra_files]
        if planned.directory is not None:
            written.extend(
                planned.directory / name
                for name in evidence.section_file_names(findings)
            )
        return written
    written: list[Path] = []
    for sev, path in planned.split_paths.items():
        part = _severity_slice(findings, sev)
        part_gone = [g for g in gone if g.finding.severity == sev]
        if part.total_findings or part_gone:
            planned.spec.writer(
                Render(
                    planned=planned,
                    job=job,
                    findings=part,
                    gone=part_gone,
                    path=path,
                    out_dir=out_dir,
                    split=sev,
                )
            )
            written.append(path)
    return written
