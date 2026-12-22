"""Output planning: every file and directory a run writes, decided up front.

The CLI plans all outputs before it reads any input, so that a bad combination of
options, a name that would overwrite a file the run reads, or an existing output under
``--no-clobber`` is refused before anything is written.

Names, for an output directory ``OUT`` and a stem ``S`` (``-n``, else the first input's
stem), from the suffixes in :data:`snafflemap.exporters.FORMATS`:

========== ============================ =====================================
format     file                         with ``--split``
========== ============================ =====================================
txt        ``OUT/S.txt``                ``OUT/S-<Severity>.txt``
csv        ``OUT/S.csv``                ``OUT/S-<Severity>.csv``
html       ``OUT/S.html``               ``OUT/S-<Severity>.html``
jsonl      ``OUT/S.jsonl``              ``OUT/S-<Severity>.jsonl``
report     ``OUT/S-report.html``        not split
evidence   ``OUT/S-evidence.md`` and    not split; ``--evidence-split``
           ``OUT/S-evidence.html``      adds ``OUT/S-evidence/<id>.md``
                                        (one per file/share/dir section)
========== ============================ =====================================

A split writes only the severities that have findings; the files of the other severities
are planned too (so they are checked) and an existing one is removed as stale.
``--evidence-split`` likewise removes per-section files (``<16 hex digits>.md``) of
earlier runs from the evidence directory; nothing else in it is touched.

A format's files of the other layout are stale too, since an earlier run's outputs may
hold secrets this one redacts: without ``--split`` the severity files
``S-<Severity><ext>``, with it the single ``S<ext>``; without ``--evidence-split`` the
per-section files in ``S-evidence/`` (and the directory, once empty).
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Iterator, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

from snafflemap.exporters.base import PlannedFormat
from snafflemap.exporters.formats import FORMATS
from snafflemap.models import Severity

_EVIDENCE_FILE = re.compile(r"[0-9a-f]{16}\.md")


class OutputError(Exception):
    """A planned output cannot or must not be written."""


@dataclass(frozen=True)
class OutputPlan:
    """The outputs of one run, in format order, under *out_dir*."""

    out_dir: Path
    formats: tuple[PlannedFormat, ...]

    def files(self) -> Iterator[Path]:
        for planned in self.formats:
            yield from planned.files()

    def directories(self) -> Iterator[Path]:
        """Every directory the run writes into or cleans besides *out_dir*."""
        for planned in self.formats:
            for directory in (planned.directory, planned.stale_dir):
                if directory is not None:
                    yield directory

    def stale_files(self) -> Iterator[Path]:
        """Every file of the other layouts the run removes if it exists."""
        for planned in self.formats:
            yield from planned.stale_files


def validate_stem(stem: str) -> str:
    """*stem* if it can name files inside the output directory.

    Raises :class:`ValueError` for an empty name, ``.``/``..`` or a name with a path
    separator (which would write outside ``-o``).
    """
    if not stem or stem.strip() != stem:
        raise ValueError("the name must be non-empty, without surrounding spaces")
    if stem in (".", "..") or "/" in stem or "\\" in stem or "\0" in stem:
        raise ValueError(f"{stem!r} is not a file name (no path separators)")
    return stem


def plan_outputs(
    formats: Sequence[str],
    out_dir: Path,
    stem: str,
    *,
    split: bool = False,
    evidence_split: bool = False,
) -> OutputPlan:
    """The outputs of writing *formats* (names in :data:`FORMATS`) as *stem* into
    *out_dir*; *split* applies to splittable formats only, *evidence_split* to
    formats with a section directory.
    """
    planned: list[PlannedFormat] = []
    for name in formats:
        spec = FORMATS[name]
        main = out_dir / f"{stem}{spec.suffix}"
        by_severity = (
            {sev: out_dir / f"{stem}-{sev.value}{spec.suffix}" for sev in Severity}
            if spec.splittable
            else {}
        )
        section_dir = (
            out_dir / f"{stem}{spec.section_dir}"
            if spec.section_dir is not None
            else None
        )
        if split and spec.splittable:
            planned.append(
                PlannedFormat(
                    spec=spec, path=None, split_paths=by_severity, stale_files=(main,)
                )
            )
        else:
            planned.append(
                PlannedFormat(
                    spec=spec,
                    path=main,
                    extra_files=tuple(
                        out_dir / f"{stem}{suffix}" for suffix in spec.extra_suffixes
                    ),
                    directory=section_dir if evidence_split else None,
                    stale_files=tuple(by_severity.values()),
                    stale_dir=None if evidence_split else section_dir,
                )
            )
    return OutputPlan(out_dir, tuple(planned))


def _same(a: Path, b: Path) -> bool:
    """Whether *a* and *b* name the same file (through symlinks, hard links and
    case-insensitive file systems too).
    """
    if a.resolve() == b.resolve():
        return True
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def check_plan(
    plan: OutputPlan,
    protected: Iterable[tuple[str, Path]],
    *,
    no_clobber: bool = False,
) -> None:
    """Refuse a plan that would destroy something, with :class:`OutputError`.

    *protected* lists ``(description, path)`` of files the run reads: writing onto one,
    or into a directory the run cleans that contains one, is always refused. So are a
    planned file that is a directory, a planned or output directory that is a file, and
    two formats planning the same path. With *no_clobber*, any planned file that exists
    already is refused.
    """
    if plan.out_dir.exists() and not plan.out_dir.is_dir():
        raise OutputError(f"output directory {plan.out_dir} is not a directory")
    guarded = [(what, Path(p)) for what, p in protected]
    seen: dict[Path, Path] = {}
    for out in plan.files():
        key = out.resolve()
        if key in seen:
            raise OutputError(f"two outputs would be written to {out}")
        seen[key] = out
        for what, path in guarded:
            if _same(out, path):
                raise OutputError(
                    f"refusing to write {out}: it is the {what} {path}; "
                    "choose another -o/--output-dir or -n/--name"
                )
        if out.is_dir():
            raise OutputError(f"cannot write {out}: it is a directory")
        if no_clobber and out.exists():
            raise OutputError(f"{out} exists (--no-clobber)")
    for stale in plan.stale_files():
        for what, path in guarded:
            if _same(stale, path):
                raise OutputError(
                    f"refusing to remove {stale} (an earlier output of this name): "
                    f"it is the {what}; choose another -o/--output-dir or -n/--name"
                )
        if no_clobber and stale.is_file():
            raise OutputError(f"{stale} exists and would be removed (--no-clobber)")
    for directory in plan.directories():
        if directory.exists() and not directory.is_dir():
            raise OutputError(f"cannot write into {directory}: it is not a directory")
        root = directory.resolve()
        for what, path in guarded:
            if _same(directory, path) or path.resolve().is_relative_to(root):
                raise OutputError(
                    f"refusing to write into {directory}: it holds the {what} {path}"
                )
        if no_clobber and directory.exists() and any(directory.iterdir()):
            raise OutputError(f"{directory} is not empty (--no-clobber)")


def remove_stale(planned: PlannedFormat, written: Iterable[Path]) -> list[Path]:
    """Delete the files of *planned* left by an earlier run that this run did not
    write: unwritten split files, the other layout's files, and per-section
    evidence files (and the section directory, if this run does not write it and
    it is then empty). Returns what was removed.
    """
    keep = {p.resolve() for p in written}
    stale = [
        p
        for p in (*planned.split_paths.values(), *planned.stale_files)
        if p.resolve() not in keep
    ]
    for directory in (planned.directory, planned.stale_dir):
        if directory is not None and directory.is_dir():
            stale.extend(
                p
                for p in sorted(directory.iterdir())
                if _EVIDENCE_FILE.fullmatch(p.name) and p.resolve() not in keep
            )
    removed: list[Path] = []
    for path in stale:
        if path.is_file():
            path.unlink()
            removed.append(path)
    if planned.stale_dir is not None and planned.stale_dir.is_dir():
        with suppress(OSError):  # not empty: something else lives there
            planned.stale_dir.rmdir()
    return removed
