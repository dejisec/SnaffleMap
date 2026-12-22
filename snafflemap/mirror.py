"""Snaffler's local mirror (``-m DIR``): where it copied each file result.

With ``-m``/``--mirror`` (TOML ``Snaffle``/``SnafflePath``) Snaffler copies every
readable file result no larger than ``MaxSizeToSnaffle`` (``-l``, 10,000,000 bytes by
default; SnaffCore/Config/Options.cs:123-124) into the mirror directory
(SnaffCore/Classifiers/FileResult.cs:36-43). An SCCM ContentLib result is mirrored under
its FileLib blob path (the reported ``file_path``), never its original name.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from snafflemap.models import FileResult, Finding

__all__ = ["MAX_SIZE_TO_SNAFFLE", "mirror_map", "mirror_relative_path"]

#: Snaffler's default, in bytes (Options.cs:124).
MAX_SIZE_TO_SNAFFLE = 10_000_000


def _snaffle_path(file_path: str) -> list[str]:
    """The components of the path ``SnaffleFile``
    (SnaffCore/Classifiers/FileResult.cs:53-67) passes to Windows, before Windows
    normalises it.
    """
    cleaned = file_path.replace(":", ".").replace("$", ".").replace("\\\\", "\\")
    return [part for part in cleaned.replace("/", "\\").split("\\") if part]


def _win32_segment(part: str, last: bool) -> str:
    """*part* as Win32 path normalisation stores it (``GetFullPathName``, which
    ``Directory.CreateDirectory`` and ``File.Copy`` go through on .NET Framework
    4.5.1, Snaffler.csproj:11): a segment's single trailing ``.`` is dropped, and
    every trailing ``.`` and space of the last one.
    """
    if last:
        return part.rstrip(". ")
    return part[:-1] if part.endswith(".") and not part.endswith("..") else part


def _safe(parts: Iterable[str]) -> tuple[str, ...]:
    return tuple(part for part in parts if part not in ("", ".", ".."))


def mirror_relative_path(file_path: str) -> tuple[str, ...]:
    """The components of *file_path*'s copy below the mirror directory.

    A port of ``SnaffleFile`` (SnaffCore/Classifiers/FileResult.cs:53-67; identical in
    the Invoke-Scramble build, ScrambLib/Classifiers/FileResult.cs:58)::

        cleanedPath = sourcePath.Replace(':', '.').Replace('$', '.')
                                .Replace("\\\\", "\\");
        cleanedPath = cleanedPath.TrimStart('\\');
        Path.Combine(snafflePath, cleanedPath)

    followed by the Win32 normalisation the copy goes through (:func:`_win32_segment`),
    so ``\\\\FS01\\C$\\x\\a.ps1`` is stored as ``FS01\\C\\x\\a.ps1`` (``C.`` loses its
    dot) and ``C:\\Users\\a.txt`` as ``C\\Users\\a.txt``. Windows treats ``/`` as a
    separator too and the backslashes that remain after an odd run as one, so the
    components are the non-empty parts between ``\\`` or ``/``. ``.`` and ``..``
    components (only possible in a tampered log) are dropped: the result never leaves
    the mirror directory.
    """
    parts = _snaffle_path(file_path)
    return _safe(
        _win32_segment(part, i == len(parts) - 1) for i, part in enumerate(parts)
    )


def mirror_map(findings: Iterable[Finding], mirror_dir: Path) -> dict[str, Path]:
    """``finding_id -> local copy`` for the file findings whose mirror copy exists
    under *mirror_dir* (shares and directories are never mirrored).

    The copy is looked for where Windows stores it, then, for a mirror made by other
    means, at the path ``SnaffleFile`` computed before normalisation (``FS01\\C.``). It
    counts only if it is a regular file that resolves inside *mirror_dir* (a symlink
    planted in the mirror cannot point elsewhere); a path that cannot be examined
    (permission denied) has no copy.
    """
    root = mirror_dir.resolve()
    out: dict[str, Path] = {}
    for finding in findings:
        if not isinstance(finding, FileResult):
            continue
        candidates = dict.fromkeys(
            (
                mirror_relative_path(finding.file_path),
                _safe(_snaffle_path(finding.file_path)),
            )
        )
        for parts in candidates:
            if not parts:
                continue
            local = mirror_dir.joinpath(*parts)
            try:
                if local.is_file() and local.resolve().is_relative_to(root):
                    out[finding.finding_id] = local
                    break
            except OSError:
                continue
    return out
