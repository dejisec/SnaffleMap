"""Links to findings and to local copies."""

from __future__ import annotations

import os
import re
import urllib.parse
from pathlib import Path

_DEVICE_UNC = re.compile(r"\\\\[?.]\\unc\\", re.IGNORECASE)
_DEVICE = re.compile(r"\\\\[?.]\\")
_DRIVE = re.compile(r"[A-Za-z]:\Z")


def _quote(segment: str) -> str:
    # Lone surrogates (undecodable names) are percent-encoded instead of failing.
    return urllib.parse.quote(segment, safe="", errors="surrogatepass")


def _segments(path: str) -> tuple[str, list[str]] | None:
    """``("//host", [share, ...])`` for a UNC path, ``("///C:", [...])`` for a drive
    path, with every segment percent-encoded; ``None`` for anything else
    (relative, empty).
    """
    p = path.replace("/", "\\")
    if _DEVICE_UNC.match(p):
        p = "\\\\" + p[8:]
    elif _DEVICE.match(p):
        p = p[4:]
    if p.startswith("\\\\"):
        parts = [s for s in p[2:].split("\\") if s]
        if not parts:
            return None
        return "//" + _quote(parts[0]), [_quote(s) for s in parts[1:]]
    drive, _, rest = p.partition("\\")
    if _DRIVE.match(drive):
        return "///" + drive, [_quote(s) for s in rest.split("\\") if s]
    return None


def _url(root: str, parts: list[str]) -> str:
    if not parts and root.startswith("///"):
        return f"file:{root}/"
    return "file:" + "/".join([root, *parts])


def file_url(path: str) -> str | None:
    """A ``file:`` URL for the Windows *path* with every segment percent-encoded:
    ``\\\\FS01\\Dev\\C#\\a b`` -> ``file://FS01/Dev/C%23/a%20b``, ``C:\\x`` ->
    ``file:///C:/x``. ``None`` for a path that is neither UNC nor drive-rooted.
    """
    split = _segments(path)
    if split is None:
        return None
    return _url(*split)


def folder_url(path: str) -> str | None:
    """:func:`file_url` of the folder holding the file *path* (a share root
    for a file directly in a share)."""
    split = _segments(path)
    if split is None:
        return None
    root, parts = split
    unc = not root.startswith("///")
    return _url(root, parts[: max(len(parts) - 1, 1 if unc else 0)])


def relative_href(target: Path, base: Path) -> str:
    """A URL for *target* relative to the directory *base* (an absolute ``file:`` URI
    when there is no relative path, e.g. another drive).
    """
    try:
        rel = os.path.relpath(target.resolve(), base.resolve())
    except ValueError:
        return target.resolve().as_uri()
    return urllib.parse.quote(Path(rel).as_posix(), safe="/")
