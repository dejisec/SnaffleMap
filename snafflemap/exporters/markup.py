"""Templates, inline styles and file writing shared by the HTML and text formats."""

from __future__ import annotations

import base64
import hashlib
import re
from pathlib import Path

from jinja2 import Environment, PackageLoader, StrictUndefined

_STYLE_END = re.compile(r"</(style)", re.IGNORECASE)


def inline_style(css: str) -> str:
    """*css* safe to place inside ``<style>``: every ``</style`` (any case) becomes
    ``<\\/style``, which CSS reads the same.
    """
    return _STYLE_END.sub(r"<\\/\1", css)


def static_csp(style: str) -> str:
    """The Content-Security-Policy of a static page: only the inline *style* is
    allowed, by its SHA-256.
    """
    digest = base64.b64encode(hashlib.sha256(style.encode("utf-8")).digest())
    return (
        "default-src 'none'; "
        f"style-src 'sha256-{digest.decode('ascii')}'; "
        "base-uri 'none'; form-action 'none'"
    )


def template_env() -> Environment:
    """A Jinja environment for the package templates: autoescaped, and failing on an
    undefined name.
    """
    return Environment(
        loader=PackageLoader("snafflemap", "templates"),
        autoescape=True,
        undefined=StrictUndefined,
        keep_trailing_newline=True,
    )


def write_text(path: Path, text: str, *, encoding: str = "utf-8") -> None:
    """Write *text* to *path*, creating its directory. A character the encoding
    cannot hold (a lone surrogate from an undecodable file name) is written as a
    ``\\udcXX`` escape.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding=encoding, errors="backslashreplace")
