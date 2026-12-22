"""Static HTML export: the findings as plain tables, with no script.

Every value from the scan is autoescaped and has its invisible characters written as
escapes; ``[folder]`` links are percent-encoded ``file:`` URLs. A
Content-Security-Policy allows nothing but the page's own stylesheet, by its hash.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from markupsafe import Markup

from snafflemap.analysis.models import Enrichment
from snafflemap.delta import GoneFinding
from snafflemap.exporters.describe import provenance_rows
from snafflemap.exporters.markup import (
    inline_style,
    static_csp,
    template_env,
    write_text,
)
from snafflemap.exporters.rows import by_severity, rows
from snafflemap.exporters.text import human_size, perms, snaffler_utc, visible
from snafflemap.exporters.urls import file_url, folder_url
from snafflemap.models import DirResult, FileResult, ResultSet, ShareResult
from snafflemap.provenance import Provenance
from snafflemap.suppress import Suppression

__all__ = ["export"]


def export(
    result_set: ResultSet,
    path: str | Path,
    *,
    enrichment: Mapping[str, Enrichment] | None = None,
    delta: Mapping[str, str] | None = None,
    gone: Sequence[GoneFinding] = (),
    suppressed: Mapping[str, Suppression] | None = None,
    provenance: Provenance | None = None,
) -> None:
    """Write *result_set* as a static HTML page to *path*.

    *enrichment* adds a Score column, *delta* (finding id -> status) and *suppressed*
    (finding id -> matching suppression) a Status column. *gone* (``--delta``: baseline
    findings absent now) gets a section of its own.
    """
    provenance = provenance or Provenance.now()
    current, gone_rows = rows(
        result_set,
        enrichment=enrichment or {},
        delta=delta,
        suppressed=suppressed or {},
        gone=gone,
    )
    env = template_env()
    env.filters.update(
        visible=visible,
        perms=perms,
        human_size=human_size,
        snaffler_utc=snaffler_utc,
        file_url=file_url,
        folder_url=folder_url,
    )
    assert env.loader is not None
    css, _, _ = env.loader.get_source(env, "static.css")
    style = inline_style(css)
    files = [r for r in current if isinstance(r.finding, FileResult)]
    page = env.get_template("static.html.j2").render(
        csp=static_csp(style),
        style=Markup(style),
        provenance=provenance_rows(provenance),
        redaction=provenance.redaction,
        files=files,
        file_groups=by_severity(files),
        shares=[r for r in current if isinstance(r.finding, ShareResult)],
        dirs=[r for r in current if isinstance(r.finding, DirResult)],
        gone=gone_rows,
        scored=any(r.enrichment for r in current),
        noted=any(r.status for r in current),
    )
    write_text(Path(path), page)
