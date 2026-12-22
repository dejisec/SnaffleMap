"""The self-contained interactive HTML report.

The report is one HTML file: the CSS and the JS application
(``templates/report/``) inlined, and the data of :mod:`snafflemap.exporters.report_data`
in a ``<script id="sm-data" type="application/json">`` element.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path

from snafflemap.analysis.models import Enrichment
from snafflemap.delta import GoneFinding
from snafflemap.exporters.markup import inline_style, template_env, write_text
from snafflemap.exporters.report_data import build_data
from snafflemap.models import ResultSet
from snafflemap.provenance import Provenance
from snafflemap.sorters import SortKey
from snafflemap.suppress import Suppression

_REPORT_DIR = Path(__file__).resolve().parent.parent / "templates" / "report"
_JS_ORDER = [
    "dom.js",
    "data.js",
    "query.js",
    "facets.js",
    "sortgroup.js",
    "store.js",
    "commands.js",
    "view.js",
    "list.js",
    "detail.js",
    "rail.js",
    "map.js",
    "report.js",
    "triage.js",
    "app.js",
]

#: Anything in the JS that opens or closes a script element, or the comment
#: opener that would put the HTML parser into the double-escaped state.
#: ``\\x3C`` is ``<`` in a JS string, template or regex, and inert in a
#: comment.
_JS_BREAKOUT = re.compile(r"<(?=!--|/?script)", re.IGNORECASE)


def _read_assets() -> tuple[str, str]:
    css = (_REPORT_DIR / "app.css").read_text(encoding="utf-8")
    js_parts = [
        (_REPORT_DIR / "js" / name).read_text(encoding="utf-8") for name in _JS_ORDER
    ]
    return css, "\n".join(js_parts)


def _inline_assets() -> tuple[str, str]:
    css, js = _read_assets()
    return inline_style(css), _JS_BREAKOUT.sub(r"\\x3C", js)


def _json_for_script(obj: object) -> str:
    """Serialize to JSON safe to embed in an HTML <script> element.

    ``ensure_ascii`` escapes U+2028/U+2029 and lone surrogates (a path the parser read
    with ``surrogateescape``, which UTF-8 cannot encode). ``<``, ``>`` and ``&`` are
    escaped too, so a literal ``</script>`` or HTML in the data cannot end the script
    element.
    """
    text = json.dumps(obj, ensure_ascii=True, separators=(",", ":"))
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def _csp(script: str) -> str:
    """Only the inlined application may run (by hash); nothing is fetched or sent."""
    digest = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest())
    return (
        "default-src 'none'; "
        f"script-src 'sha256-{digest.decode('ascii')}'; "
        "style-src 'unsafe-inline'; img-src data: blob:; connect-src 'none'; "
        "form-action 'none'; base-uri 'none'"
    )


def export(
    result_set: ResultSet,
    path: str | Path,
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
    link_base: str | Path | None = None,
) -> None:
    """Write the self-contained interactive report of *result_set* to *path*.

    The arguments are those of :func:`build_data`; *link_base* defaults to *path*'s
    directory.
    """
    path = Path(path)
    sm_data = build_data(
        result_set,
        enrichment=enrichment,
        report_name=report_name,
        report_id=report_id,
        provenance=provenance,
        sort=sort,
        triage=triage,
        suppressions=suppressions,
        delta=delta,
        gone=gone,
        suppressed=suppressed,
        mirror=mirror,
        mirror_enabled=mirror_enabled,
        link_base=Path(link_base) if link_base is not None else path.parent,
    )
    app_css, app_js = _inline_assets()
    html = (
        template_env()
        .get_template("report/shell.html.j2")
        .render(
            title=sm_data["report_name"],
            redaction=sm_data["redaction"],
            csp=_csp(app_js),
            app_css=app_css,
            app_js=app_js,
            sm_data_json=_json_for_script(sm_data),
        )
    )
    write_text(path, html)
