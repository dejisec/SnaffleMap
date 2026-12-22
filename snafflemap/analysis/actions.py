"""Per-finding action templates, rendered as POSIX shell with every value quoted.

A detector's ``action`` is shell text written by the catalog author (trusted) with
``{placeholder}`` fields filled from the finding (untrusted: file names, hosts and
secrets come from the scanned network). Every substituted value goes through
:func:`shlex.quote`, so it is always a single shell word. Literal braces are written
``{{`` and ``}}``. Template lines may be comments (``# ...``) for steps that need
operator input.
"""

from __future__ import annotations

import re
import shlex
import string
from dataclasses import dataclass

PLACEHOLDERS: frozenset[str] = frozenset(
    {"path", "file", "host", "share", "secret", "user"}
)

#: Never in Windows file names. A value holding one is not rendered: a newline
#: would end a ``#`` comment line and a terminal may act on other controls when
#: the command is pasted.
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_FORMATTER = string.Formatter()


def template_placeholders(template: str) -> frozenset[str]:
    """Return the placeholders *template* uses.

    Raises ValueError for malformed braces, unknown placeholders, and format specs or
    conversions (``{file!r}``, ``{file:>10}``).
    """
    names: set[str] = set()
    try:
        parsed = list(_FORMATTER.parse(template))
    except ValueError as exc:
        raise ValueError(
            f"malformed template ({exc}); write literal braces as {{{{ }}}}"
        ) from exc
    for _literal, name, spec, conversion in parsed:
        if name is None:
            continue
        if name not in PLACEHOLDERS:
            allowed = ", ".join(f"{{{p}}}" for p in sorted(PLACEHOLDERS))
            raise ValueError(f"unknown placeholder {{{name}}}; use {allowed}")
        if spec or conversion:
            raise ValueError(
                f"placeholder {{{name}}} takes no format spec or conversion"
            )
        names.add(name)
    return frozenset(names)


@dataclass(frozen=True, kw_only=True)
class ActionValues:
    """The values a template can reference for one finding.

    *path* is the path Snaffler reported (the file to fetch), *file* its final component
    (the name a download is saved under), *host* and *share* its UNC parts, *secret* the
    credential the detector names and *user* its username. ``None`` or ``""`` means
    unknown, except that ``""`` is a real (blank) *secret*.
    """

    path: str | None = None
    file: str | None = None
    host: str | None = None
    share: str | None = None
    secret: str | None = None
    user: str | None = None


def _quote(name: str, value: str | None) -> str:
    if value is None or (value == "" and name != "secret"):
        return shlex.quote(f"<{name}>")
    if _CONTROL.search(value):
        return shlex.quote(f"<{name}: contains control characters>")
    if name == "file" and value.startswith("-"):
        # The tool would read a leading dash as an option.
        value = "./" + value
    return shlex.quote(value)


def render_action(template: str, values: ActionValues) -> str:
    """Fill *template* with *values*, each quoted as one POSIX shell word.

    Unknown values render as a quoted ``<name>`` marker, so the command stays
    syntactically safe and visibly incomplete.
    """
    out: list[str] = []
    for literal, name, _spec, _conversion in _FORMATTER.parse(template):
        out.append(literal)
        if name is not None:
            out.append(_quote(name, getattr(values, name)))
    return "".join(out)
