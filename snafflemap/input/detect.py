"""Recognising what kind of input a text is from its content."""

from __future__ import annotations

import json
import re
from pathlib import PurePath

from snafflemap.input.common import ParseError, iter_lines
from snafflemap.input.grammar import ResultGrammar
from snafflemap.input.records import BANNER_LINES, RESULT_TAGS, parse_record
from snafflemap.input.snaffler_json import ENTRY_KEYS, WRAPPER_HEAD

FORMATS = ("tsv", "plain", "json", "jsonl")
_SNIFF_LINES = 500
#: Whatever the version: the JSONL reader names one it cannot read.
_JSONL_SCHEMA_PREFIX = "snafflemap-jsonl/"
#: An object, or an array of objects. A ``[`` followed by anything else starts
#: text, such as a console capture opening with a C2 framework's ``[*] Tasked
#: beacon ...``.
_JSON_START = re.compile(r"\{|\[\s*(?:[{\]]|$)")
#: Longer first lines are not decoded to be classified: a JSONL header or an
#: NLog entry is far shorter, and a minified document is not worth decoding
#: twice.
_CLASSIFY_LIMIT = 1 << 20


def _json_format(line: str, source: str) -> str:
    """``json`` or ``jsonl`` for a first line that opens JSON.

    An array, the FixJSONOutput wrapper head (``{"entries": [``, possibly the whole
    document on one line), an overlong line and an incomplete JSON value (a
    pretty-printed document or a cut-off entry) are Snaffler JSON. A complete object
    must be a SnaffleMap JSONL header or an NLog entry
    (``time``/``level``/``message``/``eventProperties``, SnaffleRunner.cs:170-187).
    """
    if line.startswith("[") or WRAPPER_HEAD.match(line) or len(line) > _CLASSIFY_LIMIT:
        return "json"
    try:
        value = json.loads(line)
    except (ValueError, RecursionError):  # ValueError: also over-long integers
        return "json"
    schema = value.get("schema")
    if (
        value.get("type") == "meta"
        and isinstance(schema, str)
        and schema.startswith(_JSONL_SCHEMA_PREFIX)
    ):
        return "jsonl"
    if ENTRY_KEYS & value.keys():
        return "json"
    keys = ", ".join(sorted(value)[:8]) or "none"
    hint = (
        "; SnaffleMap JSONL written before the schema header must be re-exported"
        if value.get("type") in ("file", "share", "dir")
        else ""
    )
    raise ParseError(
        f"{source}: not a Snaffler JSON log or a SnaffleMap JSONL file: the "
        f"first line is a JSON object with keys {keys}{hint}",
        source=source,
    )


def detect_format(text: str, *, source: str) -> str:
    """``tsv``, ``plain``, ``json`` or ``jsonl``, judged by *text*'s content.

    The first non-blank line after any console banner tells SnaffleMap JSONL and
    Snaffler JSON from a text log, which needs a ``[who]SEP{date}SEP[Tag]`` record among
    the first lines. A text log is plain or TSV by the shape of its first result record,
    else by its separator (``-y`` sets a tab), else by the extension of *source*, which
    also decides for an input without content. Raises :class:`ParseError`, naming what
    was found, for anything else.
    """
    first: str | None = None
    separator: str | None = None
    for count, (_, line) in enumerate(iter_lines(text)):
        if count >= _SNIFF_LINES:
            break
        stripped = line.strip()
        if not stripped or stripped in BANNER_LINES:
            continue
        record = parse_record(line)
        if first is None:
            first = stripped
            if record is None and _JSON_START.match(stripped):
                return _json_format(stripped, source)
        if record is None:
            continue
        if record.tag in RESULT_TAGS and record.body:
            return ResultGrammar().shape(record.body, separator or record.separator)
        separator = separator or record.separator
    suffix = PurePath(source).suffix.lower()
    if separator is not None:
        return "tsv" if separator == "\t" or suffix == ".tsv" else "plain"
    if first is None:
        return {".json": "json", ".jsonl": "jsonl", ".tsv": "tsv"}.get(suffix, "plain")
    raise ParseError(
        f"{source}: not a Snaffler log (plain, TSV or JSON) or a SnaffleMap "
        f"JSONL file: no Snaffler record in the first {_SNIFF_LINES} lines; "
        f"the first line is {first[:80]!r}",
        source=source,
    )
