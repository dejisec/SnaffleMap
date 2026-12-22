"""Triage sidecar ``snafflemap-triage/2``: validation, loading and merging.

The sidecar carries an operator's triage decisions and suppressions between the HTML
report (which exports and imports it) and the CLI (``--triage``, ``--suppress``). The
report's ``store.js`` implements the same format, validation and merge rules;
``snafflemap/data/triage-sidecar.schema.json`` describes the document::

    {"schema": "snafflemap-triage/2",
     "report_id": "<non-empty string>",
     "exported_at": "<timestamp>",
     "triage": {"<finding_id>": {"status": "<status>", "starred": <bool>,
                                 "notes": [{"text": "...", "at": "<timestamp>",
                                            "by": "<optional operator>"}],
                                 "updated_at": "<timestamp>"}},
     "suppressions": [<suppression record, see snafflemap.suppress>]}

Every key shown is required except a note's ``by`` and a suppression's ``reason``; any
other key is an error. A finding_id is 16 lower-case hex digits. Every string must be
well-formed Unicode: a lone surrogate (JSON ``"\\ud800"``) is an error, as no output
could encode it. A timestamp is ISO 8601 with seconds and an explicit offset,
``YYYY-MM-DDTHH:MM:SS[.f{1,6}](Z|+HH:MM|-HH:MM)``, which both Python and JavaScript
parse the same way; the report writes UTC with milliseconds.

Merging (:func:`merge_triage`, :func:`merge_suppressions`) is the same on both sides.
Timestamps are compared as instants at millisecond precision. For a finding present in
both inputs the entry with the later ``updated_at`` supplies status, starred and
updated_at, the incoming one winning a tie; notes are the union of both, de-duplicated
on (by, instant, text) and stably ordered by instant. Suppressions keep the first of
each set of duplicates.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime, timedelta, timezone
from typing import Any, Literal, NotRequired, TypedDict

from snafflemap.jsondepth import check_depth
from snafflemap.suppress import SUPPRESSION_KINDS, Suppression

SCHEMA = "snafflemap-triage/2"

Status = Literal["new", "triaged", "confirmed-loot", "false-positive", "reported"]

#: In the order the report offers them (store.js STATUSES).
STATUSES: tuple[Status, ...] = (
    "new",
    "triaged",
    "confirmed-loot",
    "false-positive",
    "reported",
)

FINDING_ID = re.compile(r"[0-9a-f]{16}")
# json.loads joins valid pairs, so any surrogate left is lone.
_SURROGATE = re.compile("[\ud800-\udfff]")

# re.ASCII: unlike JavaScript's, a Unicode ``\d`` would accept other scripts'
# digits.
_TIMESTAMP = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?"
    r"(?:(Z)|([+-])(\d{2}):(\d{2}))",
    re.ASCII,
)
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)

_ROOT_KEYS = ("schema", "report_id", "exported_at", "triage", "suppressions")
_ENTRY_KEYS = ("status", "starred", "notes", "updated_at")
_NOTE_KEYS = ("text", "at")
_NOTE_OPTIONAL = ("by",)
_SUPPRESSION_KEYS = ("kind", "value", "created_at")
_SUPPRESSION_OPTIONAL = ("reason",)
_MAX_LISTED_PROBLEMS = 20


class Note(TypedDict):
    text: str
    at: str
    by: NotRequired[str]


class TriageEntry(TypedDict):
    status: Status
    starred: bool
    notes: list[Note]
    updated_at: str


class SuppressionRecord(TypedDict):
    kind: str
    value: str
    reason: NotRequired[str]
    created_at: str


class Sidecar(TypedDict):
    schema: str
    report_id: str
    exported_at: str
    triage: dict[str, TriageEntry]
    suppressions: list[SuppressionRecord]


class SidecarError(ValueError):
    """A sidecar cannot be read or is not a valid ``snafflemap-triage/2`` document.
    *problems* lists ``(path, message)`` for every defect found; a path is
    JSONPath-like, e.g. ``$.triage["0123456789abcdef"].notes[0].at``.
    """

    def __init__(
        self, source: str | None, problems: list[tuple[str, str]] | str
    ) -> None:
        self.source = source
        self.problems = [("$", problems)] if isinstance(problems, str) else problems
        listed = [f"{path}: {msg}" for path, msg in self.problems]
        if len(listed) > _MAX_LISTED_PROBLEMS:
            extra = len(listed) - _MAX_LISTED_PROBLEMS
            listed = [*listed[:_MAX_LISTED_PROBLEMS], f"... and {extra} more"]
        where = f"triage file {source}" if source else "triage sidecar"
        super().__init__(f"invalid {where}:\n  " + "\n  ".join(listed))


# ---- Timestamps


def parse_timestamp(text: str) -> datetime | None:
    """The aware datetime of a sidecar timestamp, ``None`` if *text* is not one."""
    m = _TIMESTAMP.fullmatch(text)
    if m is None:
        return None
    year, month, day, hour, minute, second = (int(g) for g in m.groups()[:6])
    micro = int((m.group(7) or "").ljust(6, "0"))
    if m.group(8):
        tz = UTC
    else:
        oh, om = int(m.group(10)), int(m.group(11))
        if oh > 23 or om > 59:
            return None
        sign = -1 if m.group(9) == "-" else 1
        tz = timezone(sign * timedelta(hours=oh, minutes=om))
    try:
        return datetime(year, month, day, hour, minute, second, micro, tzinfo=tz)
    except ValueError:
        return None


def timestamp_ms(text: str) -> int:
    """Milliseconds since the Unix epoch, the precision at which both implementations
    compare instants.
    """
    parsed = parse_timestamp(text)
    if parsed is None:
        raise ValueError(f"not a sidecar timestamp: {text!r}")
    return (parsed - _EPOCH) // timedelta(milliseconds=1)


def format_timestamp(value: datetime) -> str:
    """*value* in UTC as JavaScript's ``Date.prototype.toISOString`` writes it."""
    if value.utcoffset() is None:
        raise ValueError(f"timestamp must be timezone-aware, got {value!r}")
    utc = value.astimezone(UTC)
    return utc.isoformat(timespec="milliseconds").replace("+00:00", "Z")


# ---- Validation


def _json_type(value: object) -> str:
    match value:
        case None:
            return "null"
        case bool():
            return "boolean"
        case int() | float():
            return "number"
        case str():
            return "string"
        case list():
            return "array"
        case dict():
            return "object"
    return type(value).__name__


class _Checker:
    def __init__(self) -> None:
        self.problems: list[tuple[str, str]] = []

    def fail(self, path: str, message: str) -> None:
        self.problems.append((path, message))

    def object(
        self,
        value: object,
        path: str,
        required: tuple[str, ...],
        optional: tuple[str, ...] = (),
    ) -> dict[str, Any] | None:
        """*value* if it is an object with exactly the allowed keys."""
        if type(value) is not dict:
            self.fail(path, f"expected an object, got {_json_type(value)}")
            return None
        for key in value:
            if key not in required and key not in optional:
                self.fail(f"{path}.{key}", "unknown key")
        for key in required:
            if key not in value:
                self.fail(f"{path}.{key}", "missing")
        return value

    def string(self, obj: dict[str, Any], key: str, path: str) -> str | None:
        if key not in obj:
            return None
        value = obj[key]
        if type(value) is not str:
            self.fail(f"{path}.{key}", f"expected a string, got {_json_type(value)}")
            return None
        if not value:
            self.fail(f"{path}.{key}", "must not be empty")
            return None
        if not self.well_formed(value, f"{path}.{key}"):
            return None
        return value

    def well_formed(self, value: str, path: str) -> bool:
        if _SURROGATE.search(value):
            self.fail(path, "must be well-formed Unicode (contains a lone surrogate)")
            return False
        return True

    def timestamp(self, obj: dict[str, Any], key: str, path: str) -> None:
        if key not in obj:
            return
        value = obj[key]
        if type(value) is not str or parse_timestamp(value) is None:
            self.fail(
                f"{path}.{key}",
                f"expected a timestamp like 2026-01-31T09:30:00.000Z, got "
                f"{json.dumps(value, ensure_ascii=False)}",
            )

    def entry(self, value: object, path: str) -> None:
        entry = self.object(value, path, _ENTRY_KEYS)
        if entry is None:
            return
        if "status" in entry and entry["status"] not in STATUSES:
            self.fail(
                f"{path}.status",
                f"expected one of {', '.join(STATUSES)}, got "
                f"{json.dumps(entry['status'], ensure_ascii=False)}",
            )
        if "starred" in entry and type(entry["starred"]) is not bool:
            self.fail(
                f"{path}.starred",
                f"expected a boolean, got {_json_type(entry['starred'])}",
            )
        self.timestamp(entry, "updated_at", path)
        notes = entry.get("notes", [])
        if type(notes) is not list:
            self.fail(f"{path}.notes", f"expected an array, got {_json_type(notes)}")
            return
        for i, raw in enumerate(notes):
            note_path = f"{path}.notes[{i}]"
            note = self.object(raw, note_path, _NOTE_KEYS, _NOTE_OPTIONAL)
            if note is None:
                continue
            if "text" in note and type(note["text"]) is not str:
                self.fail(
                    f"{note_path}.text",
                    f"expected a string, got {_json_type(note['text'])}",
                )
            elif "text" in note:
                self.well_formed(note["text"], f"{note_path}.text")
            self.timestamp(note, "at", note_path)
            self.string(note, "by", note_path)

    def suppression(self, value: object, path: str) -> None:
        supp = self.object(value, path, _SUPPRESSION_KEYS, _SUPPRESSION_OPTIONAL)
        if supp is None:
            return
        kind = supp.get("kind")
        if "kind" in supp and kind not in SUPPRESSION_KINDS:
            self.fail(
                f"{path}.kind",
                f"expected one of {', '.join(SUPPRESSION_KINDS)}, got "
                f"{json.dumps(kind, ensure_ascii=False)}",
            )
        val = self.string(supp, "value", path)
        if kind == "finding" and val is not None and not FINDING_ID.fullmatch(val):
            self.fail(f"{path}.value", "expected a finding id (16 lower-case hex)")
        self.string(supp, "reason", path)
        self.timestamp(supp, "created_at", path)


def _key_path(base: str, key: str) -> str:
    return f"{base}[{json.dumps(key, ensure_ascii=False)}]"


def sidecar_problems(data: object) -> list[tuple[str, str]]:
    """Every defect of *data* as a ``snafflemap-triage/2`` document, as ``(path,
    message)`` pairs; empty when it is valid.
    """
    check = _Checker()
    doc = check.object(data, "$", _ROOT_KEYS)
    if doc is None:
        return check.problems
    if "schema" in doc and doc["schema"] != SCHEMA:
        check.fail(
            "$.schema",
            f"expected {SCHEMA!r}, got {json.dumps(doc['schema'], ensure_ascii=False)}",
        )
    check.string(doc, "report_id", "$")
    check.timestamp(doc, "exported_at", "$")
    triage = doc.get("triage", {})
    if type(triage) is not dict:
        check.fail("$.triage", f"expected an object, got {_json_type(triage)}")
    else:
        for fid, entry in triage.items():
            path = _key_path("$.triage", fid)
            if not FINDING_ID.fullmatch(fid):
                check.fail(path, "key is not a finding id (16 lower-case hex)")
            check.entry(entry, path)
    supps = doc.get("suppressions", [])
    if type(supps) is not list:
        check.fail("$.suppressions", f"expected an array, got {_json_type(supps)}")
    else:
        for i, supp in enumerate(supps):
            check.suppression(supp, f"$.suppressions[{i}]")
    return check.problems


def validate_sidecar(data: object, *, source: str | None = None) -> Sidecar:
    """*data* as a :class:`Sidecar`; raises :class:`SidecarError` naming every defect
    when it is not a valid one.
    """
    problems = sidecar_problems(data)
    if problems:
        raise SidecarError(source, problems)
    return data  # type: ignore[return-value]


def load_sidecar(path: str | os.PathLike[str]) -> Sidecar:
    label = os.fspath(path)
    try:
        with open(path, encoding="utf-8-sig") as fh:
            text = fh.read()
    except OSError as exc:
        raise SidecarError(label, f"cannot read: {exc.strerror or exc}") from exc
    except UnicodeDecodeError as exc:
        raise SidecarError(label, f"not UTF-8 text: {exc.reason}") from exc
    try:
        data = check_depth(json.loads(text))
    except json.JSONDecodeError as exc:
        raise SidecarError(
            label, f"not JSON: {exc.msg} at line {exc.lineno} column {exc.colno}"
        ) from exc
    except RecursionError as exc:
        raise SidecarError(label, "not JSON: nested too deeply") from exc
    except ValueError as exc:  # e.g. an integer over Python's 4300-digit limit
        raise SidecarError(label, f"not JSON: {exc}") from exc
    return validate_sidecar(data, source=label)


# ---- Building and merging


def new_sidecar(
    report_id: str,
    triage: Mapping[str, TriageEntry] | None = None,
    suppressions: Iterable[SuppressionRecord] = (),
    *,
    exported_at: datetime | None = None,
) -> Sidecar:
    """A valid sidecar for *report_id*, exported at *exported_at* (now by default).
    Raises :class:`SidecarError` if the parts are invalid.
    """
    doc = {
        "schema": SCHEMA,
        "report_id": report_id,
        "exported_at": format_timestamp(exported_at or datetime.now(UTC)),
        "triage": dict(triage or {}),
        "suppressions": list(suppressions),
    }
    return validate_sidecar(doc)


def _merge_notes(a: list[Note], b: list[Note]) -> list[Note]:
    seen: set[tuple[str, int, str]] = set()
    out: list[tuple[int, Note]] = []
    for note in (*a, *b):
        at = timestamp_ms(note["at"])
        key = (note.get("by", ""), at, note["text"])
        if key not in seen:
            seen.add(key)
            out.append((at, dict(note)))  # type: ignore[arg-type]
    out.sort(key=lambda pair: pair[0])
    return [note for _, note in out]


def _copy_entry(entry: TriageEntry) -> TriageEntry:
    return {
        "status": entry["status"],
        "starred": entry["starred"],
        "notes": [dict(n) for n in entry["notes"]],  # type: ignore[misc]
        "updated_at": entry["updated_at"],
    }


def merge_triage(
    base: Mapping[str, TriageEntry], incoming: Mapping[str, TriageEntry]
) -> dict[str, TriageEntry]:
    """Union of two validated triage maps. Neither input is modified."""
    out = {fid: _copy_entry(e) for fid, e in base.items()}
    for fid, inc in incoming.items():
        cur = out.get(fid)
        if cur is None:
            out[fid] = _copy_entry(inc)
            continue
        newer = timestamp_ms(inc["updated_at"]) >= timestamp_ms(cur["updated_at"])
        winner = inc if newer else cur
        out[fid] = {
            "status": winner["status"],
            "starred": winner["starred"],
            "notes": _merge_notes(cur["notes"], inc["notes"]),
            "updated_at": winner["updated_at"],
        }
    return out


def merge_suppressions(
    base: Iterable[SuppressionRecord], incoming: Iterable[SuppressionRecord]
) -> list[SuppressionRecord]:
    """Union of two validated suppression lists, keeping the first of each set of
    duplicates.
    """
    seen: set[tuple[str, str]] = set()
    out: list[SuppressionRecord] = []
    for record in (*base, *incoming):
        key = Suppression.from_record(record).key
        if key not in seen:
            seen.add(key)
            out.append(dict(record))  # type: ignore[arg-type]
    return out


def merge_sidecars(base: Sidecar, incoming: Sidecar) -> Sidecar:
    """Merge two validated sidecars; the result keeps *base*'s report_id and the
    later exported_at.
    """
    later = (
        incoming
        if timestamp_ms(incoming["exported_at"]) >= timestamp_ms(base["exported_at"])
        else base
    )
    return {
        "schema": SCHEMA,
        "report_id": base["report_id"],
        "exported_at": later["exported_at"],
        "triage": merge_triage(base["triage"], incoming["triage"]),
        "suppressions": merge_suppressions(
            base["suppressions"], incoming["suppressions"]
        ),
    }


def suppressions_of(doc: Sidecar) -> list[Suppression]:
    return [Suppression.from_record(r) for r in doc["suppressions"]]
