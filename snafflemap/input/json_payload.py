"""The SnafflerMessage captured in an entry's ``eventProperties``, as result fields."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from snafflemap.input.common import parse_utc
from snafflemap.input.grammar import DirFields, Fields, FileFields, ShareFields
from snafflemap.input.nlog_template import ExactText
from snafflemap.models import MAX_FILE_SIZE, Severity

_RESULT_TYPES = {"FileResult": "File", "ShareResult": "Share", "DirResult": "Dir"}


@dataclass(frozen=True, slots=True)
class Payload:
    """The SnafflerMessage NLog captured: *key* is the template hole (the triage
    name), *tag* the record tag of its ``Type``.
    """

    key: str
    tag: str
    data: dict[str, Any]
    when: datetime | None


class MissingFields(ValueError):
    pass


def known_severity(name: str | None) -> Severity | None:
    if name is None:
        return None
    try:
        return Severity.from_string(name)
    except ValueError:
        return None


def entry_time(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return parse_utc(value)
    except ValueError:
        return None


def captured_payload(properties: object) -> Payload | None:
    if not isinstance(properties, dict):
        return None
    for key, value in properties.items():
        if not isinstance(value, dict):
            continue
        kind = value.get("Type")
        tag = _RESULT_TYPES.get(kind) if isinstance(kind, str) else None
        data = value.get(kind) if tag else None
        if tag and isinstance(data, dict):
            return Payload(key, tag, data, entry_time(value.get("DateTime")))
    return None


def _object(data: dict[str, Any], key: str) -> dict[str, Any]:
    value = data.get(key)
    return value if isinstance(value, dict) else {}


def string_value(data: dict[str, Any], key: str) -> str | None:
    value = data.get(key)
    return value if isinstance(value, str) else None


def _flag(data: dict[str, Any], key: str) -> bool | None:
    value = data.get(key)
    return value if type(value) is bool else None


def file_fields(
    data: dict[str, Any], derived: FileFields | None, exact: ExactText
) -> tuple[FileFields, str | None]:
    """A FileResult (SnaffCore/Classifiers/FileResult.cs) as fields."""
    info = _object(data, "FileInfo")
    rule = _object(data, "MatchedRule")
    rw = _object(data, "RwStatus")
    text = _object(data, "TextResult")
    path = string_value(info, "FullName")
    size = info.get("Length")
    modified = entry_time(info.get("LastWriteTimeUtc")) or entry_time(
        info.get("LastWriteTime")
    )
    rule_name = string_value(rule, "RuleName")
    can_read, can_write, can_modify = (
        _flag(rw, key) for key in ("CanRead", "CanWrite", "CanModify")
    )
    missing = [
        label
        for label, value in (
            ("FileInfo.FullName", path),
            (
                "FileInfo.Length",
                size if type(size) is int and 0 <= size <= MAX_FILE_SIZE else None,
            ),
            ("FileInfo.LastWriteTimeUtc", modified),
            ("MatchedRule.RuleName", rule_name),
            ("RwStatus.CanRead", can_read),
            ("RwStatus.CanWrite", can_write),
            ("RwStatus.CanModify", can_modify),
        )
        if value is None
    ]
    if missing:
        raise MissingFields(", ".join(missing))
    assert path is not None and rule_name is not None and modified is not None
    # A rule without a TextResult (length, hash, certificate) logs "" for both
    # (SnaffleRunner.cs:447-455).
    strings = text.get("MatchedStrings")
    first = strings[0] if isinstance(strings, list) and strings else ""
    pattern = first if isinstance(first, str) else ""
    alt = string_value(_object(data, "AlternativeFileInfo"), "AlternativeFullFileName")
    file_path = exact(path, derived.file_path if derived else None) or path
    fields = FileFields(
        triage=None,
        rule_name=rule_name,
        can_read=bool(can_read),
        can_write=bool(can_write),
        can_modify=bool(can_modify),
        rule_pattern=exact(pattern, derived.rule_pattern if derived else None) or "",
        file_size=int(size),  # type: ignore[arg-type]
        size_exact=True,
        modified=modified,
        file_path=file_path,
        alt_path=exact(alt, derived.alt_path if derived else None),
        match_context=exact(
            string_value(text, "MatchContext") or "",
            derived.match_context if derived else None,
            context=True,
        )
        or "",
        path_uncertain=bool(derived and file_path != path and derived.path_uncertain),
    )
    return fields, string_value(rule, "Triage")


def share_fields(
    data: dict[str, Any], derived: ShareFields | None, exact: ExactText
) -> tuple[ShareFields, str | None]:
    """A ShareResult (SnaffCore/Classifiers/ShareResult.cs) as fields."""
    path = string_value(data, "SharePath")
    readable, writable, modifiable = (
        _flag(data, key) for key in ("RootReadable", "RootWritable", "RootModifyable")
    )
    missing = [
        label
        for label, value in (
            ("ShareResult.SharePath", path),
            ("ShareResult.RootReadable", readable),
            ("ShareResult.RootWritable", writable),
            ("ShareResult.RootModifyable", modifiable),
        )
        if value is None
    ]
    if missing:
        raise MissingFields(", ".join(missing))
    assert path is not None
    comment = exact(
        string_value(data, "ShareComment"), derived.comment if derived else None
    )
    fields = ShareFields(
        triage=None,
        share_path=exact(path, derived.share_path if derived else None) or path,
        can_read=bool(readable),
        can_write=bool(writable),
        can_modify=bool(modifiable),
        comment=comment or None,
    )
    return fields, string_value(data, "Triage")


def dir_fields(
    data: dict[str, Any], derived: DirFields | None, exact: ExactText
) -> tuple[DirFields, str | None]:
    """A DirResult (SnaffCore/Classifiers/DirResult.cs) as fields."""
    path = string_value(data, "DirPath")
    if path is None:
        raise MissingFields("DirResult.DirPath")
    fields = DirFields(None, exact(path, derived.dir_path if derived else None) or path)
    return fields, string_value(data, "Triage")


def path_values(fields: Fields) -> tuple[str | None, ...]:
    match fields:
        case FileFields():
            return fields.file_path, fields.alt_path
        case ShareFields():
            return (fields.share_path,)
        case DirFields():
            return (fields.dir_path,)


def text_values(fields: Fields) -> tuple[str | None, ...]:
    """The captured strings of *fields* other than its paths."""
    match fields:
        case FileFields():
            return fields.rule_pattern, fields.match_context
        case ShareFields():
            return (fields.comment,)
        case DirFields():
            return ()


def rule_semantics(payload: Payload) -> tuple[str | None, str | None]:
    """The matched rule's MatchLocation and MatchAction, when captured."""
    if payload.tag != "File":
        return None, None
    rule = _object(payload.data, "MatchedRule")
    return string_value(rule, "MatchLocation"), string_value(rule, "MatchAction")
