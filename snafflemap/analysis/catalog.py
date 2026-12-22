"""The detector and extractor catalog: the built-ins, and a custom TOML file merged
over them.
"""

from __future__ import annotations

import difflib
import tomllib
from dataclasses import MISSING, fields, replace
from pathlib import Path
from typing import Any

from snafflemap.analysis.detectors import DETECTORS
from snafflemap.analysis.extractors import EXTRACTORS
from snafflemap.analysis.models import Catalog, Detector, Extractor


def builtin_catalog() -> Catalog:
    return Catalog(detectors=DETECTORS, extractors=EXTRACTORS)


class CatalogError(Exception):
    """A custom catalog file is invalid; the message names the entry and field."""


_KINDS = ("detector", "extractor")
_ENABLED = "enabled"


def _suggest(name: str, choices: list[str]) -> str:
    close = difflib.get_close_matches(name, choices, n=1)
    return f" (did you mean {close[0]!r}?)" if close else ""


def _check_type(where: str, key: str, value: object, declared: str) -> object:
    """Check *value* against the declared dataclass field type; TOML arrays become
    tuples.
    """
    if declared == "tuple[str, ...]":
        if isinstance(value, str):
            raise CatalogError(
                f"{where}: {key} must be a list of strings, not a string "
                f"(write {key} = [{value!r}])"
            )
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise CatalogError(f"{where}: {key} must be a list of strings")
        return tuple(value)
    if declared == "bool":
        if not isinstance(value, bool):
            raise CatalogError(f"{where}: {key} must be true or false")
        return value
    if declared == "int":
        if isinstance(value, bool) or not isinstance(value, int):
            raise CatalogError(f"{where}: {key} must be an integer")
        return value
    if not isinstance(value, str):  # "str" and "str | None"
        raise CatalogError(f"{where}: {key} must be a string")
    return value


def _build[T: (Detector, Extractor)](
    cls: type[T], kind: str, index: int, raw: object
) -> tuple[str, T | None]:
    """Build one ``[[kind]]`` table; ``None`` for an ``enabled = false`` entry."""
    where = f"{kind}[{index}]"
    if not isinstance(raw, dict):
        raise CatalogError(f"{where} must be a table ([[{kind}]])")
    item_id = raw.get("id")
    if not isinstance(item_id, str):
        raise CatalogError(f"{where}: needs an id string")
    where = f"{kind} {item_id!r}"
    schema = {f.name: f for f in fields(cls) if f.init}
    allowed = [*schema, _ENABLED]
    for key in raw:
        if key not in allowed:
            raise CatalogError(f"{where}: unknown key {key!r}{_suggest(key, allowed)}")
    enabled = raw.get(_ENABLED, True)
    if not isinstance(enabled, bool):
        raise CatalogError(f"{where}: {_ENABLED} must be true or false")
    if not enabled:
        extra = sorted(set(raw) - {"id", _ENABLED})
        if extra:
            raise CatalogError(
                f"{where}: {_ENABLED} = false removes the entry; "
                f"drop {', '.join(extra)}"
            )
        return item_id, None
    missing = [
        name
        for name, f in schema.items()
        if f.default is MISSING and f.default_factory is MISSING and name not in raw
    ]
    if missing:
        raise CatalogError(f"{where}: missing required {', '.join(missing)}")
    kwargs: dict[str, Any] = {
        key: _check_type(where, key, value, str(schema[key].type))
        for key, value in raw.items()
        if key != _ENABLED
    }
    try:
        return item_id, cls(**kwargs)
    except ValueError as exc:
        raise CatalogError(f"{where}: {exc}") from exc


def _section[T: (Detector, Extractor)](
    data: dict[str, object], kind: str, cls: type[T], builtins: tuple[T, ...]
) -> tuple[T, ...]:
    """The built-ins of one kind with the file's ``[[kind]]`` entries merged over
    them by id.
    """
    raw_list = data.get(kind, [])
    if not isinstance(raw_list, list):
        raise CatalogError(f"{kind} must be an array of tables ([[{kind}]])")
    entries = [_build(cls, kind, i, raw) for i, raw in enumerate(raw_list)]
    by_id = {item.id: item for item in builtins}
    seen: set[str] = set()
    for item_id, item in entries:
        if item_id in seen:
            raise CatalogError(f"{kind} {item_id!r} is defined twice")
        seen.add(item_id)
        if item is not None:
            by_id[item_id] = item
        elif item_id in by_id:
            del by_id[item_id]
        else:
            raise CatalogError(
                f"{kind} {item_id!r}: {_ENABLED} = false names no built-in "
                f"{kind}{_suggest(item_id, list(by_id))}"
            )
    return tuple(by_id.values())


def _prune_supersedes(detectors: tuple[Detector, ...]) -> tuple[Detector, ...]:
    """Drop removed detectors from the *supersedes* of the built-ins left.

    Disabling a generic built-in (``code-secret``) must not invalidate the built-ins
    that replace it. A user-authored *supersedes* is kept as written, so a typo there is
    still an error.
    """
    known = {d.id for d in detectors}
    builtin = {id(d) for d in DETECTORS}
    return tuple(
        replace(d, supersedes=tuple(s for s in d.supersedes if s in known))
        if id(d) in builtin and not set(d.supersedes) <= known
        else d
        for d in detectors
    )


def load_catalog(path: str | Path) -> Catalog:
    """Load a TOML catalog and merge it over the built-ins.

    The file holds ``[[detector]]`` and ``[[extractor]]`` tables whose keys are the
    :class:`Detector` / :class:`Extractor` fields, plus ``enabled``. Merging is by id:
    an entry with a built-in id replaces that built-in entirely (fields are not merged)
    and keeps its position; ``enabled = false`` with only the id removes a built-in,
    also from the other built-ins' ``supersedes``; new ids are appended in file order.
    *rule_names* may name custom Snaffler rules.

    Raises :class:`CatalogError` for unreadable TOML, unknown top-level or entry keys
    (with a suggestion), wrong types (including a bare string where a list is expected),
    invalid regexes, ids repeated within the file, and every other constraint
    :class:`Detector`, :class:`Extractor` and :class:`Catalog` enforce.
    """
    path = Path(path)
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise CatalogError(f"cannot read catalog {path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise CatalogError(f"cannot read catalog {path}: not UTF-8 ({exc})") from exc

    for key in data:
        if key not in _KINDS:
            raise CatalogError(
                f"unknown top-level key {key!r}{_suggest(key, list(_KINDS))}; "
                "use [[detector]] and [[extractor]] tables"
            )
    detectors = _prune_supersedes(_section(data, "detector", Detector, DETECTORS))
    extractors = _section(data, "extractor", Extractor, EXTRACTORS)
    try:
        return Catalog(detectors=detectors, extractors=extractors)
    except ValueError as exc:
        raise CatalogError(str(exc)) from exc
