"""The payloads of ``[File]``, ``[Share]`` and ``[Dir]`` records, plain and TSV: the
templates at Snaffler/SnaffleRunner.cs:64-77, filled in at :375-484.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache

from snafflemap.dotnet_regex import ALWAYS_ESCAPED
from snafflemap.input.common import Diagnostics, parse_utc
from snafflemap.input.path_split import PathCut, PathSplit, choose_split
from snafflemap.input.records import U_DATE
from snafflemap.models import MAX_FILE_SIZE, Severity
from snafflemap.snaffler_rules import MATCH_LOCATION_FILE_CONTENT_AS_STRING, rule_info
from snafflemap.text import plural

#: Prefix of the SCCM original name in the altname field
#: (SnaffleRunner.cs:457-477).
ALT_MARKER = "#_as_#"

#: See :attr:`snafflemap.models.RunInfo.layout`.
LAYOUT_CURRENT = "current"
LAYOUT_LEGACY = "legacy"
LAYOUT_PRE_0912 = "pre-0.9.12"
LAYOUT_MIXED = "mixed"

#: Cannot occur in a Windows path, so a TSV path ends at the first one.
_PATH_SAFE_SEPARATORS = frozenset('\t|<>"?*') | {chr(c) for c in range(32)}

_SIZE_UNITS = ("B", "kB", "MB", "GB", "TB", "PB", "EB")


class RecordError(ValueError):
    """A result record whose payload cannot be read.

    *fatal* is ``False`` for payloads Snaffler itself left empty, which are
    reported but never fail a strict parse; *summarised* errors are reported
    once per input (:func:`grammar_notes`) instead of per line.
    """

    def __init__(
        self, message: str, *, fatal: bool = True, summarised: bool = False
    ) -> None:
        super().__init__(message)
        self.fatal = fatal
        self.summarised = summarised


@dataclass(frozen=True, slots=True)
class FileFields:
    """The values of a ``[File]`` payload. *triage* is ``None`` when the JSON message
    names the message class in its place.
    """

    triage: str | None
    rule_name: str
    can_read: bool
    can_write: bool
    can_modify: bool
    rule_pattern: str
    file_size: int
    size_exact: bool
    modified: datetime
    file_path: str
    alt_path: str | None
    match_context: str
    path_uncertain: bool = False


@dataclass(frozen=True, slots=True)
class ShareFields:
    """The values of a ``[Share]`` payload (only plain output has a comment)."""

    triage: str | None
    share_path: str
    can_read: bool
    can_write: bool
    can_modify: bool
    comment: str | None


@dataclass(frozen=True, slots=True)
class DirFields:
    triage: str | None
    dir_path: str


type Fields = FileFields | ShareFields | DirFields


def _rule_location(rule_name: str) -> str | None:
    info = rule_info(rule_name)
    return info.match_location if info is not None else None


def _content(location: str | None) -> bool:
    """Whether a rule at *location* may have matched file content (an unknown custom
    rule may).
    """
    return location in (MATCH_LOCATION_FILE_CONTENT_AS_STRING, None)


_HEAD = r"(?:\{(?P<tri>[A-Za-z]+)\}|(?P<cls>[A-Za-z_][\w.]*))"
_PLAIN_FILE = re.compile(
    rf"{_HEAD}<(?P<rule>[^|]*)\|(?P<rwm>R?W?M?)\|(?P<pat>.*?)"
    rf"\|(?P<int>[0-9]+)(?:[^0-9|A-Za-z](?P<frac>[0-9]))?"
    rf"(?P<unit>{'|'.join(_SIZE_UNITS)})\|(?P<mt>{U_DATE})>\((?P<rest>.*)",
    re.DOTALL,
)
_PLAIN_SHARE = re.compile(
    rf"{_HEAD}<(?P<path>[^>]*)>\((?P<rwm>R?W?M?)\)(?: (?P<comment>.*))?", re.DOTALL
)
_PLAIN_DIR = re.compile(rf"{_HEAD}\((?P<path>.*)\)", re.DOTALL)
_CLASS_HEAD = re.compile(r"[A-Za-z_][\w.]*[<(]")


@dataclass(frozen=True, slots=True)
class _TsvGrammar:
    current: re.Pattern[str]
    no_modify: re.Pattern[str]
    culture_date: re.Pattern[str]
    share: re.Pattern[str]
    dir: re.Pattern[str]


@lru_cache(maxsize=16)
def _tsv_grammar(sep: str) -> _TsvGrammar:
    s = re.escape(sep)
    head = rf"(?P<tri>[A-Za-z]+){s}(?P<rule>[^{s}]*){s}(?P<r>R?){s}(?P<w>W?){s}"
    tail = rf"(?P<pat>.*?){s}(?P<size>[0-9]+){s}(?P<mt>{U_DATE}){s}(?P<rest>.*)"
    return _TsvGrammar(
        current=re.compile(rf"{head}(?P<m>M?){s}{tail}", re.DOTALL),
        no_modify=re.compile(head + tail, re.DOTALL),
        culture_date=re.compile(
            # The lookahead fails a field no separator ends in one pass, before the
            # search for the date's digits backtracks through it.
            rf"[A-Za-z]+{s}[^{s}]*{s}R?{s}W?{s}(?:M?{s})?.*?{s}[0-9]+{s}"
            rf"(?=[^{s}]*{s})[^{s}]*[0-9][./-][0-9][^{s}]*{s}",
            re.DOTALL,
        ),
        share=re.compile(
            rf"(?P<tri>[A-Za-z]+){s}(?P<path>.*?)(?:{s}(?P<rwm>R?W?M?))?", re.DOTALL
        ),
        dir=re.compile(rf"(?P<tri>[A-Za-z]+){s}(?P<path>.*)", re.DOTALL),
    )


def _approx_bytes(whole: str, fraction: str | None, unit: str) -> int:
    """Invert ``BytesToString`` (SnaffleRunner.cs:518-527); the result is within 0.05
    units of the true size.

    The unit is that of ``floor(log1024(n))``, so the true size is below the next unit's
    1024: ``Math.Round`` makes 1048525-1048575 bytes print as ``1024kB``, which stands
    for 1048575 at most, never 1048576 (``1MB``).
    """
    value = int(whole) + (int(fraction) / 10 if fraction else 0)
    place = _SIZE_UNITS.index(unit)
    return min(round(value * 1024**place), 1024 ** (place + 1) - 1)


def _plain_cut(end: int, context_start: int, marker: int) -> PathCut:
    """The cut of a plain path ending at *end*; *marker* is the position of the first
    ``#_as_#`` in the payload tail, which starts the altname
    (SnaffleRunner.cs:457-477) when the path holds it.
    """
    alt_start = marker + len(ALT_MARKER)
    if 0 <= marker and alt_start <= end:
        return PathCut(marker, context_start, alt_start, end)
    return PathCut(end, context_start)


class ResultGrammar:
    """Reads ``[File]``/``[Share]``/``[Dir]`` payloads of one input.

    Remembers what the records reveal: the ``[File]`` column layouts seen, the number of
    guessed path ends and of unsupported culture-date records. *class_heads* accepts the
    message-class name NLog renders in place of ``{Triage}`` in ``-t json`` messages.
    Without it (text input) such a record, from a ``-s`` console capture of a ``-t
    json`` run (SnaffleRunner.cs:152, 315-352), has lost its level: it is skipped and
    counted in :attr:`class_records`.
    """

    def __init__(self, *, class_heads: bool = False) -> None:
        self.class_heads = class_heads
        self.layouts: set[str] = set()
        self.tsv_files = 0
        self.culture_dates = 0
        self.unsafe_splits = 0
        self.first_shape: str | None = None
        self.message_classes: set[str] = set()
        self.class_records = 0
        #: ``plain`` or a TSV layout, of the last ``[File]`` record.
        self.last_layout: str | None = None
        self._layout_hint = LAYOUT_CURRENT

    def save(self) -> dict[str, object]:
        """The grammar's state, for :meth:`restore` after a trial parse."""
        state = dict(vars(self))
        state["layouts"] = set(self.layouts)
        state["message_classes"] = set(self.message_classes)
        return state

    def restore(self, state: dict[str, object]) -> None:
        vars(self).update(state)

    def new_run(self) -> None:
        """A new run starts: an empty altname column is read in the current layout
        again until this run's records show otherwise, as an upgraded Snaffler
        appends to the log of an older one.
        """
        self._layout_hint = LAYOUT_CURRENT

    def shape(self, body: str, separator: str | None = None) -> str:
        """``plain`` or ``tsv``: plain payloads open with ``{Triage}`` or the message
        class name NLog renders in its place, TSV ones with the level and the
        separator. That is ``<`` or ``(`` only under an odd TOML ``Separator``, so
        a level name followed by *separator* is TSV.
        """
        if body.startswith("{"):
            return "plain"
        if separator in ("<", "(") and _is_level_head(body, separator):
            return "tsv"
        return "plain" if _CLASS_HEAD.match(body) is not None else "tsv"

    def layout(self) -> str | None:
        if len(self.layouts) > 1:
            return LAYOUT_MIXED
        if self.layouts:
            return next(iter(self.layouts))
        return LAYOUT_CURRENT if self.tsv_files else None

    def parse(
        self, tag: str, body: str, separator: str, *, location: str | None = None
    ) -> Fields:
        """The fields of a *tag* record's *body*; :class:`RecordError` if unreadable.
        *location* is the rule's MatchLocation when known.
        """
        if not body:
            raise RecordError(
                f"empty [{tag}] record: Snaffler failed to format this result "
                "(SnaffleRunner.cs:479-484)",
                fatal=False,
            )
        shape = self.shape(body, separator)
        self.first_shape = self.first_shape or shape
        if tag == "File":
            self.last_layout = None
            if shape == "plain":
                self.last_layout = "plain"
                return self._plain_file(body, location)
            return self._tsv_file(body, separator, location)
        if tag == "Share":
            return self._share(body, separator, shape)
        return self._dir(body, separator, shape)

    def _head(self, found: re.Match[str], tag: str) -> str | None:
        if found["cls"] is not None:
            if not self.class_heads:
                self.class_records += 1
                raise RecordError(
                    f"[{tag}] record without a triage level: NLog rendered the "
                    f"message class {found['cls']!r} in its place (a -s console "
                    "capture of a -t json run)",
                    summarised=True,
                )
            self.message_classes.add(found["cls"])
        triage = found["tri"]
        if triage is not None:
            _severity(triage)
        return triage

    def _plain_file(self, body: str, location: str | None) -> FileFields:
        found = _PLAIN_FILE.fullmatch(body)
        if found is None:
            raise RecordError("unreadable plain [File] record")
        triage = self._head(found, "File")
        rest = found["rest"]
        marker = rest.find(ALT_MARKER)

        def cuts() -> Iterator[PathCut]:
            cut = rest.find(") ")
            while cut >= 0:
                yield _plain_cut(cut, cut + 2, marker)
                cut = rest.find(") ", cut + 1)
            if rest.endswith(")"):
                yield _plain_cut(len(rest) - 1, len(rest), marker)

        if next(cuts(), None) is None:
            raise RecordError("plain [File] record without the ') ' after its path")
        rule = found["rule"]
        location = location or _rule_location(rule)
        size = _approx_bytes(found["int"], found["frac"], found["unit"])
        if size > MAX_FILE_SIZE:
            raise RecordError("plain [File] record with a size beyond Int64")
        # BytesToString rounds to a tenth of its unit.
        slack = 1024 ** _SIZE_UNITS.index(found["unit"]) // 20
        split, certain = choose_split(
            rest,
            cuts,
            location,
            boundary_escaped=True,
            content_size=(size - slack, size + slack) if _content(location) else None,
        )
        if split.alt_path is not None:
            self.layouts.add(LAYOUT_CURRENT)
        rwm = found["rwm"]
        return FileFields(
            triage=triage,
            rule_name=rule,
            can_read="R" in rwm,
            can_write="W" in rwm,
            can_modify="M" in rwm,
            rule_pattern=found["pat"],
            file_size=size,
            # Below 1024 bytes BytesToString prints the count itself ("528B").
            size_exact=found["unit"] == "B",
            modified=parse_utc(found["mt"]),
            file_path=split.path,
            alt_path=split.alt_path,
            match_context=split.context,
            path_uncertain=not certain,
        )

    def _tsv_file(self, body: str, sep: str, location: str | None) -> FileFields:
        grammar = _tsv_grammar(sep)
        layout: str | None = None
        found = grammar.current.fullmatch(body)
        if found is None:
            found = grammar.no_modify.fullmatch(body)
            layout = LAYOUT_PRE_0912
        if found is None:
            if grammar.culture_date.match(body):
                self.culture_dates += 1
                raise RecordError(
                    "[File] record with a culture-formatted date (Snaffler before "
                    "0.9.14) is not supported",
                    summarised=True,
                )
            raise RecordError("unreadable TSV [File] record")
        triage = found["tri"]
        _severity(triage)
        self.tsv_files += 1
        rule = found["rule"]
        location = location or _rule_location(rule)
        size = int(found["size"])
        if size > MAX_FILE_SIZE:
            raise RecordError("TSV [File] record with a size beyond Int64")
        if layout is None:
            split, certain, layout = self._tsv_rest(
                found["rest"], sep, location, self._layout_hint, size
            )
            if layout is not None:
                self._layout_hint = layout
        else:
            split, certain, _ = self._tsv_rest(
                found["rest"], sep, location, LAYOUT_LEGACY, size
            )
        if layout is not None:
            self.layouts.add(layout)
        # A record that does not show its layout was read in the hint's.
        self.last_layout = layout or self._layout_hint
        if not split.path:
            raise RecordError("TSV [File] record with an empty path")
        modify = found.groupdict().get("m") or ""
        return FileFields(
            triage=triage,
            rule_name=rule,
            can_read=found["r"] == "R",
            can_write=found["w"] == "W",
            can_modify=modify == "M",
            rule_pattern=found["pat"],
            file_size=size,
            size_exact=True,
            modified=parse_utc(found["mt"]),
            file_path=split.path,
            alt_path=split.alt_path,
            match_context=split.context,
            path_uncertain=not certain,
        )

    def _tsv_rest(
        self, rest: str, sep: str, location: str | None, hint: str, size: int
    ) -> tuple[PathSplit, bool, str | None]:
        """Split ``path SEP [altname SEP] context``: ``(split, certain, layout
        evidence)``.

        1.0.244+ writes the altname column, ``""`` or ``#_as_#name``; earlier versions
        did not (SnaffleRunner.cs:67). An altname, a context without a separator before
        it, or a non-empty field after the path decide the layout; an empty one is read
        in the *hint* layout, the last one seen. A separator that cannot occur in a path
        ends the path at its first occurrence; any other one leaves every occurrence a
        candidate.
        """
        if sep in _PATH_SAFE_SEPARATORS:
            path, found, tail = rest.partition(sep)
            if not found:
                return PathSplit(path, None, ""), True, None
            alt, found_alt, after = tail.partition(sep)
            if alt.startswith(ALT_MARKER):
                return (
                    PathSplit(path, alt[len(ALT_MARKER) :] or None, after),
                    True,
                    LAYOUT_CURRENT,
                )
            if alt or not found_alt:
                return PathSplit(path, None, tail), True, LAYOUT_LEGACY
            if hint == LAYOUT_LEGACY:
                return PathSplit(path, None, tail), True, None
            return PathSplit(path, None, after), True, None
        self.unsafe_splits += 1
        if sep not in rest:
            return PathSplit(rest, None, ""), True, None

        def current_cuts() -> Iterator[PathCut]:
            i = rest.find(sep)
            while i >= 0:
                after = i + 1
                if rest.startswith(sep, after):
                    yield PathCut(i, after + 1)
                elif rest.startswith(ALT_MARKER, after):
                    start = after + len(ALT_MARKER)
                    j = rest.find(sep, start)
                    while j >= 0:
                        yield PathCut(i, j + 1, start, j)
                        j = rest.find(sep, j + 1)
                i = rest.find(sep, after)

        def legacy_cuts() -> Iterator[PathCut]:
            i = rest.find(sep)
            while i >= 0:
                yield PathCut(i, i + 1)
                i = rest.find(sep, i + 1)

        with_alt = sep + ALT_MARKER in rest
        cuts = current_cuts
        evidence = LAYOUT_CURRENT if with_alt else None
        if not (with_alt or hint == LAYOUT_CURRENT) or next(cuts(), None) is None:
            cuts = legacy_cuts
            if hint == LAYOUT_CURRENT:
                evidence = LAYOUT_LEGACY
        split, certain = choose_split(
            rest,
            cuts,
            location,
            boundary_escaped=sep in ALWAYS_ESCAPED,
            content_size=(size, size) if _content(location) else None,
        )
        return split, certain, evidence

    def _share(self, body: str, sep: str, shape: str) -> ShareFields:
        if shape == "plain":
            found = _PLAIN_SHARE.fullmatch(body)
            if found is None:
                raise RecordError("unreadable plain [Share] record")
            triage = self._head(found, "Share")
            comment = found["comment"] or None
        else:
            found = _tsv_grammar(sep).share.fullmatch(body)
            if found is None:
                raise RecordError("unreadable TSV [Share] record")
            triage = found["tri"]
            _severity(triage)
            comment = None
        rwm = found["rwm"] or ""
        return ShareFields(
            triage=triage,
            share_path=found["path"],
            can_read="R" in rwm,
            can_write="W" in rwm,
            can_modify="M" in rwm,
            comment=comment,
        )

    def _dir(self, body: str, sep: str, shape: str) -> DirFields:
        if shape == "plain":
            found = _PLAIN_DIR.fullmatch(body)
            if found is None:
                raise RecordError("unreadable plain [Dir] record")
            return DirFields(self._head(found, "Dir"), found["path"])
        found = _tsv_grammar(sep).dir.fullmatch(body)
        if found is None:
            raise RecordError("unreadable TSV [Dir] record")
        _severity(found["tri"])
        return DirFields(found["tri"], found["path"])


def _is_level_head(body: str, separator: str) -> bool:
    level, sep, _ = body.partition(separator)
    if not sep:
        return False
    try:
        Severity.from_string(level)
    except ValueError:
        return False
    return True


def _severity(triage: str) -> Severity:
    try:
        return Severity.from_string(triage)
    except ValueError:
        raise RecordError(f"unknown triage {triage!r}") from None


def grammar_notes(
    grammar: ResultGrammar, diagnostics: Diagnostics, separator: str | None
) -> None:
    """Input-wide warnings for what *grammar* had to guess or skip."""
    if grammar.culture_dates:
        diagnostics.note(
            plural(grammar.culture_dates, "[File] record")
            + " skipped: their modified date is culture-formatted (Snaffler "
            "before 0.9.14), which is not supported; re-run with Snaffler 0.9.14 "
            "or later, or with plain output"
        )
    if grammar.class_records:
        diagnostics.note(
            plural(grammar.class_records, "result record")
            + " skipped: NLog replaced the triage level with the message class "
            "name, as on the console (-s) of a Snaffler -t json run; read the -o "
            "JSON file instead, or capture the console without -t json"
        )
    if grammar.unsafe_splits:
        diagnostics.note(
            f"TSV separator {separator!r} can occur in paths: the end of "
            + plural(grammar.unsafe_splits, "[File] path")
            + " was found heuristically; check results flagged path_uncertain"
        )
    if grammar.layout() == LAYOUT_MIXED:
        diagnostics.note(
            "[File] records in more than one column layout ("
            + ", ".join(sorted(grammar.layouts))
            + "): runs of different Snaffler versions were appended to one log"
        )
