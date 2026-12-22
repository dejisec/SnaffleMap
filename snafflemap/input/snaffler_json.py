"""Snaffler ``-t json`` logs.

NLog 4.7's JsonLayout writes one ``{"time", "level", "message", "eventProperties"}``
object per line (SnaffleRunner.cs:170-187). The message is the text record (:271-302)
rendered as a message template whenever NLog can render it: ``{{``/``}}`` become single
braces and the triage hole ``{Red}`` of the plain template the message class name.
``eventProperties`` holds the SnafflerMessage (``{"<Triage>": {"DateTime", "Type",
"<Type>": {...}}}``) only when one named hole bound it: other braces in a plain
message's path, pattern or context make rendering fail, leaving the message verbatim,
``{}`` and the result only in the message. ``-y`` (TSV) messages have no triage hole, so
they bind nothing unless their text holds exactly one ``{Name}``, and a ``{0}``-style
hole in them (a ``.{0,300}`` quantifier) renders without binding.

After the finish marker, FixJSONOutput wraps the lines in ``{"entries": [ ... ]}``
(:366-370, 583-608), re-reading the ANSI file as UTF-8, so raw non-ASCII text in
eventProperties turns into U+FFFD while the message, JSON-escaped, stays exact.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import replace
from typing import Any

from snafflemap.input.common import (
    FINISH_MARKERS,
    NORMALISING_MARKER,
    RESULT_TAG_TEXT,
    Diagnostics,
    ParseError,
    TextCleaner,
)
from snafflemap.input.decode import DecodedInput
from snafflemap.input.findings import build_finding, warn_uncertain
from snafflemap.input.grammar import (
    LAYOUT_CURRENT,
    DirFields,
    Fields,
    FileFields,
    RecordError,
    ResultGrammar,
    ShareFields,
    grammar_notes,
)
from snafflemap.input.json_payload import (
    MissingFields,
    Payload,
    captured_payload,
    dir_fields,
    file_fields,
    known_severity,
    path_values,
    rule_semantics,
    share_fields,
    string_value,
    text_values,
)
from snafflemap.input.nlog_template import (
    MESSAGE_CLASSES,
    PADDED_TYPE,
    ExactText,
    restore_pattern,
)
from snafflemap.input.records import LOG_TAGS, RESULT_TAGS, Record, parse_record
from snafflemap.input.tracker import RunTracker, is_run_start
from snafflemap.jsondepth import check_depth
from snafflemap.models import Finding, RunInfo, Severity, Source
from snafflemap.text import plural

WRAPPER_HEAD = re.compile(r'\{\s*"entries"\s*:\s*\[')
_CONTENT = re.compile(r"[^\s,]")
ENTRY_KEYS = frozenset({"time", "level", "message", "eventProperties"})


class SnafflerJsonReader:
    """Iterates the findings of a Snaffler ``-t json`` log.

    Reads the wrapped document, raw NDJSON from a run that never finished, a truncated
    last line, double wrapping (an appended run wrapped again) and pretty-printed
    copies, keeping each entry's physical line number.
    """

    def __init__(
        self,
        decoded: DecodedInput,
        *,
        source: str,
        separator: str | None,
        grep_context: int,
        strict: bool,
        tmp_exists: bool = False,
    ) -> None:
        self._decoded = decoded
        self._source = source
        self._separator = separator
        self._grep_context = grep_context
        self._tmp_exists = tmp_exists
        self._diag = Diagnostics(
            source, strict=strict, decode_warnings=decoded.warnings
        )
        self._grammar = ResultGrammar(class_heads=True)
        self._tracker = RunTracker()
        self._cleaner = TextCleaner()
        self._wrapper_open = False
        self._wrapper_closed = False
        self._skipped = 0
        self._unrecognized = 0
        self._recovered = 0
        self._recovered_tsv = 0
        self._restored_patterns = 0
        self._records = 0
        self._repaired = 0
        self._lossy = 0
        self._lossy_text = 0
        self._entries = 0
        self.run: RunInfo | None = None
        self.warnings: list[str] = self._diag.warnings

    def __iter__(self) -> Iterator[Finding]:
        text = self._decoded.text
        for number, entry in self._scan(text):
            finding = self._entry(entry, number)
            if finding is not None:
                yield self._tracker.attach_dfs(finding)
        if text.strip() and not self._entries:
            raise ParseError(
                f"{self._source}: no NLog entries found: not a Snaffler JSON log",
                source=self._source,
            )
        if self._separator is not None and self._entries and not self._records:
            raise ParseError(
                f"{self._source}: no Snaffler log records separated by --separator "
                f"{self._separator!r} in the messages of its NLog entries",
                source=self._source,
            )
        self._finish()

    def _scan(self, text: str) -> Iterator[tuple[int, Any]]:
        """Yield ``(line, value)`` for every JSON object in *text*.

        Wrapper text (``{"entries": [``, ``]``, ``}``) and the commas FixJSONOutput
        appends are skipped wherever they occur. An entry that does not decode is
        reported when more content follows it, and as a cut-off tail when it is the last
        thing in the input.
        """
        decoder = json.JSONDecoder()
        pos = 0
        line, counted = 1, 0
        pending: tuple[int, str, str] | None = None
        while (found := _CONTENT.search(text, pos)) is not None:
            pos = found.start()
            line += text.count("\n", counted, pos)
            counted = pos
            if pending is not None:
                self._unrecognized += 1
                self._diag.line(pending[0], f"malformed JSON entry ({pending[1]})")
                pending = None
            head = WRAPPER_HEAD.match(text, pos)
            char = text[pos]
            if head is not None:
                self._wrapper_open = True
                pos = head.end()
            elif char == "]":
                self._wrapper_closed = self._wrapper_open
                pos += 1
            elif char in "[}":
                pos += 1
            elif char == "{":
                try:
                    value, stop = decoder.raw_decode(text, pos)
                    check_depth(value)
                except (ValueError, RecursionError) as exc:
                    if isinstance(exc, json.JSONDecodeError):
                        reason = exc.msg
                    elif isinstance(exc, RecursionError):
                        reason = "nested too deeply"
                    else:  # a bare ValueError: an integer over 4300 digits
                        reason = "integer too long"
                    stop = _next_line(text, pos)
                    pending = (line, reason, text[pos:stop])
                    pos = stop
                    continue
                yield line, self._cleaner.json_value(value, text[pos:stop])
                pos = stop
            else:
                self._unrecognized += 1
                self._diag.line(line, "not part of a JSON log")
                pos = _next_line(text, pos)
        if pending is not None:
            lost = RESULT_TAG_TEXT.search(pending[2])
            if lost is not None:
                self._skipped += 1
            self._diag.note(
                f"the entry on line {pending[0]} is cut off (the log was copied "
                "while Snaffler was writing it, or the run was killed)"
                + (f"; one [{lost[1]}] result is lost" if lost else "")
            )

    def _entry(self, entry: Any, number: int) -> Finding | None:
        if not isinstance(entry, dict) or not ENTRY_KEYS & entry.keys():
            self._unrecognized += 1
            self._diag.line(number, "JSON value is not an NLog log entry")
            return None
        self._entries += 1
        message = string_value(entry, "message") or ""
        payload = captured_payload(entry.get("eventProperties"))
        record = parse_record(message, self._separator) if message else None
        if record is None:
            text = message.rstrip()
            lost = RESULT_TAG_TEXT.search(message)
            if text in FINISH_MARKERS:
                self._tracker.finish()
            elif payload is not None:
                return self._result(payload.tag, None, payload, number)
            elif lost is not None:
                self._skipped += 1
                self._diag.line(
                    number, f"[{lost[1]}] result without a readable record prefix"
                )
            elif text != NORMALISING_MARKER:
                self._unrecognized += 1
                self._diag.line(number, "NLog entry without a Snaffler record")
            return None
        self._records += 1
        first_line = record.body.partition("\n")[0]
        self._tracker.record(
            record.when, record.scanner, record.separator, record.tag, first_line
        )
        if is_run_start(record.tag, first_line):
            self._grammar.new_run()
        if record.tag == "Info":
            self._tracker.status_text(record.body)
        if record.tag in RESULT_TAGS:
            if payload is not None and payload.tag != record.tag:
                payload = None
            return self._result(record.tag, record, payload, number)
        if record.tag not in LOG_TAGS:
            self._unrecognized += 1
            self._diag.line(number, f"unknown record tag [{record.tag}]")
        return None

    def _result(
        self,
        tag: str,
        record: Record | None,
        payload: Payload | None,
        number: int,
    ) -> Finding | None:
        from_message: Fields | None = None
        message_error: RecordError | None = None
        if record is not None:
            try:
                from_message = self._grammar.parse(
                    tag,
                    record.body,
                    record.separator,
                    location=rule_semantics(payload)[0] if payload else None,
                )
            except RecordError as exc:
                message_error = exc
        scanner = record.scanner if record is not None else None
        source = Source(file=self._source, line=number, scanner=scanner)
        # A rendered message names the message class where the plain template has
        # {Triage}; the property NLog bound it to is the triage.
        severity = known_severity(from_message.triage if from_message else None) or (
            known_severity(payload.key) if payload is not None else None
        )
        usable = from_message is not None and severity is not None
        if payload is not None:
            try:
                fields, captured = self._from_payload(payload, from_message)
            except MissingFields as exc:
                outcome = "read from the message" if usable else "skipped"
                self._diag.line(number, f"eventProperties lack {exc}; {outcome}")
            else:
                location, action = rule_semantics(payload)
                return build_finding(
                    fields,
                    captured,
                    scanner=scanner,
                    found_at=payload.when or (record.when if record else None),
                    source=source,
                    grep_context=self._grep_context,
                    location=location,
                    action=action,
                )
        if record is None or from_message is None or severity is None:
            self._skipped += 1
            if payload is None:  # else its missing fields were reported
                self._unreadable(number, message_error)
            return None
        if payload is None:
            self._recovered += 1
            # A plain message carries the {Triage} hole, so NLog rendered it only when
            # it could also capture the SnafflerMessage.
            if self._grammar.shape(record.body, record.separator) == "tsv":
                self._recovered_tsv += 1
                from_message = self._unrender(from_message, number)
        warn_uncertain(self._diag, number, from_message)
        return build_finding(
            from_message,
            severity,
            scanner=scanner,
            found_at=payload.when if payload and payload.when else record.when,
            source=source,
            grep_context=self._grep_context,
        )

    def _unrender(self, fields: Fields, number: int) -> Fields:
        """Undo what NLog did to a ``-y`` message it rendered without capturing
        eventProperties: a ``{0}``-style hole in the text (a ``.{0,300}``
        quantifier, ``string.Format`` text in a context) became the message class
        name.

        A rule pattern is restored from the default rule whose pattern renders to it,
        and dropped otherwise; a mangled path is flagged ``path_uncertain``. Each other
        mangled value gets a line warning.
        """
        classes = MESSAGE_CLASSES | self._grammar.message_classes
        restored = (
            restore_pattern(fields, classes) if isinstance(fields, FileFields) else None
        )
        learned = restored[1] if restored is not None else None
        if (
            learned is None
            and isinstance(fields, FileFields)
            and not any(name in fields.rule_pattern for name in classes)
            and (padded := PADDED_TYPE.search(fields.rule_pattern)) is not None
        ):
            learned = padded["right"] or padded["left"]
        if learned is not None and learned not in classes:
            self._grammar.message_classes.add(learned)
            classes = classes | {learned}

        def rendered(value: str | None) -> bool:
            return value is not None and any(name in value for name in classes)

        changes: dict[str, Any] = {}
        mangled: list[str] = []
        if isinstance(fields, FileFields):
            if rendered(fields.rule_pattern):
                changes["rule_pattern"] = restored[0] if restored else ""
                if restored:
                    self._restored_patterns += 1
                else:
                    mangled.append("rule pattern (dropped)")
            if rendered(fields.file_path) or rendered(fields.alt_path):
                changes["path_uncertain"] = True
                mangled.append("path (flagged path_uncertain)")
            if rendered(fields.match_context):
                mangled.append("context")
        elif rendered(
            fields.share_path if isinstance(fields, ShareFields) else fields.dir_path
        ):
            mangled.append("path")
        if mangled:
            self._diag.line(
                number,
                "NLog rendered a '{0}' in the message as the message class name; "
                "affected: " + ", ".join(mangled),
                fatal=False,
            )
        return replace(fields, **changes) if changes else fields

    def _unreadable(self, number: int, error: RecordError | None) -> None:
        if error is None:
            self._diag.line(number, "the message names no triage")
        elif not error.summarised or self._diag.strict:
            self._diag.line(number, str(error), fatal=error.fatal)

    def _from_payload(
        self, payload: Payload, from_message: Fields | None
    ) -> tuple[Fields, Severity]:
        """The fields NLog captured; :class:`MissingFields` if incomplete."""
        exact = ExactText(MESSAGE_CLASSES | self._grammar.message_classes)
        fields: Fields
        if payload.tag == "File":
            derived = from_message if isinstance(from_message, FileFields) else None
            fields, triage = file_fields(payload.data, derived, exact)
            if fields.alt_path is not None:
                self._grammar.layouts.add(LAYOUT_CURRENT)
        elif payload.tag == "Share":
            derived_share = (
                from_message if isinstance(from_message, ShareFields) else None
            )
            fields, triage = share_fields(payload.data, derived_share, exact)
        else:
            derived_dir = from_message if isinstance(from_message, DirFields) else None
            fields, triage = dir_fields(payload.data, derived_dir, exact)
        triage = triage or payload.key
        try:
            severity = Severity.from_string(triage)
        except ValueError:
            raise MissingFields(f"a known triage (got {triage!r})") from None
        if exact.used:
            self._repaired += 1
        if any("\ufffd" in path for path in path_values(fields) if path):
            self._lossy += 1
        elif any("\ufffd" in text for text in text_values(fields) if text):
            self._lossy_text += 1
        return fields, severity

    def _finish(self) -> None:
        if not self._decoded.text.strip():
            self._diag.note("input is empty")
        if self._recovered:
            self._diag.note(
                plural(self._recovered, "result") + " read from the message text: NLog "
                "captured no eventProperties for them (a -y run, or braces in a "
                "path, pattern or context)"
                + (
                    "; NLog renders -y messages as templates, so a '{{' or '}}' "
                    "in them reads as a single brace"
                    if self._recovered_tsv
                    else ""
                )
            )
        if self._restored_patterns:
            self._diag.note(
                plural(self._restored_patterns, "rule pattern")
                + " restored from Snaffler's default rules: NLog had rendered a "
                "'{0,n}' quantifier in the message as the message class name"
            )
        if self._repaired:
            self._diag.note(
                plural(self._repaired, "result")
                + " had text mangled in eventProperties (characters outside "
                "the ANSI code page written as ? or a look-alike, or Snaffler "
                "re-reading its ANSI log as UTF-8 when wrapping it); the exact "
                "text of the message was used"
            )
        self._diag.note_surrogates(self._cleaner)
        if self._lossy:
            self._diag.note(
                f"U+FFFD left in the path of {plural(self._lossy, 'result')}: "
                "characters lost when Snaffler re-read its log, with no exact "
                "copy in the message"
            )
        if self._lossy_text:
            self._diag.note(
                "U+FFFD left in the rule pattern, context or comment of "
                f"{plural(self._lossy_text, 'result')}: characters lost when "
                "Snaffler re-read its log, with no exact copy in the message; "
                "a secret in them may be damaged"
            )
        if self._wrapper_open and not self._wrapper_closed:
            self._diag.note(
                'the {"entries": [ wrapper is never closed: Snaffler was stopped '
                "while rewriting the log (FixJSONOutput)"
            )
        if self._tmp_exists:
            self._diag.note(
                f"{self._source}.tmp exists: Snaffler's FixJSONOutput did not "
                "finish, and that file holds the complete raw log"
            )
        grammar_notes(self._grammar, self._diag, self._tracker.separator)
        self.run = self._tracker.build(
            wrapped=self._wrapper_open and self._wrapper_closed,
            source=self._source,
            format="json",
            layout=self._grammar.layout(),
            encoding=self._decoded.encoding,
            skipped_lines=self._skipped,
            unrecognized_lines=self._unrecognized,
            recovered_from_message=self._recovered,
        )
        self.warnings = self._diag.close()


def _next_line(text: str, pos: int) -> int:
    stop = text.find("\n", pos)
    return len(text) if stop < 0 else stop + 1
