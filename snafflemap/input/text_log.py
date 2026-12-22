"""The reader for ``-o`` logs and console captures in the plain (default) and TSV
(``-y``/``LogTSV``) formats.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import replace

from snafflemap.input.common import (
    FINISH_MARKERS,
    NORMALISING_MARKER,
    RESULT_TAG_TEXT,
    Diagnostics,
    ParseError,
    iter_lines,
)
from snafflemap.input.decode import DecodedInput
from snafflemap.input.findings import build_finding, warn_uncertain
from snafflemap.input.grammar import (
    LAYOUT_CURRENT,
    RecordError,
    ResultGrammar,
    grammar_notes,
)
from snafflemap.input.records import (
    BANNER_LINES,
    CONSOLE_EXIT_LINE,
    LOG_TAGS,
    PREFIX_START,
    RESULT_TAGS,
    Record,
    parse_record,
)
from snafflemap.input.tracker import RunTracker, is_run_start
from snafflemap.models import Finding, RunInfo, Severity, Source
from snafflemap.text import plural


class _Pending:
    """A ``[File]`` record whose context may go on over the next lines.

    Snaffler 0.9.18 and earlier (and the 1.0.10 tag) logged a raw match context with its
    line breaks unchanged; 1.0.6 and later write each as the two characters ``\\n``
    (SnaffleRunner.cs, commit 4b53840). The lines after such a record, up to the next
    record, are the rest of its context (the record's last field in both layouts). Blank
    lines count only when context text follows them: the break that ends a context
    cannot be told from the one NLog adds.
    """

    __slots__ = ("record", "number", "last", "blanks", "lines")

    def __init__(self, record: Record, number: int) -> None:
        self.record = record
        self.number = number
        self.last = number
        self.blanks = 0
        #: ``(line number, text)`` of each line after the record; a blank line inside
        #: the context is ``(None, "")``.
        self.lines: list[tuple[int | None, str]] = []

    def add(self, line: str, number: int) -> None:
        self.lines.extend([(None, "")] * self.blanks)
        self.lines.append((number, line))
        self.blanks = 0
        self.last = number

    def joined(self) -> Record:
        if not self.lines:
            return self.record
        parts = [text for _, text in self.lines]
        body = "\\n".join([self.record.body, *parts])
        return replace(self.record, body=body.replace("\r", "\\n"))


class TextLogReader:
    """Iterates the findings of a plain or TSV Snaffler log.

    Log records, the end-of-run marker, continuation lines of multi-line messages
    (status updates, stack traces) and the console banner become run metadata rather
    than warnings. After iteration :attr:`run` and :attr:`warnings` describe the input.
    """

    def __init__(
        self,
        decoded: DecodedInput,
        *,
        source: str,
        format: str,
        format_forced: bool,
        separator: str | None,
        grep_context: int,
        strict: bool,
    ) -> None:
        self._decoded = decoded
        self._source = source
        self._format = format
        self._format_forced = format_forced
        self._separator = separator
        self._grep_context = grep_context
        self._diag = Diagnostics(
            source, strict=strict, decode_warnings=decoded.warnings
        )
        self._grammar = ResultGrammar()
        self._tracker = RunTracker()
        self._skipped = 0
        self._unrecognized = 0
        self._joined = 0
        self._cut_line: int | None = None
        self.run: RunInfo | None = None
        self.warnings: list[str] = self._diag.warnings

    def __iter__(self) -> Iterator[Finding]:
        recognized = False
        console = False
        nonblank = False
        last_tag: str | None = None
        text = self._decoded.text
        # NLog ends every record with a line break, so a last line without one was cut
        # off when the log was copied or the run killed.
        self._cut_line = (
            None if not text or text.endswith("\n") else text.count("\n") + 1
        )
        pending: _Pending | None = None
        for number, line in iter_lines(text):
            if not line.strip():
                if pending is not None:
                    pending.blanks += 1
                continue
            nonblank = True
            record = parse_record(line, self._separator)
            if record is None:
                text = line.rstrip()
                if text in FINISH_MARKERS:
                    self._tracker.finish()
                    last_tag = None
                elif text == NORMALISING_MARKER:
                    last_tag = None
                elif (
                    text in BANNER_LINES and not recognized
                ) or text == CONSOLE_EXIT_LINE:
                    console = True
                elif PREFIX_START.match(line):
                    if number == self._cut_line:
                        found = RESULT_TAG_TEXT.search(line)
                        self._cut_off(number, found[1] if found else None)
                    else:
                        self._unrecognized += 1
                        self._diag.line(number, "truncated or malformed record prefix")
                elif last_tag == "Fatal":
                    self._tracker.append_fatal(line)
                elif last_tag == "Info":
                    self._tracker.status_text(line)
                elif pending is not None:
                    pending.add(line, number)
                elif last_tag is None or last_tag in RESULT_TAGS:
                    self._unrecognized += 1
                    self._diag.line(number, "not a Snaffler log line")
                continue
            if pending is not None:
                finding = self._pending_finding(pending)
                pending = None
                if finding is not None:
                    yield finding
            recognized = True
            last_tag = record.tag
            self._tracker.record(
                record.when, record.scanner, record.separator, record.tag, record.body
            )
            if is_run_start(record.tag, record.body):
                self._grammar.new_run()
            if record.tag == "File":
                pending = _Pending(record, number)
            elif record.tag in RESULT_TAGS:
                finding = self._finding(record, number)
                if finding is not None:
                    yield self._tracker.attach_dfs(finding)
            elif record.tag not in LOG_TAGS:
                self._unrecognized += 1
                self._diag.line(number, f"unknown record tag [{record.tag}]")
        if pending is not None:
            finding = self._pending_finding(pending)
            if finding is not None:
                yield finding
        if nonblank and not recognized:
            fixed = (
                ""
                if self._separator is None
                else f" separated by --separator {self._separator!r}"
            )
            raise ParseError(
                f"{self._source}: no Snaffler log records{fixed} found (expected "
                "lines like '[DOMAIN\\user@HOST] 2024-01-15 08:30:12Z [Info] ...')",
                source=self._source,
            )
        self._finish(nonblank=nonblank, console=console)

    def _pending_finding(self, pending: _Pending) -> Finding | None:
        record = pending.record
        if pending.lines:
            # Snaffler 1.0.244 and later (the current TSV layout) always writes breaks
            # as \n: lines after such a record are not context.
            state = self._grammar.save()
            try:
                self._grammar.parse(record.tag, record.body, record.separator)
            except RecordError:
                pass
            current = self._grammar.last_layout == LAYOUT_CURRENT
            self._grammar.restore(state)
            if current:
                for number, _ in pending.lines:
                    if number is not None:
                        self._unrecognized += 1
                        self._diag.line(number, "not a Snaffler log line")
            else:
                self._joined += sum(n is not None for n, _ in pending.lines)
                record = pending.joined()
        finding = self._finding(record, pending.number, pending.last)
        return None if finding is None else self._tracker.attach_dfs(finding)

    def _finding(
        self, record: Record, number: int, last: int | None = None
    ) -> Finding | None:
        try:
            fields = self._grammar.parse(record.tag, record.body, record.separator)
        except RecordError as exc:
            if (number if last is None else last) == self._cut_line:
                self._cut_off(number, record.tag)
                return None
            self._skipped += 1
            if not exc.summarised or self._diag.strict:
                self._diag.line(number, str(exc), fatal=exc.fatal)
            return None
        warn_uncertain(self._diag, number, fields)
        assert fields.triage is not None  # text logs never carry class heads
        return build_finding(
            fields,
            Severity.from_string(fields.triage),
            scanner=record.scanner,
            found_at=record.when,
            source=Source(file=self._source, line=number, scanner=record.scanner),
            grep_context=self._grep_context,
        )

    def _cut_off(self, number: int, tag: str | None) -> None:
        """The unterminated last line does not parse: a cut-off record, noted for the
        whole input rather than as an error, whose result (when its *tag* names
        one) is lost.
        """
        lost = tag in RESULT_TAGS
        if lost:
            self._skipped += 1
        self._diag.note(
            f"the record on line {number} is cut off (the log was copied while "
            "Snaffler was writing it, or the run was killed)"
            + (f"; one [{tag}] result is lost" if lost else "")
        )

    def _finish(self, *, nonblank: bool, console: bool) -> None:
        if not nonblank:
            self._diag.note("input is empty")
        if console and self._decoded.fallback:
            self._diag.note(
                f"looks like a console capture decoded as {self._decoded.encoding}; "
                "cmd.exe redirection writes the OEM code page (e.g. cp437, cp850): "
                "pass --encoding if non-ASCII names look wrong"
            )
        if self._joined:
            self._diag.note(
                plural(self._joined, "line")
                + " after a [File] record read as part of its match context "
                "(Snaffler 0.9.18 and earlier logged a context's line breaks as "
                "they were); each break is kept as \\n, as later Snaffler writes it"
            )
        grammar_notes(self._grammar, self._diag, self._tracker.separator)
        fmt = self._format
        if not self._format_forced and self._grammar.first_shape is not None:
            fmt = self._grammar.first_shape
        self.run = self._tracker.build(
            source=self._source,
            format=fmt,
            layout=self._grammar.layout(),
            encoding=self._decoded.encoding,
            skipped_lines=self._skipped,
            unrecognized_lines=self._unrecognized,
        )
        self.warnings = self._diag.close()
