"""Reading Snaffler logs: every format, layout, encoding and damaged state."""

from __future__ import annotations

import codecs
import copy
import dataclasses
import json
import os
import re
import threading
from datetime import datetime

import pytest
from helpers import (
    CORPUS,
    FIXTURES,
    MODIFIED,
    START,
    TSV,
    WHO,
    cli,
    failures,
    file,
    log,
    plain_file,
    rec,
    results,
    tsv_file,
)

from snafflemap.dotnet_regex import compile_rule_pattern
from snafflemap.exporters import jsonl as jsonl_exporter
from snafflemap.input import ParseError, parse, parse_iter
from snafflemap.input.context import decode_context, match_text
from snafflemap.input.decode import decode_input, read_input
from snafflemap.input.detect import detect_format
from snafflemap.input.records import BANNER_LINES
from snafflemap.models import (
    JSONL_SCHEMA,
    FileResult,
    ResultSet,
    Severity,
    ShareResult,
    share_readable,
)

EXPECTED = json.loads((CORPUS / "expected.json").read_text("utf-8"))["fixtures"]


def read(*lines: str, name: str = "t.log", **options) -> ResultSet:
    return parse(name, data=log(*lines), **options)


def run_of(rs: ResultSet):
    (run,) = rs.runs
    return run


# ---- the golden logs -----------------------------------------------------


def _second(value: str | datetime | None) -> datetime | None:
    """Text logs have whole seconds, NLog's JSON milliseconds."""
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    return value and value.replace(microsecond=0)


def _facts(found) -> dict:
    """What expected.json records about a result, read from a finding."""
    facts = {
        "severity": found.severity.value,
        "scanner": found.scanner,
        "found_at": _second(found.found_at),
    }
    if isinstance(found, FileResult):
        names = (
            "rule_name rule_pattern file_path alt_path can_read can_write can_modify "
            "match_context context_escaped size_exact path_uncertain context"
        )
        facts |= {n: getattr(found, n) for n in names.split()}
        facts["modified"] = _second(found.modified_date)
    elif isinstance(found, ShareResult):
        names = "share_path comment can_read can_write can_modify"
        facts |= {n: getattr(found, n) for n in names.split()}
    else:
        facts["dir_path"] = found.dir_path
    return facts


def _wanted(want: dict) -> dict:
    facts = {
        "severity": want["severity"],
        "scanner": want["scanner"],
        "found_at": _second(want["found_at"]),
    }
    if want["type"] == "file":
        names = (
            "rule_name rule_pattern file_path alt_path can_read can_write can_modify "
            "match_context context_escaped size_exact"
        )
        facts |= {n: want[n] for n in names.split()}
        facts["path_uncertain"] = False
        facts["modified"] = _second(want["modified"])
        facts["context"] = want[
            "context_decoded" if want["context_escaped"] else "match_context"
        ]
    elif want["type"] == "share":
        facts |= {n: want[n] for n in ("share_path", "can_write", "can_modify")}
        facts["comment"] = want["share_comment"]
        severity = Severity(want["severity"])
        facts["can_read"] = share_readable(severity, want["can_read"])
    else:
        facts["dir_path"] = want["dir_path"]
    return facts


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_golden_log(name: str) -> None:
    want, path = EXPECTED[name], CORPUS / name
    rs = parse(path)
    found = {(f.sources[0].line, f.kind): f for f in (*rs.files, *rs.shares, *rs.dirs)}
    wanted = {(r["line"], r["type"]): r for r in want["results"]}
    assert {k: _facts(f) for k, f in found.items()} == {
        k: _wanted(r) for k, r in wanted.items()
    }
    for key, f in found.items():
        assert f.sources[0].file == str(path)
        if isinstance(f, FileResult):
            size, exact = wanted[key]["file_size"], wanted[key]["size_exact"]
            # Plain text shows one decimal of the unit: within 5% of 1.0.
            assert abs(f.file_size - size) <= (0 if exact else size * 0.05), key

    run, expected = run_of(rs), want["run"]
    assert run.format == expected["format"].removeprefix("console-")
    assert (run.separator, run.scanner, run.completed, run.segments) == (
        expected["separator"],
        expected["scanner"],
        expected["completed"],
        expected["runs"],
    )
    assert list(run.fatal) == expected["fatal"]
    assert run.error_count == len(expected["errors"])
    assert run.unrecognized_lines == 0
    ascii_only = path.read_bytes().isascii()
    assert run.encoding == ("utf-8" if ascii_only else expected["encoding"])

    # Only what had to be recovered or was cut off is counted and warned.
    sources = [r.get("data_source") for r in want["results"]]
    recovered = sources.count("message") + sources.count("lossy")
    lost = expected.get("partial_record_type") in (
        "FileResult",
        "ShareResult",
        "DirResult",
    )
    assert (run.recovered_from_message, run.skipped_lines) == (recovered, int(lost))
    warnings = " ".join(rs.warnings or [])
    assert ("read from the message text" in warnings) is bool(recovered)
    assert ("is cut off" in warnings) is (expected.get("partial_tail") is not None)
    assert ("mangled in eventProperties" in warnings) is any(
        "event_properties_file_path" in r["truth"] for r in want["results"]
    )
    assert not re.search(re.escape(str(path)) + r":\d+: ", warnings)

    strict = parse(path, strict=True)
    assert (strict.files, strict.shares, strict.dirs) == (rs.files, rs.shares, rs.dirs)
    stream = parse_iter(path)
    lines = [f.sources[0].line for f in stream]
    assert lines == sorted(lines) and len(lines) == len(found)
    assert stream.run == run


def test_an_upgraded_snaffler_appending_to_an_old_log() -> None:
    """Each run's records read as they would alone, in either order."""
    names = ("tsv_legacy.tsv", "tsv_current_upstream.tsv")

    def unsourced(rs: ResultSet) -> list[str]:
        found = (*rs.files, *rs.shares, *rs.dirs)
        return sorted(repr(dataclasses.replace(f, sources=())) for f in found)

    alone = sorted(x for n in names for x in unsourced(parse(CORPUS / n)))
    for order in (names, names[::-1]):
        data = b"".join((CORPUS / n).read_bytes() for n in order)
        joined = parse("appended.tsv", data=data)
        assert unsourced(joined) == alone
        assert run_of(joined).layout == "mixed"


# ---- format and encoding -------------------------------------------------


def test_the_content_decides_the_format() -> None:
    entry = {"time": "t", "level": "Info", "message": "m", "eventProperties": {}}
    banner = "\r\n".join(BANNER_LINES) + "\r\n\r\n"
    info, spaced = rec("Info", "x") + "\r\n", rec("Info", "x", " ") + "\r\n"
    plain = spaced + rec("Dir", r"{Red}(\\h\s\d)", " ") + "\r\n"
    meta = '{"type": "meta", "schema": "snafflemap-jsonl/%s"}\n'
    cases = [
        (plain, "out.json", "plain"),
        (plain, "out.tsv", "plain"),
        (banner + spaced, "capture.txt", "plain"),
        ("[*] Tasked beacon to run .NET program\r\n" + plain, "out.json", "plain"),
        (rec("Dir", r"Red|\\h\s\d", "|") + "\r\n", "out.log", "tsv"),
        (info, "a.log", "tsv"),
        (spaced, "a.log", "plain"),
        (spaced, "a.tsv", "tsv"),
        (json.dumps(entry), "out.jsonl", "json"),
        (json.dumps({"entries": [entry] * 3}), "x", "json"),
        ('{"entries": [\r\n', "x.txt", "json"),
        ('{ "time": "2026-12-03 08:00:01.1\r\n', "x.txt", "json"),
        (meta % 4, "baseline.json", "jsonl"),
        (meta % 9, "b", "jsonl"),
        ("\r\n", "x.json", "json"),
        ("\r\n", "x.log", "plain"),
    ]
    assert failures(cases, lambda text, name: detect_format(text, source=name)) == []

    unknown = [
        ("hello world\nmore\n", "'hello world'"),
        ('{"id": "ab", "type": "file", "severity": "Red"}', "must be re-exported"),
        ('{"version": 2, "suppressions": []}', "keys suppressions, version"),
    ]
    for text, message in unknown:
        with pytest.raises(ParseError, match=message):
            detect_format(text, source="x")


def test_encodings() -> None:
    text = "[CORP\\jdoe@PC01]\t2026-12-03 08:00:00Z\t[Info]\tDonnées\r\n"
    cases = [
        (codecs.BOM_UTF8 + text.encode(), "cp1252", (text, "utf-8")),
        (codecs.BOM_UTF16_LE + text.encode("utf-16-le"), "cp1252", (text, "utf-16-le")),
        (codecs.BOM_UTF16_BE + text.encode("utf-16-be"), "cp1252", (text, "utf-16-be")),
        (text.encode("utf-16-le"), "cp1252", (text, "utf-16-le")),
        (text.encode(), "cp1252", (text, "utf-8")),
        (text.encode("cp1252"), "cp1252", (text, "cp1252")),
        ("Пароли\r\n".encode("cp1251"), "cp1251", ("Пароли\r\n", "cp1251")),
        # 0x81 is undefined in cp1252.
        (b"caf\xe9 \x81\r\n", "cp1252", ("caf\xe9 \x81\r\n", "latin-1")),
        # A finished JSON log is UTF-8; a later run appends ANSI text to it.
        (
            "Bücher\r\n".encode() + "Bücher\r\n".encode("cp1252"),
            "cp1252",
            ("Bücher\r\n" * 2, "utf-8+cp1252"),
        ),
    ]

    def decode(data: bytes, fallback: str) -> tuple[str, str]:
        decoded = decode_input(data, fallback=fallback)
        assert bool(decoded.warnings) is decoded.fallback
        return decoded.text, decoded.encoding

    assert failures(cases, decode) == []

    damaged = codecs.BOM_UTF16_LE + text.encode("utf-16-le") + b"\x00\xd8"
    assert parse("x.tsv", data=damaged).warnings
    with pytest.raises(ParseError, match=r"replaced with U\+FFFD"):
        parse("x.tsv", data=damaged, strict=True)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs FIFOs")
def test_a_pipe_is_opened_once(tmp_path) -> None:
    """``snafflemap <(zcat log.gz)``: a second open would hang or read nothing."""
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    data = b"x" * 300_000
    writer = threading.Thread(target=fifo.write_bytes, args=(data,), daemon=True)
    writer.start()
    assert read_input(fifo) == data
    writer.join(timeout=10)


def _ids(rs: ResultSet) -> list[str]:
    return sorted({f.finding_id for f in rs.files})


def test_input_options(tmp_path) -> None:
    piped = CORPUS / "tsv_pipe_separator.log"
    cli(piped, "--separator", "124", "-f", "jsonl", "-o", tmp_path)
    written = parse(tmp_path / "tsv_pipe_separator.jsonl")
    assert _ids(written) == _ids(parse(piped))
    wrong = cli(piped, "--separator", "tab", "-o", tmp_path, code=1)
    assert "no Snaffler log records" in wrong.stderr
    forced = cli(TSV, "--input-format", "jsonl", "-o", tmp_path, code=1)
    assert "not a SnaffleMap JSONL file" in forced.stderr
    for option, value in (("--separator", "ab"), ("--encoding", "nope")):
        cli(TSV, option, value, "-o", tmp_path, code=2)
    # -j: content under twice the window is logged raw, whatever it looks like.
    wide = parse(TSV, grep_context=1_000_000)
    content = [f for f in wide.files if f.rule_name == "KeepPassOrKeyInCode"]
    assert content and not any(f.context_escaped for f in content)


def test_standard_input(tmp_path) -> None:
    data = (CORPUS / "tsv_utf16le.tsv").read_bytes()
    cli("-", "-f", "jsonl", "-o", tmp_path, stdin=data)
    read_back = parse(tmp_path / "stdin.jsonl")
    direct = parse(CORPUS / "tsv_utf16le.tsv")
    assert _ids(read_back) == _ids(direct)
    assert {s.file for f in read_back.files for s in f.sources} == {"<stdin>"}
    twice = cli("-", "-", "-o", tmp_path, code=2, stdin=b"")
    assert "can be read only once" in twice.stderr


# ---- text records --------------------------------------------------------


def test_tsv_columns() -> None:
    """Paths, patterns and contexts holding the separator, in each layout."""
    path = r"\\h\My Share\a.txt"
    old = ["Red", "KeepX", "R", "", "passw", "10", MODIFIED, path, "pw"]
    cases = [
        # The first two layouts differ in the altname column only.
        (rec("File", tsv_file(path, "u\tP1")), (path, "passw", "u\tP1"), "current"),
        (
            rec("File", tsv_file(path, "u\tP1", legacy=True)),
            (path, "passw", "u\tP1"),
            "legacy",
        ),
        (rec("File", "\t".join(old)), (path, "passw", "pw"), "pre-0.9.12"),
        (
            rec("File", tsv_file(path, "k\tv", pattern="key\t=", size=1234)),
            (path, "key\t=", "k\tv"),
            "current",
        ),
        (
            rec("File", tsv_file(path, "pwd", pattern="a(;|)b", sep="|"), "|"),
            (path, "a(;|)b", "pwd"),
            "current",
        ),
        (
            rec("File", tsv_file(path, "pwd", sep="("), "("),
            (path, "passw", "pwd"),
            "current",
        ),
        # Space separated: an escaped context, then a raw one placed by the size.
        (
            rec("File", tsv_file(path, r"pw\ \ =\ x\.", size=5000, sep=" "), " "),
            (path, "passw", r"pw\ \ =\ x\."),
            "current",
        ),
        (
            rec("File", tsv_file(path, "pw  is  x", size=9, sep=" "), " "),
            (path, "passw", "pw  is  x"),
            "current",
        ),
    ]
    out = []
    for line, facts, layout in cases:
        rs = read(line, strict=True)
        (f,) = rs.files
        got = (f.file_path, f.rule_pattern, f.match_context)
        if (got, run_of(rs).layout, f.path_uncertain) != (facts, layout, False):
            out.append((line, got, run_of(rs).layout, f.path_uncertain))
    assert out == []

    alt = r"\\S\My Lib\u.xml"
    for legacy, name in ((False, alt), (True, None)):
        body = tsv_file(path, "pwd", alt=name, legacy=legacy, size=3, sep=" ")
        (f,) = read(rec("File", body, " "), strict=True).files
        assert (f.file_path, f.alt_path, f.match_context) == (path, name, "pwd")

    # An empty altname and a legacy context starting with a tab look the same:
    # the layout this run used last decides, and a new run starts afresh.
    legacy = rec("File", tsv_file(path, "first", legacy=True))
    unclear = rec("File", tsv_file(path, "second"))
    assert read(legacy, unclear).files[1].match_context == "\tsecond"
    rerun = read(rec("Info", START), legacy, rec("Info", START), unclear)
    assert rerun.files[1].match_context == "second"


def test_plain_paths_holding_the_closing_delimiter() -> None:
    """The path ends at ``") "``, which file and folder names can hold too."""
    base64 = "QUFB" * 100
    name = "<secret>|12B|2024-01-01 00:00:00Z>(y) .txt"
    by_name = {"rule": "KeepNameContainsGreen"}
    cases = [
        (rf"\\h\s\{name}", name, by_name),
        (r"\\h\s\a) b.txt", "a) b.txt", by_name),
        (r"\\h\s\Migration (old) files\db.ini", r"user (admin) pw", {"size": "15B"}),
        (r"\\fs\HR\1) Payroll\db.config", r"pw\ =\ \(x\)\ ", {"size": "627B"}),
        (r"\\fs\HR\Smith, J (old)) archive\db.config", base64, {"size": "1.2kB"}),
        (r"\\fs\HR\1) Payroll\db.config", "password = x) y", {"size": "15B"}),
        (r"\\fs\IT\a) b\web.config", "", {"size": "600B"}),
    ]
    out = []
    for path, context, options in cases:
        rs = read(rec("File", plain_file(path, context, **options), " "), strict=True)
        (f,) = rs.files
        got = (f.file_path, f.match_context, f.path_uncertain)
        if got != (path, context, False) or rs.warnings:
            out.append((path, got, rs.warnings))
    assert out == []

    # Nothing decides this one: guessed, flagged and warned.
    body = plain_file(r"\\h\s\a((b.pfx", "c) d", rule="RelayCertByExtension")
    rs = read(rec("File", body, " "))
    assert rs.files[0].path_uncertain
    assert any("path end is ambiguous" in w for w in rs.warnings or [])


def test_plain_sizes_and_alternative_names() -> None:
    sizes = [
        ("528B", (528, True)),
        ("2,5kB", (2560, False)),
        ("1.3MB", (1363149, False)),
        # Printed for 1048525..1048575 bytes; 1048576 prints "1MB".
        ("1024kB", ((1 << 20) - 1, False)),
    ]

    def size(text: str) -> tuple[int, bool]:
        line = rec("File", plain_file(r"\\h\s\a.txt", "x", size=text), " ")
        (f,) = read(line).files
        return f.file_size, f.size_exact

    assert failures(sizes, size) == []
    blob, alt = r"\\S\Lib$\FileLib\AB12", r"\\S\Lib$\DataLib\u.xml"
    (f,) = read(rec("File", plain_file(f"{blob}#_as_#{alt}", "x"), " ")).files
    assert (f.file_path, f.alt_path) == (blob, alt)


def test_shares_and_folders() -> None:
    rs = read(
        rec("Share", r"{Green}<\\h\IT>(R) IT Department", " "),
        rec("Share", r"{Black}<\\h\ADMIN$>() ", " "),
        rec("Share", r"{Gray}<\\h\Denied>()", " "),
        rec("Share", "Green\t\\\\h\\C$\tRW"),
        rec("Dir", r"{Yellow}(\\h\s\Backup)", " "),
        rec("Dir", "Red\t\\\\h\\s\\x"),
    )
    assert [(s.share_path, s.comment, s.can_read, s.can_write) for s in rs.shares] == [
        (r"\\h\IT", "IT Department", True, False),
        # A share rule's record carries no rights; only Gray means denied.
        (r"\\h\ADMIN$", None, True, False),
        (r"\\h\Denied", None, False, False),
        (r"\\h\C$", None, True, True),
    ]
    assert [(d.severity.value, d.dir_path) for d in rs.dirs] == [
        ("Yellow", r"\\h\s\Backup"),
        ("Red", r"\\h\s\x"),
    ]


def test_line_breaks_old_versions_logged_raw() -> None:
    """0.9.18 and earlier wrote a context's line breaks as they were."""
    rs = read(
        rec("File", tsv_file(r"\\h\s\web.config", "user=admin", legacy=True)),
        "",
        "password=hunter2",
        rec("Share", r"{Green}<\\h\s>()", " "),
        rec("File", tsv_file(r"\\h\s\c.txt", "c", legacy=True)),
        strict=True,
    )
    assert [(f.sources[0].line, f.match_context) for f in rs.files] == [
        (1, r"user=admin\n\npassword=hunter2"),
        (5, "c"),
    ]
    # The current layout never does, so there a stray line is a stray line.
    rs = read(rec("File", tsv_file(r"\\h\s\a.txt", "x", alt=r"\\h\l\a")), "y")
    assert rs.files[0].match_context == "x" and run_of(rs).unrecognized_lines == 1


def test_run_metadata() -> None:
    status = "TreeWalker Tasks Completed: "
    start = rec("Info", START)
    cases = [
        ([start, "Snaffler out."], (1, True, None)),
        ([start, "Done."], (1, True, None)),  # a renamed build's finish marker
        ([start, rec("Share", "Green\t\\\\h\\s\tR")], (1, False, None)),
        ([rec("Share", "Green\t\\\\h\\s\tR")], (1, None, None)),
        ([start, start, "Snaffler out."], (2, False, None)),
        (
            [start, rec("Info", "Status Update: "), status + "2", "Snaffler out."]
            + [start, rec("Info", "Status Update: "), status + "3", "Snaffler out."],
            (2, True, 5),
        ),
    ]

    def facts(lines: list[str]) -> tuple:
        run = run_of(read(*lines))
        return run.segments, run.completed, run.tree_walks

    assert failures(cases, facts) == []

    run = run_of(
        read(start, rec("Error", "x"), rec("Fatal", "Terminated"), "   at X.Y()")
    )
    assert (run.error_count, run.fatal) == (1, ("Terminated\n   at X.Y()",))
    noisy = [*BANNER_LINES, "", start, rec("Degub", "a"), rec("Debug", "b")]
    assert read(*noisy, rec("Trace", "c"), "Snaffler out.").warnings is None


def test_bad_lines_are_warned_or_fatal_when_strict() -> None:
    # Not [Info]: lines after one are its continuation.
    start = rec("Share", "Green\t\\\\h\\s\tR")
    dated = ["Red", "KeepX", "R", "", "", "p", "1", "15.01.2024 08:30:12", r"\\h\s\a"]
    cls = "SnaffCore.Concurrency.SnafflerMessage"
    cases = [
        ("garbage", "t.log:2: not a Snaffler log line"),
        (f"{WHO}\t2024-05-01 1", "t.log:2: truncated or malformed record prefix"),
        (rec("Warning", "x"), r"t.log:2: unknown record tag \[Warning\]"),
        (rec("File", "Red\tKeepX\tno"), r"t.log:2: unreadable TSV \[File\] record"),
        (rec("File", tsv_file(r"\\h\s\a", size=2**63)), "size beyond Int64"),
        (rec("File", "\t".join([*dated, "pw"])), "culture-formatted"),
        # The console copy of a JSON run lost each record's level.
        (rec("Dir", rf"{cls}(\\h\s\d)", " "), "message class"),
    ]
    for line, message in cases:
        rs = read(start, line)
        assert rs.total_findings == 1
        assert run_of(rs).skipped_lines + run_of(rs).unrecognized_lines <= 1
        assert rs.warnings, line
        with pytest.raises(ParseError, match=message):
            read(start, line, strict=True)
    with pytest.raises(ParseError, match="no Snaffler log records"):
        parse("t.log", data=b"hello\r\nSnaffler out.\r\n", format="plain")
    assert parse("t.log", data=b"").warnings == ["t.log: input is empty"]


def test_a_log_copied_while_being_written() -> None:
    """An unterminated last line is cut off: a note, even when strict."""
    whole = [rec("Info", START), rec("File", tsv_file(r"\\h\s\a.txt", "x"))]
    for tail, lost in (
        (rec("File", "Red\tKeepPassOrKeyInCode\tR\t\t\tpassw\t12"), 1),
        (f"{WHO}\t2024-05-01 1", 0),
    ):
        data = "\r\n".join([*whole, tail]).encode()
        rs = parse("t.log", data=data, strict=True)
        assert len(rs.files) == 1 and run_of(rs).skipped_lines == lost
        (note,) = rs.warnings or []
        assert note.startswith("t.log: the record on line 3 is cut off")
        assert note.endswith("result is lost") is bool(lost)


# ---- contexts ------------------------------------------------------------


def test_escaped_contexts_are_decoded() -> None:
    """Snaffler Regex.Escapes a context unless the file is small, the rule
    matched a name, or the text is a certificate's reasons."""

    def decode(context: str, options: dict) -> tuple[str, bool]:
        defaults = {
            "location": "FileContentAsString",
            "action": "Snaffle",
            "path": r"\\h\s\deploy.ps1",
            "alt_path": None,
            "file_size": 5000,
            "size_exact": True,
            "grep_context": 200,
        }
        return decode_context(context, **(defaults | options))

    long_path = "\\\\h\\s\\" + "deep folder\\" * 40 + "web.config"
    cases = [
        (
            r"\$pw\ =\ 'P@ss'\ \#1\ \(x\)\ \[y]\ \{z}\t\r\n",
            {},
            ("$pw = 'P@ss' #1 (x) [y] {z}\t\r\n", True),
        ),
        (r"a\ b\.c", {"file_size": 399}, (r"a\ b\.c", False)),
        (r"a\ b\.c", {"file_size": 400}, ("a b.c", True)),
        (r"a\ b\.c", {"file_size": 399, "grep_context": 100}, ("a b.c", True)),
        (r"a\ b", {"file_size": 5, "grep_context": 1}, (r"a\ b", False)),
        # A plain log's size is rounded: raw only when surely small.
        (
            r"a\ b",
            {"file_size": 1126, "size_exact": False, "grep_context": 600},
            (r"a\ b", False),
        ),
        (
            r"a\ b",
            {"file_size": 1229, "size_exact": False, "grep_context": 600},
            ("a b", True),
        ),
        # Not what Regex.Escape writes.
        (r"CORP\admin \\fs\share", {}, (r"CORP\admin \\fs\share", False)),
        (r"C:\temp\new", {}, (r"C:\temp\new", False)),
        (
            r"HasPrivateKey,Subject:CN=a\ b",
            {"action": "CheckForKeys"},
            (r"HasPrivateKey,Subject:CN=a\ b", False),
        ),
        (
            "deploy.ps1",
            {"location": "FileName"},
            ("deploy.ps1", False),
        ),
        (
            re.sub(r"([\\ .])", r"\\\1", long_path[100:500]),
            {"location": "FilePath", "path": long_path},
            (long_path[100:500], True),
        ),
    ]
    assert failures(cases, decode) == []


def test_matched_text() -> None:
    def found(pattern: str, text: str, options: dict) -> str | None:
        defaults = {
            "location": "FileContentAsString",
            "name": "id_rsa",
            "logical_path": r"\\h\s\.ssh\id_rsa",
            "extension": ".kdbx",
        }
        return match_text(pattern, text, **(defaults | options))

    logon = r"net use H: \\FS01\Users /persistent:no\nnet use P: \\FS01\P /user:x"
    cases = [
        ("passw?o?r?d\\s*=", "x\r\nPassword = 1", {}, "Password ="),
        (r"(?s)<P>(?<v>.*)</P>", "<p>\r\nx</p>", {}, "<p>\r\nx</p>"),
        # .NET's '.' never crossed the line break Snaffler wrote as "\n".
        (
            "net use .{0,300} /user:",
            logon,
            {"raw": True},
            r"net use P: \\FS01\P /user:",
        ),
        ("^id_rsa$", "", {"location": "FileName"}, "id_rsa"),
        (r"\.KDBX", "", {"location": "FileExtension"}, ".kdbx"),
        ("nomatch", "some text", {}, None),
        (r"\p{L}+(", "some text", {}, None),
    ]
    assert failures(cases, found) == []
    # The pattern comes from the log: one that overflows must not end the parse.
    assert compile_rule_pattern("a{99999999999}") is None
    assert compile_rule_pattern("(" * 2000 + "a" + ")" * 2000) is None


# ---- NLog JSON -----------------------------------------------------------


def _entries(name: str) -> dict[int, dict]:
    lines = (CORPUS / name).read_text("utf-8").splitlines()
    return {
        n: json.loads(line.strip().rstrip(","))
        for n, line in enumerate(lines, 1)
        if line.startswith('{ "time"')
    }


WRAPPED = _entries("json_wrapped.json")
BEGIN, SHARE, CONTENT, FINISH = (WRAPPED[n] for n in (2, 12, 43, 54))
MESSAGE_ONLY = WRAPPED[13]  # a result NLog captured no eventProperties for
MANGLED = WRAPPED[31]  # Contraseñas.txt, ñ lost when the log was re-read
TSV_MODE = _entries("json_tsv_mode.json")
QUANTIFIER = TSV_MODE[43]  # "net use .{0,300} /user:" rendered by NLog
CLASS_IN_FIXTURE = "ScrambLib.Concurrency.ScrambMessage"


def payload(entry: dict) -> dict:
    (holder,) = entry["eventProperties"].values()
    return holder[holder["Type"]]


def edited(entry: dict, *replacements: tuple[str, str]) -> dict:
    entry = copy.deepcopy(entry)
    for old, new in replacements:
        assert old in entry["message"]
        entry["message"] = entry["message"].replace(old, new)
    return entry


def ndjson(*entries: dict) -> bytes:
    return "".join(json.dumps(e) + "\r\n" for e in entries).encode()


def wrapped(*entries: dict) -> bytes:
    body = ",\r\n".join(json.dumps(e) for e in entries)
    return ('{"entries": [\r\n' + body + "\r\n]\r\n}").encode()


def read_json(data: bytes, **options) -> ResultSet:
    return parse("s.json", data=data, **options)


def test_json_from_a_renamed_build_reads_the_same() -> None:
    names = ("SnaffCore.Concurrency.SnafflerMessage", CLASS_IN_FIXTURE)
    content, listed = edited(CONTENT, names), edited(SHARE, names)
    payload(content)["MatchedRule"]["MatchAction"] = "Collect"
    payload(listed)["Mirror"] = payload(listed).pop("Snaffle")
    renamed = read_json(ndjson(BEGIN, listed, content, FINISH | {"message": "Done."}))
    upstream = read_json(ndjson(BEGIN, SHARE, CONTENT, FINISH))
    assert (renamed.files, renamed.shares) == (upstream.files, upstream.shares)
    assert run_of(renamed).completed and renamed.warnings is None


def test_json_values_come_from_the_message_when_the_payload_lost_them() -> None:
    rs = read_json(ndjson(MANGLED))
    assert rs.files[0].file_path.endswith("\\Contraseñas.txt")
    assert "mangled in eventProperties" in (rs.warnings or [""])[0]

    # A character outside the code page became "?" instead of U+FFFD.
    lodz = edited(SHARE, ("NETLOGON", "\u0141odz"))
    payload(lodz)["SharePath"] = r"\\DC01.corp.local\?odz"
    assert read_json(ndjson(lodz)).shares[0].share_name == "\u0141odz"
    payload(lodz)["SharePath"] = r"\\DC01.corp.local\Krakow"
    assert read_json(ndjson(lodz)).shares[0].share_name == "Krakow"

    # The lost character comes from the message, the braces NLog rendered do not.
    hole = edited(TSV_MODE[44], ("Vorlagen", "V\u00f6rlagen"))
    info = payload(hole)["FileInfo"]
    info["FullName"] = info["FullName"].replace("Vorlagen", "V\ufffdrlagen")
    (f,) = read_json(ndjson(TSV_MODE[2], hole)).files
    assert f.file_path.endswith("\\V\u00f6rlagen\\{Kunde}\\passwort.txt")

    partial = copy.deepcopy(SHARE)
    del payload(partial)["RootReadable"]
    rs = read_json(ndjson(BEGIN, partial))
    assert (rs.shares[0].severity, rs.shares[0].can_read) == (Severity.GREEN, True)

    # No copy anywhere: kept and reported, or skipped when a field is gone.
    alone = copy.deepcopy(MANGLED) | {"message": "not a record"}
    rs = read_json(ndjson(alone))
    assert "\ufffd" in rs.files[0].file_path and "U+FFFD left" in rs.warnings[0]  # type: ignore[index]
    gone = copy.deepcopy(CONTENT) | {"message": "not a record"}
    del payload(gone)["FileInfo"]["FullName"]
    rs = read_json(ndjson(BEGIN, gone))
    assert rs.files == [] and run_of(rs).skipped_lines == 1
    with pytest.raises(ParseError, match=r"s\.json:2: .*FileInfo\.FullName"):
        read_json(ndjson(BEGIN, gone), strict=True)


def test_json_text_nlog_rendered_as_a_template() -> None:
    """NLog replaces ``{0,300}`` in a message with the message class name,
    which a renamed build changes: it is recognised by its shape."""
    padded = " " * 263 + CLASS_IN_FIXTURE
    other = edited(QUANTIFIER, (padded, "Qz.Wv".rjust(len(padded))))
    custom = ("KeepCmdCredentials", "MyCmdRule")
    for entry in (QUANTIFIER, other):
        (f,) = read_json(ndjson(TSV_MODE[2], entry)).files
        assert f.rule_pattern == "net use .{0,300} /user:"
        assert (f.file_size, f.size_exact) == (87, True)
        # Nothing knows a custom rule's pattern, so it is dropped, not guessed.
        rs = read_json(ndjson(TSV_MODE[2], edited(entry, custom)))
        assert (rs.files[0].rule_pattern, rs.files[0].match_text) == ("", None)
        assert any("rule pattern (dropped)" in w for w in rs.warnings or [])
    hole = edited(QUANTIFIER, ("\\Migration\\", f"\\{CLASS_IN_FIXTURE}\\"))
    assert read_json(ndjson(TSV_MODE[2], hole)).files[0].path_uncertain


def test_json_document_states() -> None:
    cut = ndjson(BEGIN, SHARE) + json.dumps(CONTENT).encode()[:900]
    broken = ndjson(BEGIN) + b'{ "time": "x", "level": \r\n' + ndjson(SHARE)
    deep = b'{"time": "t", "message": ' + b"[" * 100_000 + b"]" * 100_000 + b"}\r\n"
    # NLog appends to the finished log, which is then wrapped a second time.
    twice = b'{"entries": [\r\n' + wrapped(BEGIN, SHARE, FINISH)
    twice += ndjson(BEGIN, CONTENT, FINISH)[:-2] + b"\r\n]\r\n}"
    pretty = json.dumps({"entries": [BEGIN, SHARE, CONTENT]}, indent=2).encode()
    cases = [
        # (files, shares, completed), and what is warned
        (ndjson(BEGIN, CONTENT), "", (1, 0, False)),
        (ndjson(BEGIN, CONTENT, FINISH), "", (1, 0, True)),
        (wrapped(CONTENT), "", (1, 0, True)),
        (twice, "", (1, 1, True)),
        (pretty, "", (1, 1, True)),
        (cut, "the entry on line 3 is cut off", (0, 1, False)),
        (broken, "s.json:2: malformed JSON entry", (0, 1, False)),
        (ndjson(BEGIN) + deep + ndjson(SHARE), "nested too deeply", (0, 1, False)),
        (wrapped(CONTENT, FINISH)[:-6], "wrapper is never closed", (1, 0, True)),
    ]

    def state(data: bytes, warning: str) -> tuple:
        rs = read_json(data)
        text = " ".join(rs.warnings or [])
        assert (warning in text) if warning else (text == ""), text
        return len(rs.files), len(rs.shares), run_of(rs).completed

    assert failures(cases, state) == []
    with pytest.raises(ParseError, match="no NLog entries found"):
        read_json(b'[{"suppressions": []}]', format="json")
    with pytest.raises(ParseError, match="separated by --separator"):
        parse(CORPUS / "json_wrapped.json", separator="\t")


def test_a_leftover_temporary_file_is_reported(tmp_path) -> None:
    """Snaffler died while rewriting its JSON log: the rest may be there."""
    path = tmp_path / "s.json"
    path.write_bytes(ndjson(BEGIN, CONTENT, FINISH))
    (tmp_path / "s.json.tmp").write_bytes(b"")
    result = cli(path, "-v", "-o", tmp_path / "out")
    assert "s.json.tmp exists" in result.stderr


# ---- SnaffleMap's own JSONL ----------------------------------------------


def test_jsonl_round_trip(tmp_path) -> None:
    out = tmp_path / "out.jsonl"
    odd = file(match_context="a\u2028b\x85c", file_path="\\\\h\\s\\a\udc80.txt")
    mapped = file(
        r"\\corp.local\ns\a.txt",
        dfs_namespace=r"\\corp.local\ns",
        dfs_target=r"\\FS01\d$",
    )
    for name in ("tsv_current_upstream.tsv", "plain_space_edge.log"):
        original = parse(CORPUS / name)
        original.files.append(mapped)
        jsonl_exporter.export(original, out)
        again = parse(out)
        assert (again.files, again.shares, again.dirs) == (
            original.files,
            original.shares,
            original.dirs,
        )
        assert again.warnings is None
    # One record per line for any line splitter; a lone surrogate survives writing.
    jsonl_exporter.export(results(odd), out)
    assert len(out.read_text("utf-8").splitlines()) == 2
    (f,) = parse(out).files
    assert (f.match_context, f.name) == ("a\u2028b\x85c", "a\ufffd.txt")


def test_a_committed_jsonl_file_still_reads() -> None:
    """A schema change that orphans users' baselines must be deliberate."""
    assert JSONL_SCHEMA == "snafflemap-jsonl/4"
    rs = parse(FIXTURES / "sample.jsonl")
    assert [f.finding_id for f in (*rs.files, *rs.shares, *rs.dirs)] == [
        "14422e011c324144",
        "3112c074748c1f17",
        "dae3fad056c1b797",
    ]
    assert rs.files[0].sources[0].label == "dc01/snaffler.tsv:8"
    assert [s.line for s in rs.shares[0].sources] == [6, 7]


def test_unreadable_jsonl(tmp_path) -> None:
    out = tmp_path / "o.jsonl"
    jsonl_exporter.export(results(file(), file(r"\\FS01\IT\b.txt")), out)
    header, first, second = out.read_text("utf-8").splitlines()
    record = json.loads(first)
    half = {"dfs_namespace": r"\\FS01\IT", "dfs_target": None}
    cases = [
        (record | {"file_size": "12"}, "field 'file_size' must be int, not str"),
        (record | {"file_size": 2**63}, "field 'file_size' out of range"),
        (record | {"modified_date": "9999-12-31T23:59:59-01:00"}, "out of range"),
        ({k: v for k, v in record.items() if k != "rule_name"}, "missing field"),
        (record | half, "given together"),
        # Fails on every Python, whatever its own recursion limit.
        ("[" * 150 + "]" * 150, "nested too deeply"),
    ]
    for bad, reason in cases:
        line = bad if isinstance(bad, str) else json.dumps(bad)
        rs = parse("b.jsonl", data=log(header, line, second))
        assert rs.total_findings == 1 and run_of(rs).skipped_lines == 1
        assert rs.warnings and rs.warnings[0].startswith("b.jsonl:2: ")
        assert reason in rs.warnings[0]
        with pytest.raises(ParseError):
            parse("b.jsonl", data=log(header, line, second), strict=True)
    old = header.replace("snafflemap-jsonl/4", "snafflemap-jsonl/3")
    with pytest.raises(ParseError, match="must be re-exported"):
        parse("b.jsonl", data=log(old, second))
