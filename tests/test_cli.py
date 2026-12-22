"""The command: what it selects, what it writes, and what it refuses to do."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from click import unstyle
from click.testing import CliRunner
from helpers import (
    CORPUS,
    NAMESPACE,
    SERVER,
    START,
    TSV,
    cli,
    log,
    matched,
    rec,
    tsv_file,
    will_scan,
)

from snafflemap import __version__
from snafflemap.cli import main
from snafflemap.cli.help import SECTIONS, HelpfulOption
from snafflemap.input import parse
from snafflemap.merge import merge
from snafflemap.models import Severity
from snafflemap.triage import new_sidecar

STAMP = "2026-01-01T00:00:00.000Z"
SECRET = "Rep0rts!Nov2025"  # in the sample log
SAMPLE = merge([parse(TSV)])
VAULT = next(f for f in SAMPLE.files if f.name == "IT-Admins.kdbx")


def run(out: Path, *args: object, fmt: str = "jsonl", source=TSV, code: int = 0) -> str:
    """Write ``x`` in *fmt* to *out*; what the command said."""
    result = cli(source, "-f", fmt, "-o", out, "-n", "x", *args, code=code)
    assert result.stdout == ""  # status goes to stderr
    return result.stderr


def records(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text("utf-8").splitlines()[1:]]


def header(path: Path) -> dict:
    return json.loads(path.read_text("utf-8").splitlines()[0])


def names(folder: Path) -> list[str]:
    return sorted(p.name for p in folder.iterdir())


def sidecar(path: Path, *suppress: tuple[str, str], triage=None, report="eng") -> Path:
    rules = [{"kind": k, "value": v, "created_at": STAMP} for k, v in suppress]
    path.write_text(json.dumps(new_sidecar(report, triage or {}, rules)), "utf-8")
    return path


# ---- help ----------------------------------------------------------------


def test_the_help_pages(monkeypatch) -> None:
    full, short = cli("--help").stdout, cli("-h").stdout
    options = [p for p in main.params if isinstance(p, HelpfulOption)]
    assert len(options) == len(main.params) - 1  # all but INPUT_FILES
    for option in options:
        assert option.section in SECTIONS and option.help, option.name
        row = option.row(short=False)[0]
        assert any(line.startswith(f"  {row}") for line in full.splitlines()), row
        assert (f"\n  {row}" in short) == option.common, row
    assert max(map(len, full.splitlines())) <= 80
    assert len(short.splitlines()) <= 40
    # Without arguments the short page, as a usage error.
    said = cli(code=2)
    assert (said.stdout, said.stderr) == ("", short)
    # Colour changes nothing but the styling, and NO_COLOR turns it off.
    monkeypatch.delenv("NO_COLOR", raising=False)
    coloured = CliRunner().invoke(main, ["--help"], color=True).output
    assert "\x1b[" in coloured and unstyle(coloured) == full
    monkeypatch.setenv("NO_COLOR", "1")
    assert CliRunner().invoke(main, ["--help"], color=True).output == full


# ---- selecting -----------------------------------------------------------


def test_options_and_queries_are_combined(tmp_path) -> None:
    said = run(
        tmp_path,
        *("--query", "SEVERITY:black|red", "--query", "type:file"),
        *("--host", "fs01", "--ext", ".kdbx,.bak"),
    )
    query = "sev:black|red type:file host:fs01 ext:.kdbx|.bak"
    assert f"Query: {query}" in said
    assert header(tmp_path / "x.jsonl")["query"] == query
    found = {r["file_path"].rsplit("\\")[-1] for r in records(tmp_path / "x.jsonl")}
    assert found == {"IT-Admins.kdbx", "IT-Admins.kdbx.bak"}


def test_each_selection_option(tmp_path) -> None:
    out = []
    for args, count in (
        (("--min-severity", "red"), 19),
        (("--exclude-severity", "Black,Red"), 11),
        (("-s", "Black"), 7),
        (("--min-size", "1kb", "--max-size", "3KiB"), 4),
        (("--min-size", "1.5gb"), 2),
        (("--modified-before", "2019-01-01"), 0),
        (("--min-score", "100"), 0),
        (("--keyword", "contraseñas"), 1),
        (("--rule", "KeepPassMgrs*", "--rule", "KeepSSH*"), 4),
        (("--rule", "KeepDollarShares"), 2),  # Snaffler's shares name no rule
    ):
        run(tmp_path, *args)
        if len(records(tmp_path / "x.jsonl")) != count:
            out.append((args, len(records(tmp_path / "x.jsonl")), count))
    assert out == []
    run(tmp_path, "--tier", "critical,HIGH")
    tiers = {r["enrichment"]["score"]["tier"] for r in records(tmp_path / "x.jsonl")}
    assert tiers == {"Critical", "High"}
    # A keyword is "contains", with or without wildcards.
    counts = []
    for word in ("pass", "pass*", "*pass*"):
        run(tmp_path, "--keyword", word)
        counts.append(len(records(tmp_path / "x.jsonl")))
    assert counts[0] > 3 and len(set(counts)) == 1


def test_sorting(tmp_path) -> None:
    run(tmp_path, "--sort", "-size,path", "--query", "type:file")
    sizes = [r["file_size"] for r in records(tmp_path / "x.jsonl")]
    assert sizes == sorted(sizes, reverse=True)
    run(tmp_path, "--query", "type:file")
    order = [
        (Severity(r["severity"]).sort_key, -r["enrichment"]["score"]["value"])
        for r in records(tmp_path / "x.jsonl")
    ]
    assert order == sorted(order)


def test_mistakes_are_usage_errors_that_write_nothing(tmp_path) -> None:
    out = tmp_path / "out"
    cases = [
        ("-s Red,,Black", "empty item"),
        ("-s Purple", "'Purple'"),
        ("--fail-on Purple", "'Purple'"),
        ("--min-severity x", "--min-severity"),
        ("--tier Severe", "'Severe'"),
        ("--ext .kdbx,", "empty item"),
        ("--ext .", "for '--ext': '.': invalid value '.' for 'ext': an extension"),
        ("--min-size -5", "expected a size"),
        ("--min-size 2mb --max-size 1kb", "exceeds the maximum"),
        ("--modified-after yesterday", "expected a date"),
        ("--modified-after 2025-01-02 --modified-before 2025-01-01", "empty"),
        ("--modified-before 9999-12-31", "date out of range"),
        ("--query modified:2024-01-01T10:00+05:99", "out of range"),
        ("--min-score 101", "0<=x<=100"),
        ("--sort severity,nope", "unknown sort key 'nope'"),
        ("--host ", "Invalid value for '--host'"),
        ("--host Donn\udce9es", "not valid text in this locale"),
        ("--query pth:x", "did you mean 'path'"),
        ("--query delta:new", "no --delta baseline"),
        ("--delta-only new", "--delta-only requires --delta"),
        ("--delta-only gone", "'gone'"),
        ("--hostname x", "--host"),  # its name in 0.2
        ("--snippet-width 0", "x>=1"),
        ("-n ../x", "-n"),
        ("-n a\\b", "-n"),
        ("-o -", "not '-'"),
        (f"-o {TSV}", "is a file"),
        (f"--mirror-dir {TSV}", "--mirror-dir"),
        (f"--delta {tmp_path}", "is a directory"),
        ("missing.tsv", "missing.tsv"),
    ]
    wrong = []
    for text, message in cases:
        said = cli(TSV, "-o", out, *text.split(" "), code=2).stderr
        if message not in " ".join(said.split()):
            wrong.append((text, message, said))
    assert wrong == []
    assert not out.exists() and names(tmp_path) == []
    assert "Missing argument" in cli("-o", out, code=2).stderr
    assert "only once" in cli("-", "-", code=2).stderr
    # The caret points at the mistake, whatever the query's spacing.
    said = cli(TSV, "-o", out, "--query", "sev:>=red\t\tpth:x", code=2).stderr
    lines = said.splitlines()
    shown = next(i for i, line in enumerate(lines) if line.endswith("pth:x"))
    assert lines[shown + 1].index("^") == lines[shown].index("pth")


def test_unusable_files_are_clean_errors(tmp_path) -> None:
    bad = tmp_path / "bad"
    # Python refuses to read an integer this long with a bare ValueError.
    long = f'{{"schema":"snafflemap-triage/2","n":{"1" * 5000}}}'
    for option, text, message in (
        ("--catalog", "[[detector]]\nid = 1\n", "invalid catalog"),
        ("--triage", "{not json", f"invalid triage file {bad}"),
        ("--triage", long, "Error:"),
        ("--suppress", long, "Error:"),
        ("--delta", long, "invalid baseline"),
        ("--delta", TSV.read_bytes().decode("cp1252"), "invalid baseline"),
    ):
        bad.write_text(text, "utf-8")
        said = run(tmp_path / "out", option, bad, code=1)
        assert message in said, (option, said)
    assert not (tmp_path / "out").exists()


# ---- outputs -------------------------------------------------------------


def test_formats_and_file_names(tmp_path) -> None:
    cli(TSV, "-o", tmp_path / "a")
    assert names(tmp_path / "a") == ["tsv_current_upstream.txt"]
    run(tmp_path / "b", "-f", "evidence", fmt="all")
    assert names(tmp_path / "b") == [
        "x-evidence.html",
        "x-evidence.md",
        "x-report.html",
        "x.csv",
        "x.html",
        "x.jsonl",
        "x.txt",
    ]
    cli("-", "-o", tmp_path / "c", "-q", stdin=TSV.read_bytes())
    assert names(tmp_path / "c") == ["stdin.txt"]
    args = [sys.executable, "-m", "snafflemap", "--version"]
    shown = subprocess.run(args, capture_output=True, text=True, check=True).stdout
    assert __version__ in shown


def test_split_writes_one_file_per_severity(tmp_path) -> None:
    said = run(tmp_path, "--split", "-f", "report", "-f", "evidence")
    assert "--split is not supported for report output" in said
    assert "use --evidence-split" in said
    split = [n for n in names(tmp_path) if n.endswith(".jsonl")]
    assert split == [f"x-{s}.jsonl" for s in ("Black", "Green", "Red", "Yellow")]
    assert {r["severity"] for r in records(tmp_path / "x-Red.jsonl")} == {"Red"}
    # One severity must not pass for the whole scan as a baseline.
    assert header(tmp_path / "x-Red.jsonl")["query"] == "sev:red"
    said = run(tmp_path / "d", "--delta", tmp_path / "x-Red.jsonl")
    assert "exported with the query 'sev:red'" in said
    said = run(tmp_path / "none", "--split", "-s", "Gray")
    assert "no findings, no split file written" in said
    assert names(tmp_path / "none") == []


def test_stale_outputs_of_an_earlier_run_are_removed(tmp_path) -> None:
    """An unredacted split must not stay beside a later redacted output."""
    run(tmp_path, "--split", "-f", "evidence", "--evidence-split", fmt="txt")
    mine = tmp_path / "x-evidence" / "notes.txt"
    mine.write_text("the operator's own")
    assert (tmp_path / "x-Red.txt").exists()
    said = run(tmp_path, "-f", "evidence", "--redact", "full", fmt="txt")
    assert "Removed old:" in said
    left = {p for p in tmp_path.rglob("*") if p.is_file()}
    assert {p.name for p in left} == {
        "x.txt",
        "x-evidence.md",
        "x-evidence.html",
        "notes.txt",
    }
    assert not [p for p in left if SECRET in p.read_text("utf-8")]
    run(tmp_path, "--split", fmt="txt")
    assert not (tmp_path / "x.txt").exists()


def test_inputs_are_never_overwritten_or_removed(tmp_path) -> None:
    data = TSV.read_bytes()
    base = tmp_path / "base.jsonl"
    run(tmp_path, fmt="jsonl")
    (tmp_path / "x.jsonl").rename(base)
    side = sidecar(tmp_path / "side.json").read_bytes()
    cases = [
        # what the file is, its name, its content, options -> what is said
        (None, "x.txt", data, (), "it is the input file"),
        (None, "x-Red.txt", data, ("--split",), "it is the input file"),
        (None, "x-Red.txt", data, (), "refusing to remove"),
        ("--delta", "x.txt", base.read_bytes(), (), "it is the --delta baseline"),
        ("--triage", "x.txt", side, (), "it is the --triage sidecar"),
        ("--suppress", "x.txt", side, (), "it is the --suppress sidecar"),
        ("--catalog", "x.txt", b"", (), "it is the --catalog file"),
        (
            None,
            "x-evidence/0123456789abcdef.md",
            data,
            ("-f", "evidence", "--evidence-split"),
            "it holds the input file",
        ),
    ]
    for number, (option, name, content, args, message) in enumerate(cases):
        out = tmp_path / str(number)
        path = out / name
        path.parent.mkdir(parents=True)
        path.write_bytes(content)
        given = (path,) if option is None else (TSV, option, path)
        said = cli(*given, "-f", "txt", "-o", out, "-n", "x", *args, code=1).stderr
        assert message in said, (name, said)
        assert path.read_bytes() == content
        assert [p for p in out.rglob("*") if p.is_file()] == [path]
    # Under another name, through a link.
    log_file = tmp_path / "log.tsv"
    log_file.write_bytes(data)
    (tmp_path / "s").mkdir()
    (tmp_path / "s" / "x.txt").symlink_to(log_file)
    (tmp_path / "h").mkdir()
    os.link(log_file, tmp_path / "h" / "x.txt")
    for out in ("s", "h"):
        said = run(tmp_path / out, source=log_file, fmt="txt", code=1)
        assert "it is the input file" in said
    assert log_file.read_bytes() == data


def test_existing_outputs(tmp_path, monkeypatch) -> None:
    out = tmp_path / "x.txt"
    out.write_text("old")
    assert "exists (--no-clobber)" in run(tmp_path, "--no-clobber", fmt="txt", code=1)
    assert out.read_text() == "old"
    run(tmp_path, fmt="txt")
    before = out.read_bytes()
    assert b"IT-Admins.kdbx" in before

    def broken(result_set, path, **options) -> None:
        Path(path).write_text("half")
        raise OSError(28, "No space left on device")

    # What one format removed is named although the next one fails.
    monkeypatch.setattr("snafflemap.exporters.csv_export.export", broken)
    split = tmp_path / "split"
    run(split, "--split", fmt="txt")
    said = run(split, "-f", "csv", fmt="txt", code=1)
    assert "Removed old:" in said and str(split / "x-Red.txt") in said
    # A failed export keeps the last good file and leaves nothing else.
    monkeypatch.setattr("snafflemap.exporters.txt.export", broken)
    assert "No space left" in run(tmp_path, fmt="txt", code=1)
    assert out.read_bytes() == before and names(tmp_path) == ["split", "x.txt"]
    monkeypatch.undo()
    out.unlink()
    out.mkdir()
    assert "is a directory" in run(tmp_path, fmt="txt", code=1)


def test_options_without_effect_warn(tmp_path) -> None:
    (tmp_path / "loot").mkdir()
    for args, message in (
        ("-f csv --snippet-width 40", "--snippet-width only affects txt"),
        ("-f txt --evidence-split", "--evidence-split only affects -f evidence"),
        ("-f txt --csv-raw", "--csv-raw only affects csv output"),
        ("-f jsonl --redact full", "--redact does not apply to JSONL"),
        ("-f txt --show-suppressed", "--show-suppressed has no effect"),
        ("-f txt --report-id x", "--report-id only affects the report"),
        ("-f txt --query status:new", "no --triage sidecar is given"),
        (f"-f csv --mirror-dir {tmp_path / 'loot'}", "--mirror-dir only affects"),
    ):
        said = cli(TSV, "-o", tmp_path / "o", *args.split()).stderr
        assert f"Warning: {message}" in said or message in said, args
    said = cli(TSV, "-o", tmp_path / "o", "-f", "all", "--snippet-width", 40).stderr
    assert "Warning" not in said


# ---- reading -------------------------------------------------------------


def test_the_summary_says_what_was_lost(tmp_path) -> None:
    text = TSV.read_bytes().decode("cp1252").split("\r\n")
    broken = next(i for i, line in enumerate(text) if "\t[File]\t" in line)
    fields = text[broken].split("\t")
    text[broken] = "\t".join(fields[:9] + fields[10:])  # no size column
    path = tmp_path / "bad.tsv"
    path.write_bytes("\r\n".join(text).encode("cp1252"))
    out = tmp_path / "o"
    said = run(out, source=path)
    assert "1 unreadable result skipped" in said and "(-v shows them)" in said
    assert "Results: 29 findings" in said
    assert "Warning: " in run(out, "-v", source=path)
    assert run(out, "-q", source=path) == ""
    assert "Error:" in run(out, "--strict", source=path, code=1)
    said = run(out)
    assert "Results: 30 findings; 22 file rule hits on 16 files" in said
    fatal = run(out, source=CORPUS / "tsv_fatal_incomplete.tsv")
    assert "Snaffler aborted: " in fatal
    # A cmd.exe redirection is in another code page than a log file.
    banner = (CORPUS / "plain_upstream.log").read_bytes()
    path.write_bytes(banner + rec("Info", "caf\x82", " ").encode("latin-1"))
    assert "pass --encoding if" in run(out, "-v", source=path)


def test_several_inputs_are_merged(tmp_path) -> None:
    run(tmp_path, source=CORPUS / "json_wrapped.json")
    run(tmp_path / "both", CORPUS / "json_wrapped.json")
    both = records(tmp_path / "both" / "x.jsonl")
    assert len(both) == 30 == len(records(tmp_path / "x.jsonl"))
    assert any(len({s["file"] for s in r["sources"]}) == 2 for r in both)
    # A share's rule record and its listing are one finding.
    (admin,) = [r for r in both if r.get("share_path", "").endswith("ADMIN$")]
    assert (admin["severity"], admin["can_read"]) == ("Black", True)


def test_scanned_names_cannot_control_the_terminal(tmp_path) -> None:
    path = tmp_path / "evil.tsv"
    path.write_bytes(log(rec("File", tsv_file("\\\\h\\s\\a\x1b]0;PWNED\x07.txt"))))
    side = sidecar(tmp_path / "s.json", ("rule", "KeepPassOrKeyInCode"))
    said = run(tmp_path / "o", "--suppress", side, "-v", source=path)
    assert "\\x1b]0;PWNED\\x07.txt" in said
    assert not {"\x1b", "\x07"} & set(said)
    # Nor can a file name in an error or in the list of what was written.
    evil = tmp_path / "a\x1b]0;PWNED\x07.tsv"
    evil.write_bytes(path.read_bytes())
    said = cli(evil, "-o", tmp_path / "o").stderr
    said += cli(evil, "-o", tmp_path / "o", "--no-clobber", code=1).stderr
    assert said.count("\\x1b]0;PWNED\\x07") == 3 and "\x1b" not in said
    said = cli(TSV, "-o", tmp_path / "o\nError: x", "--no-clobber").stderr
    said += cli(TSV, "-o", tmp_path / "o\nError: x", "--no-clobber", code=1).stderr
    assert said.count("o\\nError: x") == 2 and "\nError: x" not in said


def test_messages_say_what_to_do_next(tmp_path) -> None:
    said = run(tmp_path, "-s", "Gray")
    assert "The filters dropped every finding (30 findings read)." in said
    assert "The filters" not in run(tmp_path, "-s", "Black")
    assert "Run 'snafflemap -h' for help." in run(tmp_path, "-s", "x", code=2)


def test_dfs_paths_are_explained(tmp_path) -> None:
    share = rec("Share", f"Green\t{NAMESPACE}\tR")
    hit = rec("File", tsv_file(NAMESPACE + r"\it\creds.txt"))
    server = rec("Share", f"Green\t{SERVER}\tR")
    path = tmp_path / "run.tsv"
    path.write_bytes(log(rec("Info", START), matched(), will_scan(), share, hit))
    said = run(tmp_path, source=path)
    assert "DFS: 2 findings reached through DFS namespaces" in said
    assert "look like DFS" not in said
    # Without -v debug the mapping is not in the log.
    path.write_bytes(log(rec("Info", START), share, hit, server))
    said = run(tmp_path, source=path)
    assert "\\\\corp.local (2) look like DFS namespace paths" in said
    assert "only with -v debug" in said


# ---- suppressions, triage and exit codes ---------------------------------


def test_suppressed_findings(tmp_path) -> None:
    side = sidecar(tmp_path / "s.json", ("path", r"*\.ssh\*"))
    out = tmp_path / "o"
    for option in ("--suppress", "--triage"):  # a triage file carries them too
        said = run(out, option, side, fmt="all")
        assert "(+3 suppressed; --show-suppressed lists them)" in said
        for name in ("x.txt", "x.csv", "x.html"):
            assert "id_rsa" not in (out / name).read_text("utf-8-sig"), name
    # Kept but flagged where a reader can tell, which the header says.
    flagged = [
        r["suppressed"]["kind"] for r in records(out / "x.jsonl") if "suppressed" in r
    ]
    assert flagged == ["path"] * 3
    meta = header(out / "x.jsonl")
    assert (meta["suppressed"], meta["show_suppressed"]) == (3, True)
    assert "3 selected finding(s), omitted" in (out / "x.txt").read_text("utf-8")
    said = run(out, "--suppress", side, "--show-suppressed", "-v", fmt="txt")
    assert "(3 suppressed, shown)" in said and "(path *\\.ssh\\*)" in said
    assert "id_rsa" in (out / "x.txt").read_text("utf-8")


def test_the_triage_file_is_queried(tmp_path) -> None:
    entry = {"status": "confirmed-loot", "starred": True, "notes": []}
    entry["updated_at"] = STAMP
    side = sidecar(tmp_path / "t.json", triage={VAULT.finding_id: entry})
    query = ("--query", "status:confirmed-loot star:true")
    said = run(tmp_path, "--triage", side, *query)
    assert [r["id"] for r in records(tmp_path / "x.jsonl")] == [VAULT.finding_id]
    assert "exported from report 'eng', not 'sm-" in said
    said = run(tmp_path, "--triage", side, "--report-id", "eng", fmt="report")
    assert "exported from report" not in said
    said = run(tmp_path, "--suppress", side)
    assert "has 1 triage entries; --suppress uses only" in said


def test_fail_on(tmp_path) -> None:
    black = [f for f in (*SAMPLE.files, *SAMPLE.shares) if f.severity is Severity.BLACK]
    side = sidecar(tmp_path / "s.json", *(("finding", f.finding_id) for f in black))
    out = tmp_path / "o"
    said = run(out, "--fail-on", "Black", code=3)
    assert "--fail-on: 7 findings at Black" in said and (out / "x.jsonl").exists()
    run(out, "--fail-on", "Black", "-s", "Red")
    run(out, "--fail-on", "Black", "--suppress", side)
    run(out, "--fail-on", "Black", "--suppress", side, "--show-suppressed")


# ---- delta ---------------------------------------------------------------


@pytest.fixture
def baseline(tmp_path) -> Path:
    """The sample's findings and one more, a Black file gone since."""
    run(tmp_path, "-q")
    path = (tmp_path / "x.jsonl").rename(tmp_path / "base.jsonl")
    lines = path.read_text("utf-8").splitlines()
    gone = json.loads(lines[1])
    gone["file_path"] = gone["file_path"].rsplit("\\", 1)[0] + "\\removed.bat"
    del gone["id"]
    path.write_text("\n".join([*lines, json.dumps(gone)]) + "\n", "utf-8")
    return path


def test_delta_outputs(tmp_path, baseline) -> None:
    out = tmp_path / "o"
    said = run(out, "-f", "evidence", "--delta", baseline, fmt="all")
    assert "30 persisted · 1 resolved" in said
    assert "Gone since baseline: 1 resolved" in said
    warned = said.index("evidence output does not list 1 gone finding")
    assert warned < said.index("Wrote:")  # not among the files
    for name in ("x.txt", "x.html", "x.csv", "x-report.html"):
        assert "removed.bat" in (out / name).read_text("utf-8-sig"), name
    status = {r["type"]: r["delta_status"] for r in records(out / "x.jsonl")}
    assert status == dict.fromkeys(("file", "share"), "persisted") | {
        "gone": "resolved"
    }
    # Killed: what it did not see is not resolved.
    said = run(out, "--delta", baseline, source=CORPUS / "tsv_fatal_incomplete.tsv")
    assert "is an incomplete Snaffler run" in said and "0 resolved" in said


def test_filters_apply_to_gone_findings_but_never_make_one(tmp_path, baseline) -> None:
    for args, live, gone in (
        ("-s Black", 7, 1),
        ("-s Red", 12, 0),
        ("--query delta:resolved", 0, 1),
        ("--query removed.bat", 0, 1),
        ("--host nope", 0, 0),
        ("--delta-only new", 0, 0),
        ("--delta-only resolved", 0, 1),
    ):
        said = run(tmp_path, "--delta", baseline, *args.split())
        assert "Delta: +0 new" in said and "1 resolved · 0 unverified" in said
        found = [r["type"] == "gone" for r in records(tmp_path / "x.jsonl")]
        assert (found.count(False), found.count(True)) == (live, gone), args
    only = ("--delta", baseline, "--delta-only")
    said = run(tmp_path / "e", *only, "resolved", fmt="evidence", code=2)
    assert "-f evidence cannot list resolved findings" in said
    assert not (tmp_path / "e").exists()
    said = run(tmp_path / "all", *only, "unverified", fmt="all")
    assert "report output cannot list unverified findings; not written" in said
    assert names(tmp_path / "all") == ["x.csv", "x.html", "x.jsonl", "x.txt"]


def test_a_killed_run_stays_killed_through_jsonl(tmp_path) -> None:
    plain = CORPUS / "plain_upstream.log"
    run(tmp_path / "base", source=plain)
    lines = plain.read_bytes().splitlines()[:136]
    killed = tmp_path / "killed.log"
    killed.write_bytes(b"\n".join(x for x in lines if b"logon.bat" not in x) + b"\n")
    run(tmp_path / "1", source=killed)
    run(tmp_path / "2", source=tmp_path / "1" / "x.jsonl")
    baseline = tmp_path / "base" / "x.jsonl"
    for number in "12":
        source = tmp_path / number / "x.jsonl"
        said = run(tmp_path / "o", "--delta", baseline, source=source)
        assert "0 resolved · 1 unverified" in said
        assert "is an incomplete Snaffler run" in said
    (item,) = header(tmp_path / "2" / "x.jsonl")["inputs"]
    assert [u["path"] for u in item["upstream"]] == [str(killed)]


# ---- mirror --------------------------------------------------------------


def test_the_mirror_is_matched_to_findings(tmp_path) -> None:
    copy = tmp_path / "loot/FS01.corp.local/IT/KeePass/IT-Admins.kdbx"
    copy.parent.mkdir(parents=True)
    copy.write_bytes(b"kdbx")
    said = run(tmp_path, "--mirror-dir", tmp_path / "loot")
    assert "Mirror: 1 of 22 file findings copied" in said
    mapped = {
        r["id"]: r["mirror_path"]
        for r in records(tmp_path / "x.jsonl")
        if "mirror_path" in r
    }
    assert mapped == {VAULT.finding_id: str(copy)}
