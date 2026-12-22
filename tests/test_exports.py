"""What each output file says, and that scanned text cannot act in it."""

from __future__ import annotations

import base64
import csv
import dataclasses
import hashlib
import io
import json
import re
from datetime import UTC, datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path

import pytest
from helpers import (
    NAMESPACE,
    SERVER,
    WHEN,
    cli,
    content_hit,
    failures,
    file,
    folder,
    name_hit,
    results,
    share,
)

from snafflemap.analysis.catalog import builtin_catalog
from snafflemap.analysis.enrich import enrich
from snafflemap.delta import DeltaStatus, GoneFinding
from snafflemap.exporters import ALL_FORMATS, FORMATS, ExportJob, write
from snafflemap.exporters.plan import plan_outputs
from snafflemap.exporters.text import human_size
from snafflemap.exporters.urls import file_url, folder_url
from snafflemap.input import parse
from snafflemap.mirror import mirror_map, mirror_relative_path
from snafflemap.models import RunInfo, Severity, Source
from snafflemap.provenance import InputFile, Provenance
from snafflemap.suppress import Suppression

EVIL = '"><img src=x onerror=alert(1)><script>alert(2)</script>'


def export(tmp_path: Path, name: str, *findings, **job) -> str:
    rs = results(*findings)
    everything = results(*findings, *(g.finding for g in job.get("gone", ())))
    job.setdefault("enrichment", enrich(everything, builtin_catalog(), now=WHEN))
    split = job.pop("evidence_split", False)
    plan = plan_outputs([name], tmp_path, "x", evidence_split=split)
    written = write(plan.formats[0], ExportJob(findings=rs, **job))
    return written[0].read_text("utf-8")


class Page(HTMLParser):
    """An HTML page's tags, headings and table rows (as header -> text)."""

    def __init__(self, text: str) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.rows: list[dict[str, str]] = []
        self.headings: list[str] = []
        self.style = ""
        self._text = ""
        self._cells: list[str] = []
        self._head: list[str] = []
        self.feed(text)

    def handle_starttag(self, tag, attrs) -> None:
        self.tags.append((tag, dict(attrs)))
        if tag == "br":
            self._text += "\n"
        elif tag == "table":
            self._head = []
        elif tag in ("td", "th", "h2", "h3", "style"):
            self._text = ""

    def handle_data(self, data) -> None:
        self._text += data

    def handle_endtag(self, tag) -> None:
        if tag == "style":
            self.style = self._text
        elif tag in ("h2", "h3"):
            self.headings.append(self._text)
        elif tag in ("td", "th"):
            self._cells.append(self._text.strip())
        elif tag == "tr":
            if self._head:
                self.rows.append(dict(zip(self._head, self._cells, strict=True)))
            else:
                self._head = self._cells
            self._cells = []


def txt_rows(text: str) -> list[dict[str, str]]:
    """The rows of every table, cut at the columns of its dashed rule."""
    out: list[dict[str, str]] = []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if not re.fullmatch(r"-+( +-+)+", line):
            continue
        spans = [m.span() for m in re.finditer(r"-+", line)]
        cuts = [slice(a, b) for a, b in spans[:-1]] + [slice(spans[-1][0], None)]
        for row in lines[i + 1 :]:
            if not row.strip():
                break
            out.append({lines[i - 1][c].strip(): row[c].strip() for c in cuts})
    return out


def csv_rows(text: str) -> list[dict[str, str]]:
    return list(csv.DictReader(io.StringIO(text.removeprefix("\ufeff"))))


# ---- content -------------------------------------------------------------

BLOB = r"\\SCCM01\SCCMContentLib$\FileLib\8D2F\8D2F3A9C"
ORIGINAL = r"\\SCCM01\SCCMContentLib$\DataLib\PS1\unattend.xml.bak"


def _scan() -> tuple[list, dict]:
    """One finding of each kind, and the job that shows every column."""
    sccm = file(
        BLOB,
        alt_path=ORIGINAL,
        match_context=r"\$pw\ =\ 'x'",
        context="$pw = 'x'",
        context_escaped=True,
        file_size=1280,
        size_exact=False,
        can_write=True,  # Snaffler never checks this for files
        modified_date=datetime(2025, 1, 1, 2, tzinfo=timezone(timedelta(hours=5))),
        found_at=datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC),
        sources=(Source(file="a.tsv", line=8), Source(file="b.tsv", line=None)),
    )
    dfs = {"dfs_namespace": NAMESPACE, "dfs_target": SERVER}
    through = file(NAMESPACE + r"\b.txt", severity=Severity.BLACK, **dfs)
    admin = share(
        r"\\DC01\C$", severity=Severity.BLACK, can_write=True, comment="Admin\tshare"
    )
    pay = folder(r"\\FS01\Finance\Payroll")
    gone = GoneFinding(
        finding=file(r"\\FS09\x\removed.bat"),
        status=DeltaStatus.UNVERIFIED,
        reason="host not scanned",
    )
    rule = Suppression(kind="rule", value="KeepX", created_at="")
    job = {
        "gone": [gone],
        "delta": {sccm.finding_id: "escalated", through.finding_id: "new"},
        "suppressed": {sccm.finding_id: rule},
        "show_suppressed": True,
    }
    return [sccm, through, admin, pay], job


def test_the_csv_has_every_field(tmp_path) -> None:
    findings, job = _scan()
    sccm, through, admin, pay = findings
    text = export(tmp_path, "csv", *findings, **job)
    raw = (tmp_path / "x.csv").read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf")  # or Excel misreads it
    score = enrich(results(sccm), builtin_catalog(), now=WHEN)[sccm.finding_id].score
    wanted = [
        {
            "id": sccm.finding_id,
            "type": "file",
            "path": BLOB,
            "alt_path": ORIGINAL,
            "logical_path": ORIGINAL,
            "extension": ".bak",
            "effective_extension": ".xml",
            "hostname": "SCCM01",
            "share_name": "SCCMContentLib$",
            "size_bytes": "1280",
            "size_exact": "False",
            "size": "1.2kB",
            # Spreadsheets read this form as a time.
            "modified_utc": "2024-12-31 21:00:00",
            "found_at_utc": "2026-01-02 03:04:05",
            "context": "$pw = 'x'",
            "raw_context": r"\$pw\ =\ 'x'",
            "context_escaped": "True",
            "sources": "a.tsv:8;b.tsv",
            "can_read": "True",
            "can_write": "",
            "score": str(score.value),
            "tier": score.tier,
            "delta_status": "escalated",
            "suppressed": "rule KeepX",
        },
        {"server_path": SERVER + r"\b.txt", "hostname": "FS01.corp.local"},
        {"type": "share", "can_write": "True", "rule_name": "", "size_bytes": ""},
        {"type": "dir", "hostname": "FS01", "share_name": "Finance"},
        {"delta_status": "unverified", "delta_reason": "host not scanned"},
    ]
    rows = csv_rows(text)
    assert len(rows) == len(wanted)
    got = [{k: row[k] for k in want} for row, want in zip(rows, wanted, strict=True)]
    assert got == wanted
    secret = content_hit("password='Tr0ub4dor&3xyz'")
    (row,) = csv_rows(export(tmp_path, "csv", secret))
    assert "Tr0ub4dor&3xyz" in row["credentials"] and row["credential_count"] == "1"


@pytest.mark.parametrize("name", ["txt", "html"])
def test_the_tables_show_what_an_operator_needs(tmp_path, name: str) -> None:
    findings, job = _scan()
    sccm, _, admin, pay = findings
    text = export(tmp_path, name, *findings, **job).replace("<wbr>", "")
    rows = txt_rows(text) if name == "txt" else Page(text).rows
    by_id = {r["ID"]: r for r in rows if r["ID"]}
    row = by_id[sccm.finding_id]
    assert (row["Size"], row["Perms"]) == ("~1.2kB", "R")
    assert row["Modified (UTC)"] == "2024-12-31 21:00:00Z"
    assert row["Snippet" if name == "txt" else "Context"] == "$pw = 'x'"
    assert row["Status"].split() == ["escalated", "suppressed:", "rule", "KeepX"]
    assert re.fullmatch(r"\d+ (Low|Medium|High|Critical)", row["Score"])
    assert f"as: {ORIGINAL}" in text and f"server: {SERVER}\\b.txt" in text
    assert by_id[admin.finding_id]["Perms"] == "RW"
    assert by_id[admin.finding_id]["Comment"] == "Admin\\tshare"
    assert pay.path in by_id[pay.finding_id]["Directory"]
    gone = by_id[job["gone"][0].finding.finding_id]
    assert (gone["Status"], gone["Reason"]) == ("unverified", "host not scanned")
    assert "GONE SINCE BASELINE (1)" in text
    assert text.index("Black (1") < text.index("Red (1")
    empty = export(tmp_path, name)
    for title in ("SHARES (0)", "DIRECTORIES (0)"):
        assert title in empty.upper()


def test_the_txt_layout(tmp_path) -> None:
    files = [
        file(r"\\h\s\a", rule_name="1234", match_context="000123"),
        file(r"\\h\s\a", rule_name="Other", match_context="1e3"),
        file(r"\\h\s\b", match_context="a\tb\r\nc"),
    ]
    text = export(tmp_path, "txt", *files)
    assert "FILES (3 rule hits on 2 files)" in text
    # Printed as found: neither numbers nor line breaks are interpreted.
    snippets = [r["Snippet"] for r in txt_rows(text)]
    assert snippets == ["000123", "1e3", "a\\tb\\r\\nc"]
    # The match can be 200 characters into the context: show it, not the start.
    context = "x" * 150 + ' cpassword="j1Uyj3Vx8TY9" ' + "y" * 150
    far = file(match_context=context, match_text='password="j1Uyj')
    cases = [
        (far, 80, None),
        (file(match_context="A" * 100, rule_pattern="z"), 5, "AAAA…"),
        (file(match_context="A" * 20, rule_pattern="z"), 20, "A" * 20),
        (file(match_context="A" * 20, rule_pattern="z"), 1, "…"),
    ]
    for f, width, wanted in cases:
        text = export(tmp_path, "txt", f, snippet_width=width)
        (row,) = txt_rows(text)
        snippet = row["Snippet"]
        assert len(snippet) <= width
        if wanted is None:
            assert 'password="j1Uyj' in snippet
            assert snippet[0] == snippet[-1] == "…"
        else:
            assert snippet == wanted


PROVENANCE = Provenance(
    generated_at=datetime(2026, 12, 1, 9, 30, tzinfo=UTC),
    tool_version="9.9.9",
    inputs=(
        InputFile(
            path="base.jsonl",
            sha256="ab" * 32,
            size=1234,
            upstream=(InputFile(path="dc01/s.log", sha256="ef" * 32, size=99),),
        ),
    ),
    runs=(
        RunInfo(source="base.jsonl", format="jsonl"),
        RunInfo(
            source="dc01/s.log",
            format="tsv",
            encoding="cp1252",
            completed=False,
            error_count=3,
        ),
    ),
    query="sev:>=red",
    suppressed=2,
    redaction="partial",
    catalog="custom.toml",
    catalog_hash="cd" * 32,
)


def test_every_output_says_what_it_was_made_from(tmp_path) -> None:
    said = {
        name: export(tmp_path, name, file(), provenance=PROVENANCE)
        for name in ("txt", "html", "evidence")
    }
    said["evidence.html"] = (tmp_path / "x-evidence.html").read_text("utf-8")
    facts = ["9.9.9", "2026-12-01 09:30:00Z", "base.jsonl", "ab" * 32, "dc01/s.log"]
    facts += ["ef" * 32, "cp1252", "INTERRUPTED", "3 errors", "2 selected finding(s)"]
    facts += ["custom.toml", "cd" * 32, "partial"]
    missing = [(n, f) for n, text in said.items() for f in facts if f not in text]
    assert missing == []
    assert "Redacted (partial)" in said["html"]
    assert "Redacted (" not in export(tmp_path, "html", file())

    header = json.loads(
        export(tmp_path, "jsonl", file(), provenance=PROVENANCE).splitlines()[0]
    )
    assert header["generated_at"] == "2026-12-01T09:30:00Z"
    assert header["inputs"][0]["sha256"] == "ab" * 32
    assert header["inputs"][0]["upstream"][0]["path"] == "dc01/s.log"
    assert [r["completed"] for r in header["runs"]] == [None, False]
    assert (header["query"], header["suppressed"]) == ("sev:>=red", 2)
    # JSONL is the raw baseline whatever --redact says.
    assert header["redaction"] == "none"


def test_sizes_are_written_as_snaffler_writes_them() -> None:
    """Snaffler's BytesToString: half to even, no promotion on rounding up."""
    cases = [
        (0, "0B"),
        (1023, "1023B"),
        (1024, "1kB"),
        (1280, "1.2kB"),
        (1281, "1.3kB"),
        (2047, "2kB"),
        (1048575, "1024kB"),
        (1258291, "1.2MB"),
        (5 * 1024**4, "5TB"),
        (2**63 - 1, "8EB"),
    ]
    assert failures(cases, human_size) == []


# ---- hostile text --------------------------------------------------------


def test_csv_cells_cannot_be_formulas(tmp_path) -> None:
    for start in ("=1", "+1", "-SecureString", "@SUM(A1)", "\t=1", "\uff1dcmd"):
        evil = start + "|' /C calc'!A0"
        f = file(match_context=evil, match_text=evil, rule_name=evil, rule_pattern=evil)
        rows = csv_rows(export(tmp_path, "csv", f, share(comment=evil)))
        cells = [cell for row in rows for cell in row.values()]
        assert not [c for c in cells if c[:1] in tuple("=+-@\t\uff1d")], start
        assert rows[0]["rule_pattern"].startswith("'")
        # --csv-raw is for data tools, which need the value itself.
        (row,) = csv_rows(export(tmp_path, "csv", f, csv_raw=True))
        assert row["rule_name"] == evil


def test_html_shows_scanned_text_as_text(tmp_path) -> None:
    f = file(rf"\\FS01\IT\{EVIL}", rule_name=EVIL, match_context=EVIL + "\r\nb")
    found = [f, share(comment=EVIL), folder("javascript:alert(1)//")]
    text = export(tmp_path, "html", *found)
    page = Page(text)
    assert not {"img", "script"} & {tag for tag, _ in page.tags}
    assert page.rows[0]["Rule"] == EVIL
    assert page.rows[0]["Context"] == EVIL + "\nb"
    assert page.rows[1]["Comment"] == EVIL
    hrefs = [a["href"] or "" for tag, a in page.tags if tag == "a"]
    assert hrefs and all(h.startswith("file://FS01/") for h in hrefs)
    # Nothing else could run or load either.
    (policy,) = [
        a["content"] or ""
        for _, a in page.tags
        if a.get("http-equiv") == "Content-Security-Policy"
    ]
    digest = base64.b64encode(hashlib.sha256(page.style.encode()).digest()).decode()
    assert policy.startswith("default-src 'none';")
    assert f"style-src 'sha256-{digest}'" in policy
    export(tmp_path, "evidence", *found)
    evidence = (tmp_path / "x-evidence.html").read_text("utf-8")
    assert not {"img", "script"} & {tag for tag, _ in Page(evidence).tags}
    assert "default-src 'none'" in evidence


def test_file_links() -> None:
    cases = [
        (r"\\FS01\Dev\C#Proj\a b%?.txt", "file://FS01/Dev/C%23Proj/a%20b%25%3F.txt"),
        (r"\\?\UNC\FS01\Dev\x", "file://FS01/Dev/x"),
        (r"C:\Users\x y", "file:///C:/Users/x%20y"),
        ("relative\\x", None),
        ("javascript:alert(1)//", None),
        ("", None),
    ]
    assert failures(cases, file_url) == []
    assert folder_url(r"\\FS01\Dev\C#Proj\a.txt") == "file://FS01/Dev/C%23Proj"
    assert folder_url(r"C:\a.txt") == "file:///C:/"


def test_invisible_characters_are_shown_in_every_format(tmp_path) -> None:
    """A terminal escape, a right-to-left override that disguises a name, a
    NUL, and half a UTF-16 pair, which cannot be written at all."""
    name = "evil\u202etxt.exe\udc80"
    f = file(rf"\\FS01\IT\{name}", match_context="pass\x1b[2J\x00")
    for fmt in ("txt", "csv", "html", "evidence"):
        text = export(tmp_path, fmt, f).replace("<wbr>", "")
        if fmt == "evidence":
            text = text.replace("\\\\", "\\")
        assert not {"\x1b", "\x00"} & set(text), fmt
        assert "txt.exe\\udc80" in text and "pass\\x1b[2J" in text, fmt
        assert "evil\\u202etxt" in text and "\u202e" not in text, fmt
    (row,) = csv_rows(export(tmp_path, "csv", f, csv_raw=True))
    assert "evil\u202etxt.exe" in row["path"]
    record = export(tmp_path, "jsonl", f).splitlines()[1]
    assert json.loads(record)["match_context"] == f.match_context
    assert parse(tmp_path / "x.jsonl").files[0].name == "evil\u202etxt.exe\ufffd"


# ---- evidence ------------------------------------------------------------


def _web_config() -> list:
    content = '<add name="A" connectionString="Data Source=sql01;Initial '
    content += 'Catalog=App;User ID=svc_web;Password=Pl4net$Rings9;" />'
    rules = ("KeepCSharpDbConnStringsRed", "KeepDbConnStringPw")
    return [content_hit(content, r, "web.config", shape="escaped") for r in rules]


def test_evidence_has_one_section_per_file(tmp_path) -> None:
    pair = _web_config()
    vault = name_hit("KeepPassMgrsByExtension", r"\\fs01\IT\v.kdbx")
    scanners = (r"CORP\bob@WKS01", r"CORP\svc_scan@WKS01")
    vault = dataclasses.replace(
        vault,
        sources=tuple(Source(file="a", line=1, scanner=s) for s in scanners),
    )
    finance = share(comment="Finance *team*")
    md = export(tmp_path, "evidence", *pair, vault, finance, evidence_split=True)
    html = (tmp_path / "x-evidence.html").read_text("utf-8")
    assert len(re.findall(r"^## \d", md, re.M)) == 3
    assert re.findall(r"^### Rule (\w+)", md, re.M) == [
        *(f.rule_name for f in pair),
        vault.rule_name,
    ]
    for f in (*pair, vault, finance):
        assert f.finding_id in md and f.finding_id in html
    # What two rules agree on is said once.
    detectors = re.findall(r"^- \*\*Detector:\*\* .*", md, re.M)
    assert len(detectors) == len(set(detectors)) >= 2
    assert md.count("svc_web : Pl4net$Rings9") == 1
    assert r"- **Comment:** Finance \*team\*" in md
    assert r"**Scanners:** CORP\\bob\@WKS01, CORP\\svc\_scan\@WKS01" in md
    assert "- **Access:** readable" in md and "@media print" in html
    parts = sorted((tmp_path / "x-evidence").iterdir())
    assert len(parts) == 3
    assert sum(p.read_text("utf-8").count("### Rule") for p in parts) == 3


def test_evidence_markdown_cannot_be_broken_out_of(tmp_path) -> None:
    evil = "a\n```\n<script>alert(1)</script>\n# Owned\n- [x](javascript:x)\n````"
    f = content_hit(evil + "\npassword = 'abcdefgh'", name="evil`n.txt", shape="json")
    md = export(tmp_path, "evidence", f, share(comment="<b>[x](y)"))
    outside, fence = [], None
    for line in md.splitlines():
        ticks = re.fullmatch(r" *(`{3,})", line)
        if fence is None and ticks:
            fence = ticks[1]
        elif ticks and ticks[1] == fence:
            fence = None
        elif fence is None:
            outside.append(line.strip())
    assert fence is None
    assert "<script>" not in "\n".join(outside) and "# Owned" not in outside
    assert r"\<b\>\[x\](y)" in md
    assert "evil`n.txt ``" in md  # a code span longer than the backtick in it


def test_evidence_links_the_mirrored_copy(tmp_path) -> None:
    f = _web_config()[0]
    copy = tmp_path / "loot" / "IT dept" / "web.config"
    copy.parent.mkdir(parents=True)
    copy.write_bytes(b"copy")
    mirror = {f.finding_id: copy}
    md = export(tmp_path, "evidence", f, mirror=mirror, evidence_split=True)
    html = (tmp_path / "x-evidence.html").read_text("utf-8")
    assert "](loot/IT%20dept/web.config)" in md
    assert 'href="loot/IT%20dept/web.config"' in html
    assert hashlib.sha256(b"copy").hexdigest() in md
    assert f"4 bytes, not the {f.file_size:,} Snaffler logged" in md
    (part,) = (tmp_path / "x-evidence").iterdir()
    assert "](../loot/IT%20dept/web.config)" in part.read_text("utf-8")
    copy.unlink()
    assert "unreadable:" in export(tmp_path, "evidence", f, mirror=mirror)


# ---- Snaffler's mirror ---------------------------------------------------


def test_where_snaffler_mirrors_a_file() -> None:
    cases = [
        # "$" becomes ".", and Windows drops a dot that ends a name.
        (r"\\FS01\C$\x\a.ps1", ("FS01", "C", "x", "a.ps1")),
        (r"C:\Users\bob\a.txt", ("C", "Users", "bob", "a.txt")),
        (r"\\fs01\IT$\a:b.txt", ("fs01", "IT", "a.b.txt")),
        (r"\\h\s$$\x.$", ("h", "s..", "x")),
        (r"\\\h\s\\\x.txt", ("h", "s", "x.txt")),
        ("", ()),
        # A planted path never leaves the mirror.
        (r"\\h\s\/etc/passwd", ("h", "s", "etc", "passwd")),
        (r"\\h\s\..\..\..\etc\hosts", ("h", "s", "etc", "hosts")),
    ]
    assert failures(cases, mirror_relative_path) == []


def test_only_copies_inside_the_mirror_are_used(tmp_path) -> None:
    mirror, outside = tmp_path / "loot", tmp_path / "secret.txt"
    outside.write_text("the operator's own file")
    copies = {
        r"\\FS01\C$\a.ps1": mirror / "FS01" / "C" / "a.ps1",
        r"\\FS02\C$\a.ps1": mirror / "FS02" / "C." / "a.ps1",  # copied elsewhere
    }
    for copy in copies.values():
        copy.parent.mkdir(parents=True)
        copy.write_text("x")
    (mirror / "FS01" / "C" / "link.txt").symlink_to(outside)
    others = [r"\\FS01\C$\missing", r"\\h\..\..\secret.txt", r"\\FS01\C$\link.txt"]
    found = mirror_map([file(p) for p in (*copies, *others)] + [share()], mirror)
    assert found == {file(p).finding_id: copy for p, copy in copies.items()}


# ---- the set of formats --------------------------------------------------


def test_every_format_is_offered_and_writes_what_it_plans(tmp_path) -> None:
    text = " ".join(cli("--help").stdout.split())
    assert [n for n, s in FORMATS.items() if f"{n} {s.description}" not in text] == []
    assert ALL_FORMATS == ("txt", "csv", "html", "report", "jsonl")
    assert [n for n, s in FORMATS.items() if not s.redacts] == ["jsonl"]
    job = ExportJob(findings=results(file()), enrichment={})
    for split in (False, True):
        for planned in plan_outputs(list(FORMATS), tmp_path, "s", split=split).formats:
            written = write(planned, job)
            wanted = list(planned.files())
            if planned.split_paths:
                wanted = [planned.split_paths[Severity.RED]]
            assert sorted(written) == sorted(wanted)
            assert all(p.stat().st_size for p in written)
