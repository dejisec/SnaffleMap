"""The interactive report: the data it embeds, the page, and the JavaScript that
reads it, which must agree with the Python on real data.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import html as htmllib
import json
import os
import re
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from helpers import (
    CORPUS,
    TSV,
    WHEN,
    cli,
    content_hit,
    file,
    folder,
    results,
    share,
    vectors,
)

from snafflemap.analysis.catalog import builtin_catalog
from snafflemap.analysis.enrich import enrich
from snafflemap.delta import DeltaStatus, GoneFinding
from snafflemap.dotnet_regex import regex_escape
from snafflemap.exporters import report, report_data
from snafflemap.input import parse
from snafflemap.merge import merge
from snafflemap.models import Finding, ResultSet, Source
from snafflemap.query import QueryContext, QueryError
from snafflemap.query import parse as parse_query
from snafflemap.suppress import SUPPRESSION_KINDS, Suppression
from snafflemap.triage import (
    SCHEMA,
    STATUSES,
    load_sidecar,
    new_sidecar,
    validate_sidecar,
)

JS = Path(__file__).parent / "js"
AT = "2026-03-01T12:00:00.000Z"


def embedded(html: str) -> dict[str, Any]:
    (blob,) = re.findall(
        r'<script id="sm-data" type="application/json">(.*?)</script>', html, re.S
    )
    # every other character is escaped, so a lone surrogate cannot stop the
    # page from being written, nor a line separator from being read
    assert blob.isascii()
    return json.loads(blob)


def render(out: Path, *args: object, source: Path = TSV) -> str:
    cli(source, *args, "-f", "report", "-o", out, "-n", "eng", "-q")
    return (out / "eng-report.html").read_text("utf-8")


def record(finding: Finding, **options: Any) -> dict[str, Any]:
    (rec,) = report_data.build_data(results(finding), **options)["findings"]
    return rec


def by_name(data: dict[str, Any], name: str) -> dict[str, Any]:
    (rec,) = [r for r in data["findings"] if r["name"] == name]
    return rec


def ask(node: str, **request: Any) -> Any:
    """Asks the report's own code (js/bridge.js)."""
    done = subprocess.run(
        [node, str(JS / "bridge.js")],
        input=json.dumps(request),
        capture_output=True,
        encoding="utf-8",
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


# ---- embedded data -------------------------------------------------------


def test_the_report_id_follows_the_logs(tmp_path: Path) -> None:
    """The browser keeps triage under the id: the same logs keep it under any
    name, and through an archived JSONL; other logs never share it."""

    def report_id(name: str, source: Path, *args: object) -> str:
        return embedded(render(tmp_path / name, *args, source=source))["report_id"]

    renamed = tmp_path / "renamed.tsv"
    renamed.write_bytes(TSV.read_bytes())
    for name, source in (("one", TSV), ("two", tmp_path / "one.jsonl")):
        cli(source, "-f", "jsonl", "-o", tmp_path, "-n", name, "-q")
    sources = (TSV, renamed, tmp_path / "one.jsonl", tmp_path / "two.jsonl")
    ids = {report_id(f"r{i}", source) for i, source in enumerate(sources)}
    assert len(ids) == 1
    assert re.fullmatch(r"sm-[0-9a-f]{16}", *ids)
    other = CORPUS / "plain_upstream.log"
    assert report_id("other", other) not in ids
    assert report_id("a", TSV, other) == report_id("b", other, TSV)
    assert report_id("given", TSV, "--report-id", "acme-2026") == "acme-2026"


def test_the_page_carries_how_it_was_made(tmp_path: Path) -> None:
    rule = [{"kind": "rule", "value": "KeepPassOrKeyInCode", "created_at": AT}]
    side = tmp_path / "s.json"
    side.write_text(json.dumps(new_sidecar("x", {}, rule)), "utf-8")
    options = ("--query", "sev:>=yellow", "--sort", "-score,path")
    html = render(tmp_path, *options, "--suppress", side)
    data = embedded(html)
    assert "<title>SnaffleMap — eng</title>" in html
    assert 'id="sm-redaction"' not in html
    assert data["schema"] == "snafflemap-report/3"
    assert (data["query"], data["sort"]) == ("sev:>=yellow", ["-score", "path"])
    run = data["provenance"]
    assert run["inputs"][0]["sha256"] == hashlib.sha256(TSV.read_bytes()).hexdigest()
    # one order across files, shares and folders
    scores = [r["score"] for r in data["findings"]]
    assert scores == sorted(scores, reverse=True)
    assert {"file", "share"} <= {r["type"] for r in data["findings"]}
    # suppressed findings are embedded, marked, and the page says so
    hidden = [r["rule"] for r in data["findings"] if "suppressed" in r]
    assert set(hidden) == {"KeepPassOrKeyInCode"}
    assert (run["suppressed"], run["show_suppressed"]) == (len(hidden), True)


def test_contexts_are_decoded_and_the_match_is_a_span(tmp_path: Path) -> None:
    data = embedded(render(tmp_path))
    rec = by_name(data, "Groups.xml")
    start, end = rec["match"]
    assert rec["context_escaped"] is True
    assert r"\ " not in rec["context"]
    assert rec["context"][start:end].startswith('password="j1Uy')

    # JavaScript counts an emoji as two characters
    hit = content_hit('\N{GRINNING FACE} password = "Verano2026!"')
    plain = '\N{GRINNING FACE} password = "Verano2026!"'.encode("utf-16-le")
    start, end = record(hit)["match"]
    assert plain[start * 2 : end * 2].decode("utf-16-le").startswith("password")
    assert "match" not in record(file(rule_pattern="", match_context="abc"))

    # masked text no longer holds the matched text: the rule finds it again
    masked = 'password = "Ve[REDACTED]6!"'
    f = dataclasses.replace(hit, context=masked, match_text='password = "[REDACTED]')
    assert report_data.match_span(f) is not None
    assert report_data.match_span(f, redaction="full") is None
    # the logged form is kept only where it cannot be rebuilt
    raw = file(match_context=r"pw\ =\ x!", context="pw = x", context_escaped=True)
    assert record(raw)["raw_context"] == r"pw\ =\ x!"


def test_records_describe_each_kind_of_finding() -> None:
    dfs = file(
        r"\\corp.local\Shares\IT\app.config",
        dfs_namespace=r"\\corp.local\Shares\IT",
        dfs_target=r"\\FS02\IT$",
        modified_date=datetime.fromisoformat("2026-07-01T10:00:00+02:00"),
        size_exact=False,
        can_write=True,
    )
    rec = record(dfs)
    assert (rec["path"], rec["host"], rec["share"], rec["server_path"]) == (
        dfs.file_path,
        "FS02",
        "IT$",
        r"\\FS02\IT$\app.config",
    )
    assert (rec["modified"], rec["size_exact"]) == ("2026-07-01T08:00:00Z", False)
    # Snaffler never tests write access to files
    assert rec["can_read"] is True
    assert "can_write" not in rec
    assert not {"server_path", "dfs_namespace", "size_exact"} & record(file()).keys()

    sccm = file(
        r"\\SCCM01\SCCMContentLib$\FileLib\A1B2\A1B2C3",
        alt_path=r"\\SCCM01\SCCMContentLib$\DataLib\PKG1\vault.kdbx.bak",
    )
    rec = record(sccm)
    assert (rec["name"], rec["ext"]) == ("vault.kdbx.bak", ".kdbx")
    assert (rec["path"], rec["alt_path"]) == (sccm.file_path, sccm.alt_path)

    rec = record(share(can_write=True, can_modify=True, comment="Everyone"))
    assert rec["can_read"] and rec["can_write"] and rec["can_modify"]
    assert rec["comment"] == "Everyone"
    rec = record(folder(r"\\FS01\Finance\Payroll"))
    assert (rec["host"], rec["share"], rec["name"]) == ("FS01", "Finance", "Payroll")


def test_records_carry_the_analysis() -> None:
    login = "CREATE LOGIN [svc] WITH PASSWORD = 0x0200A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4 HASHED"
    scan = merge([parse(TSV)])
    hits = results(*scan.files, content_hit(login, name="logins.sql"))
    found = enrich(hits, builtin_catalog(), now=WHEN)
    data = report_data.build_data(hits, enrichment=found)
    rec = by_name(data, "logon.bat")
    (cred,) = rec["credentials"]
    assert (cred["username"], cred["secret"]) == (r"CORP\svc_map", "W1nter2024!")
    assert sum(points for _, points in rec["breakdown"]) == rec["score"]
    (hit,) = rec["hits"]
    assert "W1nter2024!" in hit["action"]
    # explained once, not in every hit
    assert data["detectors"][hit["id"]]["why"]
    assert "why" not in hit
    # crackable by its credential, whatever the detectors say
    assert by_name(data, "logins.sql")["crackable"] is True


def test_sources_and_gone_findings() -> None:
    now = file(sources=(Source(file="scan.log", line=4),))
    old = file(r"\\FS01\IT\old.config", sources=(Source(file="old.log", line=None),))
    data = report_data.build_data(
        results(now),
        delta={now.finding_id: "escalated"},
        gone=[
            GoneFinding(finding=old, status=DeltaStatus.UNVERIFIED, reason="host down")
        ],
        suppressed={
            now.finding_id: Suppression(kind="rule", value="KeepX", created_at=AT)
        },
    )
    (rec,), (gone,) = data["findings"], data["gone"]
    assert rec["delta"] == "escalated"
    assert rec["suppressed"] == {"kind": "rule", "value": "KeepX"}
    assert (gone["path"], gone["delta"]) == (old.file_path, "unverified")
    assert gone["reason"] == "host down"
    assert data["source_files"] == ["scan.log", "old.log"]
    assert (rec["sources"], gone["sources"]) == ([[0, 4, None]], [[1, None, None]])


def test_mirrored_copies_are_linked_and_checked(tmp_path: Path) -> None:
    f = file(r"\\FS01\C$\Dev\C# a\app.config", file_size=56)
    copy = tmp_path / "mirror" / "C# a" / "app.config"
    copy.parent.mkdir(parents=True)
    copy.write_bytes(b"x" * 60)
    options: dict[str, Any] = {"mirror": {f.finding_id: copy}, "link_base": tmp_path}
    assert record(f, **options)["mirror"] == {
        "href": "mirror/C%23%20a/app.config",
        "size": 60,
        "size_match": False,  # not the file Snaffler classified
        "sha256": hashlib.sha256(b"x" * 60).hexdigest(),
    }
    assert "mirror" not in record(f)


# ---- the page ------------------------------------------------------------


def test_the_page_runs_only_its_own_script_and_loads_nothing(tmp_path: Path) -> None:
    html = render(tmp_path)
    (script,) = re.findall(r"<script>(.*?)</script>", html, re.S)
    (csp,) = re.findall(r'"Content-Security-Policy" content="([^"]+)"', html)
    digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    assert f"script-src 'sha256-{digest}';" in htmllib.unescape(csp)
    assert "default-src 'none'" in htmllib.unescape(csp)
    assert html.index("Content-Security-Policy") < html.index("<script")
    modules = sorted(p.stem for p in (report._REPORT_DIR / "js").glob("*.js"))
    assert sorted(re.findall(r"^/\* SM:(\w+) ", script, re.M)) == modules
    markup = re.sub(r"<(script|style)\b[^>]*>.*?</\1>", "", html, flags=re.S)
    assert not re.search(r"\b(src|href|srcset|action|poster)\s*=", markup, re.I)
    (style,) = re.findall(r"<style>(.*?)</style>", html, re.S)
    assert not re.search(r"url\(|@import", style, re.I)


def test_data_cannot_break_out_of_the_page(tmp_path: Path) -> None:
    hostile = "</script><img src=x onerror=alert(1)>\u2028&\udce9é"
    f = file("\\\\FS01\\IT\\" + hostile.replace("/", "_"))
    notes = {f.finding_id: {"status": "new", "notes": [{"text": hostile}]}}
    out = tmp_path / "r.html"
    report.export(results(f), out, triage=notes, report_name=hostile[:-2])
    html = out.read_text("utf-8")
    data = embedded(html)
    assert data["triage"] == notes
    assert data["findings"][0]["path"] == f.file_path
    assert "<img" not in html


def test_inlined_code_cannot_close_its_element(node: str) -> None:
    source = (
        'var s = "</script><!--<SCRIPT>", t = `<script>`;'
        " console.log(JSON.stringify([s, t, /<\\/script>/i.test(s)]));"
    )
    inlined = report._JS_BREAKOUT.sub(r"\\x3C", source)
    assert not re.search(r"</?script|<!--", inlined, re.I)
    done = subprocess.run([node, "-e", inlined], capture_output=True, text=True)
    assert json.loads(done.stdout) == ["</script><!--<SCRIPT>", "<script>", True]


# ---- the application -----------------------------------------------------


def test_the_report_works_in_a_browser(tmp_path: Path, node: str) -> None:
    """js/boot.js opens these pages in a small DOM and uses them."""
    pages = tmp_path / "pages"
    pages.mkdir()

    def page(name: str, *args: object, source: Path = TSV) -> None:
        html = render(tmp_path / name, *args, source=source)
        (pages / f"{name}.html").write_text(html, "utf-8")

    cli(TSV, "-f", "jsonl", "-o", tmp_path, "-n", "base", "-q")
    lines = TSV.read_bytes().splitlines(keepends=True)
    current, other = tmp_path / "current.tsv", tmp_path / "svc.tsv"
    current.write_bytes(b"".join(x for x in lines if b".kdbx" not in x))
    other.write_bytes(TSV.read_bytes().replace(b"[CORP\\jdoe@", b"[CORP\\svc_scan@"))
    page("plain")
    page("redacted", "--redact", "full", "--query", "ctx:*pass*")
    page("delta", "--delta", tmp_path / "base.jsonl", source=current)
    page("fatal", source=CORPUS / "tsv_fatal_incomplete.tsv")
    page("merged", other)
    done = subprocess.run(
        [node, "--test", str(JS / "boot.js")],
        env=os.environ | {"SM_PAGES": str(pages)},
        capture_output=True,
        encoding="utf-8",
        timeout=120,
    )
    assert done.returncode == 0, done.stdout + done.stderr


def test_the_browser_reads_what_python_embedded(node: str) -> None:
    text = "".join(map(chr, range(128))) + "é\N{GRINNING FACE}"
    odd = file(
        r"\\FS01\IT\odd.txt",
        match_context=regex_escape(text),
        context=text,
        context_escaped=True,
    )
    parsed = merge([parse(TSV)])
    found = dataclasses.replace(parsed, files=[*parsed.files, odd])
    data = report_data.build_data(
        found, enrichment=enrich(found, builtin_catalog(), now=WHEN)
    )
    model = {r["id"]: r for r in ask(node, op="model", data=data)["findings"]}
    assert list(model) == [r["id"] for r in data["findings"]]
    # the text Snaffler logged, though only its decoded form is embedded
    wanted = [(f.match_context, f.rule_pattern, f.logical_path) for f in found.files]
    got = [model[f.finding_id] for f in found.files]
    assert [(r["raw_context"], r["pattern"], r["logical_path"]) for r in got] == wanted
    assert [r["sources"] for r in got] == [
        [s.label for s in f.sources] for f in found.files
    ]
    explained = [d for r in got for d in r["detectors"]]
    assert explained
    assert all(d["why"] and d["label"] for d in explained)


QUERIES = [
    *(c["query"] for c in vectors("query")["cases"]),
    "sev:>=red",
    "password",
    r"path:*\*.xml",
    r"path:\\fs09\finance$\*",
    r"path:\\corp.local\dfs\*",
    r"fs09\finance$\payroll",
    r"path:*\DataLib\*",
    r"path:*\FileLib\*",
    "source:tsv_current",
    "found:>=2020-01-01",
    "modified:<2025-01-01",
    "size:<=1mb",
    "pattern:passw",
    "ctx:*pass*",
    "type:dir",
    "crackable:true",
    "-detector:*",
    "delta:resolved|unverified",
    "-delta:new",
    "status:false-positive|reported",
    "star:true",
    "note:checked",
]


def real_findings() -> tuple[ResultSet, list[GoneFinding]]:
    """Three logs merged, plus a DFS and an SCCM file; the first three files
    are gone since a baseline."""
    names = ("tsv_current_upstream.tsv", "plain_upstream.log", "json_wrapped.json")
    paths = [CORPUS / name for name in names]
    rs = merge([parse(str(p), data=p.read_bytes()) for p in paths])
    dfs = dataclasses.replace(
        rs.files[0],
        file_path=r"\\corp.local\dfs\Finance\Payroll\svc_backup.txt",
        dfs_namespace=r"\\corp.local\dfs\Finance",
        dfs_target=r"\\FS09\Finance$",
    )
    sccm = dataclasses.replace(
        rs.files[0],
        file_path=r"\\SCCM01\SCCMContentLib$\FileLib\AB12\AB12CDEF",
        alt_path=r"\\SCCM01\SCCMContentLib$\DataLib\PKG1\unattend.xml",
    )
    statuses = (DeltaStatus.RESOLVED, DeltaStatus.UNVERIFIED, DeltaStatus.RESOLVED)
    gone = [
        GoneFinding(finding=f, status=s)
        for f, s in zip(rs.files, statuses, strict=False)
    ]
    return dataclasses.replace(rs, files=[*rs.files[3:], dfs, sccm]), gone


def test_a_query_selects_the_same_in_the_report_and_the_cli(node: str) -> None:
    current, gone = real_findings()
    present = [*current.files, *current.shares, *current.dirs]
    everything = [*present, *(g.finding for g in gone)]
    found = enrich(results(*everything), builtin_catalog(), now=WHEN)
    states = [s.value for s in DeltaStatus][:4]
    delta = {f.finding_id: states[i % 4] for i, f in enumerate(present)}
    triage = {
        f.finding_id: {
            "status": STATUSES[1 + i % 4],
            "starred": i % 3 == 0,
            "notes": [{"text": "Checked by hand" if i % 2 else "later", "at": AT}],
            "updated_at": AT,
        }
        for i, f in enumerate(present[::2])
    }
    data = report_data.build_data(
        current, enrichment=found, triage=triage, delta=delta, gone=gone
    )
    answers = ask(node, op="queries", data=data, queries=QUERIES)
    delta |= {g.finding.finding_id: g.status.value for g in gone}
    context = QueryContext(enrichment=found, triage=triage, delta=delta)
    wrong, narrowed = [], 0
    for text, got in zip(QUERIES, answers, strict=True):
        try:
            query = parse_query(text)
        except QueryError as exc:
            wanted: dict = {"position": exc.position, "message": exc.message}
        else:
            ids = [f.finding_id for f in everything if query.matches(f, context)]
            wanted = {"ids": ids}
            narrowed += 0 < len(ids) < len(everything)
        if got != wanted:
            wrong.append((text, got, wanted))
    assert wrong == []
    assert narrowed > 60, "the data exercises the queries"


# ---- triage files between the report and the CLI -------------------------


def test_the_cli_accepts_the_reports_triage_file(tmp_path: Path, node: str) -> None:
    assert ask(node, op="constants") == {
        "schema": SCHEMA,
        "statuses": list(STATUSES),
        "kinds": list(SUPPRESSION_KINDS),
    }
    loot, noise = [f.finding_id for f in parse(TSV).files[:2]]
    detector = {"kind": "detector", "value": "kdbx", "reason": "x", "created_at": AT}
    text = ask(
        node,
        op="export",
        id="eng",
        calls=[
            ["setStatus", loot, "confirmed-loot"],
            ["toggleStar", loot],
            ["addNote", loot, "works on DC01 — «ü»"],
            ["setStatus", noise, "false-positive"],
            ["suppressRule", "KeepNameContainsGreen"],
        ],
        suppressions=[detector],
    )
    side = tmp_path / "triage-eng.json"
    side.write_text(text, "utf-8")
    doc = load_sidecar(side)
    assert doc["triage"][loot]["notes"][0]["text"] == "works on DC01 — «ü»"
    data = embedded(render(tmp_path, "--triage", side, "--suppress", side))
    status = {fid: e["status"] for fid, e in data["triage"].items()}
    assert status == {loot: "confirmed-loot", noise: "false-positive"}
    kinds = [(s["kind"], s["value"]) for s in data["suppressions"]]
    assert kinds == [("rule", "KeepNameContainsGreen"), ("detector", "kdbx")]


@pytest.mark.parametrize("status", ["reported", "pwned"])
def test_the_report_accepts_what_the_cli_does(node: str, status: str) -> None:
    fid = "0123456789abcdef"
    notes = [
        {"text": "second", "at": "2026-01-02T00:00:00+01:00", "by": "AA"},
        {"text": "first", "at": "2026-01-01T00:00:00.123456Z"},
    ]
    entry = {"status": "new", "starred": True, "notes": notes, "updated_at": AT}
    rule = {"kind": "finding", "value": fid, "reason": "accepted", "created_at": AT}
    doc = json.loads(json.dumps(new_sidecar("eng", {fid: entry}, [rule])))
    doc["triage"][fid]["status"] = status
    got = ask(node, op="import", id="eng", text=json.dumps(doc))
    if status == "pwned":
        assert [p[0] for p in got["problems"]] == [f'$.triage["{fid}"].status']
        assert (got["triage"], got["suppressions"]) == ({}, [])
        return
    assert got["problems"] == []
    assert (got["triage"], got["suppressions"]) == (doc["triage"], doc["suppressions"])
    again = validate_sidecar(json.loads(got["text"]))
    assert (again["triage"], again["suppressions"]) == (doc["triage"], [rule])
