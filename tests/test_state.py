"""What is kept between runs: the triage sidecar and the delta baseline."""

from __future__ import annotations

import copy
import dataclasses
import json
import re
from datetime import UTC, datetime, timedelta, timezone

import pytest
from helpers import (
    CORPUS,
    NAMESPACE,
    ROOT,
    SERVER,
    START,
    TSV,
    failures,
    file,
    folder,
    log,
    matched,
    rec,
    results,
    share,
    tsv_file,
    vectors,
    will_scan,
)

from snafflemap.delta import (
    Baseline,
    BaselineError,
    DeltaStatus,
    compute_delta,
    load_baseline,
)
from snafflemap.exporters import jsonl
from snafflemap.input import parse
from snafflemap.merge import merge
from snafflemap.models import JSONL_SCHEMA, RunInfo, Severity, Source
from snafflemap.provenance import Provenance
from snafflemap.suppress import SUPPRESSION_KINDS
from snafflemap.triage import (
    SCHEMA,
    STATUSES,
    SidecarError,
    format_timestamp,
    load_sidecar,
    merge_sidecars,
    merge_suppressions,
    merge_triage,
    new_sidecar,
    parse_timestamp,
    sidecar_problems,
    suppressions_of,
    timestamp_ms,
    validate_sidecar,
)

SIDECAR = vectors("sidecar")
FID = "0123456789abcdef"
AT = "2026-03-01T12:00:00.000Z"


def entry(status: str = "triaged", at: str = AT, **fields) -> dict:
    return {"status": status, "starred": False, "notes": [], "updated_at": at} | fields


# ---- triage sidecar ------------------------------------------------------


def test_sidecar_vectors() -> None:
    documents = [(c["name"], c["doc"], [], None) for c in SIDECAR["valid"]]
    documents += [
        (c["name"], c["doc"], c["paths"], c.get("messages")) for c in SIDECAR["invalid"]
    ]
    out = []
    for name, doc, paths, messages in documents:
        problems = sidecar_problems(doc)
        if [p for p, _ in problems] != paths:
            out.append((name, problems))
        elif messages is not None and [m for _, m in problems] != messages:
            out.append((name, problems))
    assert out == []

    def milliseconds(text: str) -> int | None:
        parsed = parse_timestamp(text)
        assert parsed is None or timestamp_ms(text) is not None
        return None if parsed is None else timestamp_ms(text)

    times = [(c["text"], c["ms"]) for c in SIDECAR["timestamps"]]
    assert failures(times, milliseconds) == []
    for merger, cases in (
        (merge_triage, SIDECAR["triage_merges"]),
        (merge_suppressions, SIDECAR["suppression_merges"]),
    ):
        for case in cases:
            before = copy.deepcopy(case)
            assert merger(case["base"], case["incoming"]) == case["expected"], case[
                "name"
            ]
            assert case == before


def test_the_published_json_schema() -> None:
    """Other tools validate against it: it must describe what is written."""
    path = ROOT / "snafflemap/data/triage-sidecar.schema.json"
    schema = json.loads(path.read_text("utf-8"))
    defs = schema["$defs"]
    assert schema["properties"]["schema"]["const"] == SCHEMA
    assert defs["status"]["enum"] == list(STATUSES)
    kinds = defs["suppression"]["properties"]["kind"]["enum"]
    assert kinds == list(SUPPRESSION_KINDS)
    note = {"text": "t", "at": AT, "by": "OP"}
    hidden = {"kind": "rule", "value": "X", "reason": "y", "created_at": AT}
    doc = new_sidecar("r", {FID: entry("new", notes=[note])}, [hidden])
    assert sorted(schema["required"]) == sorted(doc)
    assert sorted(defs["entry"]["required"]) == sorted(doc["triage"][FID])
    assert set(note) == set(defs["note"]["properties"])
    assert set(hidden) == set(defs["suppression"]["properties"])
    pattern = re.compile(defs["timestamp"]["pattern"])
    assert pattern.match(doc["exported_at"])
    assert not pattern.match("2026-01-01T10:00:00")


def test_unusable_sidecar_files_are_named(tmp_path) -> None:
    path = tmp_path / "t.json"
    for data, message in (
        (b"{not json", r"\$: not JSON: .* line 1 column 2"),
        (b'{"schema": "\xff"}', "not UTF-8 text"),
        (json.dumps({"schema": SCHEMA}).encode(), re.escape(f"triage file {path}:")),
    ):
        path.write_bytes(data)
        with pytest.raises(SidecarError, match=message):
            load_sidecar(path)
    with pytest.raises(SidecarError, match="cannot read: Is a directory"):
        load_sidecar(tmp_path)
    # Windows editors save UTF-8 with a BOM.
    path.write_text(json.dumps(new_sidecar("r")), "utf-8-sig")
    assert load_sidecar(path)["report_id"] == "r"
    # A broken file does not flood the terminal.
    doc = new_sidecar("r") | {"suppressions": [{"kind": "host"}] * 15}
    with pytest.raises(SidecarError) as info:
        validate_sidecar(doc)
    assert str(info.value).endswith("... and 25 more")
    assert str(info.value).count("\n") == 21


def test_merging_two_sidecars() -> None:
    hidden = {"kind": "path", "value": "*", "created_at": AT}
    old = new_sidecar(
        "week1", {FID: entry()}, exported_at=datetime(2026, 4, 2, tzinfo=UTC)
    )
    new = new_sidecar(
        "week2",
        {FID: entry("reported", "2026-03-03T00:00:00Z")},
        [hidden],
        exported_at=datetime(2026, 4, 1, tzinfo=UTC),
    )
    merged = merge_sidecars(old, new)
    assert sidecar_problems(merged) == []
    assert (merged["report_id"], merged["exported_at"]) == (
        "week1",
        "2026-04-02T00:00:00.000Z",
    )
    assert merged["triage"][FID]["status"] == "reported"
    assert [s.to_record() for s in suppressions_of(merged)] == [hidden]
    with pytest.raises(SidecarError, match=r"\$.suppressions\[0\].kind"):
        new_sidecar("r", suppressions=[hidden | {"kind": "host"}])
    # As JavaScript's toISOString writes it.
    local = datetime(2026, 3, 4, 7, 8, 9, 123456, timezone(timedelta(hours=2)))
    assert format_timestamp(local) == "2026-03-04T05:08:09.123Z"
    with pytest.raises(ValueError, match="timezone-aware"):
        format_timestamp(local.replace(tzinfo=None))


# ---- delta: findings still there -----------------------------------------

NEW, PERSISTED = DeltaStatus.NEW, DeltaStatus.PERSISTED
ESCALATED, CHANGED = DeltaStatus.ESCALATED, DeltaStatus.CHANGED
RESOLVED, UNVERIFIED = DeltaStatus.RESOLVED, DeltaStatus.UNVERIFIED
A = r"\\fs01\data\a.config"


def base(*findings) -> Baseline:
    return Baseline(source="b.jsonl", findings={f.finding_id: f for f in findings})


def test_what_counts_as_a_change() -> None:
    """Only what Snaffler observed counts, as far as both logs record it."""
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    old = file(A, match_context='password="Summer"', modified_date=t0, file_size=900)
    team = share(comment="Finance team")
    gray = {"severity": Severity.GRAY, "can_read": False}
    mb = 1_258_291  # logged as 1.2MB

    def edit(**fields):
        return dataclasses.replace(old, **fields)

    cases = [
        (old, old, (PERSISTED, ())),
        (
            old,
            edit(
                file_size=1400,
                modified_date=t0 + timedelta(days=9),
                match_context='password="Winter"',
            ),
            (CHANGED, ("file_size", "modified_date", "match_context")),
        ),
        (old, edit(rule_pattern="other"), (CHANGED, ("rule_pattern",))),
        (old, edit(severity=Severity.BLACK), (ESCALATED, ("severity",))),
        (old, edit(severity=Severity.GREEN), (CHANGED, ("severity",))),
        (edit(can_read=False), old, (ESCALATED, ("can_read",))),
        (old, edit(file_size=901), (CHANGED, ("file_size",))),
        # A plain log rounds sizes, and text logs drop fractions of a second.
        (
            edit(file_size=mb),
            edit(file_size=mb - 30_000, size_exact=False),
            (PERSISTED, ()),
        ),
        (
            edit(file_size=mb),
            edit(file_size=mb + 210_000, size_exact=False),
            (CHANGED, ("file_size",)),
        ),
        (old, edit(modified_date=t0.replace(microsecond=250_000)), (PERSISTED, ())),
        # JSON logs keep line breaks that text logs print as \n.
        (
            edit(match_context="a\r\nb\r\n"),
            edit(match_context="a\\nb\\n"),
            (PERSISTED, ()),
        ),
        (share(**gray), share(), (ESCALATED, ("severity", "can_read"))),
        (share(), share(**gray), (CHANGED, ("severity", "can_read"))),
        # -y logs have no share comment.
        (team, share(comment=None), (PERSISTED, ())),
        (team, share(comment="Archive"), (CHANGED, ("comment",))),
        (folder(), folder(severity=Severity.BLACK), (ESCALATED, ("severity",))),
    ]

    def compare(before, after) -> tuple:
        delta = compute_delta(results(after), base(before))
        ((fid, status),) = delta.statuses.items()
        assert delta.gone == []
        return status, delta.changes.get(fid, ())

    assert failures(cases, compare) == []
    delta = compute_delta(results(old, file(r"\\fs01\data\n")), base(old))
    assert list(delta.statuses.values()) == [PERSISTED, NEW]


def _saved(rs, path, **options):
    jsonl.export(rs, path, **options)
    return load_baseline(path)


def test_one_run_in_another_format_has_no_changes(tmp_path) -> None:
    baseline = _saved(parse(TSV), tmp_path / "base.jsonl")
    for name in ("plain_upstream.log", "json_wrapped.json"):
        delta = compute_delta(parse(CORPUS / name), baseline)
        assert set(delta.statuses.values()) == {PERSISTED}, name
        assert len(delta.statuses) == len(baseline.findings) and not delta.gone


def test_the_same_share_under_another_name_persists() -> None:
    # SYSVOL is replicated: another domain controller, the same files.
    def replica(dc: str):
        host = rf"\\{dc}.corp.local"
        return [
            file(host + r"\SYSVOL\corp.local\Policies\Groups.xml"),
            file(host + r"\NETLOGON\logon.bat"),
            share(host + r"\SYSVOL"),
        ]

    delta = compute_delta(results(*replica("DC02")), base(*replica("DC01")))
    assert list(delta.statuses.values()) == [PERSISTED] * 3 and not delta.gone

    # A DFS folder, and the same share of a run aimed at the file server.
    dfs = {"dfs_namespace": NAMESPACE, "dfs_target": SERVER}
    through = [share(NAMESPACE, **dfs), file(NAMESPACE + r"\it\x.txt", **dfs)]
    direct = [share(SERVER), file(SERVER + r"\it\x.txt")]
    for before, after in ((through, direct), (direct, through)):
        delta = compute_delta(results(*after), base(*before))
        assert set(delta.statuses.values()) == {PERSISTED} and not delta.gone
    # With both, each keeps to its own.
    delta = compute_delta(results(*through, *direct), base(*through, *direct))
    assert list(delta.statuses.values()) == [PERSISTED] * 4 and not delta.gone

    # A short host name and its FQDN cannot be told to be one: a warning.
    short, full = file(r"\\FS01\IT\a"), file(r"\\FS01.corp.local\IT\a")
    delta = compute_delta(results(full), base(short))
    assert "names host FS01, this scan FS01.corp.local" in delta.warnings[0]
    delta = compute_delta(results(file(r"\\FS02.corp.local\IT\a")), base(short))
    assert delta.warnings == []


# ---- delta: findings that are gone ---------------------------------------


def _run(*findings, source: str = "run.tsv", **fields):
    """A current result set of one run; complete unless *fields* say so."""
    info = {"source": source, "format": "tsv", "completed": True} | fields
    seen = (Source(file=source, line=1),)
    return results(
        *(dataclasses.replace(f, sources=seen) for f in findings),
        runs=[RunInfo(**info)],
    )


def _gone(current, *baseline) -> dict[str, DeltaStatus]:
    delta = compute_delta(current, base(*baseline))
    return {g.finding.path: g.status for g in delta.gone}


def test_gone_is_resolved_only_where_a_complete_run_looked() -> None:
    kept, listed = file(r"\\fs01\data\keep"), share(r"\\fs01\data")
    here, elsewhere = file(r"\\fs01\data\gone"), file(r"\\fs02\data\gone")
    old_share, old_file = share(r"\\fs01\old"), file(r"\\fs01\old\x")
    web = {"scanner": r"C\u@WEB01"}
    local = file(r"C:\Users\a\db.kdbx", **web)
    cases = [
        # what, current run, baseline finding -> its status
        ("walked share", _run(kept), here, RESOLVED),
        ("other host", _run(kept), elsewhere, UNVERIFIED),
        ("share not listed any more", _run(listed, kept), old_share, RESOLVED),
        ("file on such a share", _run(listed, kept), old_file, RESOLVED),
        # snaffler -a lists shares and walks none; its final count says so.
        ("shares only", _run(listed), here, UNVERIFIED),
        ("shares only, share", _run(listed), old_share, RESOLVED),
        ("walked, found nothing", _run(listed, tree_walks=34), here, RESOLVED),
        ("walked nothing", _run(listed, tree_walks=0), here, UNVERIFIED),
        ("killed run", _run(kept, completed=False), here, UNVERIFIED),
        ("fatal run", _run(kept, fatal=("Terminate",)), here, UNVERIFIED),
        ("local drive", _run(local), file(r"C:\web.config", **web), RESOLVED),
        ("other drive", _run(local), file(r"D:\vault.kdbx", **web), UNVERIFIED),
    ]
    out = []
    for name, current, gone, wanted in cases:
        present = [*current.files, *current.shares]
        if _gone(current, *present, gone) != {gone.path: wanted}:
            out.append(name)
    assert out == []
    (g,) = compute_delta(_run(kept), base(kept, elsewhere)).gone
    assert g.reason == r"no complete current run is known to have walked \\fs02\data"
    delta = compute_delta(_run(kept), base(kept, here, elsewhere))
    assert delta.summary() == (
        "Delta: +0 new · 0 escalated · 0 changed · 1 persisted · 1 resolved"
        " · 1 unverified"
    )


def test_several_runs_are_judged_separately() -> None:
    a, b = file(r"\\fs01\data\keep"), file(r"\\fs02\data\keep")
    gone_a, gone_b = file(r"\\fs01\data\gone"), file(r"\\fs02\data\gone")
    current = merge([_run(a, source="a.tsv"), _run(b, source="b.tsv", completed=False)])
    assert _gone(current, a, b, gone_a, gone_b) == {
        gone_a.path: RESOLVED,
        gone_b.path: UNVERIFIED,
    }
    # Two logs of one name, one incomplete: the safe answer, in any order.
    one = _run(a)
    broken = RunInfo(source="run.tsv", format="tsv", completed=False)
    for runs in ([*one.runs, broken], [broken, *one.runs]):
        delta = compute_delta(dataclasses.replace(one, runs=runs), base(a, gone_a))
        assert [g.status for g in delta.gone] == [UNVERIFIED]
        assert any("both a complete and an incomplete" in w for w in delta.warnings)


def test_an_uncertain_delta_says_so() -> None:
    kept, gone = file(r"\\fs01\data\keep"), file(r"\\fs01\data\gone")
    cases = [
        ({"completed": False}, [kept], "no end-of-run marker"),
        (
            {"completed": False, "fatal": ("Terminate was called\nstack",)},
            [kept, gone],
            "it logged [Fatal]: Terminate was called)",
        ),
        ({"completed": None}, [kept, gone], "cannot tell whether run.tsv is a"),
        ({"completed": None}, [kept], None),
        ({}, [kept, gone], None),
    ]
    for fields, before, message in cases:
        warnings = compute_delta(_run(kept, **fields), base(*before)).warnings
        assert len(warnings) == (message is not None), fields
        assert message is None or message in warnings[0]


def test_a_scoped_retest_covers_only_the_folders_it_walked() -> None:
    r"""snaffler -i \\fs01\it\scripts logs each folder it starts from."""

    def scan(name: str, roots: list[str], paths: list[str]):
        lines = [rec("Info", START)]
        lines += [rec("Info", f"Creating a TreeWalker task for {r}") for r in roots]
        lines += [rec("File", tsv_file(p)) for p in paths]
        lines.append(rec("Info", "TreeWalker Tasks Completed: 1"))
        return parse(name, data=log(*lines, "Snaffler out."))

    server = r"\\FS01.corp.local\IT"
    paths = [server + r"\Scripts\a.kdbx", server + r"\KeePass\b.kdbx"]
    paths += [r"C:\Users\a\c.kdbx", r"D:\Backups\d.kdbx"]
    current = scan("new.tsv", [server + r"\Scripts", r"C:\Users"], paths[::2])
    before = scan("old.tsv", [], paths)
    assert _gone(current, *before.files) == dict.fromkeys(paths[1::2], UNVERIFIED)


def test_gone_from_dfs_shares() -> None:
    dfs = {"dfs_namespace": NAMESPACE, "dfs_target": SERVER}
    through = file(NAMESPACE + r"\it\x.txt", **dfs)
    other = r"\\corp.local\ns\other"
    # The same share walked under its server's name; another folder is not it.
    seen = _run(share(SERVER), file(SERVER + r"\other.txt"))
    assert _gone(seen, through) == {through.path: RESOLVED}
    for mapping in (dfs, {}):
        gone = file(NAMESPACE + r"\it\x.txt", **mapping)
        elsewhere = _run(share(other), file(other + r"\x.txt"))
        assert _gone(elsewhere, gone) == {gone.path: UNVERIFIED}

    # ShareFinder stops a server's list at a DFS folder another one took.
    finance = share(r"\\FS01.corp.local\finance")
    lines = [
        rec("Info", START),
        matched(r"\\FS02.corp.local\data$"),
        will_scan(),
        rec("Share", f"Green\t{NAMESPACE}\tR"),
        rec("File", tsv_file(NAMESPACE + r"\it\x.txt")),
        rec("Share", "Green\t\\\\FS01.corp.local\\C$\tR"),
    ]
    whole = parse("run.tsv", data=log(*lines, "Snaffler out."))
    cut = parse("run.tsv", data=log(*lines, matched(), "Snaffler out."))
    assert _gone(whole, finance) == {finance.path: RESOLVED}
    assert _gone(cut, finance) == {finance.path: UNVERIFIED}


# ---- baseline files ------------------------------------------------------


def test_chained_baselines(tmp_path) -> None:
    """A host one weekly run missed is neither gone nor new the week after;
    what was resolved does not come back."""
    a, b = file(r"\\fs01\data\a"), file(r"\\fs02\data\b")
    dropped = file(r"\\fs01\data\dropped")
    week1 = _saved(results(a, b, dropped), tmp_path / "1.jsonl")
    assert list(week1.findings.values()) == [a, b, dropped] and not week1.warnings
    second = compute_delta(_run(a), week1)
    assert [(g.finding, g.status) for g in second.gone] == [
        (b, UNVERIFIED),
        (dropped, RESOLVED),
    ]
    week2 = _saved(
        _run(a), tmp_path / "2.jsonl", delta=second.statuses, gone=second.gone
    )
    third = compute_delta(_run(a, b), week2)
    assert list(third.statuses.values()) == [PERSISTED] * 2 and not third.gone


def test_a_doubtful_baseline_warns(tmp_path) -> None:
    path = tmp_path / "b.jsonl"
    filtered = _saved(results(file()), path, provenance=Provenance.now(query="sev:red"))
    assert "exported with the query 'sev:red'" in filtered.warnings[0]
    assert _saved(results(), path).warnings == [
        f"{path}: the baseline holds no findings"
    ]
    _saved(results(file()), path)
    path.write_text(path.read_text("utf-8").replace(file().finding_id, "0" * 16))
    edited = load_baseline(path)
    assert list(edited.findings) == [file().finding_id]
    assert "carry an id that does not match" in edited.warnings[0]


def test_an_unusable_baseline_is_refused(tmp_path) -> None:
    """A Snaffler log as the baseline would make every finding new."""
    header = json.dumps({"type": "meta", "schema": JSONL_SCHEMA})
    path = tmp_path / "b.jsonl"
    jsonl.export(results(file()), path)
    first, record = path.read_text("utf-8").splitlines()
    partial = json.loads(record)
    del partial["severity"]
    with pytest.raises(BaselineError, match="not a SnaffleMap JSONL file"):
        load_baseline(TSV)
    cases = [
        (record, re.escape(JSONL_SCHEMA)),
        (first + "\n" + json.dumps(partial), r"b\.jsonl:2: missing field 'severity'"),
        (header + '\n"text"', "record must be an object"),
        (
            header + '\n{"type":"gone","delta_status":"unverified"}',
            "line 2: unreadable",
        ),
        # Python refuses to read an integer this long.
        (header[:-1] + f',"n":{"1" * 5000}}}', "not a SnaffleMap JSONL file"),
    ]
    for text, message in cases:
        path.write_text(text + "\n", "utf-8")
        with pytest.raises(BaselineError, match=message):
            load_baseline(path)
    with pytest.raises(BaselineError, match="No such file"):
        load_baseline(tmp_path / "absent.jsonl")
