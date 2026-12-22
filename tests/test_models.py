"""What a finding is: its host, names and identity, and how runs are merged."""

from __future__ import annotations

import dataclasses
import hashlib
import json
from datetime import UTC, datetime

import pytest
from helpers import (
    NAMESPACE,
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
    will_scan,
)

from snafflemap.input import parse
from snafflemap.merge import merge
from snafflemap.models import ResultSet, RunInfo, Severity, Source
from snafflemap.winpath import dfs_resolve

SCCM = r"\\SCCM01.corp.local\SCCMContentLib$"
BLOB = SCCM + r"\FileLib\3F2A\3F2A9C41E6"
JAN, FEB = datetime(2026, 1, 10, tzinfo=UTC), datetime(2026, 2, 10, tzinfo=UTC)


def test_host_share_and_names() -> None:
    scanner = r"CORP\svc@WEB01"
    cases = [
        (r"\\fs01\Finance\q1.xlsx", ("fs01", "Finance", "q1.xlsx", ".xlsx", ".xlsx")),
        (r"\\?\UNC\fs01\Finance\a.b", ("fs01", "Finance", "a.b", ".b", ".b")),
        ("//fs01/Finance/a.b", ("fs01", "Finance", "a.b", ".b", ".b")),
        # snaffler -i C:\: the file is on the machine that ran it.
        (r"C:\Users\bob\pw.txt", ("WEB01", "", "pw.txt", ".txt", ".txt")),
        # .NET's GetExtension of the name alone, not of the folders.
        (r"\\fs01\s\app.v2\id_rsa", ("fs01", "s", "id_rsa", "", "")),
        (r"\\fs01\s\.env", ("fs01", "s", ".env", ".env", ".env")),
        # Snaffler looks through ".bak", case-sensitively.
        (r"\\fs01\s\V.KDBX.bak", ("fs01", "s", "V.KDBX.bak", ".bak", ".kdbx")),
        (r"\\fs01\s\v.kdbx.BAK", ("fs01", "s", "v.kdbx.BAK", ".bak", ".bak")),
        (r"\\fs01\s\store.bak", ("fs01", "s", "store.bak", ".bak", ".bak")),
    ]

    def facts(path: str) -> tuple:
        f = file(path, scanner=scanner)
        return f.hostname, f.share_name, f.name, f.extension, f.effective_extension

    assert failures(cases, facts) == []

    # An SCCM blob is named after the file it stores, on the server that holds it.
    f = file(BLOB, alt_path=SCCM + r"\DataLib\PKG1\vault.kdbx")
    assert (f.name, f.extension, f.share_name) == (
        "vault.kdbx",
        ".kdbx",
        "SCCMContentLib$",
    )
    assert share(r"\\fs01\IT").name == "IT" and folder(r"\\fs01\IT\Keys").name == "Keys"


def test_invalid_findings_are_refused() -> None:
    naive = datetime(2026, 3, 24)
    for fields, message in (
        ({"modified_date": naive}, "modified_date"),
        ({"found_at": naive}, "found_at"),
        ({"dfs_namespace": r"\\FS01\IT"}, "together"),
        ({"dfs_namespace": r"\\x\y", "dfs_target": r"\\FS02\d"}, "not under DFS"),
    ):
        with pytest.raises(ValueError, match=message):
            file(**fields)
    with pytest.raises(ValueError, match="Unknown severity"):
        Severity.from_string("Purple")


def test_identity_recipe() -> None:
    """Saved triage and baselines are keyed on these ids: pin the recipe."""

    def sha(*parts: str) -> str:
        return hashlib.sha1("\0".join(parts).encode()).hexdigest()[:16]

    path = r"\\FS01.corp.local\Finance\Creds.txt"
    policy = r"\\DC01.corp.local\SYSVOL\corp.local\Policies\Groups.xml"
    local = file(r"C:\web.config", rule_name="R", scanner=r"CORP\svc@WEB01")
    assert file(path, rule_name="KeepX").finding_id == sha(
        "File/2", path.lower(), "keepx"
    )
    assert share(r"\\FS01\IT").finding_id == sha("Share/2", r"\\fs01\it")
    assert folder(r"\\FS01\IT\Keys").finding_id == sha("Dir/2", r"\\fs01\it\keys")
    assert file(policy, rule_name="R").finding_id == sha(
        "File/2", r"sysvol:corp.local\policies\groups.xml", "r"
    )
    assert local.finding_id == sha("File/2", r"local:web01|c:\web.config", "r")


def test_what_is_the_same_finding() -> None:
    base = file(r"\\fs01\Finance\Q1\creds.txt")
    rescanned = dataclasses.replace(
        base,
        severity=Severity.GRAY,
        rule_pattern="other",
        match_context="other",
        found_at=FEB,
        sources=(Source(file="run2.tsv", line=1),),
    )
    logon = r"\{}\NETLOGON\logon.bat"
    lib = SCCM + r"\DataLib\{}\vault.kdbx"
    web = r"C:\inetpub\web.config"
    same = [
        (base, rescanned),
        (base, file(r"\\FS01\FINANCE\q1\Creds.TXT", rule_name="keeppassorkeyincode")),
        (base, file("//fs01/Finance/Q1/creds.txt")),
        (base, file(r"\\?\UNC\fs01\Finance\\Q1\creds.txt")),
        # A run reports whichever domain controller's replica it reached first.
        (
            file("\\" + logon.format("DC01.corp.local")),
            file("\\" + logon.format("dc02.corp.local")),
        ),
        (
            file("\\" + logon.format("corp.local")),
            file("\\" + logon.format("DC01.corp.local")),
        ),
        (share(r"\\DC01.corp.local\SYSVOL"), share(r"\\dc02.corp.local\sysvol")),
        (share(r"\\FS01\Data"), share("\\\\fs01\\DATA\\")),
        (file(web, scanner=r"C\a@WEB01"), file(web, scanner=r"C\b@web01")),
    ]
    different = [
        (base, file(r"\\fs01\Finance\Q1\other.txt")),
        (base, file(base.file_path, rule_name="KeepNameContainsGreen")),
        (
            file("\\" + logon.format("DC01.corp.local")),
            file("\\" + logon.format("DC01.other.local")),
        ),
        (
            file("\\" + logon.format("corp.local")),
            file("\\" + logon.format("other.local")),
        ),
        # An address is not a host name with a domain after its first dot.
        (
            file("\\" + logon.format("10.0.0.5")),
            file("\\" + logon.format("11.0.0.5")),
        ),
        (
            file("\\" + logon.format("fd00--5.ipv6-literal.net")),
            file("\\" + logon.format("fd01--9.ipv6-literal.net")),
        ),
        (
            share(r"\\DC01.corp.local\CertEnroll"),
            share(r"\\DC02.corp.local\CertEnroll"),
        ),
        # Two packages storing the same bytes share one blob.
        (file(BLOB, alt_path=lib.format("A")), file(BLOB, alt_path=lib.format("B"))),
        (file(web, scanner=r"C\a@WEB01"), file(web, scanner=r"C\a@WEB02")),
        (share(r"\\fs01\IT"), folder(r"\\fs01\IT")),
    ]
    assert [(a, b) for a, b in same if a.finding_id != b.finding_id] == []
    assert [(a, b) for a, b in different if a.finding_id == b.finding_id] == []


def test_by_file_groups_the_hits_of_one_file() -> None:
    a, b = r"\\FS01\IT\a.ps1", r"\\FS01\IT\b.xml"
    hits = [file(a, rule_name="R1"), file(b), file(a.upper(), rule_name="R2")]
    groups = results(*hits).by_file()
    assert [[f.rule_name for f in g] for g in groups.values()] == [
        ["R1", "R2"],
        ["KeepPassOrKeyInCode"],
    ]


def test_merging_two_runs_keeps_the_latest_facts() -> None:
    old = file(
        severity=Severity.BLACK,
        found_at=JAN,
        match_context="old",
        sources=(Source(file="jan.tsv", line=9, scanner="jdoe"),),
    )
    new = file(
        found_at=FEB,
        match_context="new",
        file_size=488,
        can_read=False,
        sources=(Source(file="feb.tsv", line=5, scanner="svc"),),
    )
    undated = file(found_at=None, match_context="undated")
    other = file(r"\\FS01\IT\deploy.ps1", rule_name="KeepCmdCredentials")
    for order in ([old, new, undated], [undated, new, old]):
        merged = merge([results(order[0], other), results(*order[1:])])
        f, second = merged.files
        assert second == other
        assert (f.match_context, f.file_size, f.found_at) == ("new", 488, FEB)
        # The worst triage and the most access any run saw.
        assert (f.severity, f.can_read) == (Severity.BLACK, True)
        assert {s.label for s in f.sources} == {"jan.tsv:9", "feb.tsv:5"}
        assert set(f.scanners) == {"jdoe", "svc"}


def test_a_share_logged_by_a_rule_and_by_sharefinder_is_one() -> None:
    (admin,) = [s for s in merge([parse(TSV)]).shares if s.share_name == "ADMIN$"]
    assert (admin.severity, admin.can_read) == (Severity.BLACK, True)
    assert [s.line for s in admin.sources] == [54, 55]
    # A TSV log has no comment column: one from an older run survives.
    older, newer = share(comment="Team docs", found_at=JAN), share(found_at=FEB)
    assert merge([results(older), results(newer)]).shares[0].comment == "Team docs"


def test_merge_keeps_every_run_and_warning() -> None:
    runs = [RunInfo(source="a", format="tsv"), RunInfo(source="b", format="json")]
    out = merge(
        [results(runs=runs[:1], warnings=["w1"]), results(runs=runs[1:], warnings=None)]
    )
    assert (out.runs, out.warnings) == (runs, ["w1"])
    assert merge([results(), results()]).warnings is None


def scan(*lines: str) -> ResultSet:
    return parse("run.tsv", data=log(rec("Info", START), *lines, "Snaffler out."))


def test_dfs_findings_resolve_to_their_file_server() -> None:
    """Snaffler logs the mapping at debug level only."""
    hit = rec("File", tsv_file(NAMESPACE + r"\it\creds.txt", "password"))
    for tag in ("Degub", "Debug"):  # upstream's spelling, and a renamed build's
        rs = scan(matched(tag=tag), will_scan(tag=tag), hit)
        (f,) = rs.files
        assert (f.hostname, f.share_name) == ("FS01.corp.local", "data$")
        assert f.server_path == SERVER + r"\it\creds.txt"
        assert f.path == NAMESPACE + r"\it\creds.txt"
    # The id does not depend on the log level; server_id is a targeted run's.
    (plain,) = scan(hit).files
    (targeted,) = scan(
        rec("File", tsv_file(SERVER + r"\it\creds.txt", "password"))
    ).files
    assert not plain.via_dfs and plain.hostname == "corp.local"
    assert f.finding_id == plain.finding_id != targeted.finding_id
    assert f.server_id == targeted.finding_id
    assert merge([rs, scan(hit)]).files[0].dfs_target == SERVER

    lines = [matched(), will_scan(), rec("Share", f"Green\t{NAMESPACE}\tR")]
    entries = [
        json.dumps({"message": x.replace("\t", " "), "eventProperties": {}})
        for x in lines[:2]
    ]
    run = parse("run.json", data=log(*entries), format="json").runs[0]
    assert run.dfs_targets == scan(*lines).runs[0].dfs_targets == {NAMESPACE: SERVER}


def test_dfs_mappings_are_confirmed_by_will_scan() -> None:
    other = r"\\FS02.corp.local\data$"
    cases = [
        # A match ShareFinder did not follow: that server's list was cut short.
        ([matched()], ({}, (SERVER,))),
        ([matched(), will_scan(), matched(other)], ({NAMESPACE: SERVER}, (other,))),
        ([matched(), matched(other), will_scan()], ({NAMESPACE: other}, (SERVER,))),
    ]

    def mapping(lines: list[str]) -> tuple:
        run = scan(*lines).runs[0]
        return run.dfs_targets, run.dfs_skipped

    assert failures(cases, mapping) == []


def test_dfs_paths_map_by_the_longest_whole_folder() -> None:
    outer = r"\\corp.local\ns"
    paths = [
        r"\\CORP.LOCAL\NS\Data\x.txt",
        r"\\corp.local\ns\o\y.txt",
        r"\\corp.local\nsx\z",
    ]
    rs = scan(
        matched(r"\\fs09\root", outer),
        will_scan(outer),
        matched(),
        will_scan(),
        *(rec("File", tsv_file(p, "x")) for p in paths),
    )
    assert [f.server_path for f in rs.files] == [
        SERVER + r"\x.txt",
        r"\\fs09\root\o\y.txt",
        paths[2],
    ]
    cases = [
        (NAMESPACE + "\\", SERVER),
        ("//corp.local/ns/data/c", SERVER + r"\c"),
        (r"\\corp.local\ns\database\x", None),
    ]
    assert failures(cases, lambda p: dfs_resolve(p, NAMESPACE, SERVER)) == []
    # An SCCM original name is resolved along with its blob.
    names = {"alt_path": NAMESPACE + r"\DataLib\u.xml"}
    via = file(
        NAMESPACE + r"\FileLib\AB",
        dfs_namespace=NAMESPACE,
        dfs_target=SERVER,
        **names,
    )
    direct = file(SERVER + r"\FileLib\AB", alt_path=SERVER + r"\DataLib\u.xml")
    assert via.server_id == direct.finding_id
