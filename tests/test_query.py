"""The query language, its option shorthands, sorting and suppressions."""

from __future__ import annotations

import dataclasses
from datetime import UTC, datetime, timedelta, timezone

import pytest
from helpers import (
    NAMESPACE,
    SERVER,
    WHEN,
    content_hit,
    failures,
    file,
    folder,
    name_hit,
    results,
    share,
    vectors,
)

from snafflemap.analysis.actions import ActionValues
from snafflemap.analysis.catalog import builtin_catalog
from snafflemap.analysis.enrich import enrich
from snafflemap.analysis.models import (
    Credential,
    Detector,
    DetectorHit,
    Enrichment,
    Score,
)
from snafflemap.filters import FilterChain
from snafflemap.models import Severity, Source, finding_rule
from snafflemap.query import FIELD_NAMES, QueryContext, QueryError, parse, quote
from snafflemap.sorters import SortError, apply_sort, parse_sort_keys, sort_findings
from snafflemap.suppress import (
    MatchSubject,
    Suppression,
    Suppressor,
    drop_suppressed,
)

QUERIES = vectors("query")
SORTS = vectors("sort")
SUPPRESSIONS = vectors("suppress")


# ---- shared vectors ------------------------------------------------------


def _finding(record: dict):
    common = {
        "severity": Severity.from_string(record["severity"]),
        "scanner": record["scanner"],
        "found_at": record["found"] and datetime.fromisoformat(record["found"]),
        "sources": tuple(Source(file=s, line=1) for s in record["sources"]),
        "dfs_namespace": record["dfs_namespace"],
        "dfs_target": record["dfs_target"],
    }
    if record["type"] == "share":
        return share(record["path"], comment=record["comment"], **common)
    if record["type"] == "dir":
        return folder(record["path"], **common)
    return file(
        record["path"],
        rule_name=record["rule"],
        rule_pattern=record["pattern"],
        alt_path=record["alt_path"],
        file_size=record["size"],
        modified_date=datetime.fromisoformat(record["modified"]),
        match_context=record["raw_context"],
        context=record["context"],
        **common,
    )


def _enrichment(record: dict) -> Enrichment:
    hits = tuple(
        DetectorHit(
            detector=Detector(
                id=name,
                label=name,
                category="test",
                why="test",
                action="",
                rule_names=("TestRule",),
            ),
            signal="rule",
            confidence="signal",
            weight=10,
            crackable=record["crackable"],
            usable=False,
            action="",
            action_template="",
            action_values=ActionValues(),
        )
        for name in record["detectors"]
    )
    return Enrichment(detectors=hits, score=Score(record["score"], record["tier"]))


RECORDS = QUERIES["records"]
FINDINGS = {r["id"]: _finding(r) for r in RECORDS}


def _by_finding(field: str, convert=lambda record, value: value) -> dict:
    return {
        FINDINGS[r["id"]].finding_id: convert(r, r[field])
        for r in RECORDS
        if r[field] is not None
    }


CONTEXT = QueryContext(
    enrichment=_by_finding("score", lambda record, _: _enrichment(record)),
    triage=_by_finding("triage"),
    delta=_by_finding("delta"),
)


def test_vector_records_are_what_the_models_compute() -> None:
    """The JavaScript side reads the derived fields from the records."""
    cases = [
        (
            r["id"],
            {
                "type": r["type"],
                "rule": r["rule"],
                "logical_path": r["logical_path"],
                "name": r["name"],
                "host": r["host"],
                "share": r["share"],
                "server_path": r["server_path"],
                "ext": r["ext"],
            },
        )
        for r in RECORDS
    ]

    def derived(record_id: str) -> dict:
        f = FINDINGS[record_id]
        return {
            "type": f.kind,
            "rule": finding_rule(f),
            "logical_path": f.logical_path,
            "name": f.name,
            "host": f.hostname,
            "share": f.share_name,
            "server_path": f.server_path if f.via_dfs else None,
            "ext": f.effective_extension if f.kind == "file" else None,
        }

    assert failures(cases, derived) == []


def test_query_vectors() -> None:
    def run(text: str) -> dict:
        try:
            query = parse(text)
        except QueryError as exc:
            return {"position": exc.position, "message": exc.message}
        canonical = query.to_string()
        for q in (query, parse(canonical)):
            ids = [i for i, f in FINDINGS.items() if q.matches(f, CONTEXT)]
            assert q.to_string() == canonical
        return {"expected_ids": ids, "canonical": canonical}

    out = []
    for case in QUERIES["cases"]:
        got = run(case["query"])
        wanted = {k: v for k, v in case.items() if k in (*got, "expected_ids")}
        if {k: got.get(k) for k in wanted} != wanted or case.get("error") != (
            True if "position" in got else None
        ):
            out.append((case, got))
    assert out == []
    queried = " ".join(c["query"].lower() for c in QUERIES["cases"])
    assert [n for n in FIELD_NAMES if f"{n}:" not in queried] == []


def test_sort_vectors() -> None:
    def order(ids: list[str], keys: list[str]) -> list[str]:
        found = sort_findings([FINDINGS[i] for i in ids], keys, CONTEXT.enrichment)
        names = {id(f): i for i, f in FINDINGS.items()}
        return [names[id(f)] for f in found]

    cases = [(c["ids_in"], c["keys"], c["expected_ids"]) for c in SORTS["cases"]]
    assert failures(cases, order) == []
    for case in SORTS["errors"]:
        with pytest.raises(SortError):
            parse_sort_keys(case["keys"])


def _suppression(kind: str, value: str, reason: str | None = None) -> Suppression:
    created = "2026-01-01T00:00:00.000Z"
    return Suppression(kind=kind, value=value, created_at=created, reason=reason)


def test_suppression_vectors() -> None:
    def first_match(rules: list[dict], subject: dict) -> int | None:
        made = [_suppression(r["kind"], r["value"]) for r in rules]
        found = Suppressor(made).match(
            MatchSubject(
                **subject | {"detector_ids": frozenset(subject["detector_ids"])}
            )
        )
        return None if found is None else made.index(found)

    cases = [
        (c["suppressions"], c["subject"], c["expected"]) for c in SUPPRESSIONS["cases"]
    ]
    assert failures(cases, first_match) == []

    def same(a: dict, b: dict) -> bool:
        return _suppression(**a).key == _suppression(**b).key

    pairs = [(p["a"], p["b"], p["duplicate"]) for p in SUPPRESSIONS["duplicates"]]
    assert failures(pairs, same) == []


# ---- queries -------------------------------------------------------------


def test_query_mistakes_are_explained() -> None:
    for text, *parts in (
        ("sev:red pth:x", "unknown field 'pth'", "did you mean 'path'?", "position 8"),
        ("http://example", "quote the term"),
        ("tier:urgent", "critical", "position 5"),
        ("modified:2024-01-01T12:00:00.1234", "expected a date"),
    ):
        with pytest.raises(QueryError) as info:
            parse(text)
        assert [p for p in parts if p not in str(info.value)] == [], text
    with pytest.raises(SortError) as sort_info:
        parse_sort_keys("severity,sizee")
    assert "'sizee'" in str(sort_info.value) and "modified" in str(sort_info.value)
    for spec in ("severity,,path", "", " , "):
        with pytest.raises(SortError, match="empty sort key"):
            parse_sort_keys(spec)
    with pytest.raises(SortError, match="needs enrichment"):
        sort_findings([file()], "score")


def test_fields_without_a_value() -> None:
    """Not analysed is not a score of 0; not triaged is 'new'."""
    cases = [
        ("score:>=0", False),
        ("-score:>=0", True),
        ("status:new", True),
        ("star:false", True),
        ("delta:new", False),
    ]
    assert failures(cases, lambda q: parse(q).matches(file())) == []
    # The caller loads only what a query needs.
    assert parse("kdbx sev:red").requires == frozenset()
    needs = parse("score:>5 -status:new delta:new").requires
    assert needs == {"enrichment", "triage", "delta"}


def test_a_crackable_credential_makes_a_finding_crackable() -> None:
    f = file()
    cred = Credential(type="hash", secret="x", crackable=True, extractor="t")
    found = Enrichment(credentials=(cred,), score=Score(1, "Low"))
    ctx = QueryContext(enrichment={f.finding_id: found})
    assert parse("crackable:true").matches(f, ctx)


def test_quote_makes_one_literal_value() -> None:
    cases = [
        ("plain", "plain"),
        ("two words", '"two words"'),
        ("a|b", '"a|b"'),
        ("-dash", '"-dash"'),
        (">5", '">5"'),
        ("C:\\x", '"C:\\x"'),
        ("", '""'),
    ]
    assert failures(cases, quote) == []
    with pytest.raises(ValueError, match="needs quoting"):
        quote('say "hi"')


def test_queries_find_a_dfs_finding_by_its_server_too() -> None:
    dfs = {"dfs_namespace": NAMESPACE, "dfs_target": SERVER}
    rs = results(file(NAMESPACE + r"\it\creds.txt", **dfs), share(NAMESPACE, **dfs))
    cases = [
        ("host:fs01*", 2),
        ("host:corp*", 0),
        ("share:data$", 2),
        (r"path:\\fs01*", 2),
        (r"path:\\corp.local\ns*", 2),
        ("FS01.corp", 2),
    ]
    assert failures(cases, lambda q: parse(q).filter(rs).total_findings) == []


# ---- option shorthands ---------------------------------------------------


def test_options_become_query_terms() -> None:
    chain = (
        FilterChain()
        .severity(Severity.BLACK, Severity.RED)
        .exclude_severity(Severity.GRAY)
        .min_severity(Severity.YELLOW)
        .hostname("dc01*")
        .share("SYSVOL")
        .rule("Keep*")
        .extension(".ps1", "bat")
        .keyword("Backup Pass")
        .size(min=1024, max=2048)
        .date(after="2024-01-01", before="2024-06-15")
        .term("path", "Program Files", "a|b")
    )
    assert chain.to_string() == (
        "sev:black|red -sev:gray sev:>=yellow host:dc01* share:SYSVOL "
        'rule:Keep* ext:.ps1|bat "Backup Pass" size:>=1024 size:<=2048 '
        'modified:>=2024-01-01 modified:<=2024-06-15 path:"Program Files"|"a|b"'
    )
    assert FilterChain().to_string() == ""


def test_options_select_what_they_say() -> None:
    code = "$BackupPass = 'G0ldenEr4!City'"
    script = content_hit(code, "KeepPsCredentials", "a.ps1", pattern=r"[\s]+-passw?")
    script = dataclasses.replace(
        script, modified_date=datetime(2024, 1, 1, 3, 0, 0, 1500, UTC)
    )
    vault = name_hit("KeepPassMgrsByExtension", r"\\DC01.corp.local\IT\Vault.KDBX.bak")
    admin = share(r"\\DC01.corp.local\ADMIN$", severity=Severity.BLACK)
    public = folder(r"\\APP\Data\Public", severity=Severity.GREEN)
    rs = results(script, vault, admin, public)
    names = {"s": script, "v": vault, "a": admin, "p": public}
    moment = script.modified_date
    tick = timedelta(milliseconds=1)
    plus5 = timezone(timedelta(hours=5))
    new = FilterChain
    cases = [
        (new(), "svap"),
        (new().hostname("DC01"), "va"),
        (new().hostname("dc01*"), "va"),
        (new().hostname("c01*"), ""),  # a glob is anchored
        # The operator's text: not the rule's regex, not the escaped context.
        (new().keyword("backuppass = '"), "s"),
        (new().keyword("passw?"), ""),
        (new().keyword("admin$"), "a"),
        (new().keyword("vault"), "v"),
        (new().extension(".kdbx"), "v"),  # .bak looked through, any case
        (new().extension("PS1"), "s"),
        (new().extension("s1"), ""),
        (new().size(min=1), "sv"),  # shares and folders have no size
        (new().size(min=script.file_size, max=script.file_size), "s"),
        (new().share("data"), "sp"),
        (new().severity(Severity.BLACK), "va"),
        (new().exclude_severity(Severity.GREEN), "sva"),
        (new().min_severity(Severity.RED), "sva"),
        (new().date(after=moment, before=moment), "s"),
        (new().date(after=moment + tick, before="2024-02-01"), ""),
        (new().date(before="2024-01-01"), "s"),  # that day included
        (new().date(before=datetime(2024, 1, 1, 6, tzinfo=plus5)), ""),
        (new().date(before=datetime(2024, 1, 1, 4)), "s"),  # naive is UTC
    ]

    def kept(chain: FilterChain) -> str:
        out = chain.apply(rs)
        found = (*out.files, *out.shares, *out.dirs)
        return "".join(k for k, f in names.items() if f in found)

    wrong = failures(cases, kept)
    assert [(chain.to_string(), got, wanted) for (chain,), got, wanted in wrong] == []
    assert rs.total_findings == 4
    ctx = QueryContext(delta={vault.finding_id: "new"})
    assert new().term("delta", "new").apply(rs, ctx).files == [vault]


def test_impossible_options_are_refused() -> None:
    new = FilterChain
    for make, message in (
        (lambda: new().size(min=-5), "cannot be negative"),
        (lambda: new().size(min=10, max=5), "exceeds the maximum"),
        (lambda: new().date(after="2024-06-02", before="2024-06-01"), "is empty"),
        (lambda: new().date(after="yesterday").to_query(), "expected a date"),
        (lambda: new().extension(".").to_query(), "'ext'"),
        (lambda: new().term("path"), "at least one value"),
    ):
        with pytest.raises(ValueError, match=message):
            make()


# ---- sorting -------------------------------------------------------------


def test_sorting_is_the_same_for_any_input_order() -> None:
    a = file(r"\\h\s\a", file_size=1)
    b = file(r"\\h\s\b", file_size=1, severity=Severity.BLACK)
    c = file(r"\\h\s\c", file_size=1)
    for order in ([a, b, c], [c, b, a], [b, c, a]):
        assert sort_findings(order, "size") == [b, a, c]
        assert sort_findings(order, []) == [b, a, c]
    rs = results(c, b, a, share(r"\\H\Zeta"), share(r"\\H\alpha"))
    done = apply_sort(rs, "-path")
    assert done.files == [c, b, a] == rs.files
    assert [s.name for s in done.shares] == ["Zeta", "alpha"]
    assert [s.name for s in apply_sort(rs, "path").shares] == ["alpha", "Zeta"]
    assert [s.name for s in rs.shares] == ["Zeta", "alpha"]


# ---- suppressions --------------------------------------------------------


def test_suppressions_hide_the_findings_they_match() -> None:
    config = file(r"\\h\s\a.config", rule_name="KeepConfigRegexRed")
    noise = file(r"\\h\noise\b.txt", rule_name="Other")
    vault = name_hit("KeepPassMgrsByExtension", r"\\h\s\db.kdbx")
    dfs = file(NAMESPACE + r"\x", dfs_namespace=NAMESPACE, dfs_target=SERVER)
    # Snaffler's share message names no rule; level and name give it away.
    admin = share(r"\\web01\C$", severity=Severity.BLACK)
    listed, noisy = share(r"\\web02\C$"), share(r"\\h\noise")
    rs = results(config, noise, vault, dfs, admin, listed, noisy, warnings=["w"])
    enrichment = enrich(rs, builtin_catalog(), now=WHEN)
    rules = [
        _suppression("rule", "keepconfigregexred"),
        _suppression("path", "//h/noise*"),
        _suppression("detector", "KEEPASS"),
        _suppression("path", "\\\\fs01.corp.local\\data$\\*"),
        _suppression("rule", "keepdollarshares"),
        _suppression("finding", config.finding_id),  # the first match is named
    ]
    found = Suppressor(rules).suppressed(rs, enrichment)
    assert found == {
        config.finding_id: rules[0],
        noise.finding_id: rules[1],
        noisy.finding_id: rules[1],
        vault.finding_id: rules[2],
        dfs.finding_id: rules[3],
        admin.finding_id: rules[4],
    }
    assert vault.finding_id not in Suppressor(rules).suppressed(rs)
    left = drop_suppressed(rs, found)
    assert (left.files, left.shares, left.warnings) == ([], [listed], ["w"])
    assert rs.total_findings == 7
    assert Suppressor([]).suppressed(rs) == {}
    assert _suppression("path", "*", "test share").label == "path * (test share)"
