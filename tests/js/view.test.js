// What the report shows, decided without a DOM: the model, facets, rows,
// grouping, navigation and the saved page. The page itself is
// driven by boot.js, which test_report.py runs on real reports.
const test = require("node:test");
const assert = require("node:assert");
const { load, failures, T } = require("./helpers.js");

const SMData = load("data"), SMQuery = load("query"), SMSort = load("sortgroup"), SMFacets = load("facets");
const SMRail = load("rail"), SMView = load("view"), SMDom = load("dom");

const row = (id, host, fields) => ({ id, type: "file", severity: "Red", path: `\\\\${host}\\s\\${id}.txt`, name: id + ".txt",
  host, share: "s", rule: "KeepX", ext: ".txt", score: 10, tier: "Low", group: "g" + id, ...fields });
const FINDINGS = [
  row("a", "DC01", { share: "Shared Docs", rule: "KeepPass", delta: "new", score: 40, group: "g1" }),
  row("b", "DC010", { share: "IT", severity: "Black", hits: [{ id: "keepass" }] }),
  row("c", "XDC01", { share: "ITDept", ext: ".kdbx" }),
  row("d", "dc01", { share: "Shared Docs", severity: "Green", rule: "KeepPass", score: 60, group: "g1" }),
  row("e", "FS1", { type: "share", severity: "Black", share: "IT", path: "\\\\FS1\\IT", rule: "", group: "" }),
];
const MODEL = SMData.buildModel({ findings: FINDINGS });
const ITEMS = SMQuery.buildIndex(MODEL.findings);
const ids = (query, ctx) => SMQuery.parse(query).filter(ITEMS, ctx).map((x) => x.id).join("");

test("odd embedded data renders instead of throwing", () => {
  const model = SMData.buildModel({ detectors: null, gone: "x", findings: [null, 5,
    { id: 7, type: "weird", severity: null, path: 12, score: "high", hits: [null, { id: "__proto__" }], credentials: "x", sources: "no",
      match: ["a", 2], mirror: { size: 1 }, breakdown: [1, ["r", 2]], rule_pattern: 9 }] });
  assert.deepStrictEqual([model.findings.length, model.gone], [3, []]);
  const r = model.findings[2];
  assert.deepStrictEqual([r.id, r.type, r.severity, r.path, r.score, r.match, r.mirror, r.breakdown, r.credentials, r.sources, r.detector_ids, r.pattern],
    ["7", "file", "Gray", "12", 0, null, null, [["r", 2]], [], [], ["", "__proto__"], ""]);
  assert.deepStrictEqual(SMData.buildModel(null).findings, []);
});

test("status, star and notes are searched as they are now", () => {
  const triage = { a: { status: "false-positive", starred: false, notes: [] }, b: { status: "reported", starred: true, notes: [{ text: "Cracked offline", at: T }] } };
  assert.deepStrictEqual(failures([["status:new", "cde"], ["-status:false-positive", "bcde"], ["star:true", "b"], ["note:cracked", "b"]],
    (q) => ids(q, { triage })), []);
  const query = SMQuery.parse("star:true");
  triage.a.starred = true;
  assert.deepStrictEqual(query.filter(ITEMS, { triage }).map((x) => x.id), ["a", "b"]);
  const hostile = JSON.parse('{"__proto__": {"status": "reported"}, "zzz": {"status": "reported"}}');
  assert.strictEqual(ids("status:reported", { triage: hostile }), "");
});

test("a facet click adds, extends or removes one exact term and leaves the rest as typed", () => {
  const typed = 'path:"Program Files"|*\\Users\\*   SEVERITY:Red\tkdbx';
  assert.deepStrictEqual(failures([
    [["", "host", "DC01"], "host:=DC01"], [["kdbx host:=DC01", "host", "FS1"], "kdbx host:=DC01|=FS1"],
    [["kdbx host:=DC01|=FS1", "host", "dc01"], "kdbx host:=FS1"], [["kdbx host:=FS1", "host", "FS1"], "kdbx"],
    [["", "share", "Shared Docs"], 'share:="Shared Docs"'], [['share:="Shared Docs"', "share", "Shared Docs"], ""],
    [['HOST:="DC01" sev:red', "host", "DC01"], "sev:red"], [["host:dc01", "host", "DC01"], "host:dc01 host:=DC01"],
    [[typed, "host", "DC01"], typed + " host:=DC01"], [[typed + " host:=DC01", "host", "DC01"], typed],
    [["sev:red", "sev", "black"], "sev:red|black"], [["ext:kdbx", "ext", ".kdbx"], ""],
    [['path:"abc', "host", "DC01"], 'path:"abc host:=DC01'], [["kdbx", "host", 'a "b'], "kdbx"],
  ], (args) => SMFacets.toggle(...args)), []);
  // exact: DC01 selects neither DC010 nor XDC01
  assert.strictEqual(ids("host:=DC01"), "ad");
});

test("facet counts ignore the facet's own selection and follow the others", () => {
  const counts = (query, field, triage) => SMFacets.compute(ITEMS, query ? SMQuery.parse(query) : null, { triage: triage || {} })
    .facets.find((f) => f.field === field).values.map((v) => [v.label, v.count, v.active].join(" ")).sort();
  assert.deepStrictEqual(counts("host:=DC01", "host"), ["DC01 2 true", "DC010 1 false", "FS1 1 false", "XDC01 1 false"]);
  assert.deepStrictEqual(counts("host:=DC01", "share"), ["Shared Docs 2 false"]);
  assert.deepStrictEqual(counts("host:=nosuch", "host").filter((v) => /true/.test(v)), ["nosuch 0 true"]);
  assert.deepStrictEqual(counts("", "rule"), ["KeepPass 2 false", "KeepX 2 false"]);
  assert.deepStrictEqual(counts("", "status", { a: { status: "reported" } }).map((v) => v.split(" ")[1]).sort(), ["1", "4"]);
});

test("every preset is a valid query, and appears only when it can match", () => {
  assert.deepStrictEqual(SMRail.PRESETS.filter((p) => SMQuery.tryParse(p.q).error), []);
  const names = (findings, gone) => SMRail.presets({ findings, gone }).map((p) => p.name).filter((n) => /baseline/.test(n));
  assert.deepStrictEqual([names([{ delta_status: null }], []), names([{ delta_status: "new" }], []).includes("New since baseline"),
    names([], [{}]).includes("Gone since baseline")], [[], true, true]);
  // a saved query the grammar no longer accepts is flagged, not applied
  const saved = SMRail.viewList({ findings: [], gone: [] }, [{ name: "old", q: "bogus:true" }, { name: "ok", q: "sev:red" }]).filter((v) => !v.preset);
  assert.deepStrictEqual(saved.map((v) => [v.name, v.error === null]), [["old", false], ["ok", true]]);
});

test("the list starts in the CLI's order and a column click re-sorts it; Shift adds, flips and removes", () => {
  const start = (sort) => SMSort.formatKeys(SMSort.initialKeys({ sort }));
  assert.deepStrictEqual([start(["-score", "path"]), start(undefined), start(["bogus"])], ["-score,path", "severity,-score", "severity,-score"]);
  let keys = SMSort.initialKeys({});
  const click = (name, add) => SMSort.formatKeys((keys = SMSort.toggleColumn(keys, name, add)));
  assert.deepStrictEqual(["score", "score", "name"].map((name) => click(name)), ["-score", "score", "name"]);
  click("score");
  assert.deepStrictEqual(["modified", "path", "modified", "modified", "path", "path", "score", "score"].map((name) => click(name, true)),
    ["-score,-modified", "-score,-modified,path", "-score,modified,path", "-score,path", "-score,-path", "-score", "score", "-score"]);
});

test("one row per file holds all its hits, at its worst hit's place", () => {
  const rowsBy = (opts) => SMView.toRows(MODEL.findings, { byGroup: MODEL.byGroup, keys: ["-score"], ...opts });
  const rows = rowsBy({ byFile: true }), first = rows[0];
  assert.deepStrictEqual(rows.map((r) => r.ids.join("")), ["ad", "b", "e", "c"]);
  assert.deepStrictEqual([first.rec.id, first.rec.severity, SMView.rowRules(first)], ["a", "Red", ["KeepPass"]]);
  const status = (a, d) => SMView.rowStatus(first, (id) => ({ status: { a, d }[id] }));
  assert.deepStrictEqual([status("triaged", "triaged"), status("triaged", "new")], ["triaged", "mixed"]);
  // grouped: a header before each group, the order kept inside it
  const lines = SMView.displayLines(rowsBy({}), "host");
  assert.deepStrictEqual(lines.map((l) => (l.head ? `#${l.label.toLowerCase()} ${l.count}` : l.key)).slice(0, 3), ["#dc01 2", "d", "a"]);
  assert.strictEqual(lines.length, 5 + 4);
  // a suppressed hit counts for nothing, unless it is all there is or is asked for
  const without = (ids, showSuppressed) => rowsBy({ byFile: true, showSuppressed, isSuppressed: (r) => ids.includes(r.id) }).find((r) => r.key === "file:g1");
  const seen = (r) => [r.rec.id, r.ids.join(""), r.shown.length];
  assert.deepStrictEqual([without("d"), without("d", true), without("ad")].map(seen), [["a", "a", 1], ["a", "a", 2], ["a", "ad", 2]]);
});

test("a bulk action touches only selected findings that are shown and not suppressed", () => {
  const all = SMView.toRows(MODEL.findings, { keys: ["name"] }), shown = all.filter((r) => r.key !== "c");
  const selection = { a: true, b: true, c: true };
  assert.deepStrictEqual(SMView.pruneSelection(selection, shown), { a: true, b: true });
  assert.deepStrictEqual(SMView.bulkIds(selection, shown, (rec) => rec.id === "b"), ["a"]);
  assert.deepStrictEqual(SMView.bulkIds({ "file:g1": true }, SMView.toRows(MODEL.findings, { byFile: true, byGroup: MODEL.byGroup }), null), ["a", "d"]);
  assert.deepStrictEqual([SMView.rangeKeys(all, "d", "b"), SMView.rangeKeys(all, "gone", "b")], [["b", "c", "d"], ["b"]]);
});

test("j and k keep their place when the selected row leaves the list", () => {
  const lines = [{ key: "a" }, { head: true, key: "g" }, { key: "b" }, { key: "c" }];
  assert.deepStrictEqual(failures([
    [["a", 0, 1], 2], [["c", 3, 1], -1], [["gone", 2, 1], 2], [["gone", 2, -1], 0], [["gone", 9, 1], 3], [["gone", null, 1], 0], [["gone", null, -1], 3],
  ], (args) => SMView.moveIndex(lines, ...args)), []);
  assert.strictEqual(SMView.moveIndex([], "a", 0, 1), -1);
});

test("the list draws the rows in view and scrolls no further than needed", () => {
  const range = (top, height, count) => Object.values(SMView.windowRange(top, height, 30, count, 8));
  assert.deepStrictEqual([range(0, 300, 1000), range(3000, 300, 1000), range(29990, 300, 1000), range(0, 300, 0)],
    [[0, 18], [92, 118], [991, 1000], [0, 0]]);
  assert.deepStrictEqual([SMView.scrollFor(5, 0, 300, 30), SMView.scrollFor(20, 0, 300, 30), SMView.scrollFor(2, 300, 300, 30)], [null, 330, 60]);
});

test("shortcuts leave the browser's own keys and typing alone", () => {
  const press = ([key, target = { tagName: "DIV" }, mods]) => SMView.shortcut({ key, target, ...mods });
  const text = { tagName: "INPUT", type: "search" }, box = { tagName: "INPUT", type: "checkbox" }, button = { tagName: "BUTTON" };
  assert.deepStrictEqual(failures([
    [["/"], "focus-query"], [["j"], "next"], [["ArrowUp"], "prev"], [["5"], "status:5"], [["6"], null], [["q"], null], [["Enter"], "open"],
    [["f", undefined, { metaKey: true }], null], [["1", undefined, { ctrlKey: true }], null], [["s", undefined, { altKey: true }], null],
    [["j", text], null], [["Escape", text], "blur"], [["j", { tagName: "TEXTAREA" }], null], [["j", box], "next"], [["j", button], "next"], [["Enter", button], null],
  ], press), []);
});

test("the match highlight is a span of UTF-16 units", () => {
  const parts = ([text, span]) => SMDom.spanParts(text, span).map((p) => p.t + (p.hit ? "^" : "")).join("|");
  assert.deepStrictEqual(failures([[["pw=x; PW=pw", [6, 8]], "pw=x; |PW^|=pw"], [["\u{1F600} pw", [3, 5]], "\u{1F600} |pw^"],
    [["abc", null], "abc"], [["abc", [2, 2]], "abc"], [["abc", [0, 9]], "abc"], [["abc", [-1, 1]], "abc"]], parts), []);
});

test("a saved page keeps everything but its data, which cannot close its element", () => {
  const page = (data) => `<html><script id="sm-data" type="application/json">${data}</script><script>app "</scr" + "ipt>"</script></html>`;
  const state = { triage: { a: { notes: [{ text: "</script><b>\u2028" }] } }, suppressions: [{ kind: "rule", value: "R" }], views: [{ name: "v", q: "x" }] };
  const saved = SMView.withData(page('{"report_id":"r"}'), SMView.savedData({ report_id: "r", triage: {}, suppressions: [] }, state, T));
  const data = /json">(.*?)<\/script>/s.exec(saved)[1];
  assert.doesNotMatch(data, /[<>&\u2028]/);
  assert.deepStrictEqual(JSON.parse(data), { report_id: "r", ...state, saved_at: T });
  assert.strictEqual(saved, page(data));
  assert.strictEqual(SMView.saveFileName("acme corp/../x", new Date(T)), "snafflemap-acme_corp_.._x-20260102-0304.html");
});

test("the printable report leaves out suppressed findings and false positives", () => {
  const opts = { filtered: MODEL.findings.slice(0, 2), all: MODEL.findings, scope: "all", entryOf: (id) => ({ status: id === "a" ? "false-positive" : "new" }),
    isSuppressed: (r) => r.id === "b" };
  const shown = (o) => SMView.reportSections({ ...opts, ...o }).sections.map((s) => s.severity + " " + s.items.map((r) => r.id).join("")).join(", ");
  assert.deepStrictEqual(failures([[{}, "Black e, Red c, Green d"], [{ includeFP: true }, "Black e, Red ac, Green d"], [{ scope: "filtered", includeFP: true }, "Red a"]], shown), []);
  const gone = (o) => SMView.reportGone(MODEL.findings, { ...opts, ...o }).map((r) => r.id).join("");
  assert.deepStrictEqual([gone({}), gone({ includeFP: true })], ["cde", "acde"]);
});

test("gone findings are listed when a delta: term asks for them", () => {
  const wanted = ([bar, cli]) => SMView.goneWanted(SMQuery.parse(bar), cli === undefined ? null : SMQuery.parse(cli));
  assert.deepStrictEqual(failures([[[""], false], [["delta:resolved"], true], [["delta:=unverified|new"], true], [["delta:new"], false],
    [["-delta:new"], true], [["-delta:resolved|unverified"], false], [["delta:new -delta:resolved"], false],
    [["", "delta:resolved"], true], [["delta:new", "delta:resolved"], false]], wanted), []);
});

test("the map groups by file server and its filters are exact", () => {
  const model = SMData.buildModel({ findings: [
    row("1", "FS02", { share: "IT$", path: "\\\\corp\\dfs\\IT\\a", dfs_namespace: "\\\\corp\\dfs\\IT" }),
    row("2", "FS02", { share: "IT$", severity: "Gray" }), row("3", "", { share: "", path: "C:\\a", severity: "Green" })] });
  assert.deepStrictEqual(SMView.mapTree(model.findings).map((h) => [h.label, h.count, h.worst, Object.values(h.sev).reduce((a, b) => a + b), h.shares[0].label, h.shares[0].dfs]),
    [["FS02", 2, "Red", 2, "IT$", ["\\\\corp\\dfs\\IT"]], ["(no host: local paths)", 1, "Green", 1, "(host-level)", []]]);
  assert.deepStrictEqual(failures([[["sev:red host:=OLD", "DC01"], "sev:red host:=DC01"], [["", "FS01", "Shared Docs"], 'host:=FS01 share:="Shared Docs"'],
    [["", ""], "-host:*"], [["", "FS01", ""], "host:=FS01 -share:*"]], (args) => SMView.mapFilter(...args)), []);
});

test("the list says where a file lives, without a domain all hosts share", () => {
  const recs = (...hosts) => hosts.map((host) => ({ host }));
  assert.deepStrictEqual([recs("a.corp.local", "B.CORP.local", ""), recs("a.x.y", "a.z.y"), recs("a.x", "b"), recs("10.0.0.5", "10.0.0.6"), []].map(SMView.commonDomain),
    [".corp.local", "", "", "", ""]);
  const at = (path, domain = ".x.y") => Object.values(SMView.location({ path }, domain));
  assert.deepStrictEqual(failures([[["\\\\FS01.X.y\\IT\\a b\\k.kdbx"], ["FS01\\IT", "\\a b"]], [["\\\\FS01.x.y\\IT\\k.kdbx"], ["FS01", "\\IT"]],
    [["\\\\FS01.x.y\\IT"], ["FS01", ""]], [["\\\\FS01.other\\IT\\k"], ["FS01.other", "\\IT"]], [["C:\\x\\k"], ["C:", "\\x"]], [["k"], ["", ""]], [["/a/b/k"], ["/a", "/b"]]],
  (args) => at(...args)), []);
});

test("progress counts a file once, and as reviewed when none of its hits is new", () => {
  const recs = [["a", "g"], ["b", "g"], ["c", "h"], ["d", null]].map(([id, group]) => ({ id, group, type: group ? "file" : "share" }));
  const entryOf = (id) => ({ status: { b: "new", d: "new" }[id] || "triaged" });
  assert.deepStrictEqual([true, false].map((byFile) => SMView.progress(recs, byFile, entryOf)), [{ done: 1, total: 3 }, { done: 2, total: 4 }]);
});

test("notices say what was loaded and which runs are incomplete", () => {
  assert.strictEqual(SMView.loadedNotice({ any: false }), null);
  assert.strictEqual(SMView.loadedNotice({ any: true, triage: 2, suppressions: 1 }), "Loaded from this browser for this report: 2 triage entries, 1 suppression.");
  const run = (source, completed, ...fatal) => ({ source, completed, fatal });
  assert.deepStrictEqual(SMView.runProblems({ runs: [run("a", true), run("b", false, "Terminate was called\nat X"), run("c", false), run("d", null)] }),
    ["b: Snaffler aborted: Terminate was called", "c: the Snaffler run did not finish"]);
  assert.deepStrictEqual(["\\\\FS01\\*", "\\\\FS01\\IT\\*", "\\\\FS01\\IT\\a"].map((value) => SMView.suppressionLabel({ kind: "path", value })),
    ["host FS01", "share \\\\FS01\\IT", "path \\\\FS01\\IT\\a"]);
});

test("hostile names do not slow down queries or suppressions", () => {
  // Attackers name the files. A backtracking wildcard takes minutes on these;
  // a linear one a few milliseconds. CPU time, so a busy machine is no failure.
  const SMStore = load("store"), long = "a_".repeat(20000);
  const items = SMQuery.buildIndex(SMData.buildModel({ findings: [row("h", "h", { name: long, context: long })] }).findings);
  const start = process.cpuUsage();
  for (const q of ["name:*_*_*_*_*_*.zip", "ctx:*a*a*a*a*a*b", "ctx:*a?a*a?a*a?a*b"]) assert.deepStrictEqual(SMQuery.parse(q).filter(items), []);
  assert.strictEqual(SMStore.globMatch("*a*a*a*a*a*a*a*b", long), false);
  assert.ok(process.cpuUsage(start).user < 1e6);
});
