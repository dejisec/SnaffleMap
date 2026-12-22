// Boots real reports in fakedom.js and uses them as an operator would. Run by
// test_report.py, which renders the pages into SM_PAGES:
//   plain     a scan                     fatal   a scan Snaffler aborted
//   delta     compared with a baseline   merged  two accounts' logs of one scan
//   redacted  --redact full --query 'ctx:*pass*'
"use strict";
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const { makeWindow, memoryStorage } = require("./fakedom.js");

const APP_SCRIPT = /<script>([\s\S]*?)<\/script>/;

/* A booted page, with short ways to look at it and to use it. */
function boot(page, opts = {}) {
  const html = opts.html || fs.readFileSync(path.join(process.env.SM_PAGES, page + ".html"), "utf8");
  const win = makeWindow(html, opts), { document } = win;
  win.run(APP_SCRIPT.exec(html)[1]);
  const { APP } = win, $ = (id) => document.getElementById(id);
  const lines = () => Array.from(APP.lines).filter((l) => !l.head);
  const row = (key) => document.querySelectorAll("#sm-list .sm-vp-pool .sm-row").find((r) => r.getAttribute("data-key") === key);
  const type = (text, event = "input") => { $("sm-query").value = text; $("sm-query").dispatchEvent(new win.Event(event)); };
  const status = (ids) => [...new Set(ids.map((id) => APP.store.entry(id).status))].join();
  return { html, win, document, APP, $, lines, row, type, status, key: (k) => win.key(k), open: (id) => $(id).getAttribute("data-open") === "true",
    count: () => $("sm-count").textContent, total: APP.model.findings.length, downloaded: (type) => win.downloads.find((d) => type.test(d.type)) };
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test("the report opens with every finding listed, and every view draws", () => {
  const p = boot("plain");
  assert.ok(p.total > 20 && p.document.querySelectorAll("#sm-list .sm-row").length > 0);
  const files = new Set(p.APP.model.findings.map((r) => (r.type === "file" ? r.group : r.id))).size;
  assert.ok(files < p.total, "some file is hit by several rules");
  assert.deepStrictEqual([p.APP.rows.length, p.count()], [files, `${p.total} of ${p.total} findings in ${files} rows`]);
  for (const view of ["map", "report", "workbench"]) {
    p.document.querySelector(`#sm-view-switch button[data-view="${view}"]`).click();
    if (view !== "workbench") assert.ok(p.$("sm-" + view).textContent.includes(p.APP.model.findings[0].host), view);
  }
  p.$("smActTheme").click();
  assert.strictEqual(p.$("sm-n-runs"), null, "a finished run raises no notice");
});

test("typing filters after a pause; Escape never leaves the bar and the list apart", async () => {
  const p = boot("plain"), every = p.APP.rows.length;
  p.$("sm-query").focus();
  p.type("kdbx");
  await sleep(250);
  const shown = p.APP.rows.length;
  assert.ok(p.APP.query === "kdbx" && shown > 0 && shown < every);
  p.key("Escape");
  assert.deepStrictEqual([p.$("sm-query").value, p.APP.rows.length], ["kdbx", shown]);
  assert.notStrictEqual(p.document.activeElement, p.$("sm-query"));
  p.$("sm-query").focus();
  p.type("kdbx -x");
  p.key("Escape");
  assert.strictEqual(p.APP.query, "kdbx -x", "typed but not applied yet");
  p.type("", "search");                            // the field's clear button
  assert.strictEqual(p.APP.rows.length, every);
  p.type("bogus:x");
  await sleep(250);
  assert.match(p.$("sm-query-error").textContent, /unknown field 'bogus'/);
});

test("triage by keyboard: open, set a status, star, and go on from the same place", () => {
  const p = boot("plain");
  p.APP.setQuery("status:new");
  const keys = p.lines().map((l) => l.key);
  p.row(keys[2]).click();
  assert.ok(p.open("sm-detail"));
  p.key("2");                                      // triaged: no longer status:new
  assert.ok(!p.lines().some((l) => l.key === keys[2]));
  assert.strictEqual(p.APP.selectedKey, keys[3], "the row that followed");
  p.key("2");
  p.key("k");
  assert.strictEqual(p.APP.selectedKey, keys[1], "the row before");
  p.key("Escape");
  assert.ok(!p.open("sm-detail"));
  p.key("s");
  assert.ok(p.APP.rowByKey[keys[1]].ids.every((id) => p.APP.store.entry(id).starred));
  p.key("j");
  assert.strictEqual(p.APP.selectedKey, keys[4], "not back to the first row");
  p.key("u");                                      // the star
  assert.ok(!p.APP.rowByKey[keys[1]].ids.some((id) => p.APP.store.entry(id).starred));
  p.key("u");                                      // the second status
  assert.deepStrictEqual([p.APP.selectedKey, p.status(p.APP.rowByKey[keys[3]].ids)], [keys[3], "new"], "undone, listed again and selected");
  p.key("j");
  p.APP.setQuery("");
  p.key("5");
  const badge = p.row(keys[4]).querySelector(".sm-col-status .sm-badge");
  assert.deepStrictEqual([badge.textContent, badge.getAttribute("title")], ["Reported", "triage: reported"]);
});

test("status keys stay on the finding when told to, and the header counts what is reviewed", () => {
  const storage = memoryStorage(), p = boot("plain", { storage }), rows = p.APP.rows.length;
  p.key("j");
  const first = p.APP.selectedKey;
  assert.strictEqual(p.$("sm-progress").textContent, `0 of ${rows} reviewed`);
  p.APP.store.setPref("advance", false);
  p.key("3");
  assert.deepStrictEqual([p.APP.selectedKey, p.$("sm-progress").textContent], [first, `1 of ${rows} reviewed`]);
  p.key("u");
  p.key("u");
  assert.deepStrictEqual([p.$("sm-progress").textContent, p.$("sm-toast").textContent], [`0 of ${rows} reviewed`, "Nothing to undo"]);
});

test("a held key moves but never triages, and nothing is triaged behind the filters or a menu", () => {
  const p = boot("plain"), reviewed = () => p.$("sm-progress").textContent.split(" ")[0];
  p.key("j");
  p.key("4");
  const at = p.APP.selectedKey;
  ["4", "u", "s", "x"].forEach((k) => p.win.key(k, { repeat: true }));
  assert.deepStrictEqual([reviewed(), p.APP.selectedKey, p.$("sm-bulk").hidden], ["1", at, true]);
  p.win.key("j", { repeat: true });
  assert.notStrictEqual(p.APP.selectedKey, at);
  p.key("f");
  p.key("4");
  p.key("Escape");
  assert.deepStrictEqual([reviewed(), p.open("sm-rail"), p.open("sm-detail")], ["1", false, true]);
  p.$("sm-file-menu").matches = () => true;        // open
  p.key("4");
  assert.ok(!p.key("Escape").defaultPrevented && p.open("sm-detail"), "Escape is the menu's");
  assert.strictEqual(reviewed(), "1");
});

/* A file with several rule hits, as its row. */
const several = (p) => p.lines().find((l) => l.hits.length > 1 && l.hits.some((h) => h.rule !== l.rec.rule));

test("triaging a file leaves its suppressed hits alone, and says which status it replaced", () => {
  const p = boot("plain"), { key, rec } = several(p);
  p.APP.store.addSuppression("rule", rec.rule);
  p.APP.suppressionsChanged();
  const row = p.APP.rowByKey[key], cell = (c) => p.row(key).querySelector(".sm-col-" + c).textContent;
  assert.ok(row.rec.rule !== rec.rule && !row.ids.includes(rec.id));
  assert.deepStrictEqual([cell("severity"), cell("score")], [row.rec.severity, String(row.rec.score)]);
  p.row(key).click();
  p.key("4");
  assert.deepStrictEqual([p.status(Array.from(row.ids)), p.status([rec.id])], ["false-positive", "new"]);

  const q = boot("plain"), file = several(q);
  q.APP.store.setStatus([file.rec.id], "confirmed-loot");
  q.APP.setQuery("status:new");
  q.row(key).click();
  q.key("4");
  assert.match(q.$("sm-toast").textContent, /1 rule hit was Loot, now False positive/);
  q.$("sm-toast").querySelector(".sm-toast-act").click();
  assert.strictEqual(q.status([file.rec.id]), "confirmed-loot");
});

test("a filter or a view says how many rows it shows", () => {
  for (const [page, byFile] of [["plain", true], ["plain", false], ["delta", true]]) {
    const p = boot(page, { wide: true });
    p.APP.byFile = byFile;
    p.APP.applyQuery();
    const promised = (el, n) => { el.click(); assert.strictEqual(p.APP.rows.length, n, `${page} ${byFile} ${p.APP.query}`); p.APP.setQuery(""); };
    const count = (el) => Number(el.querySelector(".sm-facet-count").textContent);
    const views = p.document.querySelectorAll("#sm-rail .sm-item[data-q]"), facets = p.document.querySelectorAll("#sm-facets .sm-facet-item").length;
    assert.ok(views.length >= 6 && facets > 10);
    views.forEach((v) => promised(v, count(v)));
    for (let i = 0; i < facets; i++) { const f = p.document.querySelectorAll("#sm-facets .sm-facet-item")[i]; promised(f, count(f)); }
  }
});

test("the pane keeps showing a file that left the query, with the focus and a half-typed note", () => {
  const p = boot("plain"), { key, ids } = several(p), pane = p.$("sm-detail");
  p.APP.setQuery("status:new");
  p.row(key).click();
  pane.querySelector(".sm-note-in").value = "ask the ow";
  const button = pane.querySelector('[data-status="triaged"]');
  button.focus();
  button.click();
  assert.ok(!p.APP.rowByKey[key] && pane.querySelector(".sm-d-title"));
  assert.strictEqual(p.document.activeElement.getAttribute("data-status"), "triaged");
  assert.strictEqual(pane.querySelector(".sm-note-in").value, "ask the ow");
  p.key("5");
  assert.strictEqual(p.status(Array.from(ids)), "reported");
  // a control that is redrawn keeps the focus; closing the pane gives it to the row
  p.APP.setQuery("");
  p.row(key).click();
  for (const [box, control] of [[pane, ".sm-star"], [p.$("sm-list"), ".sm-star"], [p.$("sm-list"), ".sm-vp-pool .sm-rowsel"], [p.$("sm-list"), ".sm-sort"]]) {
    const el = box.querySelector(control);
    el.focus();
    el.click();
    assert.ok(p.document.activeElement !== el && p.document.activeElement.matches(control.split(" ").pop()), control);
  }
  pane.querySelector(".sm-d-close").focus();
  pane.querySelector(".sm-d-close").click();
  assert.strictEqual(p.document.activeElement.getAttribute("data-key"), key);
});

test("Shift-click on a header sorts by it next, and the headers say so", () => {
  const p = boot("plain"), header = (key) => p.$("sm-list").querySelector(`.sm-sort[data-focus="${key}"]`);
  const orders = () => p.lines().map((l) => l.key).join();
  header("score").click();
  const byScore = orders(), next = header("modified");
  next.focus();
  next._shift = true;
  next.click();
  assert.strictEqual(p.document.activeElement, header("modified"));
  assert.deepStrictEqual(["score", "modified", "severity"].map((k) => header(k).textContent), ["Score1", "Modified2, sort key 2, descending", "Severity"]);
  const recs = p.APP.rows.map((r) => r.rec), time = (r) => (r.type === "file" && r.modified ? Date.parse(r.modified) : -Infinity);
  assert.ok(recs.every((r, i) => !i || recs[i - 1].score > r.score || (recs[i - 1].score === r.score && time(recs[i - 1]) >= time(r))));
  assert.notStrictEqual(orders(), byScore, "the fixture has equal scores with different dates");
});

test("grouped by host, triage finishes one host before the next", () => {
  const p = boot("plain");
  p.APP.groupBy = "host";
  p.APP.setQuery("status:new");
  const order = p.lines().map((l) => l.key), seen = [];
  p.key("j");
  while (p.lines().length) { seen.push(p.APP.selectedKey); p.key("2"); }
  assert.deepStrictEqual(seen, order);
});

test("the help dialog and the rail keep the focus, and Escape closes the top one first", () => {
  const p = boot("plain");
  const reachable = () => { p.$("smActSave").focus(); return p.document.activeElement === p.$("smActSave"); };
  p.lines().slice(0, 1).forEach((l) => p.row(l.key).click());
  p.key("?");
  assert.match(p.$("sm-help").textContent, /Snaffler's levels/);
  assert.deepStrictEqual([p.$("sm-help").hidden, reachable()], [false, false]);
  p.key("Escape");
  assert.deepStrictEqual([p.$("sm-help").hidden, reachable()], [true, true]);
  p.$("smRailToggle").click();
  assert.deepStrictEqual([p.open("sm-rail"), reachable()], [true, false]);
  p.key("Escape");
  assert.deepStrictEqual([p.open("sm-rail"), p.open("sm-detail"), reachable()], [false, true, true]);
  p.key("Escape");
  assert.ok(!p.open("sm-detail"));
});

test("on a wide screen the filters are docked: nothing is blocked, and closing them is remembered", () => {
  const storage = memoryStorage(), p = boot("plain", { storage, wide: true });
  assert.ok(p.open("sm-rail") && !p.$("sm-header").inert && !p.$("sm-main").inert);
  p.key("j");
  p.key("Escape");
  assert.deepStrictEqual([p.open("sm-rail"), p.open("sm-detail")], [true, false], "Escape is for the detail pane");
  p.key("f");
  assert.ok(!p.open("sm-rail"));
  assert.ok(!boot("plain", { storage, wide: true }).open("sm-rail"));
});

test("ticked rows, a shift-click range included, change together and are saved", () => {
  const storage = memoryStorage(), p = boot("plain", { storage });
  p.APP.groupBy = "host";
  p.APP.applyQuery();
  const lines = p.lines(), place = (l) => p.APP.rows.findIndex((r) => r.key === l.key);
  // a range that differs on screen, where rows are grouped, from the sort order
  const end = lines.findIndex((l, i) => i > 1 && Math.abs(place(l) - place(lines[0])) !== i);
  assert.ok(end > 0 && end < 12, "grouping reorders the fixture's rows");
  assert.ok(p.$("sm-bulk").hidden);
  p.row(lines[0].key).querySelector(".sm-rowsel").click();
  const last = p.row(lines[end].key).querySelector(".sm-rowsel");
  last._shift = true;
  last.click();
  const ids = lines.slice(0, end + 1).flatMap((l) => Array.from(l.ids));
  assert.match(p.$("sm-bulk").textContent, new RegExp(`${end + 1} selected`));
  const select = p.$("sm-bulk").querySelector("select");
  select.value = "confirmed-loot";
  select.dispatchEvent(new p.win.Event("change"));
  const rest = p.APP.model.findings.map((r) => r.id).filter((id) => !ids.includes(id));
  assert.deepStrictEqual([p.status(ids), p.status(rest)], ["confirmed-loot", "new"]);
  assert.deepStrictEqual([boot("plain", { storage }).status(ids), boot("plain").status(ids)], ["confirmed-loot", "new"]);
  // the message's Undo is for this change, not for a later one
  const other = p.APP.rows.find((r) => !r.ids.some((id) => ids.includes(id))), undo = p.$("sm-toast").querySelector(".sm-toast-act");
  p.APP.setStatus(other.ids, "reported");
  undo.click();
  assert.deepStrictEqual([p.status(ids), p.status(Array.from(other.ids))], ["new", "reported"]);
});

test("the detail pane prints secrets in clear text", () => {
  const p = boot("plain"), pane = p.$("sm-detail"), secret = "W3b$vc!2024";
  const open = (credential) => { const r = p.APP.model.findings.find((f) => f.credentials.some(credential)); p.APP.selectFinding(r.id); return r; };
  const holds = (selector, text) => pane.querySelectorAll(selector).some((n) => n.textContent.includes(text));
  open((c) => c.secret === secret);
  for (const [selector, text] of [[".sm-d-cred code", secret], [".sm-d-snippet", secret], [".sm-d-action code", `-p='${secret}'`]])
    assert.ok(holds(selector, text), selector);
  assert.ok(!pane.querySelectorAll("button").some((b) => b.textContent === "Show"));
  // decoded beside the base64 the file holds
  const rec = open((c) => /base64/.test(c.note || ""));
  assert.ok(holds(".sm-d-cred code", rec.credentials.find((c) => /base64/.test(c.note || "")).secret));
  assert.ok(holds(".sm-d-snippet", /[A-Za-z0-9+/]{40,}=*/.exec(rec.context)[0]));
});

test("facets and the map narrow the query to one exact host", () => {
  const p = boot("plain");
  p.APP.setQuery("-sev:gray");
  p.$("smRailToggle").click();
  const all = p.APP.rows.length, number = (el) => Number(el.textContent);
  const onlyHost = (name, n) => {
    assert.match(p.APP.query, /^-sev:gray host:=/);
    assert.deepStrictEqual([p.$("sm-query").value, p.APP.rows.length], [p.APP.query, n]);
    assert.ok(p.APP.filtered.every((r) => r.host === name));
  };
  const chips = () => p.document.querySelectorAll('#sm-facets [aria-label="Host"] .sm-facet-item');
  const chip = chips().find((c) => number(c.querySelector(".sm-facet-count")) < all), name = chip.querySelector(".sm-facet-name").textContent;
  chip.click();
  onlyHost(name, number(chip.querySelector(".sm-facet-count")));
  chips().find((c) => c.getAttribute("aria-pressed") === "true").click();
  assert.strictEqual(p.APP.query, "-sev:gray");
  p.key("Escape");                                 // the open rail covers the page
  p.document.querySelector('#sm-view-switch button[data-view="map"]').click();
  const host = p.document.querySelectorAll("#sm-map details.sm-map-host").find((h) => number(h.querySelector(".sm-map-count")) < all);
  host.querySelector("summary .sm-map-jump").click();
  onlyHost(host.querySelector(".sm-map-name").textContent, number(host.querySelector(".sm-map-count")));
});

test("a saved page reopens with its triage; its script is unchanged, so it still may run", () => {
  const p = boot("plain");
  p.key("j");
  const { ids } = p.APP.rowByKey[p.APP.selectedKey];
  p.key("3");
  p.$("smActSave").click();
  const saved = p.downloaded(/text\/html/).text;
  const script = (html) => APP_SCRIPT.exec(html)[1];
  assert.strictEqual(script(saved), script(p.html));
  const again = boot(null, { html: saved });
  assert.deepStrictEqual([again.status(Array.from(ids)), again.count()], ["confirmed-loot", p.count()]);
  p.$("smActLoot").click();
  assert.match(p.downloaded(/shellscript/).text, /^#!\/usr\/bin\/env bash\n[\s\S]*\nget "/);
});

test("exported triage is imported in another browser; a broken file changes nothing", async () => {
  const a = boot("plain"), [one, two] = a.APP.model.findings.filter((r) => r.rule);
  a.APP.store.setStatus([one.id], "reported");
  a.APP.store.addSuppression("rule", two.rule);
  a.APP.triageChanged();
  a.$("smActExport").click();
  const { text } = a.downloaded(/json/);
  const load = async (content) => {
    const b = boot("plain");
    b.win.pickFile = () => ({ name: "triage.json", text: content });
    b.$("smActImport").click();
    await sleep(20);
    return b;
  };
  const good = await load(text);
  assert.deepStrictEqual([good.status([one.id]), good.APP.store.isSuppressed(two), good.win.dialogs.length], ["reported", true, 0]);
  assert.match(good.$("sm-toast").textContent, /^Imported 1 triage entries/);
  const bad = await load(text.replace('"reported"', '"pwned"'));
  assert.deepStrictEqual([bad.status([one.id]), bad.APP.store.isSuppressed(two)], ["new", false]);
  assert.match(bad.win.dialogs[0], /^Triage file rejected/);
});

test("gone findings are counted apart, and listed when a query asks for them", () => {
  const p = boot("delta"), gone = p.APP.model.gone.length;
  const rows = p.APP.rows.length;
  assert.ok(p.total > 0 && gone > 0);
  const count = (q) => { p.APP.setQuery(q); return p.count(); };
  assert.deepStrictEqual([count(""), count("delta:resolved")], [`${p.total} of ${p.total} findings in ${rows} rows`, `0 of ${p.total} findings, ${gone} gone`]);
  assert.strictEqual(p.APP.rows.length, gone);
});

test("the CLI's filter is a label, not a filter: a redacted query would match nothing", () => {
  const p = boot("redacted");
  assert.ok(p.total > 0);
  assert.deepStrictEqual([p.APP.query, p.$("sm-query").value, p.APP.rows.length], ["", "", p.$("sm-list").querySelectorAll(".sm-vp-pool .sm-row").length]);
  assert.strictEqual(p.APP.filtered.length, p.total);
  assert.ok(p.$("sm-cli-filter").textContent.includes("ctx:[REDACTED]") && !p.html.includes("*pass*"));
  assert.match(p.$("sm-redaction").textContent, /full/);
});

test("an aborted run is announced, in the printable report too", () => {
  const p = boot("fatal");
  assert.match(p.$("sm-n-runs").textContent, /incomplete, so findings may be missing: .*Snaffler aborted: Terminate was called/);
  p.APP.setView("report");
  assert.match(p.$("sm-report").textContent, /Incomplete Snaffler run .*Snaffler aborted: Terminate was called/);
});

test("the detail pane names every account that logged the finding", () => {
  const p = boot("merged");
  p.APP.selectFinding(p.APP.model.findings[0].id);
  // in the order of the logs' paths, which differs between machines
  const named = /Scanners\s*(CORP\\\w+@WKS-ATK01), (CORP\\\w+@WKS-ATK01)/.exec(p.$("sm-detail").textContent);
  assert.deepStrictEqual(named.slice(1).sort(), ["CORP\\jdoe@WKS-ATK01", "CORP\\svc_scan@WKS-ATK01"]);
});
