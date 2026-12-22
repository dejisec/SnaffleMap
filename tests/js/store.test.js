// The browser store: triage kept in localStorage, and the triage file the
// report exports and imports. Everything stored or imported is untrusted; the
// file format itself is pinned by the shared vectors (conformance.test.js).
const test = require("node:test");
const assert = require("node:assert");
const { load, T, A, B } = require("./helpers.js");

const SMStore = load("store"), SMActions = load("triage"), SMRail = load("rail");
const NAMES = ["triage", "suppress", "views", "tombstones"].map((n) => `snafflemap-${n}-eng`);
const [TRIAGE, SUPPRESS, VIEWS, TOMBSTONES] = NAMES;

/* A Storage. quota: longer values are refused, as by a full browser store. */
function storage(items = {}, { quota = Infinity } = {}) {
  const map = new Map(Object.entries(items)), writes = [];
  return { writes, json: (k) => JSON.parse(map.get(k)),
    get length() { return map.size; }, key: (i) => [...map.keys()][i] ?? null,
    getItem: (k) => map.get(k) ?? null, removeItem: (k) => map.delete(k),
    setItem: (k, v) => {
      if (v.length > quota) throw Object.assign(new Error("full"), { name: "QuotaExceededError" });
      writes.push(k); map.set(k, v);
    } };
}
const SM = (fields) => ({ report_id: "eng", report_name: "acme", generated_at: T, triage: {}, suppressions: [], ...fields });
const open = (sm, backing, opts) => SMStore.makeStore(sm,
  { storage: SMStore.safeStorage(() => backing), now: () => new Date(T), prompt: () => "AA", ...opts });
const RULE = { kind: "rule", value: "KeepX", created_at: T };
const entry = (status, at = T, fields) => ({ status, starred: false, notes: [], updated_at: at, ...fields });
const REC = { id: A, type: "file", rule: "KeepX", path: "\\\\FS01\\IT\\a\\b.txt", logical_path: "\\\\FS01\\IT\\a\\b.txt",
  host: "FS01", share: "IT", detector_ids: ["keepass"] };

test("without usable storage triage is kept in memory, and the failure is reported", () => {
  const blocked = SMStore.safeStorage(() => { throw new Error("SecurityError"); });
  for (const s of [blocked, SMStore.safeStorage(() => null)]) {
    const st = SMStore.makeStore(SM(), { storage: s });
    assert.strictEqual(st.loaded.persistent, false);
    assert.strictEqual(st.setStatus(A, "triaged").ok, false);
    assert.strictEqual(st.entry(A).status, "triaged");
  }
  const errors = [];
  const full = open(SM(), storage({}, { quota: 50 }), { onSaveError: (e) => errors.push(e.name) });
  assert.strictEqual(full.addNote(A, "x".repeat(200)).ok, false);
  assert.deepStrictEqual([errors, full.state.saveError.name], [["QuotaExceededError"], "QuotaExceededError"]);
  assert.strictEqual(full.entry(A).notes.length, 1);
});

test("undo takes back one change at a time, and an older exported file does not bring it back", () => {
  let clock = 0;
  const now = () => new Date(Date.parse(T) + 1000 * ++clock), st = open(SM(), storage(), { now });
  st.setStatus(A, "triaged");
  st.addNote(A, "kept");
  st.setStatus([A, B], "reported");
  st.setStatus([A, B], "reported");                // changes nothing: not a step
  const exported = JSON.parse(JSON.stringify(st.state.triage));
  const both = () => [A, B].map((id) => st.entry(id).status);
  assert.deepStrictEqual([st.undo(), both()], [{ field: "status", ids: [A, B] }, ["triaged", "new"]]);
  assert.deepStrictEqual(Object.values(SMStore.mergeTriage(st.state.triage, exported)).map((e) => e.status), ["triaged", "new"]);
  st.setStar(B, true);
  st.state.triage[B].starred = false;              // changed by something else since
  assert.deepStrictEqual([st.undo().ids, both(), st.entry(A).notes.length, st.undo()], [[A], ["new", "new"], 1, null]);
  // one given step, past a later one
  const { step } = st.setStatus(A, "reported");
  st.setStatus(B, "triaged");
  assert.strictEqual(st.setStatus(B, "triaged").step, null);
  assert.deepStrictEqual([st.undo(step).ids, both(), st.undo(step)], [[A], ["new", "triaged"], null]);
});

test("corrupt and hostile stored values are dropped one by one", () => {
  const st = open(SM(), storage({
    [TRIAGE]: `{"__proto__":${JSON.stringify(entry("reported"))},"${A}":${JSON.stringify(entry("triaged"))},` +
      `"${B}":{"status":"pwned","starred":false,"notes":"x","updated_at":5}}`,
    [SUPPRESS]: JSON.stringify([null, 5, { kind: "rule", value: "NoDate" }, RULE]),
    [VIEWS]: "null", [TOMBSTONES]: "{not json",
  }));
  st.setStatus(["__proto__", "constructor"], "reported");
  assert.deepStrictEqual(st.state.triage, { [A]: entry("triaged") });
  assert.strictEqual(Object.getPrototypeOf(st.state.triage), Object.prototype);
  assert.deepStrictEqual([st.state.suppressions, st.state.views, st.state.tombstones], [[RULE], [], []]);
  assert.ok(st.loaded.dropped >= 5, String(st.loaded.dropped));
  assert.strictEqual(st.setPref("__proto__", 1).ok, false);
});

test("a change is stamped and saved once; looking at a finding saves nothing", () => {
  const s = storage(), st = open(SM(), s);
  assert.deepStrictEqual(st.entry(A), { status: "new", starred: false, notes: [] });
  assert.deepStrictEqual(st.state.triage, {});
  const ids = Array.from({ length: 300 }, (_, i) => i.toString(16).padStart(16, "0"));
  st.setStatus(ids, "triaged");
  st.batch(() => { st.setStatus(A, "confirmed-loot"); st.toggleStar(A); st.addNote(A, "works on DC01"); });
  assert.strictEqual(s.writes.filter((k) => k === TRIAGE).length, 2);
  assert.deepStrictEqual(s.json(TRIAGE)[A], entry("confirmed-loot", T, { starred: true, notes: [{ text: "works on DC01", at: T, by: "AA" }] }));
  // starring a mixed selection stars it, not inverts it
  st.setStar([A, B], true);
  assert.ok(st.entry(A).starred && st.entry(B).starred);
  assert.strictEqual(st.setStatus(A, "pwned").ok, false);
});

test("the report's own triage and the browser's merge by time, and are stored apart", () => {
  const baked = SM({ triage: { [A]: entry("confirmed-loot", "2026-01-01T00:00:00.000Z"), [B]: entry("triaged") } });
  const s = storage(), st = open(baked, s);
  assert.deepStrictEqual([st.loaded.any, st.entry(A).status], [false, "confirmed-loot"]);
  st.setStatus(A, "new");
  assert.deepStrictEqual(Object.keys(s.json(TRIAGE)), [A]);
  const again = open(baked, s);
  assert.deepStrictEqual([again.entry(A).status, again.entry(B).status, again.loaded.triage], ["new", "triaged", 1]);
  again.forgetLocal();
  assert.deepStrictEqual([open(baked, s).entry(A).status, open(baked, s).loaded.any], ["confirmed-loot", false]);
});

test("a built-in suppression stays removed until it is added or imported again", () => {
  const baked = SM({ suppressions: [RULE] });
  const file = JSON.stringify(SMStore.buildSidecar("eng", {}, [{ ...RULE, value: "keepx" }], new Date(T)));
  const back = [
    (st) => st.addSuppression("rule", "KeepX"),
    (st) => SMActions.applySidecar({ store: st }, file),
    (st, s) => { open(SM({ report_id: "old" }), s).addSuppression("rule", "KeepX"); st.carryOver("old"); },
  ];
  for (const restore of back) {
    const s = storage(), st = open(baked, s);
    assert.ok(st.isSuppressed(REC) && st.isBaked(st.state.suppressions[0]));
    st.addSuppression("path", "\\\\h\\*");
    assert.deepStrictEqual(s.json(SUPPRESS).map((x) => x.value), ["\\\\h\\*"], "the file keeps its own");
    st.removeSuppression("rule", "keepx");
    assert.ok(!st.isSuppressed(REC));
    const reloaded = open(baked, s);
    assert.deepStrictEqual([reloaded.isSuppressed(REC), reloaded.loaded.tombstones], [false, 1]);
    restore(reloaded, s);
    assert.deepStrictEqual([open(baked, s).isSuppressed(REC), s.json(TOMBSTONES)], [true, []], String(restore));
  }
});

test("every suppression a finding offers hides that finding", () => {
  const path = (value) => ({ kind: "path", value });
  const dfs = { ...REC, path: "\\\\corp\\dfs\\x.txt", logical_path: "\\\\corp\\dfs\\x.txt", server_path: "\\\\FS02\\data\\x.txt", host: "FS02", share: "data" };
  const local = { ...REC, path: "C:\\inetpub\\web.config", logical_path: "C:\\inetpub\\web.config", host: "WEB01", share: "C$" };
  for (const [rec, kind, wanted] of [
    [REC, "rule", { kind: "rule", value: "KeepX" }], [REC, "path", path(REC.path)], [REC, "share", path("\\\\FS01\\IT\\*")],
    [REC, "host", path("\\\\FS01\\*")], [REC, "detector", { kind: "detector", value: "keepass" }], [REC, "finding", { kind: "finding", value: A }],
    [dfs, "share", path("\\\\FS02\\data\\*")], [local, "path", path(local.path)],
    // these would hide nothing, so they are not offered
    [local, "host", null], [local, "share", null], [{ ...REC, type: "dir" }, "rule", null], [{ ...REC, type: "share", rule: "" }, "rule", null],
  ]) {
    const got = SMStore.suppressionFor(rec, kind);
    assert.deepStrictEqual(got, wanted, kind);
    if (!got) continue;
    const st = open(SM(), storage());
    st.addSuppression(got.kind, got.value);
    assert.ok(st.isSuppressed(rec), kind);
  }
});

test("reports do not share triage; an older one of the same name offers its own", () => {
  const s = storage();
  const old = open(SM({ report_id: "sm-old", generated_at: "2026-01-01T00:00:00Z" }), s);
  old.setStatus(A, "confirmed-loot");
  old.addSuppression("rule", "KeepX");
  open(SM({ report_id: "sm-other", report_name: "different" }), s).setStatus(B, "reported");
  const fresh = open(SM({ report_id: "sm-new" }), s);
  assert.deepStrictEqual(fresh.state.triage, {});
  assert.deepStrictEqual(fresh.siblings().map((x) => [x.id, x.entries]), [["sm-old", 1]]);
  fresh.carryOver("sm-old");
  const again = open(SM({ report_id: "sm-new" }), s);
  assert.deepStrictEqual([again.entry(A).status, again.isSuppressed(REC), again.entry(B).status], ["confirmed-loot", true, "new"]);
});

test("a triage file is imported whole or not at all", () => {
  const st = open(SM(), storage()), APP = { store: st };
  const doc = { schema: "snafflemap-triage/2", report_id: "other", exported_at: T, triage: { [A]: entry("pwned"), [B]: entry("triaged") }, suppressions: [RULE] };
  assert.deepStrictEqual(SMActions.applySidecar(APP, JSON.stringify(doc)).problems.map((p) => p[0]), [`$.triage["${A}"].status`]);
  assert.match(SMActions.applySidecar(APP, "{not json").problems[0][1], /^not JSON: /);
  assert.deepStrictEqual([st.state.triage, st.state.suppressions], [{}, []]);
  doc.triage[A] = entry("reported");
  // Windows editors add a byte order mark
  assert.deepStrictEqual(SMActions.applySidecar(APP, "\ufeff" + JSON.stringify(doc)),
    { problems: [], reportId: "other", triage: 2, suppressions: 1, saved: true });
  assert.deepStrictEqual([st.entry(A).status, st.isSuppressed(REC)], ["reported", true]);
});

test("an exported triage file leaves out what the format does not allow", () => {
  const triage = { [A]: entry("reported"), [B]: { status: "new", starred: false, notes: [] }, "not-an-id": entry("new") };
  const doc = SMStore.buildSidecar("eng", triage, [RULE, { ...RULE, value: "keepx" }, { kind: "rule", value: "NoDate" }], new Date(T));
  assert.deepStrictEqual(doc, { schema: "snafflemap-triage/2", report_id: "eng", exported_at: T, triage: { [A]: entry("reported") }, suppressions: [RULE] });
});

test("preferences and saved views survive a reload; junk is ignored", () => {
  const s = storage(), st = open(SM(), s);
  st.setPref("reportScope", "all");
  st.setPref("byFile", "yes");
  st.state.views = SMRail.addView(SMRail.addView([], "Mine", "sev:red"), "  mine ", "sev:black");
  st.save(["views"]);
  const again = open(SM(), s);
  assert.deepStrictEqual([again.pref("reportScope", "filtered"), again.pref("byFile", false)], ["all", false]);
  assert.deepStrictEqual([again.state.views, again.loaded.views], [[{ name: "mine", q: "sev:black" }], 1]);
  assert.deepStrictEqual(SMRail.removeView(again.state.views, "MINE"), []);
  assert.deepStrictEqual(SMRail.validViews([null, 5, { name: "", q: "x" }, { name: "a", q: 3 }, { name: "a", q: "x" }, { name: "A", q: "y" }]),
    [{ name: "a", q: "x" }]);
});
