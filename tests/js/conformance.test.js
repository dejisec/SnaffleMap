// The shared vectors, also run against the Python (test_query.py,
// test_state.py): a query, a sort order, a suppression and a triage file mean
// the same in the CLI and the report.
const test = require("node:test");
const assert = require("node:assert");
const { load, vectors, failures } = require("./helpers.js");

const SMQuery = load("query"), SMStore = load("store"), SMSort = load("sortgroup");
const QUERY = vectors("query"), SORT = vectors("sort"), SUPPRESS = vectors("suppress"), SIDECAR = vectors("sidecar");

test("query vectors", () => {
  const items = SMQuery.buildIndex(QUERY.records);
  const ids = (q) => q.filter(items).map((x) => x.id);
  const wrong = [];
  for (const c of QUERY.cases) {
    const { query, error } = SMQuery.tryParse(c.query);
    if (c.error) {
      const same = error && error.position === c.position && (c.message === undefined || error.detail === c.message);
      if (!same) wrong.push([c.query, "error", error && [error.position, error.detail]]);
      continue;
    }
    if (error) { wrong.push([c.query, "parses", error.message]); continue; }
    if (String(ids(query)) !== String(c.expected_ids)) wrong.push([c.query, c.expected_ids, ids(query)]);
    if (c.canonical !== undefined && query.toString() !== c.canonical) wrong.push([c.query, c.canonical, query.toString()]);
    // the canonical form is the same query
    const again = SMQuery.parse(query.toString());
    if (String(ids(again)) !== String(c.expected_ids)) wrong.push([query.toString(), c.expected_ids, ids(again)]);
  }
  assert.deepStrictEqual(wrong, []);
  const asked = QUERY.cases.map((c) => c.query.toLowerCase()).join(" ");
  assert.deepStrictEqual(SMQuery.FIELD_NAMES.filter((n) => !asked.includes(n + ":")), [], "fields without a vector");
});

test("sort vectors", () => {
  const byId = new Map(QUERY.records.map((r) => [r.id, r]));
  assert.deepStrictEqual(failures(SORT.cases.map((c) => [c, c.expected_ids]),
    (c) => SMSort.sortFindings(c.ids_in.map((id) => byId.get(id)), c.keys).map((r) => r.id)), []);
  for (const c of SORT.errors) assert.throws(() => SMSort.parseSortKeys(c.keys), SMSort.SortError, String(c.keys));
});

test("suppression vectors", () => {
  assert.deepStrictEqual(failures(SUPPRESS.cases.map((c) => [c, c.expected]), (c) => {
    const at = SMStore.matchSuppression(c.suppressions, c.subject);
    return at === -1 ? null : at;
  }), []);
  const key = (s) => s.kind + "\0" + SMStore.normaliseValue(s.kind, s.value);
  assert.deepStrictEqual(failures(SUPPRESS.duplicates.map((c) => [c, c.duplicate]), (c) => key(c.a) === key(c.b)), []);
});

test("triage file vectors", () => {
  for (const c of [...SIDECAR.valid, ...SIDECAR.invalid]) {
    const problems = SMStore.sidecarProblems(c.doc);
    assert.deepStrictEqual(problems.map((p) => p[0]), c.paths || [], c.name);
    if (c.messages) assert.deepStrictEqual(problems.map((p) => p[1]), c.messages, c.name);
  }
  assert.deepStrictEqual(failures(SIDECAR.timestamps.map((c) => [c.text, c.ms]), SMStore.parseTimestamp), []);
  for (const c of SIDECAR.triage_merges) {
    const before = JSON.stringify(c.base);
    assert.deepStrictEqual(SMStore.mergeTriage(c.base, c.incoming), c.expected, c.name);
    assert.strictEqual(JSON.stringify(c.base), before, c.name + ": the base is left alone");
  }
  for (const c of SIDECAR.suppression_merges)
    assert.deepStrictEqual(SMStore.mergeSuppressions(c.base, c.incoming), c.expected, c.name);
});
