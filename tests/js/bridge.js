// The report's code, called from test_report.py: one JSON request on stdin,
// one JSON answer on stdout.
//   {op: "constants"}                      -> {schema, statuses, kinds}
//   {op: "model", data}                    -> SMData.buildModel(data)
//   {op: "queries", data, queries}         -> [{ids, gone} or {position, message}]
//   {op: "export", id, calls, suppressions} -> the triage file after store[method](...args) for each call
//   {op: "import", id, text}               -> {problems, triage, suppressions, text}
"use strict";
const { load, T } = require("./helpers.js");
const SMData = load("data"), SMQuery = load("query"), SMStore = load("store"), SMActions = load("triage");

const OPS = {
  constants: () => ({ schema: SMStore.SCHEMA, statuses: SMStore.STATUSES, kinds: SMStore.SUPPRESSION_KINDS }),
  model: ({ data }) => SMData.buildModel(data),
  queries: ({ data, queries }) => {
    const model = SMData.buildModel(data), items = SMQuery.buildIndex(model.findings.concat(model.gone));
    return queries.map((text) => {
      const { query, error } = SMQuery.tryParse(text);
      return error ? { position: error.position, message: error.detail } : { ids: query.filter(items, { triage: data.triage }).map((x) => x.id) };
    });
  },
  export: ({ id, calls, suppressions }) => {
    const store = open(id);
    for (const [method, ...args] of calls) store[method](...args);
    store.importSuppressions(suppressions);
    return SMActions.sidecarText({ store }, new Date(T));
  },
  import: ({ id, text }) => {
    const store = open(id), { problems } = SMActions.applySidecar({ store }, text);
    return { problems, triage: store.state.triage, suppressions: store.state.suppressions, text: SMActions.sidecarText({ store }, new Date(T)) };
  },
};
const open = (id) => SMStore.makeStore({ report_id: id, triage: {}, suppressions: [] },
  { storage: SMStore.safeStorage(() => null), now: () => new Date(T), prompt: () => "OP" });

const request = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
process.stdout.write(JSON.stringify(OPS[request.op](request)));
