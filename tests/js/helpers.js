"use strict";
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.join(__dirname, "..", "..");

/* One of the report's own modules, as the page inlines it. */
const load = (name) => require(path.join(ROOT, "snafflemap", "templates", "report", "js", name + ".js"));

/* A table of cases the Python and the JavaScript code must both pass. */
const vectors = (name) =>
  JSON.parse(fs.readFileSync(path.join(ROOT, "tests", "conformance", name + "_vectors.json"), "utf8"));

/* [{case, got, wanted}] of every [input, wanted] pair that check answers
 * differently, so one test reports a whole table. */
function failures(cases, check) {
  const out = [];
  for (const [input, wanted] of cases) {
    let got;
    try { got = check(input); } catch (e) { got = "threw " + e.message; }
    if (JSON.stringify(got) !== JSON.stringify(wanted)) out.push({ case: input, got, wanted });
  }
  return out;
}

const T = "2026-01-02T03:04:05.000Z";
const A = "0123456789abcdef", B = "fedcba9876543210";

module.exports = { ROOT, load, vectors, failures, T, A, B };
