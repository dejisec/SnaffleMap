/* SM:facets — facet counts and query <-> facet sync (pure, no DOM).
 *
 * A facet selection is an ordinary query term: an exact term on the facet's
 * field, its values ORed ("host:=DC01|=FS01", "sev:red|black"). Text fields
 * (host, share, rule, detector) use the exact operator "=", so DC01 never
 * selects DC010; enum fields (sev, type, status, delta, tier) and ext are exact
 * without it. The query string stays the single source of truth: toggle() edits
 * the parsed terms (SMQuery.scan) and splices the change into the string,
 * leaving everything else the operator typed untouched.
 *
 * Counts are disjunctive: each facet's counts come from the records that match
 * every term except that facet's own selection terms, so the other values of a
 * facet stay visible (and selectable) after one is picked.
 *
 * Records are SMQuery query records (SMQuery.buildIndex); ctx is the query
 * context ({triage}) used for status:. */
var SMFacets = (function () {
  "use strict";
  var Q = typeof SMQuery !== "undefined" ? SMQuery : require("./query.js");

  var SEV_LABEL = ["Gray", "Green", "Yellow", "Red", "Black"];     /* by level */
  var TIER_LABEL = ["Low", "Medium", "High", "Critical"];

  function triageStatus(x, ctx) {
    var map = ctx && ctx.triage, e = map ? (Object.prototype.hasOwnProperty.call(map, x.id) ? map[x.id] : null) : x.triage;
    return String((e && typeof e === "object" && e.status) || "new").toLowerCase();
  }
  function display(x, prop) { var v = x.rec && x.rec[prop]; return v == null || v === "" ? null : String(v); }

  /* field: query field; exact: how a selection is written ("=" or bare); order:
   * fixed value order (enum facets); values(x, ctx) -> [[key, label]]. */
  var FACETS = [
    { field: "sev", label: "Severity", order: ["black", "red", "yellow", "green", "gray"],
      values: function (x) { return x.sev == null ? [] : [[SEV_LABEL[x.sev].toLowerCase(), SEV_LABEL[x.sev]]]; } },
    { field: "status", label: "Status", order: Q.STATUSES,
      values: function (x, ctx) { var s = triageStatus(x, ctx); return [[s, s]]; } },
    { field: "delta", label: "Delta", order: Q.DELTA_VALUES,
      values: function (x) { return x.delta ? [[x.delta, x.delta]] : []; } },
    { field: "host", label: "Host", text: true,
      values: function (x) { return x.host ? [[x.host, display(x, "host") || x.host]] : []; } },
    { field: "rule", label: "Rule", text: true,
      values: function (x) { return x.isFile && x.rule ? [[x.rule, display(x, "rule") || x.rule]] : []; } },
    { field: "share", label: "Share", text: true,
      values: function (x) { return x.share ? [[x.share, display(x, "share") || x.share]] : []; } },
    { field: "type", label: "Type", order: ["file", "share", "dir"],
      values: function (x) { return [[x.type, x.type]]; } },
    { field: "tier", label: "Tier", order: ["critical", "high", "medium", "low"],
      values: function (x) { return x.tier == null ? [] : [[TIER_LABEL[x.tier].toLowerCase(), TIER_LABEL[x.tier]]]; } },
    { field: "ext", label: "Extension", ext: true,
      values: function (x) { return x.isFile && x.ext ? [[x.ext, x.ext]] : []; } },
    { field: "detector", label: "Detector", text: true,
      values: function (x) {
        var ids = (x.rec && x.rec.detector_ids) || x.detectors;
        return x.detectors.map(function (d, i) { return [d, ids[i] != null ? String(ids[i]) : d]; });
      } },
  ];
  var BY_FIELD = {};
  FACETS.forEach(function (f) { BY_FIELD[f.field] = f; });

  function facet(field) {
    if (!Object.prototype.hasOwnProperty.call(BY_FIELD, field)) throw new Error("no facet for field '" + field + "'");
    return BY_FIELD[field];
  }
  /* The comparison key of a selected value. */
  function keyOf(f, text) {
    var v = text.toLowerCase();
    return f.ext ? "." + (v[0] === "." ? v.slice(1) : v) : v;
  }
  /* Is term one of f's selection terms (positive, exact alternatives only)? */
  function isSelection(f, term) {
    if (term.field !== f.field || term.negated) return false;
    return term.alternatives.every(function (a) {
      if (f.text) return a.op === "=";
      if (f.ext) return a.op === "=" || (a.op === null && !Q.hasWildcards(a.text));
      return a.op === null || a.op === "=";
    });
  }
  function selectionOp(f, value) {
    if (f.text) return "=";
    if (f.ext) return Q.hasWildcards(value) ? "=" : null;
    return null;
  }

  /* The selected values of field in a parsed query (or query string), as
   * comparison keys. An unparseable string selects nothing. */
  function activeValues(query, field) {
    var f = facet(field), terms = termsOf(query), out = [];
    if (!terms) return out;
    terms.forEach(function (t) {
      if (!isSelection(f, t)) return;
      t.alternatives.forEach(function (a) { var k = keyOf(f, a.text); if (out.indexOf(k) === -1) out.push(k); });
    });
    return out;
  }
  function termsOf(query) {
    if (query && typeof query === "object" && query.terms) return query.terms;
    try { return Q.scan(String(query || "")); } catch (e) { if (e instanceof Q.QueryError) return null; throw e; }
  }

  /* One selection term for field and values (labels as shown), or null when a
   * value cannot be written in a query (needs quoting and contains '"', which no
   * Windows name does). */
  function writable(value) {
    try { Q.quote(value); return true; } catch (e) { return false; }
  }
  function selectionTerm(field, values) {
    var f = facet(field);
    if (!values.every(writable)) return null;
    var term = { field: field, negated: false, alternatives: values.map(function (v) {
      return { op: selectionOp(f, v), text: v };
    }) };
    try { return Q.renderTerm(term); } catch (e) { return null; }
  }

  var WS_END = /[ \t\r\n]+$/, WS_START = /^[ \t\r\n]+/;
  function joinParts(before, after) {
    before = before.replace(WS_END, ""); after = after.replace(WS_START, "");
    return before && after ? before + " " + after : before + after;
  }
  function append(query, text) { return joinParts(String(query || ""), text); }
  /* query with the code point span [start, end) replaced by text ("" drops the
   * term and the whitespace around it). */
  function splice(query, start, end, text) {
    var cs = Array.from(query), before = cs.slice(0, start).join(""), after = cs.slice(end).join("");
    return text ? before + text + after : joinParts(before, after);
  }

  /* query with value of field toggled (a facet click). Other terms are kept as
   * typed. A query that does not parse gets the selection appended. */
  function toggle(query, field, value) {
    var f = facet(field), q = String(query || ""), key = keyOf(f, value), terms;
    if (!writable(value)) return q;
    try { terms = Q.scan(q); }
    catch (e) {
      if (!(e instanceof Q.QueryError)) throw e;
      var add = selectionTerm(field, [value]);
      return add ? append(q, add) : q;
    }
    var selections = terms.filter(function (t) { return isSelection(f, t); });
    var hit = selections.filter(function (t) { return t.alternatives.some(function (a) { return keyOf(f, a.text) === key; }); });
    var edits = [];
    if (hit.length) {
      hit.forEach(function (t) {
        var alts = t.alternatives.filter(function (a) { return keyOf(f, a.text) !== key; });
        edits.push({ term: t, text: alts.length ? Q.renderTerm({ field: field, negated: false, alternatives: alts }) : "" });
      });
    } else if (selections.length) {
      var t0 = selections[0], alt = { op: selectionOp(f, value), text: value }, text;
      try { text = Q.renderTerm({ field: field, negated: false, alternatives: t0.alternatives.concat([alt]) }); }
      catch (e2) { return q; }
      edits.push({ term: t0, text: text });
    } else {
      var term = selectionTerm(field, [value]);
      return term ? append(q, term) : q;
    }
    edits.sort(function (a, b) { return b.term.position - a.term.position; });
    edits.forEach(function (e) { q = splice(q, e.term.position, e.term.end, e.text); });
    return q;
  }
  function clear(query, field) {
    var f = facet(field), q = String(query || ""), terms;
    try { terms = Q.scan(q); } catch (e) { if (e instanceof Q.QueryError) return q; throw e; }
    terms.filter(function (t) { return isSelection(f, t); }).reverse().forEach(function (t) {
      q = splice(q, t.position, t.end, "");
    });
    return q;
  }

  /* One pass over items (query records) for query (an SMQuery.Query, or null for
   * none): {matched: records matching the whole query, facets: [{field, label,
   * values: [{value, key, label, count, active}]}]}. value is what toggle() takes.
   * Selected values always appear (count 0 when nothing has them). opts.fields
   * limits the facets computed. opts.rowOf(rec), for a list that shows several
   * records in one row, names the row (null: a row of its own); a value then counts
   * rows, which is how many the list shows when it is picked. */
  function compute(items, query, ctx, opts) {
    opts = opts || {};
    var list = opts.fields ? opts.fields.map(facet) : FACETS;
    var terms = query ? query.terms : [], preds = query ? query.predicates : [];
    var nf = list.length, nt = terms.length;
    var own = list.map(function (f) { return terms.map(function (t) { return isSelection(f, t); }); });
    var anyOwn = terms.map(function (t, i) { return own.some(function (o) { return o[i]; }); });
    var counts = list.map(function () { return {}; }), labels = list.map(function () { return {}; });
    var matched = [], failed = new Array(nt), counted = Object.create(null);
    outer: for (var r = 0; r < items.length; r++) {
      var x = items[r], nfail = 0, i;
      // Terms no facet owns first: one failure rules the record out.
      for (i = 0; i < nt; i++) if (!anyOwn[i] && !preds[i](x, ctx)) continue outer;
      for (i = 0; i < nt; i++) { failed[i] = anyOwn[i] && !preds[i](x, ctx); if (failed[i]) nfail++; }
      if (!nfail) matched.push(x);
      var row = opts.rowOf ? opts.rowOf(x.rec) : null;
      for (var k = 0; k < nf; k++) {
        if (nfail) {
          var ok = true;
          for (i = 0; i < nt; i++) if (failed[i] && !own[k][i]) { ok = false; break; }
          if (!ok) continue;
        }
        var vals = list[k].values(x, ctx), c = counts[k], l = labels[k];
        for (var v = 0; v < vals.length; v++) {
          var key = vals[v][0];
          if (row !== null) {
            var once = k + " " + row + " " + key;
            if (counted[once]) continue;
            counted[once] = true;
          }
          if (Object.prototype.hasOwnProperty.call(c, key)) c[key]++;
          else { c[key] = 1; l[key] = vals[v][1]; }
        }
      }
    }
    var facets = list.map(function (f, k) {
      var c = counts[k], l = labels[k], active = activeValues(query ? { terms: terms } : "", f.field);
      active.forEach(function (key) {
        if (!Object.prototype.hasOwnProperty.call(c, key)) {
          c[key] = 0;
          var sel = null;
          terms.forEach(function (t) { if (isSelection(f, t)) t.alternatives.forEach(function (a) { if (!sel && keyOf(f, a.text) === key) sel = a.text; }); });
          l[key] = f.text ? sel : key;
        }
      });
      var keys = Object.keys(c);
      if (f.order) keys.sort(function (a, b) {
        var ia = f.order.indexOf(a), ib = f.order.indexOf(b);
        return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib);
      });
      else keys.sort(function (a, b) { return c[b] - c[a] || (a < b ? -1 : a > b ? 1 : 0); });
      return { field: f.field, label: f.label, values: keys.map(function (key) {
        return { value: f.text ? l[key] : key, key: key, label: l[key], count: c[key], active: active.indexOf(key) !== -1 };
      }) };
    });
    return { matched: matched, facets: facets };
  }

  return { FACETS: FACETS, facet: facet, activeValues: activeValues, selectionTerm: selectionTerm,
    toggle: toggle, clear: clear, compute: compute };
})();
if (typeof module !== "undefined" && module.exports) module.exports = SMFacets;
if (typeof globalThis !== "undefined") globalThis.SMFacets = SMFacets;
