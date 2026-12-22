/* SM:query — the SnaffleMap query language in the browser (pure, no DOM).
 *
 * A port of snafflemap/query/, whose package docstring is the grammar
 * specification. This file must accept the same strings, reject the same strings
 * (same message, same 0-based code point position) and select the same findings;
 * tests/conformance/query_vectors.json is run against both.
 *
 * The query runs over *query records* built once per finding by toQueryRecord(),
 * from a report record (SMData.record) or a conformance vector record (the
 * record_shape of query_vectors.json). A query record holds every searchable
 * value already lower-cased and every time as epoch milliseconds, so a query
 * costs no allocation per finding.
 *
 * Triage (status:, star:, note:) is live state: pass ctx = {triage: {finding_id:
 * entry}} (the store's state.triage) to matches()/filter(). A record without a
 * ctx.triage reads its own inline `triage` (vector records).
 *
 * Usage:
 *   var items = SMQuery.buildIndex(model.findings, {inputs: [...]});
 *   var q = SMQuery.parse("sev:>=red -status:false-positive");  // throws
 *   QueryError
 *   var hits = q.filter(items, {triage: store.state.triage});    // query
 *   records
 *   hits.map(function (x) { return x.rec; });                     // report
 *   records */
var SMQuery = (function () {
  "use strict";

  /* ---- errors */
  function QueryError(message, position) {
    this.name = "QueryError";
    this.message = message + " (at position " + position + ")";
    this.detail = message;
    this.position = position;
  }
  QueryError.prototype = Object.create(Error.prototype);
  QueryError.prototype.constructor = QueryError;

  /* Python repr() of a str, as query/engine.py puts it in error messages. */
  var NONPRINT = /[\p{C}\p{Zl}\p{Zp}\p{Zs}]/u;
  function pyRepr(s) {
    var q = s.indexOf("'") !== -1 && s.indexOf('"') === -1 ? '"' : "'";
    var out = q;
    Array.from(s).forEach(function (c) {
      if (c === "\\") out += "\\\\";
      else if (c === q) out += "\\" + c;
      else if (c === "\n") out += "\\n";
      else if (c === "\r") out += "\\r";
      else if (c === "\t") out += "\\t";
      else if (c !== " " && NONPRINT.test(c)) {
        var cp = c.codePointAt(0), hex = cp.toString(16);
        if (cp < 0x100) out += "\\x" + ("0" + hex).slice(-2);
        else if (cp < 0x10000) out += "\\u" + ("000" + hex).slice(-4);
        else out += "\\U" + ("0000000" + hex).slice(-8);
      } else out += c;
    });
    return out + q;
  }

  /* ---- glob match */
  /* Port of snafflemap/glob.py: segment matching over code points, never a RegExp
   * (it would backtrack for minutes on a hostile name). Without "?" in the
   * pattern, code units and code points agree for literal segments, so plain
   * string search is used. With "?", a text that holds no surrogate is still
   * indexed by code unit; otherwise by code point. */
  var SURROGATE = /[\uD800-\uDFFF]/;
  function hasWildcards(text) { return text.indexOf("*") !== -1 || text.indexOf("?") !== -1; }
  function segmentAt(seg, text, start) {
    if (start + seg.length > text.length) return false;
    for (var k = 0; k < seg.length; k++) if (seg[k] !== "?" && seg[k] !== text[start + k]) return false;
    return true;
  }
  function findSegment(seg, text, start, end) {
    for (var i = start; i + seg.length <= end; i++) if (segmentAt(seg, text, i)) return i;
    return -1;
  }
  function compileGlob(pattern) {
    if (pattern.indexOf("?") === -1) {
      if (pattern.indexOf("*") === -1) return function (t) { return t === pattern; };
      var parts = pattern.split("*"), head = parts[0], tail = parts[parts.length - 1];
      var mids = parts.slice(1, -1).filter(function (s) { return s; }), fixed = head.length + tail.length;
      return function (t) {
        if (t.length < fixed || !t.startsWith(head) || !t.endsWith(tail)) return false;
        var pos = head.length, end = t.length - tail.length;
        for (var i = 0; i < mids.length; i++) {
          var hit = t.indexOf(mids[i], pos);
          if (hit < 0 || hit + mids[i].length > end) return false;
          pos = hit + mids[i].length;
        }
        return true;
      };
    }
    function build(split) {
      var segs = pattern.split("*").map(split);
      if (segs.length === 1) {
        var only = segs[0];
        return function (t) { return t.length === only.length && segmentAt(only, t, 0); };
      }
      var first = segs[0], last = segs[segs.length - 1];
      var middles = segs.slice(1, -1).filter(function (s) { return s.length; });
      return function (t) {
        if (t.length < first.length + last.length) return false;
        var end = t.length - last.length;
        if (!segmentAt(first, t, 0) || !segmentAt(last, t, end)) return false;
        var pos = first.length;
        for (var i = 0; i < middles.length; i++) {
          var hit = findSegment(middles[i], t, pos, end);
          if (hit < 0) return false;
          pos = hit + middles[i].length;
        }
        return true;
      };
    }
    var byUnit = build(function (s) { return s; }), byPoint = build(function (s) { return Array.from(s); });
    var patternUnits = SURROGATE.test(pattern);
    return function (t) {
      return SURROGATE.test(t) || patternUnits ? byPoint(Array.from(t)) : byUnit(t);
    };
  }

  /* ---- fields */
  var SEVERITY_LEVEL = { black: 4, red: 3, yellow: 2, green: 1, gray: 0 };
  var SEVERITY_VALUES = ["black", "red", "yellow", "green", "gray"];
  var TIER_LEVEL = { low: 0, medium: 1, high: 2, critical: 3 };
  var TIER_VALUES = ["low", "medium", "high", "critical"];
  var STATUSES = ["new", "triaged", "confirmed-loot", "false-positive", "reported"];
  var DELTA_VALUES = ["new", "persisted", "escalated", "changed", "resolved", "unverified"];
  var BOOL_VALUES = { "true": true, yes: true, "1": true, "false": false, no: false, "0": false };
  var SIZE_UNITS = { "": 1, b: 1, k: 1024, kb: 1024, kib: 1024, m: 1048576, mb: 1048576, mib: 1048576,
    g: 1073741824, gb: 1073741824, gib: 1073741824,
    t: 1099511627776, tb: 1099511627776, tib: 1099511627776 };
  var ORDERED_KINDS = { severity: 1, tier: 1, number: 1, size: 1, date: 1 };

  function own(o, k) { return o != null && Object.prototype.hasOwnProperty.call(o, k); }
  function triageEntry(x, ctx) {
    var map = ctx && ctx.triage, e = map ? (own(map, x.id) ? map[x.id] : null) : x.triage;
    return e && typeof e === "object" ? e : null;
  }
  function noteTexts(x, ctx) {
    var e = triageEntry(x, ctx), notes = e && Array.isArray(e.notes) ? e.notes : [], out = [];
    for (var i = 0; i < notes.length; i++) {
      var n = notes[i];
      if (n && typeof n === "object" && !Array.isArray(n)) out.push(String(n.text || "").toLowerCase());
    }
    return out;
  }
  function status(x, ctx) {
    var e = triageEntry(x, ctx);
    return String((e && e.status) || "new").toLowerCase();
  }

  function F(name, kind, get, opts) {
    opts = opts || {};
    return { name: name, kind: kind, get: get, fileOnly: !!opts.fileOnly, withValue: !!opts.withValue,
      requires: opts.requires || null, values: opts.values || [] };
  }
  /* The field table of query/fields.py, same order (it orders suggestions). Getters
   * return a value, an array of values, or null; text values are lower-case. */
  var FIELDS = [
    F("sev", "severity", function (x) { return x.sev; }, { values: SEVERITY_VALUES }),
    F("type", "enum", function (x) { return x.type; }, { values: ["file", "share", "dir"] }),
    F("host", "text", function (x) { return x.host; }),
    F("share", "text", function (x) { return x.share; }),
    F("path", "text", function (x) { return x.paths; }),
    F("name", "text", function (x) { return x.name; }, { fileOnly: true }),
    F("rule", "text", function (x) { return x.rule; }, { withValue: true }),
    F("pattern", "text", function (x) { return x.pattern; }, { fileOnly: true }),
    F("ctx", "text", function (x) { return x.ctx; }, { fileOnly: true }),
    F("alt", "text", function (x) { return x.alt; }, { fileOnly: true }),
    F("ext", "ext", function (x) { return x.ext; }, { fileOnly: true }),
    F("size", "size", function (x) { return x.size; }, { fileOnly: true }),
    F("modified", "date", function (x) { return x.modified; }, { fileOnly: true }),
    F("found", "date", function (x) { return x.found; }),
    F("source", "text", function (x) { return x.sources; }),
    F("score", "number", function (x) { return x.score; }, { requires: "enrichment" }),
    F("tier", "tier", function (x) { return x.tier; }, { requires: "enrichment", values: TIER_VALUES }),
    F("detector", "text", function (x) { return x.detectors; }, { requires: "enrichment" }),
    F("crackable", "bool", function (x) { return x.crackable; }, { requires: "enrichment" }),
    F("status", "enum", status, { requires: "triage", values: STATUSES }),
    F("star", "bool", function (x, ctx) { var e = triageEntry(x, ctx); return !!(e && e.starred); }, { requires: "triage" }),
    F("note", "text", noteTexts, { requires: "triage" }),
    F("delta", "enum", function (x) { return x.delta; }, { requires: "delta", values: DELTA_VALUES }),
  ];
  var FIELD_BY_NAME = {};
  FIELDS.forEach(function (f) { FIELD_BY_NAME[f.name] = f; });
  var ALIASES = { severity: "sev", context: "ctx" };
  var FIELD_NAMES = FIELDS.map(function (f) { return f.name; });

  /* ---- query records */
  function lower(v) { return v == null || v === "" ? null : String(v).toLowerCase(); }
  function lowerAll(list) {
    var out = [];
    for (var i = 0; i < list.length; i++) { var v = lower(list[i]); if (v !== null) out.push(v); }
    return out;
  }
  function epoch(v) {
    if (v == null || v === "") return null;
    var ms = typeof v === "number" ? v : Date.parse(v);
    return isNaN(ms) ? null : ms;
  }
  /* The input file of one `sources` item: "file:line" / "file" (from
   * SMData.record), [inputIndex, line] against opts.inputs, or a bare file name
   * (vector records). */
  function sourceFile(s, inputs) {
    if (Array.isArray(s)) {
      var inp = inputs && inputs[s[0]];
      return inp == null ? null : typeof inp === "object" ? inp.path : inp;
    }
    if (typeof s !== "string") return null;
    return inputs === "labels" ? s.replace(/:[0-9]+$/, "") : s;
  }
  /* One finding -> its query record. opts.inputs: provenance input paths for
   * [inputIndex, line] sources; "labels" when sources are "file:line" labels (the
   * default for report records, which carry `delta_status`). */
  function toQueryRecord(rec, opts) {
    opts = opts || {};
    var isReport = own(rec, "delta_status") || own(rec, "detector_ids");
    var type = rec.type || "file", file = type === "file";
    var logical = rec.logical_path || rec.alt_path || rec.path || "";
    var paths = [logical];
    if (rec.path && rec.path !== logical) paths.push(rec.path);
    if (rec.server_path) paths.push(rec.server_path);
    var inputs = opts.inputs || (isReport ? "labels" : null);
    var sources = (rec.sources || []).map(function (s) { return sourceFile(s, inputs); });
    var enriched = rec.score != null;
    var detectors = rec.detector_ids || (Array.isArray(rec.detectors) ? rec.detectors.map(function (d) {
      return typeof d === "string" ? d : d && d.id;
    }) : []);
    var ctx = file ? (rec.context != null ? rec.context : rec.raw_context) : null;
    var x = {
      rec: rec, id: rec.id, type: type, isFile: file,
      sev: own(SEVERITY_LEVEL, String(rec.severity).toLowerCase()) ? SEVERITY_LEVEL[String(rec.severity).toLowerCase()] : null,
      host: lower(rec.host), share: lower(rec.share), paths: lowerAll(paths),
      name: file ? lower(rec.name) : null, rule: type === "dir" ? null : lower(rec.rule),
      pattern: file ? lower(rec.pattern) : null, ctx: lower(ctx), alt: file ? lower(rec.alt_path) : null,
      ext: file ? lower(rec.ext) : null, size: file && typeof rec.size === "number" ? rec.size : null,
      modified: file ? epoch(rec.modified) : null, found: epoch(rec.found),
      sources: lowerAll(sources),
      score: enriched ? rec.score : null,
      tier: enriched && rec.tier && own(TIER_LEVEL, String(rec.tier).toLowerCase()) ? TIER_LEVEL[String(rec.tier).toLowerCase()] : null,
      detectors: enriched ? lowerAll(detectors) : [],
      crackable: enriched ? !!rec.crackable : null,
      delta: lower(isReport ? rec.delta_status : rec.delta),
      triage: rec.triage || null,
    };
    // Free text: what the operator sees (query/fields.py free_text).
    var free = x.paths.slice();
    if (file) { if (x.ctx !== null) free.push(x.ctx); if (x.rule !== null) free.push(x.rule); }
    else if (type === "share") {
      var c = lower(rec.comment); if (c !== null) free.push(c);
      if (x.rule !== null) free.push(x.rule);
    }
    x.free = free;
    return x;
  }
  function buildIndex(records, opts) {
    var out = new Array(records.length);
    for (var i = 0; i < records.length; i++) out[i] = toQueryRecord(records[i], opts);
    return out;
  }

  /* ---- render */
  var WS = { " ": 1, "\t": 1, "\r": 1, "\n": 1 };
  var QUOTE_START = ["-", "=", "<", ">", '"'];
  function needsQuote(text) {
    if (text === "" || QUOTE_START.indexOf(text[0]) !== -1) return true;
    for (var i = 0; i < text.length; i++) { var c = text[i]; if (WS[c] || c === "|" || c === ":") return true; }
    return false;
  }
  /* text as one alternative that parses back to exactly text; throws an Error for
   * text that needs quoting but contains '"' (no escapes). */
  function quote(text) {
    if (!needsQuote(text)) return text;
    if (text.indexOf('"') !== -1) throw new Error("cannot express " + pyRepr(text) + " in a query: it needs quoting");
    return '"' + text + '"';
  }
  function renderAlternative(op, text) {
    return (op || "") + (text.indexOf('"') !== -1 ? text : quote(text));
  }
  var LOWER_KINDS = { "enum": 1, severity: 1, tier: 1, bool: 1 };
  function renderTerm(term) {
    var f = term.field ? FIELD_BY_NAME[term.field] : null, low = f && LOWER_KINDS[f.kind];
    var alts = term.alternatives.map(function (a) {
      return renderAlternative(a.op, low ? a.text.toLowerCase() : a.text);
    }).join("|");
    return (term.negated ? "-" : "") + (term.field ? term.field + ":" : "") + alts;
  }

  /* ---- scanner */
  function levenshtein(a, b) {
    a = Array.from(a); b = Array.from(b);
    var prev = [], j;
    for (j = 0; j <= b.length; j++) prev.push(j);
    for (var i = 1; i <= a.length; i++) {
      var cur = [i];
      for (j = 1; j <= b.length; j++)
        cur.push(Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] !== b[j - 1] ? 1 : 0)));
      prev = cur;
    }
    return prev[prev.length - 1];
  }
  function suggest(name) {
    var best = null, bestD = 0;
    FIELD_NAMES.concat(Object.keys(ALIASES)).forEach(function (c) {
      var d = levenshtein(name, c);
      if (d <= 2 && (best === null || d < bestD)) { best = c; bestD = d; }
    });
    return best;
  }
  function resolveField(name, position) {
    var key = name.toLowerCase();
    if (own(ALIASES, key)) key = ALIASES[key];
    if (own(FIELD_BY_NAME, key)) return key;
    var hint = suggest(name.toLowerCase());
    throw new QueryError("unknown field '" + name + "'" + (hint ? "; did you mean '" + hint + "'?" : "") +
      " (quote the term to search for text containing ':')", position);
  }
  function isAsciiLetter(c) { return c !== undefined && /^[A-Za-z]$/.test(c); }
  /* NAME: at i ([A-Za-z][A-Za-z_]+), as {name, end} or null. */
  function fieldPrefix(cs, i) {
    if (!isAsciiLetter(cs[i])) return null;
    var j = i + 1;
    while (j < cs.length && (isAsciiLetter(cs[j]) || cs[j] === "_")) j++;
    if (j - i < 2 || cs[j] !== ":") return null;
    return { name: cs.slice(i, j).join(""), end: j + 1 };
  }
  var OPS = [">=", "<=", ">", "<", "="];
  /* The terms of query: {field, negated, alternatives: [{op, text,
   * position}], position, end}; positions in code points. Throws QueryError. */
  function scan(query) {
    var cs = Array.from(query), n = cs.length, terms = [], i = 0;
    for (;;) {
      while (i < n && WS[cs[i]]) i++;
      if (i >= n) return terms;
      var start = i, negated = cs[i] === "-";
      if (negated) {
        i++;
        if (i >= n || WS[cs[i]]) throw new QueryError("'-' must be followed by a term", start);
      }
      var field = null, m = fieldPrefix(cs, i);
      if (m) { field = resolveField(m.name, i); i = m.end; }
      var alternatives = [];
      for (;;) {
        var altStart = i, op = null, text;
        if (field !== null) {
          for (var k = 0; k < OPS.length; k++) {
            var o = OPS[k];
            if (cs[i] === o[0] && (o.length === 1 || cs[i + 1] === o[1])) { op = o; break; }
          }
          if (op) i += op.length;
        }
        if (i < n && cs[i] === '"') {
          var close = cs.indexOf('"', i + 1);
          if (close < 0) throw new QueryError("unterminated quote", i);
          text = cs.slice(i + 1, close).join("");
          i = close + 1;
          if (i < n && !WS[cs[i]] && cs[i] !== "|") throw new QueryError("expected whitespace or '|' after a quote", i);
        } else {
          var j = i;
          while (j < n && !WS[cs[j]] && cs[j] !== "|") j++;
          text = cs.slice(i, j).join("");
          i = j;
        }
        if (text === "") {
          var what = field && !alternatives.length ? "value" : "alternative";
          throw new QueryError("empty " + what + (field ? " for '" + field + "'" : ""), altStart);
        }
        alternatives.push({ op: op, text: text, position: altStart });
        if (i < n && cs[i] === "|") { i++; continue; }
        break;
      }
      terms.push({ field: field, negated: negated, alternatives: alternatives, position: start, end: i });
    }
  }

  /* ---- compilation */
  function ValueError(message) { this.message = message; }
  function compare(op, x, lo, hi) {
    switch (op) {
      case ">": return x >= hi;
      case ">=": return x >= lo;
      case "<": return x < lo;
      case "<=": return x < hi;
      default: return lo <= x && x < hi;
    }
  }
  function textMatcher(op, text) {
    var value = text.toLowerCase();
    if (op === "=") return function (s) { return s === value; };
    if (hasWildcards(value)) return compileGlob(value);
    return function (s) { return s.indexOf(value) !== -1; };
  }
  function extMatcher(op, text) {
    var value = text.toLowerCase();
    value = "." + (value[0] === "." ? value.slice(1) : value);
    if (value === ".") throw new ValueError("an extension is needed");
    if (op !== "=" && hasWildcards(value)) return compileGlob(value);
    return function (s) { return s === value; };
  }
  function levelMatcher(op, text, levels) {
    var key = text.toLowerCase();
    if (!own(levels, key)) throw new ValueError("expected one of " + Object.keys(levels).join(", "));
    var level = levels[key];
    return function (x) { return compare(op, x, level, level + 1); };
  }
  function enumMatcher(text, values) {
    var key = text.toLowerCase();
    if (values.indexOf(key) === -1) throw new ValueError("expected one of " + values.join(", "));
    return function (x) { return x === key; };
  }
  function boolMatcher(text) {
    var key = text.toLowerCase();
    if (!own(BOOL_VALUES, key)) throw new ValueError("expected true, false, yes, no, 1 or 0");
    var want = BOOL_VALUES[key];
    return function (x) { return x === want; };
  }
  function numberMatcher(op, text) {
    if (!/^[0-9]+$/.test(text)) throw new ValueError("expected a whole number");
    var n = parseInt(text, 10);
    if (n > 100) throw new ValueError("scores range from 0 to 100");
    return function (x) { return compare(op, x, n, n + 1); };
  }
  /* Bytes a size value denotes (500, 4kb, 1.5MiB; 1024-based). Throws. */
  function parseSize(text) {
    var m = /^([0-9]+(?:\.[0-9]+)?)([a-z]*)$/.exec(text.toLowerCase());
    if (!m || !own(SIZE_UNITS, m[2]))
      throw new ValueError("expected a size such as 500, 4kb or 1.5mb (units b, kb, mb, gb, tb)");
    return parseFloat(m[1]) * SIZE_UNITS[m[2]];
  }
  function sizeMatcher(op, text) {
    var n = parseSize(text);
    switch (op) {
      case ">": return function (x) { return x > n; };
      case ">=": return function (x) { return x >= n; };
      case "<": return function (x) { return x < n; };
      case "<=": return function (x) { return x <= n; };
      default: return function (x) { return x === n; };
    }
  }

  var DATE = /^([0-9]{4})-([0-9]{2})-([0-9]{2})(?:[Tt ]([0-9]{2}):([0-9]{2})(?::([0-9]{2})(?:\.([0-9]{1,3}))?)?([Zz]|[+-][0-9]{2}:?[0-9]{2})?)?$/;
  var MIN_MS = -62135596800000;    /* 0001-01-01T00:00:00Z */
  var LIMIT_MS = 253402300800000;  /* 10000-01-01T00:00:00Z, not representable */
  function daysIn(y, m) {
    if (m === 2) return (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0 ? 29 : 28;
    return [4, 6, 9, 11].indexOf(m) !== -1 ? 30 : 31;
  }
  /* The UTC interval [start, end) of a date value, epoch ms. Throws. */
  function parseDate(text) {
    var m = DATE.exec(text);
    if (!m) throw new ValueError("expected a date such as 2024-01-31 or 2024-01-31T08:00Z");
    var y = +m[1], mo = +m[2], d = +m[3], h = m[4] === undefined ? 0 : +m[4], mi = m[5] === undefined ? 0 : +m[5];
    var s = m[6] === undefined ? 0 : +m[6], frac = m[7], offset = m[8], offMs = 0;
    if (offset && offset.toUpperCase() !== "Z") {
      var digits = offset.slice(1).replace(":", ""), oh = +digits.slice(0, 2), om = +digits.slice(2);
      if (oh > 23 || om > 59) throw new ValueError("offset " + offset + " out of range");
      offMs = (offset[0] === "-" ? -1 : 1) * (oh * 60 + om) * 60000;
    }
    var step = m[4] === undefined ? 86400000 : m[6] === undefined ? 60000 : frac === undefined ? 1000 : Math.pow(10, 3 - frac.length);
    // datetime()'s checks, in its order, with its messages.
    if (y < 1 || y > 9999) throw new ValueError("not a valid date: year " + y + " is out of range");
    if (mo < 1 || mo > 12) throw new ValueError("not a valid date: month must be in 1..12");
    if (d < 1 || d > daysIn(y, mo)) throw new ValueError("not a valid date: day is out of range for month");
    if (h > 23) throw new ValueError("not a valid date: hour must be in 0..23");
    if (mi > 59) throw new ValueError("not a valid date: minute must be in 0..59");
    if (s > 59) throw new ValueError("not a valid date: second must be in 0..59");
    var date = new Date(0);
    date.setUTCFullYear(y, mo - 1, d);  /* Date.UTC maps years 0-99 to 19xx */
    date.setUTCHours(h, mi, s, frac === undefined ? 0 : +(frac + "00").slice(0, 3));
    var start = date.getTime() - offMs, end = start + step;
    if (start < MIN_MS || end >= LIMIT_MS) throw new ValueError("date out of range (years 0001-9999 in UTC)");
    return [start, end];
  }
  function dateMatcher(op, text) {
    var r = parseDate(text);
    return function (x) { return compare(op, x, r[0], r[1]); };
  }
  function noWildcards(text) {
    if (hasWildcards(text)) throw new ValueError("wildcards are not allowed here");
  }
  function alternativeMatcher(f, alt) {
    var kind = f ? f.kind : "text";
    if (alt.op !== null && alt.op !== "=" && !ORDERED_KINDS[kind])
      throw new ValueError("'" + alt.op + "' only applies to ordered fields");
    if (kind === "text") return textMatcher(alt.op, alt.text);
    if (kind === "ext") return extMatcher(alt.op, alt.text);
    noWildcards(alt.text);
    switch (kind) {
      case "severity": return levelMatcher(alt.op, alt.text, SEVERITY_LEVEL_ORDERED);
      case "tier": return levelMatcher(alt.op, alt.text, TIER_LEVEL);
      case "enum": return enumMatcher(alt.text, f.values);
      case "bool": return boolMatcher(alt.text);
      case "number": return numberMatcher(alt.op, alt.text);
      case "size": return sizeMatcher(alt.op, alt.text);
      default: return dateMatcher(alt.op, alt.text);
    }
  }
  /* query/fields.py lists severity levels in enum order (Black first) in messages. */
  var SEVERITY_LEVEL_ORDERED = {};
  SEVERITY_VALUES.forEach(function (v) { SEVERITY_LEVEL_ORDERED[v] = SEVERITY_LEVEL[v]; });

  function freeText(x) { return x.free; }
  function compileTerm(term) {
    var f = term.field ? FIELD_BY_NAME[term.field] : null, matchers = [];
    term.alternatives.forEach(function (alt) {
      try { matchers.push(alternativeMatcher(f, alt)); }
      catch (e) {
        if (!(e instanceof ValueError)) throw e;
        throw new QueryError("invalid value " + pyRepr(alt.text) + " for " +
          (term.field ? "'" + term.field + "'" : "text") + ": " + e.message, alt.position);
      }
    });
    var get = f ? f.get : freeText, nm = matchers.length;
    function anyMatch(x, ctx) {
      var raw = get(x, ctx);
      if (raw === null || raw === undefined || raw === "") return false;
      if (Array.isArray(raw)) {
        for (var i = 0; i < raw.length; i++) {
          var v = raw[i];
          if (v === null || v === undefined || v === "") continue;
          for (var k = 0; k < nm; k++) if (matchers[k](v)) return true;
        }
        return false;
      }
      for (var j = 0; j < nm; j++) if (matchers[j](raw)) return true;
      return false;
    }
    var neg = term.negated;
    if (f && f.fileOnly) {
      return neg ? function (x, ctx) { return x.isFile && !anyMatch(x, ctx); }
        : function (x, ctx) { return x.isFile && anyMatch(x, ctx); };
    }
    // -rule:X is "a rule other than X" (query/fields.py QueryField.with_value).
    if (f && f.withValue && neg) {
      return function (x, ctx) { var v = f.get(x, ctx); return v !== null && v !== undefined && !anyMatch(x, ctx); };
    }
    return neg ? function (x, ctx) { return !anyMatch(x, ctx); } : anyMatch;
  }

  function Query(source, terms, predicates) {
    this.source = source;
    this.terms = terms;
    this.predicates = predicates;
    var req = [];
    terms.forEach(function (t) {
      var r = t.field ? FIELD_BY_NAME[t.field].requires : null;
      if (r && req.indexOf(r) === -1) req.push(r);
    });
    this.requires = req;
  }
  Query.prototype.matches = function (x, ctx) {
    var p = this.predicates;
    for (var i = 0; i < p.length; i++) if (!p[i](x, ctx)) return false;
    return true;
  };
  Query.prototype.filter = function (items, ctx) {
    var p = this.predicates, np = p.length, out = [];
    if (!np) return items.slice();
    outer: for (var i = 0; i < items.length; i++) {
      var x = items[i];
      for (var k = 0; k < np; k++) if (!p[k](x, ctx)) continue outer;
      out.push(x);
    }
    return out;
  };
  Query.prototype.toString = function () { return this.terms.map(renderTerm).join(" "); };
  Query.prototype.equals = function (other) { return other instanceof Query && other.toString() === this.toString(); };
  /* Whether rows of the delta's `gone` list (resolved/unverified baseline
   * findings) can match: the query has a delta: term, and a resolved or an
   * unverified probe passes every delta: term, negated ones included (`-delta:new`
   * selects gone findings in the CLI too). */
  Query.prototype.wantsGone = function () {
    var probe = [{ delta: "resolved" }, { delta: "unverified" }];
    var self = this, idx = [];
    this.terms.forEach(function (t, i) { if (t.field === "delta") idx.push(i); });
    if (!idx.length) return false;
    return probe.some(function (x) { return idx.every(function (i) { return self.predicates[i](x); }); });
  };
  Query.prototype.hasDelta = function () {
    return this.terms.some(function (t) { return t.field === "delta"; });
  };

  /* Throws QueryError on bad input. */
  function parse(query) {
    var terms = scan(String(query == null ? "" : query));
    return new Query(query, terms, terms.map(compileTerm));
  }
  /* {query, error}: never throws; error is {message, detail, position}. */
  function tryParse(query) {
    try { return { query: parse(query), error: null }; }
    catch (e) {
      if (e instanceof QueryError) return { query: null, error: e };
      throw e;
    }
  }

  /* The CLI's effective filter (SM.query, in canonical form), "" when there is
   * none or it does not parse here. Only findings matching it are embedded, so
   * app.js shows it as a label, never in the query bar. */
  function initialQuery(SM) {
    var q = SM && typeof SM.query === "string" ? SM.query : "";
    return q && tryParse(q).query ? q : "";
  }

  return {
    FIELD_NAMES: FIELD_NAMES, FIELDS: FIELDS, ALIASES: ALIASES, STATUSES: STATUSES,
    DELTA_VALUES: DELTA_VALUES, SEVERITY_VALUES: SEVERITY_VALUES, TIER_VALUES: TIER_VALUES,
    QueryError: QueryError, Query: Query,
    parse: parse, tryParse: tryParse, scan: scan, renderTerm: renderTerm, quote: quote,
    parseSize: parseSize, parseDate: parseDate, compileGlob: compileGlob, hasWildcards: hasWildcards,
    toQueryRecord: toQueryRecord, buildIndex: buildIndex, initialQuery: initialQuery,
    field: function (name) { return own(FIELD_BY_NAME, name) ? FIELD_BY_NAME[name] : null; },
  };
})();
if (typeof module !== "undefined" && module.exports) module.exports = SMQuery;
if (typeof globalThis !== "undefined") globalThis.SMQuery = SMQuery;
