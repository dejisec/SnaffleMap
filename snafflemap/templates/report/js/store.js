/* SM:store — triage state, persistence, sidecar, saved views */
var SMStore = (function () {
  var STATUSES = ["new", "triaged", "confirmed-loot", "false-positive", "reported"];

  /* ---- Triage sidecar snafflemap-triage/2
   * Format, validation and merge rules are specified in snafflemap/triage.py
   * (module docstring) and snafflemap/data/triage-sidecar.schema.json;
   * tests/conformance/sidecar_vectors.json is run against both implementations.
   * Keep the problem order identical to Python's: unknown keys, missing keys, then
   * each field in turn. */
  var SCHEMA = "snafflemap-triage/2";
  var SUPPRESSION_KINDS = ["rule", "path", "detector", "finding"];
  var FINDING_ID = /^[0-9a-f]{16}$/;
  var TIMESTAMP = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,6}))?(?:(Z)|([+-])([0-9]{2}):([0-9]{2}))$/;
  var ROOT_KEYS = ["schema", "report_id", "exported_at", "triage", "suppressions"];
  var ENTRY_KEYS = ["status", "starred", "notes", "updated_at"];
  var NOTE_KEYS = ["text", "at"], NOTE_OPTIONAL = ["by"];
  var SUPPRESSION_KEYS = ["kind", "value", "created_at"], SUPPRESSION_OPTIONAL = ["reason"];

  function daysInMonth(y, m) {
    if (m === 2) return (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0 ? 29 : 28;
    return [4, 6, 9, 11].indexOf(m) !== -1 ? 30 : 31;
  }
  /* Epoch milliseconds of a sidecar timestamp, or null if text is not one. */
  function parseTimestamp(text) {
    var m = typeof text === "string" ? TIMESTAMP.exec(text) : null;
    if (!m) return null;
    var y = +m[1], mo = +m[2], d = +m[3], h = +m[4], mi = +m[5], sec = +m[6];
    if (y < 1 || mo < 1 || mo > 12 || d < 1 || d > daysInMonth(y, mo) || h > 23 || mi > 59 || sec > 59) return null;
    var offset = 0;
    if (!m[8]) {
      var oh = +m[10], om = +m[11];
      if (oh > 23 || om > 59) return null;
      offset = (m[9] === "-" ? -1 : 1) * (oh * 60 + om) * 60000;
    }
    var ms = +((m[7] || "") + "000").slice(0, 3);
    var date = new Date(0);
    date.setUTCFullYear(y, mo - 1, d);  /* Date.UTC maps years 0-99 to 19xx */
    date.setUTCHours(h, mi, sec, ms);
    return date.getTime() - offset;
  }
  function jsonType(v) {
    if (v === null) return "null";
    if (Array.isArray(v)) return "array";
    return typeof v === "object" ? "object" : typeof v;
  }
  function isObject(v) { return jsonType(v) === "object"; }
  function has(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
  function quote(v) { return JSON.stringify(v); }

  function checker() {
    var problems = [];
    function fail(path, msg) { problems.push([path, msg]); }
    function object(v, path, required, optional) {
      if (!isObject(v)) { fail(path, "expected an object, got " + jsonType(v)); return null; }
      Object.keys(v).forEach(function (k) {
        if (required.indexOf(k) === -1 && (optional || []).indexOf(k) === -1) fail(path + "." + k, "unknown key");
      });
      required.forEach(function (k) { if (!has(v, k)) fail(path + "." + k, "missing"); });
      return v;
    }
    function string(o, k, path) {
      if (!has(o, k)) return null;
      var v = o[k];
      if (typeof v !== "string") { fail(path + "." + k, "expected a string, got " + jsonType(v)); return null; }
      if (!v) { fail(path + "." + k, "must not be empty"); return null; }
      if (!wellFormed(v, path + "." + k)) return null;
      return v;
    }
    /* No lone surrogate ("\ud800" in JSON): no output can encode one. */
    function wellFormed(v, path) {
      if (/\p{Cs}/u.test(v)) { fail(path, "must be well-formed Unicode (contains a lone surrogate)"); return false; }
      return true;
    }
    function timestamp(o, k, path) {
      if (has(o, k) && parseTimestamp(o[k]) === null)
        fail(path + "." + k, "expected a timestamp like 2026-01-31T09:30:00.000Z, got " + quote(o[k]));
    }
    function entry(v, path) {
      var e = object(v, path, ENTRY_KEYS);
      if (!e) return;
      if (has(e, "status") && STATUSES.indexOf(e.status) === -1)
        fail(path + ".status", "expected one of " + STATUSES.join(", ") + ", got " + quote(e.status));
      if (has(e, "starred") && typeof e.starred !== "boolean")
        fail(path + ".starred", "expected a boolean, got " + jsonType(e.starred));
      timestamp(e, "updated_at", path);
      var notes = has(e, "notes") ? e.notes : [];
      if (!Array.isArray(notes)) { fail(path + ".notes", "expected an array, got " + jsonType(notes)); return; }
      notes.forEach(function (raw, i) {
        var np = path + ".notes[" + i + "]", n = object(raw, np, NOTE_KEYS, NOTE_OPTIONAL);
        if (!n) return;
        if (has(n, "text") && typeof n.text !== "string") fail(np + ".text", "expected a string, got " + jsonType(n.text));
        else if (has(n, "text")) wellFormed(n.text, np + ".text");
        timestamp(n, "at", np);
        string(n, "by", np);
      });
    }
    function suppression(v, path) {
      var s = object(v, path, SUPPRESSION_KEYS, SUPPRESSION_OPTIONAL);
      if (!s) return;
      if (has(s, "kind") && SUPPRESSION_KINDS.indexOf(s.kind) === -1)
        fail(path + ".kind", "expected one of " + SUPPRESSION_KINDS.join(", ") + ", got " + quote(s.kind));
      var val = string(s, "value", path);
      if (s.kind === "finding" && val !== null && !FINDING_ID.test(val))
        fail(path + ".value", "expected a finding id (16 lower-case hex)");
      string(s, "reason", path);
      timestamp(s, "created_at", path);
    }
    return { problems: problems, fail: fail, object: object, string: string,
      timestamp: timestamp, entry: entry, suppression: suppression };
  }
  function keyPath(base, key) { return base + "[" + quote(key) + "]"; }

  /* Every defect of doc as [path, message] pairs; [] when it is valid. */
  function sidecarProblems(doc) {
    var c = checker(), d = c.object(doc, "$", ROOT_KEYS);
    if (!d) return c.problems;
    if (has(d, "schema") && d.schema !== SCHEMA) c.fail("$.schema", "expected '" + SCHEMA + "', got " + quote(d.schema));
    c.string(d, "report_id", "$");
    c.timestamp(d, "exported_at", "$");
    var triage = has(d, "triage") ? d.triage : {};
    if (!isObject(triage)) c.fail("$.triage", "expected an object, got " + jsonType(triage));
    else Object.keys(triage).forEach(function (fid) {
      var path = keyPath("$.triage", fid);
      if (!FINDING_ID.test(fid)) c.fail(path, "key is not a finding id (16 lower-case hex)");
      c.entry(triage[fid], path);
    });
    var supps = has(d, "suppressions") ? d.suppressions : [];
    if (!Array.isArray(supps)) c.fail("$.suppressions", "expected an array, got " + jsonType(supps));
    else supps.forEach(function (s, i) { c.suppression(s, "$.suppressions[" + i + "]"); });
    return c.problems;
  }
  function entryValid(fid, e) { var c = checker(); if (!FINDING_ID.test(fid)) return false; c.entry(e, "$"); return !c.problems.length; }
  function suppressionValid(s) { var c = checker(); c.suppression(s, "$"); return !c.problems.length; }
  /* {doc, problems}; doc is null unless it is valid. */
  function parseSidecar(text) {
    var data;
    try { data = JSON.parse(String(text).replace(/^\uFEFF/, "")); }
    catch (e) { return { doc: null, problems: [["$", "not JSON: " + e.message]] }; }
    var problems = sidecarProblems(data);
    return { doc: problems.length ? null : data, problems: problems };
  }

  function copyEntry(e) {
    return { status: e.status, starred: e.starred,
      notes: e.notes.map(function (n) { var c = {}; Object.keys(n).forEach(function (k) { c[k] = n[k]; }); return c; }),
      updated_at: e.updated_at };
  }
  /* Union of two notes lists: de-duplicated on (by, instant, text), stably ordered
   * by instant. */
  function mergeNotes(a, b) {
    var seen = {}, out = [];
    a.concat(b).forEach(function (n) {
      var at = parseTimestamp(n.at), k = (n.by || "") + "\u0000" + at + "\u0000" + n.text;
      if (!has(seen, k)) { seen[k] = 1; var c = {}; Object.keys(n).forEach(function (x) { c[x] = n[x]; }); out.push({ at: at, note: c }); }
    });
    out.sort(function (x, y) { return x.at - y.at; });
    return out.map(function (x) { return x.note; });
  }
  /* Union of two valid triage maps: the later updated_at (incoming on a
   * millisecond tie) supplies status/starred/updated_at; notes are unioned.
   * Neither input is modified. */
  function mergeTriage(base, incoming) {
    var out = {};
    /* A "__proto__" key would replace the map's prototype. */
    Object.keys(base || {}).forEach(function (k) { if (!dangerous(k)) out[k] = copyEntry(base[k]); });
    Object.keys(incoming || {}).forEach(function (fid) {
      if (dangerous(fid)) return;
      var cur = has(out, fid) ? out[fid] : null, inc = incoming[fid];
      if (!cur) { out[fid] = copyEntry(inc); return; }
      var winner = parseTimestamp(inc.updated_at) >= parseTimestamp(cur.updated_at) ? inc : cur;
      out[fid] = { status: winner.status, starred: winner.starred,
        notes: mergeNotes(cur.notes, inc.notes), updated_at: winner.updated_at };
    });
    return out;
  }
  /* The form of a suppression value that matching and de-duplication compare
   * (snafflemap/suppress.py): lower-cased, and for paths '/' as '\'. */
  function normaliseValue(kind, value) {
    var v = value.toLowerCase();
    return kind === "path" ? v.replace(/\//g, "\\") : v;
  }
  function suppressionKey(s) { return s.kind + "\u0000" + normaliseValue(s.kind, s.value); }

  /* Does the glob (* and ?) match the whole text? Compiled globs are kept, since
   * each suppression is matched against every finding. */
  var Query = typeof SMQuery !== "undefined" ? SMQuery : require("./query.js");
  var compiled = new Map();
  function globMatch(pattern, value) {
    var match = compiled.get(pattern);
    if (!match) {
      if (compiled.size > 4096) compiled.clear();
      match = Query.compileGlob(pattern);
      compiled.set(pattern, match);
    }
    return match(value);
  }
  /* A path suppression's glob; one ending in "\*" also matches the path it hangs
   * off (the share or directory itself). */
  function pathMatch(v, text) {
    return globMatch(v, text) || (v.slice(-2) === "\\*" && globMatch(v.slice(0, -2), text));
  }
  function matchSuppression(suppressions, subject) {
    var path = normaliseValue("path", subject.path || "");
    var server = subject.server_path ? normaliseValue("path", subject.server_path) : null;
    var detectors = (subject.detector_ids || []).map(function (d) { return d.toLowerCase(); });
    for (var i = 0; i < suppressions.length; i++) {
      var s = suppressions[i], v = normaliseValue(s.kind, s.value);
      if ((s.kind === "rule" && subject.rule_name != null && subject.rule_name.toLowerCase() === v) ||
          (s.kind === "path" && (pathMatch(v, path) || (server !== null && pathMatch(v, server)))) ||
          (s.kind === "detector" && detectors.indexOf(v) !== -1) ||
          (s.kind === "finding" && subject.finding_id === v)) return i;
    }
    return -1;
  }
  /* Union of two valid suppression lists, keeping the first duplicate. */
  function mergeSuppressions(base, incoming) {
    var seen = {}, out = [];
    (base || []).concat(incoming || []).forEach(function (s) {
      var k = suppressionKey(s);
      if (!has(seen, k)) { seen[k] = 1; var c = {}; Object.keys(s).forEach(function (x) { c[x] = s[x]; }); out.push(c); }
    });
    return out;
  }
  /* The sidecar of the current state: only entries an operator touched, and only
   * valid ones, so the CLI always accepts it. */
  function buildSidecar(reportId, triage, suppressions, now) {
    var t = {};
    Object.keys(triage || {}).forEach(function (fid) { if (entryValid(fid, triage[fid])) t[fid] = copyEntry(triage[fid]); });
    return { schema: SCHEMA, report_id: reportId, exported_at: (now || new Date()).toISOString(),
      triage: t, suppressions: mergeSuppressions([], (suppressions || []).filter(suppressionValid)) };
  }
  /* ---- Browser persistence
   * Everything an operator does is kept in localStorage, namespaced by the report
   * id (report_data.py: derived from the Snaffler logs' content):
   *   snafflemap-triage-<id>      triage map (sidecar entries)
   *   snafflemap-suppress-<id>    suppressions added in the browser
   *   snafflemap-tombstones-<id>  baked-in suppressions removed in the browser
   *   snafflemap-views-<id>       saved query views
   *   snafflemap-prefs-<id>       UI preferences (report scope, ...)
   *   snafflemap-reports          id -> {name, generated_at, saved_at}: lets a
   *   newer report of the same name offer to carry the older one's triage over
   *   (finding ids are stable across runs)
   *   snafflemap-operator / snafflemap-theme   global
   * Storage can be missing (sandboxed or opaque-origin viewers), throw on access,
   * or be full: safeStorage() never throws, falls back to memory when storage is
   * unusable, and every write reports whether it persisted, so the UI can say so
   * instead of losing work silently. */
  /* Never used as map keys. An array, not an object literal: in a literal
   * "__proto__": sets the prototype instead of a key. */
  var DANGEROUS_KEYS = ["__proto__", "constructor", "prototype"];
  function dangerous(k) { return DANGEROUS_KEYS.indexOf(k) !== -1; }

  /* A storage adapter over getBacking() (a Storage, e.g. () =>
   * window.localStorage). get(key) -> string|null; set(key, value) -> {ok, error};
   * remove(key); keys(); persistent: false when it is memory only. */
  function safeStorage(getBacking) {
    var backing = null, mem = Object.create(null), error = null;
    try { backing = getBacking ? getBacking() : null; if (backing) backing.getItem("snafflemap-probe"); }
    catch (e) { backing = null; error = e; }
    return {
      persistent: !!backing, error: error,
      get: function (key) {
        if (key in mem) return mem[key];
        if (!backing) return null;
        try { var v = backing.getItem(key); return typeof v === "string" ? v : null; } catch (e) { return null; }
      },
      set: function (key, value) {
        if (!backing) { mem[key] = value; return { ok: false, error: error || new Error("browser storage is unavailable") }; }
        try { backing.setItem(key, value); delete mem[key]; return { ok: true, error: null }; }
        catch (e) { mem[key] = value; return { ok: false, error: e }; }
      },
      remove: function (key) {
        delete mem[key];
        if (backing) try { backing.removeItem(key); } catch (e) { /* nothing to keep */ }
      },
      keys: function () {
        var out = Object.keys(mem);
        if (backing) try { for (var i = 0; i < backing.length; i++) { var k = backing.key(i); if (out.indexOf(k) === -1) out.push(k); } } catch (e) { /* none */ }
        return out;
      },
    };
  }
  /* Never throws; fallback for anything that is not JSON. */
  function readJSON(text, fallback) {
    if (typeof text !== "string") return fallback;
    try { return JSON.parse(text); } catch (e) { return fallback; }
  }
  /* A copy of a stored triage map with only valid entries (never a key that could
   * reach Object.prototype), and how many were dropped. */
  function cleanTriage(t) {
    var out = {}, dropped = 0;
    if (!isObject(t)) return { value: out, dropped: t == null ? 0 : 1 };
    Object.keys(t).forEach(function (fid) {
      if (!dangerous(fid) && entryValid(fid, t[fid])) out[fid] = copyEntry(t[fid]); else dropped++;
    });
    return { value: out, dropped: dropped };
  }
  function cleanSuppressions(list) {
    if (!Array.isArray(list)) return { value: [], dropped: list == null ? 0 : 1 };
    var ok = list.filter(suppressionValid);
    return { value: mergeSuppressions([], ok), dropped: list.length - ok.length };
  }
  function tombstoneValid(t) {
    return isObject(t) && SUPPRESSION_KINDS.indexOf(t.kind) !== -1 && typeof t.value === "string" && t.value !== "" &&
      parseTimestamp(t.removed_at) !== null && Object.keys(t).every(function (k) { return ["kind", "value", "removed_at"].indexOf(k) !== -1; });
  }
  function cleanTombstones(list) {
    if (!Array.isArray(list)) return { value: [], dropped: list == null ? 0 : 1 };
    var ok = list.filter(tombstoneValid);
    return { value: ok, dropped: list.length - ok.length };
  }
  function basicViews(list) {
    if (!Array.isArray(list)) return [];
    return list.filter(function (v) { return isObject(v) && typeof v.name === "string" && v.name.trim() && typeof v.q === "string"; })
      .map(function (v) { return { name: v.name, q: v.q }; });
  }
  /* A suppression that hides rec, of kind: rule, path (its logical path), share
   * (\\host\share\*, which hides the share too), host (\\host\*), detector (its
   * primary detector, or `detector` when given) or finding. null when rec has
   * nothing for that kind (a share has no rule, a local path no host). */
  function isUnc(rec) {
    return [rec.server_path, rec.logical_path, rec.path].some(function (p) { return typeof p === "string" && p.indexOf("\\\\") === 0; });
  }
  function suppressionFor(rec, kind, detector) {
    if (!rec) return null;
    switch (kind) {
      case "rule": return rec.type !== "dir" && rec.rule ? { kind: "rule", value: rec.rule } : null;
      case "path": return rec.logical_path || rec.path ? { kind: "path", value: rec.logical_path || rec.path } : null;
      /* Only for a UNC finding: a local path's host is the scanning host
       * (models.hostname), and \\host\* would never match C:\... */
      case "share": return isUnc(rec) && rec.host && rec.share ? { kind: "path", value: "\\\\" + rec.host + "\\" + rec.share + "\\*" } : null;
      case "host": return isUnc(rec) && rec.host ? { kind: "path", value: "\\\\" + rec.host + "\\*" } : null;
      case "detector": {
        var id = detector || (rec.detector_ids || [])[0];
        return id ? { kind: "detector", value: id } : null;
      }
      case "finding": return rec.id && FINDING_ID.test(rec.id) ? { kind: "finding", value: rec.id } : null;
      default: return null;
    }
  }

  /* The store of one report. opts: storage (a safeStorage; default localStorage),
   * now() -> Date, prompt(message, default), validViews(list), onSaveError(error)
   * (called on every failed write; the UI shows it). */
  function makeStore(SM, opts) {
    SM = isObject(SM) ? SM : {};
    opts = opts || {};
    var storage = opts.storage || safeStorage(function () { return typeof localStorage !== "undefined" ? localStorage : null; });
    var now = opts.now || function () { return new Date(); };
    var validViews = opts.validViews || basicViews;
    var id = typeof SM.report_id === "string" && SM.report_id ? SM.report_id : "report";
    var K = { tri: "snafflemap-triage-" + id, sup: "snafflemap-suppress-" + id, tomb: "snafflemap-tombstones-" + id,
      views: "snafflemap-views-" + id, prefs: "snafflemap-prefs-" + id, index: "snafflemap-reports",
      op: "snafflemap-operator", theme: "snafflemap-theme" };
    var DATA_KEYS = ["tri", "sup", "tomb", "views"];

    var baked = { triage: cleanTriage(SM.triage).value, suppressions: cleanSuppressions(SM.suppressions).value,
      views: validViews(basicViews(SM.views)) };
    var rawTri = storage.get(K.tri), rawSup = storage.get(K.sup), rawTomb = storage.get(K.tomb), rawViews = storage.get(K.views);
    var lt = cleanTriage(readJSON(rawTri, rawTri == null ? null : "corrupt"));
    var ls = cleanSuppressions(readJSON(rawSup, rawSup == null ? null : "corrupt"));
    var lb = cleanTombstones(readJSON(rawTomb, rawTomb == null ? null : "corrupt"));
    var lvRaw = readJSON(rawViews, null), lv = rawViews == null ? null : validViews(basicViews(lvRaw));
    /* A stored triage entry that only repeats the file's own (an older save wrote
     * the merged map) is not local state. */
    function sameAsBaked(fid, e) {
      return has(baked.triage, fid) && JSON.stringify(copyEntry(e)) === JSON.stringify(copyEntry(baked.triage[fid]));
    }
    var loaded = { triage: Object.keys(lt.value).filter(function (fid) { return !sameAsBaked(fid, lt.value[fid]); }).length, suppressions: ls.value.length, tombstones: lb.value.length,
      views: lv ? lv.length : 0, dropped: lt.dropped + ls.dropped + lb.dropped +
        (rawViews != null && !Array.isArray(lvRaw) ? 1 : 0), persistent: storage.persistent };
    loaded.any = loaded.triage + loaded.suppressions + loaded.tombstones + loaded.views > 0;

    var state = { reportId: id, triage: null, suppressions: null, tombstones: lb.value, views: null, saveError: null };
    function tombKeys() { var o = {}; state.tombstones.forEach(function (t) { o[suppressionKey(t)] = 1; }); return o; }
    function compose() {
      var dead = tombKeys();
      state.triage = mergeTriage(baked.triage, lt.value);
      state.suppressions = mergeSuppressions(baked.suppressions.filter(function (s) { return !has(dead, suppressionKey(s)); }), ls.value);
      state.views = lv !== null ? lv : baked.views.slice();
    }
    compose();

    var version = 0, cache = { version: -1, map: null };
    var batching = 0, pending = {};
    function serialise(part) {
      switch (part) {
        case "tri": {
          /* Only what differs from the file. */
          var local = {};
          Object.keys(state.triage).forEach(function (fid) {
            if (!sameAsBaked(fid, state.triage[fid])) local[fid] = state.triage[fid];
          });
          return JSON.stringify(local);
        }
        case "sup": {
          /* Only what the browser added. */
          var bakedKeys = {}; baked.suppressions.forEach(function (s) { bakedKeys[suppressionKey(s)] = 1; });
          return JSON.stringify(state.suppressions.filter(function (s) { return !has(bakedKeys, suppressionKey(s)); }));
        }
        case "tomb": return JSON.stringify(state.tombstones);
        case "views": return JSON.stringify(state.views);
      }
      return null;
    }
    /* Write the parts given (default: all) unless inside batch(). Returns {ok,
     * error}; a failure is kept in state.saveError and reported. */
    function save(parts) {
      (parts || DATA_KEYS).forEach(function (p) { pending[p] = 1; });
      if (batching) return { ok: true, error: null };
      var result = { ok: true, error: null };
      Object.keys(pending).forEach(function (p) {
        var r = storage.set(K[p], serialise(p));
        if (!r.ok && result.ok) result = r;
      });
      pending = {};
      if (result.ok) registerReport();
      state.saveError = result.ok ? null : result.error;
      if (!result.ok && opts.onSaveError) opts.onSaveError(result.error);
      return result;
    }
    function batch(fn) {
      batching++;
      try { fn(); } finally { batching--; }
      return batching ? { ok: true, error: null } : save([]);
    }
    function registerReport() {
      var idx = readJSON(storage.get(K.index), {});
      if (!isObject(idx)) idx = {};
      var cur = isObject(idx[id]) ? idx[id] : null;
      var name = typeof SM.report_name === "string" ? SM.report_name : "";
      if (cur && cur.name === name) return;
      if (dangerous(id)) return;
      idx[id] = { name: name, generated_at: typeof SM.generated_at === "string" ? SM.generated_at : "" };
      storage.set(K.index, JSON.stringify(idx));
    }
    /* Earlier reports of the same name with triage in this browser: [{id,
     * generated_at, entries}], newest first (a new scan of the same engagement has
     * new logs, hence a new id). */
    function siblings() {
      var idx = readJSON(storage.get(K.index), {}), name = SM.report_name;
      if (!isObject(idx) || typeof name !== "string" || !name) return [];
      return Object.keys(idx).filter(function (other) {
        return other !== id && !dangerous(other) && isObject(idx[other]) && idx[other].name === name;
      }).map(function (other) {
        var t = cleanTriage(readJSON(storage.get("snafflemap-triage-" + other), null)).value;
        return { id: other, generated_at: String(idx[other].generated_at || ""), entries: Object.keys(t).length };
      }).filter(function (s) { return s.entries > 0; })
        .sort(function (a, b) { return a.generated_at < b.generated_at ? 1 : a.generated_at > b.generated_at ? -1 : 0; });
    }
    /* Merge incoming suppressions (sidecar import, carry-over) and save: one that
     * matches a tombstone brings the baked-in suppression back, so the tombstone
     * goes, as for addSuppression(). */
    function importSuppressions(list) {
      var incoming = (list || []).filter(suppressionValid), keys = {};
      incoming.forEach(function (x) { keys[suppressionKey(x)] = 1; });
      state.tombstones = state.tombstones.filter(function (t) { return !has(keys, suppressionKey(t)); });
      state.suppressions = mergeSuppressions(state.suppressions, incoming);
      version++;
      return save(["sup", "tomb"]);
    }
    /* Merge another report's browser triage and suppressions into this one. */
    function carryOver(other) {
      var t = cleanTriage(readJSON(storage.get("snafflemap-triage-" + other), null)).value;
      var s = cleanSuppressions(readJSON(storage.get("snafflemap-suppress-" + other), null)).value;
      state.triage = mergeTriage(state.triage, t);
      var r = batch(function () { importSuppressions(s); save(["tri"]); });
      return { triage: Object.keys(t).length, suppressions: s.length, ok: r.ok };
    }
    /* Drop this report's browser state: back to what the file holds. */
    function forgetLocal() {
      DATA_KEYS.forEach(function (p) { storage.remove(K[p]); });
      lt = { value: {} }; ls = { value: [] }; lv = null; state.tombstones = [];
      compose(); version++;
    }

    function operator() {
      var n = storage.get(K.op);
      if (!n) {
        var ask = opts.prompt || (typeof window !== "undefined" && window.prompt ? function (m, d) { return window.prompt(m, d); } : null);
        n = String((ask && ask("Your initials (for triage attribution):", "operator")) || "operator").trim() || "operator";
        storage.set(K.op, n);
      }
      return n;
    }
    function theme() { var t = storage.get(K.theme); return t === "light" || t === "dark" ? t : null; }
    function setTheme(t) { return storage.set(K.theme, t === "light" ? "light" : "dark"); }
    function prefs() { var p = readJSON(storage.get(K.prefs), {}); return isObject(p) ? p : {}; }
    function pref(name, fallback) {
      var p = prefs(), v = has(p, name) ? p[name] : undefined;
      return v === undefined || (fallback !== undefined && v !== null && typeof v !== typeof fallback) ? fallback : v;
    }
    function setPref(name, value) {
      if (dangerous(name)) return { ok: false, error: new Error("bad preference name") };
      var p = prefs(); p[name] = value; return storage.set(K.prefs, JSON.stringify(p));
    }

    /* Read-only: viewing a finding must not create (and export) a triage entry. */
    function entry(fid) {
      return has(state.triage, fid) ? state.triage[fid] : { status: "new", starred: false, notes: [] };
    }
    function idList(ids) {
      return (Array.isArray(ids) ? ids : [ids]).filter(function (fid) { return typeof fid === "string" && !dangerous(fid); });
    }
    function mutate(ids, change) {
      var stamp = now().toISOString();
      idList(ids).forEach(function (fid) {
        var e = has(state.triage, fid) ? state.triage[fid] : (state.triage[fid] = { status: "new", starred: false, notes: [] });
        change(e, stamp); e.updated_at = stamp;
      });
      return save(["tri"]);
    }
    /* What undo() takes back: status and star changes of this page view, oldest
     * first. Each is {field, changes: [{id, from, to}]}. */
    var undoable = [], UNDO_MAX = 200;
    function change(ids, field, value) {
      var changes = [];
      idList(ids).forEach(function (fid) {
        var from = entry(fid)[field];
        if (from !== value) changes.push({ id: fid, from: from, to: value });
      });
      var step = changes.length ? { field: field, changes: changes } : null;
      if (step) { undoable.push(step); if (undoable.length > UNDO_MAX) undoable.shift(); }
      var saved = mutate(ids, function (e) { e[field] = value; });
      return { ok: saved.ok, error: saved.error, step: step };
    }
    function setStatus(ids, status) {
      if (STATUSES.indexOf(status) === -1) return { ok: false, error: new Error("unknown status " + status) };
      return change(ids, "status", status);
    }
    function setStar(ids, on) { return change(ids, "starred", !!on); }
    /* Take back the last status or star change, or the given one (the step that
     * setStatus or setStar returned): {field, ids}, or null when there is none. The old value is written as a new change, with a new updated_at, so a
     * merge with an exported file does not bring the undone one back. An entry
     * changed since by other means (an import) is left alone. */
    function undo(step) {
      if (step && undoable.indexOf(step) === -1) return null;
      while (undoable.length) {
        var last = undoable.splice(step ? undoable.indexOf(step) : -1, 1)[0], field = last.field, back = Object.create(null);
        var ids = last.changes.filter(function (c) { return entry(c.id)[field] === c.to; })
          .map(function (c) { back[c.id] = c.from; return c.id; });
        if (!ids.length) { if (step) return null; continue; }
        batch(function () { ids.forEach(function (fid) { mutate(fid, function (e) { e[field] = back[fid]; }); }); });
        return { field: field, ids: ids };
      }
      return null;
    }
    function toggleStar(fid) { return setStar(fid, !entry(fid).starred); }
    function addNote(ids, text) {
      var by = operator();
      return mutate(ids, function (e, stamp) { e.notes.push({ text: String(text), at: stamp, by: by }); });
    }

    function addSuppression(kind, value, reason) {
      var s = { kind: kind, value: value, created_at: now().toISOString() };
      if (reason) s.reason = String(reason);
      if (!suppressionValid(s)) return null;
      var key = suppressionKey(s);
      state.tombstones = state.tombstones.filter(function (t) { return suppressionKey(t) !== key; });
      state.suppressions = mergeSuppressions(state.suppressions, [s]);
      version++;
      save(["sup", "tomb"]);
      return s;
    }
    function suppressRule(rule) { return addSuppression("rule", rule); }
    /* One baked into the file gets a tombstone so the removal survives a reload. */
    function removeSuppression(kind, value) {
      var key = suppressionKey({ kind: kind, value: String(value) });
      var before = state.suppressions.length;
      state.suppressions = state.suppressions.filter(function (s) { return suppressionKey(s) !== key; });
      var inFile = baked.suppressions.filter(function (s) { return suppressionKey(s) === key; })[0];
      if (inFile && !state.tombstones.some(function (t) { return suppressionKey(t) === key; }))
        state.tombstones.push({ kind: inFile.kind, value: inFile.value, removed_at: now().toISOString() });
      version++;
      save(["sup", "tomb"]);
      return state.suppressions.length !== before;
    }
    function isBaked(s) { var key = suppressionKey(s); return baked.suppressions.some(function (b) { return suppressionKey(b) === key; }); }
    /* The suppression hiding rec (a report record), or null. Memoised per record
     * object until the suppressions change. */
    function suppressionOf(rec) {
      if (cache.version !== version) cache = { version: version, map: typeof WeakMap === "function" ? new WeakMap() : null };
      var hit = cache.map ? cache.map.get(rec) : undefined;
      if (hit !== undefined) return hit;
      var i = matchSuppression(state.suppressions, {
        rule_name: rec.type !== "dir" && rec.rule ? rec.rule : null, path: rec.logical_path || rec.path,
        server_path: rec.server_path || null, finding_id: rec.id, detector_ids: rec.detector_ids || [] });
      hit = i === -1 ? null : state.suppressions[i];
      if (cache.map) cache.map.set(rec, hit);
      return hit;
    }
    function isSuppressed(rec) { return suppressionOf(rec) !== null; }
    /* Bumped whenever the suppressions change (callers cache by it). */
    function suppressionVersion() { return version; }
    /* After a caller replaced state.suppressions (sidecar import). */
    function suppressionsChanged() { version++; }

    return { K: K, state: state, loaded: loaded, storage: storage, baked: baked,
      save: save, batch: batch, entry: entry, operator: operator,
      theme: theme, setTheme: setTheme, pref: pref, setPref: setPref,
      siblings: siblings, carryOver: carryOver, forgetLocal: forgetLocal, importSuppressions: importSuppressions,
      setStatus: setStatus, setStar: setStar, undo: undo, toggleStar: toggleStar, addNote: addNote,
      addSuppression: addSuppression, suppressRule: suppressRule, removeSuppression: removeSuppression,
      isBaked: isBaked, suppressionOf: suppressionOf, isSuppressed: isSuppressed,
      suppressionVersion: suppressionVersion, suppressionsChanged: suppressionsChanged };
  }
  function makeBrowserStore(SM, opts) { return makeStore(SM, opts); }

  return { STATUSES: STATUSES, SCHEMA: SCHEMA, SUPPRESSION_KINDS: SUPPRESSION_KINDS,
    parseTimestamp: parseTimestamp, sidecarProblems: sidecarProblems, parseSidecar: parseSidecar,
    mergeNotes: mergeNotes, mergeTriage: mergeTriage, normaliseValue: normaliseValue,
    mergeSuppressions: mergeSuppressions, buildSidecar: buildSidecar,
    globMatch: globMatch, matchSuppression: matchSuppression, suppressionFor: suppressionFor,
    safeStorage: safeStorage, makeStore: makeStore, makeBrowserStore: makeBrowserStore };
})();
if (typeof module !== "undefined" && module.exports) module.exports = SMStore;
if (typeof globalThis !== "undefined") globalThis.SMStore = SMStore;
