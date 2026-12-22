/* SM:view — the report's view logic that needs no DOM (pure;
 * tests/js/view.test.js)
 *
 * The list shows rows, not findings. A row is {key, ids, rec, hits}: `rec` is
 * the record the row displays and sorts by, `ids` the finding ids a triage
 * action on the row changes and `hits` the findings behind it. A finding is one
 * row; in "one row per file" mode every rule hit on the same file (the record's
 * `group`) is one row, and triage on it applies to all of them. */
var SMView = (function () {
  "use strict";
  var Sort = typeof SMSort !== "undefined" ? SMSort : require("./sortgroup.js");
  var Facets = typeof SMFacets !== "undefined" ? SMFacets : require("./facets.js");
  var SEV_ORDER = ["Black", "Red", "Yellow", "Green", "Gray"];
  function sevRank(s) { var i = SEV_ORDER.indexOf(s); return i === -1 ? 9 : i; }
  function own(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }

  /* ---- keyboard */
  var NON_TEXT_INPUTS = ["checkbox", "radio", "button", "submit", "reset", "range", "color", "file", "image"];
  /* Does target take typed text (where every key belongs to it)? Checkboxes and
   * buttons do not: shortcuts keep working after clicking one. */
  function isTextTarget(t) {
    if (!t) return false;
    if (t.isContentEditable) return true;
    var tag = String(t.tagName || "").toUpperCase();
    if (tag === "TEXTAREA" || tag === "SELECT") return true;
    if (tag !== "INPUT") return false;
    return NON_TEXT_INPUTS.indexOf(String(t.type || "text").toLowerCase()) === -1;
  }
  var KEYS = { "/": "focus-query", f: "toggle-rail", j: "next", ArrowDown: "next", k: "prev", ArrowUp: "prev",
    s: "star", x: "select", u: "undo", Escape: "escape", "?": "help", Enter: "open" };
  /* The action of a keydown event, or null when the key is not ours: any
   * Ctrl/Cmd/Alt combination is the browser's, and in a text field only Escape is
   * ours (it leaves the field). */
  function shortcut(ev) {
    if (!ev || ev.ctrlKey || ev.metaKey || ev.altKey || ev.isComposing) return null;
    var key = ev.key;
    if (isTextTarget(ev.target)) return key === "Escape" ? "blur" : null;
    if (key >= "1" && key <= "5" && key.length === 1) return "status:" + key;
    if (ev.target && String(ev.target.tagName || "").toUpperCase() === "BUTTON" && key === "Enter") return null;
    return own(KEYS, key) ? KEYS[key] : null;
  }
  var SHORTCUTS = [["/", "focus the query bar"], ["f", "open or close the filter rail"],
    ["j / ↓", "next finding"], ["k / ↑", "previous finding"], ["Enter", "open the selected finding"],
    ["s", "star or unstar"], ["x", "select for a bulk action"], ["1-5", "status: New, Triaged, Loot, False positive, Reported; then the next finding (an option at the end of the filters)"],
    ["u", "undo the last status or star change"],
    ["Shift", "held while clicking a column header: add the column to the sort, then reverse it, then take it out"],
    ["Esc", "leave a field, close the detail pane or the rail"], ["?", "this help"]];
  /* What Snaffler's levels mean (ShareFinder.cs, ShareClassifier.cs,
     FileResult.cs); shown in the help dialog. */
  var SEV_LEGEND = [["Black", "file: the rule's triage; share: a share rule hit (C$, ADMIN$...)"],
    ["Red", "file: the rule's triage; share: a share rule hit"],
    ["Yellow", "file: the rule's triage; share: a share rule hit (e.g. KeepSCCMShares)"],
    ["Green", "file: the rule's triage; share: readable, logged for every readable share whatever -b is"],
    ["Gray", "file: custom rules only (no default rule uses it); share: access denied, logged only with LogDeniedShares"]];

  /* ---- windowing */
  /* The rows [start, end) a viewport shows at scrollTop, with overscan. */
  function windowRange(scrollTop, height, rowH, count, overscan) {
    rowH = rowH > 0 ? rowH : 30; overscan = overscan == null ? 8 : overscan;
    var start = Math.max(0, Math.floor(Math.max(0, scrollTop) / rowH) - overscan);
    var end = Math.min(count, Math.ceil((Math.max(0, scrollTop) + Math.max(0, height)) / rowH) + overscan);
    return { start: Math.min(start, count), end: Math.max(end, Math.min(start, count)) };
  }
  /* The scrollTop that brings row index into a viewport, or null if it is already
   * fully visible. headH: sticky header height inside the viewport. */
  function scrollFor(index, scrollTop, height, rowH, headH) {
    headH = headH || 0;
    var top = index * rowH, bottom = top + rowH, visible = height - headH;
    if (top < scrollTop) return top;
    if (bottom > scrollTop + visible) return bottom - visible;
    return null;
  }

  /* Runs fn ms after the last call; .flush() runs a pending call now, .cancel()
   * drops it. */
  function debounce(fn, ms, timers) {
    /* Wrapped: called as timers.set(), a browser's setTimeout throws "Illegal
     * invocation" (its `this` must be the window). */
    timers = timers || { set: function (f, t) { return setTimeout(f, t); }, clear: function (h) { clearTimeout(h); } };
    var handle = null, args = null;
    function run() { handle = null; var a = args; args = null; fn.apply(null, a || []); }
    function d() { args = Array.prototype.slice.call(arguments); if (handle !== null) timers.clear(handle); handle = timers.set(run, ms); }
    d.flush = function () { if (handle !== null) { timers.clear(handle); run(); } };
    d.cancel = function () { if (handle !== null) timers.clear(handle); handle = null; args = null; };
    d.pending = function () { return handle !== null; };
    return d;
  }

  /* The names of the statuses, everywhere the report shows one; queries and files
   * use the values. */
  var STATUS_LABEL = { "new": "New", triaged: "Triaged", "confirmed-loot": "Loot", "false-positive": "False positive", reported: "Reported", mixed: "Mixed" };

  /* ---- rows */
  function single(rec) { return { key: rec.id, ids: [rec.id], rec: rec, hits: [rec], shown: [rec] }; }
  /* The hit a file is judged by: the worst severity, then the highest score. */
  function bestHit(hits) {
    return hits.reduce(function (a, b) {
      var d = sevRank(b.severity) - sevRank(a.severity);
      return d < 0 || (d === 0 && b.score > a.score) ? b : a;
    });
  }
  /* One file's row. hits: all its findings; shown: those not suppressed (all of
   * them when all are, or when showSuppressed); rec: the best one shown, whose
   * severity, score and place in the order are the row's; ids: what triaging the
   * row changes, never a suppressed finding unless all are. */
  function fileRow(hits, opts) {
    var active = hits.filter(function (h) { return !(opts.isSuppressed && opts.isSuppressed(h)); });
    if (!active.length) active = hits;
    var shown = opts.showSuppressed ? hits : active;
    return { key: "file:" + hits[0].group, ids: active.map(function (h) { return h.id; }), rec: bestHit(shown), hits: hits, shown: shown, file: true };
  }
  /* Records -> rows, sorted by opts.keys. opts.byFile: one row per file, holding
   * all its findings (opts.byGroup), whichever of them the query matched. */
  function toRows(recs, opts) {
    var rows = [], seen = Object.create(null), at = Object.create(null);
    recs.forEach(function (rec) {
      if (!opts.byFile || rec.type !== "file" || !rec.group || rec.gone) { rows.push(single(rec)); return; }
      if (seen[rec.group]) return;
      seen[rec.group] = true;
      rows.push(fileRow((opts.byGroup && opts.byGroup[rec.group]) || [rec], opts));
    });
    rows.forEach(function (r) { at[r.rec.id] = r; });
    return Sort.sortFindings(rows.map(function (r) { return r.rec; }), opts.keys).map(function (rec) { return at[rec.id]; });
  }
  function rowRules(row) {
    var out = [];
    [row.rec].concat(row.shown).forEach(function (h) { if (h.rule && out.indexOf(h.rule) === -1) out.push(h.rule); });
    return out;
  }
  /* The DNS domain every host name in recs shares (".corp.local"), or "": it says
   * nothing in a list where it is always the same, so the list leaves it out. A
   * host without a domain, or an IP address, does not share one. */
  function commonDomain(recs) {
    var common = null;
    for (var i = 0; i < recs.length; i++) {
      var h = String(recs[i].host || "").toLowerCase(), dot = h.indexOf(".");
      if (!h) continue;
      if (dot < 1 || /^[\d.]+$/.test(h) || h.indexOf(":") !== -1) return "";
      var domain = h.slice(dot);
      if (common === null) common = domain; else if (common !== domain) return "";
    }
    return common || "";
  }
  /* Where a record lives, without its own name: {head, tail}. The tail is the last
   * folder, which stays readable when the head is cut short. */
  function location(rec, domain) {
    var p = String(rec.logical_path || rec.path || "");
    var unc = p.slice(0, 2) === "\\\\";
    if (unc) p = p.slice(2);
    p = p.replace(/[\\/]+$/, "");
    var cut = Math.max(p.lastIndexOf("\\"), p.lastIndexOf("/"));
    p = cut === -1 ? "" : p.slice(0, cut);
    if (unc && domain) {
      var end = p.indexOf("\\"), host = end === -1 ? p : p.slice(0, end);
      if (host.toLowerCase().slice(-domain.length) === domain) p = host.slice(0, -domain.length) + (end === -1 ? "" : p.slice(end));
    }
    cut = Math.max(p.lastIndexOf("\\"), p.lastIndexOf("/"));
    return cut < 1 ? { head: p, tail: "" } : { head: p.slice(0, cut), tail: p.slice(cut) };
  }
  /* Rows -> display lines for the windowed list: with groupBy, group headers
   * {head: true, key, label, count} between the rows (ordered by
   * SMSort.groupFindings), else the rows as they are. order: the group names of the
   * last call, added to here. Groups keep that order, so triage, which makes them
   * smaller, does not make them change places. */
  function displayLines(rows, groupBy, order) {
    if (!groupBy) return rows;
    var byKey = Object.create(null);
    rows.forEach(function (r) { byKey[r.rec.id] = r; });
    var groups = Sort.groupFindings(rows.map(function (r) { return r.rec; }), groupBy, []);
    if (order && groupBy !== "severity") {
      var place = function (g) { return order.indexOf(g.key.toLowerCase()); };
      groups.forEach(function (g) { if (place(g) === -1) order.push(g.key.toLowerCase()); });
      groups.sort(function (a, b) { return place(a) - place(b); });
    }
    var index = Object.create(null);
    rows.forEach(function (r, i) { index[r.rec.id] = i; });
    var lines = [];
    groups.forEach(function (g) {
      lines.push({ head: true, key: "group:" + g.key, label: g.label, count: g.items.length });
      g.items.slice().sort(function (a, b) { return index[a.id] - index[b.id]; })
        .forEach(function (rec) { lines.push(byKey[rec.id]); });
    });
    return lines;
  }

  /* ---- selection */
  /* selection ({rowKey: true}) without the rows that are no longer shown. */
  function pruneSelection(selection, rows) {
    var shown = Object.create(null), out = {};
    rows.forEach(function (r) { if (!r.head) shown[r.key] = 1; });
    Object.keys(selection || {}).forEach(function (k) { if (selection[k] && shown[k]) out[k] = true; });
    return out;
  }
  /* The finding ids a bulk action changes: those of the selected rows that are
   * shown, minus suppressed findings. */
  function bulkIds(selection, rows, isSuppressed) {
    var out = [], seen = Object.create(null);
    rows.forEach(function (r) {
      if (r.head || !selection[r.key]) return;
      r.hits.forEach(function (h) {
        if (seen[h.id] || (isSuppressed && isSuppressed(h))) return;
        seen[h.id] = 1; out.push(h.id);
      });
    });
    return out;
  }
  /* Keys of rows between a and b (inclusive) in display order: shift-click. */
  function rangeKeys(rows, a, b) {
    var keys = rows.filter(function (r) { return !r.head; }).map(function (r) { return r.key; });
    var i = keys.indexOf(a), j = keys.indexOf(b);
    if (i === -1 || j === -1) return j === -1 ? [] : [b];
    return keys.slice(Math.min(i, j), Math.max(i, j) + 1);
  }
  /* The hits' common triage status, or "mixed". */
  function rowStatus(row, entryOf) {
    var s = null;
    for (var i = 0; i < row.ids.length; i++) {
      var st = entryOf(row.ids[i]).status;
      if (s === null) s = st; else if (s !== st) return "mixed";
    }
    return s || "new";
  }
  function rowStarred(row, entryOf) {
    return row.ids.length > 0 && row.ids.every(function (id) { return !!entryOf(id).starred; });
  }

  /* How far the triage is: {done, total} rows of recs, a row being reviewed when
   * none of its findings is still new. */
  function progress(recs, byFile, entryOf) {
    var open = Object.create(null), total = 0, left = 0;
    recs.forEach(function (r) {
      var key = byFile && r.type === "file" && r.group ? "f" + r.group : "i" + r.id;
      if (!(key in open)) { open[key] = false; total++; }
      if (!open[key] && entryOf(r.id).status === "new") { open[key] = true; left++; }
    });
    return { done: total - left, total: total };
  }

  /* ---- save as HTML */
  /* JSON safe inside <script type="application/json"> (report.py
   * _json_for_script): no <, >, & and no U+2028/2029 left raw. */
  function jsonForScript(obj) {
    return JSON.stringify(obj).replace(/[<>&\u2028\u2029]/g, function (c) {
      return "\\u" + ("000" + c.charCodeAt(0).toString(16)).slice(-4);
    });
  }
  var DATA_OPEN = /<script id="sm-data" type="application\/json">/;
  /* html (the page as served, captured before the app touched the DOM) with its
   * sm-data replaced by data. The application script is left byte for byte, so the
   * CSP hash still allows it. */
  function withData(html, data) {
    var m = DATA_OPEN.exec(html);
    if (!m) throw new Error("the page has no sm-data element");
    var start = m.index + m[0].length, end = html.indexOf("</script>", start);
    if (end === -1) throw new Error("the sm-data element is not closed");
    return html.slice(0, start) + jsonForScript(data) + html.slice(end);
  }
  /* The original data, with the browser's triage, suppressions and views in place
   * of the baked ones. */
  function savedData(SM, state, savedAt) {
    var out = {};
    Object.keys(SM || {}).forEach(function (k) { out[k] = SM[k]; });
    out.triage = state.triage;
    out.suppressions = state.suppressions;
    out.views = state.views;
    out.saved_at = savedAt;
    return out;
  }
  function pad(n) { return (n < 10 ? "0" : "") + n; }
  /* snafflemap-<report name>-<YYYYMMDD-HHMM>.html, the name made safe. */
  function saveFileName(name, date) {
    var safe = String(name || "report").replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^[._]+/, "").slice(0, 80) || "report";
    var d = date || new Date();
    return "snafflemap-" + safe + "-" + d.getUTCFullYear() + pad(d.getUTCMonth() + 1) + pad(d.getUTCDate()) +
      "-" + pad(d.getUTCHours()) + pad(d.getUTCMinutes()) + ".html";
  }

  /* ---- navigation */
  /* j/k: the line index to select from the selected key. When the selected row has
   * just left the list (a status change under `status:new`, a suppression),
   * `remembered` is the index it had: "next" is the row that slid into its place
   * and "prev" the one before it, so the operator keeps their place in a triage
   * queue. Group headers are skipped. -1: no move. */
  function moveIndex(lines, key, remembered, delta) {
    var n = lines.length, i = -1;
    if (!n) return -1;
    for (var k = 0; k < n; k++) if (!lines[k].head && lines[k].key === key) { i = k; break; }
    var j;
    if (i !== -1) j = i + delta;
    else if (remembered != null && remembered >= 0) j = delta > 0 ? Math.min(remembered, n - 1) : Math.min(remembered, n) - 1;
    else j = delta > 0 ? 0 : n - 1;
    while (j >= 0 && j < n && lines[j].head) j += delta > 0 ? 1 : -1;
    return j >= 0 && j < n ? j : -1;
  }

  /* ---- report */
  /* What the Report view prints: the current query's findings (scope "filtered")
   * or every finding (scope "all"), never suppressed ones, without false positives
   * unless includeFP; grouped by severity. opts: {filtered, all, scope, includeFP,
   * entryOf, isSuppressed}. */
  function reportSections(opts) {
    var recs = (opts.scope === "all" ? opts.all : opts.filtered) || [];
    var excluded = 0;
    recs = recs.filter(function (r) {
      if (r.gone) return false;
      if (opts.isSuppressed && opts.isSuppressed(r)) return false;
      if (!opts.includeFP && opts.entryOf && opts.entryOf(r.id).status === "false-positive") { excluded++; return false; }
      return true;
    });
    var sections = SEV_ORDER.map(function (sev) {
      return { severity: sev, items: Sort.sortFindings(recs.filter(function (r) { return r.severity === sev; }), opts.sort || null) };
    }).filter(function (s) { return s.items.length; });
    return { total: recs.length, falsePositives: excluded, sections: sections };
  }

  /* Like reportSections, for gone rows. */
  function reportGone(gone, opts) {
    return (gone || []).filter(function (r) {
      if (opts.isSuppressed && opts.isSuppressed(r)) return false;
      if (!opts.includeFP && opts.entryOf && opts.entryOf(r.id).status === "false-positive") return false;
      return true;
    });
  }
  /* Whether the workbench lists gone rows: the query's own delta: terms decide;
   * with none, the CLI filter's do (the report embeds the gone findings `--query
   * 'delta:resolved'` selected, and the bar starts empty). */
  function goneWanted(query, cliQuery) {
    if (query && query.hasDelta && query.hasDelta()) return query.wantsGone();
    return !!(cliQuery && cliQuery.wantsGone());
  }

  /* ---- map */
  /* Records -> host -> share tree; each node counts its findings by severity (sev). A DFS finding's host/share are the file
   * server's; the share lists the namespaces it was reached through. */
  function tally(node, r) {
    node.count++;
    node.sev[r.severity] = (node.sev[r.severity] || 0) + 1;
    if (sevRank(r.severity) < sevRank(node.worst)) node.worst = r.severity;
  }
  function mapTree(recs) {
    var hosts = Object.create(null);
    recs.forEach(function (r) {
      var hk = (r.host || "").toLowerCase();
      var h = hosts[hk] || (hosts[hk] = { key: "h:" + hk, host: r.host || "", count: 0, sev: {}, worst: "Gray", shares: Object.create(null) });
      tally(h, r);
      var sk = (r.share || "").toLowerCase();
      var s = h.shares[sk] || (h.shares[sk] = { key: "s:" + hk + "\u0000" + sk, host: r.host || "", share: r.share || "",
        count: 0, sev: {}, worst: "Gray", items: [], dfs: [] });
      tally(s, r);
      s.items.push(r);
      if (r.dfs_namespace && s.dfs.indexOf(r.dfs_namespace) === -1) s.dfs.push(r.dfs_namespace);
    });
    function byName(a, b) { return a < b ? -1 : a > b ? 1 : 0; }
    /* Most findings of the worst severity first, then by name. */
    function byWorst(of) {
      return function (a, b) {
        for (var i = 0; i < SEV_ORDER.length; i++) {
          var d = (of[b].sev[SEV_ORDER[i]] || 0) - (of[a].sev[SEV_ORDER[i]] || 0);
          if (d) return d;
        }
        return byName(a, b);
      };
    }
    return Object.keys(hosts).sort(byWorst(hosts)).map(function (hk) {
      var h = hosts[hk];
      h.label = h.host || "(no host: local paths)";
      h.shares = Object.keys(h.shares).sort(byWorst(h.shares)).map(function (sk) {
        var s = h.shares[sk];
        s.label = s.share || "(host-level)";
        return s;
      });
      return h;
    });
  }
  /* query narrowed to a map node: its host (and share) replace any host (and
   * share) selection; every other term is kept as typed. A missing host or share
   * is written as -host:* / -share:* (absent values never match a positive term). */
  function mapFilter(query, host, share) {
    var q = Facets.clear(Facets.clear(String(query || ""), "host"), "share");
    q = host ? Facets.toggle(q, "host", host) : appendTerm(q, "-host:*");
    if (share === undefined) return q;
    return share ? Facets.toggle(q, "share", share) : appendTerm(q, "-share:*");
  }
  function appendTerm(q, term) {
    var t = String(q || "").replace(/\s+$/, "");
    return t ? t + " " + term : term;
  }

  /* ---- notices */
  /* The sentence for what the store loaded from this browser, or null when nothing
   * was. */
  function loadedNotice(loaded) {
    if (!loaded || !loaded.any) return null;
    var parts = [];
    function n(count, one, many) { if (count) parts.push(count + " " + (count === 1 ? one : many)); }
    n(loaded.triage, "triage entry", "triage entries");
    n(loaded.suppressions, "suppression", "suppressions");
    n(loaded.tombstones, "removed built-in suppression", "removed built-in suppressions");
    n(loaded.views, "saved view", "saved views");
    return "Loaded from this browser for this report: " + parts.join(", ") + ".";
  }
  /* The runs that went wrong, one line each, as the CLI prints them: "x.tsv:
   * Snaffler aborted: <first Fatal line>" or "x.tsv: the Snaffler run did not
   * finish". provenance: SM.provenance (its runs[]). */
  function runProblems(provenance) {
    var runs = provenance && Array.isArray(provenance.runs) ? provenance.runs : [];
    var out = [];
    runs.forEach(function (run) {
      if (!run || typeof run !== "object") return;
      var source = typeof run.source === "string" ? run.source : "?";
      var fatal = Array.isArray(run.fatal) && typeof run.fatal[0] === "string" ? run.fatal[0].split("\n")[0] : null;
      if (fatal !== null) out.push(source + ": Snaffler aborted: " + fatal);
      else if (run.completed === false) out.push(source + ": the Snaffler run did not finish");
    });
    return out;
  }
  /* E.g. "rule KeepX", "path \\h\s\*". */
  function suppressionLabel(s) {
    if (s.kind === "path") {
      var m = /^\\\\([^\\]+)\\\*$/.exec(s.value);
      if (m) return "host " + m[1];
      m = /^\\\\([^\\]+)\\([^\\]+)\\\*$/.exec(s.value);
      if (m) return "share \\\\" + m[1] + "\\" + m[2];
    }
    return s.kind + " " + s.value;
  }

  return { SEV_ORDER: SEV_ORDER, SHORTCUTS: SHORTCUTS, SEV_LEGEND: SEV_LEGEND, isTextTarget: isTextTarget, shortcut: shortcut,
    windowRange: windowRange, scrollFor: scrollFor, debounce: debounce,
    toRows: toRows, fileRow: fileRow, STATUS_LABEL: STATUS_LABEL, rowRules: rowRules, commonDomain: commonDomain, location: location, displayLines: displayLines,
    pruneSelection: pruneSelection, bulkIds: bulkIds, rangeKeys: rangeKeys, rowStatus: rowStatus, rowStarred: rowStarred, progress: progress,
    jsonForScript: jsonForScript, withData: withData, savedData: savedData, saveFileName: saveFileName,
    reportSections: reportSections, reportGone: reportGone, goneWanted: goneWanted, mapTree: mapTree, mapFilter: mapFilter,
    moveIndex: moveIndex,
    loadedNotice: loadedNotice, runProblems: runProblems, suppressionLabel: suppressionLabel };
})();
if (typeof module !== "undefined" && module.exports) module.exports = SMView;
if (typeof globalThis !== "undefined") globalThis.SMView = SMView;
