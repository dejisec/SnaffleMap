/* SM:app — boot, the query pipeline, view routing, keyboard, notices, Save HTML.
 *
 * While the query bar's text does not parse, the last good query stays applied
 * and the error is shown at its position. A triage change re-runs the query only
 * when it reads triage (status:, star:, note:); otherwise only what is on screen
 * is redrawn.
 *
 * The CLI filter (SM.query) is NOT put in the query bar: the report embeds only
 * the findings it selected, from the unredacted data, so evaluating it again
 * here, over redacted contexts, would hide some of them. It is shown as a label,
 * and its delta: terms still decide whether gone rows are listed while the bar
 * has none.
 *
 * Boot is idempotent and captures the page before touching it, so "Save HTML"
 * writes the pristine page with the browser's state as its data. */
(function () {
  "use strict";
  if (window.__smBooted) return;
  window.__smBooted = true;
  var PRISTINE = "<!DOCTYPE html>\n" + document.documentElement.outerHTML;

  var notices = document.getElementById("sm-notices");
  function notice(id, text, buttons, kind) {
    var old = document.getElementById(id);
    if (old) old.remove();
    if (!text) return null;
    var n = SMDom.el("div", { id: id, class: "sm-notice " + (kind || "info"), role: kind === "error" ? "alert" : "status" },
      [SMDom.el("span", { class: "sm-notice-text", text: text })]);
    (buttons || []).forEach(function (b) { n.appendChild(SMDom.el("button", { type: "button", class: "sm-btn", text: b[0], onclick: b[1] })); });
    n.appendChild(SMDom.iconBtn("close", "Dismiss", function () { n.remove(); }));
    notices.appendChild(n);
    return n;
  }

  var SM;
  try { SM = JSON.parse(document.getElementById("sm-data").textContent || "{}"); }
  catch (e) { notice("sm-n-data", "The report data cannot be read: " + e.message, null, "error"); SM = {}; }
  var model = SMData.buildModel(SM);
  var store = SMStore.makeBrowserStore(SM, {
    validViews: SMRail.validViews,
    onSaveError: function (err) {
      notice("sm-n-save", "Your triage could not be saved in this browser (" + (err && (err.name || err.message) || "storage error") +
        "). It is kept until you close the page: use Export triage or Save HTML to keep it.",
        [["Export triage", function () { SMActions.exportTriage(APP); }]], "error");
    },
  });
  var APP = {
    SM: SM, model: model, store: store,
    index: SMQuery.buildIndex(model.findings), goneIndex: SMQuery.buildIndex(model.gone),
    domain: SMView.commonDomain(model.findings.concat(model.gone)),
    query: "", cliQuery: SMQuery.initialQuery(SM), parsed: null, sortKeys: SMSort.initialKeys(SM),
    groupBy: null, byFile: store.pref("byFile", true) !== false, showSuppressed: false,
    selectedKey: null, selection: {}, lastTicked: null, view: "workbench",
    rows: [], lines: [], rowByKey: Object.create(null), filtered: [], facets: [],
  };
  APP.cliParsed = APP.cliQuery ? SMQuery.tryParse(APP.cliQuery).query : null;
  window.APP = APP;
  var qbar = document.getElementById("sm-query"), qerr = document.getElementById("sm-query-error");
  var rail = document.getElementById("sm-rail");

  function railOpen() { return rail.getAttribute("data-open") === "true"; }
  function items(q) {
    var list = SMView.goneWanted(q, APP.cliParsed) ? APP.index.concat(APP.goneIndex) : APP.index;
    if (APP.showSuppressed) return list;
    return list.filter(function (x) { return !store.isSuppressed(x.rec); });
  }
  function ctx() { return { triage: store.state.triage }; }
  function showQueryError(err) {
    if (!err) { qerr.hidden = true; qerr.textContent = ""; qbar.removeAttribute("aria-invalid"); return; }
    qbar.setAttribute("aria-invalid", "true");
    qerr.hidden = false; qerr.textContent = "";
    var cps = Array.from(APP.query), at = Math.min(err.position, cps.length);
    qerr.appendChild(SMDom.el("span", { text: err.detail + " at position " + err.position + ": " }));
    qerr.appendChild(SMDom.el("code", {}, [cps.slice(Math.max(0, at - 20), at).join(""),
      SMDom.el("mark", { text: cps[at] !== undefined ? cps[at] : "␣" }), cps.slice(at + 1, at + 20).join("")]));
    qerr.appendChild(SMDom.el("span", { class: "sm-d-dim", text: " (showing the last valid query)" }));
  }

  function applyQuery(opts) {
    opts = opts || {};
    SMList.rememberSelection(APP);
    var r = SMQuery.tryParse(APP.query);
    if (r.error) showQueryError(r.error); else { showQueryError(null); APP.parsed = r.query; }
    var q = APP.parsed;
    var out = facets(q);
    APP.facets = out.facets;
    var recs = out.matched.map(function (x) { return x.rec; });
    APP.filtered = SMSort.sortFindings(recs, APP.sortKeys);
    var rows = SMView.toRows(APP.filtered, rowOptions());
    APP.rows = rows;
    APP.rowByKey = Object.create(null);
    rows.forEach(function (row) { APP.rowByKey[row.key] = row; });
    if (!opts.keepScroll || APP.groupedBy !== APP.groupBy) { APP.groupOrder = []; APP.groupedBy = APP.groupBy; }
    APP.lines = SMView.displayLines(rows, APP.groupBy, APP.groupOrder);
    APP.selection = SMView.pruneSelection(APP.selection, rows);
    APP.emptyText = q && q.terms.length ? "No findings match the query." : "No findings.";
    SMList.setRows(APP, { keepScroll: !!opts.keepScroll });
    if (APP.selectedKey && !APP.rowByKey[APP.selectedKey] && SMDetail.isOpen() && !opts.keepDetail) SMDetail.close(APP);
    else if (APP.selectedKey && SMDetail.isOpen()) SMDetail.render(APP, APP.selectedKey);
    SMBulk.refresh(APP);
    counts();
    progress();
    if (railOpen()) SMRail.refreshCounts(APP);
    if (APP.view === "map") SMMap.render(APP);
    if (APP.view === "report") SMReport.render(APP);
  }
  APP.applyQuery = applyQuery;
  /* The row of a file that several rules hit; null for what has its own row. */
  function sharedRow(rec) {
    if (!APP.byFile || rec.type !== "file" || !rec.group || rec.gone) return null;
    var hits = model.byGroup[rec.group];
    return hits && hits.length > 1 ? rec.group : null;
  }
  function facets(q) { return SMFacets.compute(items(q), q, ctx(), { rowOf: sharedRow }); }
  /* How many rows the list would show for a parsed query. */
  APP.countRows = function (q) {
    var seen = Object.create(null), n = 0;
    q.filter(items(q), ctx()).forEach(function (x) {
      var row = sharedRow(x.rec);
      if (row !== null) { if (seen[row]) return; seen[row] = true; }
      n++;
    });
    return n;
  };
  function rowOptions() {
    return { byFile: APP.byFile, byGroup: model.byGroup, keys: APP.sortKeys, isSuppressed: store.isSuppressed, showSuppressed: APP.showSuppressed };
  }
  /* The row of a key, also when it has left the list: the detail pane goes on
   * showing it. */
  APP.rowFor = function (key) {
    var group = key.slice(0, 5) === "file:" ? model.byGroup[key.slice(5)] : null;
    return APP.rowByKey[key] || (group ? SMView.fileRow(group, rowOptions()) : null) ||
      (model.byId[key] ? SMView.toRows([model.byId[key]], {})[0] : null);
  };
  var typed = SMView.debounce(function () { applyQuery(); }, 150);

  /* Counts current findings only; gone rows are added apart: "30 of 30 findings, 21
   * gone", never "51 of 30". */
  function counts() {
    var gone = 0, shown = 0;
    APP.rows.forEach(function (row) { if (row.rec.gone) gone++; });
    APP.filtered.forEach(function (r) { if (!r.gone) shown++; });
    var rows = APP.rows.length - gone;
    document.getElementById("sm-count").textContent = shown + " of " + model.findings.length + " findings" +
      (rows < shown ? " in " + rows + " rows" : "") + (gone ? ", " + gone + " gone" : "");
    document.getElementById("smRailToggle").classList.toggle("has-filter", !!(APP.parsed && APP.parsed.terms.length));
  }
  function progress() {
    var p = SMView.progress(model.findings.filter(function (r) { return !store.isSuppressed(r); }), APP.byFile, store.entry);
    document.getElementById("sm-progress").textContent = p.done + " of " + p.total + " reviewed";
  }
  APP.setQuery = function (q) { APP.query = q; qbar.value = q; typed.cancel(); applyQuery(); };
  APP.triageChanged = function () {
    if (APP.parsed && APP.parsed.requires.indexOf("triage") !== -1) { applyQuery({ keepScroll: true, keepDetail: true }); return; }
    if (railOpen()) { APP.facets = facets(APP.parsed).facets; SMRail.refreshCounts(APP); }
    SMList.refresh(APP);
    SMBulk.refresh(APP);
    progress();
    if (APP.selectedKey && SMDetail.isOpen()) SMDetail.render(APP, APP.selectedKey);
    if (APP.view === "map") SMMap.render(APP);
    if (APP.view === "report") SMReport.render(APP);
  };
  /* Returns the step APP.undo takes back, or null when nothing changed. */
  APP.setStatus = function (ids, status) { var step = store.setStatus(ids, status).step; APP.triageChanged(); return step; };
  /* A file's hits are triaged as one. When some had been given another status one
   * by one, say which was replaced. */
  APP.triageRow = function (row, status) {
    var had = [], n = 0;
    if (SMView.rowStatus(row, store.entry) === "mixed") row.ids.forEach(function (id) {
      var was = store.entry(id).status;
      if (was === "new" || was === status) return;
      n++; if (had.indexOf(was) === -1) had.push(was);
    });
    var step = APP.setStatus(row.ids, status);
    if (n) SMDom.toast((row.rec.name || row.rec.path) + ": " + n + (n === 1 ? " rule hit was " : " rule hits were ") + had.map(function (s) { return SMView.STATUS_LABEL[s]; }).join(" or ") + ", now " + SMView.STATUS_LABEL[status],
      "Undo", function () { APP.undo(step); });
  };
  APP.undo = function (step) {
    var undone = store.undo(step);
    if (!undone) { SMDom.toast("Nothing to undo", null, null, 1800); return; }
    APP.triageChanged();
    if (APP.view === "workbench" && APP.rows.some(function (r) { return holds(r, undone.ids[0]); })) APP.selectFinding(undone.ids[0]);
    var r = model.byId[undone.ids[0]];
    SMDom.toast("Undid the " + (undone.field === "status" ? "status" : "star") + " of " +
      (undone.ids.length > 1 ? undone.ids.length + " findings" : (r && (r.name || r.path)) || "a finding"), null, null, 2500);
  };
  APP.suppressionsChanged = function () { applyQuery({ keepScroll: true }); SMRail.init(APP); };
  APP.selectionChanged = function () { SMList.refresh(APP); SMBulk.refresh(APP); };
  function holds(row, id) { return row.hits.some(function (h) { return h.id === id; }); }
  /* Select the row that shows finding id (a map leaf). */
  APP.selectFinding = function (id) {
    var key = null;
    for (var i = 0; i < APP.rows.length && key === null; i++) if (holds(APP.rows[i], id)) key = APP.rows[i].key;
    if (key === null) { SMDetail.render(APP, id); APP.selectedKey = id; return; }
    SMList.select(APP, key, { focus: true });
  };
  /* As SMView.reportSections: never suppressed ones, and false positives only when
   * includeFP. */
  APP.goneShown = function (scope, includeFP) {
    var gone = scope === "all" || !APP.parsed ? model.gone
      : APP.parsed.filter(APP.goneIndex, ctx()).map(function (x) { return x.rec; });
    return SMView.reportGone(gone, { includeFP: !!includeFP, entryOf: store.entry, isSuppressed: store.isSuppressed });
  };

  /* The filter rail is docked beside the list when there is room, and its state is
   * then remembered. Otherwise it is a modal layer, like the help dialog: what is
   * under it is inert while it is open, so Tab cannot reach controls behind the
   * scrim. */
  var BEHIND_RAIL = ["sm-header", "sm-notices", "sm-main", "sm-status", "sm-bulk"];
  var wide = typeof window.matchMedia === "function" ? window.matchMedia("(min-width: 1100px)") : { matches: false };
  function docked() { return wide.matches; }
  APP.setRail = function (open, opts) {
    var modal = open && !docked();
    BEHIND_RAIL.forEach(function (id) { var n = document.getElementById(id); if (n) n.inert = modal; });
    rail.setAttribute("data-mode", docked() ? "docked" : "overlay");
    rail.setAttribute("data-open", open ? "true" : "false");
    rail.inert = !open;
    document.getElementById("smRailToggle").setAttribute("aria-expanded", open ? "true" : "false");
    if (open) {
      APP.facets = facets(APP.parsed).facets;
      SMRail.refreshCounts(APP);
    } else if (rail.contains(document.activeElement)) document.getElementById("smRailToggle").focus();
    if (modal) { var close = rail.querySelector(".sm-rail-close"); if (close) close.focus(); }
    if (docked() && !(opts && opts.initial)) store.setPref("railOpen", !!open);
  };
  function placeRail() { APP.setRail(docked() && store.pref("railOpen", true) !== false, { initial: true }); }
  if (wide.addEventListener) wide.addEventListener("change", placeRail);
  function setView(view) {
    APP.view = view;
    document.querySelectorAll("#sm-view-switch button").forEach(function (b) {
      var on = b.getAttribute("data-view") === view;
      b.setAttribute("aria-pressed", on ? "true" : "false");
    });
    document.getElementById("sm-list").hidden = view !== "workbench";
    document.getElementById("sm-detail").hidden = view !== "workbench";
    document.getElementById("sm-map").hidden = view !== "map";
    document.getElementById("sm-report").hidden = view !== "report";
    document.getElementById("sm-keys").hidden = view !== "workbench";
    if (view === "workbench") SMList.show(APP);
    if (view === "map") SMMap.render(APP);
    if (view === "report") SMReport.render(APP);
  }
  APP.setView = setView;

  function applyTheme(t) { document.documentElement.setAttribute("data-theme", t); }
  applyTheme(store.theme() || "dark");

  /* ---- header actions */
  function on(id, fn) { document.getElementById(id).addEventListener("click", fn); }
  var fileMenu = document.getElementById("sm-file-menu");
  fileMenu.addEventListener("click", function () { if (fileMenu.hidePopover) fileMenu.hidePopover(); });
  on("smActTheme", function () {
    var t = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    applyTheme(t); store.setTheme(t);
  });
  on("smActSave", function () { saveHtml(); });
  on("smActExport", function () { SMActions.exportTriage(APP); });
  on("smActImport", function () { SMActions.importTriage(APP); });
  on("smActLoot", function () { SMActions.lootScript(APP); });
  on("smActHelp", function () { toggleHelp(true); });
  on("smRailToggle", function () { APP.setRail(!railOpen()); });
  document.getElementById("sm-rail-scrim").addEventListener("click", function () { APP.setRail(false); });
  document.querySelectorAll("#sm-view-switch button").forEach(function (b) {
    b.addEventListener("click", function () { setView(b.getAttribute("data-view")); });
  });
  qbar.value = APP.query;
  /* Every way the text changes (typing, the search field's clear button) goes
   * through here, so the bar and APP.query always agree. */
  function syncQuery(now) {
    if (qbar.value === APP.query && !typed.pending()) return;
    APP.query = qbar.value;
    if (now) { typed.cancel(); applyQuery(); } else typed();
  }
  qbar.addEventListener("input", function () { syncQuery(false); });
  qbar.addEventListener("search", function () { syncQuery(true); });
  qbar.addEventListener("keydown", function (ev) {
    if (ev.key === "Enter") { typed.cancel(); APP.query = qbar.value; applyQuery(); }
    /* A search field clears itself on Escape; here Escape only leaves the field,
     * and what was typed is applied. */
    else if (ev.key === "Escape") { ev.preventDefault(); syncQuery(true); }
  });
  if (APP.cliQuery) {
    var bar = document.getElementById("sm-status");
    bar.insertBefore(SMDom.el("div", { id: "sm-cli-filter", class: "sm-cli-filter",
      title: "The report was built with --query: it holds only the findings that matched it (judged before redaction). " +
        "The query bar filters within them." }, [SMDom.el("span", { class: "sm-d-dim", text: "CLI filter " }),
      SMDom.el("code", { text: APP.cliQuery })]), document.getElementById("sm-count").nextSibling);
  }

  /* ---- Save HTML */
  function saveHtml() {
    var now = new Date(), html;
    try { html = SMView.withData(PRISTINE, SMView.savedData(SM, store.state, now.toISOString())); }
    catch (e) { SMDom.toast("Save failed: " + e.message); return; }
    SMDom.download(html, SMView.saveFileName(SM.report_name || store.state.reportId, now), "text/html;charset=utf-8");
    SMDom.toast("Saved a copy with " + Object.keys(store.state.triage).length + " triage entries, " +
      store.state.suppressions.length + " suppressions and " + store.state.views.length + " views");
  }

  /* ---- keyboard */
  var help = document.getElementById("sm-help"), helpReturn = null;
  function toggleHelp(open) {
    if (open) {
      helpReturn = document.activeElement;
      document.getElementById("sm-app").inert = true;
      help.textContent = "";
      var list = SMDom.el("dl", { class: "sm-help-list" });
      SMView.SHORTCUTS.forEach(function (s) { list.appendChild(SMDom.el("dt", {}, [SMDom.el("kbd", { text: s[0] })])); list.appendChild(SMDom.el("dd", { text: s[1] })); });
      var legend = SMDom.el("dl", { class: "sm-help-list" });
      SMView.SEV_LEGEND.forEach(function (s) { legend.appendChild(SMDom.el("dt", { text: s[0] })); legend.appendChild(SMDom.el("dd", { text: s[1] })); });
      var closeBtn = SMDom.el("button", { type: "button", class: "sm-btn", text: "Close", onclick: function () { toggleHelp(false); } });
      help.appendChild(SMDom.el("div", { class: "sm-help-box" }, [
        SMDom.el("div", { class: "sm-help-top" }, [SMDom.el("h2", { id: "sm-help-title", text: "Keyboard shortcuts" }), closeBtn]), list,
        SMDom.el("p", { class: "sm-d-dim", text: "Shortcuts never fire with Ctrl, Cmd or Alt held, or while typing in a field." }),
        SMDom.el("h2", { text: "Snaffler's levels" }), legend]));
      help.hidden = false; closeBtn.focus();
    } else {
      help.hidden = true; help.textContent = "";
      document.getElementById("sm-app").inert = false;
      if (helpReturn && helpReturn.focus) helpReturn.focus();
    }
  }
  help.addEventListener("click", function (ev) { if (ev.target === help) toggleHelp(false); });
  /* The selected row, or the one the pane still shows after it left the list. */
  function currentRow() {
    if (!APP.selectedKey) return null;
    return APP.rowByKey[APP.selectedKey] || (SMDetail.isOpen() ? APP.rowFor(APP.selectedKey) : null);
  }
  function menuOpen() {
    try { return fileMenu.matches(":popover-open"); } catch (e) { return false; }   /* a browser without popovers */
  }
  document.addEventListener("keydown", function (ev) {
    var action = SMView.shortcut(ev);
    if (!action || menuOpen()) return;
    /* A key held down moves through the list; it never triages it. */
    if (ev.repeat && action !== "next" && action !== "prev") { ev.preventDefault(); return; }
    if (action === "blur") { if (ev.target.blur) ev.target.blur(); return; }
    if (!help.hidden) { if (action === "escape" || action === "help") { ev.preventDefault(); toggleHelp(false); } return; }
    if (railOpen() && !docked() && ["escape", "toggle-rail", "help"].indexOf(action) === -1) return;
    var row = currentRow();
    switch (action) {
      case "focus-query": ev.preventDefault(); qbar.focus(); qbar.select(); return;
      case "toggle-rail": ev.preventDefault(); APP.setRail(!railOpen()); return;
      case "help": ev.preventDefault(); toggleHelp(true); return;
      case "escape":
        /* The top-most layer first: the rail covers the detail pane. */
        if (railOpen() && !docked()) { ev.preventDefault(); APP.setRail(false); return; }
        if (SMDetail.isOpen() && APP.view === "workbench") { ev.preventDefault(); SMDetail.close(APP); }
        return;
    }
    if (APP.view !== "workbench") return;
    switch (action) {
      case "undo": ev.preventDefault(); APP.undo(); return;
      case "next": ev.preventDefault(); SMList.move(APP, 1); return;
      case "prev": ev.preventDefault(); SMList.move(APP, -1); return;
      case "open": if (row) { ev.preventDefault(); SMDetail.render(APP, row.key); } return;
      case "star": if (row) { ev.preventDefault(); store.setStar(row.ids, !SMView.rowStarred(row, store.entry)); APP.triageChanged(); } return;
      case "select":
        if (row) { ev.preventDefault(); if (APP.selection[row.key]) delete APP.selection[row.key]; else APP.selection[row.key] = true; APP.selectionChanged(); SMList.ensureVisible(APP, row.key); }
        return;
    }
    if (action.slice(0, 7) === "status:" && row) {
      ev.preventDefault();
      APP.triageRow(row, SMStore.STATUSES[+action.slice(7) - 1]);
      if (store.pref("advance", true)) SMList.move(APP, 1);
    }
  });

  /* ---- printing: always the Report view, rendered in full */
  var printView = null;
  window.addEventListener("beforeprint", function () {
    printView = APP.view;
    SMReport.render(APP, { all: true });
    document.getElementById("sm-report").hidden = false;
  });
  window.addEventListener("afterprint", function () {
    if (printView !== null) { setView(printView); printView = null; }
  });

  /* ---- notices */
  if (!store.loaded.persistent) {
    notice("sm-n-store", "This viewer gives the report no browser storage: triage lasts until the page is closed. " +
      "Use Export triage or Save HTML to keep it.", null, "warn");
  }
  var runProblems = SMView.runProblems(SM.provenance);
  if (runProblems.length) {
    notice("sm-n-runs", (runProblems.length === 1 ? "A Snaffler run is incomplete, so findings may be missing: " :
      runProblems.length + " Snaffler runs are incomplete, so findings may be missing: ") + runProblems.join("; ") + ".", null, "warn");
  }
  var loadedText = SMView.loadedNotice(store.loaded);
  if (loadedText) {
    notice("sm-n-loaded", loadedText + " (report id " + store.state.reportId + ")", [["Forget local state", function () {
      if (!window.confirm("Drop the triage, suppressions and views this browser saved for this report? The file's own stay.")) return;
      store.forgetLocal(); notice("sm-n-loaded", null);
      SMRail.init(APP); applyQuery({ keepScroll: true });
    }]]);
  } else {
    var sib = store.siblings()[0];
    if (sib) notice("sm-n-carry", "This browser has " + sib.entries + " triage entries from an earlier report named \u201c" +
      SM.report_name + "\u201d (generated " + (sib.generated_at || "?").slice(0, 10) + ").", [["Carry them over", function () {
        var res = store.carryOver(sib.id);
        notice("sm-n-carry", null);
        SMDom.toast("Carried over " + res.triage + " triage entries and " + res.suppressions + " suppressions");
        APP.suppressionsChanged();
      }]]);
  }

  SMList.init(APP);
  SMRail.init(APP);
  setView("workbench");
  applyQuery();
  placeRail();
})();
