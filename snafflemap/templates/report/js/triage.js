/* SM:triage — the bulk-action bar (SMBulk) and the file actions (SMActions).
 *
 * A bulk action never changes a suppressed finding (SMView.bulkIds), and saves
 * once. Star and Unstar are separate buttons, so a mixed selection never comes
 * out inverted. */
var SMBulk = (function () {
  "use strict";
  function ids(APP) { return SMView.bulkIds(APP.selection, APP.rows || [], APP.store.isSuppressed); }
  function refresh(APP) {
    var bar = document.getElementById("sm-bulk");
    if (!bar) return;
    var rowsSel = (APP.rows || []).filter(function (r) { return APP.selection[r.key]; }).length;
    if (!rowsSel) {
      var inside = bar.contains(document.activeElement);
      bar.textContent = ""; bar.hidden = true;
      if (inside) SMList.focusRow(APP);
      return;
    }
    SMDom.keepFocus(bar, function () { fill(APP, bar, rowsSel); });
  }
  function fill(APP, bar, rowsSel) {
    bar.textContent = "";
    var targets = ids(APP);
    bar.hidden = false;
    bar.appendChild(SMDom.el("span", { class: "sm-bulk-count", text: rowsSel + " selected" +
      (targets.length !== rowsSel ? " (" + targets.length + " findings)" : "") }));
    var sel = SMDom.el("select", { class: "sm-field", "aria-label": "Set status of the selection" }, [SMDom.el("option", { value: "", text: "Set status…" })]);
    SMStore.STATUSES.forEach(function (s) { sel.appendChild(SMDom.el("option", { value: s, text: SMView.STATUS_LABEL[s] })); });
    sel.addEventListener("change", function () {
      if (!sel.value) return;
      var status = sel.value, step = APP.setStatus(ids(APP), status), n = step ? step.changes.length : 0;
      if (!n) { SMDom.toast("The selection is already " + SMView.STATUS_LABEL[status], null, null, 2500); return; }
      SMDom.toast(n + (n === 1 ? " finding" : " findings") + " set to " + SMView.STATUS_LABEL[status], "Undo", function () { APP.undo(step); });
    });
    bar.appendChild(sel);
    bar.appendChild(SMDom.el("button", { type: "button", class: "sm-btn", "data-focus": "star", text: "Star", onclick: function () { APP.store.setStar(ids(APP), true); APP.triageChanged(); } }));
    bar.appendChild(SMDom.el("button", { type: "button", class: "sm-btn", "data-focus": "unstar", text: "Unstar", onclick: function () { APP.store.setStar(ids(APP), false); APP.triageChanged(); } }));
    bar.appendChild(SMDom.el("button", { type: "button", class: "sm-btn", "data-focus": "loot", text: "Loot script", onclick: function () { SMActions.lootScript(APP); } }));
    bar.appendChild(SMDom.el("button", { type: "button", class: "sm-btn", text: "Clear selection", onclick: function () { APP.selection = {}; APP.selectionChanged(); } }));
  }
  return { refresh: refresh, ids: ids };
})();

var SMActions = (function () {
  "use strict";
  /* The sidecar JSON (snafflemap-triage/2) the CLI's --triage/--suppress read. */
  function sidecarText(APP, now) {
    var st = APP.store.state;
    return JSON.stringify(SMStore.buildSidecar(st.reportId, st.triage, st.suppressions, now), null, 2);
  }
  function exportTriage(APP) {
    SMDom.download(sidecarText(APP), "triage-" + APP.store.state.reportId + ".json", "application/json");
  }
  /* Merge a sidecar's triage and suppressions into the store. Returns {problems,
   * reportId, triage, suppressions, saved}: nothing is merged when problems is
   * non-empty; reportId is the sidecar's own (it may name another report);
   * triage/suppressions count what the file held. */
  function applySidecar(APP, text) {
    var parsed = SMStore.parseSidecar(text);
    if (!parsed.doc) return { problems: parsed.problems, reportId: null, triage: 0, suppressions: 0, saved: false };
    var st = APP.store.state;
    st.triage = SMStore.mergeTriage(st.triage, parsed.doc.triage);
    var saved;
    if (APP.store.importSuppressions) {
      /* Through the store, so an imported suppression that was removed in this
       * browser (a tombstone) comes back for good. */
      saved = APP.store.batch(function () { APP.store.importSuppressions(parsed.doc.suppressions); APP.store.save(); });
    } else {
      st.suppressions = SMStore.mergeSuppressions(st.suppressions, parsed.doc.suppressions);
      if (APP.store.suppressionsChanged) APP.store.suppressionsChanged();
      saved = APP.store.save();
    }
    return { problems: [], reportId: parsed.doc.report_id, triage: Object.keys(parsed.doc.triage).length,
      suppressions: parsed.doc.suppressions.length, saved: !!(saved && saved.ok) };
  }
  function importTriage(APP) {
    var input = SMDom.el("input", { type: "file", accept: "application/json,.json" });
    input.addEventListener("change", function () {
      var f = input.files && input.files[0];
      if (!f) return;
      var rd = new FileReader();
      rd.onerror = function () { SMDom.toast("Could not read " + f.name); };
      rd.onload = function () {
        var peek = SMStore.parseSidecar(rd.result);
        if (peek.doc && peek.doc.report_id !== APP.store.state.reportId &&
            !window.confirm("This triage file is for report '" + peek.doc.report_id + "', not '" +
              APP.store.state.reportId + "'. Import it anyway?")) return;
        var res = applySidecar(APP, rd.result);
        if (res.problems.length) {
          var shown = res.problems.slice(0, 10).map(function (p) { return p[0] + ": " + p[1]; });
          if (res.problems.length > 10) shown.push("... and " + (res.problems.length - 10) + " more");
          window.alert("Triage file rejected (nothing imported):\n" + shown.join("\n"));
          return;
        }
        APP.suppressionsChanged();
        SMDom.toast("Imported " + res.triage + " triage entries and " + res.suppressions + " suppressions from " + f.name);
      };
      rd.readAsText(f);
    });
    input.click();
  }
  function buildLootScript(recs, opts) {
    return SMCommands.buildLootScript(recs, opts);
  }
  /* The findings the loot script covers: the selection's (bulk rules), else
   * everything shown that is not suppressed. */
  function lootRecords(APP) {
    var ids = SMBulk.ids(APP);
    if (ids.length) return ids.map(function (id) { return APP.model.byId[id]; }).filter(Boolean);
    return (APP.filtered || []).filter(function (r) { return !r.gone && !APP.store.isSuppressed(r); });
  }
  function lootScript(APP) {
    var recs = lootRecords(APP), p = SMCommands.plan(recs);
    if (!p.fileCount) {
      SMDom.toast("Nothing to fetch: " + (p.mirrored.length ? p.mirrored.length + " already mirrored, " : "") +
        (p.skipped.length ? p.skipped.length + " not retrievable, " : "") + "no other files in " + (SMBulk.ids(APP).length ? "the selection" : "the shown findings"));
      return;
    }
    var text = buildLootScript(recs, {
      reportName: (APP.SM && APP.SM.report_name) || APP.store.state.reportId,
      generatedAt: (APP.SM && APP.SM.generated_at) || "",
    });
    SMDom.download(text, "loot-" + APP.store.state.reportId + ".sh", "text/x-shellscript");
    SMDom.toast("Loot script: " + p.fileCount + " files from " + p.shares.length + " shares" +
      (p.skipped.length ? "; " + p.skipped.length + " skipped (unsafe names, listed in the script)" : "") +
      (p.mirrored.length ? "; " + p.mirrored.length + " already mirrored" : ""), null, null, 8000);
  }
  return { sidecarText: sidecarText, applySidecar: applySidecar, exportTriage: exportTriage, importTriage: importTriage,
    lootScript: lootScript, lootRecords: lootRecords, buildLootScript: buildLootScript };
})();
if (typeof module !== "undefined" && module.exports) module.exports = SMActions;
if (typeof globalThis !== "undefined") globalThis.SMActions = SMActions;
