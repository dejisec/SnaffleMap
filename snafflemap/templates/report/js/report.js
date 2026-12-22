/* SM:report — the printable deliverable view.
 *
 * Printing from any view prints this one, rendered in full for the current scope
 * (beforeprint, app.js); on screen it renders at most CAP findings until asked
 * for all. The scope is kept in the browser per report. */
var SMReport = (function () {
  "use strict";
  var CAP = 300;

  function fmt(s) { var t = String(s || ""); return t.slice(0, 10) + (t.length > 10 ? " " + t.slice(11, 16) + " UTC" : ""); }
  function meta(parts) { return SMDom.el("div", { class: "sm-rep-meta", text: parts.filter(Boolean).join(", ") }); }

  function finding(APP, r) {
    var e = APP.store.entry(r.id);
    var block = SMDom.el("article", { class: "sm-rep-finding" }, [
      SMDom.el("div", { class: "sm-rep-path" }, [SMDom.el("code", { text: r.logical_path || r.path })]),
      meta([r.type === "file" ? r.rule : r.type, "score " + r.score + (r.tier ? " (" + r.tier + ")" : ""), r.type === "file" ? r.size_human : null,
        r.modified ? "modified " + fmt(r.modified) : null, "status " + (SMView.STATUS_LABEL[e.status] || e.status).toLowerCase(), r.delta_status ? "delta " + r.delta_status : null])]);
    if (r.server_path) block.appendChild(meta(["on server " + r.server_path]));
    if (r.comment) block.appendChild(meta(["share comment: " + r.comment]));
    if (r.context) { var pre = SMDom.el("pre", { class: "sm-rep-snippet" }); SMDom.highlightInto(pre, r.context, r.match); block.appendChild(pre); }
    r.detectors.forEach(function (d) {
      block.appendChild(SMDom.el("p", { class: "sm-rep-why" }, [SMDom.el("strong", { text: d.label + ": " }), d.why]));
      if (d.remediation) block.appendChild(SMDom.el("p", { class: "sm-rep-fix" }, [SMDom.el("strong", { text: "Remediation: " }), d.remediation]));
    });
    (e.notes || []).forEach(function (n) {
      block.appendChild(SMDom.el("p", { class: "sm-rep-note", text: "Note (" + (n.by || "") + ", " + fmt(n.at) + "): " + n.text }));
    });
    return block;
  }

  /* opts.all: render every finding (printing). */
  function render(APP, opts) {
    opts = opts || {};
    var hostEl = document.getElementById("sm-report");
    hostEl.textContent = "";
    var SM = APP.SM || {}, store = APP.store;
    var scope = store.pref("reportScope", "filtered") === "all" ? "all" : "filtered";
    var includeFP = store.pref("reportIncludeFP", false) === true;

    var ctrl = SMDom.el("div", { class: "sm-rep-ctrl" }, [
      SMDom.el("button", { type: "button", class: "sm-btn primary", text: "Print / Save PDF", onclick: function () { window.print(); } })]);
    var scopeSel = SMDom.el("select", { class: "sm-field", "aria-label": "Report scope" }, [
      SMDom.el("option", { value: "filtered", text: "Current query", selected: scope === "filtered" }),
      SMDom.el("option", { value: "all", text: "All findings", selected: scope === "all" })]);
    scopeSel.addEventListener("change", function () { store.setPref("reportScope", scopeSel.value); render(APP); });
    var fp = SMDom.el("input", { type: "checkbox" }); fp.checked = includeFP;
    fp.addEventListener("change", function () { store.setPref("reportIncludeFP", fp.checked); render(APP); });
    ctrl.appendChild(SMDom.el("label", { class: "sm-check" }, ["Scope", scopeSel]));
    ctrl.appendChild(SMDom.el("label", { class: "sm-check" }, [fp, "Include false positives"]));
    hostEl.appendChild(ctrl);

    var data = SMView.reportSections({ filtered: APP.filtered, all: APP.model.findings, scope: scope, includeFP: includeFP,
      entryOf: store.entry, isSuppressed: store.isSuppressed, sort: APP.sortKeys });
    var body = SMDom.el("div", { class: "sm-rep-body" });
    hostEl.appendChild(body);
    body.appendChild(SMDom.el("h1", { text: "Snaffler findings: " + (SM.report_name || store.state.reportId) }));
    var q = APP.parsed ? String(APP.parsed) : "";
    var facts = SMDom.el("dl", { class: "sm-rep-head" });
    [["Generated", fmt(SM.generated_at) + (SM.tool_version ? " by SnaffleMap " + SM.tool_version : "")], ["Report id", store.state.reportId],
      ["Scope", scope === "all" ? "all findings" : q ? "query \u201c" + q + "\u201d" : "all findings (no query)"],
      SM.query ? ["CLI filter", SM.query] : null, ["Redaction", SM.redaction || "none"],
      ["False positives", includeFP ? "included" : data.falsePositives + " left out"]].forEach(function (f) {
      if (f) { facts.appendChild(SMDom.el("dt", { text: f[0] })); facts.appendChild(SMDom.el("dd", { text: f[1] })); }
    });
    body.appendChild(facts);
    var runProblems = SMView.runProblems(SM.provenance);
    if (runProblems.length) body.appendChild(SMDom.el("p", { class: "sm-rep-runs", text: "Incomplete Snaffler " +
      (runProblems.length === 1 ? "run" : "runs") + " (findings may be missing): " + runProblems.join("; ") }));
    body.appendChild(SMDom.el("p", { class: "sm-rep-summary" }, [SMDom.el("strong", { text: data.total + " findings" })].concat(data.sections.map(function (s) {
      return SMDom.el("span", {}, [SMDom.severity(s.severity), " " + s.items.length]);
    }))));

    var gone = APP.goneShown ? APP.goneShown(scope, includeFP) : APP.model.gone;
    var dc = {};
    data.sections.forEach(function (s) { s.items.forEach(function (r) { if (r.delta_status) dc[r.delta_status] = (dc[r.delta_status] || 0) + 1; }); });
    var dk = Object.keys(dc);
    if (dk.length || gone.length) body.appendChild(SMDom.el("p", { class: "sm-rep-delta", text: "Delta: " +
      dk.map(function (k) { return dc[k] + " " + k; }).concat(gone.length ? [gone.length + " gone"] : []).join(", ") }));

    var shown = 0, limit = opts.all || APP.reportAll ? Infinity : CAP;
    data.sections.forEach(function (s) {
      if (shown >= limit) return;
      body.appendChild(SMDom.el("h2", {}, [SMDom.severity(s.severity), SMDom.el("span", { class: "sm-dim", text: String(s.items.length) })]));
      for (var i = 0; i < s.items.length && shown < limit; i++, shown++) body.appendChild(finding(APP, s.items[i]));
    });
    if (shown < data.total) {
      body.appendChild(SMDom.el("p", { class: "sm-rep-more" }, [
        "Showing " + shown + " of " + data.total + " findings. Printing renders all of them. ",
        SMDom.el("button", { type: "button", class: "sm-btn", text: "Render all now", onclick: function () { APP.reportAll = true; render(APP); } })]));
    }
    if (gone.length) {
      body.appendChild(SMDom.el("h2", {}, ["Gone since the baseline", SMDom.el("span", { class: "sm-dim", text: String(gone.length) })]));
      gone.slice(0, limit).forEach(function (r) {
        body.appendChild(SMDom.el("article", { class: "sm-rep-finding sm-rep-resolved" }, [
          SMDom.el("div", { class: "sm-rep-path" }, [SMDom.el("code", { text: r.logical_path || r.path })]),
          meta([r.severity, r.rule || r.type, r.delta_status, r.reason])]));
      });
    }
  }
  return { render: render, CAP: CAP };
})();
