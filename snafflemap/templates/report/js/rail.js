/* SM:rail — the filter rail (docked, or over the page when it is narrow): presets, saved views, group-by, facets.
 *
 * The preset and saved-view logic is pure and runs under node
 * (tests/js/{store,view}.test.js); init() and refreshCounts() are the DOM layer.
 *
 * A preset is offered only when the data can match it: delta presets need a
 * --delta run, the gone preset needs gone findings. There is no "Writable
 * shares" preset: the grammar has no write-access field, and Snaffler has not
 * assessed write access since 2021 (shares) / 2023 (files). */
var SMRail = (function () {
  "use strict";
  var Q = typeof SMQuery !== "undefined" ? SMQuery : require("./query.js");

  var PRESETS = [
    { name: "Black/Red", q: "sev:>=red" },
    { name: "Crackable credentials", q: "crackable:true" },
    { name: "Starred", q: "star:true" },
    { name: "Not reviewed", q: "status:new" },
    { name: "Without false positives", q: "-status:false-positive" },
    { name: "Black/Red shares", q: "type:share sev:>=red" },
    { name: "New since baseline", q: "delta:new|escalated", needs: "delta" },
    { name: "Changed since baseline", q: "delta:changed", needs: "delta" },
    { name: "Gone since baseline", q: "delta:resolved|unverified", needs: "gone" },
  ];

  function presets(model) {
    var findings = (model && model.findings) || [], gone = (model && model.gone) || [];
    var hasDelta = gone.length > 0 || findings.some(function (r) { return !!r.delta_status; });
    return PRESETS.filter(function (p) {
      return !p.needs || (p.needs === "delta" && hasDelta) || (p.needs === "gone" && gone.length > 0);
    }).map(function (p) { return { name: p.name, q: p.q, preset: true }; });
  }

  /* Stored views, cleaned: {name, q} with a non-empty name and a string query; the
   * first of two views with the same name (ignoring case) wins. */
  function validViews(list) {
    var out = [], seen = {};
    (Array.isArray(list) ? list : []).forEach(function (v) {
      if (!v || typeof v !== "object" || typeof v.name !== "string" || typeof v.q !== "string") return;
      var name = v.name.trim(), key = name.toLowerCase();
      if (!name || Object.prototype.hasOwnProperty.call(seen, key)) return;
      seen[key] = 1;
      out.push({ name: name, q: v.q });
    });
    return out;
  }
  /* views with {name, q} saved (a view of the same name is replaced in place); a
   * new array. A blank name changes nothing. */
  function addView(views, name, q) {
    var clean = validViews(views), n = String(name || "").trim();
    if (!n) return clean;
    var i = clean.findIndex(function (v) { return v.name.toLowerCase() === n.toLowerCase(); });
    var view = { name: n, q: String(q || "") };
    if (i === -1) clean.push(view); else clean[i] = view;
    return clean;
  }
  /* views without the view called name (ignoring case); a new array. */
  function removeView(views, name) {
    var key = String(name || "").trim().toLowerCase();
    return validViews(views).filter(function (v) { return v.name.toLowerCase() !== key; });
  }
  /* Presets, then saved views: {name, q, preset, error}; error is the QueryError
   * of a saved query the grammar no longer accepts (null if it parses), so the
   * rail can mark it instead of applying it. */
  function viewList(model, views) {
    return presets(model).concat(validViews(views).map(function (v) {
      return { name: v.name, q: v.q, preset: false };
    })).map(function (v) {
      v.error = Q.tryParse(v.q).error;
      return v;
    });
  }

  /* ---- DOM layer */
  var FACET_CAP = 8;
  function setQuery(APP, q) { APP.setQuery(q); }
  /* A row of the rail: a name and, if given, a count. */
  function item(text, count, attrs, onclick) {
    var a = { type: "button", class: "sm-item", onclick: onclick };
    Object.keys(attrs || {}).forEach(function (k) { a[k] = attrs[k]; });
    return SMDom.el("button", a, [SMDom.el("span", { class: "sm-facet-name", text: text }),
      count == null ? null : SMDom.el("span", { class: "sm-facet-count", text: String(count) })]);
  }
  /* How many rows a view's query shows. Only those that read triage change while
   * the report is used; the others are counted once per init() and list option. */
  var viewCounts = Object.create(null);
  function viewCount(APP, q) {
    var query = Q.tryParse(q).query, key = [APP.byFile, APP.showSuppressed, q].join(" ");
    if (!query) return "";
    if (query.requires.indexOf("triage") !== -1) return APP.countRows(query);
    if (viewCounts[key] === undefined) viewCounts[key] = APP.countRows(query);
    return viewCounts[key];
  }
  function init(APP) {
    var rail = document.getElementById("sm-rail");
    var had = rail.contains(document.activeElement);
    viewCounts = Object.create(null);
    rail.textContent = "";
    rail.appendChild(SMDom.el("div", { class: "sm-rail-top" }, [
      SMDom.el("button", { type: "button", class: "sm-link", id: "sm-rail-clear", text: "Clear query", onclick: function () { setQuery(APP, ""); } }),
      SMDom.iconBtn("close", "Close filters", function () { APP.setRail(false); }, "sm-rail-close")]));

    var views = SMDom.el("div", { role: "group", "aria-label": "Views" }, [SMDom.el("h4", { text: "Views" })]);
    viewList(APP.model, APP.store.state.views).forEach(function (v) {
      var row = item(v.name, "", { class: "sm-item" + (v.error ? " invalid" : ""), "data-q": v.q,
        title: v.error ? v.q + "\n" + v.error.message : v.q }, function () { if (!v.error) setQuery(APP, v.q); });
      views.appendChild(v.preset ? row : SMDom.el("div", { class: "sm-item-row" }, [row,
        SMDom.iconBtn("close", "Delete view " + v.name, function () {
          APP.store.state.views = removeView(APP.store.state.views, v.name); APP.store.save(["views"]); init(APP);
        }, "sm-view-del")]));
    });
    views.appendChild(SMDom.el("button", { type: "button", class: "sm-link sm-rail-more", text: "Save this query as a view", onclick: function () {
      var n = window.prompt("Name this view:");
      if (n && n.trim()) { APP.store.state.views = addView(APP.store.state.views, n, APP.query); APP.store.save(["views"]); init(APP); }
    } }));
    rail.appendChild(views);

    rail.appendChild(SMDom.el("div", { id: "sm-facets" }));

    function option(label, title, on, change) {
      var box = SMDom.el("input", { type: "checkbox" });
      box.checked = !!on;
      box.addEventListener("change", function () { change(box.checked); });
      return SMDom.el("label", { class: "sm-rail-opt sm-check", title: title }, [box, label]);
    }
    var sups = APP.store.state.suppressions || [];
    if (sups.length) {
      var sup = SMDom.el("div", { role: "group", "aria-label": "Suppressions" }, [SMDom.el("h4", { text: "Suppressed" })]);
      sups.forEach(function (s) {
        var count = APP.model.findings.filter(function (r) { return APP.store.suppressionOf(r) === s; }).length;
        var label = SMView.suppressionLabel(s);
        sup.appendChild(SMDom.el("div", { class: "sm-item-row", title: label + (s.reason ? "\nreason: " + s.reason : "") }, [
          SMDom.el("span", { class: "sm-item" }, [SMDom.el("span", { class: "sm-facet-name", text: label }),
            SMDom.el("span", { class: "sm-facet-count", text: String(count) })]),
          SMDom.iconBtn("close", "Remove suppression " + label +
            (APP.store.isBaked(s) ? " (built into this report; the removal is remembered in this browser)" : ""), function () {
            APP.store.removeSuppression(s.kind, s.value); APP.suppressionsChanged();
          })]));
      });
      sup.appendChild(option("Show them, dimmed", null, APP.showSuppressed,
        function (on) { APP.showSuppressed = on; APP.applyQuery({ keepScroll: true }); }));
      rail.appendChild(sup);
    }

    var by = SMDom.el("select", { class: "sm-field" }, [["Nothing", ""], ["Severity", "severity"], ["Host", "host"], ["Share", "share"], ["Rule", "rule"]]
      .map(function (g) { return SMDom.el("option", { value: g[1], text: g[0], selected: (APP.groupBy || "") === g[1] }); }));
    by.addEventListener("change", function () { APP.groupBy = by.value || null; by.blur(); APP.applyQuery({ keepScroll: false }); });
    rail.appendChild(SMDom.el("div", { role: "group", "aria-label": "List" }, [SMDom.el("h4", { text: "List" }),
      SMDom.el("label", { class: "sm-rail-opt" }, ["Group by", by]),
      option("One row per file", "Snaffler reports one finding per matching rule; show each file once, with all its rule hits, and triage it as one",
        APP.byFile, function (on) { APP.byFile = on; APP.store.setPref("byFile", on); APP.applyQuery({ keepScroll: false }); }),
      option("Status keys move on", "After 1-5 sets a status, select the next finding", APP.store.pref("advance", true),
        function (on) { APP.store.setPref("advance", on); })]));
    refreshCounts(APP);
    if (had && !rail.contains(document.activeElement)) { var first = rail.querySelector("button"); if (first) first.focus(); }
  }
  /* The facets of APP.facets, at most FACET_CAP values each until expanded, and
   * which view is on. Redrawn on every query, so the pressed value keeps the
   * focus. */
  function refreshCounts(APP) {
    var box = document.getElementById("sm-facets"); if (!box) return;
    var rail = document.getElementById("sm-rail");
    document.getElementById("sm-rail-clear").disabled = !APP.query;
    rail.querySelectorAll(".sm-item[data-q]").forEach(function (n) {
      n.setAttribute("aria-pressed", APP.query && n.getAttribute("data-q") === APP.query.trim() ? "true" : "false");
      n.querySelector(".sm-facet-count").textContent = String(viewCount(APP, n.getAttribute("data-q")));
    });
    SMDom.keepFocus(box, function () { drawFacets(APP, box); });
  }
  function drawFacets(APP, box) {
    box.textContent = "";
    APP.facetOpen = APP.facetOpen || {};
    (APP.facets || []).forEach(function (f) {
      if (!f.values.length) return;
      var section = SMDom.el("div", { class: "sm-facet", role: "group", "aria-label": f.label }, [SMDom.el("h4", { text: f.label })]);
      var all = APP.facetOpen[f.field], vals = all ? f.values : f.values.slice(0, FACET_CAP);
      vals.forEach(function (val) {
        var b = item(f.field === "status" ? SMView.STATUS_LABEL[val.value] || val.label : val.label, val.count, { class: "sm-item sm-facet-item", "data-focus": f.field + ":" + val.value, "aria-pressed": val.active ? "true" : "false",
          title: (val.active ? "Remove " : "Add ") + f.field + " " + val.label },
        function () { setQuery(APP, SMFacets.toggle(APP.query, f.field, val.value)); });
        if (f.field === "sev") { b.classList.add("sev-" + val.value); b.insertBefore(SMDom.el("span", { class: "sm-dot", "aria-hidden": "true" }), b.firstChild); }
        section.appendChild(b);
      });
      if (f.values.length > FACET_CAP) section.appendChild(SMDom.el("button", { type: "button", class: "sm-link sm-rail-more", "data-focus": f.field,
        text: all ? "Show fewer" : "Show all " + f.values.length, onclick: function () { APP.facetOpen[f.field] = !all; refreshCounts(APP); } }));
      box.appendChild(section);
    });
  }
  return { PRESETS: PRESETS, presets: presets, validViews: validViews, addView: addView,
    removeView: removeView, viewList: viewList, init: init, refreshCounts: refreshCounts };
})();
if (typeof module !== "undefined" && module.exports) module.exports = SMRail;
if (typeof globalThis !== "undefined") globalThis.SMRail = SMRail;
