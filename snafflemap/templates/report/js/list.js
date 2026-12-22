/* SM:list — the findings grid: one persistent windowed viewport.
 *
 * The viewport is built once: setRows() swaps the lines it windows over, a
 * ResizeObserver redraws on resize, and nothing is drawn while the workbench is
 * hidden. Every line, group headers included, is --row-h tall (read from the CSS
 * once), so grouped lists window too and j/k never land on an undrawn row. The
 * column header is a sticky line of the same height inside the viewport, so it
 * scrolls sideways with the rows.
 *
 * APP.lines is what is shown: rows (SMView.toRows) and, when grouping, group
 * headers. APP.selectedKey is the row the detail pane shows, APP.selection the
 * rows ticked for bulk actions. */
var SMList = (function () {
  "use strict";
  var OVERSCAN = 8, rowH = 30;
  var SEV_CLASS = { Black: "sev-black", Red: "sev-red", Yellow: "sev-yellow", Green: "sev-green", Gray: "sev-gray" };
  /* [column, label, sort key] */
  var COLS = [["severity", "Severity", "severity"], ["score", "Score", "score"], ["name", "Name", "name"], ["location", "Location", "path"],
    ["rule", "Rule", "rule"], ["size", "Size", "size"], ["modified", "Modified", "modified"], ["status", "Status", null]];
  var host = null, head = null, vp = null, spacer = null, pool = null, dirty = true, app = null;

  function init(APP) {
    app = APP;
    host = document.getElementById("sm-list");
    host.textContent = "";
    head = SMDom.el("div", { class: "sm-row sm-head", role: "row", "aria-rowindex": "1" });
    vp = SMDom.el("div", { class: "sm-vp", role: "rowgroup" });
    spacer = SMDom.el("div", { class: "sm-vp-spacer" });
    pool = SMDom.el("div", { class: "sm-vp-pool" });
    spacer.appendChild(pool); vp.appendChild(head); vp.appendChild(spacer);
    host.appendChild(vp);
    var css = typeof getComputedStyle === "function" ? parseFloat(getComputedStyle(document.documentElement).getPropertyValue("--row-h")) : NaN;
    if (css > 0) rowH = css;
    vp.addEventListener("scroll", draw);
    if (typeof ResizeObserver === "function") new ResizeObserver(function () { draw(); }).observe(vp);
    else window.addEventListener("resize", draw);
  }

  function visible() { return host && !host.hidden && vp.clientHeight > 0; }

  function header(APP) { SMDom.keepFocus(head, function () { drawHeader(APP); }); }
  function drawHeader(APP) {
    head.textContent = "";
    var all = SMDom.el("input", { type: "checkbox", class: "sm-rowsel", "data-focus": "all", "aria-label": "Select all shown" });
    var rows = APP.rows || [];
    var nsel = rows.filter(function (r) { return APP.selection[r.key]; }).length;
    all.checked = rows.length > 0 && nsel === rows.length;
    all.indeterminate = nsel > 0 && nsel < rows.length;
    all.addEventListener("change", function () {
      APP.selection = {};
      if (all.checked) rows.forEach(function (r) { APP.selection[r.key] = true; });
      APP.selectionChanged();
    });
    head.appendChild(SMDom.el("span", { class: "sm-cell sm-sel", role: "columnheader" }, [all]));
    var keys = APP.sortKeys || [];
    COLS.forEach(function (c) {
      var key = c[2], cls = "sm-cell sm-col-" + c[0];
      if (!key) { head.appendChild(SMDom.el("span", { class: cls, role: "columnheader", text: c[1] })); return; }
      var at = keys.map(function (k) { return k.name; }).indexOf(key), on = at !== -1;
      var way = on ? (keys[at].descending ? "descending" : "ascending") : "none";
      var btn = SMDom.el("button", { type: "button", class: "sm-sort" + (on ? " on" : ""), "data-focus": key,
        title: "Sort by " + c[1].toLowerCase() + "; Shift-click to add it to the sort (now: " + SMSort.formatKeys(keys) + ")" }, [
        c[1], on ? SMDom.el("span", { class: "sm-sort-ind" + (keys[at].descending ? " desc" : ""), "aria-hidden": "true" }) : null,
        on && keys.length > 1 ? SMDom.el("span", { class: "sm-sort-n", "aria-hidden": "true", text: String(at + 1) }) : null,
        /* aria-sort is for one column only. */
        at > 0 ? SMDom.el("span", { class: "sm-visually-hidden", text: ", sort key " + (at + 1) + ", " + way }) : null]);
      btn.addEventListener("click", function (ev) { APP.sortKeys = SMSort.toggleColumn(APP.sortKeys, key, ev.shiftKey); APP.applyQuery({ keepScroll: false }); });
      head.appendChild(SMDom.el("span", { class: cls, role: "columnheader", "aria-sort": at === 0 ? way : "none" }, [btn]));
    });
    head.appendChild(SMDom.el("span", { class: "sm-cell sm-star-cell", role: "columnheader" }, [SMDom.el("span", { class: "sm-visually-hidden", text: "Star" })]));
  }

  function badge(cls, text, title) { return SMDom.el("span", { class: "sm-badge " + cls, text: text, title: title || null }); }

  function rowEl(APP, row, index) {
    var r = row.rec, entryOf = APP.store.entry;
    var sev = r.severity, status = SMView.rowStatus(row, entryOf), starred = SMView.rowStarred(row, entryOf);
    var selected = row.key === APP.selectedKey;
    var el = SMDom.el("div", { class: "sm-row " + (SEV_CLASS[sev] || ""), role: "row", "data-key": row.key, "data-focus": "row",
      "aria-rowindex": String(index + 2), "aria-selected": selected ? "true" : "false", tabindex: selected ? "0" : "-1" });
    if (selected) el.classList.add("selected");
    if (r.gone) el.classList.add("gone");
    if (status !== "new" && status !== "mixed") el.classList.add("reviewed");
    var sup = row.hits.every(function (h) { return APP.store.isSuppressed(h); });
    if (sup) el.classList.add("suppressed");
    var sel = SMDom.el("input", { type: "checkbox", class: "sm-rowsel", "data-focus": "tick", "aria-label": "Select " + (r.name || r.path) });
    sel.checked = !!APP.selection[row.key];
    sel.addEventListener("click", function (e) {
      e.stopPropagation();
      if (e.shiftKey && APP.lastTicked) SMView.rangeKeys(APP.lines, APP.lastTicked, row.key).forEach(function (k) { APP.selection[k] = sel.checked; });
      else APP.selection[row.key] = sel.checked;
      if (!sel.checked) delete APP.selection[row.key];
      APP.lastTicked = row.key;
      APP.selectionChanged();
    });
    el.appendChild(SMDom.el("span", { class: "sm-cell sm-sel", role: "gridcell" }, [sel]));
    el.appendChild(SMDom.el("span", { class: "sm-cell sm-col-severity", role: "gridcell" }, [SMDom.severity(sev)]));
    el.appendChild(SMDom.el("span", { class: "sm-cell sm-col-score", role: "gridcell", text: String(r.score) }));
    var name = SMDom.el("span", { class: "sm-cell sm-col-name", role: "gridcell", title: r.logical_path || r.path },
      [SMDom.el("span", { class: "sm-name", text: r.name || r.logical_path || r.path || "(no name)" })]);
    if (r.type !== "file") name.appendChild(badge("sm-type", r.type));
    /* "persisted" is what most rows are: the detail pane says it. */
    if (r.delta_status && r.delta_status !== "persisted") name.appendChild(badge("sm-delta " + r.delta_status, r.delta_status, "delta: " + r.delta_status));
    if (sup) name.appendChild(badge("sm-supp", "suppressed", SMView.suppressionLabel(APP.store.suppressionOf(row.hits[0]) || { kind: "", value: "" })));
    el.appendChild(name);
    var at = SMView.location(r, APP.domain);
    el.appendChild(SMDom.el("span", { class: "sm-cell sm-col-location", role: "gridcell", title: r.logical_path || r.path }, [
      SMDom.el("span", { class: "sm-loc-head", text: at.head }), SMDom.el("span", { class: "sm-loc-tail", text: at.tail })]));
    var rules = SMView.rowRules(row);
    el.appendChild(SMDom.el("span", { class: "sm-cell sm-col-rule", role: "gridcell", title: rules.join(", ") || null }, [
      SMDom.el("span", { class: "sm-rule-name", text: rules[0] || (r.type === "share" ? r.comment : "") }),
      rules.length > 1 ? SMDom.el("span", { class: "sm-rule-more", text: " +" + (rules.length - 1) }) : null]));
    el.appendChild(SMDom.el("span", { class: "sm-cell sm-col-size", role: "gridcell", text: r.type === "file" ? r.size_human : "" }));
    el.appendChild(SMDom.el("span", { class: "sm-cell sm-col-modified", role: "gridcell", text: (r.modified || "").slice(0, 10) }));
    el.appendChild(SMDom.el("span", { class: "sm-cell sm-col-status", role: "gridcell" }, [
      badge("st-" + status, SMView.STATUS_LABEL[status] || status, "triage: " + status)]));
    var star = SMDom.el("button", { type: "button", class: "sm-star" + (starred ? " starred" : ""), "data-focus": "star", "aria-pressed": starred ? "true" : "false",
      "aria-label": starred ? "Unstar" : "Star", title: starred ? "Unstar (s)" : "Star (s)" }, [SMDom.icon("star")]);
    star.addEventListener("click", function (ev) {
      ev.stopPropagation();
      APP.store.setStar(row.ids, !starred);
      APP.triageChanged();
    });
    el.appendChild(SMDom.el("span", { class: "sm-cell sm-star-cell", role: "gridcell" }, [star]));
    el.addEventListener("click", function () { select(APP, row.key, { focus: false }); });
    return el;
  }
  function headEl(line, index) {
    return SMDom.el("div", { class: "sm-row sm-group-head", role: "row", "aria-rowindex": String(index + 2) }, [
      SMDom.el("span", { class: "sm-cell", role: "gridcell", text: line.label }), SMDom.el("span", { class: "sm-dim", role: "gridcell", text: String(line.count) })]);
  }

  function draw() {
    if (!app || !host) return;
    if (!visible()) { dirty = true; return; }
    dirty = false;
    vp.classList.toggle("scrolled", vp.scrollLeft > 0);
    var lines = app.lines || [];
    var range = SMView.windowRange(vp.scrollTop, vp.clientHeight - rowH, rowH, lines.length, OVERSCAN);
    SMDom.keepFocus(pool, function () { fill(lines, range); });
  }
  function fill(lines, range) {
    pool.textContent = "";
    pool.style.transform = "translateY(" + range.start * rowH + "px)";
    for (var i = range.start; i < range.end; i++) {
      var line = lines[i];
      pool.appendChild(line.head ? headEl(line, i) : rowEl(app, line, i));
    }
    if (!lines.length) pool.appendChild(SMDom.el("div", { class: "sm-empty", role: "row" }, [SMDom.el("div", { role: "gridcell" }, [
      SMDom.el("p", { text: app.emptyText || "No findings." }),
      app.query ? SMDom.el("button", { type: "button", class: "sm-btn", text: "Clear the query", onclick: function () { app.setQuery(""); } }) : null])]));
  }

  /* keepScroll: a triage or suppression change, not a new query, so stay where the
   * operator is. */
  function setRows(APP, opts) {
    app = APP;
    header(APP);
    host.setAttribute("aria-rowcount", String((APP.lines || []).length + 1));
    spacer.style.height = (APP.lines || []).length * rowH + "px";
    if (!(opts && opts.keepScroll)) vp.scrollTop = 0;
    draw();
  }
  function refresh(APP) { app = APP; header(APP); draw(); }
  /* Draw what was skipped while hidden. */
  function show(APP) { app = APP; if (dirty) draw(); }

  function indexOfKey(APP, key) {
    var lines = APP.lines || [];
    for (var i = 0; i < lines.length; i++) if (!lines[i].head && lines[i].key === key) return i;
    return -1;
  }
  function ensureVisible(APP, key) {
    var i = indexOfKey(APP, key);
    if (i < 0 || !visible()) return;
    var top = SMView.scrollFor(i, vp.scrollTop, vp.clientHeight, rowH, rowH);
    if (top !== null) vp.scrollTop = top;
  }
  /* Focus the selected row, if it is drawn. */
  function focusRow(APP) {
    var key = APP.selectedKey;
    if (!key) return;
    var n = pool.querySelector('.sm-row[data-key="' + (typeof CSS !== "undefined" && CSS.escape ? CSS.escape(key) : key) + '"]');
    if (n) n.focus({ preventScroll: true });
  }
  function select(APP, key, opts) {
    APP.selectedKey = key;
    var at = indexOfKey(APP, key);
    if (at !== -1) APP.selectedIndex = at;
    ensureVisible(APP, key);
    draw();
    if (opts && opts.focus) focusRow(APP);
    if (window.SMDetail) SMDetail.render(APP, key);
  }
  /* Move the selection by delta rows (j/k), skipping group headers. When the
   * selected row has just left the list, from where it was (SMView.moveIndex). */
  function move(APP, delta) {
    var lines = APP.lines || [];
    var j = SMView.moveIndex(lines, APP.selectedKey, APP.selectedKey ? APP.selectedIndex : null, delta);
    if (j < 0) return;
    select(APP, lines[j].key, { focus: true });
  }
  /* Remember where the selected row is before the lines change. */
  function rememberSelection(APP) {
    var at = APP.selectedKey ? indexOfKey(APP, APP.selectedKey) : -1;
    if (at !== -1) APP.selectedIndex = at;
  }
  return { init: init, setRows: setRows, refresh: refresh, show: show, select: select, move: move, focusRow: focusRow, rememberSelection: rememberSelection,
    ensureVisible: ensureVisible, rowHeight: function () { return rowH; } };
})();
