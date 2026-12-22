/* SM:map — host -> share -> finding tree of the list's rows, with those of each
 * severity counted in columns.
 *
 * Open/closed state is kept per node across renders, share leaves are only built
 * when a share is opened, at most LEAF_CAP at a time, and each host's and
 * share's filter button narrows the current query without dropping the rest of
 * it. */
var SMMap = (function () {
  "use strict";
  var LEAF_CAP = 200, HOST_CAP = 500;

  function filterBtn(APP, label, host, share) {
    return SMDom.el("button", { type: "button", class: "sm-link sm-map-jump", text: "Filter", title: "Show only " + label + " in the workbench",
      "aria-label": "Filter to " + label,
      onclick: function (ev) {
        ev.preventDefault(); ev.stopPropagation();
        APP.setQuery(SMView.mapFilter(APP.query, host, share));
        APP.setView("workbench");
      } });
  }
  function leaves(APP, sEl, s, limit) {
    var items = SMSort.sortFindings(s.items, APP.sortKeys);
    items.slice(0, limit).forEach(function (r) {
      var row = APP.rowByKey["file:" + r.group], st = row ? SMView.rowStatus(row, APP.store.entry) : APP.store.entry(r.id).status;
      var at = SMView.location(r, ""), dir = (at.head + at.tail).split("\\").slice(r.host ? 2 : 0).join("\\");
      var leaf = SMDom.el("button", { type: "button", class: "sm-map-leaf", title: r.logical_path || r.path }, [
        SMDom.severity(r.severity),
        SMDom.el("span", { class: "sm-map-leaf-name", text: r.name || r.path }),
        SMDom.el("code", { class: "sm-dim", text: r.type === "file" ? dir : r.type }),
        SMDom.el("span", { class: "sm-dim sm-map-rule", text: r.rule || "" }),
        st !== "new" ? SMDom.el("span", { class: "sm-badge st-" + st, text: SMView.STATUS_LABEL[st] || st }) : null]);
      leaf.addEventListener("click", function () { APP.setView("workbench"); APP.selectFinding(r.id); });
      sEl.appendChild(leaf);
    });
    if (items.length > limit) {
      var more = SMDom.el("button", { type: "button", class: "sm-btn sm-map-more", text: "Show " + Math.min(items.length - limit, 1000) + " more of " + (items.length - limit) });
      more.addEventListener("click", function () { more.remove(); leaves(APP, sEl, { items: items.slice(limit) }, 1000); });
      sEl.appendChild(more);
    }
  }
  /* The severities the shown findings have: a column each. */
  function columns(recs) {
    return SMView.SEV_ORDER.filter(function (sev) { return recs.some(function (r) { return r.severity === sev; }); });
  }
  function headLine(cols) {
    return SMDom.el("div", { class: "sm-map-line sm-map-head" }, [SMDom.el("span", { text: "Host and share" })]
      .concat(cols.map(function (sev) { return SMDom.el("span", { class: "sm-map-sev sev-" + sev.toLowerCase(), title: sev }, [SMDom.el("i", { class: "sm-dot", "aria-hidden": "true" }), sev]); }),
        [SMDom.el("span", { class: "sm-map-total", text: "All" }), SMDom.el("span")]));
  }
  function summary(cols, node, filter, extra) {
    return SMDom.el("summary", { class: "sm-map-sum sm-map-line" }, [
      SMDom.el("span", { class: "sm-map-label" }, [SMDom.icon("chevron"), SMDom.el("span", { class: "sm-map-name", text: node.label }),
        extra ? SMDom.el("span", { class: "sm-dim", text: extra }) : null])]
      .concat(cols.map(function (sev) {
        var n = node.sev[sev] || 0;
        return SMDom.el("span", { class: "sm-map-n" + (n ? "" : " zero"), text: String(n), title: n + " " + sev });
      }), [SMDom.el("span", { class: "sm-map-count", text: String(node.count) }), filter]));
  }

  function render(APP) {
    var host = document.getElementById("sm-map");
    host.textContent = "";
    var recs = (APP.rows || []).map(function (row) { return row.rec; }).filter(function (r) { return !r.gone; });
    APP.mapOpen = APP.mapOpen || {};
    if (!recs.length) {
      host.appendChild(SMDom.el("p", { class: "sm-map-note", text: "No findings match the query." }));
      return;
    }
    var cols = columns(recs);
    host.style.setProperty("--cols", String(cols.length));
    host.appendChild(headLine(cols));
    var tree = SMView.mapTree(recs);
    tree.slice(0, HOST_CAP).forEach(function (h) {
      var hEl = SMDom.el("details", { class: "sm-map-host" });
      hEl.open = APP.mapOpen[h.key] !== undefined ? APP.mapOpen[h.key] : tree.length <= 20;
      hEl.appendChild(summary(cols, h, filterBtn(APP, h.label, h.host)));
      var built = false;
      function build() {
        if (built) return; built = true;
        h.shares.forEach(function (s) {
          var sEl = SMDom.el("details", { class: "sm-map-share" });
          sEl.open = !!APP.mapOpen[s.key];
          sEl.appendChild(summary(cols, s, filterBtn(APP, (h.host ? "\\\\" + h.host + "\\" : "") + s.label, h.host, s.share),
            s.dfs.length ? "via " + s.dfs.join(", ") : ""));
          var filled = false;
          function fill() { if (!filled) { filled = true; leaves(APP, sEl, s, LEAF_CAP); } }
          if (sEl.open) fill();
          sEl.addEventListener("toggle", function () { APP.mapOpen[s.key] = sEl.open; if (sEl.open) fill(); });
          hEl.appendChild(sEl);
        });
      }
      if (hEl.open) build();
      hEl.addEventListener("toggle", function () { APP.mapOpen[h.key] = hEl.open; if (hEl.open) build(); });
      host.appendChild(hEl);
    });
    if (tree.length > HOST_CAP) host.appendChild(SMDom.el("p", { class: "sm-map-note",
      text: (tree.length - HOST_CAP) + " more hosts not shown: narrow the query." }));
  }
  return { render: render };
})();
