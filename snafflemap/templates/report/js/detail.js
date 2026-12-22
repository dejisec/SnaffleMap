/* SM:detail — the detail pane of the selected row (one finding, or one file with
 * all its rule hits). Secrets are printed as the report embeds them: in clear
 * text, unless it was made with --redact. */
var SMDetail = (function () {
  "use strict";
  function row(label, value) {
    return SMDom.el("div", { class: "sm-d-row" }, [SMDom.el("span", { class: "sm-d-label", text: label }),
      typeof value === "string" ? SMDom.el("span", { text: value }) : value]);
  }
  function section(title, kids) {
    return SMDom.el("section", { class: "sm-d-sec" }, [SMDom.el("h3", { class: "sm-d-h", text: title })].concat(kids));
  }
  // ISO timestamp -> "YYYY-MM-DD HH:MM UTC".
  function fmtDate(s) {
    var str = String(s || ""), d = str.slice(0, 10), t = str.slice(11, 16);
    return t ? d + " " + t + " UTC" : d;
  }
  function copyBtn(text, what) {
    return SMDom.iconBtn("copy", "Copy " + (what || ""), function () { SMDom.copy(text, what); }, "sm-copy");
  }
  /* blank: what to print for an empty text. */
  function code(text, what, blank) {
    return SMDom.el("div", { class: "sm-d-code" }, [SMDom.el("code", { text: text || blank || "" }), copyBtn(text, what)]);
  }
  /* The row stays selected (and focused): it is the keyboard cursor, so j/k, s, x,
   * 1-5 and Enter go on from it after Esc. */
  function close(APP) {
    var pane = document.getElementById("sm-detail");
    var inside = pane.contains(document.activeElement);
    pane.setAttribute("data-open", "false");
    pane.textContent = "";
    if (window.SMList) { SMList.refresh(APP); if (inside) SMList.focusRow(APP); }
  }
  function isOpen() { return document.getElementById("sm-detail").getAttribute("data-open") === "true"; }

  function contextBlock(r) {
    if (!r.context && !r.raw_context) return null;
    var pre = SMDom.el("pre", { class: "sm-d-snippet", tabindex: "0", "aria-label": "Match context" });
    SMDom.highlightInto(pre, r.context, r.match);
    var kids = [];
    if (r.raw_context !== r.context) {
      var box = SMDom.el("input", { type: "checkbox" });
      box.addEventListener("change", function () {
        pre.textContent = "";
        if (box.checked) SMDom.highlightInto(pre, r.raw_context, null); else SMDom.highlightInto(pre, r.context, r.match);
      });
      kids.push(SMDom.el("label", { class: "sm-check", title: "Show the context exactly as Snaffler logged it" +
        (r.context_escaped ? " (Regex.Escape'd)" : "") }, [box, "As logged"]));
    }
    kids.push(pre);
    return SMDom.el("div", { class: "sm-d-snipwrap" }, kids);
  }

  function hitBlock(r, many) {
    var kids = [];
    if (many) kids.push(SMDom.el("div", { class: "sm-d-hit-head" }, [SMDom.severity(r.severity), SMDom.el("strong", { text: r.rule || r.type }),
      SMDom.el("span", { class: "sm-d-dim", text: "score " + r.score })]));
    else if (r.rule) kids.push(row("Rule", r.rule));
    if (r.pattern) kids.push(row("Pattern", SMDom.el("code", { class: "sm-d-pattern", text: r.pattern })));
    var ctx = contextBlock(r);
    if (ctx) kids.push(ctx);
    return kids.length ? SMDom.el("div", { class: "sm-d-hit" }, kids) : null;
  }

  /* The items of all hits' lists, each once: rules that hit the same file often
   * find the same credential and the same reason. */
  function distinct(hits, list, key) {
    var out = [], seen = Object.create(null);
    hits.forEach(function (h) {
      (h[list] || []).forEach(function (x) { var k = key(x); if (!seen[k]) { seen[k] = 1; out.push(x); } });
    });
    return out;
  }
  function credentials(list) {
    if (!list.length) return null;
    return section(list.length === 1 ? "Credential" : "Credentials", list.map(function (c) {
      var flags = [c.crackable ? "needs cracking" : null, c.usable ? "usable as is" : null].filter(Boolean).join(", ");
      return SMDom.el("div", { class: "sm-d-cred" }, [
        c.username ? row("User", code(String(c.username), "user name")) : null,
        row("Secret", code(c.secret == null ? "" : String(c.secret), "secret", "(blank password)")),
        row("Type", String(c.type || "") + (flags ? ", " + flags : "")),
        c.note ? row("Note", String(c.note)) : null]);
    }));
  }
  function detectors(list) {
    if (!list.length) return null;
    return section("Why it matters", list.map(function (d) {
      var kids = [SMDom.el("div", { class: "sm-d-det-head", title: [d.category, d.confidence, d.signal].filter(Boolean).join(", ") }, [
        SMDom.el("strong", { text: d.label }),
        SMDom.el("span", { class: "sm-d-dim", text: "  weight " + d.weight + (d.crackable ? ", crackable" : "") })])];
      if (d.why) kids.push(SMDom.el("p", { class: "sm-d-why", text: d.why }));
      if (d.weight_reason) kids.push(SMDom.el("p", { class: "sm-d-dim", text: d.weight_reason }));
      d.notes.forEach(function (n) { kids.push(SMDom.el("p", { class: "sm-d-dim", text: n })); });
      if (d.action) kids.push(SMDom.el("div", { class: "sm-d-action", title: d.label }, [SMDom.el("code", { text: d.action }), copyBtn(d.action, "command")]));
      if (d.remediation) kids.push(SMDom.el("p", { class: "sm-d-fix" }, [SMDom.el("strong", { text: "Remediation: " }), d.remediation]));
      return SMDom.el("div", { class: "sm-d-det" }, kids);
    }));
  }
  function breakdown(r) {
    if (!r.breakdown.length) return null;
    var table = SMDom.el("table", { class: "sm-d-breakdown" }, [SMDom.el("caption", { class: "sm-visually-hidden", text: "Score breakdown" })]);
    r.breakdown.forEach(function (b) {
      table.appendChild(SMDom.el("tr", {}, [SMDom.el("td", { text: String(b[0]) }), SMDom.el("td", { class: "num", text: (b[1] > 0 ? "+" : "") + b[1] })]));
    });
    table.appendChild(SMDom.el("tr", { class: "total" }, [SMDom.el("td", { text: "score (" + r.tier + ")" }), SMDom.el("td", { class: "num", text: String(r.score) })]));
    return table;
  }
  function retrieve(r) {
    var t = SMCommands.target(r);
    if (!t) return null;
    if (t.kind === "mirrored") {
      var m = r.mirror || {}, kids = [row("Mirror copy", SMDom.el("a", { href: t.href, target: "_blank", rel: "noopener noreferrer", text: t.href }))];
      if (m.size != null) kids.push(row("Copy size", m.size + " bytes" + (m.size_match === false ? ": differs from the logged size, so the file changed after Snaffler saw it" : m.size_match ? " (matches)" : "")));
      if (m.sha256) kids.push(row("SHA-256", code(m.sha256, "SHA-256")));
      return section("Retrieve", kids);
    }
    if (t.kind === "skipped") return section("Retrieve", [SMDom.el("p", { class: "sm-d-dim", text: "Not retrievable by command: " + t.reason + "." })]);
    var cmds = [];
    SMCommands.retrievalCommands(r).forEach(function (c) {
      cmds.push(SMDom.el("p", { class: "sm-d-actlabel", text: c.label }),
        SMDom.el("div", { class: "sm-d-action" }, [SMDom.el("code", { text: c.cmd }), copyBtn(c.cmd, c.tool + " command")]));
    });
    return section("Retrieve", cmds);
  }

  /* What the log says about it, below what the operator acts on. */
  function facts(r, creds) {
    var kids = [];
    if (r.alt_path && r.alt_path !== r.path) kids.push(row("SCCM blob", code(r.path, "blob path")));
    if (r.server_path) kids.push(row("On server", code(r.server_path, "server path")));
    if (r.dfs_namespace) kids.push(row("Via DFS", r.dfs_namespace + (r.dfs_target ? " → " + r.dfs_target : "")));
    kids.push(row("Host", r.host || "(local)"));
    if (r.share) kids.push(row("Share", r.share));
    if (r.type === "share") {
      kids.push(row("Access", ["read", r.can_write ? "write" : null, r.can_modify ? "modify" : null].filter(Boolean).join(", ")));
      if (r.comment) kids.push(row("Comment", r.comment));
    }
    if (r.type === "file") {
      kids.push(row("Size", r.size_human + (r.size != null ? " (" + r.size + " bytes" + (r.size_exact ? "" : ", from a rounded size") + ")" : "")));
      if (r.modified) kids.push(row("Modified", fmtDate(r.modified)));
      if (r.path_uncertain) kids.push(row("Note", "The log did not show unambiguously where this path ends."));
    }
    if (r.found) kids.push(row("Found", fmtDate(r.found)));
    var extractors = creds.map(function (c) { return String(c.extractor || ""); }).filter(function (x, i, all) { return x && all.indexOf(x) === i; });
    if (extractors.length) kids.push(row("Extractor", extractors.join(", ")));
    if (r.delta_status) kids.push(row("Delta", SMDom.el("span", { class: "sm-delta " + r.delta_status, text: r.delta_status + (r.reason ? ": " + r.reason : "") })));
    // Every account that logged the finding: a merge of a low-privilege and a
    // service-account run says which could read it.
    var scanners = [];
    r.source_list.forEach(function (s) { if (s.scanner && scanners.indexOf(s.scanner) < 0) scanners.push(s.scanner); });
    if (scanners.length) kids.push(row(scanners.length === 1 ? "Scanner" : "Scanners", scanners.join(", ")));
    if (r.source_list.length) kids.push(row("Sources", SMDom.el("ul", { class: "sm-d-sources" },
      r.source_list.map(function (s) { return SMDom.el("li", { text: s.label + (s.scanner && scanners.length > 1 ? " (" + s.scanner + ")" : "") }); }))));
    return kids;
  }

  function render(APP, key) {
    var pane = document.getElementById("sm-detail"), same = pane.getAttribute("data-key") === key;
    var top = same ? pane.scrollTop : 0, note = same && pane.querySelector(".sm-note-in"), typed = note ? note.value : "";
    pane.setAttribute("data-key", key);
    SMDom.keepFocus(pane, function () { fill(APP, pane, APP.rowFor(key)); });
    /* A half-typed note outlives a change of the status or the star. */
    if (typed) { note = pane.querySelector(".sm-note-in"); if (note) note.value = typed; }
    pane.querySelectorAll(".sm-d-snippet").forEach(showMatch);
    pane.scrollTop = top;
  }
  /* A long context starts at its match when that would be out of sight. */
  function showMatch(pre) {
    var mark = pre.querySelector("mark");
    if (!mark) return;
    var box = pre.getBoundingClientRect(), at = mark.getBoundingClientRect();
    if (at.bottom > box.bottom) pre.scrollTop += Math.min(at.bottom - box.bottom + 12, at.top - box.top - 12);
  }
  function fill(APP, pane, rowData) {
    pane.textContent = "";
    pane.setAttribute("data-open", "true");
    if (!rowData) { pane.appendChild(SMDom.el("p", { class: "sm-d-empty", text: "Select a finding" })); return; }
    var r = rowData.rec, hits = rowData.shown, many = hits.length > 1;
    pane.appendChild(SMDom.el("div", { class: "sm-d-head" }, [
      SMDom.el("div", { class: "sm-d-top" }, [
        SMDom.el("h2", { class: "sm-d-title", text: r.name || r.logical_path || r.path }),
        starBtn(APP, rowData), SMDom.iconBtn("close", "Close details (Esc)", function () { close(APP); }, "sm-d-close")]),
      SMDom.el("div", { class: "sm-d-sum" }, [SMDom.severity(r.severity),
        SMDom.el("span", { text: "score " + r.score + (r.tier ? ", " + r.tier : "") }), SMDom.el("span", { text: r.type }),
        many ? SMDom.el("span", { text: hits.length + " rule hits" }) : null,
        r.gone ? SMDom.el("span", { class: "sm-delta " + (r.delta_status || "resolved"), text: "gone" }) : null]),
      statusButtons(APP, rowData)]));
    var path = code(r.logical_path || r.path, "path");
    path.className += " sm-d-path";
    pane.appendChild(path);
    var creds = distinct(hits, "credentials", function (c) { return JSON.stringify([c.type, c.username, c.secret, c.note]); });
    /* The best hit, why it matters and how to get it come first; the file's other
     * hits often repeat the same match. */
    var match = hitBlock(r, false);
    var others = hits.filter(function (h) { return h !== r; }).map(function (h) { return hitBlock(h, true); });
    [credentials(creds), match ? section("Match", [match]) : null,
      detectors(distinct(hits, "detectors", function (d) { return JSON.stringify([d.label, d.action, d.weight]); })), retrieve(r),
      others.length ? section(others.length === 1 ? "Other rule hit" : "Other rule hits (" + others.length + ")", others) : null, notes(APP, rowData),
      section(r.type === "file" ? "File" : r.type === "share" ? "Share" : "Folder", facts(r, creds)), scores(r, many), suppressControls(APP, rowData),
    ].forEach(function (n) { if (n) pane.appendChild(n); });
  }

  /* The score's parts; with several rule hits, those of the best one (each rule's
   * score is beside it above). */
  function scores(best, many) {
    var table = breakdown(best);
    return table && section(many && best.rule ? "Score of " + best.rule : "Score", [table]);
  }
  function statusButtons(APP, rowData) {
    var ids = rowData.ids, status = SMView.rowStatus(rowData, APP.store.entry);
    return SMDom.el("div", { class: "sm-d-status", role: "group", "aria-label": "Triage status" + (ids.length > 1 ? " of all " + ids.length + " rule hits" : "") },
      SMStore.STATUSES.map(function (s, i) {
        return SMDom.el("button", { type: "button", class: "sm-btn", "data-status": s, "data-focus": s, "aria-pressed": s === status ? "true" : "false",
          title: s + " (" + (i + 1) + ")", onclick: function () { APP.triageRow(rowData, s); } },
          [SMDom.el("span", { class: "sm-key", "aria-hidden": "true", text: String(i + 1) }), SMView.STATUS_LABEL[s]]);
      }));
  }
  function starBtn(APP, rowData) {
    var starred = SMView.rowStarred(rowData, APP.store.entry);
    var b = SMDom.iconBtn("star", starred ? "Unstar (s)" : "Star (s)", function () { APP.store.setStar(rowData.ids, !starred); APP.triageChanged(); },
      "sm-star" + (starred ? " starred" : ""));
    b.setAttribute("aria-pressed", starred ? "true" : "false");
    b.setAttribute("data-focus", "star");
    return b;
  }
  function notes(APP, rowData) {
    var ids = rowData.ids, kids = [], seen = {};
    rowData.shown.forEach(function (h) {
      (APP.store.entry(h.id).notes || []).forEach(function (n) {
        var k = (n.by || "") + "\u0000" + n.at + "\u0000" + n.text;
        if (seen[k]) return; seen[k] = 1;
        kids.push(SMDom.el("div", { class: "sm-note" }, [
          SMDom.el("div", { text: n.text || "" }),
          SMDom.el("div", { class: "sm-note-by", text: (n.by ? n.by + ", " : "") + fmtDate(n.at) })]));
      });
    });
    var noteIn = SMDom.el("input", { class: "sm-field sm-note-in", "data-focus": "note", type: "text", placeholder: "Add a note and press Enter", "aria-label": "Add a note" });
    noteIn.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter" && noteIn.value.trim()) { APP.store.addNote(ids, noteIn.value.trim()); noteIn.value = ""; APP.triageChanged(); }
    });
    return section("Notes", [noteIn].concat(kids));
  }

  var SUPPRESS_KINDS = [["finding", "this finding"], ["rule", "rule"], ["path", "path"], ["share", "share"], ["host", "host"], ["detector", "detector"]];
  function suppressControls(APP, rowData) {
    var box = SMDom.el("div", { class: "sm-d-supp" });
    var current = rowData.hits.map(function (h) { return APP.store.suppressionOf(h); }).filter(Boolean);
    if (current.length) {
      var s0 = current[0];
      box.appendChild(SMDom.el("p", { class: "sm-d-dim", text: "Hidden by suppression: " + SMView.suppressionLabel(s0) +
        (APP.store.isBaked(s0) ? " (built into this report)" : "") }));
      box.appendChild(SMDom.el("button", { type: "button", class: "sm-btn", text: "Remove that suppression",
        onclick: function () { APP.store.removeSuppression(s0.kind, s0.value); APP.suppressionsChanged(); } }));
    }
    /* Each rule and detector that hit the file; the rest is the same for all hits. */
    var targets = [], offered = Object.create(null);
    SUPPRESS_KINDS.forEach(function (k) {
      if (k[0] === "finding" && rowData.hits.length > 1) return;
      [rowData.rec].concat(rowData.shown).forEach(function (h) {
        var s = SMStore.suppressionFor(h, k[0]), id = s && k[0] + " " + s.kind + " " + s.value;
        if (s && !offered[id]) { offered[id] = true; targets.push({ label: k[1], s: s }); }
      });
    });
    var menu = SMDom.el("select", { class: "sm-field sm-d-supsel", "aria-label": "Suppress" }, [SMDom.el("option", { value: "", text: "Suppress…" })]
      .concat(targets.map(function (t, i) {
        return SMDom.el("option", { value: String(i), text: "Suppress " + t.label + ": " + SMView.suppressionLabel(t.s) });
      })));
    /* Counts cost a pass over every finding each: only when asked for. */
    var counted = false;
    function count() {
      if (counted) return; counted = true;
      targets.forEach(function (t, i) { menu.options[i + 1].textContent += " (" + countMatching(APP, t.s) + ")"; });
    }
    menu.addEventListener("focus", count);
    menu.addEventListener("mousedown", count);
    menu.addEventListener("change", function () {
      var t = targets[+menu.value];
      if (!t) return;
      menu.blur();
      var n = countMatching(APP, t.s);
      var added = APP.store.addSuppression(t.s.kind, t.s.value);
      APP.suppressionsChanged();
      if (!added) return;
      if (!APP.showSuppressed) close(APP);
      SMDom.toast("Suppressed " + SMView.suppressionLabel(t.s) + " · " + n + " hidden", "Undo", function () {
        APP.store.removeSuppression(added.kind, added.value); APP.suppressionsChanged();
      });
    });
    box.appendChild(menu);
    return section("Suppress", [box]);
  }
  function countMatching(APP, s) {
    var n = 0;
    APP.model.findings.forEach(function (x) {
      if (SMStore.matchSuppression([s], { rule_name: x.type !== "dir" && x.rule ? x.rule : null, path: x.logical_path, server_path: x.server_path,
        finding_id: x.id, detector_ids: x.detector_ids }) !== -1) n++;
    });
    return n;
  }
  return { render: render, close: close, isOpen: isOpen };
})();
