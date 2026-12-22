/* SM:dom — DOM helpers. spanParts is pure; the rest needs a document. Every
 * value reaches the DOM as text or an attribute, never as markup, and listeners
 * are attached with addEventListener: the report's CSP allows no inline
 * handlers. */
var SMDom = (function () {
  "use strict";
  // The context cut around the matched text at *span*, [start, end] in UTF-16
  // code units (report_data.py match_span): only that one occurrence is the match.
  function spanParts(text, span) {
    text = String(text == null ? "" : text);
    if (!span || !(span[0] >= 0) || !(span[1] > span[0]) || span[1] > text.length)
      return [{ t: text, hit: false }];
    var out = [];
    if (span[0] > 0) out.push({ t: text.slice(0, span[0]), hit: false });
    out.push({ t: text.slice(span[0], span[1]), hit: true });
    if (span[1] < text.length) out.push({ t: text.slice(span[1]), hit: false });
    return out;
  }
  /* el("button", {class, text, onclick, "aria-label": ...}, [children]). A
   * false/null attribute is left out; true writes an empty attribute. */
  function el(tag, attrs, kids) {
    var n = document.createElement(tag);
    if (attrs) Object.keys(attrs).forEach(function (k) {
      var v = attrs[k];
      if (k === "class") n.className = v;
      else if (k === "text") n.textContent = v == null ? "" : String(v);
      else if (k.slice(0, 2) === "on" && typeof v === "function") n.addEventListener(k.slice(2), v);
      else if (v === true) n.setAttribute(k, "");
      else if (v != null && v !== false) n.setAttribute(k, String(v));
    });
    (kids || []).forEach(function (c) {
      if (c == null || c === false) return;
      n.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    });
    return n;
  }
  /* The report's icons: one path each, drawn in currentColor on a 16px grid. */
  var ICONS = {
    star: "m8 1.8 1.9 4 4.3.5-3.2 3 .9 4.3L8 11.4l-3.9 2.2.9-4.3-3.2-3 4.3-.5z",
    close: "m4 4 8 8m0-8-8 8",
    copy: "M5.5 5.5V3a.5.5 0 0 1 .5-.5h7a.5.5 0 0 1 .5.5v7a.5.5 0 0 1-.5.5h-2.5M3 5.5h7a.5.5 0 0 1 .5.5v7a.5.5 0 0 1-.5.5H3a.5.5 0 0 1-.5-.5V6a.5.5 0 0 1 .5-.5Z",
    chevron: "m6 3.5 4.5 4.5L6 12.5",
  };
  function icon(name) {
    var ns = "http://www.w3.org/2000/svg", s = document.createElementNS(ns, "svg"), p = document.createElementNS(ns, "path");
    s.setAttribute("class", "sm-icon"); s.setAttribute("viewBox", "0 0 16 16"); s.setAttribute("aria-hidden", "true");
    p.setAttribute("d", ICONS[name]); s.appendChild(p);
    return s;
  }
  /* A button that is only an icon: label names it, for the eye (title) and for
   * assistive tech. */
  function iconBtn(name, label, onclick, cls) {
    return el("button", { type: "button", class: "sm-icon-btn" + (cls ? " " + cls : ""), title: label, "aria-label": label, onclick: onclick }, [icon(name)]);
  }
  /* A severity: its dot and its name. */
  function severity(sev) {
    return el("span", { class: "sm-sev sev-" + sev.toLowerCase() }, [el("span", { class: "sm-dot", "aria-hidden": "true" }), sev]);
  }
  function highlightInto(node, text, span) {
    spanParts(text, span).forEach(function (p) {
      if (p.hit) node.appendChild(el("mark", { text: p.t }));
      else node.appendChild(document.createTextNode(p.t));
    });
    return node;
  }

  /* Run redraw, which rebuilds what is in box, and put the focus back on the
   * control that had it: the one with the same data-focus, in the row with the
   * same data-key. */
  function keepFocus(box, redraw) {
    function name(n) {
      var id = n.getAttribute("data-focus"), row = n;
      while (row !== box && !row.getAttribute("data-key")) row = row.parentNode;
      return id && id + " " + (row === box ? "" : row.getAttribute("data-key"));
    }
    var had = document.activeElement, want = had && had !== box && box.contains(had) ? name(had) : null;
    redraw();
    if (!want || box.contains(document.activeElement)) return;
    var again = Array.prototype.filter.call(box.querySelectorAll("[data-focus]"), function (n) { return name(n) === want; })[0];
    if (again) again.focus({ preventScroll: true });
  }

  var toastTimer = null;
  function hideToast() {
    var h = document.getElementById("sm-toast");
    if (h) h.setAttribute("data-show", "false");
    if (toastTimer) { clearTimeout(toastTimer); toastTimer = null; }
  }
  function toast(message, actionLabel, onAction, ms) {
    var h = document.getElementById("sm-toast");
    if (!h) return;
    h.textContent = "";
    h.appendChild(el("span", { class: "sm-toast-msg", text: message }));
    if (actionLabel) h.appendChild(el("button", { type: "button", class: "sm-btn sm-toast-act", text: actionLabel,
      onclick: function () { hideToast(); if (onAction) onAction(); } }));
    h.appendChild(iconBtn("close", "Dismiss", hideToast));
    h.setAttribute("data-show", "true");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(hideToast, ms || 6000);
  }

  function execCopy(text) {
    var ta = document.createElement("textarea");
    ta.value = text; ta.setAttribute("readonly", ""); ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    var ok = false;
    try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
    document.body.removeChild(ta);
    return ok;
  }
  /* Copy text; resolves true/false and says which. Some browsers refuse the async
   * clipboard API on file://: then execCommand is tried. */
  function copy(text, label) {
    var done = function (ok) {
      toast(ok ? "Copied" + (label ? " " + label : "") : "Copy failed: select the text and copy it by hand", null, null, ok ? 1800 : 5000);
      return ok;
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).then(function () { return done(true); },
        function () { return done(execCopy(text)); });
    }
    return Promise.resolve(done(execCopy(text)));
  }
  /* The object URL is revoked later: revoking it in the same tick can cancel the
   * download. */
  function download(content, filename, mime) {
    var blob = new Blob([content], { type: mime });
    var url = URL.createObjectURL(blob);
    var a = el("a", { href: url, download: filename });
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1500);
  }

  return { spanParts: spanParts, el: el, icon: icon, iconBtn: iconBtn, severity: severity, keepFocus: keepFocus, highlightInto: highlightInto, copy: copy, toast: toast,
    hideToast: hideToast, download: download };
})();
if (typeof module !== "undefined" && module.exports) module.exports = SMDom;
if (typeof globalThis !== "undefined") globalThis.SMDom = SMDom;
