/* A small hand-written DOM for booting the report under node, without jsdom: the
 * report has no dependencies and neither do its tests.
 *
 * It covers only what the report's modules use. Layout is faked: every element
 * is 600px tall, so the windowed list draws.
 *
 *   const { makeWindow } = require("./fakedom.js");
 *   const win = makeWindow(html, { storage, wide });   // parses html; wide: media queries match
 *   win.run(scriptText);                          // evaluates in the window
 *   win.key("j"); win.document.getElementById(...)
 *   win.pickFile = () => ({ name: "t.json", text });   // file inputs
 *
 * The page's own timers (toasts, debounce) are unref'd, so a pending toast does
 * not keep node alive. */
"use strict";
const vm = require("node:vm");

const VOID = new Set(["meta", "link", "br", "hr", "img", "input", "area", "base", "col", "embed", "source", "track", "wbr"]);
const RAW = new Set(["script", "style"]);

function decode(s) {
  return s.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos|nbsp);/gi, (m, e) => {
    const l = e.toLowerCase();
    if (l[0] === "#") return String.fromCodePoint(l[1] === "x" ? parseInt(l.slice(2), 16) : parseInt(l.slice(1), 10));
    return { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: "\u00a0" }[l];
  });
}
function escText(s) { return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;"); }
function escAttr(s) { return s.replace(/&/g, "&amp;").replace(/"/g, "&quot;"); }

class Event {
  constructor(type, init) {
    Object.assign(this, { bubbles: true, key: undefined, shiftKey: false, ctrlKey: false, metaKey: false, altKey: false }, init || {});
    this.type = type; this.defaultPrevented = false; this._stop = false;
  }
  preventDefault() { this.defaultPrevented = true; }
  stopPropagation() { this._stop = true; }
}

class Node {
  constructor(doc) { this.ownerDocument = doc; this.parentNode = null; this.childNodes = []; this._listeners = {}; }
  get nextSibling() { const l = this.parentNode ? this.parentNode.childNodes : []; return l[l.indexOf(this) + 1] || null; }
  get firstChild() { return this.childNodes[0] || null; }
  get lastChild() { return this.childNodes[this.childNodes.length - 1] || null; }
  appendChild(n) {
    if (n.parentNode) n.parentNode.removeChild(n);
    n.parentNode = this; this.childNodes.push(n); return n;
  }
  insertBefore(n, ref) {
    if (!ref) return this.appendChild(n);
    if (n.parentNode) n.parentNode.removeChild(n);
    const i = this.childNodes.indexOf(ref);
    n.parentNode = this; this.childNodes.splice(i, 0, n); return n;
  }
  removeChild(n) {
    const i = this.childNodes.indexOf(n);
    if (i === -1) throw new Error("removeChild: not a child");
    this.childNodes.splice(i, 1); n.parentNode = null;
    const doc = this.ownerDocument;
    if (doc && doc._active && (doc._active === n || n.contains(doc._active))) doc._active = null;
    return n;
  }
  remove() { if (this.parentNode) this.parentNode.removeChild(this); }
  contains(n) { for (let x = n; x; x = x.parentNode) if (x === this) return true; return false; }
  addEventListener(type, fn) { (this._listeners[type] = this._listeners[type] || []).push(fn); }
  removeEventListener(type, fn) { const l = this._listeners[type] || []; const i = l.indexOf(fn); if (i !== -1) l.splice(i, 1); }
  dispatchEvent(ev) {
    if (!ev.target) ev.target = this;
    for (let x = this; x && !ev._stop; x = x.parentNode || (x === x.ownerDocument ? null : null)) {
      ev.currentTarget = x;
      (x._listeners[ev.type] || []).slice().forEach((fn) => fn.call(x, ev));
      if (!ev.bubbles) break;
      if (x.nodeType === 9) { const w = x.defaultView; if (w && !ev._stop) (w._listeners[ev.type] || []).slice().forEach((fn) => fn.call(w, ev)); break; }
    }
    return !ev.defaultPrevented;
  }
  get textContent() { return this.childNodes.map((c) => c.textContent).join(""); }
  set textContent(v) {
    this.childNodes.slice().forEach((c) => this.removeChild(c));
    const s = v == null ? "" : String(v);
    if (s) this.appendChild(this.ownerDocument.createTextNode(s));
  }
}

class Text extends Node {
  constructor(doc, data) { super(doc); this.nodeType = 3; this.data = data; }
  get textContent() { return this.data; }
  set textContent(v) { this.data = String(v); }
  get outerHTML() { return this.parentNode && RAW.has(this.parentNode.localName) ? this.data : escText(this.data); }
}

class ClassList {
  constructor(el) { this.el = el; }
  _get() { return (this.el.getAttribute("class") || "").split(/\s+/).filter(Boolean); }
  _set(l) { this.el.setAttribute("class", l.join(" ")); }
  contains(c) { return this._get().includes(c); }
  add(...cs) { const l = this._get(); cs.forEach((c) => { if (!l.includes(c)) l.push(c); }); this._set(l); }
  remove(...cs) { this._set(this._get().filter((c) => !cs.includes(c))); }
  toggle(c, force) {
    const on = force === undefined ? !this.contains(c) : !!force;
    if (on) this.add(c); else this.remove(c);
    return on;
  }
}

class Element extends Node {
  constructor(doc, tag) {
    super(doc);
    this.nodeType = 1; this.localName = tag.toLowerCase(); this.tagName = tag.toUpperCase();
    this._attrs = []; this.style = { setProperty() {}, removeProperty() {} };
    this.classList = new ClassList(this);
    this.scrollTop = 0; this.clientHeight = 600; this.clientWidth = 800; this.isContentEditable = false;
    this._value = null; this._checked = null; this.indeterminate = false; this._selected = null;
  }
  getAttribute(k) { const a = this._attrs.find((x) => x[0] === k.toLowerCase()); return a ? a[1] : null; }
  hasAttribute(k) { return this.getAttribute(k) !== null; }
  setAttribute(k, v) {
    k = k.toLowerCase(); v = String(v);
    const a = this._attrs.find((x) => x[0] === k);
    if (a) a[1] = v; else this._attrs.push([k, v]);
  }
  removeAttribute(k) { k = k.toLowerCase(); this._attrs = this._attrs.filter((x) => x[0] !== k); }
  get id() { return this.getAttribute("id") || ""; }
  set id(v) { this.setAttribute("id", v); }
  get className() { return this.getAttribute("class") || ""; }
  set className(v) { this.setAttribute("class", v); }
  get type() { return (this.getAttribute("type") || (this.localName === "input" ? "text" : "")).toLowerCase(); }
  set type(v) { this.setAttribute("type", v); }
  _flag(name, v) { if (v) this.setAttribute(name, ""); else this.removeAttribute(name); }
  get hidden() { return this.hasAttribute("hidden"); }
  set hidden(v) { this._flag("hidden", v); }
  get inert() { return this.hasAttribute("inert"); }
  set inert(v) { this._flag("inert", v); }
  get disabled() { return this.hasAttribute("disabled"); }
  set disabled(v) { this._flag("disabled", v); }
  get children() { return this.childNodes.filter((c) => c.nodeType === 1); }
  get options() { return this.querySelectorAll("option"); }
  get selected() { return this._selected === null ? this.hasAttribute("selected") : this._selected; }
  set selected(v) { this._selected = !!v; }
  get checked() { return this._checked === null ? this.hasAttribute("checked") : this._checked; }
  set checked(v) { this._checked = !!v; }
  get value() {
    if (this.localName === "select") {
      const opts = this.options, sel = opts.find((o) => o.selected) || opts[0];
      return sel ? sel.value : "";
    }
    if (this.localName === "option") return this.hasAttribute("value") ? this.getAttribute("value") : this.textContent;
    if (this._value !== null) return this._value;
    return this.getAttribute("value") || "";
  }
  set value(v) {
    if (this.localName === "select") { this.options.forEach((o) => { o.selected = o.value === String(v); }); return; }
    this._value = String(v);
  }
  get files() { return this._files || []; }
  focus() {
    for (let x = this; x; x = x.parentNode) if (x.nodeType === 1 && (x.inert || x.hidden)) return;
    const doc = this.ownerDocument;
    if (doc._active && doc._active !== this) doc._active.dispatchEvent(new Event("blur", { bubbles: false }));
    doc._active = this;
  }
  blur() { const doc = this.ownerDocument; if (doc._active === this) doc._active = null; }
  select() {}
  click() {
    for (let x = this; x; x = x.parentNode) if (x.nodeType === 1 && x.inert) return;
    const box = this.localName === "input" && (this.type === "checkbox" || this.type === "radio");
    if (box) this.checked = !this.checked;
    const go = this.dispatchEvent(new Event("click", { shiftKey: !!this._shift }));
    if (box) this.dispatchEvent(new Event("change"));
    /* A file input "opens the picker": win.pickFile(input) returns the chosen
     * {name, text} (or null: cancelled, no change event). */
    const win = this.ownerDocument.defaultView;
    if (go && this.localName === "input" && this.type === "file" && win && win.pickFile) {
      const f = win.pickFile(this);
      if (f) { this._files = [f]; this.dispatchEvent(new Event("change")); }
    }
  }
  getBoundingClientRect() { return { top: 0, left: 0, width: 800, height: 600, bottom: 600, right: 800 }; }
  scrollIntoView() {}
  querySelectorAll(sel) { const out = []; walk(this, (n) => { if (n !== this && matches(n, sel, this)) out.push(n); }); return out; }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  matches(sel) { return matches(this, sel, null); }
  closest(sel) { for (let x = this; x && x.nodeType === 1; x = x.parentNode) if (matches(x, sel, null)) return x; return null; }
  get outerHTML() {
    const attrs = this._attrs.map(([k, v]) => (v === "" ? " " + k : " " + k + '="' + escAttr(v) + '"')).join("");
    if (VOID.has(this.localName)) return "<" + this.localName + attrs + " />";
    return "<" + this.localName + attrs + ">" + this.childNodes.map((c) => c.outerHTML).join("") + "</" + this.localName + ">";
  }
}

function walk(n, fn) { n.childNodes.forEach((c) => { if (c.nodeType === 1) { fn(c); walk(c, fn); } }); }

/* compound: tag#id.cls[attr="v"] ... */
function compound(el, sel) {
  const re = /^([a-z][\w-]*|\*)?((?:#[\w-]+|\.[\w-]+|\[[\w-]+(?:="(?:[^"\\]|\\.)*")?\])*)$/i;
  const m = re.exec(sel);
  if (!m) throw new Error("fakedom: unsupported selector " + sel);
  if (m[1] && m[1] !== "*" && el.localName !== m[1].toLowerCase()) return false;
  const parts = m[2].match(/#[\w-]+|\.[\w-]+|\[[\w-]+(?:="(?:[^"\\]|\\.)*")?\]/g) || [];
  return parts.every((p) => {
    if (p[0] === "#") return el.id === p.slice(1);
    if (p[0] === ".") return el.classList.contains(p.slice(1));
    const a = /^\[([\w-]+)(?:="((?:[^"\\]|\\.)*)")?\]$/.exec(p);
    const v = el.getAttribute(a[1]);
    return a[2] === undefined ? v !== null : v === a[2].replace(/\\(.)/g, "$1");
  });
}
function matches(el, sel, scope) {
  return sel.split(",").some((one) => {
    const parts = one.trim().split(/\s+/);
    if (!compound(el, parts[parts.length - 1])) return false;
    let x = el.parentNode;
    for (let i = parts.length - 2; i >= 0; i--) {
      while (x && x.nodeType === 1 && x !== scope && !compound(x, parts[i])) x = x.parentNode;
      if (!x || x.nodeType !== 1 || x === scope) return false;
      x = x.parentNode;
    }
    return true;
  });
}

class Document extends Node {
  constructor() { super(null); this.ownerDocument = this; this.nodeType = 9; this._active = null; }
  get documentElement() { return this.children[0]; }
  get children() { return this.childNodes.filter((c) => c.nodeType === 1); }
  get body() { return this.documentElement.querySelector("body"); }
  get head() { return this.documentElement.querySelector("head"); }
  /* The body once the focused element has been taken out of the page. */
  get activeElement() {
    for (let x = this._active; x; x = x.parentNode) if (x === this) return this._active;
    return this.body;
  }
  createElement(t) { return new Element(this, t); }
  createElementNS(ns, t) { return new Element(this, t); }
  createTextNode(t) { return new Text(this, String(t)); }
  getElementById(id) { let hit = null; walk(this, (n) => { if (!hit && n.id === id) hit = n; }); return hit; }
  querySelectorAll(sel) { const out = []; walk(this, (n) => { if (matches(n, sel, null)) out.push(n); }); return out; }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  execCommand() { return false; }
}

/* Enough of HTML for the rendered shell: tags, attributes, text, comments, void
 * elements and raw-text script/style. */
function parseHTML(doc, html) {
  const stack = [doc];
  let i = 0;
  const top = () => stack[stack.length - 1];
  while (i < html.length) {
    if (html.startsWith("<!--", i)) { const e = html.indexOf("-->", i); i = e === -1 ? html.length : e + 3; continue; }
    if (html.startsWith("<!", i)) { i = html.indexOf(">", i) + 1; continue; }
    if (html.startsWith("</", i)) {
      const e = html.indexOf(">", i), name = html.slice(i + 2, e).trim().toLowerCase();
      for (let k = stack.length - 1; k > 0; k--) if (stack[k].localName === name) { stack.length = k; break; }
      i = e + 1; continue;
    }
    if (html[i] === "<" && /[a-z]/i.test(html[i + 1] || "")) {
      const m = /^<([a-z][\w-]*)/i.exec(html.slice(i, i + 64));
      const el = doc.createElement(m[1]);
      let j = i + m[0].length;
      const attr = /\s*([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/y;
      for (;;) {
        const rest = /\s*(\/?>)/y; rest.lastIndex = j;
        const end = rest.exec(html);
        if (end) { j = rest.lastIndex; break; }
        attr.lastIndex = j;
        const a = attr.exec(html);
        if (!a) throw new Error("fakedom: bad tag at " + i);
        el.setAttribute(a[1], decode(a[2] !== undefined ? a[2] : a[3] !== undefined ? a[3] : a[4] !== undefined ? a[4] : ""));
        j = attr.lastIndex;
      }
      top().appendChild(el);
      i = j;
      if (RAW.has(el.localName)) {
        const close = html.toLowerCase().indexOf("</" + el.localName, i);
        if (close > i) el.appendChild(doc.createTextNode(html.slice(i, close)));
        i = html.indexOf(">", close) + 1;
      } else if (!VOID.has(el.localName)) stack.push(el);
      continue;
    }
    const next = html.indexOf("<", i + 1), text = html.slice(i, next === -1 ? html.length : next);
    if (stack.length > 1 || text.trim()) top().appendChild(doc.createTextNode(decode(text)));
    i = next === -1 ? html.length : next;
  }
  return doc;
}

function memoryStorage(init) {
  const items = new Map(Object.entries(init || {}));
  return {
    get length() { return items.size; },
    key: (i) => [...items.keys()][i] ?? null,
    getItem: (k) => (items.has(k) ? items.get(k) : null),
    setItem: (k, v) => { items.set(k, String(v)); },
    removeItem: (k) => { items.delete(k); },
    clear: () => items.clear(),
    _items: items,
  };
}

function unref(t) { if (t && typeof t.unref === "function") t.unref(); return t; }
class FileReader {
  constructor() { this.result = null; this.onload = null; this.onerror = null; }
  readAsText(f) {
    unref(setTimeout(() => {
      if (f.error) { if (this.onerror) this.onerror(); return; }
      this.result = String(f.text);
      if (this.onload) this.onload();
    }, 0));
  }
}

function makeWindow(html, opts) {
  const o = opts || {};
  const doc = new Document();
  parseHTML(doc, html);
  const errors = [], downloads = [], dialogs = [];
  const win = {
    _listeners: {},
    addEventListener(type, fn) { (this._listeners[type] = this._listeners[type] || []).push(fn); },
    removeEventListener() {},
    document: doc,
    navigator: { clipboard: { writeText: (t) => { win.clipboard = t; return Promise.resolve(); } } },
    localStorage: o.storage || memoryStorage(),
    getComputedStyle: () => ({ getPropertyValue: (n) => (n === "--row-h" ? "30px" : "") }),
    CSS: { escape: (s) => String(s).replace(/["\\]/g, "\\$&") },
    URL: { createObjectURL: (b) => { downloads.push(b); return "blob:fake"; }, revokeObjectURL() {} },
    Blob: class { constructor(parts, opt) { this.text = parts.join(""); this.type = opt && opt.type; } },
    confirm: (m) => { dialogs.push(m); return o.confirm !== undefined ? o.confirm : true; },
    prompt: () => "TT",
    alert: (m) => { dialogs.push(m); },
    matchMedia: () => ({ matches: !!o.wide, addEventListener() {} }),
    print() {}, btoa,
    setTimeout: (fn, ms, ...a) => unref(setTimeout(fn, ms, ...a)), clearTimeout,
    setInterval: (fn, ms, ...a) => unref(setInterval(fn, ms, ...a)), clearInterval,
    FileReader, console,
    errors, downloads, dialogs,
  };
  doc.defaultView = win;
  const ctx = vm.createContext(win);
  win.window = ctx;
  win.globalThis = ctx;
  win.run = function (code, name) { return vm.runInContext(code, ctx, { filename: name || "report.js" }); };
  /* A keydown at the focused element (or body), with the browser's own default
   * action for Escape in a search field when not prevented. */
  win.key = function (key, init) {
    const target = doc.activeElement || doc.body;
    const ev = new Event("keydown", Object.assign({ key: key, target: target }, init || {}));
    target.dispatchEvent(ev);
    if (!ev.defaultPrevented && key === "Escape" && target.localName === "input" && target.type === "search") {
      target.value = "";   // what Chromium does; it fires `search`, not `input`
    }
    return ev;
  };
  win.Event = Event;
  return ctx;
}

module.exports = { makeWindow, memoryStorage, parseHTML, Document, Event };
