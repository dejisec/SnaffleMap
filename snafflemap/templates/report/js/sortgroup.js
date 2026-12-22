/* SM:sortgroup — sorting and grouping (pure, no DOM).
 *
 * A port of snafflemap/sorters.py, whose module docstring is the specification;
 * tests/conformance/sort_vectors.json is run against both. Strings compare by
 * code point, like Python.
 *
 * Records are report records (SMData.record) or query-vector records: both carry
 * severity, score, logical_path/path, host, share, rule, size, modified, found,
 * type and id. */
var SMSort = (function () {
  "use strict";
  var SEV = { Black: 0, Red: 1, Yellow: 2, Green: 3, Gray: 4 };
  var TYPE_RANK = { file: 0, share: 1, dir: 2 };
  /* In sorters.SORT_KEYS order. */
  var SORT_KEYS = ["severity", "score", "path", "host", "share", "rule", "size", "modified", "found", "type"];
  /* Not CLI keys. */
  var UI_KEYS = SORT_KEYS.concat(["name"]);
  var DEFAULT_KEYS = ["severity", "-score"];   /* cli.DEFAULT_SORT */
  var TIE_BREAKERS = ["severity", "path"];

  function SortError(message) { this.name = "SortError"; this.message = message; }
  SortError.prototype = Object.create(Error.prototype);
  SortError.prototype.constructor = SortError;

  function text(v) { return v ? String(v).toLowerCase() : null; }
  function time(v) {
    if (v == null || v === "") return null;
    var ms = typeof v === "number" ? v : Date.parse(v);
    return isNaN(ms) ? null : ms;
  }
  function isFile(r) { return (r.type || "file") === "file"; }
  var EXTRACT = {
    severity: function (r) { return SEV[r.severity] == null ? null : SEV[r.severity]; },
    score: function (r) { return typeof r.score === "number" ? r.score : null; },
    path: function (r) { return text(r.logical_path || r.alt_path || r.path); },
    host: function (r) { return text(r.host); },
    share: function (r) { return text(r.share); },
    rule: function (r) { return r.type === "dir" ? null : text(r.rule); },
    size: function (r) { return isFile(r) && typeof r.size === "number" ? r.size : null; },
    modified: function (r) { return isFile(r) ? time(r.modified) : null; },
    found: function (r) { return time(r.found); },
    type: function (r) { return TYPE_RANK[r.type || "file"]; },
    name: function (r) { return text(r.name); },
  };

  /* Code point order (Python str comparison): UTF-16 order differs only between
   * surrogates and U+E000..U+FFFF, so those units are remapped. */
  function unit(c) { return c >= 0xd800 && c <= 0xdfff ? c + 0x2000 : c >= 0xe000 ? c - 0x800 : c; }
  function cmpStr(a, b) {
    var n = Math.min(a.length, b.length);
    for (var i = 0; i < n; i++) {
      var x = a.charCodeAt(i), y = b.charCodeAt(i);
      if (x !== y) return unit(x) - unit(y);
    }
    return a.length - b.length;
  }
  function cmp(a, b) {
    if (typeof a === "string") return cmpStr(a, b);
    return a < b ? -1 : a > b ? 1 : 0;
  }

  /* "severity,-score" or ["severity", "-score"] (or parsed keys) -> [{name,
   * descending}]. Throws SortError like sorters.parse_sort_keys; allowed defaults
   * to the CLI's keys. */
  function parseSortKeys(spec, allowed) {
    allowed = allowed || SORT_KEYS;
    var items = typeof spec === "string" ? spec.split(",") : spec || [];
    return items.map(function (item) {
      if (item && typeof item === "object") {
        if (allowed.indexOf(item.name) === -1) throw new SortError("unknown sort key '" + item.name + "'");
        return { name: item.name, descending: !!item.descending };
      }
      var token = String(item).trim();
      if (!token) throw new SortError("empty sort key in " + JSON.stringify(spec));
      var descending = token[0] === "-";
      var name = (descending ? token.slice(1) : token).trim().toLowerCase();
      if (allowed.indexOf(name) === -1)
        throw new SortError("unknown sort key '" + token + "'; use " + allowed.join(", ") + " (prefix '-' for descending)");
      return { name: name, descending: descending };
    });
  }
  function formatKeys(keys) {
    return parseSortKeys(keys, UI_KEYS).map(function (k) { return (k.descending ? "-" : "") + k.name; }).join(",");
  }
  /* The embedded CLI keys (SM.sort), else the CLI default. */
  function initialKeys(SM) {
    try {
      var keys = SM && Array.isArray(SM.sort) && SM.sort.length ? parseSortKeys(SM.sort) : null;
      if (keys) return keys;
    } catch (e) { if (!(e instanceof SortError)) throw e; }
    return parseSortKeys(DEFAULT_KEYS);
  }
  /* The columns whose first click sorts highest, largest or newest first. */
  var DESCENDING_FIRST = ["score", "size", "modified"];
  /* A column header click: sort by that column alone, or flip it when it already
   * is the only key. add (Shift-click): append the column as the last key, then
   * flip it, then take it out. */
  function toggleColumn(keys, name, add) {
    var parsed = parseSortKeys(keys || [], UI_KEYS);
    var first = { name: name, descending: DESCENDING_FIRST.indexOf(name) !== -1 };
    var had = parsed.filter(function (k) { return k.name === name; })[0];
    var flipped = had && { name: name, descending: !had.descending };
    if (had && parsed.length === 1) return [flipped];
    if (!add) return [first];
    if (!had) return parsed.concat([first]);
    if (had.descending !== first.descending) return parsed.filter(function (k) { return k !== had; });
    return parsed.map(function (k) { return k === had ? flipped : k; });
  }

  function comparator(keys) {
    var parsed = parseSortKeys(keys == null ? DEFAULT_KEYS : keys, UI_KEYS);
    var named = parsed.map(function (k) { return k.name; });
    var all = parsed.concat(TIE_BREAKERS.filter(function (n) { return named.indexOf(n) === -1; })
      .map(function (n) { return { name: n, descending: false }; }));
    return { keys: all, compare: function (va, vb, ida, idb) {
      for (var i = 0; i < all.length; i++) {
        var a = va[i], b = vb[i];
        if (a === null && b === null) continue;
        if (a === null) return 1;
        if (b === null) return -1;
        var c = cmp(a, b);
        if (c !== 0) return all[i].descending ? -c : c;
      }
      return cmpStr(String(ida), String(idb));
    } };
  }
  /* records sorted by keys (default: the CLI default), as a new array. */
  function sortFindings(records, keys) {
    var c = comparator(keys), all = c.keys;
    var decorated = records.map(function (r) {
      return { r: r, v: all.map(function (k) { return EXTRACT[k.name](r); }) };
    });
    decorated.sort(function (a, b) { return c.compare(a.v, b.v, a.r.id, b.r.id); });
    return decorated.map(function (d) { return d.r; });
  }

  /* Group sorted records by a record property. Groups: severity order for
   * severity, else largest first then name; text keys group case-insensitively
   * (the label is the first spelling seen). */
  function groupFindings(records, groupKey, keys) {
    var sorted = sortFindings(records, keys);
    if (!groupKey) return [{ key: null, label: null, items: sorted }];
    var buckets = {}, order = [];
    sorted.forEach(function (r) {
      var raw = r[groupKey], label = raw == null || raw === "" ? "(none)" : String(raw);
      var k = groupKey === "severity" ? label : label.toLowerCase();
      if (!Object.prototype.hasOwnProperty.call(buckets, k)) { buckets[k] = { key: label, label: label, items: [] }; order.push(k); }
      buckets[k].items.push(r);
    });
    var groups = order.map(function (k) { return buckets[k]; });
    if (groupKey === "severity") groups.sort(function (a, b) {
      return (SEV[a.key] == null ? 9 : SEV[a.key]) - (SEV[b.key] == null ? 9 : SEV[b.key]);
    });
    else groups.sort(function (a, b) { return b.items.length - a.items.length || cmpStr(a.key.toLowerCase(), b.key.toLowerCase()); });
    return groups;
  }

  return { SEV: SEV, SORT_KEYS: SORT_KEYS, UI_KEYS: UI_KEYS, DEFAULT_KEYS: DEFAULT_KEYS, SortError: SortError,
    parseSortKeys: parseSortKeys, formatKeys: formatKeys, initialKeys: initialKeys, toggleColumn: toggleColumn,
    comparator: comparator, sortFindings: sortFindings, groupFindings: groupFindings, compareText: cmpStr };
})();
if (typeof module !== "undefined" && module.exports) module.exports = SMSort;
if (typeof globalThis !== "undefined") globalThis.SMSort = SMSort;
