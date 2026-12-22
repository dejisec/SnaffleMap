/* SM:data — parse sm-data (snafflemap-report/3) into the app's model (pure)
 *
 * The data contract is the module docstring of snafflemap/exporters/report_data.py.
 * record() restores the defaults of omitted keys and coerces every value to the
 * type the app expects, so a hand-edited or odd payload (numbers for strings,
 * nulls, lone surrogates) renders instead of throwing. It also resolves the
 * `source_files` and `patterns` tables, so the model carries `sources` as
 * "file:line" labels (what the query language's source: field reads) and
 * `pattern` as text. */
var SMData = (function () {
  "use strict";
  // .NET Regex.Escape (snafflemap.dotnet_regex.regex_escape): rebuilds the
  // raw_context the data leaves out.
  var ESC = { "\t": "\\t", "\n": "\\n", "\f": "\\f", "\r": "\\r" };
  function regexEscape(s) {
    return String(s).replace(/[\t\n\f\r #$()*+.?[\\^{|]/g, function (c) { return ESC[c] || "\\" + c; });
  }
  function str(v) { return v == null ? "" : String(v); }
  function strOrNull(v) { return v == null || v === "" ? null : String(v); }
  function num(v) { return typeof v === "number" && isFinite(v) ? v : null; }
  function list(v) { return Array.isArray(v) ? v : []; }
  function obj(v) { return v && typeof v === "object" && !Array.isArray(v) ? v : null; }

  /* One `sources` item -> {file, line, label, scanner}. report/3: [fileIndex,
   * line, scanner] into tables.source_files; a "file:line" string (report/2) is
   * kept. */
  function source(s, files) {
    if (Array.isArray(s)) {
      var file = files && typeof s[0] === "number" && files[s[0]] != null ? String(files[s[0]]) : "?";
      var line = num(s[1]);
      return { file: file, line: line, label: line == null ? file : file + ":" + line,
        scanner: typeof s[2] === "string" && s[2] ? s[2] : null };
    }
    var text = str(s), m = /^([\s\S]*):([0-9]+)$/.exec(text);
    return m ? { file: m[1], line: +m[2], label: text, scanner: null } : { file: text, line: null, label: text, scanner: null };
  }
  function pattern(p, patterns) {
    if (typeof p === "number") return patterns && patterns[p] != null ? String(patterns[p]) : "";
    return str(p);
  }

  // One wire record -> the app's record. `order` is the position in the CLI's
  // --sort order (the initial sort).
  function record(m, order, detectors, tables) {
    m = obj(m) || {};
    detectors = obj(detectors) || {};
    tables = tables || {};
    var context = str(m.context);
    var hits = list(m.hits).map(function (h) {
      h = obj(h) || {};
      var d = Object.prototype.hasOwnProperty.call(detectors, h.id) ? obj(detectors[h.id]) || {} : {};
      return { id: str(h.id), label: str(d.label || h.id), category: str(d.category), why: str(d.why),
        remediation: strOrNull(d.remediation), signal: str(h.signal), confidence: str(h.confidence),
        weight: num(h.weight) || 0, crackable: !!h.crackable, usable: !!h.usable, action: str(h.action),
        notes: list(h.notes).map(str), weight_reason: strOrNull(h.weight_reason) };
    });
    var match = Array.isArray(m.match) && m.match.length === 2 && num(m.match[0]) != null && num(m.match[1]) != null
      ? [m.match[0], m.match[1]] : null;
    var sources = list(m.sources).map(function (s) { return source(s, tables.source_files); });
    var type = m.type === "share" || m.type === "dir" ? m.type : "file";
    var path = str(m.path), alt = strOrNull(m.alt_path);
    var mirror = obj(m.mirror);
    return {
      id: str(m.id), order: order, type: type, severity: str(m.severity) || "Gray",
      path: path, alt_path: alt, logical_path: alt || path,
      name: str(m.name), host: str(m.host), share: str(m.share),
      server_path: strOrNull(m.server_path), dfs_namespace: strOrNull(m.dfs_namespace), dfs_target: strOrNull(m.dfs_target),
      found: str(m.found),
      sources: sources.map(function (s) { return s.label; }), source_list: sources,
      can_read: !!m.can_read, can_write: !!m.can_write, can_modify: !!m.can_modify, comment: str(m.comment),
      score: num(m.score) || 0, tier: str(m.tier), breakdown: list(m.breakdown).filter(Array.isArray),
      crackable: !!m.crackable, detectors: hits,
      credentials: list(m.credentials).map(function (c) { return obj(c) || {}; }),
      detector_ids: hits.map(function (h) { return h.id; }),
      delta_status: strOrNull(m.delta), reason: strOrNull(m.reason),
      suppressed: obj(m.suppressed), gone: false,
      rule: str(m.rule), pattern: pattern(m.rule_pattern, tables.patterns), ext: str(m.ext),
      size: num(m.size), size_human: str(m.size_human), size_exact: m.size_exact !== false,
      modified: str(m.modified), path_uncertain: !!m.path_uncertain,
      context: context,
      raw_context: m.raw_context != null ? str(m.raw_context) : m.context_escaped === true ? regexEscape(context) : context,
      context_escaped: m.context_escaped == null ? null : !!m.context_escaped,
      match: match,
      group: strOrNull(m.group),
      mirror: mirror && mirror.href ? { href: str(mirror.href), size: num(mirror.size),
        size_match: mirror.size_match == null ? null : !!mirror.size_match, sha256: strOrNull(mirror.sha256) } : null,
    };
  }

  /* SM -> {findings, gone, byId, byGroup}. byGroup: the file findings of each file
   * (the `group` key: one entry per rule hit), in CLI order. byId covers findings
   * and gone rows. */
  function buildModel(SM) {
    SM = obj(SM) || {};
    var detectors = obj(SM.detectors) || {};
    var tables = { source_files: list(SM.source_files), patterns: list(SM.patterns) };
    var byId = Object.create(null), byGroup = Object.create(null);
    var findings = list(SM.findings).map(function (m, i) {
      var rec = record(m, i, detectors, tables);
      byId[rec.id] = rec;
      if (rec.type === "file" && rec.group) (byGroup[rec.group] || (byGroup[rec.group] = [])).push(rec);
      return rec;
    });
    var gone = list(SM.gone).map(function (m, i) {
      var rec = record(m, i, detectors, tables);
      rec.gone = true;
      if (!(rec.id in byId)) byId[rec.id] = rec;
      return rec;
    });
    return { findings: findings, gone: gone, byId: byId, byGroup: byGroup };
  }
  return { buildModel: buildModel, record: record, regexEscape: regexEscape, source: source };
})();
if (typeof module !== "undefined" && module.exports) module.exports = SMData;
if (typeof globalThis !== "undefined") globalThis.SMData = SMData;
