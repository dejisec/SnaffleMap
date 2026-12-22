/* SM:commands — SMB retrieval commands and the loot script (pure, no DOM)
 *
 * The detail pane's "Retrieve" snippets and the downloadable loot script share
 * these builders, so their quoting rules cannot drift apart.
 *
 * Threat model
 * ------------
 * Snaffler logs `FileInfo.FullName` verbatim (SnaffleRunner.cs:447). Anyone who
 * can create a file or a share on a scanned host therefore controls these
 * strings, and the operator pastes them into a shell. Three layers keep that
 * inert:
 *   1. `shq()` single-quotes EVERY interpolated value, so bash sees one word and
 *      expands nothing.
 *   2. Names that the SMB clients' own command languages cannot express safely
 *      are refused by `nameProblem()` and emitted as `# SKIPPED: <reason>:
 *      <name>` comments.
 *   3. Commands go to smbclient through a quoted-delimiter heredoc and to
 *      impacket through `-inputfile`, never through `-c`.
 *
 * Why the names in (2) are refused
 *   - control characters (C0, NUL, DEL, C1): a newline would start a new command
 *     line, and both clients run a line beginning with `!` in a shell
 *     (smbclient's stdin loop through system(), impacket's cmd.Cmd through
 *     do_shell/os.system). Neither tokenizer can escape a newline.
 *   - bidirectional overrides (U+200E/U+200F, U+202A-U+202E, U+2066-U+2069): the
 *     printed command reads as something other than what runs.
 *   - `"`: smbclient's next_token_talloc() quotes with `"` and has no escape for
 *     a literal one.
 *   - a leading `!` on any path component: defence in depth for the `!` rule
 *     above, for any front end that puts a name first on its line.
 *   - a leading or trailing space: impacket's cmd.Cmd strips it and would ask
 *     for another name (interior spaces are fine).
 *   - `/` and `\`: illegal in Windows names, and both clients read them as path
 *     separators, so the file would not land where the mirrored local path says.
 *   - a component made only of dots and spaces (`.`, `..`, `. .`): Windows
 *     strips trailing dots and spaces, so no real name looks like that, and `..`
 *     would walk the local copy out of loot/ (`mkdir -p`, `lcd` and the `get`
 *     target all resolve it). A parsed log is not proof of a real path: logs get
 *     shared, and JSONL or DFS input can say anything.
 *
 * Why not `smbclient -c`: Samba's process_command_string() splits on every `;`
 * without honouring double quotes, so a file named `a;del x;b.txt` would run
 * `del x` on the share. The stdin loop (process_stdin) reads one command per
 * line and does not split, hence the `<<'SM_EOF'` heredoc; `pickDelimiter`
 * checks the delimiter against the content.
 *
 * Why impacket needs `-inputfile`: its smbclient.py has no `-c`, its target is
 * `[[domain/]user[:pass]@]host`, and its mini-shell takes the rest of the line
 * verbatim (`do_get` writes `ntpath.basename(name)` into the process's cwd), so
 * quotes would become part of the remote name.
 *
 * Credentials never appear in argv, where `ps` would show them. smbclient reads
 * them from `-A $SMB_AUTHFILE`; impacket is given `-k` (Kerberos) or `-hashes`,
 * else it prompts for the password, once per invocation.
 *
 * The generated script
 * --------------------
 *   - The auth header's TOOL (smbclient|impacket), SMB_USER, SMB_DOMAIN,
 *     SMB_AUTHFILE, SMB_HASHES and KERBEROS can each be set from the
 *     environment; TOOL is picked at run time.
 *   - No `set -e`: one unreadable file must not abandon the rest. Each file is
 *     checked afterwards and counted; the script ends with a summary and exits 1
 *     if anything failed.
 *   - One invocation per share, not per file.
 *   - Files only: share and directory findings have nothing to fetch; a finding
 *     whose path is not a UNC file path becomes a SKIPPED comment.
 *   - Deduplicated by (host, share, remote path, local name), case
 *     insensitively: Snaffler emits one result per matching rule.
 *   - Findings with a Snaffler mirror copy (`-m`) become `# already mirrored:
 *     <path>` comments.
 *   - Loot is mirrored to `loot/<host>/<share>/<dir path>/<name>`, so the
 *     web.config of every host survives. `lcd` goes to `loot/<host>/<share>`
 *     once per invocation, and `get` is given the remote path and the local path
 *     below it; both clients' `lcd` is a cumulative chdir, so one per process is
 *     the only form that cannot drift.
 *   - For an SCCM ContentLib hit the fetched path is the FileLib/DataLib blob
 *     (`path`), while the local file gets the original name (`alt_path`'s last
 *     component).
 *   - For a finding reached through a DFS namespace the fetched path is
 *     `server_path`, the file server's own path.
 *
 * Record fields read: type, path, server_path, alt_path, name, mirror (`{href}`)
 * or mirror_path. A bare `{path: "..."}` works too. */
var SMCommands = (function () {
  /* Single quotes: the only form bash does not interpret. */
  function shq(s) {
    return "'" + String(s === null || s === undefined ? "" : s).replace(/'/g, "'\\''") + "'";
  }

  var CONTROL = /[\u0000-\u001f\u007f-\u009f]/;
  var BIDI = /[\u200e\u200f\u202a-\u202e\u2066-\u2069]/;

  /* Why this name cannot be put in a command, or null when it can. */
  function nameProblem(name) {
    var s = String(name === null || name === undefined ? "" : name);
    if (s === "") return "empty name";
    if (/^[.\s]+$/.test(s)) return "name made only of dots and spaces";
    if (CONTROL.test(s)) return "control character in name";
    if (BIDI.test(s)) return "bidirectional override in name";
    if (s.indexOf('"') !== -1) return "double quote in name";
    if (s.charAt(0) === "!") return "name starts with '!'";
    if (/^\s|\s$/.test(s)) return "name starts or ends with whitespace";
    if (s.indexOf("/") !== -1 || s.indexOf("\\") !== -1) return "path separator in name";
    return null;
  }

  /* A one-line, printable rendering of a hostile name, for comments: unsafe
   * characters become \xNN / \uNNNN escapes. */
  function sanitize(text) {
    return String(text === null || text === undefined ? "" : text).replace(
      /[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g,
      function (c) {
        var n = c.charCodeAt(0);
        if (n <= 0xff) return "\\x" + (n < 0x10 ? "0" : "") + n.toString(16);
        return "\\u" + ("000" + n.toString(16)).slice(-4);
      }
    );
  }

  /* \\host\share\rest -> {host, share, rest, name}; null when the path is not a
   * UNC path. `rest` keeps Snaffler's backslashes (both clients want them) and is
   * "" for a share root. */
  function splitUnc(path) {
    /* [\s\S] and the end assertion, not `.` and `$`: a path with a newline must
     * still parse so that nameProblem() can refuse it. */
    var m = /^\\\\([^\\]+)\\([^\\]+)(?:\\([\s\S]*))?(?![\s\S])/.exec(String(path || ""));
    if (!m) return null;
    var rest = (m[3] || "").replace(/\\+$/, "");
    var parts = rest ? rest.split("\\") : [];
    return { host: m[1], share: m[2], rest: rest, name: parts.length ? parts[parts.length - 1] : "" };
  }

  function lastComponent(path) {
    var s = String(path || "").replace(/[\\/]+$/, "");
    var i = Math.max(s.lastIndexOf("\\"), s.lastIndexOf("/"));
    return i === -1 ? s : s.slice(i + 1);
  }

  function mirrorHref(rec) {
    if (!rec) return "";
    if (rec.mirror && rec.mirror.href) return String(rec.mirror.href);
    if (rec.mirror_path) return String(rec.mirror_path);
    return "";
  }

  /* What this record contributes to a retrieval script:
   *   {kind: "file", host, share, remote, localRoot, localRel, localPath, display}
   *   {kind: "mirrored", href, display}    Snaffler already copied it
   *   {kind: "skipped", reason, display}   unsafe or not a file
   *   null                                 nothing to say (share/dir) */
  function target(rec) {
    if (!rec) return null;
    var type = rec.type || "file";
    if (type !== "file") return null;
    var href = mirrorHref(rec);
    var logical = rec.alt_path || rec.path || "";
    if (href) return { kind: "mirrored", href: String(href), display: String(logical) };
    var fetched = rec.server_path || rec.path || "";
    var unc = splitUnc(fetched);
    if (!unc) {
      return { kind: "skipped", reason: "not a UNC path", display: String(fetched) };
    }
    if (!unc.rest) {
      return { kind: "skipped", reason: "share root, not a file", display: String(fetched) };
    }
    var localName = rec.name || lastComponent(logical) || unc.name;
    var components = [unc.host, unc.share].concat(unc.rest.split("\\")).concat([localName]);
    for (var i = 0; i < components.length; i++) {
      var problem = nameProblem(components[i]);
      if (problem) return { kind: "skipped", reason: problem, display: String(fetched) };
    }
    var dirs = unc.rest.split("\\").slice(0, -1);
    var t = {
      kind: "file",
      host: unc.host,
      share: unc.share,
      remote: unc.rest,
      dirs: dirs,
      localName: localName,
      /* Snaffler logged it as empty: an empty local copy is then a success. */
      mayBeEmpty: rec.size === 0,
      display: String(fetched),
    };
    return placeLocal(t, unc.host, unc.share);
  }

  /* Set t's local paths under loot/<host>/<share>, using one canonical spelling
   * per share bucket, so mkdir, lcd, get and sm_got all name the same tree. */
  function placeLocal(t, host, share) {
    var localRoot = "loot/" + host + "/" + share;
    var localRel = t.dirs.concat([t.localName]).join("/");
    var out = {};
    for (var k in t) if (Object.prototype.hasOwnProperty.call(t, k)) out[k] = t[k];
    out.localRoot = localRoot;
    out.localRel = localRel;
    out.localPath = localRoot + "/" + localRel;
    out.localDir = localRoot + (t.dirs.length ? "/" + t.dirs.join("/") : "");
    /* A backstop: nameProblem() already refused `.`/`..`. */
    if (("/" + out.localPath + "/").search(/\/\.{1,2}\//) !== -1) {
      return { kind: "skipped", reason: "name made only of dots and spaces", display: t.display };
    }
    return out;
  }

  /* Group records into one retrieval per share, dropping duplicates. Returns
   * {shares, skipped, mirrored, fileCount, otherCount}. */
  function plan(recs) {
    var shares = [], byShare = {}, seen = {}, skipped = [], mirrored = [], other = 0, files = 0;
    (recs || []).forEach(function (rec) {
      var t = target(rec);
      if (!t) { other += 1; return; }
      if (t.kind === "mirrored") { mirrored.push(t); return; }
      if (t.kind === "skipped") { skipped.push(t); return; }
      var key = [t.host, t.share, t.remote, t.localRel].join("\u0000").toLowerCase();
      if (seen[key]) return;
      seen[key] = true;
      var shareKey = (t.host + "\u0000" + t.share).toLowerCase();
      var bucket = byShare[shareKey];
      if (!bucket) {
        bucket = { host: t.host, share: t.share, localRoot: t.localRoot, dirs: [], dirSeen: {}, files: [] };
        byShare[shareKey] = bucket;
        shares.push(bucket);
      } else if (t.host !== bucket.host || t.share !== bucket.share) {
        /* The same share spelled with another case: land it in the bucket's tree,
         * which is where smbclient's one `lcd` puts it. */
        t = placeLocal(t, bucket.host, bucket.share);
      }
      if (!bucket.dirSeen[t.localDir]) { bucket.dirSeen[t.localDir] = true; bucket.dirs.push(t.localDir); }
      bucket.files.push(t);
      files += 1;
    });
    return { shares: shares, skipped: skipped, mirrored: mirrored, fileCount: files, otherCount: other };
  }

  function pickDelimiter(lines, base) {
    var delim = base || "SM_EOF", n = 1;
    while (lines.some(function (l) { return String(l).indexOf(delim) !== -1; })) {
      delim = (base || "SM_EOF") + "_" + n;
      n += 1;
    }
    return delim;
  }

  function smbclientLines(bucket, indent) {
    var pad = indent || "";
    var body = ['lcd "' + bucket.localRoot + '"'];
    bucket.files.forEach(function (t) {
      body.push('get "' + t.remote + '" "' + t.localRel + '"');
    });
    var delim = pickDelimiter(body);
    var lines = [
      pad + "smbclient " + '"${SM_SMB_OPTS[@]}" ' + shq("//" + bucket.host + "/" + bucket.share) + " <<" + shq(delim),
    ];
    body.forEach(function (l) { lines.push(l); });
    lines.push(delim);
    return lines;
  }

  /* `lcd` is absolute because impacket's do_get writes the basename into its cwd. */
  function impacketLines(bucket, indent) {
    var pad = indent || "";
    var args = [shq("use " + bucket.share)];
    bucket.files.forEach(function (t) {
      args.push(shq("lcd ") + '"$SM_ROOT"' + shq("/" + t.localDir));
      args.push(shq("get " + t.remote));
    });
    var lines = [
      pad + "printf '%s\\n' " + args.join(" ") + ' > "$SM_INPUT"',
      pad + 'impacket-smbclient "${SM_IMP_OPTS[@]}" -inputfile "$SM_INPUT" "$SM_IMP_TARGET"' + shq(bucket.host),
    ];
    /* impacket's do_get has no local-name argument. Only an SCCM blob, renamed to
     * its alt name, differs from the remote basename and needs a rename. */
    bucket.files.forEach(function (t) {
      var landed = t.localDir + "/" + lastComponent(t.remote);
      if (landed === t.localPath) return;
      lines.push(pad + "[ -f " + shq(landed) + " ] && mv -f -- " + shq(landed) + " " + shq(t.localPath));
    });
    return lines;
  }

  function shareBlock(bucket) {
    var lines = [];
    lines.push("# \\\\" + bucket.host + "\\" + bucket.share + " — " + bucket.files.length +
      (bucket.files.length === 1 ? " file" : " files"));
    /* In chunks: a share can hold enough directories to pass ARG_MAX (printf below
     * is a builtin, so it has no such limit). */
    for (var i = 0; i < bucket.dirs.length; i += 50) {
      lines.push("mkdir -p " + bucket.dirs.slice(i, i + 50).map(shq).join(" "));
    }
    /* Move an earlier run's copies aside, so a failed fetch is never counted as a
     * download (impacket truncates its local file before it asks the server, and
     * leaves it behind on failure). */
    for (var j = 0; j < bucket.files.length; j += 50) {
      lines.push("sm_keep " + bucket.files.slice(j, j + 50).map(function (t) { return shq(t.localPath); }).join(" "));
    }
    lines.push('if [ "$TOOL" = "impacket" ]; then');
    impacketLines(bucket, "  ").forEach(function (l) { lines.push(l); });
    lines.push("else");
    smbclientLines(bucket, "  ").forEach(function (l) { lines.push(l); });
    lines.push("fi");
    bucket.files.forEach(function (t) {
      lines.push("sm_got " + shq("\\\\" + t.host + "\\" + t.share + "\\" + t.remote) + " " + shq(t.localPath) +
        " " + (t.mayBeEmpty ? "1" : "0"));
    });
    lines.push("");
    return lines;
  }

  /* Shell lines that set the client options from the auth variables. They hold no
   * comments (an interactive zsh runs `#` as a command) and work in bash and zsh:
   * an array defined empty expands to no words in both, where zsh turns an UNSET
   * one into a single empty argument. */
  function authLines(tool) {
    var lines = [
      'SMB_USER="${SMB_USER:-}"',
      'SMB_DOMAIN="${SMB_DOMAIN:-}"',
      'KERBEROS="${KERBEROS:-0}"',
    ];
    if (tool !== "impacket") {
      lines.push(
        'SMB_AUTHFILE="${SMB_AUTHFILE:-}"',
        "SM_SMB_OPTS=()",
        'if [ -n "$SMB_AUTHFILE" ]; then',
        '  SM_SMB_OPTS+=(-A "$SMB_AUTHFILE")',
        'elif [ -n "$SMB_USER" ]; then',
        '  SM_SMB_OPTS+=(-U "${SMB_DOMAIN:+$SMB_DOMAIN/}$SMB_USER")',
        "fi",
        'if [ "$KERBEROS" = "1" ]; then SM_SMB_OPTS+=(--use-kerberos=required); fi'
      );
    }
    if (tool !== "smbclient") {
      lines.push(
        'SMB_HASHES="${SMB_HASHES:-}"',
        "SM_IMP_OPTS=()",
        'if [ "$KERBEROS" = "1" ]; then SM_IMP_OPTS+=(-k -no-pass); fi',
        'if [ -n "$SMB_HASHES" ]; then SM_IMP_OPTS+=(-hashes "$SMB_HASHES"); fi',
        /* impacket only reads domain/user when the target has an `@`: `CORP/@host`
         * (user from the Kerberos ticket) needs it too. */
        'SM_IMP_TARGET=""',
        'if [ -n "$SMB_USER$SMB_DOMAIN" ]; then SM_IMP_TARGET="${SMB_DOMAIN:+$SMB_DOMAIN/}$SMB_USER@"; fi'
      );
    }
    return lines;
  }

  function header(p, opts) {
    var o = opts || {};
    var name = sanitize(o.reportName || "");
    var lines = [
      "#!/usr/bin/env bash",
      "# SnaffleMap loot retrieval" + (name ? " — " + name : ""),
    ];
    if (o.generatedAt) lines.push("# generated " + sanitize(o.generatedAt));
    lines.push(
      "# " + p.fileCount + (p.fileCount === 1 ? " file" : " files") + " from " +
        p.shares.length + (p.shares.length === 1 ? " share" : " shares") +
        "; " + p.skipped.length + " skipped, " + p.mirrored.length + " already mirrored.",
      "#",
      "# Files land in ./loot/<host>/<share>/<path>, so identical basenames on",
      "# different hosts and shares do not overwrite each other. Run it from the",
      "# directory you want that tree in. The script writes only below ./loot",
      "# (and one temporary file); a name with a `.` or `..` component is refused.",
      "# Running it again fetches every file again: an earlier copy is moved",
      "# aside first, then dropped when the new fetch succeeds or put back when",
      "# it fails. There is no `set -e`: a file that cannot be read is counted",
      "# and the run continues. A file Snaffler logged as non-empty that arrives",
      "# empty counts as failed (impacket leaves an empty file when a get fails).",
      "#",
      "# Every interpolated name is single-quoted; commands reach smbclient",
      "# through a quoted heredoc and impacket through -inputfile, so names",
      "# cannot become shell or client commands. Names that neither client can",
      "# express safely are listed as SKIPPED comments instead.",
      "#",
      "# Auth, from the environment or edited here:",
      "#   TOOL          smbclient (default) | impacket",
      "#   SMB_USER      user name; SMB_DOMAIN its domain",
      "#   SMB_AUTHFILE  smbclient -A file (username=/password=/domain= lines)",
      "#   SMB_HASHES    impacket -hashes LMHASH:NTHASH",
      "#   KERBEROS=1    smbclient --use-kerberos=required (Samba before 4.15",
      "#                 wants -k), impacket -k -no-pass (user from the ticket",
      "#                 when SMB_USER is empty)",
      "# A password is never written into argv (`ps` shows it). smbclient asks",
      "# for one when there is no auth file; impacket accepts one only inside its",
      "# target string, so this script does not pass one: impacket prompts for it",
      "# (once per share) when SMB_USER is set, and with no user at all it tries",
      "# an anonymous session. SMB_HASHES does go into argv: prefer Kerberos",
      "# when the host allows it.",
      "",
      "# ---- auth ----------------------------------------------------------",
      'TOOL="${TOOL:-smbclient}"'
    );
    authLines().forEach(function (l) { lines.push(l); });
    lines.push(
      "",
      'SM_ROOT="$(pwd)"',
      'SM_INPUT="$(mktemp "${TMPDIR:-/tmp}/snafflemap-loot.XXXXXX")"',
      "trap 'rm -f \"$SM_INPUT\"' EXIT",
      "SM_OK=0",
      "SM_FAIL=0",
      "SM_SKIPPED=" + p.skipped.length,
      "SM_MIRRORED=" + p.mirrored.length,
      "",
      "# sm_keep <local path>...: move an earlier run's copy aside.",
      "sm_keep() {",
      '  for f in "$@"; do',
      '    if [ -e "$f" ]; then mv -f -- "$f" "$f.sm-prev"; fi',
      "  done",
      "}",
      "",
      "# sm_got <remote path> <local path> <may be empty: 0|1>: count one file,",
      "# after the fact. Neither client reports a usable per-file exit status,",
      "# so the local copy is what decides.",
      "sm_got() {",
      '  if [ -f "$2" ] && { [ -s "$2" ] || [ "$3" = "1" ]; }; then',
      "    SM_OK=$((SM_OK + 1))",
      '    rm -f -- "$2.sm-prev"',
      "  else",
      "    SM_FAIL=$((SM_FAIL + 1))",
      '    if [ -f "$2" ] && [ ! -s "$2" ]; then rm -f -- "$2"; fi',
      '    if [ -e "$2.sm-prev" ]; then',
      '      mv -f -- "$2.sm-prev" "$2"',
      "      printf 'FAILED: %s (kept the earlier copy)\\n' \"$1\" >&2",
      "    else",
      "      printf 'FAILED: %s\\n' \"$1\" >&2",
      "    fi",
      "  fi",
      "}",
      ""
    );
    return lines;
  }

  function buildLootScript(recs, opts) {
    var p = plan(recs);
    var lines = header(p, opts);
    if (p.skipped.length || p.mirrored.length) {
      lines.push("# ---- not retrieved -------------------------------------------------");
      p.skipped.forEach(function (t) {
        lines.push("# SKIPPED: " + t.reason + ": " + shq(sanitize(t.display)));
      });
      p.mirrored.forEach(function (t) {
        lines.push("# already mirrored: " + shq(sanitize(t.href)));
      });
      lines.push("");
    }
    p.shares.forEach(function (bucket) {
      shareBlock(bucket).forEach(function (l) { lines.push(l); });
    });
    lines.push(
      "# ---- summary -------------------------------------------------------",
      "printf 'loot: %s downloaded, %s failed, %s skipped, %s already mirrored\\n' \\",
      '  "$SM_OK" "$SM_FAIL" "$SM_SKIPPED" "$SM_MIRRORED" >&2',
      'if [ "$SM_FAIL" -gt 0 ]; then exit 1; fi',
      ""
    );
    return lines.join("\n");
  }

  /* The detail pane's "Retrieve" snippets for one record. Each is self-contained
   * (it defines every variable it uses, from the auth variables when they are set
   * in the shell) and works pasted into bash or zsh. Returns [{tool, label, cmd}];
   * empty when there is nothing to fetch. */
  function retrievalCommands(rec) {
    var t = target(rec);
    if (!t || t.kind !== "file") return [];
    var bucket = { host: t.host, share: t.share, localRoot: t.localRoot, dirs: [t.localDir], files: [t] };
    var mk = "mkdir -p " + shq(t.localDir);
    return [
      { tool: "smbclient", label: "smbclient (heredoc)",
        cmd: authLines("smbclient").concat([mk]).concat(smbclientLines(bucket)).join("\n") },
      { tool: "impacket", label: "impacket-smbclient (-inputfile)",
        cmd: authLines("impacket").concat([mk, 'SM_ROOT="$(pwd)"', 'SM_INPUT="$(mktemp)"'])
          .concat(impacketLines(bucket)).concat(['rm -f "$SM_INPUT"']).join("\n") },
    ];
  }

  return {
    shq: shq, nameProblem: nameProblem, sanitize: sanitize, splitUnc: splitUnc,
    target: target, plan: plan, pickDelimiter: pickDelimiter, authLines: authLines,
    buildLootScript: buildLootScript, retrievalCommands: retrievalCommands,
  };
})();
if (typeof module !== "undefined" && module.exports) module.exports = SMCommands;
if (typeof globalThis !== "undefined") globalThis.SMCommands = SMCommands;
