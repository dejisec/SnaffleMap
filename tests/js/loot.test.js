// The loot script and the detail pane's copied commands. File names come from
// the scanned hosts, and an operator runs this shell code: names must stay
// data, nothing may be written outside ./loot, no password may reach argv and
// a file that did not arrive must be counted as failed.
//
// The generated scripts run for real, against stub SMB clients.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { load, failures } = require("./helpers.js");

const SMCommands = load("commands");
const TOOLS = ["smbclient", "impacket"];

/* A stub smbclient / impacket-smbclient. It logs what it was given and
 * retrieves files as the real clients do: smbclient reads quoted commands
 * from stdin and takes a local name; impacket reads -inputfile and writes the
 * remote basename where the last lcd points. Neither creates directories.
 * STUB=nofetch retrieves nothing; STUB=empty leaves the empty file impacket
 * leaves when the server refuses a get. */
const STUB = `#!/usr/bin/env node
const fs = require("fs"), path = require("path");
const argv = process.argv.slice(2), gets = [];
const impacket = path.basename(process.argv[1]) === "impacket-smbclient";
const input = fs.readFileSync(impacket ? argv[argv.indexOf("-inputfile") + 1] : 0, "utf8");
let lcd = process.cwd();
function put(name, remote) {
  gets.push(remote);
  if (process.env.STUB !== "nofetch")
    fs.writeFileSync(path.join(lcd, name), process.env.STUB === "empty" ? "" : "new " + remote);
}
for (const line of input.split("\\n")) {
  if (impacket) {
    if (line.startsWith("lcd ")) lcd = line.slice(4);
    if (line.startsWith("get ")) put(line.slice(4).split("\\\\").pop(), line.slice(4));
  } else {
    const l = /^lcd "(.*)"$/.exec(line), g = /^get "([^"]*)" "([^"]*)"$/.exec(line);
    if (l) lcd = path.resolve(l[1]);
    if (g) put(g[2], g[1]);
  }
}
fs.appendFileSync(process.env.STUB_LOG, JSON.stringify({ argv, input, gets }) + "\\n");
`;

const DIR = fs.mkdtempSync(path.join(os.tmpdir(), "sm-loot-"));
test.after(() => fs.rmSync(DIR, { recursive: true, force: true }));
const BIN = path.join(DIR, "bin");
fs.mkdirSync(BIN);
for (const name of ["smbclient", "impacket-smbclient"]) fs.writeFileSync(path.join(BIN, name), STUB, { mode: 0o755 });

function filesUnder(dir) {
  return fs.readdirSync(dir, { recursive: true, withFileTypes: true }).filter((e) => !e.isDirectory())
    .map((e) => path.relative(dir, path.join(e.parentPath, e.name))).sort();
}

/* Run a script in a new directory. earlier: files already there. */
function run(script, { tool = "smbclient", env = {}, shell = ["bash", "--norc", "--noprofile"], earlier = {} } = {}) {
  const top = fs.mkdtempSync(path.join(DIR, "run-")), work = path.join(top, "a", "b", "work");
  fs.mkdirSync(work, { recursive: true });
  for (const [name, text] of Object.entries(earlier)) {
    fs.mkdirSync(path.dirname(path.join(work, name)), { recursive: true });
    fs.writeFileSync(path.join(work, name), text);
  }
  const log = fs.mkdtempSync(path.join(DIR, "log-")) + "/calls";
  fs.writeFileSync(log, "");
  const file = path.join(path.dirname(log), "loot.sh");
  fs.writeFileSync(file, script);
  const r = spawnSync(shell[0], [...shell.slice(1), file], { cwd: work, encoding: "utf8",
    env: { PATH: BIN + ":" + process.env.PATH, HOME: top, TMPDIR: path.dirname(log), STUB_LOG: log, TOOL: tool, ...env } });
  return { status: r.status, stderr: r.stderr, calls: fs.readFileSync(log, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)),
    files: filesUnder(top).map((f) => path.relative("a/b/work", f)).sort(), read: (f) => fs.readFileSync(path.join(work, f), "utf8") };
}

const file = (p, fields) => ({ type: "file", path: p, name: p.split("\\").pop(), ...fields });
const build = SMCommands.buildLootScript;

test("names the clients cannot express are refused, hostile but expressible ones are not", () => {
  const control = "control character in name", bidi = "bidirectional override in name";
  const edge = "name starts or ends with whitespace", dots = "name made only of dots and spaces";
  assert.deepStrictEqual(failures([
    ["a\nb", control], ["a\rb", control], ["a\u0000b", control], ["a\u007fb", control], ["a\u0085b", control],
    ["a\u202eb", bidi], ["a\u200fb", bidi], ['say"hi"', "double quote in name"], ["!sh", "name starts with '!'"],
    [" a", edge], ["a ", edge], ["a/b", "path separator in name"], ["a\\b", "path separator in name"],
    ["", "empty name"], [".", dots], ["..", dots], [".. ", dots],
    ["Bob's notes.txt", null], ["$(id)", null], ["`id`", null], ["a;del b", null], ["-rf", null], ["&& id", null],
    ["na\u00efve-\u30d5\u30a1\u30a4\u30eb", null], [".ssh", null], ["a..b", null], ["a".repeat(250), null],
  ], SMCommands.nameProblem), []);
});

test("what is fetched and where it lands", () => {
  const where = (rec) => {
    const t = SMCommands.target(rec);
    return t && (t.kind === "file" ? [`//${t.host}/${t.share}`, t.remote, t.localPath] : t.kind);
  };
  assert.deepStrictEqual(failures([
    [file("\\\\FS1\\home\\deep\\web.config"), ["//FS1/home", "deep\\web.config", "loot/FS1/home/deep/web.config"]],
    // through DFS: the file server's path, not the namespace's
    [file("\\\\corp.example\\ns\\x.txt", { server_path: "\\\\FS4\\real\\sub\\x.txt" }),
      ["//FS4/real", "sub\\x.txt", "loot/FS4/real/sub/x.txt"]],
    // an SCCM blob: fetched by its path, saved under its real name
    [file("\\\\FS3\\ccm$\\FileLib\\AB\\AB12", { name: "setup.ps1", alt_path: "\\\\FS3\\ccm$\\DataLib\\pkg\\setup.ps1" }),
      ["//FS3/ccm$", "FileLib\\AB\\AB12", "loot/FS3/ccm$/FileLib/AB/setup.ps1"]],
    [file("\\\\FS5\\s\\m.txt", { mirror: { href: "mirror/FS5/s/m.txt" } }), "mirrored"],
    [file("C:\\Users\\x\\a.txt"), "skipped"], [file("\\\\FS1\\home"), "skipped"],
    [{ type: "share", path: "\\\\FS1\\home" }, null], [{ type: "dir", path: "\\\\FS1\\home\\Keys" }, null],
  ], where), []);
});

const PWN = "sm-pwned";
const NAMES = ["Bob's notes.txt", "a;del victim.docx;b.txt", "my docs.txt", "na\u00efve-\u30d5.txt", "-rf.txt", "x$y.txt",
  `x'; touch ${PWN}; '.txt`, `$(touch ${PWN}).txt`, "`touch " + PWN + "`.txt", `&& touch ${PWN}.txt`, "SM_EOF"];
const SHARES = [`x$(touch ${PWN})`, "Shared Docs", `a'b; touch ${PWN}`, "`touch " + PWN + "`", `&& touch ${PWN}`];

test("hostile names and shares are fetched as they are, once, and nothing in them runs", () => {
  const recs = [...NAMES.map((n) => file("\\\\FS1\\home\\sub\\" + n)), ...SHARES.map((s) => file(`\\\\FS2\\${s}\\f.txt`))];
  const script = build([...recs, ...recs], { reportName: `x\ntouch ${PWN}`, generatedAt: `y\ntouch ${PWN}` });
  assert.match(script, /^#!\/usr\/bin\/env bash\n/);
  const wanted = [...NAMES.map((n) => "loot/FS1/home/sub/" + n), ...SHARES.map((s) => `loot/FS2/${s}/f.txt`)].sort();
  for (const tool of TOOLS) {
    const r = run(script, { tool });
    assert.deepStrictEqual(r.files, wanted, tool + "\n" + r.stderr);
    assert.match(r.stderr, new RegExp(`loot: ${wanted.length} downloaded, 0 failed, 0 skipped, 0 already mirrored`), tool);
    assert.strictEqual(r.status, 0, tool);
    assert.strictEqual(r.calls.length, 1 + SHARES.length, "one connection per share");
    assert.deepStrictEqual(r.calls[0].gets, NAMES.map((n) => "sub\\" + n), tool);
    const opened = r.calls.map((c) => (tool === "smbclient" ? c.argv.at(-1) : c.input.split("\n")[0]));
    const names = [["FS1", "home"], ...SHARES.map((s) => ["FS2", s])];
    assert.deepStrictEqual(opened, names.map(([h, s]) => (tool === "smbclient" ? `//${h}/${s}` : "use " + s)), tool);
  }
});

test("refused names, `..` paths and mirrored files are listed as comments and never fetched", () => {
  const refused = ["line\nbreak", "cr\rname", "bidi\u202e.txt", 'quote".txt', "!bang.txt", "sub/dir.txt"].map((n) => file("\\\\FS1\\home\\" + n));
  const escaping = [file("\\\\FS2\\Pub\\x\\..\\..\\..\\..\\..\\.ssh\\authorized_keys"), file("\\\\..\\..\\x"), file("\\\\h\\.\\x"),
    file("\\\\FS3\\ccm$\\FileLib\\AB12", { name: "..", alt_path: "\\\\FS3\\ccm$\\DataLib\\.." })];
  const script = build([...refused, ...escaping, file("\\\\FS5\\s\\m.txt", { mirror: { href: "mirror/m.txt" } }),
    file("\\\\FS1\\home\\ok.txt"), { type: "share", path: "\\\\FS1\\home" }]);
  const listed = script.split("\n").filter((l) => l.startsWith("# SKIPPED: "));
  assert.strictEqual(listed.length, 10);
  assert.ok(listed.includes("# SKIPPED: control character in name: '\\\\FS1\\home\\line\\x0abreak'"), listed.join("\n"));
  assert.ok(!/[\r\u202e]/.test(script), "refused characters are written as escapes");
  assert.match(script, /^# already mirrored: 'mirror\/m\.txt'$/m);
  for (const tool of TOOLS) {
    const r = run(script, { tool });
    assert.deepStrictEqual([r.files, r.calls.map((c) => c.gets)], [["loot/FS1/home/ok.txt"], [["ok.txt"]]], tool);
    assert.match(r.stderr, /loot: 1 downloaded, 0 failed, 10 skipped, 1 already mirrored/, tool);
  }
  for (const rec of [...refused, ...escaping]) assert.deepStrictEqual(SMCommands.retrievalCommands(rec), [], rec.path);
});

test("credentials come from the environment and a password never reaches argv", () => {
  const script = build([file("\\\\FS1\\s\\a.txt")]);
  const argv = (tool, env) => run(script, { tool, env }).calls[0].argv.filter((a, i, all) => a !== "-inputfile" && all[i - 1] !== "-inputfile");
  const user = { SMB_USER: "svc", SMB_DOMAIN: "CORP", SMB_PASS: "hunter2", PASSWD: "hunter2" };
  assert.deepStrictEqual(failures([
    [["smbclient", {}], ["//FS1/s"]],
    [["smbclient", user], ["-U", "CORP/svc", "//FS1/s"]],
    [["smbclient", { ...user, SMB_AUTHFILE: "my auth" }], ["-A", "my auth", "//FS1/s"]],
    [["smbclient", { ...user, KERBEROS: "1" }], ["-U", "CORP/svc", "--use-kerberos=required", "//FS1/s"]],
    [["impacket", {}], ["FS1"]],
    [["impacket", user], ["CORP/svc@FS1"]],
    // the user comes from the Kerberos ticket: impacket still needs the '@'
    [["impacket", { SMB_DOMAIN: "CORP", KERBEROS: "1" }], ["-k", "-no-pass", "CORP/@FS1"]],
    [["impacket", { ...user, SMB_HASHES: ":31d6" }], ["-hashes", ":31d6", "CORP/svc@FS1"]],
  ], ([tool, env]) => argv(tool, env)), []);
});

test("a file that did not arrive is counted as failed, and an earlier copy is kept", () => {
  const script = build([file("\\\\FS1\\s\\d\\x.txt", { size: 5 }), file("\\\\FS2\\s\\y.txt", { size: 5 })]);
  const earlier = { "loot/FS1/s/d/x.txt": "earlier" };
  for (const [tool, STUB] of [["smbclient", "nofetch"], ["impacket", "nofetch"], ["impacket", "empty"]]) {
    const r = run(script, { tool, env: { STUB }, earlier });
    assert.strictEqual(r.status, 1, tool);
    assert.strictEqual(r.calls.length, 2, "the next share is still tried");
    assert.match(r.stderr, /FAILED: \\\\FS1\\s\\d\\x\.txt \(kept the earlier copy\)\nFAILED: \\\\FS2\\s\\y\.txt\nloot: 0 downloaded, 2 failed/, tool);
    assert.deepStrictEqual([r.files, r.read("loot/FS1/s/d/x.txt")], [["loot/FS1/s/d/x.txt"], "earlier"], tool);
  }
  // a new copy replaces the earlier one
  const again = run(script, { earlier });
  assert.deepStrictEqual([again.status, again.files, again.read("loot/FS1/s/d/x.txt")],
    [0, ["loot/FS1/s/d/x.txt", "loot/FS2/s/y.txt"], "new d\\x.txt"]);
  // a file Snaffler logged as empty may arrive empty
  const empty = run(build([file("\\\\H\\S\\e.txt", { size: 0 })]), { tool: "impacket", env: { STUB: "empty" } });
  assert.deepStrictEqual([empty.status, empty.files], [0, ["loot/H/S/e.txt"]]);
});

test("a share spelled in two cases is one connection and one tree", () => {
  const script = build([file("\\\\FS03\\Fin$\\a.txt"), file("\\\\fs03\\fin$\\b.txt"), file("\\\\fs03\\FIN$\\A.TXT")]);
  for (const tool of TOOLS) {
    const r = run(script, { tool });
    assert.deepStrictEqual([r.calls.length, r.files, r.status], [1, ["loot/FS03/Fin$/a.txt", "loot/FS03/Fin$/b.txt"], 0], tool);
  }
});

test("the detail pane's commands work pasted into bash or zsh", () => {
  const rec = file("\\\\FS1\\Shared Docs\\sub\\Bob's notes.txt", { size: 3 });
  const cmds = SMCommands.retrievalCommands(rec);
  assert.deepStrictEqual(cmds.map((c) => c.tool), TOOLS);
  const shells = [["bash", "--norc", "--noprofile"]];
  // zsh is what macOS and Kali paste into; not every machine has it
  if (spawnSync("zsh", ["-f", "-c", "true"]).status === 0) shells.push(["zsh", "-f"]);
  for (const shell of shells) {
    for (const { tool, cmd } of cmds) {
      // an interactive zsh runs '#' as a command
      assert.doesNotMatch(cmd.replace(/'[^']*'/g, "''"), /(^|\s)#/m, tool);
      const r = run(cmd, { tool, shell });
      assert.deepStrictEqual(r.files, ["loot/FS1/Shared Docs/sub/Bob's notes.txt"], shell[0] + " " + tool + r.stderr);
      assert.ok(!r.calls[0].argv.includes(""), "no empty argument");
    }
  }
});
