# Snaffler input

SnaffleMap reads Snaffler's plain, TSV and JSON logs, finished or cut short, from
`-o` files or console captures. A few old releases have [limits](#snaffler-versions).
It also reads its own JSONL.

- [Which Snaffler flags to use](#which-snaffler-flags-to-use)
- [Format detection](#format-detection)
- [Incomplete runs and appended logs](#incomplete-runs-and-appended-logs)
- [Encodings](#encodings)
- [Separator and context size](#separator-and-context-size)
- [JSON logs](#json-logs)
- [Snaffler versions](#snaffler-versions)
- [Snaffler's mirror](#snafflers-mirror--m)

## Which Snaffler flags to use

For most scans, use TSV:

```text
Snaffler.exe -s -o snaffler.tsv -y
```

Use `-t json` (without `-y`) if file names may contain characters outside the
scanning host's ANSI code page, such as Cyrillic names on a Western European host.
Text logs lose those characters for good; see [Encodings](#encodings).

Add `-v debug` if the domain uses DFS. Only the debug log holds the mapping from
DFS paths to file servers; see [DFS paths and `--host`](cli.md#dfs-paths-and---host).

| Snaffler flags | Log | Notes |
| --- | --- | --- |
| `-o snaffler.tsv -y` | TSV | Exact file sizes. Share comments are not logged. |
| `-o snaffler.json -t json` | JSON | Exact sizes, share comments and all characters. |
| `-o snaffler.log` | Plain | Snaffler's default. Share comments are logged. Sizes of 1024 bytes or more are rounded (`1.2kB`), and marked `size_exact: false`. |
| `-s` | Console text | Plain, or TSV with `-y`. The banner and exit line are skipped. |
| `-o x.json -y -t json` | JSON | Avoid. NLog logs no structured data for most records, so results are read from the message text. |
| `-s -t json` | Console text | Avoid. NLog replaces the severity of most plain records with a class name, and those records are skipped with one warning. Read the `-o` file instead. |

Snaffler needs `-s` or `-o`; without either it refuses to run.

### TOML config (`-z`)

A config file given with `-z` replaces every other command-line option. For a log
file, set `LogToFile = true` and `LogFilePath`, then `LogType`, `LogTSV` and
`Separator` as wanted. `LogTSV = true` alone keeps a space as the separator; only
`-y` changes it to a tab.

`Snaffler.exe -o x.tsv -y -z generate` writes a `default.toml` with these values
filled in.

## Format detection

The format comes from the content, not the file extension. `--input-format tsv`,
`plain`, `json` or `jsonl` skips detection.

1. Blank lines and the console banner are skipped. If the first line left opens
   JSON, the input is SnaffleMap JSONL when that line is a `snafflemap-jsonl/*`
   header, and Snaffler JSON when it looks like Snaffler's. Other JSON is an error.
2. If not, the first 500 lines are searched for `[who] date [Tag]` records. The
   first finding decides between plain and TSV. If there is none, a tab separator
   or a `.tsv` extension means TSV.
3. Anything else is an error (exit 1). An empty file is only a warning, with 0 findings
   and exit 0.

JSONL from an older SnaffleMap schema is rejected. Export it again from the
Snaffler logs.

Malformed records are skipped with a warning; `-v` prints them, up to 25 per input. `--strict` stops
at the first instead. A cut-off last record is only ever a warning.

## Incomplete runs and appended logs

A log counts as complete when every run in it has Snaffler's finish line. A killed run, or one
that ended in `[Fatal]`, is still read, and is marked incomplete in the summary and
the outputs. This matters for [`--delta`](delta.md): a file missing from an
incomplete run is not reported as resolved.

With `-v data`, Snaffler logs results only, so SnaffleMap cannot tell whether the run
finished, except from a finished JSON log.

NLog appends to an existing `-o` file, so one log can hold several runs. Each is
read as its own run, with its own TSV column layout. One unfinished run makes the whole
log incomplete, so use a new `-o` file when you restart a killed scan.

If `<log>.tmp` exists beside a JSON log, Snaffler was stopped while rewriting it.
SnaffleMap warns, because the `.tmp` file holds the complete log.

## Encodings

| Input | Encoding | What to do |
| --- | --- | --- |
| `-o` log: plain, TSV or unfinished JSON | ANSI code page of the scanning host | Pass `--encoding` if that is not `cp1252` |
| Finished `-t json` log | UTF-8 | Nothing |
| Windows PowerShell 5.1 `>` redirect | UTF-16LE with BOM | Nothing |
| `cmd.exe` redirect | OEM code page | Pass `--encoding cp437`, `cp850`, ... |

```bash
snafflemap snaffler.tsv --encoding cp1251 -o out    # scanned from a Cyrillic Windows host
cat snaffler.tsv | snafflemap - -o out              # '-' reads stdin; files are named stdin.*
```

UTF-16 is recognised by its BOM or by its NUL bytes. Other input is tried as UTF-8,
then as `--encoding` (default `cp1252`), then as latin-1. Every fallback prints a
warning. A finished JSON log that a later run appended ANSI text to is decoded line
by line.

### Characters a text log cannot hold

A plain or TSV log is written in the ANSI code page. For any character outside it,
NLog writes `?` or a similar letter (`Ł` becomes `L`). No `--encoding` brings the
name back, so the [loot script](report.md#loot-script) and
[`--mirror-dir`](#snafflers-mirror--m) look for a file that does not exist.

A `-t json` log keeps these names, because the `message` field escapes them as
`\uXXXX`.

## Separator and context size

| Snaffler setting | SnaffleMap option | Default |
| --- | --- | --- |
| `Separator` in the TOML config | `--separator`: a character, a character code, `tab` or `space` | read from each line |
| `-j`, bytes of match context | `--grep-context` | 200, as in Snaffler |

If the separator can occur in a path, such as a space in TSV output, SnaffleMap has to
work out where the path ends. It warns, and marks doubtful results `path_uncertain`
in JSONL.

Pass `--grep-context` if the scan used another `-j`. It tells SnaffleMap which
contexts Snaffler escaped:

- For a file shorter than `2 × -j` characters (400 by default), or than 6, Snaffler
  logs the whole text as it is.
- For a longer file it logs up to `2 × -j` characters, starting `-j` before the match,
  escaped with .NET's `Regex.Escape`. SnaffleMap reverses the escaping.

Snaffler writes each line break in a context as a literal `\n`. In an unescaped context
that looks the same as a real `\n` in the file, so SnaffleMap leaves those as logged.

## JSON logs

A finished `-t json` log is one document, `{"entries": [...]}`. A run that was killed
or ended in `[Fatal]` leaves one JSON object per line instead, perhaps with the last one
cut off. Both are read.

Each entry holds a finding twice: as text in `message` and as data in
`eventProperties`. Neither copy is always intact, so SnaffleMap uses both:

- `eventProperties` is empty when a path, pattern or context contains `{` or `}`, and
  for most `-y -t json` records. The finding is then read from the message, and
  SnaffleMap says how many were.
- `eventProperties` has non-ASCII characters damaged: Snaffler re-reads its ANSI log as
  UTF-8 when it finishes, which leaves U+FFFD. Characters outside the code page are
  already `?` or a similar letter. Both are restored from the message.
- In `-y -t json` messages, `{{` and `}}` become single braces, which cannot be undone.

A U+FFFD that cannot be restored is reported in a warning.

## Snaffler versions

| Snaffler | TSV `[File]` records | Plain output |
| --- | --- | --- |
| 1.0.244 and later | read: 11 columns, with the SCCM original name | read |
| 0.9.14 to 1.0.234 | read: 10 columns | read |
| 0.9.12 and 0.9.13 | skipped with a warning: the date format depends on the host's culture | read |
| 0.9.5 to 0.9.11 | read: 9 columns, no modify flag | files read, shares skipped |
| 0.9.4 and earlier | not supported | not supported, though 0.9.4 reads like 0.9.5 |

`-t json` exists from 1.0.19. The JSON fixtures come from NLog 4.7.15, the version
Snaffler builds with.

In old logs:

- Before 0.9.14, Snaffler wrote its log times in local time but marked them as UTC.
  `found` and the age part of the score are off by the scanning host's UTC offset.
- Snaffler 0.9.18 and earlier, and 1.0.10, logged the line breaks of a short file's
  context as they were, so one record covers several lines. SnaffleMap joins them,
  writes each break as `\n` like later versions, and warns.

### Obfuscated builds

Logs from builds made with Invoke-Scramble need no configuration. SnaffleMap accepts
their changed tokens (`[Debug]` for `[Degub]`, `Done.` for `Snaffler out.`) and learns the
renamed message class from the log.

## Snaffler's mirror (`-m`)

With `-m DIR`, Snaffler copies every readable file it reports, up to `-l` bytes (default
10,000,000), into `DIR`. Point `--mirror-dir` at that directory to link findings to
their copies:

```bash
snafflemap snaffler.tsv --mirror-dir mirror -f jsonl -f report -o out
```

JSONL gets a `mirror_path`. The report and the evidence pack get a link, the copy's
SHA-256, and a check of its size against the logged one. The summary counts the copies
found, and the readable files within the default limit that have none.

Copies are found the way Snaffler names them:

| Reported path | Copy |
| --- | --- |
| `\\FS01\C$\x\a.ps1` | `DIR/FS01/C/x/a.ps1` |
| `C:\Users\a.txt` | `DIR/C/Users/a.txt` |

An SCCM ContentLib file is mirrored under its FileLib blob path, not its original name.
Links that lead outside `DIR` are not followed.
