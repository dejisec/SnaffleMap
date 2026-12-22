# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/).

## 0.3.0 - 2026-12-22

A rewrite against Snaffler's source code instead of its README. It is not compatible with 0.2.x
and does not migrate old files: make baselines and triage files again from the Snaffler logs.

### Breaking

- Finding ids are computed differently, so triage from 0.2.x does not carry over. The id is now
  the normalised path plus, for files, the rule name. See
  [Finding id](docs/triage.md#finding-id).
- `matched_string` is now `rule_pattern`, because Snaffler logs the rule's regex and not the
  matched text. The new `match_text` holds the text.
- JSONL is `snafflemap-jsonl/4`, with a header record. Older JSONL is rejected.
- Triage files are `snafflemap-triage/2` and are validated strictly.
- The report data is `snafflemap-report/3`. The report id comes from the logs' content instead
  of the output name, so triage saved in the browser by 0.2.x is not found.
- `--fail-on` exits 3 instead of 2. Usage errors exit 2, other errors 1.
- `--unescape` is removed: contexts are decoded automatically.
- `--no-dedup` is removed: duplicates always merge.
- `--input-format` takes `tsv`, `plain`, `json` or `jsonl`. Detection looks at the content, not
  the file extension.
- Renamed options, without aliases:

  | 0.2.x | 0.3.0 |
  | --- | --- |
  | `--hostname` | `--host` |
  | `--size-min`, `--size-max` | `--min-size`, `--max-size` |
  | `--date-after`, `--date-before` | `--modified-after`, `--modified-before` |
  | `--sort-by` | `--sort` |

- `--sort` takes several keys, `-key` for descending, and rejects unknown keys. Score no longer
  always comes first; the default is `severity,-score`.
- Delta statuses are `new`, `persisted`, `escalated`, `changed`, `resolved` and `unverified`.
  Only facts from Snaffler count as an escalation, never the score.
- CSV columns are redefined; see [CSV and JSONL fields](docs/outputs.md#csv-and-jsonl-fields).
  Times are UTC, cells that look like formulas get a leading `'`, and invisible characters are
  escaped.
- Files no longer show W or M, because Snaffler only checks read access to files.

### Added

Input:

- Plain logs, Snaffler's default format.
- JSON logs in every state: wrapped, interrupted, cut off, pretty-printed, and with fields that
  NLog left empty.
- TSV logs from Snaffler 0.9.5 on, with a warning for the dates of 0.9.12 and 0.9.13, which are
  not supported.
- Detection of UTF-16 and UTF-8, then `--encoding` (default `cp1252`), with a warning on every
  fallback. `-` reads stdin.
- Logs of builds renamed with Invoke-Scramble.
- Detection of aborted, unfinished and appended runs, and of DFS mappings in `-v debug` logs.
- `--separator`, `--grep-context` (Snaffler's `-j`) and `--mirror-dir` (Snaffler's `-m`).

Analysis:

- `--query`, one [query language](docs/query.md) for the command line and the report.
- `--min-severity`.
- Detectors based on Snaffler's rule names, certificate and private key analysis, more
  credential extractors, and a [custom catalog](docs/catalog.md) with `--catalog`.
- A score breakdown that adds up to the score.
- Suppression of single findings, and `--show-suppressed`.

Output:

- [Provenance](docs/outputs.md#provenance) in every format except CSV: input hashes, runs,
  query, redaction and catalog hash.
- `--report-id`, `--no-clobber`, `--csv-raw` and `--version`.
- In the [report](docs/report.md): a detail pane with credentials and reasons,
  one row per file, filters, saved views, suppressions, keyboard shortcuts, Save HTML, and
  carrying triage over from an older report.
- A [loot script](docs/report.md#loot-script) for smbclient or impacket that checks every file.

Command line and project:

- `-h`, a short help page. `--help` lists all options in groups.
- `NO_COLOR` turns colours off, and `python -m snafflemap` works.
- Sample logs in every format Snaffler writes, a new test suite, `scripts/check.sh` and CI.

### Changed

- The report is redesigned in both themes. Filters are docked in wide windows, the map puts the
  worst hosts first, and Save HTML and the triage files are in a **File** menu.
- In the report, `u` undoes status and star changes, a status key moves on to the next finding,
  and the header counts what is reviewed.
- In the report, Shift-click adds a column to the sort, a click sorts by that column alone, and
  score, size and modified start with the highest, largest or newest. The list keeps all its
  columns and scrolls sideways when it is narrow.
- The query bar starts empty. A `--query` used to build the report is shown as **CLI filter**.
- The static HTML page follows the system's light or dark theme.
- Status messages are shorter, and a filter that drops everything says how many findings were
  read.
- The summary counts distinct files next to rule hits, because one file can match several rules.
- Merged duplicates keep the most severe level, all permissions and all sources.
- `--delta` runs before any filter, and reports a missing finding as `resolved` only if the scan
  looked where it was. See [Comparing scans](docs/delta.md).
- Output paths are checked before anything is written. Inputs are never overwritten, and old
  split files are removed.
- Sizes are printed as Snaffler prints them, and times are UTC.
- `--redact` covers txt, csv, html and the report, not only evidence.
- Suppressions apply to every format and to `--fail-on`.
- The package licence is `MIT AND GPL-3.0-only`, because the rule table and the tests contain
  Snaffler material. The rest stays MIT. See [NOTICE](NOTICE).
- The Python package is split into smaller modules. Names imported from `snafflemap` itself are
  unchanged; deeper paths may have moved.

### Fixed

- UTF-16 console captures no longer parse as 0 findings without a warning.
- TSV records whose path or context contains the separator or tabs.
- Contexts are decoded only when Snaffler escaped them.
- Contexts that older Snaffler versions logged over several lines are joined again.
- JSON text that NLog or Snaffler's JSON repair damaged is restored from the message where
  possible, and reported where not.
- A finished JSON log with ANSI text appended to it is decoded line by line.
- A console capture of a `-t json` run that lost the levels gives one warning, not one per line.
- Score and tier no longer depend on today's date.
- False credentials such as .NET `publicKeyToken` values.
- Findings from share rules now have a rule name, inferred from the level and share name, for
  queries, suppressions and sorting.
- Suppressing a share hides the share itself too, not only its files.
- Merged runs from different accounts keep the account of each source.
- The report names aborted and unfinished Snaffler runs.
- `--delta` warns when the two scans name a host differently, and when the baseline is one
  severity of a `--split` export.
- The report's finding count with negated `delta:` filters.
- Bad inputs, triage files, baselines and catalogs give an error message instead of a traceback.
- Query date errors and the JSON nesting limit are the same on every Python version.

### Security

- Loot script and retrieval commands quote every value, never use `smbclient -c`, and skip names
  the clients cannot take safely. Passwords stay off the command line; `SMB_HASHES` does not, so
  prefer `KERBEROS=1`.
- Detector commands use `"${NAME:?}"` for values you must supply, so a pasted command fails
  instead of running as your local user or against your own host.
- HTML outputs have a Content-Security-Policy and escape all scan data.
- CSV cells that a spreadsheet would run as formulas are neutralised.
- `--redact full` shows no captured file content. With `--redact`, secrets are also masked in
  commands and in the recorded query.
- `--mirror-dir` ignores copies that resolve outside the mirror directory.
- Control characters in file names are escaped in terminal messages.
- Credential extraction takes linear time on hostile file content.
