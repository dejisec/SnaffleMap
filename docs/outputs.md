# Outputs

- [Formats](#formats)
- [File names and overwriting](#file-names-and-overwriting)
- [Provenance](#provenance)
- [Redaction](#redaction)
- [Evidence packs](#evidence-packs)
- [CSV and JSONL fields](#csv-and-jsonl-fields)

## Formats

`NAME` is the value of `-n`, or the name of the first input without its extension.

| `-f` | File | Content |
| --- | --- | --- |
| `txt` | `NAME.txt` | Tables by type and severity. The default. |
| `csv` | `NAME.csv` | One row per finding, safe to open in a spreadsheet |
| `html` | `NAME.html` | Static tables, no scripts |
| `report` | `NAME-report.html` | [Interactive report](report.md) in one file, works offline |
| `jsonl` | `NAME.jsonl` | One record per finding, for scripts and [`--delta`](delta.md) |
| `evidence` | `NAME-evidence.md`, `NAME-evidence.html` | [Evidence pack](#evidence-packs) |

`-f all` writes everything except `evidence`.

The formats differ in what they can do:

| | `txt`, `csv`, `html` | `report` | `jsonl` | `evidence` |
| --- | --- | --- | --- | --- |
| `--split` | yes | no | yes | no; use `--evidence-split` |
| `--redact` | yes | yes | no | yes |
| [Suppressed](triage.md#suppressions) findings | left out | kept, marked | kept, marked | left out |
| Findings [gone](delta.md#statuses) since the baseline | all | resolved only | all | none |

`--show-suppressed` keeps suppressed findings in every format.

Times are UTC. Sizes are written the way Snaffler writes them (`1.2kB`, where 1 kB is
1024 bytes); CSV and JSONL also have the exact number of bytes. Files only ever show `R`,
because Snaffler does not check write access to files.

In CSV, a cell that a spreadsheet would run as a formula gets a leading `'`, and invisible
characters are written as escapes (`\u202e`). The file is UTF-8 with a BOM. `--csv-raw` turns the
formula protection off; the escapes stay. Use it for data
tools only, never for a file somebody will open in a spreadsheet.

## File names and overwriting

`--split` writes `NAME-Black.txt`, `NAME-Red.txt` and so on, one for each severity that
has findings.

A new run replaces files of the same name. For each format it writes, it also removes
that format's files from the other layout: `NAME-Red.txt` when you now run without
`--split`, for example. Files in formats you did not ask for stay.

> [!WARNING]
> An unredacted `NAME-report.html` from an earlier run is still there after
> `-f csv --redact full`.

`--no-clobber` stops the run instead of replacing or removing anything. An output that
would overwrite an input, a baseline, a triage file or a catalog is always refused.

## Provenance

Every format except CSV records how it was made: SnaffleMap's version, the time, each input
with its SHA-256, whether the Snaffler run finished, the query, the number of suppressed
findings, the redaction mode and the catalog's hash. JSONL has it in its first line.

In a `--split` file the recorded query includes the severity, so that `--delta` can warn
when such a file is used as a baseline.

## Redaction

> [!IMPORTANT]
> Without `--redact`, every output holds the secrets Snaffler found in plain text.

`--redact partial` masks what SnaffleMap recognises as a secret. `--redact full` removes
all captured file content. Use `full` for a file that leaves the team. JSONL is never
redacted, because it is the baseline for later runs; asking for both prints a warning.

| | `partial` | `full` |
| --- | --- | --- |
| Extracted secrets, also in commands | `[REDACTED]`, but long values keep up to two characters at each end | `[REDACTED]` |
| Match context from inside a file | recognised secrets masked | replaced by the rule name and the length |
| Match context that is just the file's name, path or extension | kept | kept |
| Share comments | recognised secrets masked | replaced by the length |
| `--query` text shown in the output | text values masked | text values replaced |

`partial` masks these in a file's content:

- values of settings named like a password, secret, token or key, in config files,
  scripts, XML, JSON and command lines
- network-device secrets, PEM bodies, passwords in URLs, long base64 and hex strings
- on lines the rule matched, every quoted string and everything after the match

It can miss a secret of another shape on a line the rule did not match. It also keeps up
to two characters at each end of a masked value of 12 characters or more, and small
numbers and booleans in policy settings such as `MinimumPasswordLength = 14`.

**Neither mode touches** paths, file names, user names, the SCCM original name, the rule's
regex, triage notes loaded with `--triage` or the reasons given for suppressions. In query
text, severities, types, sizes, dates, scores, statuses and plain extensions stay
readable.

## Evidence packs

```bash
snafflemap snaffler.tsv -f evidence --redact partial --tier Critical,High -o out
snafflemap snaffler.tsv -f evidence --evidence-split -o out
```

An evidence pack is a Markdown file and an HTML file ready to print, with the same
content. After the provenance comes one section per file, with every rule that hit it, the
context, the detectors (why it matters, a command, remediation) and the credentials found.
Shares and directories follow, one section each.

`--evidence-split` adds one Markdown file per section, `NAME-evidence/<id>.md`.

## CSV and JSONL fields

JSONL starts with a `snafflemap-jsonl/4` header line that holds the provenance. One record
per finding follows, and after a `--delta` run one `gone` record per missing finding. The
schema is documented in [`snafflemap/input/jsonl.py`](../snafflemap/input/jsonl.py).

CSV has every column in every row; those that do not apply are empty.

| CSV column | JSONL field | Notes |
| --- | --- | --- |
| `id` | `id` | See [finding id](triage.md#finding-id) |
| `type` | `type` | `file`, `share` or `dir` |
| `severity` | `severity` | Snaffler's level |
| `delta_status` | `delta_status` | With `--delta` |
| `delta_reason` | `reason` of a `gone` record | Why a finding is `unverified` |
| `suppressed` | `suppressed` | JSONL has the whole suppression record |
| `score`, `tier` | `enrichment.score.value`, `.tier` | JSONL adds `.breakdown` |
| `detectors` | `enrichment.detectors[]` | CSV has the IDs, separated by `;` |
| `rule_name` | `rule_name` | Files only |
| `rule_pattern` | `rule_pattern` | The rule's regex, not the matched text |
| `path` | `file_path`, `share_path` or `dir_path` | As Snaffler reported it |
| `alt_path` | `alt_path` | SCCM original name |
| `logical_path` | | `alt_path` if there is one, else `path` |
| `server_path` | | Path on the file server. Differs from `path` only for a DFS finding whose mapping the log shows. |
| `hostname`, `share_name` | same | |
| `can_read` | same | |
| `can_write`, `can_modify` | same | Empty for files in CSV |
| `size_bytes` | `file_size` | |
| `size_exact` | `size_exact` | False if the log had a rounded size |
| `size` | | As Snaffler writes it, `1.2kB` |
| `modified_utc` | `modified_date` | CSV: `2026-01-31 08:00:00`. JSONL: ISO 8601 with `Z`. |
| `found_at_utc` | `found_at` | When Snaffler logged it; same formats |
| `extension`, `effective_extension` | same | `.bak` and `.kdbx` for `vault.kdbx.bak` |
| `comment` | `comment` | Shares only |
| `context` | `context` | Match context, decoded |
| `raw_context` | `match_context` | Match context as logged |
| `context_escaped` | `context_escaped` | Whether Snaffler had escaped it |
| `match_text` | `match_text` | The text the rule matched |
| `credential_count`, `credentials` | `enrichment.credentials[]` | |
| `scanner` | `scanner` | Account and host that ran Snaffler |
| `sources` | `sources[]` | Input file and line. JSONL adds the account for each. |
| | `path_uncertain` | The end of the path had to be [guessed](snaffler-input.md#separator-and-context-size) |
| | `dfs_namespace`, `dfs_target` | DFS path and the file server behind it |
| | `mirror_path` | Local copy, with `--mirror-dir` |
