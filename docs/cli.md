# Command line

```text
snafflemap [OPTIONS] INPUT_FILES...
```

`snafflemap -h` shows the common options and `snafflemap --help` shows all of them.
`python -m snafflemap` does the same as `snafflemap`.

Several inputs are merged into one set of findings, in which each finding appears
once. `-` reads standard input. Results go to files; messages go to stderr.

- [Output](#output)
- [Filters](#filters)
- [Sorting](#sorting)
- [Triage, suppression and delta](#triage-suppression-and-delta)
- [Reading input](#reading-input)
- [Messages and help](#messages-and-help)
- [Exit codes](#exit-codes)
- [DFS paths and `--host`](#dfs-paths-and---host)

## Output

| Option | Meaning |
| --- | --- |
| `-f`, `--format` | `txt` (default), `csv`, `html`, `report`, `jsonl`, `evidence` or `all`. Repeat for several. `all` leaves out `evidence`. |
| `-o`, `--output-dir` | Directory to write to, created if missing. Default: the current one. |
| `-n`, `--name` | Base name of the files. Default: the name of the first input without its extension. |
| `--split` | One file per severity, for `txt`, `csv`, `html` and `jsonl`. |
| `--evidence-split` | Also write one Markdown file per evidence section. |
| `--no-clobber` | Stop if an output file already exists. |
| `--redact` | `none` (default), `partial` or `full`. Never applies to JSONL. |
| `--snippet-width` | Longest match snippet in `txt`. Default: 80. |
| `--csv-raw` | Write CSV cells without the protection against spreadsheet formulas. |
| `--report-id` | ID that ties a report to its saved browser triage. |

[Outputs](outputs.md) describes the formats, file names and redaction.

## Filters

All filters are combined with AND. The options below are shorthands for
[`--query`](query.md), which can do more and can be repeated.

| Option | Keeps |
| --- | --- |
| `--query` | findings that match a [query](query.md) |
| `-s`, `--severity` | these severities, comma-separated |
| `--exclude-severity` | everything but these severities |
| `--min-severity` | this severity and worse |
| `--host`, `--share`, `--rule` | names that contain the text. With `*` or `?` the whole name must match. Repeat to allow several. |
| `--ext` | these file extensions, comma-separated. `vault.kdbx.bak` counts as `.kdbx`. |
| `--keyword` | findings with this text in the path, match context, rule name or share comment. `*` and `?` work inside the text. |
| `--min-size`, `--max-size` | file sizes such as `500kb` or `1.5mb` (1 kB is 1024 bytes) |
| `--modified-after`, `--modified-before` | files modified on or after, or on or before, a date. UTC unless you give an offset. |
| `--min-score` | a [score](triage.md#score-and-tier) of at least this, 0 to 100 |
| `--tier` | score tiers: `Critical`, `High`, `Medium`, `Low`, comma-separated |

`--ext`, the size options and the date options keep files only. `--min-severity` works
like Snaffler's `-b`, except that it also drops Gray unless you ask for `gray`. To keep
Gray with the higher levels, use `--query 'sev:>=red|gray'`.

## Sorting

`--sort` takes comma-separated keys, most important first. A `-` before a key reverses
it. The default is `severity,-score`.

Keys: `severity`, `score`, `path`, `host`, `share`, `rule`, `size`, `modified`, `found`,
`type`. Findings without a value for a key come last in either direction.

```bash
snafflemap snaffler.tsv --sort=-score,path -o out
```

## Triage, suppression and delta

| Option | Meaning |
| --- | --- |
| `--triage` | Load statuses, stars, notes and suppressions exported from a report. |
| `--suppress` | Apply only the suppressions of such a file. |
| `--show-suppressed` | Include suppressed findings in every format. |
| `--delta` | Compare with JSONL from an earlier run. |
| `--delta-only` | Keep only these delta statuses, comma-separated. Needs `--delta`. |
| `--fail-on` | Exit 3 if a selected finding has one of these severities. |

See [Triage](triage.md) and [Comparing scans](delta.md).

`--fail-on` is for scripts. Files are written before it exits, and suppressed or gone
findings do not count:

```bash
snafflemap snaffler.tsv --fail-on Black,Red -q -o out   # exit 3; out/snaffler.txt is written
```

## Reading input

Most logs need none of these. [Snaffler input](snaffler-input.md) explains when they
matter.

| Option | Meaning |
| --- | --- |
| `--input-format` | `tsv`, `plain`, `json` or `jsonl`, instead of detecting it |
| `--encoding` | Code page of input that is not UTF-8 or UTF-16. Default: `cp1252`. |
| `--separator` | Snaffler's separator: a character, a character code, `tab` or `space` |
| `--grep-context` | The `-j` value Snaffler ran with. Default: 200. |
| `--strict` | Stop at a malformed record instead of skipping it |
| `--mirror-dir` | Directory Snaffler copied files to with `-m` |
| `--catalog` | TOML file with your own [detectors and extractors](catalog.md) |

## Messages and help

| Option | Meaning |
| --- | --- |
| `-v`, `--verbose` | Show parse warnings, up to 25 per input, and other details |
| `-q`, `--quiet` | Show errors only |
| `-h` | Show the common options |
| `--help` | Show every option |
| `--version` | Show the version |

Set `NO_COLOR` to turn colours off.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Finished |
| 1 | A file's content could not be understood, or an output not written; an output would overwrite an input; or `--no-clobber` stopped the run |
| 2 | Bad option, value or query, no input, or a file that is missing, unreadable or a directory |
| 3 | `--fail-on` matched; the files were still written |

## DFS paths and `--host`

Without `-n` or `-i`, Snaffler reports shares it reached through DFS under the domain
name, as `\\<domain>\<namespace>\...`. Only a `-v debug` log also says which file server
is behind each one.

- **With a debug log**, SnaffleMap filters and groups these findings by file server, and
  [`--delta`](delta.md) matches them with a later scan that names the server with `-n`.
- **Without one**, `--host` has to match the domain name, and to `--delta` the same files
  look gone in the one scan and new in the other. SnaffleMap prints a note when it sees
  paths that look like this.

Either way the [finding id](triage.md#finding-id) comes from the path Snaffler reported, so
saved triage does not carry over between a DFS path and a server path.
