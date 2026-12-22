# SnaffleMap

SnaffleMap reads [Snaffler](https://github.com/SnaffCon/Snaffler) logs, merges duplicate
findings, scores them and pulls out credentials. It writes an offline HTML report for triage,
or text, CSV, JSONL and evidence files.

![The interactive report: findings by severity, with a connection string open in the detail pane](.github/workbench.png)

## Install

You need Python 3.12 or later. SnaffleMap is not on PyPI.

```bash
uv tool install git+https://github.com/dejisec/SnaffleMap
```

`pipx install git+https://github.com/dejisec/SnaffleMap` works too. From a checkout, run
`uv tool install .`. To try it without installing:

```bash
uvx --from git+https://github.com/dejisec/SnaffleMap snafflemap --help
```

## Quick start

Run Snaffler with TSV output (`-y`):

```text
Snaffler.exe -s -o snaffler.tsv -y
```

Use `-t json` instead of `-y` if file names may contain characters outside the host's code
page. Plain logs work as well, but TSV and JSON are more exact. See
[Which Snaffler flags to use](docs/snaffler-input.md#which-snaffler-flags-to-use).

Then build the report and open `out/snaffler-report.html` in a browser:

```bash
snafflemap snaffler.tsv -f report -o out
```

More examples:

```bash
# Several logs in one report: out/corp-report.html
snafflemap snaffler.tsv snaffler.json -f report -o out -n corp

# Black and Red .kdbx and .xml files, as CSV
snafflemap snaffler.tsv --query 'sev:>=red ext:.kdbx|.xml' -f csv -o out

# What is new since last week's scan
snafflemap snaffler.tsv -f jsonl -n week1 -o out
snafflemap snaffler.log --delta out/week1.jsonl -f report -o out

# Text, CSV, HTML, report and JSONL
snafflemap snaffler.tsv -f all -o out
```

Without `-f`, SnaffleMap writes a text file. `snafflemap -h` shows the common options and
`--help` shows all of them.

## What it does

- Reads plain, TSV and JSON logs, including UTF-16 console captures and logs of runs that were
  killed.
- Explains why a finding matters and gives a command to run, with 62 built-in detectors.
  You can [add your own](docs/catalog.md#your-own-catalog).
- Extracts credentials from the match context: connection strings, `unattend.xml`, GPP, Cisco
  configs, private keys and others.
- Filters with one query language on the command line and in the report.
- Keeps triage in the report: status, stars, notes and suppressions, by keyboard.
- Writes a loot script for smbclient or impacket from the files you pick.
- Compares scans and tells a fixed finding from one the new scan never looked for.

## Documentation

| | |
| --- | --- |
| [Snaffler input](docs/snaffler-input.md) | Snaffler flags, encodings, versions, incomplete logs, `--mirror-dir` |
| [Command line](docs/cli.md) | All options, sorting, exit codes for scripts |
| [Query language](docs/query.md) | Syntax, fields, examples |
| [Interactive report](docs/report.md) | Views, keyboard, saving your work, loot script |
| [Triage](docs/triage.md) | Snaffler's levels, scores, triage files, suppressions |
| [Outputs](docs/outputs.md) | Formats, redaction, evidence packs, CSV and JSONL fields |
| [Comparing scans](docs/delta.md) | `--delta`, statuses, when a finding counts as resolved |
| [Detection catalog](docs/catalog.md) | Detectors, extractors, your own TOML |
| [Contributing](CONTRIBUTING.md) | Setup, checks, test data |

## License

SnaffleMap's code is [MIT](LICENSE). The bundled rule table and the test suite contain
Snaffler material and are [GPL-3.0-only](LICENSES/GPL-3.0-only.txt), so the package as a whole
is `MIT AND GPL-3.0-only`. [NOTICE](NOTICE) lists the files.
