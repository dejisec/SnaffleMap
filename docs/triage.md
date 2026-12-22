# Triage

- [Snaffler's levels](#snafflers-levels)
- [Score and tier](#score-and-tier)
- [Finding id](#finding-id)
- [Triage files](#triage-files)
- [Suppressions](#suppressions)

## Snaffler's levels

SnaffleMap keeps Snaffler's severities and orders them Black, Red, Yellow, Green, Gray.

| Level | On a file | On a share |
| --- | --- | --- |
| Black | The rule's level | Readable, and matched a share rule. By default `C$` and `ADMIN$`. |
| Red | The rule's level | Readable, and matched a share rule. Custom rules only. |
| Yellow | The rule's level | Readable, and matched a share rule. By default SCCM shares. |
| Green | The rule's level | Readable. Reported for every readable share, whatever `-b` is. |
| Gray | Custom rules only | Access denied. Logged only with `LogDeniedShares = true` in the TOML config. |

Snaffler reports a share that matched a rule twice, once by the rule and once as a readable
share. SnaffleMap merges the two and keeps the higher level.

Snaffler also logs `W` and `M` flags, but never sets them: it only checks whether it can
read. A missing `W` says nothing about write access.

## Score and tier

The score, 0 to 100, estimates how directly a finding leads to access. It does not change
Snaffler's severity. It is the sum of:

| Factor | Points | Shown as |
| --- | --- | --- |
| Snaffler's level | Black 30, Red 20, Yellow 10, Green 4, Gray 0 | `triage:Red` |
| Strongest [detector](catalog.md) | its weight, up to 30 for the built-in ones, sometimes with a bonus | `detector:keepass` |
| What it gives you, the best one only | usable credential 40, other usable material 30, needs cracking 12 | `credential:usable`, `material:usable`, `material:crackable` |
| File changed shortly before the scan | under 30 days 5, under 365 days 2 | `recency:<30d`, `recency:<365d` |
| Writable share | 5, but Snaffler never reports one today | `share:writable` |

"Other usable material" is for example a password hash, a keytab or a readable admin
share.

A Black finding scores at least 50 and a Red one at least 25; the score stops at 100. The
report's detail pane, the evidence pack and JSONL show the breakdown, including these
adjustments (`floor:Black`, `cap:100`).

| Tier | Score |
| --- | --- |
| Critical | 75 and above |
| High | 50 to 74 |
| Medium | 25 to 49 |
| Low | below 25 |

A file's age is measured from the time of the scan, so an old log always gets the same
scores.

## Finding id

Each finding has an id of 16 hex digits. Triage, suppressions and `--delta` use it to
recognise the finding in the next run.

It is a hash of the path and, for a file, the rule name. Upper and lower case and the
direction of slashes make no difference. The rule's regex and the match context are not
part of it, so the id stays the same when the file's content changes.

| Path | What counts |
| --- | --- |
| SCCM ContentLib file | its original name |
| SYSVOL, NETLOGON and everything below | the domain instead of the server, because Snaffler reports whichever replica it reaches first |
| Local path (`-i C:\...`) | the scanning host as well |

**Use the same host names in every scan.** The id contains the host as Snaffler logged it, so
`-n fs01` and a domain scan that logs `FS01.corp.local` give the same file two ids.
SnaffleMap cannot know that they are one machine; `--delta` warns when it sees both.

## Triage files

The report keeps your triage in the browser. **File > Export triage** saves it as
`triage-<report id>.json`. The command line and other reports can read that file:

```bash
snafflemap snaffler.tsv --triage triage.json -f report -o out    # a report with this triage in it
snafflemap snaffler.tsv --triage triage.json --query 'status:confirmed-loot' -f csv -o out
```

It holds the status, star, notes and last change of each finding, and the suppressions.
The format is `snafflemap-triage/2`; see the
[JSON schema](../snafflemap/data/triage-sidecar.schema.json). An invalid file is an error
that names each problem.

**File > Import triage** in a report merges a file into the triage already there. For each
finding the later change wins, the imported one if both are equally old. Notes from both
sides are kept.

A triage file from another report works too, because findings are matched by id.
SnaffleMap warns, in case it was a mistake.

## Suppressions

A suppression hides findings you never want to see. The report creates them, and
`--suppress` applies the ones in a triage file without the rest of it, for example as a
noise list you reuse:

```bash
snafflemap snaffler.tsv --suppress org-suppressions.json -o out
```

With both `--triage` and `--suppress`, the suppressions of both files apply.

Each one is a record of `kind`, `value`, `created_at` and an optional `reason`:

| `kind` | Matches |
| --- | --- |
| `rule` | Snaffler's rule name exactly, on files and on [share rule hits](query.md#share-rules) |
| `path` | The whole path, with `*` and `?` as wildcards. `/` and `\` are the same. |
| `detector` | The id of a detector that fired |
| `finding` | A finding id |

Case is ignored. A path that ends in `\*` also hides the share or directory itself:
`\\fs01\it\*` covers `\\fs01\it` and all below it. Paths match the SCCM original name
rather than the blob path, and for DFS findings the file server's path as well.

Suppressed findings are left out of `txt`, `csv`, `html` and `evidence`. The report and
JSONL keep them, marked; the report hides them until you ask. `--show-suppressed` keeps
them everywhere. They never trigger `--fail-on`.
