# Comparing scans

`--delta` compares a scan with an earlier one and marks what is new, changed or gone.

```bash
snafflemap snaffler.tsv -f jsonl -n week1 -o out                  # save the baseline
snafflemap snaffler.log --delta out/week1.jsonl -f report -o out  # compare a later scan
snafflemap snaffler.log --delta out/week1.jsonl --delta-only new,escalated -f csv -o out
```

The baseline is JSONL written by SnaffleMap, not a Snaffler log. Export it without filters:
findings that a filter left out of the baseline show up as new. SnaffleMap warns when a
baseline was filtered. Filters on the later run are fine, because the comparison
happens before them.

Scan with the same host names both times. A server logged as `FS01` in one scan and as
`FS01.corp.local` in the other counts as two; see [finding id](triage.md#finding-id).

## Statuses

| Status | Meaning |
| --- | --- |
| `new` | Not in the baseline |
| `escalated` | Snaffler's level went up, or the file or share became readable |
| `changed` | Something else Snaffler logged is different |
| `persisted` | The same |
| `resolved` | Gone, and this scan looked where it was |
| `unverified` | Gone, but this scan did not look there or did not finish |

SnaffleMap compares the level, read access, size, modification time, match context, rule
regex and, for shares, write access and comment. Its own score, tier and catalog play no
part. Log formats can be mixed: rounded sizes in a plain log and the share comments missing
from TSV do not count as changes.

A summary goes to stderr:

```text
Delta: +1 new · 0 escalated · 0 changed · 29 persisted · 0 resolved · 0 unverified
```

`resolved` and `unverified` findings appear in the outputs as extra rows or records. Which
formats list them is in [Outputs](outputs.md#formats). In JSONL they are `gone` records,
which are ignored when the file is used as input. As the next baseline, that file still
counts its `unverified` findings, so they stay on the list until a scan covers them.

## When a finding counts as resolved

A missing finding is `resolved` when every Snaffler run in the log finished, and one of them
either:

- walked the share or directory it was in, or
- listed the shares of its server, and its share was not among them.

Everything else is `unverified`, with the reason in the CSV's `delta_reason` and in the
JSONL.

A log with a run that was killed or ended in `[Fatal]` never resolves anything, even if a
later run was appended to it and finished. SnaffleMap prints a warning. If the log cannot show
whether the run finished, as with `-v data`, it is taken as finished, also with a warning.

SnaffleMap works out where a run looked from:

- the shares it reported while walking them; each DFS folder counts as a share of its own
- the targets given with `-i`, which Snaffler logs at its default verbosity
- without either, the share or local drive of each finding it reported

### DFS and skipped servers

Snaffler stops listing a server's shares when it reaches one whose DFS path it already
scanned through another server. The rest of that server's shares were then never looked at.
A `-v debug` log shows this, and SnaffleMap reports missing findings on them as
`unverified`. Without `-v debug` the log has no trace of it, and they can come out as
`resolved` by mistake.
