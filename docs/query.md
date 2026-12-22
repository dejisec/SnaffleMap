# Query language

`--query` and the report's query bar use the same language.

```text
sev:>=red ext:.kdbx|.pfx -path:*\Windows\*
```

This keeps Black and Red findings with a `.kdbx` or `.pfx` extension that are not
under a `Windows` directory.

## Syntax

- Terms are separated by spaces, and a finding must match all of them.
- `-` before a term negates it.
- `field:value` searches one field. A term without a field is free text.
- `a|b` means either.
- `"..."` quotes a value that contains spaces, `|` or `:`. Backslashes need no escaping,
  inside quotes or outside.
- Case is ignored.

| Value | Matches |
| --- | --- |
| `text` | anything that contains it |
| `a*b`, `a?b` | the whole text, with `*` for any run of characters and `?` for one |
| `field:=text` | the whole field exactly, wildcards taken literally |
| `field:>x`, `>=`, `<`, `<=` | `sev`, `tier`, `score`, `size`, `modified` and `found` only |

Free text searches the path, the match context, the rule name and the share comment. It
does not search the rule's regex; use `pattern:` for that.

A one-letter prefix is never a field, so `C:\Users` is free text. Quote anything else
with a colon, such as `"http://intranet"`.

## Fields

| Field | Values | Notes |
| --- | --- | --- |
| `sev`, `severity` | `black`, `red`, `yellow`, `green`, `gray` | Ordered: `sev:>=red` is Black and Red. |
| `type` | `file`, `share`, `dir` | |
| `host` | text | The file server, for a DFS finding whose mapping the log shows. The scanning host, for a local path. |
| `share` | text | Empty for a local path. |
| `path` | text | Searches every known path: the reported one, the SCCM original name and the DFS file-server path. |
| `name` | text | File name. Files only. |
| `ext` | extension | Exact unless it has wildcards; the dot is optional. `vault.kdbx.bak` is `.kdbx`. Files only. |
| `rule` | text | Snaffler's rule name. See [share rules](#share-rules). |
| `pattern` | text | The rule's regex. Files only. |
| `ctx`, `context` | text | Match context, decoded. Files only. |
| `alt` | text | SCCM original name. Files only. |
| `size` | size | `500`, `4kb`, `1.5mb`, up to `tb`; 1 kB is 1024 bytes. Files only. |
| `modified` | [date](#dates) | Files only. |
| `found` | [date](#dates) | When Snaffler logged the finding. |
| `source` | text | The input file. |
| `score` | 0 to 100 | See [score and tier](triage.md#score-and-tier). |
| `tier` | `low`, `medium`, `high`, `critical` | Ordered. |
| `detector` | text | ID of a [detector](catalog.md) that fired. |
| `crackable` | `true`, `false` | Has something that needs offline cracking. `yes`, `no`, `1` and `0` work too. |
| `status` | `new`, `triaged`, `confirmed-loot`, `false-positive`, `reported` | Triage status. A finding nobody touched is `new`. |
| `star` | `true`, `false` | |
| `note` | text | Text of the triage notes. |
| `delta` | `new`, `persisted`, `escalated`, `changed`, `resolved`, `unverified` | Needs [`--delta`](delta.md). |

On the command line, `status`, `star` and `note` read the `--triage` file.

### Missing values and negation

An empty field matches no positive term, so `alt:*` finds everything with an SCCM original
name and `-alt:*` everything without.

Files-only fields never match shares or directories, even when negated: `-ext:.kdbx` means
files that are not `.kdbx`.

### Share rules

Snaffler does not say which rule reported a share. For shares it reports as Black or
Yellow, SnaffleMap infers the default rule, `KeepDollarShares` or `KeepSCCMShares`, from
the level and the name. `-rule:X` keeps only findings that have a rule, and a different
one.

### Dates

Write a date as `2026-01-31`, or with a time: `2026-01-31T08:00`, `2026-01-31T08:00:00Z`,
`2026-01-31T08:00+02:00`. Without an offset it is UTC.

A date covers the whole period it names. `modified:2026-01-31` is any time on that day, and
`modified:<=2026-01-31` includes it.

## Examples

```bash
snafflemap snaffler.tsv --query 'sev:>=red -path:*\Windows\*' -o out
snafflemap snaffler.tsv --query 'ext:kdbx|pfx|ppk size:<1mb modified:>=2025-01-01' -o out
snafflemap snaffler.tsv --query 'type:share sev:black' --query 'host:*.corp.local' -o out
snafflemap snaffler.tsv --query 'ctx:password -rule:*Green*' --sort=-score,path -o out
snafflemap snaffler.tsv --query 'path:"Program Files"|*\Users\*' -o out
```

Put the query in single quotes, so that the shell leaves `\`, `*`, `|` and `>` alone.

The exact grammar is in the docstring of
[`snafflemap/query/__init__.py`](../snafflemap/query/__init__.py).
