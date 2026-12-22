# Interactive report

```bash
snafflemap snaffler.tsv -f report -o out      # out/snaffler-report.html
```

The report is a single HTML file. It loads nothing from the network, so you can open it from
disk on an offline machine. It contains the findings with their secrets: use
[`--redact`](outputs.md#redaction) before giving it to someone else.

## Views

**Findings** is the list, with a query bar, filters and a detail pane. **Map** shows hosts,
shares and findings as a tree, worst hosts first, with a count per severity and a **Filter**
button on each host and share. DFS findings are under the server that holds them when the log
shows which one that is. **Report** is for printing.

### List

- Click a column header to sort by it, and again to reverse the order. Score, size and modified
  start with the highest, largest or newest.
- Shift-click another header to sort by it next: click **Score**, then Shift-click **Modified**.
  Shift-click it again to reverse it, and once more to take it out. The numbers in the headers
  give the order.
- When the list is too narrow for all columns, as with a finding open, it scrolls sideways. The
  columns up to the name stay in place.
- A file that several rules hit is one row, showing its worst finding. Triage on that row
  applies to all its hits. **One row per file** in the filters turns this off.
- Suppressed findings are hidden. **Show them, dimmed** in the filters brings them back into
  view. Bulk actions always skip them, but a status key or star on such a row does change it.
- The header counts what you have reviewed: every row with a status other than New.
- A DNS domain that all hosts share is left out of the location column.

### Query bar and filters

The query bar takes the same [query language](query.md) as `--query`. While a query has an
error, the list keeps the last valid one.

The filters (`f`) sit beside the list in windows at least 1100 pixels wide, and open over it
in narrower ones. They hold:

- presets, such as Black/Red, crackable credentials, starred and not reviewed
- your own saved views
- grouping by severity, host, share or rule
- values to click for severity, status, delta, host, rule, share, type, tier, extension and
  detector; a click adds the value to the query or takes it out

A report built with `--query` contains only the findings that matched. It shows that query as
**CLI filter** at the bottom.

With [`--delta`](delta.md), findings that are `resolved` appear when the query asks for them
with `delta:resolved`. The report does not contain `unverified` ones; SnaffleMap warns when
there are any, and CSV and JSONL list them.

### Detail pane

Open a finding to see its credentials, the match in context, why it matters with a command to
run, commands to fetch the file, your notes, the facts from the log and the parts of the
score. **As logged** shows the context as Snaffler wrote it.

Secrets are shown in clear text. For a copy to hand over, build the report with
[`--redact`](outputs.md#redaction).

### Printing

**Report** lists the current query or all findings, with context, reasons, remediation and
notes. It leaves out suppressed findings and, unless you tick **Include false positives**,
those too. Printing from any view prints this one.

If a Snaffler run was aborted or did not finish, a notice says so when the report opens, and
the printed header names the run.

## Triage

Each finding has a status, a star and notes. Statuses are New, Triaged, Loot, False positive
and Reported; [Triage](triage.md#triage-files) lists the values that queries and files use.

After a status key, the next row is selected. **Status keys move on** in the filters turns
that off. To change several rows, tick them (Shift-click for a range) and use the bar that
appears.

`u` takes back the last status or star change, bulk changes included. The undo history ends
when the page is closed.

**Suppress** in the detail pane hides a finding, or everything with the same rule, path,
share, host or detector. For a file with several rule hits, turn off **One row per file** to
suppress a single hit.

### Keyboard

| Key | Action |
| --- | --- |
| `j` `↓` / `k` `↑` | Next / previous finding |
| `Enter` | Open the finding |
| `1` to `5` | Status: New, Triaged, Loot, False positive, Reported |
| `s` | Star or unstar |
| `x` | Tick for a bulk action |
| `u` | Undo |
| `/` | Go to the query bar |
| `f` | Open or close the filters |
| `Esc` | Leave a field, close the pane or the filters |
| `?` | Help, with what Snaffler's levels mean |

## Keeping your work

Triage, suppressions and saved views are stored in the browser (`localStorage`), not in the
file. To keep or share them, use the **File** menu:

| Entry | What it does |
| --- | --- |
| **Save HTML** | Downloads a copy of the report with your triage, suppressions and views in it |
| **Export triage** | Downloads `triage-<report id>.json`, for `--triage` or another browser |
| **Import triage** | Merges such a file into this report |

If the browser gives the page no storage, the report says so. Your work then lasts until the
page is closed.

### Report id

Storage is tied to the report id. By default it is computed from the content of the Snaffler
logs, so building the report again from the same logs, or from JSONL made from them, finds
your triage again. `--report-id ID` sets it yourself.

Browsers may keep storage separately for each file opened from disk. Before you move, rename or
rebuild a report, use **Export triage** or **Save HTML**.

A new scan has new logs and so a new id. If this browser has triage from an earlier report
with the same name (`-n`), the new report offers to carry it over.

| `localStorage` key | Holds |
| --- | --- |
| `snafflemap-triage-<id>` | Status, stars and notes |
| `snafflemap-suppress-<id>` | Suppressions added in the browser |
| `snafflemap-tombstones-<id>` | Suppressions from the file that you removed |
| `snafflemap-views-<id>` | Saved views |
| `snafflemap-prefs-<id>` | Display settings |
| `snafflemap-reports`, `snafflemap-operator`, `snafflemap-theme` | Known reports, your initials for notes, the theme |

## Loot script

**Loot script** downloads a bash script that fetches the ticked files, or every file shown
when none is ticked. Suppressed findings are left out. The detail pane has the same commands
for a single file.

```text
SMB_USER=alice SMB_DOMAIN=CORP bash loot-<report id>.sh
TOOL=impacket KERBEROS=1 bash loot-<report id>.sh
```

| Variable | Meaning |
| --- | --- |
| `TOOL` | `smbclient` (default) or `impacket` |
| `SMB_USER`, `SMB_DOMAIN` | Account |
| `SMB_AUTHFILE` | smbclient credentials file (`-A`) |
| `SMB_HASHES` | `LMHASH:NTHASH` for impacket |
| `KERBEROS=1` | Use a Kerberos ticket |

Passwords never go on the command line. Both clients prompt when they need one, once per
share; `SMB_AUTHFILE` (smbclient) or `KERBEROS=1` avoids that. `SMB_HASHES` does go on
impacket's command line, where `ps` shows it, so prefer Kerberos. Without `SMB_USER`, impacket
tries an anonymous session and smbclient uses its own default user.

`KERBEROS=1` runs smbclient with `--use-kerberos=required`. Samba before 4.15 wants `-k`
instead; change it in the script.

- Files are saved to `loot/<host>/<share>/<path>` in the current directory.
- Each share is one client session, and each file is fetched once however many rules hit it.
- SCCM files are fetched from their blob and saved under their original name. DFS files are
  fetched from the file server if the log shows it.
- Files that `--mirror-dir` found are not fetched again.
- Only UNC paths can be fetched. Findings from a local scan (`-i C:\...`) are listed as
  `# SKIPPED`.
- File names are quoted. Names that cannot be passed safely to both clients are listed in the
  script as `# SKIPPED` with the reason: control or bidirectional characters, `"`, a leading
  `!`, a space at either end, a slash inside a name, or only dots and spaces.
- Running the script again fetches everything again. If a file then fails, the earlier copy
  is kept.

The script ends with a count of downloaded, failed, skipped and already mirrored files, and
exits 1 if any failed. A file that arrives empty counts as failed if Snaffler logged it as
non-empty.

The tests run the script with stand-in clients and hostile file names. It has not been tested
against a real SMB server.
