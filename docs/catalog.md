# Detection catalog

The catalog has two kinds of entry:

- A **detector** recognises a kind of file or share. It supplies a label, why it matters, a
  command to run, a remediation and a weight for the [score](triage.md#score-and-tier).
- An **extractor** is a regex that pulls a credential out of the match context.

There are 62 detectors and 36 extractors built in.

## How it works

A detector fires on Snaffler's rule name first. File name, extension and path patterns also
count, so that a specific detector can replace a general one. Every default Snaffler rule
that reports a file or share has a detector, apart from these four, which do not point to a
credential: `KeepNameContainsGreen`, `KeepCSharpDbConnStringsYellow`,
`KeepS3UriPrefixInCode` and `KeepDefenderConfigByName`.

Commands are filled in with the finding's path, host, user and secret, each quoted for
the shell. Values SnaffleMap does not know appear as `"${NAME:?}"` or `'<name>'`, so a pasted
command fails instead of running against the wrong host.

Extractors read the decoded context. They skip placeholders, masks such as `****`,
documentation examples and code expressions.

For certificates and keys, SnaffleMap reads the reasons Snaffler logs (`HasPrivateKey`,
`PasswordCracked: ...`, `IsCACert`, key usages) and PEM and PuTTY headers. They decide
whether a key is usable as it is or needs cracking.

## Your own catalog

```bash
snafflemap snaffler.tsv --catalog custom.toml -f report -o out
```

The file is merged with the built-in catalog by id:

- A new id adds an entry.
- A built-in id replaces that entry completely; fields are not merged.
- `enabled = false`, with only the id, removes a built-in entry.

```toml
[[detector]]
id = "corp-vault"                     # lower-case letters, digits, '-'
label = "Corp vault export"
category = "credentials"              # free text, shown and used in evidence
why = "Nightly export of the team vault."
action = "vault-decrypt {file}"       # {path} {file} {host} {share} {secret} {user}, shell-quoted
remediation = "Stop exporting the vault to shares."   # optional
weight = 25                           # 0-100, default 10
crackable = true                      # needs offline cracking; or usable = true (not both)
rule_names = ["KeepCorpVault"]        # Snaffler rule names, custom rules included
filename_patterns = ['^vault-.*\.json$']   # searched in the logical file name
ext = [".cvault"]                     # effective extension
path_patterns = ['\\Exports\\']       # searched in the logical path
context_patterns = ['"vault_version"']  # a match marks the hit confirmed
require_context = false               # true: known content must match one
supersedes = ["password-vault"]       # detectors this one replaces when it fires
secret_types = ["corp-token"]         # credential types that fill {secret}/{user}
# analyzer = "x509" | "private-key"   # optional built-in refinement

[[extractor]]
id = "corp-token"
type = "corp-token"
regex = 'CORP-(?P<secret>[A-F0-9]{32})'  # (?P<secret>) required; (?P<user>), (?P<key>) optional
priority = 80                         # 0-100, default 50; wins overlapping matches
usable = true                         # default true; for hashes: crackable = true, usable = false
note = "corp vault token"             # attached to every credential it finds
# exclude_ext = [".cs"]  post = "base64" | "unattend" | "cisco7" | "private-key"

[[detector]]
id = "pcap"
enabled = false
```

### Rules

- A detector needs at least one of `rule_names`, `filename_patterns`, `ext` and
  `path_patterns`.
- "Logical" name and path mean the SCCM original name if there is one.
- `context_patterns` are tried only when Snaffler matched on file content.
- `require_context = true` drops the detector when the content is known and matches none of
  them. When the content is unknown (`-j 0`, or a rule on the file name), it still fires.
- Regexes use Python's `re` syntax and ignore case, as in Snaffler. Write `(?-i:...)` for a
  part where case matters. A detector pattern that matches the empty string is refused.
- Write a literal brace in `action` as `{{` or `}}`.

A mistake in the file stops the run (exit 1) with a message that names the entry: unknown
keys, wrong types, invalid regexes and ids used twice.

The [provenance](outputs.md#provenance) of an output includes the SHA-256 of the catalog
that made it.
