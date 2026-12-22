# Contributing

You need [uv](https://docs.astral.sh/uv/) and, for the report's JavaScript,
[Node.js](https://nodejs.org) 22 or later.

```bash
uv sync                      # installs pytest, ruff and pyright too
scripts/check.sh             # all checks
scripts/check.sh lint js     # some of them: lint, js, test
uv run pytest -k redact      # some tests
```

`lint` is ruff and pyright, `js` is the report's JavaScript, and `test` is pytest. Pytest also
opens rendered reports with Node.js; without it, those tests are skipped. CI runs the same
script, builds the package and also tests with the oldest supported dependencies.

## Test data

| Path | What it is |
| --- | --- |
| `tests/fixtures/snaffler/` | Sample logs in every format Snaffler writes, with the expected findings in `expected.json`. Do not edit or reformat them: their exact bytes matter. |
| `tests/conformance/` | Cases that the Python code and the report's JavaScript must both pass: queries, sorting, suppressions, triage files. A change to either side starts here. |

Never commit real scan output or the names from an obfuscated Snaffler build.

## Snaffler's rules

`snafflemap/data/snaffler_rules.json` is generated from Snaffler's default rules:

```bash
uv run python scripts/gen_snaffler_rules.py --snaffler-src ~/Tools/Snaffler
uv run python scripts/gen_snaffler_rules.py --snaffler-src ~/Tools/Snaffler --check   # verify only
```

## Documentation

`README.md` covers getting started; everything else is in `docs/`, one file per topic. A test
loads the example catalog in `docs/catalog.md`.

## Licence

SnaffleMap is MIT, except for files that contain or port Snaffler material, which are
GPL-3.0-only. That includes everything under `tests/`. [NOTICE](NOTICE) has the list.
