"""Generate ``snafflemap/data/snaffler_rules.json`` from Snaffler's default rules.

Usage::

    uv run python scripts/gen_snaffler_rules.py --snaffler-src ~/Tools/Snaffler \\
        [--out snafflemap/data/snaffler_rules.json] [--check]

``--check`` writes nothing and exits 1 when the committed file is out of date (2 on any
source error).

How Snaffler loads its default ruleset (paths relative to the Snaffler repo):

* Every ``*.toml`` under ``Snaffler/SnaffRules/DefaultRules`` is embedded in
  ``Snaffler.exe`` (``Snaffler/Snaffler.csproj:88``).
* ``Snaffler/Config.cs:417-432`` concatenates every manifest resource whose name ends in
  ``.toml`` (case-sensitive, ``Config.cs:423``), one ``AppendLine`` per file, and
  ``Config.cs:435-438`` deserialises that single document with Nett into
  ``RuleSet.ClassifierRules`` (``Snaffler/RuleSet.cs:8``). ``-p <dir>`` does the same
  over ``Directory.GetFiles(dir, "*.toml", AllDirectories)`` (``Config.cs:442-454``).
* A key a ``[[ClassifierRules]]`` table omits keeps the C# property initialiser
  (``SnaffCore/Classifiers/ClassifierRule.cs:10-28``); see ``CSHARP_DEFAULTS``.
* Enum-typed keys must spell an enum member exactly (``ClassifierRule.cs:31-78``).
* Relay targets are resolved by ordinal ``RuleName ==`` with ``First()``
  (``SnaffCore/Config/ClassifierOptions.cs:121``,
  ``SnaffCore/Classifiers/FileClassifier.cs:188-191``); an unknown target is a
  "misconfigured rule" (``ClassifierOptions.cs:134``).

Snaffler TOML quirks and how they are handled (Snaffler commit 50ed783):

1. ``tomllib`` accepts every default rule file unmodified. Regex backslashes are TOML
   basic-string escapes (``"\\\\.pem"`` is the regex ``\\.pem``); Nett and ``tomllib``
   both reject invalid escapes such as ``"\\."``, so decoded values agree.
2. Snaffler parses one concatenated document; this script parses each file on its own to
   record ``source``. That is equivalent only when a file holds nothing but
   ``[[ClassifierRules]]`` tables (in Snaffler a stray top-level key would bind to the
   previous file's last rule), so any other top-level key is an error.
3. Most files lack a trailing newline: harmless, since Snaffler joins files with
   ``AppendLine`` (``Config.cs:429``).
4. ``FileRules/Keep/Code/ShellScript/KeepShellScriptCredentials.toml`` is empty. Empty
   files are skipped with a note on stderr.
5. ``DefaultRules/unsorted.txt`` holds rule-shaped TOML (for example
   ``KeepCertRegexRed``) but is neither embedded nor loaded, so it is ignored.
6. A RuleName often differs from its file name: ``KeepSSHFilesByFileName.toml`` defines
   ``KeepSSHKeysByFileName``. ``source`` records the defining file.
7. ``RelayCSharpByExtension`` lists two relay targets twice. RelayTargets are kept
   verbatim, because Snaffler iterates the list as written (``FileClassifier.cs:188``).
8. Nett silently ignores unknown or wrongly cased keys, so a typo quietly falls back to
   the C# default. This script fails instead, so that a typo or a new upstream
   ``ClassifierRule`` property gets reviewed.
9. Nett converts enums by exact, case-sensitive member name and rejects integers, and so
   does this script. Both behaviours were checked against the ``Nett.dll`` in
   ``Snaffler/bin/Release``.
10. An absent ``RelayTargets`` is C# ``null`` (``ClassifierRule.cs:15``) and is emitted
    as ``[]``. ``MatchMD5`` (``ClassifierRule.cs:23``) is validated but not emitted.

Errors (all fatal): duplicate RuleNames, including ones that differ only in case
(SnaffleMap looks rules up case-insensitively), unknown keys, wrong value types, unknown
enum members, unresolved relay targets and other top-level keys.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tomllib
from collections.abc import Sequence
from pathlib import Path
from typing import Any, TypedDict

GENERATOR = "scripts/gen_snaffler_rules.py"
DEFAULT_RULES_SUBDIR = Path("Snaffler", "SnaffRules", "DefaultRules")
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = REPO_ROOT / "snafflemap" / "data" / "snaffler_rules.json"
TOP_LEVEL_KEY = "ClassifierRules"  # Snaffler/RuleSet.cs:8

# Enum members in declaration order.
ENUMERATION_SCOPES: tuple[str, ...] = (  # ClassifierRule.cs:31-38
    "ShareEnumeration",
    "DirectoryEnumeration",
    "FileEnumeration",
    "ContentsEnumeration",
    "PostMatch",
)
MATCH_LOCATIONS: tuple[str, ...] = (  # MatchLoc, ClassifierRule.cs:40-50
    "ShareName",
    "FilePath",
    "FileName",
    "FileExtension",
    "FileContentAsString",
    "FileContentAsBytes",
    "FileLength",
    "FileMD5",
)
MATCH_LIST_TYPES: tuple[str, ...] = (  # MatchListType, ClassifierRule.cs:52-59
    "Exact",
    "Contains",
    "Regex",
    "EndsWith",
    "StartsWith",
)
MATCH_ACTIONS: tuple[str, ...] = (  # ClassifierRule.cs:61-69
    "Discard",
    "SendToNextScope",
    "Snaffle",
    "Relay",
    "CheckForKeys",
    "EnterArchive",
)
TRIAGES: tuple[str, ...] = ("Black", "Green", "Yellow", "Red", "Gray")  # :71-78

# C# property initialisers, applied when a key is absent.
CSHARP_DEFAULTS: dict[str, Any] = {
    "EnumerationScope": "FileEnumeration",  # ClassifierRule.cs:10
    "RuleName": "Default",  # ClassifierRule.cs:13
    "MatchAction": "Snaffle",  # ClassifierRule.cs:14
    "RelayTargets": None,  # ClassifierRule.cs:15
    "Description": "A description of what a rule does.",  # ClassifierRule.cs:17
    "MatchLocation": "FileName",  # ClassifierRule.cs:20
    "WordListType": "Contains",  # ClassifierRule.cs:21
    "MatchLength": 0,  # ClassifierRule.cs:22
    "MatchMD5": None,  # ClassifierRule.cs:23
    "WordList": [],  # ClassifierRule.cs:24
    "Triage": "Green",  # ClassifierRule.cs:28
}

_ENUM_KEYS: dict[str, tuple[str, ...]] = {
    "EnumerationScope": ENUMERATION_SCOPES,
    "MatchAction": MATCH_ACTIONS,
    "MatchLocation": MATCH_LOCATIONS,
    "WordListType": MATCH_LIST_TYPES,
    "Triage": TRIAGES,
}
_STRING_KEYS = ("RuleName", "Description", "MatchMD5")
_STRING_LIST_KEYS = ("RelayTargets", "WordList")
_INT32_KEYS = ("MatchLength",)  # C# int, ClassifierRule.cs:22
_INT32_MIN, _INT32_MAX = -(2**31), 2**31 - 1


class RuleSourceError(Exception):
    """The Snaffler rule source is unusable or would change the rule semantics."""


class RuleRecord(TypedDict):
    scope: str
    match_location: str
    wordlist_type: str
    match_action: str
    relay_targets: list[str]
    triage: str
    description: str
    match_length: int
    word_list: list[str]
    source: str


def _validate_value(key: str, value: Any, where: str) -> None:
    """Type-check one ClassifierRule key the way Nett's conversion would."""
    if key in _ENUM_KEYS:
        if not isinstance(value, str) or value not in _ENUM_KEYS[key]:
            raise RuleSourceError(
                f"{where}: {key} = {value!r} is not one of {list(_ENUM_KEYS[key])}"
            )
    elif key in _STRING_KEYS:
        if not isinstance(value, str):
            raise RuleSourceError(f"{where}: {key} must be a string, got {value!r}")
    elif key in _STRING_LIST_KEYS:
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise RuleSourceError(
                f"{where}: {key} must be an array of strings, got {value!r}"
            )
    elif key in _INT32_KEYS:
        if type(value) is not int or not _INT32_MIN <= value <= _INT32_MAX:
            raise RuleSourceError(
                f"{where}: {key} must be a 32-bit integer, got {value!r}"
            )
    else:  # pragma: no cover - guarded by the unknown-key check
        raise AssertionError(key)


def _read_toml_text(path: Path) -> str:
    """Decode a rule file the way ``StreamReader``/``File.ReadAllText`` would: UTF-8,
    dropping a BOM (``Config.cs:53``, ``:446``).
    """
    try:
        return path.read_bytes().decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise RuleSourceError(f"{path}: not valid UTF-8 ({exc})") from exc


def parse_rule_file(path: Path, source: str) -> list[dict[str, Any]]:
    """Return the ClassifierRules of one TOML file, C# defaults applied.

    ``source`` is only used in error messages.
    """
    try:
        document = tomllib.loads(_read_toml_text(path))
    except tomllib.TOMLDecodeError as exc:
        raise RuleSourceError(f"{source}: invalid TOML ({exc})") from exc

    stray = sorted(k for k in document if k != TOP_LEVEL_KEY)
    if stray:
        raise RuleSourceError(
            f"{source}: top-level keys {stray} would attach to another file's rule "
            "when Snaffler concatenates the rule files (Config.cs:420-435)"
        )
    tables = document.get(TOP_LEVEL_KEY, [])
    if not isinstance(tables, list) or not all(isinstance(t, dict) for t in tables):
        raise RuleSourceError(f"{source}: {TOP_LEVEL_KEY} must be [[array of tables]]")

    rules: list[dict[str, Any]] = []
    for index, table in enumerate(tables):
        where = f"{source}: [[{TOP_LEVEL_KEY}]] #{index + 1}"
        unknown = sorted(k for k in table if k not in CSHARP_DEFAULTS)
        if unknown:
            raise RuleSourceError(
                f"{where}: unknown keys {unknown}; Nett would ignore them silently "
                f"and keep the C# defaults (known: {sorted(CSHARP_DEFAULTS)})"
            )
        for key, value in table.items():
            _validate_value(key, value, where)
        rule = {
            key: table.get(key, default) for key, default in CSHARP_DEFAULTS.items()
        }
        rules.append(rule)
    return rules


def _iter_rule_files(rules_dir: Path) -> list[Path]:
    """Return the ``*.toml`` files Snaffler embeds, sorted by relative POSIX path.

    The suffix test is case-sensitive, like Snaffler's (``Config.cs:423``).
    """
    files = [
        p for p in rules_dir.rglob("*") if p.is_file() and p.name.endswith(".toml")
    ]
    return sorted(files, key=lambda p: p.relative_to(rules_dir).as_posix())


def collect_rules(rules_dir: Path) -> dict[str, RuleRecord]:
    if not rules_dir.is_dir():
        raise RuleSourceError(f"{rules_dir}: rule directory not found")

    records: dict[str, RuleRecord] = {}
    folded: dict[str, str] = {}
    for path in _iter_rule_files(rules_dir):
        source = path.relative_to(rules_dir).as_posix()
        rules = parse_rule_file(path, source)
        if not rules:
            print(f"note: {source} defines no rules; skipped", file=sys.stderr)
        for rule in rules:
            name: str = rule["RuleName"]
            if name in records:
                raise RuleSourceError(
                    f"duplicate RuleName {name!r} in {source} "
                    f"(first defined in {records[name]['source']})"
                )
            other = folded.get(name.casefold())
            if other is not None:
                raise RuleSourceError(
                    f"RuleName {name!r} in {source} differs only in case from "
                    f"{other!r} ({records[other]['source']})"
                )
            folded[name.casefold()] = name
            records[name] = RuleRecord(
                scope=rule["EnumerationScope"],
                match_location=rule["MatchLocation"],
                wordlist_type=rule["WordListType"],
                match_action=rule["MatchAction"],
                relay_targets=list(rule["RelayTargets"] or []),
                triage=rule["Triage"],
                description=rule["Description"],
                match_length=rule["MatchLength"],
                word_list=list(rule["WordList"]),
                source=source,
            )

    if not records:
        raise RuleSourceError(f"{rules_dir}: no rules found")
    for name, record in records.items():
        for target in record["relay_targets"]:
            # Ordinal lookup, ClassifierOptions.cs:121 / FileClassifier.cs:190-191.
            if target not in records:
                raise RuleSourceError(
                    f"rule {name!r} ({record['source']}) relays to unknown rule "
                    f"{target!r} (ClassifierOptions.cs:134)"
                )
    return records


def _git(snaffler_src: Path, *args: str) -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(snaffler_src), *args],
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        detail = getattr(exc, "stderr", "") or str(exc)
        raise RuleSourceError(
            f"git {' '.join(args)} failed in {snaffler_src}: {detail.strip()}"
        ) from exc
    return proc.stdout.strip()


def snaffler_commit(snaffler_src: Path) -> str:
    """Return the Snaffler HEAD commit, with ``-dirty`` if DefaultRules changed."""
    commit = _git(snaffler_src, "rev-parse", "HEAD")
    status = _git(
        snaffler_src, "status", "--porcelain", "--", DEFAULT_RULES_SUBDIR.as_posix()
    )
    return f"{commit}-dirty" if status else commit


def build_document(snaffler_src: Path) -> dict[str, Any]:
    rules = collect_rules(snaffler_src / DEFAULT_RULES_SUBDIR)
    return {
        "_meta": {
            "snaffler_commit": snaffler_commit(snaffler_src),
            "generator": GENERATOR,
            # Snaffler's rule text, verbatim: its licence, not SnaffleMap's.
            "license": "GPL-3.0-only",
            "source": "https://github.com/SnaffCon/Snaffler",
            "notice": "Rule names, word lists and descriptions from Snaffler "
            "(by l0ss, Sh3r4 and contributors), GPL-3.0-only; see NOTICE.",
        },
        "rules": rules,
    }


def render(document: dict[str, Any]) -> str:
    """Serialise deterministically: sorted keys, indent 1, trailing newline."""
    return json.dumps(document, sort_keys=True, indent=1, ensure_ascii=False) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate SnaffleMap's Snaffler default-rule metadata table."
    )
    parser.add_argument(
        "--snaffler-src",
        type=Path,
        required=True,
        help="Snaffler source checkout (git repo containing Snaffler/SnaffRules)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=DEFAULT_OUT,
        help=f"output JSON path (default: {DEFAULT_OUT.relative_to(REPO_ROOT)})",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="write nothing; exit 1 if --out differs from the generated output",
    )
    args = parser.parse_args(argv)

    try:
        text = render(build_document(args.snaffler_src.expanduser()))
    except RuleSourceError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    out: Path = args.out
    payload = text.encode("utf-8")
    if args.check:
        current = out.read_bytes() if out.is_file() else None
        if current != payload:
            state = "missing" if current is None else "out of date"
            print(
                f"{out} is {state}; regenerate with: uv run python {GENERATOR} "
                f"--snaffler-src {args.snaffler_src}",
                file=sys.stderr,
            )
            return 1
        print(f"{out} is up to date")
        return 0

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(payload)
    count = len(json.loads(text)["rules"])
    print(f"wrote {count} rules to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
