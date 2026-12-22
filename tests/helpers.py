from __future__ import annotations

import inspect
import json
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from click.testing import CliRunner, Result

from snafflemap.cli import main
from snafflemap.dotnet_regex import compile_rule_pattern, regex_escape
from snafflemap.models import DirResult, FileResult, ResultSet, Severity, ShareResult
from snafflemap.snaffler_rules import rule_info

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
#: Logs as Snaffler and NLog write them; expected.json says what they hold.
CORPUS = FIXTURES / "snaffler"
TSV = CORPUS / "tsv_current_upstream.tsv"
CONFORMANCE = ROOT / "tests" / "conformance"

WHEN = datetime(2026, 3, 24, 12, 0, tzinfo=UTC)


def vectors(name: str) -> dict[str, Any]:
    """A table of cases the Python and the JavaScript code must both pass."""
    return json.loads((CONFORMANCE / f"{name}_vectors.json").read_text("utf-8"))


def failures(cases: Iterable[tuple], check: Callable[..., object]) -> list[tuple]:
    """``(inputs, got, wanted)`` of every case ``(*inputs, wanted)`` that
    *check* answers differently, so one test reports a whole table."""
    out = []
    for *inputs, wanted in cases:
        got = check(*inputs)
        if got != wanted:
            out.append((inputs, got, wanted))
    return out


def file(path: str = r"\\FS01\IT\deploy.ps1", **fields: Any) -> FileResult:
    """A content hit; ``context`` defaults to the ``match_context`` given."""
    values: dict[str, Any] = {
        "severity": Severity.RED,
        "rule_name": "KeepPassOrKeyInCode",
        "rule_pattern": "passw?o?r?d",
        "file_path": path,
        "file_size": 416,
        "modified_date": datetime(2026, 3, 1, tzinfo=UTC),
        "can_read": True,
        "found_at": WHEN,
    } | fields
    if "match_context" in values:
        values.setdefault("context", values["match_context"])
    return FileResult(**values)


def share(path: str = r"\\FS01\IT", **fields: Any) -> ShareResult:
    values = {"severity": Severity.GREEN, "can_read": True, "found_at": WHEN} | fields
    return ShareResult(share_path=path, **values)


def folder(path: str = r"\\FS01\IT\Keys", **fields: Any) -> DirResult:
    return DirResult(dir_path=path, **({"severity": Severity.YELLOW} | fields))


def results(*findings: Any, **fields: Any) -> ResultSet:
    kinds = {
        kind: [f for f in findings if f.kind == kind]
        for kind in ("file", "share", "dir")
    }
    return ResultSet(
        files=kinds["file"], shares=kinds["share"], dirs=kinds["dir"], **fields
    )


WHO = r"[CORP\jdoe@WKS01]"
MODIFIED = "2024-01-15 08:30:12Z"
START = "Parsing args..."


def rec(tag: str, body: str = "", sep: str = "\t", second: int = 0) -> str:
    return f"{WHO}{sep}2024-05-01 10:00:{second:02d}Z{sep}[{tag}]{sep}{body}"


def tsv_file(
    path: str,
    context: str = "",
    *,
    alt: str | None = None,
    rule: str = "KeepPassOrKeyInCode",
    pattern: str = "passw",
    size: int = 10,
    legacy: bool = False,
    sep: str = "\t",
) -> str:
    """*legacy* has no altname column."""
    cols = ["Red", rule, "R", "", "", pattern, str(size), MODIFIED, path]
    if not legacy:
        cols.append("" if alt is None else "#_as_#" + alt)
    return sep.join([*cols, context])


def plain_file(
    path: str,
    context: str = "",
    *,
    rule: str = "KeepPassOrKeyInCode",
    pattern: str = "passw",
    size: str = "10B",
) -> str:
    return f"{{Red}}<{rule}|R|{pattern}|{size}|{MODIFIED}>({path}) {context}"


def log(*lines: str) -> bytes:
    return ("\r\n".join(lines) + "\r\n").encode()


# A share reached through a DFS namespace, and the server Snaffler's debug
# lines map it to.
NAMESPACE = r"\\corp.local\ns\data"
SERVER = r"\\FS01.corp.local\data$"


def matched(
    server: str = SERVER, namespace: str = NAMESPACE, tag: str = "Degub"
) -> str:
    return rec(tag, f"Matched host path {server} to DFS {namespace}")


def will_scan(namespace: str = NAMESPACE, tag: str = "Degub") -> str:
    text = f"Will scan {namespace} using DFS referral instead of explicit host"
    return rec(tag, text)


def cli(*args: object, code: int = 0, stdin: bytes | None = None) -> Result:
    """Run ``snafflemap *args``; it must exit with *code* and never crash."""
    # click before 8.2 mixes stderr into stdout unless told otherwise.
    old = "mix_stderr" in inspect.signature(CliRunner).parameters
    runner = CliRunner(**({"mix_stderr": False} if old else {}))  # type: ignore[arg-type]
    result = runner.invoke(main, [str(a) for a in args], input=stdin)
    shown = result.stdout + result.stderr
    assert result.exception is None or isinstance(result.exception, SystemExit), shown
    assert result.exit_code == code, shown
    return result


#: Ordinary lines around a hit, as the context window of a long file has.
PADDING = "# filler line of an ordinary file\n" * 8


def content_hit(
    content: str,
    rule: str = "KeepPassOrKeyInCode",
    name: str = "app.config",
    *,
    shape: str = "tsv",
    pattern: str | None = None,
    **fields: Any,
) -> FileResult:
    """What *rule* reports for a file holding *content*, in each *shape* the
    readers produce: ``escaped`` (a long file's Regex.Escaped window, decoded),
    ``tsv`` (a short file, line breaks written as ``\\n``) or ``json`` (raw).

    Without a *pattern*, the rule's first one that matches is used, else its
    first (some samples test text beside a match)."""
    info = rule_info(rule)
    if pattern is None:
        assert info is not None, f"{rule} is not a default rule: give a pattern"
        words = [(w, compile_rule_pattern(w)) for w in info.word_list]
        pattern = next(
            (w for w, rx in words if rx and rx.search(content)), info.word_list[0]
        )
    raw = context = content
    if shape == "escaped":
        context = PADDING + content + "\n" + PADDING
        raw = regex_escape(context)
    elif shape == "tsv":
        raw = context = content.replace("\n", "\\n")
    regex = compile_rule_pattern(pattern)
    match = regex.search(context) if regex else None
    values = {
        "severity": Severity.from_string(info.triage) if info else Severity.RED,
        "file_size": len(context),
        "match_context": raw,
        "context": context,
        "context_escaped": shape == "escaped",
        "match_text": match and match[0],
    }
    path = rf"\\fs01.corp.local\Data\IT\{name}"
    return file(path, rule_name=rule, rule_pattern=pattern, **(values | fields))


def name_hit(rule: str, path: str, **fields: Any) -> FileResult:
    """A hit of a rule on the file's name, extension or path: the context is
    the text it matched, not file content."""
    info = rule_info(rule)
    f = file(path)
    location = info.match_location if info else "FileName"
    matched = {"FileExtension": f.extension, "FilePath": path}.get(location, f.name)
    values = {
        "severity": Severity.from_string(info.triage) if info else Severity.RED,
        "match_context": matched,
        "context_escaped": False,
    }
    return file(path, rule_name=rule, rule_pattern="", **(values | fields))


def cert_hit(reasons: str, name: str = "user.pfx", **fields: Any) -> FileResult:
    """A certificate Snaffler opened, or tried to: what it found out is the
    context, a comma-separated list of reasons."""
    path = rf"\\fs01.corp.local\Data\certs\{name}"
    values = {
        "rule_name": "RelayCertByExtension",
        "rule_pattern": "",
        "match_context": reasons,
        "context_escaped": False,
    }
    return file(path, **(values | fields))


def key_reasons(*extensions: str, opened: str = "NoPasswordRequired") -> str:
    first = ["HasPrivateKey", opened] if opened == "NoPasswordRequired" else []
    if not first:
        first = [opened, "HasPrivateKey"]
    subject = "Subject:CN=Bob Smith, OU=Users, DC=corp, DC=local"
    dates = ["Expiry:3/24/2027 10:15:00 AM", "Issuer:CN=corp-CA, DC=corp, DC=local"]
    return ",".join([*first, subject, *extensions, *dates])
