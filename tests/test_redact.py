"""``--redact``: no secret reaches a file meant for people."""

from __future__ import annotations

import dataclasses
import json
import shlex

import pytest
from helpers import (
    FIXTURES,
    TSV,
    cert_hit,
    cli,
    content_hit,
    failures,
    file,
    name_hit,
    results,
    share,
)

from snafflemap.analysis.catalog import builtin_catalog
from snafflemap.analysis.enrich import enrich
from snafflemap.delta import DeltaStatus, GoneFinding
from snafflemap.dotnet_regex import regex_escape, regex_unescape
from snafflemap.exporters import ExportJob, write
from snafflemap.exporters.plan import plan_outputs
from snafflemap.models import FileResult
from snafflemap.query import parse as parse_query
from snafflemap.redact import MASK, Redactor

SAMPLES = json.loads((FIXTURES / "redaction.json").read_text("utf-8"))
CATALOG = builtin_catalog()
MODES = ("partial", "full")
HUMAN = ("txt", "csv", "html", "report", "evidence")


def _hits() -> list[tuple[FileResult, list[str], str]]:
    """(finding, its secrets, text that is not secret) of every sample. The
    leak samples hold secrets no extractor finds: only the masker stands
    between them and the file."""
    out = []
    for n, s in enumerate(SAMPLES["corpus"]):
        args = {"shape": s["shape"], "pattern": s["pattern"]}
        f = content_hit(s["content"], s["rule"], f"{n}-{s['name']}", **args)
        out.append((f, s["secrets"], s["kept"]))
    for n, s in enumerate(SAMPLES["leaks"]):
        for shape in ("escaped", "tsv"):
            f = content_hit(
                s["content"], s["rule"], f"{n}{shape}-{s['name']}", shape=shape
            )
            out.append((f, [s["secret"]], ""))
    cert = cert_hit("PasswordCracked: Sup3rCertPw,HasPrivateKey,Subject:CN=web")
    out.append((cert, ["Sup3rCertPw"], "CN=web"))
    return out


HITS = _hits()


def _shows(text: str, secret: str) -> bool:
    return secret in text or regex_escape(secret) in text


def _context(f: FileResult) -> str:
    return "\n".join([f.match_context, f.context or "", f.match_text or ""])


@pytest.mark.parametrize("mode", MODES)
def test_no_secret_reaches_a_human_format(tmp_path, mode: str) -> None:
    """Every sample through every exporter, one of them as a gone finding.
    JSONL is the raw baseline and keeps them."""
    findings = [f for f, _, _ in HITS]
    rs = results(*findings[1:])
    gone = [GoneFinding(finding=findings[0], status=DeltaStatus.RESOLVED)]
    enrichment = enrich(results(*findings), CATALOG)
    job = ExportJob(findings=rs, enrichment=enrichment, gone=gone, redact=mode)
    written = {
        path: planned.spec.name
        for planned in plan_outputs([*HUMAN, "jsonl"], tmp_path, "x").formats
        for path in write(planned, job)
    }
    assert set(written.values()) == {*HUMAN, "jsonl"}
    secrets = {s for _, found, _ in HITS for s in found}
    for path, fmt in written.items():
        text = path.read_text("utf-8-sig")
        shown = {s for s in secrets if _shows(text, s)}
        assert shown == (secrets if fmt == "jsonl" else set()), path.name


def test_masking_does_not_depend_on_extraction() -> None:
    """Without the extracted credentials the generic masker still catches
    every sample, in the context, the raw context and the matched text."""
    out = []
    for f, secrets, kept in HITS:
        enrichment = enrich(results(f), CATALOG)[f.finding_id]
        for known in (None, enrichment):
            partial = Redactor("partial").finding(f, known)
            assert partial.finding_id == f.finding_id
            text = _context(partial)
            if any(_shows(text, s) for s in secrets) or MASK not in text:
                out.append((f.name, known is None, text))
            if known and kept not in partial.display_context:
                out.append((f.name, "lost", kept))
            full = _context(Redactor("full").finding(f, known))
            # Not even a fragment of six characters.
            pieces = {s[i : i + 6] for s in secrets for i in range(len(s) - 5)}
            if any(p in full for p in pieces):
                out.append((f.name, "full", full))
    assert out == []


def test_known_secret_shapes_in_any_text() -> None:
    out = []
    for s in SAMPLES["text"]:
        for text, escaped in ((s["text"], False), (regex_escape(s["text"]), True)):
            masked = Redactor("partial").mask_text(text, escaped=escaped)
            plain = regex_unescape(masked) if escaped else masked
            if s["secret"] in plain:
                out.append((text, masked))
    assert out == []
    cases = [
        ("password = 1", f"password = {MASK}"),
        ("PasswordComplexity = 1234", f"PasswordComplexity = {MASK}"),
        ("pwd=Gr33n!Field\\nnext line", f"pwd={MASK}\\nnext line"),
        # Cut off by the end of the context window.
        ("mysql_connect($h, 'r', 'Gr33n", f"mysql_connect($h, '{MASK}', '{MASK}"),
        ('psycopg2.connect("dbname=app")', 'psycopg2.connect("dbname=app")'),
    ]
    assert failures(cases, Redactor("partial").mask_text) == []
    # A rule's match can end inside the secret, too short to be recognised.
    f = content_hit(
        'net user bob "Blue bird 77" /add',
        "KeepCmdCredentials",
        pattern='bob "Blue',
    )
    known = enrich(results(f), CATALOG)[f.finding_id]
    matched = Redactor("partial").finding(f, known).match_text
    assert matched and matched.startswith("bob") and "Blue" not in matched


def test_partial_keeps_what_is_not_secret() -> None:
    untouched = [(text, text) for text in SAMPLES["untouched"]]
    assert failures(untouched, Redactor("partial").mask_text) == []
    for s in SAMPLES["kept_code"]:
        for shape in ("escaped", "tsv"):
            content = s["content"] + "\n$x = $c | ConvertTo-SecureString"
            f = content_hit(
                content, "KeepPsCredentials", shape=shape, pattern="-SecureString"
            )
            out = Redactor("partial").finding(f)
            assert s["kept"] in out.display_context
            assert out.match_text == "-SecureString"
    path = name_hit("KeepCloudApiKeysByPath", r"\\fs01\home\bob\.aws\credentials")
    for mode in MODES:
        assert Redactor(mode).finding(path) is path


def test_how_much_partial_reveals() -> None:
    """At most a sixth of a secret, and nothing of a short one."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ" * 5
    redactor = Redactor("partial")
    for length in range(1, 120):
        masked = redactor.mask_secret(alphabet[:length])
        assert MASK in masked and (len(masked) - len(MASK)) <= length / 6
        assert length >= 12 or masked == MASK
    # An escaped value is longer, but no less secret.
    secret = "$a.b+c(d)e"
    text = "x\\ " + regex_escape(secret) + "\\ y"
    assert redactor.mask_text(text, [secret], escaped=True) == "x\\ " + MASK + "\\ y"
    # One secret inside another: neither leaves a fragment.
    nested = redactor.mask_text("b=xxabc12345yy", ["abc12345", "xxabc12345yy"])
    assert not any(piece in nested for piece in ("xx", "yy", "abc"))
    assert Redactor("full").mask_secret(alphabet) == MASK


def test_modes() -> None:
    f = HITS[0][0]
    assert Redactor("none").finding(f) is f
    with pytest.raises(ValueError, match="unknown redaction mode"):
        Redactor("partail")


def test_suggested_commands_and_comments_are_masked() -> None:
    """A command holds the secret shell-quoted, where a search misses it."""
    secret = "Sum'mer $x 2024"
    f = content_hit(f'net user admin "{secret}" /add', "KeepCmdCredentials", "a.bat")
    original = enrich(results(f), CATALOG)[f.finding_id]
    assert f"-p={secret}" in shlex.split(original.detectors[0].action, comments=True)
    comment = "temp share, password is Bluebird77Sky"
    for mode in MODES:
        redacted = Redactor(mode).enrichment(original)
        masked = Redactor(mode).mask_secret(secret)
        action = redacted.detectors[0].action
        assert f"-p={masked}" in shlex.split(action, comments=True)
        assert not any(piece in action for piece in ("Sum", "mer", "$x"))
        assert redacted.credentials[0].secret == masked
        assert redacted.score == original.score
        shown = Redactor(mode).finding(share(comment=comment)).comment
        assert shown and "Bluebird77Sky" not in shown
    # A certificate's details are repeated in its notes.
    cert = cert_hit("PasswordCracked: Bluebird77,HasPrivateKey,Subject:CN=Bluebird77")
    noted = enrich(results(cert), CATALOG)[cert.finding_id]
    assert "Bluebird77" in str(noted.detectors[0].notes)
    for mode in MODES:
        assert "Bluebird77" not in repr(Redactor(mode).enrichment(noted))
    kept = Redactor("partial").finding(share(comment=comment)).comment
    assert kept and kept.startswith("temp share, password is ")


def test_the_query_text_is_masked() -> None:
    """Every output names the query, and people hunt for known secrets."""
    known, unknown = "W1nter2024!", "Zebra77Unicorn"
    plain = "-delta:new sev:>=red type:file ext:.kdbx size:>1mb status:new star:true"
    cases = [
        ("full", plain, plain),
        ("partial", plain, plain),
        (
            "full",
            f'ctx:"a {unknown}"|x host:=DC01 -note:hi {unknown}',
            f"ctx:{MASK}|{MASK} host:={MASK} -note:{MASK} {MASK}",
        ),
        ("full", f'ctx:"{unknown}', MASK),  # does not parse
        ("none", f"ctx:*{known}*", f"ctx:*{known}*"),
    ]
    assert failures(cases, lambda mode, q: Redactor(mode).query(q, [known])) == []
    for query in (f"ctx:*{known}* host:=DC01", f"-ext:*{known}*|.kdbx"):
        shown = Redactor("partial").query(query, [known])
        assert known not in shown
        assert parse_query(shown).to_string() == shown


@pytest.mark.parametrize("mode", MODES)
def test_redaction_through_the_command_line(tmp_path, mode: str) -> None:
    """A secret in the log and in the query, in every file of one run."""
    secret = "W1nter2024!"
    query = f"-ext:*{secret}*"
    formats = ("-f", "all", "-f", "evidence", "--redact", mode)
    cli(TSV, *formats, "--query", query, "-o", tmp_path, "-n", "x")
    shown = {p.name for p in tmp_path.iterdir() if secret in p.read_text("utf-8-sig")}
    assert shown == {"x.jsonl"} and len(list(tmp_path.iterdir())) >= 7


def test_every_text_field_of_a_file_is_accounted_for() -> None:
    """A text field added to FileResult must be masked or listed here."""
    masked = {"match_context", "context", "match_text"}
    names = {f.name for f in dataclasses.fields(file())}
    assert names - masked == {
        "severity", "scanner", "found_at", "sources", "dfs_namespace", "dfs_target",
        "rule_name", "rule_pattern", "file_path", "alt_path", "file_size",
        "modified_date", "can_read", "can_write", "can_modify", "size_exact",
        "path_uncertain", "context_escaped",
    }  # fmt: skip
