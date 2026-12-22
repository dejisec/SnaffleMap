"""What SnaffleMap concludes from a finding: detectors, credentials, score."""

from __future__ import annotations

import base64
import dataclasses
import json
import shlex
import time
from datetime import timedelta
from functools import partial

import pytest
from helpers import (
    FIXTURES,
    ROOT,
    WHEN,
    cert_hit,
    content_hit,
    failures,
    file,
    folder,
    key_reasons,
    log,
    name_hit,
    plain_file,
    rec,
    results,
    share,
)

from snafflemap.analysis.actions import ActionValues, render_action
from snafflemap.analysis.catalog import CatalogError, builtin_catalog, load_catalog
from snafflemap.analysis.credentials import extract_credentials
from snafflemap.analysis.detectors import DETECTORS, UNCOVERED_RULES
from snafflemap.analysis.enrich import analyze, enrich
from snafflemap.analysis.extractors import EXTRACTORS
from snafflemap.analysis.score import tier_for
from snafflemap.input import parse
from snafflemap.models import Severity
from snafflemap.query import parse as parse_query
from snafflemap.redact import Redactor
from snafflemap.snaffler_rules import rule_info, rule_table

CATALOG = builtin_catalog()
SAMPLES = json.loads((FIXTURES / "credentials.json").read_text("utf-8"))
DATA = r"\\fs01.corp.local\Data"
GPP = "I6NcfnUDQ+S3vr8sZolQfnMRCHsL7rV2ztWharC19oI="


def look(finding, catalog=CATALOG):
    return analyze(finding, catalog, anchor=WHEN)


def ids(finding, catalog=CATALOG) -> list[str]:
    return [h.id for h in look(finding, catalog).detectors]


def hit(finding):
    (only,) = look(finding).detectors
    return only


def words(action: str) -> list[str]:
    return shlex.split(action, comments=True)


# ---- Snaffler's rules ----------------------------------------------------


def test_every_rule_snaffler_reports_is_explained() -> None:
    """Each default rule has a detector, or is listed as deliberately left out."""
    table = rule_table()
    reported = {
        n for n, r in table.items() if r.match_action in ("Snaffle", "CheckForKeys")
    }
    named = [r for d in DETECTORS for r in d.rule_names]
    assert len(named) == len(set(named)), "a rule maps to two detectors"
    assert set(named) <= set(table)
    assert set(named) | set(UNCOVERED_RULES) == reported
    assert not set(named) & set(UNCOVERED_RULES)
    severe = {n for n in reported if table[n].triage in ("Black", "Red")}
    assert severe and not severe & set(UNCOVERED_RULES)


def test_the_bundled_rule_table() -> None:
    """Generated from Snaffler's TOML: spot-check values and references."""
    table = rule_table()
    assert all(t in table for r in table.values() for t in r.relay_targets)
    key = rule_info("KEEPSSHKEYSBYFILENAME")
    assert key and (key.triage, key.match_location) == ("Black", "FileName")
    assert key.word_list == ("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519")
    assert rule_info("NoSuchRule") is None
    # A result names the regex Snaffler built from the word and its list type.
    assert "^\\.kdbx$" in table["KeepPassMgrsByExtension"].patterns
    assert "_rsa$" in table["CertContentByEnding"].patterns
    meta = json.loads((ROOT / "snafflemap/data/snaffler_rules.json").read_text("utf-8"))
    assert meta["_meta"]["license"] == "GPL-3.0-only"


# ---- detectors -----------------------------------------------------------


def test_name_rules_find_their_detector() -> None:
    cases = [
        ("KeepSSHKeysByFileExtension", r"keys\deploy.ppk", ["putty-key"]),
        ("KeepSSHKeysByFileName", r"bob\id_rsa", ["private-key"]),
        ("KeepCloudApiKeysByPath", r"bob\.aws\credentials", ["aws-credentials"]),
        ("KeepCloudApiKeysByPath", r"b\doctl\config.yaml", ["digitalocean-token"]),
        ("KeepGitCredsByName", r"bob\.git-credentials", ["git-credentials"]),
        # The specific detector replaces the rule's general one.
        ("KeepWinHashesByName", r"backup\NTDS.DIT", ["ntds-dit"]),
        ("KeepWinHashesByName", r"backup\SAM", ["windows-hives"]),
        ("KeepShellRcFilesByName", r"app\.env", ["shell-rc"]),
        ("KeepSSHFilesByPath", r"bob\.ssh\authorized_keys", ["ssh-directory"]),
        ("KeepMemDumpByName", r"dumps\lsass.dmp", ["memory-dump"]),
        ("KeepPassMgrsByExtension", r"it\Vault.kdbx", ["keepass"]),
        ("KeepPassMgrsByExtension", r"it\Vault.kdbx.bak", ["keepass"]),
        ("KeepPassMgrsByExtension", r"it\safe.psafe3", ["password-safe"]),
        ("KeepRemoteAccessConfByName", r"it\confCons.xml", ["mremoteng"]),
        ("KeepKerberosCredentialsByExtension", r"x\s.keytab", ["kerberos-keytab"]),
        ("KeepNixLocalHashesByName", r"etc\shadow", ["unix-hashes"]),
        ("KeepNixLocalHashesByName", r"etc\passwd", ["unix-accounts"]),
        ("KeepDbMgtConfigByName", r"bob\.pgpass", ["pgpass"]),
        ("keeprdppasswords", r"x.bin", ["rdp-file"]),
        ("MyKeepRdpPasswords2", r"x.bin", []),
    ]
    got = failures(cases, lambda rule, path: ids(name_hit(rule, rf"{DATA}\{path}")))
    assert got == []
    # An SCCM blob is judged by the name of the file it stores.
    blob = file(
        r"\\sccm01\SCCMContentLib$\FileLib\8A3F\8A3F0C",
        alt_path=r"\\sccm01\SCCMContentLib$\DataLib\PKG1\Vault.kdbx",
        rule_name="KeepPassMgrsByExtension",
    )
    assert ids(blob) == ["keepass"]


def test_a_content_condition_applies_to_known_content_only() -> None:
    text = '<User password="Pl4in!pass" />'
    plain = content_hit(text, name="Groups.xml")
    # The rule's own regex is not content either.
    plain = dataclasses.replace(plain, rule_pattern="cpassword=")
    assert "gpp-cpassword" not in ids(plain)
    assert ids(content_hit(f'<User cpassword="{GPP}" />', name="Groups.xml"))[0] == (
        "gpp-cpassword"
    )
    # -j 0 logs no context: unknown is not "no cpassword".
    unknown = dataclasses.replace(plain, match_context="", context="")
    assert "gpp-cpassword" in ids(unknown)
    empty = '<Properties action="U" cpassword="" userName="" />'
    pattern = "(?i)cpassw"
    assert "gpp-cpassword" not in ids(
        content_hit(empty, name="Drives.xml", pattern=pattern)
    )


def test_shares_and_folders() -> None:
    admin = share(r"\\ws01.corp.local\C$", severity=Severity.BLACK, can_read=False)
    assert ids(admin) == ["admin-share"]
    tool, target = words(hit(admin).action)
    assert tool == "secretsdump.py" and target.endswith("@ws01.corp.local")
    assert ids(share(r"\\sccm01\SCCMContentLib$", severity=Severity.YELLOW)) == [
        "sccm-contentlib"
    ]
    # ShareFinder's own Green record of a readable C$, and a denied one.
    assert ids(share(r"\\ws01\C$")) == []
    assert ids(share(r"\\ws01\C$", severity=Severity.GRAY, can_read=False)) == []
    assert ids(folder(rf"{DATA}\IT")) == []


def _pem(label: str, *body: str) -> str:
    return "\n".join(
        [f"-----BEGIN {label}-----", *body, f"-----END {label}-----"],
    )


OPENSSH = _pem(
    "OPENSSH PRIVATE KEY",
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW",
    "QyNTUxOQAAACBzZWNyZXQta2V5LW1hdGVyaWFsLWZvci10ZXN0cy0xMjM0NQAAAJgAAAA",
)


def test_private_keys_get_the_tool_that_opens_them() -> None:
    def legacy(kind: str, cipher: str) -> str:
        return _pem(
            f"{kind} PRIVATE KEY",
            "Proc-Type: 4,ENCRYPTED",
            f"DEK-Info: {cipher},0123456789ABCDEF0123456789ABCDEF",
            "",
            "c2VjcmV0LWVuY3J5cHRlZC1rZXktYm9keS1mb3ItdGVzdHMtb25seS0xMjM0NTY3OA==",
        )

    blob = b"openssh-key-v1\0\0\0\0\naes256-ctr\0\0\0\x06bcrypt"
    bcrypt = _pem("OPENSSH PRIVATE KEY", base64.b64encode(blob).decode())
    pgp = _pem("PGP PRIVATE KEY BLOCK", "", "lQdGBF9xYzEBEAC7example" + "example" * 5)
    usable, crackable = (True, False), (False, True)
    cases = [
        (OPENSSH, "ssh-keygen -y -f key.pem", usable),
        (legacy("RSA", "AES-128-CBC"), "hashcat -m 22931 ", crackable),
        (legacy("RSA", "DES-EDE3-CBC"), "hashcat -m 22911 ", crackable),
        (legacy("DSA", "DES-CBC"), "hashcat -m 22921 ", crackable),
        (legacy("RSA", "AES-256-CBC"), "hashcat -m 22951 ", crackable),
        # ssh2john writes a hash of this one that no hashcat mode reads.
        (legacy("EC", "AES-192-CBC"), "john --wordlist=wordlist.txt", crackable),
        (bcrypt, "hashcat -m 36800 ", crackable),
        (pgp, "gpg2john", (False, False)),
    ]
    out = []
    for key, tool, flags in cases:
        found = hit(content_hit(key, "KeepInlinePrivateKey", "notes.txt"))
        if tool not in found.action or (flags != (found.usable, found.crackable)):
            out.append((key[:60], found.action, found.usable, found.crackable))
    assert out == []
    putty = "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: {}\nComment: x"
    for cipher, tool, flags in (
        ("aes256-cbc", "hashcat -m 37800", crackable),
        ("none", "puttygen", usable),
    ):
        f = content_hit(putty.format(cipher), name="deploy.ppk", pattern="PuTTY")
        found = next(h for h in look(f).detectors if h.id == "putty-key")
        assert tool in found.action, found.action
        assert (found.usable, found.crackable) == flags
    # Only the first line is in the window: whether it opens is not known.
    cut = hit(content_hit("-----BEGIN RSA PRIVATE KEY-----", "KeepInlinePrivateKey"))
    assert "encryption unknown" in cut.notes[0]
    # Cut out of the file it is embedded in first.
    embedded = "deploy:\n  key: |\n    " + OPENSSH.replace("\n", "\n    ")
    action = hit(content_hit(embedded, "KeepInlinePrivateKey", "deploy.yml")).action
    assert words(action)[:2] == ["sed", "-n"] and "deploy.yml" in words(action)


def test_certificates_are_judged_by_what_snaffler_could_open() -> None:
    client = "Client Authentication|Smart Card Logon"
    cracked = "PasswordCracked: Spring,2024"
    cases = [
        # (reasons, file name) -> start of the action, usable, crackable
        ("", "user.pfx", ("openssl storeutl -noout -text user.pfx", False, False)),
        (
            "HasPassword,LookNearbyFor.txtFiles",
            "user.pfx",
            ("pkcs12_to_hashcat.py user.pfx > pfx.hash", False, True),
        ),
        (
            key_reasons(client, opened=cracked),
            "user.pfx",
            ("certipy auth -pfx user.pfx -password=Spring,2024", True, False),
        ),
        # Without an EKU list any purpose is allowed.
        (key_reasons(), "user.pfx", ("certipy auth -pfx user.pfx", True, False)),
        (
            key_reasons("Server Authentication"),
            "user.pfx",
            ("openssl pkcs12 -info", True, False),
        ),
        (
            key_reasons("IsCACert"),
            "ca.pfx",
            ("certipy forge -ca-pfx ca.pfx", True, False),
        ),
        (
            key_reasons("IsCACert"),
            "ca.pem",
            ("openssl pkcs12 -export -in ca.pem", True, False),
        ),
    ]

    def judge(reasons: str, name: str) -> tuple:
        found = hit(cert_hit(reasons, name))
        wanted = next(w for r, n, w in cases if (r, n) == (reasons, name))
        start = found.action[: len(wanted[0])]
        return start, found.usable, found.crackable

    assert failures(cases, judge) == []
    for reasons, secret, usable in (
        (key_reasons(client, opened=cracked), "Spring,2024", True),
        (key_reasons(opened="PasswordBlank"), "", True),
        (key_reasons(), "", True),
        ("PasswordCracked: changeit", "changeit", False),  # no key inside
    ):
        (cred,) = extract_credentials(cert_hit(reasons), EXTRACTORS)
        assert (cred.secret, cred.usable) == (secret, usable), reasons


# ---- suggested commands --------------------------------------------------


def test_file_names_and_secrets_cannot_break_out_of_a_command() -> None:
    """They come from the scanned network and are pasted into a shell."""
    evil = "x'; touch pwned; '"
    hostile = ActionValues(path=evil, file=evil, host=evil, share=evil, secret=evil)
    leaky = [
        d.id for d in DETECTORS if "touch" in words(render_action(d.action, hostile))
    ]
    assert leaky == []
    cases = [
        ("a {file}", {"file": evil}, ["a", evil]),
        ("a -p={secret}", {"secret": "--help me"}, ["a", "-p=--help me"]),
        ("a {file}", {"file": "-rf.kdbx"}, ["a", "./-rf.kdbx"]),
        ("a pass:{secret}", {"secret": ""}, ["a", "pass:"]),
        ("a {host}", {}, ["a", "<host>"]),
        (
            "a {file} # {path}",
            {"file": "a\nrm -rf ~", "path": "p\x1b[2J\n"},
            ["a", "<file: contains control characters>"],
        ),
    ]

    def split(template: str, values: dict) -> list[str]:
        return words(render_action(template, ActionValues(**values)))

    assert failures(cases, split) == []


def test_unfilled_values_stop_a_pasted_command() -> None:
    """``$USER`` or ``$HOST`` would silently run it as the operator's own
    account against their own machine: only ``${NAME:?}`` is used."""
    import re

    for d in DETECTORS:
        assert not re.search(r"\$[A-Z_][A-Z0-9_]*", d.action), d.id
        names = re.findall(r"\$\{([A-Za-z_]\w*)", d.action)
        assert not set(names) & {"USER", "HOST", "HOSTNAME", "LOGNAME", "HOME"}, d.id


def test_the_command_uses_the_right_secret() -> None:
    conn = "Server=db01;User ID=app;Password=DbPw2024!;"
    mixed = '<add key="SmtpPassword" value="MailPw2024" />\n'
    mixed += f'<add name="Db" connectionString="{conn}" />'
    kiosk = "<AutoLogon><Password><Value>Ki0sk!pw</Value><PlainText>true</PlainText>"
    kiosk += "</Password><Domain>CORP</Domain><Username>svc</Username></AutoLogon>"
    cases = [
        ("KeepDbConnStringPw", "web.config", mixed, ["-p=DbPw2024!"]),
        ("KeepUnattendXmlRegexRed", "u.xml", kiosk, [r"CORP\svc", "-p=Ki0sk!pw"]),
        ("KeepCmdCredentials", "a.bat", 'net user a "-Sum 24" /add', ["-p=-Sum 24"]),
        ("KeepPassOrKeyInCode", "Groups.xml", f'<U cpassword="{GPP}" />', [GPP]),
    ]
    for rule, name, content, wanted in cases:
        got = words(look(content_hit(content, rule, name)).detectors[0].action)
        assert set(wanted) <= set(got), (name, got)


# ---- credentials ---------------------------------------------------------


def _credentials(content: str, rule: str, name: str, shape: str, pattern: str | None):
    f = content_hit(content, rule, name, shape=shape, pattern=pattern)
    return [[c.type, c.secret, c.username] for c in extract_credentials(f, EXTRACTORS)]


@pytest.mark.parametrize("shape", ["escaped", "tsv", "json"])
def test_credentials_are_extracted_from_every_log_shape(shape: str) -> None:
    cases = [
        (c["content"], c["rule"], c["name"], shape, c["pattern"], c["found"])
        for c in SAMPLES["positive"]
    ]
    assert failures(cases, _credentials) == []


def test_text_that_only_looks_like_a_secret() -> None:
    """Placeholders, variables, code, prose, policies and truncated hashes."""
    custom = ("KeepCustomSecrets", ".")
    cases = [
        (c["content"], custom[0], c["name"], shape, custom[1], [])
        for c in SAMPLES["negative"]
        for shape in ("tsv", "json")
    ]
    # A copy of Snaffler's own rules on a share is full of password regexes.
    cases += [
        (word, custom[0], "rules.toml", "json", custom[1], [])
        for rule in rule_table().values()
        for word in rule.word_list
    ]
    assert failures(cases, _credentials) == []
    # Quoted, the same characters are a password.
    quoted = [(c["content"], c["name"], [c["secret"]]) for c in SAMPLES["quoted"]]

    def secrets(content: str, name: str) -> list[str]:
        return [c[1] for c in _credentials(content, custom[0], name, "tsv", custom[1])]

    assert failures(quoted, secrets) == []
    # The name a rule matched is not file content.
    named = name_hit("KeepPasswordFilesByName", rf"{DATA}\password=hunter22")
    assert extract_credentials(named, EXTRACTORS) == ()


def test_what_a_credential_is_good_for() -> None:
    dpapi = "AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAAexampleDPAPIblobBase64Text0123456789=="
    cut = OPENSSH.rpartition("\n")[0]
    unattend = "<AutoLogon><Password><Value>{}</Value><PlainText>{}</PlainText>"
    cases = [
        # (content, rule) -> usable, crackable
        (f'<U cpassword="{GPP}" />', "KeepPassOrKeyInCode", (True, False)),
        (OPENSSH, "KeepInlinePrivateKey", (True, False)),
        (cut, "KeepInlinePrivateKey", (False, False)),
        (f"<password>{dpapi}</password>", "KeepPassOrKeyInCode", (False, False)),
        (
            unattend.format("Pässwort1", "true") + "</Password></AutoLogon>",
            "KeepUnattendXmlRegexRed",
            (True, False),
        ),
        # Not base64 although it says so: kept, but not taken at face value.
        (
            unattend.format("Pässwort1", "false") + "</Password></AutoLogon>",
            "KeepUnattendXmlRegexRed",
            (False, False),
        ),
    ]

    def use(content: str, rule: str) -> tuple[bool, bool]:
        (cred,) = extract_credentials(content_hit(content, rule, "a.xml"), EXTRACTORS)
        assert "BEGIN" not in cred.secret
        return cred.usable, cred.crackable

    assert failures(cases, use) == []
    header = content_hit("-----BEGIN RSA PRIVATE KEY-----", "KeepInlinePrivateKey")
    assert extract_credentials(header, EXTRACTORS) == ()


# ---- score ---------------------------------------------------------------


def test_the_score_ranks_what_to_look_at_first() -> None:
    old = {"modified_date": WHEN - timedelta(days=4000)}

    def value(finding) -> int:
        return look(finding).score.value

    conn = '<add connectionString="Data Source=db;User ID=sa;Password=S3cr3t!;" />'
    gpp = content_hit(f'<U cpassword="{GPP}" />', name="Groups.xml", **old)
    plaintext = content_hit(conn, "KeepDbConnStringPw", "web.config", **old)
    vault = name_hit("KeepPassMgrsByExtension", rf"{DATA}\Vault.kdbx", **old)
    green = name_hit("KeepNameContainsGreen", rf"{DATA}\passwords.txt", **old)
    # A plaintext password outranks a Black but encrypted vault.
    assert value(gpp) >= value(plaintext) > value(vault) > value(green)

    certs = [
        cert_hit(key_reasons("IsCACert"), **old),
        cert_hit(key_reasons("Client Authentication"), **old),
        cert_hit(key_reasons("Server Authentication"), **old),
        cert_hit("HasPassword,LookNearbyFor.txtFiles", **old),
        cert_hit("", **old),
    ]
    ranked = [value(c) for c in certs]
    assert ranked == sorted(set(ranked), reverse=True)

    # Snaffler's own triage sets a floor, whatever SnaffleMap recognises.
    custom = [
        file(rule_name="Custom", severity=s, **old)
        for s in (Severity.BLACK, Severity.RED, Severity.GREEN)
    ]
    assert [look(f).score.tier for f in custom] == ["High", "Medium", "Low"]
    assert look(share(r"\\ws01\C$", severity=Severity.BLACK)).score.value >= 50
    assert value(share(can_write=True)) > value(share())
    assert value(dataclasses.replace(vault, can_write=True)) == value(vault)
    for f in (gpp, vault, green, *certs, *custom):
        score = look(f).score
        assert sum(points for _, points in score.breakdown) == score.value <= 100
        assert score.tier == tier_for(score.value)


def test_recency_is_measured_from_the_scan() -> None:
    """Opening an old log again next year must not change its scores."""

    def value(days: float, anchor=WHEN, **fields) -> int:
        f = file(
            rule_name="Custom",
            severity=Severity.YELLOW,
            modified_date=WHEN - timedelta(days=days),
            **fields,
        )
        return enrich(results(f), CATALOG, now=anchor)[f.finding_id].score.value

    assert value(-3) == value(0) == value(29) > value(30) == value(364) > value(365)
    later = WHEN + timedelta(days=400)
    assert value(10, later) == value(10)
    assert value(10, later, found_at=None) < value(10, found_at=None)
    # Each finding by its own time, not by the end of a year of scans.
    recent = file(
        rule_name="Custom",
        severity=Severity.YELLOW,
        modified_date=WHEN - timedelta(days=10),
    )
    rs = results(recent, file(r"\\fs01\Data\later.txt", found_at=later))
    assert enrich(rs, CATALOG)[recent.finding_id].score.value == value(10)
    with pytest.raises(ValueError, match="merge the result set first"):
        enrich(results(file(), file()), CATALOG)


# ---- custom catalogs -----------------------------------------------------


def test_the_documented_catalog_example(tmp_path) -> None:
    """Adds, overrides and disables entries as docs/catalog.md says."""
    text = (ROOT / "docs" / "catalog.md").read_text("utf-8")
    path = tmp_path / "catalog.toml"
    path.write_text(text.split("```toml\n")[1].split("```")[0], "utf-8")
    catalog = load_catalog(path)
    names = {d.id for d in catalog.detectors}
    assert "corp-vault" in names and "pcap" not in names and "keepass" in names
    assert catalog.extractors[-1].id == "corp-token"
    # Any built-in can go, also one that others build on.
    for target in {s for d in DETECTORS for s in d.supersedes}:
        path.write_text(f"[[detector]]\nid='{target}'\nenabled=false\n")
        assert target not in {d.id for d in load_catalog(path).detectors}
    path.write_text(
        "[[detector]]\nid='keepass'\nlabel='Ours'\ncategory='c'\nwhy='w'\n"
        "action='crack {file}'\next=['.kdbx']\n"
    )
    vault = name_hit("Custom", rf"{DATA}\v.kdbx")
    assert [h.action for h in look(vault, load_catalog(path)).detectors] == [
        "crack v.kdbx"
    ]


def test_catalog_mistakes_are_named(tmp_path) -> None:
    head = "[[detector]]\nid='x'\nlabel='L'\ncategory='c'\nwhy='w'\naction='a'\n"
    extractor = "[[extractor]]\nid='e'\ntype='t'\n"
    cases = [
        ("not toml = [", "cannot read catalog"),
        ("[[detectors]]\nid='x'\n", "unknown top-level key 'detectors'.*'detector'"),
        (head + "filename_pattern=['x']\n", "unknown key.*'filename_patterns'"),
        (head + "ext='.kdbx'\n", "ext must be a list of strings"),
        (head + "ext=['.a']\nweight='10'\n", "weight must be an integer"),
        (head + "ext=['.a']\ncrackable='yes'\n", "crackable must be true or false"),
        (head + "filename_patterns=['(x']\n", r"patterns\[0\].*not a valid regex"),
        (head + "filename_patterns=['a{99999999999}']\n", "not a valid regex"),
        (head + "filename_patterns=['.*']\n", "matches the empty string"),
        (head, "needs at least one signal"),
        (head + "ext=['.a']\nsupersedes=['nope']\n", "supersedes unknown detector"),
        (head + "ext=['.a']\n" + head + "ext=['.b']\n", "'x' is defined twice"),
        (head.replace("'a'", "'run {target}'") + "ext=['.a']\n", "unknown placeholder"),
        ("[[detector]]\nid='x'\nlabel='L'\n", "missing required category"),
        ("[[detector]]\nid='keepas'\nenabled=false\n", "names no built-in.*'keepass'"),
        (extractor + "regex='(?P<value>x)'\n", "secret"),
        (extractor + "regex='(?P<secret>x)'\npost='rot13'\n", "unknown post"),
    ]
    path = tmp_path / "catalog.toml"
    for text, message in cases:
        path.write_text(text, "utf-8")
        with pytest.raises(CatalogError, match=message):
            load_catalog(path)
    path.write_bytes("[[detector]]".encode("utf-16"))
    with pytest.raises(CatalogError, match="not UTF-8"):
        load_catalog(path)


# ---- hostile input -------------------------------------------------------

RUN = 12_000
LIMIT = 1.2  # CPU seconds


def test_hostile_content_does_not_stall_a_run() -> None:
    """Anyone who can write to a share chooses its names and contents, and a regex
    that rescans them from every start would hang the tool. The text strings
    together long runs of what the patterns start on. Linear steps are far below
    the limit, quadratic ones far above it.
    """
    # Runs that could end a value come last, to leave long ones before them.
    units = sorted(
        [*SAMPLES["hostile"], "<a", "a:", "key"],
        key=lambda unit: (any(c in unit for c in "=\"'\\<"), "pass" not in unit),
    )
    text = "".join((unit * RUN)[:RUN] for unit in units)
    f = content_hit(text, pattern="pass")
    long_name = file("\\\\h\\s\\" + "_" * 250 + ".txt", match_context=text)
    line = rec("File", plain_file(r"\\fs\p" + r"\a) b" * 5000, r"pw\ =\ 1"), " ")
    no_extractors = dataclasses.replace(CATALOG, extractors=())

    def glob(query: str) -> None:
        assert not parse_query(query).filter(results(long_name)).files

    steps = {
        **{e.id: partial(extract_credentials, f, (e,)) for e in EXTRACTORS},
        "detectors": partial(look, f, no_extractors),
        "masker": partial(Redactor("partial").mask_text, text),
        "log line": partial(parse, "t.log", data=log(line)),
        "content glob": partial(glob, "ctx:*pass*pass*pass*pass*=x"),
        "name glob": partial(glob, "name:*_*_*_*_*_*.zip"),
    }
    slow = {}
    for name, step in steps.items():
        start = time.process_time()
        step()
        if (took := time.process_time() - start) > LIMIT:
            slow[name] = took
    assert slow == {}
