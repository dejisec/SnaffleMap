"""The generic masker's patterns: where secrets stand in the text of scripts, config
files and command lines.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

# A real line break, or the two characters "\n"/"\r" that Snaffler's text
# output writes for a raw context's line breaks (SnaffleRunner.cs:454).
_EOL = r"(?=\\[nr]|[\r\n]|\Z)"
# Quoted (the quotes are kept), or bare up to a separator or the end of the
# line.
_ASSIGNED = (
    r"""(?:[NL@]?"(?P<v1>[^"\r\n]*)"?|[NL@]?'(?P<v2>[^'\r\n]*)'?"""
    r"""|(?P<v3>[^\s;,"'<>&](?:(?!\\[nr])[^;,\r\n"'<>&])*))"""
)
_QUOTED = r"""(?:"(?P<v1>[^"\r\n]*)"?|'(?P<v2>[^'\r\n]*)'?)"""
# Quoted, or one word. A word starting with "/" or "-" is the next switch and
# a "$name" word a variable, not a value.
_ARG = (
    r"""(?:"(?P<v1>[^"\r\n]*)"?|'(?P<v2>[^'\r\n]*)'?"""
    r"""|(?!\$[A-Za-z_][\w:]*(?:[\s)"',;]|$))"""
    r"""(?P<v3>[^\s"'/=:-](?:(?!\\[nr])[^\s"'])*))"""
)
# A setting name that marks its value secret. A bare "key" does not ("key="
# names the setting in <add key=...>); "apiKey", "key_secret" do. "auth" only
# with what makes it a secret ("subAuthority" is not one).
_KEYWORD = (
    r"(?:pass(?:w(?:or)?d|phrase)?|pwd|pw(?![a-z])|secret|token|(?<=[\w.-])key"
    r"|key(?=[_.-]?\w)|cred|auth[_.-]?(?:key|token|pass|secret)|basic[_-]?auth)"
)
# The name of a setting holding _KEYWORD, inside quotes.
_KEY_NAME = r"[^\"'\r\n]{0,128}?" + _KEYWORD + r"[^\"'\r\n]{0,128}"
_I = re.IGNORECASE
_IM = re.IGNORECASE | re.MULTILINE
_IS = re.IGNORECASE | re.DOTALL
# The start of a line (see _EOL), for line-oriented config formats.
_BOL = r"(?:^|(?<=\\n)|(?<=\\r))[ \t]*"

#: Each pattern's ``v*`` groups are the values to mask.
_PATTERNS: tuple[re.Pattern[str], ...] = (
    # password = "x", "apiKey": "x", Password=x; (also cpassword="...",
    # connection-string keys, YAML/INI/JSON/.reg settings). Not a PowerShell
    # "$name = ...": that is the next pattern. A setting named after a secret
    # (PasswordComplexity, MinimumPasswordLength, TokenLifetime) holding a small
    # number or a boolean is policy, not a secret; nor is an unattend
    # configuration pass (<settings pass="oobeSystem">).
    re.compile(
        r"(?<![\w$:.-])[\w.-]{0,64}?"
        + _KEYWORD
        + r"(?>(?P<sfx>(?!code|pin)[a-z][\w.-]{0,63})|[\w.-]{0,64})"
        + r"[\"']?[ \t]*(?:=>|:=|=|:)[ \t]*"
        + r"(?(sfx)(?![\"']?(?:\d{1,3}|true|false)[\"']?[ \t]*"
        + r"(?:[;,}\]<&\r\n]|\\[nr]|\Z)))"
        + r"(?![\"'](?:windowsPE|offlineServicing|generalize|specialize"
        + r"|auditSystem|auditUser|oobeSystem)[\"'])"
        + _ASSIGNED,
        _I,
    ),
    # PowerShell $BackupPass = 'x', $adminPw = "x", $p = 'x', $pin = 1234: a
    # bare word there is a command ($cred = Get-Credential), not a string.
    re.compile(
        r"\$(?:[\w:]{0,64}?"
        + _KEYWORD
        + r"\w{0,64}|p)[ \t]*=[ \t]*"
        + r"""(?:"(?P<v1>[^"\r\n]*)"?|'(?P<v2>[^'\r\n]*)'?|(?P<v3>\d+)(?![\w.-]))""",
        _I,
    ),
    # <Password>x</Password>, <ftp:pass encoding="base64">x</ftp:pass>
    re.compile(
        r"<(?=[\w:.-]{0,64}?"
        + _KEYWORD
        + r")[\w:.-]+[^<>]*>\s*(?P<v>[^<\s][^<]*?)\s*<",
        _I,
    ),
    # <entry key="password">x</entry>, <DTS:Property DTS:Name="Password">x<
    re.compile(
        r"<[\w:.-]+\s[^<>]{0,256}?\b(?:[\w-]+:)?(?:key|name)\s*=\s*[\"']"
        + _KEY_NAME
        + r"[\"'][^<>]{0,256}?(?<!/)>\s*(?P<v>[^<\s][^<]*?)\s*<",
        _I,
    ),
    # Windows unattend: <AdministratorPassword><Value>x</Value>
    re.compile(r"<Value>(?P<v>[^<]*)</Value>", _I),
    # <add key="DbPassword" value="x"/>, <property name="password" value="x"/>
    re.compile(
        r"\b(?:key|name)\s*=\s*[\"']"
        + _KEY_NAME
        + r"[\"'][^<>]{0,256}?\bvalue\s*=\s*"
        + _QUOTED,
        _I,
    ),
    # {"name": "admin_password", "value": "x"}
    re.compile(
        r"[\"'](?:name|key)[\"']\s*:\s*[\"']"
        + _KEY_NAME
        + r"[\"']\s*,\s*[\"']value[\"']\s*:\s*"
        + _QUOTED,
        _I,
    ),
    # define('DB_PASSWORD', 'x'); 'password' => 'x'; ("password", "x")
    re.compile(
        r"[\"']" + _KEY_NAME + r"[\"']\s*(?:,|=>)\s*" + _QUOTED,
        _I,
    ),
    # DefaultPassword    REG_SZ    x (reg query); /v DefaultPassword ... /d x
    re.compile(
        _KEYWORD
        + r"[\w.-]{0,64}[ \t]+REG_(?:EXPAND_|MULTI_)?SZ[ \t]+"
        + r"(?P<v>(?:(?!\\[nr])[^\r\n])*?)[ \t]*"
        + _EOL,
        _I,
    ),
    re.compile(
        r"/v\s+\"?[\w .-]{0,64}?"
        + _KEYWORD
        + r"[\w .-]{0,64}\"?(?:\s+/t\s+\S+)?\s+/d\s+"
        + _ARG,
        _I,
    ),
    # -p x, --password=x, /pass:x, /RP x (psexec, cmdkey, schtasks, runas...)
    re.compile(
        r"(?<![\w/-])(?:--?|/)(?:p|pw|pwd|pass|passwd|password|rp|secret|token|key)"
        r"(?::|=|\s+)" + _ARG,
        _I,
    ),
    # sshpass -p'x', mysql -p"x": no separator before a quoted value
    re.compile(r"(?<![\w/-])-p" + _QUOTED, _I),
    # curl -u user:x, --user user:x
    re.compile(
        r"(?<![\w-])(?:-u|--user)[ \t]+[\"']?[^\s:\"']{1,128}:"
        r"(?P<v>[^\s\"']+)",
        _I,
    ),
    # net user <name> <password>
    re.compile(r"\bnet(?:\.exe)?\s+user\s+(?:\"[^\"]*\"|\S+)\s+" + _ARG, _I),
    # net use [X:] \\host\share <password> ... /user:<name> <password>
    re.compile(r"\bnet(?:\.exe)?\s+use\s+(?:[A-Za-z]:\s+|\*\s+)?\\\\\S+\s+" + _ARG, _I),
    re.compile(
        r"\bnet(?:\.exe)?\s+use\b(?:(?!\\[nr])[^\r\n]){0,300}?/u(?:ser)?:"
        r"(?:\"[^\"]*\"|\S+)\s+" + _ARG,
        _I,
    ),
    # ConvertTo-SecureString "x" -AsPlainText; "x" | ConvertTo-SecureString;
    # NetworkCredential("u", "x"), [Net.NetworkCredential]::new("u", "x")
    re.compile(r"ConvertTo-SecureString\s+(?:-String\s+)?" + _ARG, _I),
    re.compile(_QUOTED + r"\s*\|\s*ConvertTo-SecureString", _I),
    re.compile(
        r"(?:NetworkCredential|PSCredential)\]?(?:::new)?\s*\(\s*(?:\"[^\"]*\"|'[^']*'|[^,()]*)"
        r"\s*,\s*" + _QUOTED,
        _I,
    ),
    # SQL: IDENTIFIED BY 'x'
    re.compile(r"\bidentified\s+by\s+(?:password\s+)?" + _ARG, _I),
    # Network devices: password 7 x, enable secret 5 x, enable password x,
    # username u [privilege n] password|secret [n] x, pac key [n] x,
    # tacacs-server key x, simple-bind authenticated ... password x,
    # snmp-server community x, key-string x
    re.compile(r"\b(?:password|secret|key-string)\s+[0-9]\s+" + _ARG, _I),
    re.compile(
        _BOL + r"(?:enable\s+)?(?:password|secret|key-string)\s+(?:[0-9]\s+)?" + _ARG,
        _IM,
    ),
    re.compile(
        r"\b(?:username\s+\S+\s+(?:privilege\s+\d+\s+)?|simple-bind\b"
        r"(?:(?!\\[nr])[^\r\n]){0,200}?\s)(?:password|secret)\s+(?:[0-9]\s+)?" + _ARG,
        _I,
    ),
    re.compile(
        r"\b(?:pac|(?:tacacs|radius)-server(?:\s+host\s+\S+)?)\s+key\s+(?:[0-9]\s+)?"
        + _ARG,
        _I,
    ),
    re.compile(r"\bcommunity\s+" + _ARG, _I),
    # .netrc: login u password x; ftp scripts: user <name> <password>
    re.compile(r"\blogin\s+\S+\s+password\s+" + _ARG, _I),
    re.compile(_BOL + r"user\s+\S+\s+" + _ARG, _IM),
    # htpasswd and similar whole-line user:secret entries (not C:\x or URLs)
    re.compile(_BOL + r"[\w.@-]{1,64}:(?P<v>[^\s:/\\]{4,256})[ \t]*" + _EOL, _IM),
    # Prose: "the admin password is x"
    re.compile(
        r"\bpass(?:word|phrase)?\s+(?:is|was)\s*:?\s+" + _ARG,
        _I,
    ),
    # mysql -pSecret
    re.compile(r"\bmysql(?:dump)?\b[^\r\n]*?\s-p(?P<v>[^\s\"']+)", _I),
    # scheme://user:password@host
    re.compile(
        r"(?<![a-z0-9+.-])[a-z][a-z0-9+.-]{0,30}://[^:@/\s\"'<>]{0,256}:"
        r"(?P<v>[^@/\s\"'<>]{1,256})@",
        _I,
    ),
    # PEM bodies, to the END line or the end of a truncated window
    re.compile(r"-----BEGIN [A-Z0-9 ]*-----(?P<v>.*?)(?=-----END|\Z)", _IS),
    # Snaffler's cracked certificate password (FileClassifier.cs:357), up to
    # the next reason token (see snafflemap.analysis.x509)
    re.compile(
        r"PasswordCracked: (?P<v>.*?)(?=,(?:PasswordBlank(?:,|$)|PasswordCracked: "
        r"|HasPrivateKey(?:,|$))|\Z)",
        re.DOTALL,
    ),
    # Token shapes: AWS key ids, Slack, GitHub, JWT
    re.compile(
        r"\b(?P<v>(?:AKIA|ASIA)[0-9A-Z]{16}|xox[abposr]-[0-9A-Za-z-]{10,}"
        r"|gh[pousr]_[A-Za-z0-9]{30,}|eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*)"
    ),
    # Base64 blobs of 24+ characters with a digit and both cases (keys, DPAPI
    # blobs, encoded passwords), and hex blobs of 32+ (machine keys, hashes)
    re.compile(
        r"(?<![A-Za-z0-9+/])(?=[A-Za-z0-9+/]*[0-9])(?=[A-Za-z0-9+/]*[a-z])"
        r"(?=[A-Za-z0-9+/]*[A-Z])(?P<v>[A-Za-z0-9+/]{24,}={0,2})"
    ),
    re.compile(r"(?<![0-9A-Fa-f])(?P<v>[0-9A-Fa-f]{32,})(?![0-9A-Fa-f])"),
)


def pattern_spans(text: str) -> Iterable[tuple[int, int]]:
    for pattern in _PATTERNS:
        for match in pattern.finditer(text):
            for name, value in match.groupdict().items():
                if name.startswith("v") and value:
                    yield match.span(name)
    yield from _connect_spans(text)


#: A database connect call whose positional arguments after the first (the
#: host, DSN or URL) are user, password, database: the calls Snaffler's
#: Keep{Php,Py,Perl,Ruby,Java}DbConnStrings match
#: (SnaffRules/DefaultRules/FileRules/Keep/Code/<Lang>/), and their siblings
#: (``mysqli_connect``, ``pymysql.connect``, ``new PDO``).
_CONNECT_CALL = re.compile(
    r"(?:\b(?:mysqli?_(?:p?connect|real_connect|change_user)|pg_p?connect"
    r"|(?:psycopg2?|pymysql|MySQLdb|mysql\.connector|cx_Oracle|pyodbc)\.connect)"
    r"|\bnew\s+PDO|\bDBI\s*(?:->|\.)\s*connect|\.getConnection)\s*\(",
    re.IGNORECASE,
)
#: Keeps the scan linear.
_CONNECT_ARGS_MAX = 512


def _connect_spans(text: str) -> Iterable[tuple[int, int]]:
    """Every quoted literal after the first argument of a connect call, up to its
    closing parenthesis or the end of the line: ``mysql_connect($h, 'root',
    'x')``, ``psycopg2.connect("db", "u", "u", "x")``. A literal the window cuts
    off is masked to the cut.
    """
    for call in _CONNECT_CALL.finditer(text):
        depth = args = 0
        quote: str | None = None
        start = i = call.end()
        stop = min(len(text), i + _CONNECT_ARGS_MAX)
        while i < stop:
            c = text[i]
            if quote is not None:
                if c in "\r\n":
                    break
                if c == "\\":
                    i += 1
                elif c == quote:
                    if args:
                        yield start, i
                    quote = None
            elif c in "\r\n" or text.startswith(("\\n", "\\r"), i):
                break
            elif c in "\"'":
                quote, start = c, i + 1
            elif c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
                if depth < 0:
                    break
            elif c == "," and depth == 0:
                args += 1
            i += 1
        if quote is not None and args and start < i:
            yield start, min(i, len(text))
