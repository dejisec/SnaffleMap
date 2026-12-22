"""The built-in credential extractors, and the regex fragments they are made of."""

from __future__ import annotations

from snafflemap.analysis.keys import PEM_PRIVATE_KEY_REGEX
from snafflemap.analysis.models import Extractor

# A password-like setting name. A bare "pass" must be a word or a camel-case
# part, so "bypass" and "compass" are not keys.
_KEY_WORD = (
    r"(?:pass(?:word|wd|phrase)|pwd|secret|token|api[_-]?key"
    r"|(?:(?<![A-Za-z])pass|(?-i:Pass|PASS))(?!(?-i:[a-z])))"
)
# A setting name starts after a non-name character or after SnaffleRunner's
# literal "\n" (SnaffleRunner.cs:454), never at the "n" of that "\n". The
# anchor and the bounded name also keep the scan linear: without them it is
# cubic over a long run of name characters, and "pwd" * 10000 took seconds.
_KEY = (
    r"(?:(?<=\\[nr])|(?<![\w.\\-]))(?P<key>[\w.-]{0,128}?"
    + _KEY_WORD
    + r"[\w.-]{0,128})"
)
#: How far a command-line pattern looks for the next switch: unbounded, it
#: rescans the line once per program name, quadratic on hostile text ("cmdkey "
#: * 2000).
_SPAN = r"{0,512}"
# A character on the same line. SnaffleRunner writes the newlines of a raw
# (short-file) context in TSV/plain output as the two characters "\n"
# (SnaffleRunner.cs:454), so a literal "\n"/"\r" ends a line too, as does an
# indistinguishable backslash-n in a value.
_SAME_LINE = r"(?:[^\r\n\\]|\\(?![nr]))"
_QUOTED = r"\"(?:[^\"\r\n\\]|\\(?![nr]))*\"|'(?:[^'\r\n\\]|\\(?![nr]))*'"
# Ends at a blank or at a literal "\n" (see _SAME_LINE).
_BARE_CHAR = r"(?:[^\s\"'\\]|\\(?![nr]))"
# Not a hex number: a T-SQL "PASSWORD = 0x.. HASHED" cut short by the context
# window is a hash, not a password.
_UNQUOTED = r"(?!0x[0-9A-F]+\b)(?:(?![,;<>])" + _BARE_CHAR + r")+"
# Real, literal (see _SAME_LINE), or the end of the text.
_EOL = r"(?=[ \t]*(?:[\r\n]|\\[nr]|\Z))"
_WORD = _QUOTED + r"|" + _BARE_CHAR + r"+"
# Like _WORD, but not an option ("/add") or the "*" that makes the command
# prompt.
_PASSWORD_WORD = _QUOTED + r"|(?![/*])" + _BARE_CHAR + r"+"
_SP = r"[ \t]+"
# Real, or literal (see _SAME_LINE).
_LINE_START = r"(?:^|[\r\n]|\\n)"
_WS = r"(?:\s|\\[rn])*"
# A word start; after a literal "\n" too, where \b fails.
_B = r"(?:(?<=\\[nr])|\b)"


def _switch_command(program: str, user: str, password: str, value: str) -> str:
    """A *program* command line with a *password* switch followed by *value*, and an
    optional *user* switch anywhere on the same line.

    The user is read by a lookahead from the program name: an optional group before a
    lazy span would backtrack in cubic time on hostile text (``"schtasks /ru " * 300``).
    """
    return (
        _B
        + program
        + r"\b(?="
        + _SAME_LINE
        + _SPAN
        + r"?"
        + _SP
        + user
        + r"(?P<user>"
        + _WORD
        + r"))?"
        + _SAME_LINE
        + _SPAN
        + r"?"
        + _SP
        + password
        + r"(?P<secret>"
        + value
        + r")"
    )


EXTRACTORS: tuple[Extractor, ...] = (
    Extractor(
        id="gpp-cpassword",
        type="gpp-cpassword",
        # The lookahead takes the account attribute wherever it is in the element:
        # userName (Groups, Drives), accountName (Services), runAs (ScheduledTasks),
        # username (DataSources).
        regex=(
            r"(?:<\w+\b(?=[^<>]*?\b(?:userName|accountName|runAs)\s*=\s*"
            r"\"(?P<user>[^\"\r\n]+)\")?[^<>]*?)?"
            + _B
            + r"cpassword\s*=\s*\"(?P<secret>[^\"\r\n]+)\""
        ),
        priority=95,
        note="AES-256 with the key Microsoft published (MS14-025): gpp-decrypt",
    ),
    Extractor(
        id="private-key",
        type="private-key",
        regex=PEM_PRIVATE_KEY_REGEX,
        priority=95,
        usable=False,
        post="private-key",
    ),
    Extractor(
        id="unattend-password",
        type="unattend-password",
        regex=(
            r"<(?P<element>AdministratorPassword|Password)>" + _WS + r"<Value>"
            r"(?P<secret>[^<]*)</Value>"
            r"(?:" + _WS + r"<PlainText>(?P<plaintext>true|false)</PlainText>)?"
        ),
        priority=90,
        post="unattend",
    ),
    Extractor(
        id="filezilla-base64",
        type="ftp-password",
        regex=r"<Pass\s+encoding=\"base64\"\s*>(?P<secret>[A-Za-z0-9+/=]+)</Pass>",
        priority=90,
        post="base64",
    ),
    Extractor(
        id="cisco-type7",
        type="cisco-type7",
        regex=(
            r"(?:"
            + _B
            + r"username"
            + _SP
            + r"(?P<user>\S+)"
            + _SP
            + r"(?:privilege"
            + _SP
            + r"\d+"
            + _SP
            + r")?)?"
            + _B
            + r"(?:password|key)"
            + _SP
            + r"7"
            + _SP
            + r"(?P<secret>[0-9A-F]{4,})\b"
        ),
        priority=90,
        post="cisco7",
    ),
    Extractor(
        id="cisco-secret-hash",
        type="cisco-secret-hash",
        regex=(
            r"(?:"
            + _B
            + r"username"
            + _SP
            + r"(?P<user>\S+)"
            + _SP
            + r"(?:privilege"
            + _SP
            + r"\d+"
            + _SP
            + r")?)?"
            + _B
            + r"(?:secret|password)"
            + _SP
            + r"[589]"
            + _SP
            + r"(?P<secret>\$[0-9]+\$[^\s\\]+)"
        ),
        priority=90,
        crackable=True,
        usable=False,
    ),
    Extractor(
        id="snmp-community",
        type="snmp-community",
        regex=(
            _B
            + r"snmp-server"
            + _SP
            + r"community"
            + _SP
            + r"(?P<secret>\S+)"
            + _SP
            + r"R[WO]\b"
        ),
        priority=80,
    ),
    Extractor(
        id="sql-login-hash",
        type="mssql-hash",
        regex=(
            _B + r"(?:CREATE|ALTER)\s+LOGIN\s+(?P<user>\[[^\]\r\n]+\]|\S+)\s+WITH\s+"
            r"PASSWORD\s*=\s*(?P<secret>0x[0-9A-F]{20,})\s+HASHED\b"
        ),
        priority=90,
        crackable=True,
        usable=False,
    ),
    Extractor(
        id="sql-login",
        type="sql-password",
        regex=(
            # T-SQL WITH PASSWORD = N'..', PostgreSQL WITH [LOGIN|ENCRYPTED]
            # PASSWORD '..', Oracle/MySQL IDENTIFIED [WITH plugin] BY '..'. An
            # unquoted 0x.. is a HASHED login cut short by the context window.
            _B + r"(?:CREATE|ALTER)\s+(?:LOGIN|USER)\s+"
            r"(?P<user>\[[^\]\r\n]+\]|\"[^\"\r\n]+\"|\S+)\s+"
            r"(?:WITH\s+(?:(?:LOGIN|ENCRYPTED)\s+)?PASSWORD\s*=?\s*N?"
            r"|IDENTIFIED\s+(?:WITH\s+\w+\s+)?BY\s+)"
            r"(?P<secret>'(?:[^'\r\n]|'')*'|\"[^\"\r\n]*\"|(?!0x[0-9A-F])[^\s;'\"]+)"
        ),
        priority=85,
    ),
    Extractor(
        id="net-use-password-first",
        type="net-use-password",
        regex=(
            _B + r"net" + _SP + r"use" + _SP + r"(?:[A-Z]:" + _SP + r"|\*" + _SP + r")?"
            r"\\\\\S+"
            + _SP
            + r"(?P<secret>"
            + _PASSWORD_WORD
            + r")"
            + _SP
            + r"/user:(?P<user>"
            + _WORD
            + r")"
        ),
        priority=85,
    ),
    Extractor(
        id="net-use-user-first",
        type="net-use-password",
        regex=(
            _B + r"net" + _SP + r"use" + _SP + r"(?:[A-Z]:" + _SP + r"|\*" + _SP + r")?"
            r"\\\\\S+"
            + _SP
            + r"/user:(?P<user>"
            + _WORD
            + r")"
            + _SP
            + r"(?P<secret>"
            + _PASSWORD_WORD
            + r")"
        ),
        priority=85,
    ),
    Extractor(
        id="net-user",
        type="net-user-password",
        regex=(
            _B
            + r"net"
            + _SP
            + r"user"
            + _SP
            + r"(?P<user>\"[^\"\r\n]+\"|[^\s/\"]\S*)"
            + _SP
            + r"(?P<secret>"
            + _PASSWORD_WORD
            + r")"
        ),
        priority=80,
    ),
    Extractor(
        id="cmdkey",
        type="cmdkey-password",
        regex=_switch_command(r"cmdkey", r"/user:", r"/pass:", _WORD),
        priority=85,
    ),
    Extractor(
        id="psexec",
        type="psexec-password",
        regex=(
            _B
            + r"(?:psexec(?:64)?|paexec)(?:\.exe)?\b"
            + _SAME_LINE
            + _SPAN
            + r"?"
            + _SP
            + r"-u"
            + _SP
            + r"(?P<user>"
            + _WORD
            + r")"
            + _SP
            + r"-p"
            + _SP
            + r"(?P<secret>"
            + _WORD
            + r")"
        ),
        priority=85,
    ),
    Extractor(
        id="runascs",
        type="runas-password",
        regex=(
            _B
            + r"RunasCs(?:\.exe)?"
            + _SP
            + r"(?P<user>"
            + _QUOTED
            + r"|[^\s\"'-]\S*)"
            + _SP
            + r"(?P<secret>"
            + _WORD
            + r")"
        ),
        priority=85,
    ),
    Extractor(
        id="schtasks",
        type="schtasks-password",
        regex=_switch_command(
            r"schtasks", r"/r?u" + _SP, r"/r?p" + _SP, _PASSWORD_WORD
        ),
        priority=85,
    ),
    Extractor(
        id="ps-securestring",
        type="powershell-plaintext",
        # Only a literal right after the cmdlet and its switches: a variable argument
        # ($pw) yields nothing, whatever quoted parameter follows it.
        regex=(
            r"ConvertTo-SecureString(?=(?:(?![|;])"
            + _SAME_LINE
            + r")"
            + _SPAN
            + r"-AsPlainText)(?:[ \t]+-(?:AsPlainText|Force|String)\b)*[ \t]+"
            r"(?P<secret>" + _QUOTED + r")"
        ),
        priority=85,
    ),
    Extractor(
        id="network-credential",
        type="powershell-plaintext",
        regex=(
            r"NetworkCredential\]?(?:::new)?\s*\(\s*(?P<user>" + _QUOTED + r")"
            r"\s*,\s*(?P<secret>" + _QUOTED + r")"
        ),
        priority=85,
    ),
    Extractor(
        id="ps-password-param",
        type="powershell-plaintext",
        regex=r"[ \t]-Password" + _SP + r"(?P<secret>" + _QUOTED + r")",
        priority=60,
    ),
    Extractor(
        id="db-connect-call",
        type="db-password",
        regex=(
            r"(?:getConnection|DBI\s*->\s*connect|DBI\.connect|new\s+PDO"
            r"|mysqli?_p?connect|new\s+mysqli)\s*\(\s*(?:" + _QUOTED + r")\s*,\s*"
            r"(?P<user>" + _QUOTED + r")\s*,\s*(?P<secret>" + _QUOTED + r")"
        ),
        priority=80,
    ),
    Extractor(
        id="redis",
        type="redis-password",
        regex=(
            r"(?:"
            + _B
            + r"(?:requirepass|masterauth)"
            + _SP
            + r"|"
            + _B
            + r"redis-cli\b"
            + _SAME_LINE
            + _SPAN
            + r"?"
            + _SP
            + r"-a"
            + _SP
            + r"|"
            + _LINE_START
            + r"[ \t]*AUTH"
            + _SP
            + r"(?:(?P<user>[^\s\"'\\]+)"
            + _SP
            + r"(?=[^\s\\]))?)"
            r"(?P<secret>" + _WORD + r")"
        ),
        priority=80,
    ),
    Extractor(
        id="netrc",
        type="netrc-password",
        regex=_B
        + r"machine\s+\S+\s+login\s+(?P<user>"
        + _WORD
        + r")\s+password\s+(?P<secret>"
        + _WORD
        + r")",
        priority=80,
    ),
    Extractor(
        id="aws-secret-key",
        type="aws-secret-key",
        regex=(
            r"aws_?secret_?access_?key[\"']?\s*[:=]\s*[\"']?"
            r"(?P<secret>[A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"
        ),
        priority=85,
    ),
    Extractor(
        id="aws-access-key-id",
        type="aws-access-key-id",
        regex=(
            r"(?<![A-Za-z0-9])(?P<secret>(?-i:(?:A3T[A-Z0-9]|AKIA|AGPA|AROA|AIPA"
            r"|ANPA|ANVA|ASIA)[A-Z2-7]{16}))(?![A-Za-z0-9])"
        ),
        priority=85,
        usable=False,
    ),
    Extractor(
        id="slack-token",
        type="slack-token",
        regex=r"(?<![\w-])(?P<secret>(?-i:xox[pboars]-[0-9A-Za-z-]{10,}))",
        priority=85,
    ),
    Extractor(
        id="slack-webhook",
        type="slack-webhook",
        regex=(
            r"(?P<secret>https://hooks\.slack\.com/services/"
            r"T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+)"
        ),
        priority=85,
    ),
    Extractor(
        id="aspnet-validation-key",
        type="aspnet-validation-key",
        regex=_B + r"validationKey\s*=\s*[\"'](?P<secret>[0-9A-F]{40,128})[\"']",
        priority=85,
    ),
    Extractor(
        id="aspnet-decryption-key",
        type="aspnet-decryption-key",
        regex=_B + r"decryptionKey\s*=\s*[\"'](?P<secret>[0-9A-F]{16,64})[\"']",
        priority=85,
    ),
    Extractor(
        id="url-credentials",
        type="url-credentials",
        regex=(
            _B + r"(?:https?|ftps?|sftp|smb|ldaps?|mongodb(?:\+srv)?|postgres(?:ql)?"
            r"|mysql|mariadb|rediss?|amqps?|mssql|sqlserver)://"
            r"(?P<user>[^:@/\s\"'<>]+):(?P<secret>[^@/\s\"'<>]+)@"
        ),
        priority=75,
    ),
    Extractor(
        id="connection-string",
        type="connection-string-password",
        # An apostrophe followed by a word character is part of the value
        # (Summer's2024); any other quote ends it, as do ";" and a line end.
        regex=(
            r"(?:(?:user\s?id|uid|user(?:name)?)\s*=\s*(?P<user>[^;\"'\r\n]{1,256});\s*)?"
            r"(?:(?<=;)|(?<=; )|(?<=[\"']))(?:password|pwd)\s*=\s*"
            r"(?P<secret>(?:[^;\"'\r\n]|'(?=\w))*[^;\"'\s])"
            r"\s*(?=;|[\"']|$|[\r\n])"
        ),
        priority=70,
    ),
    Extractor(
        id="libpq-dsn",
        type="connection-string-password",
        # A libpq keyword/value DSN (psycopg2.connect("host=.. password=..")).
        regex=(
            r"(?<![\w.])(?:(?:host|hostaddr|port|dbname|user|sslmode)="
            r"[^\s\"'\\]+[ \t]+)+password=(?P<secret>[^\s\"'\\]+)"
        ),
        priority=70,
    ),
    Extractor(
        id="add-key-value",
        type="config-secret",
        regex=(
            r"<add\s+key=\"(?P<key>[^\"]*?(?:"
            + _KEY_WORD
            + r"|(?:access|secret|private|encryption)[_-]?key)[^\"]*)\"\s+"
            r"value=\"(?P<secret>[^\"]*)\""
        ),
        priority=65,
    ),
    Extractor(
        id="xml-element",
        type="xml-password",
        regex=(
            r"<(?P<key>[\w:.-]{0,128}?" + _KEY_WORD + r")(?:\s[^>]{0,1024})?>"
            r"\s*(?P<secret>[^<\s][^<\r\n]*?)\s*</"
        ),
        priority=60,
    ),
    Extractor(
        id="json-key",
        type="json-secret",
        regex=r"\"" + _KEY + r"\"\s*:\s*\"(?P<secret>(?:[^\"\\\r\n]|\\.)*)\"",
        priority=55,
    ),
    Extractor(
        id="assignment-quoted",
        type="password-assignment",
        regex=_KEY + r"[\"']?\s*(?:=|:=|=>|:)\s*(?P<secret>" + _QUOTED + r")",
        priority=40,
    ),
    Extractor(
        id="assignment-unquoted",
        type="password-assignment",
        # After ":" the value must end the line: "Pass: 142  Fail: 3" or
        # "The password: must be ..." are prose, not settings.
        regex=(
            _KEY
            + r"[ \t]*(?:=|:(?=[ \t]*"
            + _UNQUOTED
            + _EOL
            + r"))[ \t]*(?P<secret>"
            + _UNQUOTED
            + r")"
        ),
        priority=35,
        # In code an unquoted value is an expression, not a literal.
        exclude_ext=(
            ".cs",
            ".vb",
            ".java",
            ".js",
            ".ts",
            ".py",
            ".rb",
            ".php",
            ".pl",
            ".go",
            ".c",
            ".cpp",
            ".h",
            ".ps1",
            ".psm1",
            ".psd1",
            ".vbs",
            ".aspx",
            ".cshtml",
            ".jsp",
        ),
    ),
)
