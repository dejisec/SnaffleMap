"""Extract credentials from a file finding's decoded content.

Extractors run over :func:`snafflemap.analysis.text.extraction_texts`, never over the
rule pattern. Each match goes through the same precision filters:

* the value is cut at a literal ``\\n``/``\\r`` (how TSV/plain output writes the
  newlines of a raw short-file context, SnaffleRunner.cs:454), unquoted and stripped;
* values that are not secrets are dropped: booleans, ``null``-likes, template references
  (``${PASSWORD}``, ``%PASS%``, ``%(pw)s``, ``{{pw}}``, ``#{pw}``, ``<password>``,
  ``$ENV_VAR``), masks (``****``), documentation values (``...EXAMPLE``,
  ``username:password``), Windows Setup's ``*SENSITIVE*DATA*DELETED*`` and unattend pass
  names, string concatenation fragments (``" + pw + "``), sentences, paths, values
  without a letter or digit, and anything shorter than three characters. Weak real
  passwords such as ``changeme`` or ``password`` are kept;
* an unquoted value is also dropped when it reads as code: an expression or function
  call (``getPassword()``, ``Read-Host``) or a variable (``$password``). A literal (a
  quoted string, or XML element text) is not code, so ``"Summer(2024)"`` is kept; only
  in a language that interpolates double quotes (PowerShell, shell, PHP, Perl) is
  ``"$pw"`` a variable. A value is quoted when the quotes are part of the match or sit
  right around it;
* a value that reads as a regex (``[A-Za-z0-9+/=]+``, ``\\d{4}``) is a copy of a rule or
  a validation pattern, not a secret;
* settings that only mention a password (``ShowPassword``, ``PasswordLength``,
  ``password_file`` ...) are dropped by their key;
* a DPAPI blob (``AQAAANCMnd8BFdERjHoAwE/Cl+s...``) is reported but not usable: it needs
  the owner's DPAPI master key.

A secret is reported once: when matches overlap or repeat a value, the extractor with
the highest priority wins (``cpassword="..."`` is a GPP cpassword, not also a generic
password assignment).

Certificate passwords Snaffler cracked or found blank (``PasswordCracked:``,
``PasswordBlank``; FileClassifier.cs:345-372) become credentials too.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace

from snafflemap.analysis.keys import pem_key_info
from snafflemap.analysis.models import Credential, Extractor
from snafflemap.analysis.text import extraction_texts, x509_reasons
from snafflemap.analysis.x509 import parse_reasons
from snafflemap.models import FileResult, Finding

MIN_SECRET_LENGTH = 3

_LITERAL_BREAK = re.compile(r"\\[nr]")
#: Never a secret, quoted or not.
_PLACEHOLDER = re.compile(
    r"""\A(?:
        true|false|yes|no|on|off|null|nil|none|undefined|empty|n/?a|tbd|todo
      | redacted|removed|hidden|masked|placeholder|dummy|example
      | (?:your|enter|insert)[_ -]?(?:pass\w*|pwd|secret\w*|token\w*|key\w*|api\w*)
      | \w+[_ -]here
      | .*EXAMPLE(?:KEY)?
      | \$\{[^}]*\}|(?-i:\$[A-Z_][A-Z0-9_]*)
      | %[^%\s]+%|%\(\w+\)[sd]|\{\{.*\}\}|\#\{[^}]*\}|<[^>]*>|@[A-Za-z_]\w*@
      | __\w+__
      | ENC\(.*\)
      | !(?:vault|Ref|Sub|GetAtt|ImportValue|Join|Select|Base64|FindInMap|If)
      | \*SENSITIVE\*DATA\*DELETED\*
      | windowsPE|offlineServicing|generalize|specialize|auditSystem|auditUser
      | oobeSystem
      | (.)\1*
    )\Z""",
    re.IGNORECASE | re.VERBOSE | re.DOTALL,
)
#: A fragment between two concatenated string literals: ``"...Password=" + pw +
#: ";"`` yields `` + pw ``.
_CONCATENATION = re.compile(r"\A\s*(?:[+&.]|\|\|)\s|\s(?:[+&.]|\|\|)\s*\Z")
_REGEX_LIKE = re.compile(r"\[[^\]]+\][*+?{]|\\[dwsDWS][*+?{]|\.[*+]|\(\?[:=!<]")
_TRAILING_PUNCTUATION = ".,:;!?"
_PATH = re.compile(r"\A(?:\\\\|[A-Za-z]:\\|~/|/(?:[\w.-]+/)+[\w.-]*\Z)")
_VARIABLE = re.compile(r"\A(?:\$\([^)]*\)|\$[A-Za-z_][\w:.]*)\Z")
#: What makes an unquoted value code.
_EXPRESSION = re.compile(
    r"""\A[([{=]
      | \A[A-Za-z_][\w.]*\(.*\)\Z
      | \bgetenv\b|\benviron\b|process\.env|Read-Host|Get-Credential
      | ConvertTo-SecureString|-AsSecureString""",
    re.IGNORECASE | re.VERBOSE,
)
#: Languages that expand ``$name`` in double quotes.
_INTERPOLATING_EXTS = frozenset(
    {".ps1", ".psm1", ".psd1", ".sh", ".bash", ".zsh", ".ksh", ".php", ".pl", ".pm"}
)
#: Documentation's ``https://username:password@host``.
_EXAMPLE_LOGINS = frozenset(
    {("username", "password"), ("user", "password"), ("user", "pass")}
)
#: Base64 of the CryptProtectData header: version 1 + the DPAPI provider GUID
#: df9d8cd0-1501-11d1-8c7a-00c04fc297eb.
_DPAPI_PREFIX = "AQAAANCMnd8BFdERjHoAwE/Cl+s"
# A setting name that labels a password field or policy rather than holding a
# password: "showPassword", "password_policy", "tokenUrl". Tested in pieces,
# each linear in the name's length: as one regex it was quadratic, and one
# long planted name stalled a run for seconds.
_UI_LEADING = re.compile(r"\A[^A-Za-z]*", re.IGNORECASE)
_UI_PREFIX = re.compile(
    r"""(?:show|remember|require|change|reset|confirm|expire|forgot|forget
          |validate|verify|disable|min|max|hide|has|save|use|allow
          |must|prompt|retype|repeat|check)
        (?:[_.-]|(?-i:[A-Z])|pass|pwd|secret|token)""",
    re.IGNORECASE | re.VERBOSE,
)
_UI_KEYWORD = re.compile(r"pass|pwd|secret|token|key", re.IGNORECASE)
_UI_SUFFIXES = tuple(
    """policy length len reset field label hint prompt regex pattern format age
    complexity history required changed url uri endpoint file path hash salt
    char chars rule rules strength count attempts lockout timeout enabled
    disabled type mode provider validator placeholder box input text column
    col name id ref header param parameter lifetime duration""".split()
)
_UI_EXPIR = re.compile(r"expir", re.IGNORECASE)
# Matched against the reversed name: ``[\w.-]*\Z`` searched forwards would
# backtrack quadratically.
_UI_NAME_CHARS = re.compile(r"[\w.-]*")
_UI_WORD_CHARS = re.compile(r"\w*")
# .NET assembly identity (unattend <component publicKeyToken=...>,
# web.config <assemblyIdentity>): a public strong-name hash.
_PUBLIC_KEY_TOKEN = re.compile(r"public[_.-]?key[_.-]?token", re.IGNORECASE)


def _ui_setting_key(key: str) -> bool:
    """Whether *key* names a password field or policy, not a password.

    After any leading non-letters: a UI verb and a separator, camel-case or keyword
    (``showPassword``, ``min_len``); a keyword followed later by a field or policy word
    that ends the name (``password_policy``, ``smtpPassExpiry``); or ``publicKeyToken``.
    """
    head = key[_UI_LEADING.match(key).end() :]  # type: ignore[union-attr]
    if _UI_PREFIX.match(head) or _PUBLIC_KEY_TOKEN.fullmatch(head):
        return True
    # The keyword and the closing word both lie in the run of name characters that
    # ends the key.
    backwards = head[::-1]
    tail_start = len(head) - _UI_NAME_CHARS.match(backwards).end()  # type: ignore[union-attr]
    if "\n" in head[:tail_start]:
        return False
    tail = head[tail_start:]
    closing = [
        len(tail) - len(word)
        for word in _UI_SUFFIXES
        if len(word) <= len(tail) and tail[len(tail) - len(word) :].lower() == word
    ]
    word_tail = len(tail) - _UI_WORD_CHARS.match(backwards).end()  # type: ignore[union-attr]
    closing += [m.start() for m in _UI_EXPIR.finditer(tail) if m.end() >= word_tail]
    return bool(closing) and _UI_KEYWORD.search(tail, 0, max(closing)) is not None


_CISCO7_XLAT = "dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87"


@dataclass(frozen=True, kw_only=True)
class _Decoded:
    """A post-processor's result; ``None`` fields keep the extractor's value."""

    secret: str
    crackable: bool | None = None
    usable: bool | None = None
    note: str | None = None
    username: str | None = None


def _b64decode(value: str, encoding: str) -> str | None:
    """*value* base64-decoded and then text-decoded, or ``None``."""
    try:
        return base64.b64decode(value, validate=True).decode(encoding)
    except ValueError:
        return None


def _post_base64(match: re.Match[str], secret: str) -> _Decoded | None:
    """FileZilla's ``<Pass encoding="base64">`` (UTF-8 inside)."""
    decoded = _b64decode(secret, "utf-8")
    if decoded is None:
        return None
    return _Decoded(secret=decoded, note="decoded from base64")


#: The answer-file components that name the account of a ``<Password>``:
#: AutoLogon (``<Username>``, ``<Domain>``) and LocalAccount (``<Name>``).
_UNATTEND_ACCOUNT = re.compile(r"<(?P<tag>AutoLogon|LocalAccount)\b[^>]*>")
_UNATTEND_USER = re.compile(r"<(?:Username|Name)>\s*(?P<v>[^<\s][^<]*?)\s*</")
_UNATTEND_DOMAIN = re.compile(r"<Domain>\s*(?P<v>[^<\s][^<]*?)\s*</Domain>")


def _unattend_user(match: re.Match[str]) -> str | None:
    """The account an answer-file password belongs to: Administrator for
    ``<AdministratorPassword>``, else the one the enclosing AutoLogon/LocalAccount
    names, when the text shows it.
    """
    if match["element"].lower() == "administratorpassword":
        return "Administrator"
    text = match.string
    opening = None
    for opening in _UNATTEND_ACCOUNT.finditer(text, 0, match.start()):
        pass
    if opening is None:
        return None
    close = text.find(f"</{opening['tag']}>", match.end())
    block = text[opening.end() : close if close != -1 else len(text)]
    user = _UNATTEND_USER.search(block)
    if user is None:
        return None
    domain = _UNATTEND_DOMAIN.search(block)
    return f"{domain['v']}\\{user['v']}" if domain else user["v"]


def _post_unattend(match: re.Match[str], secret: str) -> _Decoded | None:
    """Windows answer-file passwords.

    With ``<PlainText>false</PlainText>`` (or none given) the value is base64 of the
    UTF-16LE password followed by the element name (``AdministratorPassword`` or
    ``Password``). A value that does not decode that way is taken as plain text unless
    PlainText says otherwise.
    """
    plaintext = (match.groupdict().get("plaintext") or "").lower()
    user = _unattend_user(match)
    if plaintext == "true":
        return _Decoded(secret=secret, username=user)
    suffix = (
        "AdministratorPassword"
        if match["element"].lower() == "administratorpassword"
        else "Password"
    )
    decoded = _b64decode(secret, "utf-16-le") or ""
    if decoded.endswith(suffix):
        return _Decoded(
            secret=decoded[: -len(suffix)],
            note="decoded from base64 UTF-16LE (PlainText=false)",
            username=user,
        )
    if plaintext == "false":
        return _Decoded(
            secret=secret,
            usable=False,
            note="PlainText=false but not decodable",
            username=user,
        )
    return _Decoded(secret=secret, username=user)


def cisco7_decode(encoded: str) -> str | None:
    """Reverse Cisco IOS "type 7" password obfuscation: XOR with a fixed key,
    starting at the offset given by the two leading decimal digits.
    """
    if len(encoded) < 4 or len(encoded) % 2 or not encoded[:2].isdigit():
        return None
    seed = int(encoded[:2])
    key = _CISCO7_XLAT
    try:
        return "".join(
            chr(int(encoded[i : i + 2], 16) ^ ord(key[(seed + i // 2 - 1) % len(key)]))
            for i in range(2, len(encoded), 2)
        )
    except ValueError:
        return None


def _post_cisco7(match: re.Match[str], secret: str) -> _Decoded | None:
    decoded = cisco7_decode(secret)
    if decoded is None or not decoded.isprintable():
        return None
    return _Decoded(secret=decoded, note="decoded Cisco type 7")


def _post_private_key(match: re.Match[str], secret: str) -> _Decoded | None:
    """A PEM key body: usable when the whole unencrypted key is in the text,
    crackable when encrypted, otherwise a fragment.
    """
    info = pem_key_info(
        match["label"], match["headers"] or "", secret, match["end"] is not None
    )
    note = info.description
    if not info.complete:
        note += "; partial body (context window)"
    return _Decoded(
        secret=secret,
        crackable=info.encrypted is True,
        usable=info.complete and info.encrypted is False,
        note=note,
    )


POST_PROCESSORS: dict[str, Callable[[re.Match[str], str], _Decoded | None]] = {
    "base64": _post_base64,
    "unattend": _post_unattend,
    "cisco7": _post_cisco7,
    "private-key": _post_private_key,
}


def _clean(value: str) -> tuple[str, str]:
    """*value* cut at a literal line break, stripped and unquoted, with the quote
    character that enclosed it (``""`` when unquoted). Quotes are only removed
    when they enclose the whole value: ``'web'@'%'`` stays as it is.
    """
    value = _LITERAL_BREAK.split(value, maxsplit=1)[0].strip()
    quote = value[:1]
    if len(value) >= 2 and quote in "\"'" and value[-1] == quote:
        if quote not in value[1:-1]:
            return value[1:-1], quote
    return value, ""


def _delimiter(text: str, start: int, end: int) -> str:
    """What encloses ``text[start:end]`` outside the match: the same quote on both
    sides, ``>`` for XML element text (``>value<``), else ``""``.
    """
    before = text[:start].rstrip()[-1:]
    after = text[end:].lstrip()[:1]
    if before and before == after and before in "\"'":
        return before
    if before == ">" and after == "<":
        return ">"
    return ""


def _is_prose(value: str) -> bool:
    """Three or more words, all but at most one plain words: a sentence, not a
    secret. A passphrase of dictionary words looks the same and is lost too.
    """
    words = value.split()
    if len(words) < 3:
        return False
    plain = sum(w.rstrip(_TRAILING_PUNCTUATION).isalpha() for w in words)
    return plain >= len(words) - 1


def is_secret_value(value: str, quote: str = "", *, interpolates: bool = False) -> bool:
    """Whether *value* (already cleaned) can be a secret, by the filters in the
    module docstring.

    *quote* is what enclosed it: a quote character, ``>`` for XML element text, ``""``
    for nothing; *interpolates* says the file's language expands ``$name`` inside double
    quotes.
    """
    if (
        len(value) < MIN_SECRET_LENGTH
        or not any(ch.isalnum() for ch in value)
        or _PLACEHOLDER.match(value)
        or _CONCATENATION.search(value)
        or _REGEX_LIKE.search(value)
        or _is_prose(value)
        or _PATH.search(value)
    ):
        return False
    if quote in ("'", ">") or (quote == '"' and not interpolates):
        return True
    if _VARIABLE.match(value):
        return False
    return bool(quote) or _EXPRESSION.search(value) is None


@dataclass(frozen=True)
class _Candidate:
    priority: int
    text_index: int
    span: tuple[int, int]
    credential: Credential


def _candidates(
    ex: Extractor, text: str, text_index: int, *, interpolates: bool
) -> Iterable[_Candidate]:
    post = POST_PROCESSORS[ex.post] if ex.post else None
    # A key body is reported exactly as it appears, line breaks included.
    verbatim = ex.post == "private-key"
    for m in ex.pattern.finditer(text):
        groups = m.groupdict()
        key = groups.get("key")
        if key is not None and _ui_setting_key(key):
            continue
        raw = groups.get("secret")
        if not raw:
            continue
        secret, quote = (raw, "") if verbatim else _clean(raw)
        if not verbatim and not quote:
            quote = _delimiter(text, *m.span("secret"))
        crackable, usable, note = ex.crackable, ex.usable, ex.note
        user = _clean(groups.get("user") or "")[0] or None
        if post is not None:
            decoded = post(m, secret)
            if decoded is None:
                continue
            secret, note = decoded.secret, decoded.note or note
            user = decoded.username or user
            if decoded.crackable is not None:
                crackable = decoded.crackable
            if decoded.usable is not None:
                usable = decoded.usable
        if not verbatim and not is_secret_value(
            secret, quote, interpolates=interpolates
        ):
            continue
        if user and (user.casefold(), secret.casefold()) in _EXAMPLE_LOGINS:
            continue
        if secret.startswith(_DPAPI_PREFIX):
            usable, note = False, "DPAPI blob: needs the owner's DPAPI master key"
        yield _Candidate(
            priority=ex.priority,
            text_index=text_index,
            span=m.span("secret"),
            credential=Credential(
                type=ex.type,
                secret=secret,
                username=user,
                crackable=crackable,
                usable=usable and not crackable,
                extractor=ex.id,
                note=note,
            ),
        )


def _overlaps(a: _Candidate, b: _Candidate) -> bool:
    return (
        a.text_index == b.text_index and a.span[0] < b.span[1] and b.span[0] < a.span[1]
    )


def _dedupe(candidates: list[_Candidate]) -> list[Credential]:
    """Keep one credential per secret: on overlapping spans or equal values the
    highest priority wins (then the earliest); output keeps text order.
    """
    kept: list[_Candidate] = []
    for cand in sorted(candidates, key=lambda c: (-c.priority, c.text_index, c.span)):
        if any(_overlaps(k, cand) for k in kept):
            continue
        same = next(
            (
                i
                for i, k in enumerate(kept)
                if k.credential.secret == cand.credential.secret
            ),
            None,
        )
        if same is None:
            kept.append(cand)
        elif kept[same].credential.username is None and cand.credential.username:
            first = kept[same]
            kept[same] = replace(
                first,
                credential=replace(first.credential, username=cand.credential.username),
            )
    kept.sort(key=lambda c: (c.text_index, c.span))
    return [c.credential for c in kept]


def _x509_credentials(finding: FileResult) -> list[Credential]:
    """Passwords Snaffler's certificate check found (FileClassifier.cs:345-372).

    A cracked or blank password is a usable credential when the certificate has a
    private key. A key that opened with no password at all (``NoPasswordRequired``,
    FileClassifier.cs:333-337 and 386) is the same access, so it is reported as a usable
    empty password too.
    """
    reasons = x509_reasons(finding)
    if not reasons:
        return []
    info = parse_reasons(reasons)
    no_key = (
        None if info.has_private_key else "opens the file, which has no private key"
    )
    creds = [
        Credential(
            type="certificate-password",
            secret=pw,
            usable=info.has_private_key,
            extractor="x509",
            note=no_key,
        )
        for pw in info.cracked_passwords
    ]
    if info.no_password_required:
        creds.append(
            Credential(
                type="certificate-password",
                secret="",
                usable=True,
                extractor="x509",
                note="no password required",
            )
        )
    if info.password_blank:
        creds.append(
            Credential(
                type="certificate-password",
                secret="",
                usable=info.has_private_key,
                extractor="x509",
                note="blank password" + (f"; {no_key}" if no_key else ""),
            )
        )
    return creds


def extract_credentials(
    finding: Finding, extractors: Iterable[Extractor]
) -> tuple[Credential, ...]:
    """Return the deduplicated credentials in *finding* (file findings only)."""
    if not isinstance(finding, FileResult):
        return ()
    certificate = _x509_credentials(finding)
    texts = extraction_texts(finding)
    ext = finding.effective_extension
    interpolates = ext in _INTERPOLATING_EXTS
    candidates = [
        cand
        for ex in extractors
        if ext not in ex.exclude_keys
        for i, text in enumerate(texts)
        for cand in _candidates(ex, text, i, interpolates=interpolates)
    ]
    return (*certificate, *_dedupe(candidates))
