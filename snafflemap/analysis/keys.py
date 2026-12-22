"""Recognise private-key text in a decoded context and tell whether it is encrypted.

KeepInlinePrivateKey matches ``-----BEGIN( RSA| OPENSSH| DSA| EC| PGP)? PRIVATE KEY(
BLOCK)?-----`` and Snaffler reports a window around the header
(TextClassifier.cs:75-110): the header and the start of the body, or the whole key for a
file under 400 characters. In TSV/plain output the newlines of a raw (short-file)
context are the two characters ``\\n`` (SnaffleRunner.cs:454), so line breaks are
matched in both forms.

Encryption is visible without the passphrase: PKCS#1/SEC1 PEM keys carry a ``Proc-Type:
4,ENCRYPTED`` header and name the cipher in ``DEK-Info: <cipher>,<iv>``, PKCS#8 says
``ENCRYPTED PRIVATE KEY``, an ``openssh-key-v1`` blob names its cipher right after the
magic (``none`` when unencrypted), and a PuTTY key file has an ``Encryption:`` line.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

_BR = r"(?:\\r\\n|\\n|\\r|\r\n|\n|\r)"
_GAP = r"(?:" + _BR + r"|[ \t])"

#: Groups ``label``, ``headers``, ``secret`` (the base64 body as it appears in
#: the text) and ``end`` (set when the END line is seen).
PEM_PRIVATE_KEY_REGEX = (
    r"-----BEGIN (?P<label>(?:RSA |DSA |EC |OPENSSH |ENCRYPTED |PGP )?"
    r"PRIVATE KEY(?: BLOCK)?)-----"
    r"(?P<headers>(?:" + _BR + r"[A-Za-z][A-Za-z0-9-]*: [^\r\n\\]*)*)" + _GAP + r"*"
    r"(?P<secret>[A-Za-z0-9+/=]{16,}(?:" + _GAP + r"+[A-Za-z0-9+/=]+)*)"
    r"(?P<end>" + _GAP + r"*-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----)?"
)
_PEM = re.compile(PEM_PRIVATE_KEY_REGEX, re.IGNORECASE)
_PEM_HEADER = re.compile(
    r"-----BEGIN (?P<label>(?:RSA |DSA |EC |OPENSSH |ENCRYPTED |PGP )?"
    r"PRIVATE KEY(?: BLOCK)?)-----",
    re.IGNORECASE,
)
_PPK = re.compile(
    r"PuTTY-User-Key-File-(?P<version>\d+): [^\r\n\\]+"
    + _BR
    + r"Encryption: (?P<enc>[\w-]+)",
    re.IGNORECASE,
)
_GAP_RE = re.compile(_GAP)
_DEK_INFO = re.compile(r"DEK-Info: (?P<cipher>[A-Za-z0-9-]+)", re.IGNORECASE)
_OPENSSH_MAGIC = b"openssh-key-v1\x00"


@dataclass(frozen=True, kw_only=True)
class KeyInfo:
    """A private key seen in decoded text.

    *encrypted* is ``None`` when the text does not say (e.g. a PGP block, or a body cut
    off before the cipher name). *complete* is ``True`` when the whole block, END line
    included, is in the text. *cipher* is the upper-case ``DEK-Info`` cipher, when
    visible.
    """

    kind: str
    encrypted: bool | None
    complete: bool
    cipher: str | None = None

    @property
    def description(self) -> str:
        state = {True: "encrypted", False: "not encrypted", None: "encryption unknown"}
        return f"{self.kind} private key, {state[self.encrypted]}"


def _openssh_encrypted(body: str) -> bool | None:
    """Reads the cipher of an ``openssh-key-v1`` blob: magic, then a length-prefixed
    cipher name (``none`` for an unencrypted key).
    """
    b64 = _GAP_RE.sub("", body)
    usable = len(b64) - len(b64) % 4
    try:
        blob = base64.b64decode(b64[:usable], validate=True)
    except binascii.Error:
        return None
    if not blob.startswith(_OPENSSH_MAGIC):
        return None
    head = blob[len(_OPENSSH_MAGIC) :]
    if len(head) < 4:
        return None
    length = int.from_bytes(head[:4], "big")
    cipher = head[4 : 4 + length]
    if len(cipher) < length:
        return None
    return cipher != b"none"


def pem_key_info(label: str, headers: str, body: str | None, complete: bool) -> KeyInfo:
    upper = label.upper()
    kind = {
        "RSA PRIVATE KEY": "RSA",
        "DSA PRIVATE KEY": "DSA",
        "EC PRIVATE KEY": "EC",
        "OPENSSH PRIVATE KEY": "OpenSSH",
        "ENCRYPTED PRIVATE KEY": "PKCS#8",
        "PRIVATE KEY": "PKCS#8",
        "PGP PRIVATE KEY BLOCK": "PGP",
    }.get(upper, upper.title())
    encrypted: bool | None
    dek = _DEK_INFO.search(headers)
    cipher = dek["cipher"].upper() if dek else None
    if upper == "ENCRYPTED PRIVATE KEY" or "ENCRYPTED" in headers.upper():
        encrypted = True
    elif upper == "OPENSSH PRIVATE KEY":
        encrypted = _openssh_encrypted(body) if body else None
    elif upper == "PGP PRIVATE KEY BLOCK" or not body:
        encrypted = None
    else:
        # PKCS#1 / SEC1 / unencrypted PKCS#8: no Proc-Type header before the body.
        encrypted = False
    return KeyInfo(kind=kind, encrypted=encrypted, complete=complete, cipher=cipher)


def inspect_key(text: str) -> KeyInfo | None:
    """The first private key (PEM or PuTTY) visible in *text*, if any."""
    if m := _PEM.search(text):
        return pem_key_info(m["label"], m["headers"], m["secret"], m["end"] is not None)
    if m := _PEM_HEADER.search(text):
        return pem_key_info(m["label"], "", None, False)
    if m := _PPK.search(text):
        return KeyInfo(
            kind=f"PuTTY v{m['version']}",
            encrypted=m["enc"].lower() != "none",
            complete=False,
        )
    return None
