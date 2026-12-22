"""Parser for the x509 check results Snaffler reports for certificate files.

RelayCertByExtension (``.pem .der .pfx .pk12 .p12 .pkcs12``) has MatchAction
CheckForKeys. Snaffler then runs ``x509Match`` and reports the file whatever it finds
(``x509MatchReason.Count >= 0`` is always true), with ``MatchedStrings = [""]`` and the
reasons joined with ``","`` as the context
(SnaffCore/Classifiers/FileClassifier.cs:159-181). ``x509Match``
(FileClassifier.cs:299-435) emits, in order:

1. ``PasswordBlank`` / ``PasswordCracked: <pw>`` for each guess that opened the file
   (Options.CertPasswords plus the file name without extension), or
   ``HasPassword,LookNearbyFor.txtFiles`` when none did. The password is free text and
   may contain commas.
2. If the certificate has a private key: ``HasPrivateKey``, ``NoPasswordRequired`` (when
   it opened without a password), ``Subject:<DN>``, then per extension ``IsCACert``
   (Basic Constraints CA), the KeyUsage flags (``"DigitalSignature, KeyEncipherment"``),
   the EKU friendly names joined with ``|`` and the SAN text (``"DNS Name=a, DNS
   Name=b"``), then ``Expiry:<date>`` and ``Issuer:<DN>``.

DNs, key usages and SANs contain ``", "``, and ``X500DistinguishedName.Name``
double-quotes an RDN value with special characters (``O="Acme,Inc"``), so the text
cannot be split on commas. EKUs are listed only when the certificate has the extension
(FileClassifier.cs:409-421); a certificate without one is valid for any purpose. An
empty result is ambiguous: a certificate without a private key, a PEM Snaffler could not
read (it only understands ``BEGIN CERTIFICATE`` + ``BEGIN RSA PRIVATE KEY``,
Certificate.cs:127-153) or any other error (FileClassifier.cs:374-377).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

#: EKU friendly names that let a certificate authenticate a principal (PKINIT /
#: Schannel), the precondition for ``certipy auth``. No EKU at all does too
#: (any purpose, "Certified Pre-Owned" ESC2).
CLIENT_AUTH_EKUS: frozenset[str] = frozenset(
    {"Client Authentication", "Smart Card Logon", "Any Purpose"}
)

#: ``X509KeyUsageFlags`` member names (System.Security.Cryptography.X509Certificates).
_KEY_USAGE_FLAGS = frozenset(
    {
        "None",
        "EncipherOnly",
        "CrlSign",
        "KeyCertSign",
        "KeyAgreement",
        "DataEncipherment",
        "KeyEncipherment",
        "NonRepudiation",
        "DigitalSignature",
        "DecipherOnly",
    }
)
#: Prefixes of ``AsnEncodedData.Format(false)`` for a Subject Alternative Name.
_SAN_PREFIXES = (
    "DNS Name=",
    "Other Name:",
    "RFC822 Name=",
    "URL=",
    "IP Address=",
    "Directory Address:",
    "Registered ID=",
)

# A password token ends where the next reason token starts.
_NEXT = r"(?=,(?:PasswordBlank(?:,|$)|PasswordCracked: |HasPrivateKey(?:,|$))|$)"
_PASSWORD_BLANK = re.compile(r"PasswordBlank" + _NEXT)
_PASSWORD_CRACKED = re.compile(r"PasswordCracked: (?P<pw>.*?)" + _NEXT, re.DOTALL)
_HAS_PASSWORD = "HasPassword,LookNearbyFor.txtFiles"
_KEY_SECTION = re.compile(
    r"HasPrivateKey(?P<npr>,NoPasswordRequired)?,Subject:(?P<body>.*)"
    r",Expiry:(?P<expiry>[^,]*),Issuer:(?P<issuer>.*)\Z",
    re.DOTALL,
)
# Items are joined with a bare ","; ", " and a "," inside quotes belong to the
# item. An unbalanced quote is a plain char.
_ITEM = re.compile(r'(?:"[^"]*"|, |[^,"]|")*')


def _split_items(body: str) -> list[str]:
    items = []
    pos = 0
    while True:
        m = _ITEM.match(body, pos)
        assert m is not None  # the pattern matches the empty string
        items.append(m.group())
        if m.end() >= len(body):
            return items
        pos = m.end() + 1


@dataclass(frozen=True, kw_only=True)
class CertInfo:
    """What Snaffler's x509 check established about one certificate file.

    *unparsed* holds any text that did not fit the reason grammar.
    """

    reasons: str
    has_password: bool = False
    password_blank: bool = False
    cracked_passwords: tuple[str, ...] = ()
    has_private_key: bool = False
    no_password_required: bool = False
    subject: str | None = None
    issuer: str | None = None
    expiry: str | None = None
    is_ca: bool = False
    key_usage: str | None = None
    ekus: tuple[str, ...] = ()
    san: tuple[str, ...] = ()
    unparsed: str = ""

    @property
    def empty(self) -> bool:
        return not self.reasons

    @property
    def opened(self) -> bool:
        """No password, a blank one or a cracked one."""
        return (
            self.no_password_required
            or self.password_blank
            or bool(self.cracked_passwords)
        )

    @property
    def client_auth(self) -> bool:
        """The key can authenticate its subject: a client-auth EKU, or a private key
        whose certificate has no EKU extension (any purpose).
        """
        if self.has_private_key and not self.ekus:
            return True
        return any(eku in CLIENT_AUTH_EKUS for eku in self.ekus)


def parse_reasons(reasons: str) -> CertInfo:
    if not reasons:
        return CertInfo(reasons=reasons)
    if reasons == _HAS_PASSWORD:
        return CertInfo(reasons=reasons, has_password=True)

    pos = 0
    blank = False
    cracked: list[str] = []
    while pos < len(reasons):
        if m := _PASSWORD_BLANK.match(reasons, pos):
            blank = True
        elif m := _PASSWORD_CRACKED.match(reasons, pos):
            if m["pw"] not in cracked:
                cracked.append(m["pw"])
        else:
            break
        pos = m.end() + 1
    rest = reasons[pos:]

    key = _KEY_SECTION.match(rest)
    if key is None:
        return CertInfo(
            reasons=reasons,
            password_blank=blank,
            cracked_passwords=tuple(cracked),
            unparsed=rest,
        )
    subject, *items = _split_items(key["body"])
    ekus: list[str] = []
    san: list[str] = []
    key_usage: str | None = None
    is_ca = False
    for item in items:
        if item == "IsCACert":
            is_ca = True
        elif item.startswith(_SAN_PREFIXES):
            san.append(item)
        elif set(item.split(", ")) <= _KEY_USAGE_FLAGS:
            key_usage = item
        else:
            ekus.extend(e for e in item.split("|") if e)
    return CertInfo(
        reasons=reasons,
        password_blank=blank,
        cracked_passwords=tuple(cracked),
        has_private_key=True,
        no_password_required=key["npr"] is not None,
        subject=subject,
        issuer=key["issuer"],
        expiry=key["expiry"],
        is_ca=is_ca,
        key_usage=key_usage,
        ekus=tuple(ekus),
        san=tuple(san),
    )
