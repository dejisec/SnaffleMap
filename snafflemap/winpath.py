"""Windows paths as Snaffler reports them: normalising, splitting, and the keys that
identify a location across runs.
"""

from __future__ import annotations

import ipaddress
import re

_DEVICE_UNC_PREFIXES = ("\\\\?\\unc\\", "\\\\.\\unc\\")
_DEVICE_PREFIXES = ("\\\\?\\", "\\\\.\\")
_REPEATED_BACKSLASHES = re.compile(r"\\{2,}")


def _normalise(path: str) -> str:
    """Return *path* with ``/`` as ``\\``, Win32 device prefixes removed and repeated
    separators collapsed (the leading ``\\\\`` of a UNC path is kept).

    ``\\\\?\\UNC\\host\\share`` and ``\\\\.\\UNC\\host\\share`` become
    ``\\\\host\\share``; ``\\\\?\\C:\\dir`` becomes ``C:\\dir``.
    """
    p = path.replace("/", "\\")
    if p[:8].casefold() in _DEVICE_UNC_PREFIXES:
        p = "\\\\" + p[8:]
    elif p.startswith(_DEVICE_PREFIXES):
        p = p[4:]
    if p.startswith("\\\\"):
        return "\\\\" + _REPEATED_BACKSLASHES.sub(r"\\", p.lstrip("\\"))
    return _REPEATED_BACKSLASHES.sub(r"\\", p)


def split_unc(path: str) -> tuple[str, str, str]:
    """Split *path* into ``(host, share, remainder)``.

    Local paths (``C:\\...``, as produced by ``snaffler -i``) have no host or share;
    their remainder is the whole normalised path.
    """
    p = _normalise(path)
    if not p.startswith("\\\\"):
        return "", "", p
    host, _, rest = p[2:].partition("\\")
    share, _, rest = rest.partition("\\")
    return host, share, rest


def canonical_path(path: str) -> str:
    """Case-folded, separator-normalised form of a Windows path.

    Snaffler keeps whatever spelling discovery handed it (AD dNSHostName, ``-n`` input
    or a DFS namespace; SnaffCore/ActiveDirectory/AdData.cs).
    """
    return _normalise(path).rstrip("\\").casefold()


def _components(path: str) -> list[str]:
    return _normalise(path).rstrip("\\").split("\\")


def dfs_resolve(path: str, namespace: str, target: str) -> str | None:
    """*path* with its DFS *namespace* prefix replaced by *target*, or ``None`` when
    *path* does not lie under *namespace*.

    Snaffler reaches a DFS-backed share through its namespace path
    (``\\\\<domain>\\<DFSFolderPath>``) instead of the file server's
    ``\\\\server\\share`` (AdData.cs:183-214, ShareFinder.cs:131-147). The comparison is
    per component and case-insensitive.
    """
    parts = _components(path)
    prefix = _components(namespace)
    if len(parts) < len(prefix) or [p.casefold() for p in parts[: len(prefix)]] != [
        p.casefold() for p in prefix
    ]:
        return None
    return "\\".join([_normalise(target).rstrip("\\"), *parts[len(prefix) :]])


def _is_ip_literal(host: str) -> bool:
    """An IPv4/IPv6 address, or a Windows ``*.ipv6-literal.net`` UNC name."""
    if host.casefold().endswith(".ipv6-literal.net"):
        return True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _dns_domain(host: str) -> str:
    """The AD DNS domain a SYSVOL/NETLOGON host is taken to belong to.

    ShareFinder targets are computer ``dNSHostName`` values
    (SnaffCore/ActiveDirectory/AdData.cs:292-295), ``<dc>.<domain>``, so the first label
    is dropped (``dc01.corp.local`` -> ``corp.local``). A two-label host is the domain
    itself (``\\\\corp.local\\NETLOGON`` given to ``snaffler -i``). Short names and IP
    literals are returned unchanged.

    A domain-name host of three or more labels cannot be told apart from a DC of the
    parent domain: ``\\\\child.corp.local\\NETLOGON`` is keyed as ``corp.local``.
    """
    if _is_ip_literal(host):
        return host
    suffix = host.partition(".")[2]
    return suffix if "." in suffix else host


def scanner_host(scanner: str | None) -> str:
    """HOST of a ``DOMAIN\\user@HOST`` scanner identity (SnaffleRunner.cs:31-39),
    ``""`` when unknown.
    """
    if not scanner:
        return ""
    _, at, host = scanner.rpartition("@")
    return host if at else ""


_REPLICATED_SHARES = frozenset({"sysvol", "netlogon"})


def location_key(path: str, scan_host: str = "") -> str:
    """Replica- and machine-aware canonical key for a share, directory or file.

    Snaffler walks only the first SYSVOL and the first NETLOGON replica it enumerates
    and reports no share record for any other DC's copy (ShareFinder.cs:51-72, 90-205);
    which DC wins is a race. Keying those shares by domain instead of host keeps the
    same replicated share, directory or file one finding across runs:

    * ``\\\\dc01\\SYSVOL\\corp.local\\x`` -> ``sysvol:corp.local\\x`` (the remainder
      already starts with the domain);
    * ``\\\\dc01.corp.local\\NETLOGON\\x`` -> ``netlogon:corp.local\\x`` and
      ``\\\\dc01.corp.local\\SYSVOL`` -> ``sysvol:corp.local`` (domain per
      :func:`_dns_domain`).

    A local path (``snaffler -i C:\\...``) lives on the machine Snaffler ran on, so
    *scan_host* is part of its key: ``local:web01|c:\\inetpub\\web.config``. Without one
    the bare path is used.
    """
    canon = canonical_path(path)
    host, share, rest = split_unc(canon)
    if not host:
        return f"local:{scan_host.casefold()}|{canon}" if scan_host else canon
    if share == "sysvol" and rest:
        return f"sysvol:{rest}"
    if share in _REPLICATED_SHARES:
        root = f"{share}:{_dns_domain(host)}"
        return f"{root}\\{rest}" if rest else root
    return canon


def last_component(path: str) -> str:
    return _normalise(path).rstrip("\\").rpartition("\\")[2]


def dotnet_extension(name: str) -> str:
    """Port of .NET ``Path.GetExtension`` for a file name.

    The extension runs from the last ``.`` to the end, scanning back no further than a
    ``:`` volume separator. A leading-dot name (``.env``) is all extension; a trailing
    ``.`` or no dot gives ``""``.
    """
    tail = name.rpartition(":")[2]
    dot = tail.rfind(".")
    return tail[dot:] if 0 <= dot < len(tail) - 1 else ""
