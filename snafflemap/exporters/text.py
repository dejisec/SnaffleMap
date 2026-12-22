"""How sizes, dates, permissions and untrusted text are written."""

from __future__ import annotations

import math
import re
from datetime import UTC, datetime

from snafflemap.models import FileResult, Finding, ShareResult

#: From BytesToString (SnaffleRunner.cs:520).
_SIZE_SUFFIXES = ("B", "kB", "MB", "GB", "TB", "PB", "EB")


def human_size(size: int) -> str:
    """*size* bytes as Snaffler's plain output prints it: a port of ``BytesToString``
    (SnaffleRunner.cs:518-527, identical in SnaffCon.cs:501-510).

    The unit is ``floor(Math.Log(bytes, 1024))`` (``Log(a) / Log(1024)``, as .NET
    computes it), the value is ``Math.Round(x, 1)`` with .NET's default half-to-even
    rounding (scale by 10, round, divide back), and a whole value prints without a
    decimal: ``0B``, ``1kB``, ``1.2kB`` for 1280 (1.25 rounds to even), ``1024kB`` for
    1048575 (Snaffler does not promote a value that rounds up to 1024). Snaffler prints
    the decimal in the current culture; SnaffleMap always writes ``.``.
    """
    if size == 0:
        return "0" + _SIZE_SUFFIXES[0]
    magnitude = abs(size)
    place = min(
        math.floor(math.log(float(magnitude)) / math.log(1024.0)),
        len(_SIZE_SUFFIXES) - 1,
    )
    num = round(float(magnitude) / math.pow(1024.0, place) * 10.0) / 10.0
    if size < 0:
        num = -num
    # With at most 4 integer digits and one decimal, .NET's 15-digit "G"
    # formatting and Python's shortest repr print the same text.
    text = str(int(num)) if num == int(num) else repr(num)
    return text + _SIZE_SUFFIXES[place]


def snaffler_utc(value: datetime | None) -> str:
    """*value* in UTC as Snaffler's ``{0:u}`` format writes it (``2025-06-01
    13:00:00Z``, SnaffleRunner.cs:64-77), ``""`` for none.
    """
    if value is None:
        return ""
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%SZ")


def iso_utc(value: datetime | None) -> str:
    """*value* in UTC as ISO 8601 with a ``Z`` (``2025-06-01T13:00:00Z``; fractional
    seconds only when there are any), ``""`` for none.
    """
    if value is None:
        return ""
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def sheet_utc(value: datetime | None) -> str:
    """*value* in UTC as ``2025-06-01 13:00:00``, which Excel, LibreOffice and pandas
    read as a date and time (ISO 8601's ``T``/``Z`` stays text); ``""`` for none.
    """
    if value is None:
        return ""
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")


#: C0 controls, DEL, C1 controls, line and paragraph separators, bidi
#: embedding/override/isolate marks and lone surrogates (an undecodable file
#: name): a terminal or viewer would act on them, break the line or reorder the
#: text.
_INVISIBLE = re.compile(
    "[\x00-\x1f\x7f-\x9f\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069"
    "\ud800-\udfff]"
)
_NAMED = {"\t": "\\t", "\n": "\\n", "\r": "\\r"}


def _escape(char: str) -> str:
    code = ord(char)
    if char in _NAMED:
        return _NAMED[char]
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"


def visible(text: str, *, keep: str = "") -> str:
    """*text* with invisible characters written as escapes: ``\\t``, ``\\n`` and
    ``\\r`` for tabs and line breaks, ``\\xNN``/``\\uNNNN`` for the rest.
    Characters in *keep* (e.g. ``"\\n"`` inside an HTML ``<pre>``) are left alone.
    Backslashes are not doubled, so Windows paths stay readable and a literal
    ``\\n`` already in a Snaffler context reads the same as a line break.
    """
    return _INVISIBLE.sub(
        lambda m: m.group() if m.group() in keep else _escape(m.group()), text
    )


#: What a spreadsheet (Excel, LibreOffice, Google Sheets) reads as the start of
#: a formula or DDE call, full-width forms included (OWASP "CSV Injection").
_FORMULA_START = frozenset("=+-@\t\r\uff1d\uff0b\uff0d\uff20")
#: Control characters CSV consumers choke on (NUL) or hide. TAB, LF and CR are
#: kept: RFC 4180 quoting carries them.
_CSV_CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def csv_safe(text: str, *, formulas: bool = True) -> str:
    """*text* as a CSV cell a spreadsheet will not evaluate.

    A cell starting with ``=``, ``+``, ``-``, ``@``, TAB or CR (or a full-width
    ``＝＋－＠``) gets a leading ``'``, which spreadsheets take as "text" and do not
    display. This also keeps Snaffler's own rule patterns (``-SecureString``,
    ``-----BEGIN ...``) from turning into ``#NAME?``. Other invisible characters are
    written as escapes (:func:`visible`): a right-to-left override would show
    ``evil<U+202E>txt.exe`` as ``evilexe.txt``.

    ``formulas=False`` (``--csv-raw``) does neither and is safe only for data tools,
    never a spreadsheet. C0 controls and DEL are written as ``\\xNN`` either way.
    """
    if not formulas:
        return _CSV_CONTROL.sub(lambda m: _escape(m.group()), text)
    text = visible(text, keep="\t\n\r")
    return "'" + text if text[:1] in _FORMULA_START else text


def perms(finding: Finding) -> str:
    """The permission letters to show for *finding*.

    Snaffler assesses only CanRead for files (FileResult.cs:22-31, the ACL check is
    commented out), so a file shows ``R`` or nothing whatever the input claims. Shares
    show the letters Snaffler printed (SnaffleRunner.cs:381-393); directories have none.
    """
    if isinstance(finding, FileResult):
        return "R" if finding.can_read else ""
    if isinstance(finding, ShareResult):
        return finding.rw_flags
    return ""
