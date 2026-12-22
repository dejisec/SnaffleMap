"""The line format of Snaffler's text logs.

Every record is ``[DOMAIN\\user@HOST]SEP{date:u}SEP[Tag]SEP`` followed by a
message (Snaffler/SnaffleRunner.cs:271-302). ``SEP`` is ``Options.Separator``: a
space by default, a tab with ``-y``, or any single character from a TOML config
(Snaffler/Config.cs:270-277). :mod:`snafflemap.input.grammar` reads the messages of
results.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache

from snafflemap.input.common import parse_utc

U_DATE = r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\dZ"

RESULT_TAGS = frozenset({"File", "Share", "Dir"})
#: From SnaffleRunner.cs:273-302; Invoke-Scramble builds write ``Debug`` for
#: ``Degub``.
LOG_TAGS = frozenset({"Info", "Error", "Fatal", "Trace", "Degub", "Debug"})

#: PrintBanner (SnaffleRunner.cs:547-557), written to the console only by
#: upstream builds; compared without trailing blanks.
BANNER_LINES = frozenset(
    line.rstrip()
    for line in (
        " .::::::.:::.    :::.  :::.    .-:::::'.-:::::':::    .,:::::: :::::::..",
        ";;;`    ``;;;;,  `;;;  ;;`;;   ;;;'''' ;;;'''' ;;;    ;;;;'''' ;;;;``;;;;",
        "'[==/[[[[, [[[[[. '[[ ,[[ '[[, [[[,,== [[[,,== [[[     [[cccc   [[[,/[[['",
        "  '''    $ $$$ 'Y$c$$c$$$cc$$$c`$$$'`` `$$$'`` $$'     $$\"\"   $$$$$$c",
        " 88b    dP 888    Y88 888   888,888     888   o88oo,.__888oo,__ 888b '88bo,",
        "  'YMmMY'  MMM     YM YMM   ''` 'MM,    'MM,  ''''YUMMM''''YUMMMMMMM   'W'",
        "                         by l0ss and Sh3r4 - github.com/SnaffCon/Snaffler",
    )
)
#: Printed to the console after every run (Snaffler/Snaffler.cs:11).
CONSOLE_EXIT_LINE = "I snaffled 'til the snafflin was done."


@dataclass(frozen=True, slots=True)
class Record:
    """One ``[who]SEP{date:u}SEP[Tag]SEP`` record and its message body."""

    scanner: str
    separator: str
    when: datetime
    tag: str
    body: str


@lru_cache(maxsize=16)
def _prefix_regex(separator: str | None) -> re.Pattern[str]:
    sep = r"[^\r\n]" if separator is None else re.escape(separator)
    return re.compile(
        rf"\[(?P<who>[^\]\r\n]*)\](?P<sep>{sep})(?P<when>{U_DATE})(?P=sep)"
        rf"\[(?P<tag>\w+)\](?:(?P=sep)|\Z)"
    )


#: A line opening like this but not a record was cut short (a killed run, a
#: copy taken mid-write) or uses another separator than ``--separator``, and is
#: no continuation line.
PREFIX_START = re.compile(r"\[[^\]\r\n]*\][^\r\n]\d{4}-\d\d-\d\d")


def parse_record(line: str, separator: str | None = None) -> Record | None:
    """The record at the start of *line*, or ``None``.

    The separator is read from the prefix unless *separator* fixes it.
    """
    found = _prefix_regex(separator).match(line)
    if found is None:
        return None
    return Record(
        scanner=found["who"],
        separator=found["sep"],
        when=parse_utc(found["when"]),
        tag=found["tag"],
        body=line[found.end() :],
    )
