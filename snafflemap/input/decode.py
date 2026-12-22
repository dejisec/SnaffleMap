"""Reading an input's bytes once and choosing its text encoding.

Snaffler's ``-o`` log is written by an NLog 4.7 FileTarget created without an Encoding,
so it uses ``Encoding.Default``: the machine's ANSI code page on .NET Framework 4.5.1
(Snaffler/Snaffler.csproj:11, :109-111; SnaffleRunner.cs:157; the ``encoding`` variable
at SnaffleRunner.cs:83 is never used). A clean ``-t json`` run is rewritten as UTF-8 by
FixJSONOutput (SnaffleRunner.cs:583-608). Windows PowerShell 5.1 redirection of console
output writes UTF-16LE with a BOM, and ``cmd.exe`` redirection the OEM code page.
"""

from __future__ import annotations

import codecs
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

from snafflemap.input.common import ParseError
from snafflemap.text import plural

STDIN_LABEL = "<stdin>"
#: Encoding.Default on Western Windows.
DEFAULT_FALLBACK = "cp1252"

_BOMS = (
    (codecs.BOM_UTF8, "utf-8"),
    (codecs.BOM_UTF16_LE, "utf-16-le"),
    (codecs.BOM_UTF16_BE, "utf-16-be"),
)
_SNIFF_BYTES = 4096
_NON_ASCII = re.compile(rb"[\x80-\xff]")


@dataclass(frozen=True, slots=True)
class DecodedInput:
    """The text of one input and how it was obtained.

    *fallback* is ``True`` when the bytes were not UTF-8/UTF-16 and a legacy
    code page had to be assumed; *damaged* when bytes of a UTF-16 or BOM'd
    input could not be decoded and were replaced with U+FFFD.
    """

    text: str
    encoding: str
    fallback: bool
    warnings: tuple[str, ...]
    damaged: bool = False


def source_label(source: str | os.PathLike[str]) -> str:
    text = os.fspath(source)
    return STDIN_LABEL if text == "-" else text


def read_input(source: str | os.PathLike[str]) -> bytes:
    """All bytes of *source* (``-`` is standard input), read through a single open:
    pipes, FIFOs and ``/dev/fd`` paths cannot be reopened or rewound.
    """
    if os.fspath(source) == "-":
        return sys.stdin.buffer.read()
    try:
        return Path(source).read_bytes()
    except OSError as exc:
        raise ParseError(f"{source}: cannot read input: {exc.strerror or exc}") from exc


def check_encoding(name: str) -> str:
    """The canonical codec name for *name*; ``ValueError`` if unknown."""
    try:
        return codecs.lookup(name).name
    except LookupError:
        raise ValueError(f"unknown encoding {name!r}") from None


def _utf16_by_nuls(sample: bytes) -> str | None:
    """``utf-16-le``/``-be`` when NUL bytes sit in every other position.

    Snaffler text is mostly ASCII, so UTF-16 without a BOM shows as NULs at odd (LE) or
    even (BE) offsets.
    """
    sample = sample[: len(sample) - len(sample) % 2]
    if len(sample) < 4:
        return None
    half = len(sample) // 2
    even_nuls = sample[0::2].count(0)
    odd_nuls = sample[1::2].count(0)
    if odd_nuls > half * 0.3 and even_nuls < half * 0.05:
        return "utf-16-le"
    if even_nuls > half * 0.3 and odd_nuls < half * 0.05:
        return "utf-16-be"
    return None


def _line_of(data: bytes, offset: int) -> int:
    return data.count(b"\n", 0, offset) + 1


def decode_input(data: bytes, *, fallback: str = DEFAULT_FALLBACK) -> DecodedInput:
    """Decode *data*, choosing the encoding once for the whole input.

    Order: a BOM; UTF-16 recognised by its NUL pattern; strict UTF-8; the *fallback*
    code page (``--encoding``); latin-1, which maps every byte. A BOM'd or NUL-patterned
    input that is not valid in its encoding is decoded with replacement characters.
    Every fallback and replacement is warned.

    An input whose lines before the first invalid byte hold valid non-ASCII UTF-8 mixes
    encodings: a finished ``-t json`` log, rewritten as UTF-8, that a later run appended
    ANSI text to. It is decoded line by line, UTF-8 where valid and *fallback*
    elsewhere.
    """
    warnings: list[str] = []
    for bom, name in _BOMS:
        if data.startswith(bom):
            return _decode_declared(data[len(bom) :], name, "byte-order mark", warnings)
    sniffed = _utf16_by_nuls(data[:_SNIFF_BYTES])
    if sniffed is not None:
        return _decode_declared(data, sniffed, "NUL byte pattern", warnings)
    try:
        return DecodedInput(data.decode("utf-8"), "utf-8", False, ())
    except UnicodeDecodeError as exc:
        bad = exc.start
    head = data.rfind(b"\n", 0, bad) + 1
    if _NON_ASCII.search(data, 0, head):
        mixed = _decode_lines(data, fallback)
        if mixed is not None:
            return mixed
    try:
        text = data.decode(fallback)
        encoding = check_encoding(fallback)
    except UnicodeDecodeError as exc:
        warnings.append(
            f"not valid UTF-8 or {fallback} (undecodable byte 0x{data[exc.start]:02x} "
            f"on line {_line_of(data, exc.start)}); decoded as latin-1, so non-ASCII "
            "text may be wrong: pass the code page of the machine Snaffler ran on "
            "with --encoding"
        )
        return DecodedInput(data.decode("latin-1"), "latin-1", True, tuple(warnings))
    warnings.append(
        f"not valid UTF-8 (byte 0x{data[bad]:02x} on line {_line_of(data, bad)}); "
        f"decoded as {encoding}. Snaffler writes -o logs in the Windows ANSI code "
        "page: pass --encoding if that machine used another one (e.g. cp1251, cp932)"
    )
    return DecodedInput(text, encoding, True, tuple(warnings))


def _decode_lines(data: bytes, fallback: str) -> DecodedInput | None:
    """*data* decoded per line: UTF-8 where valid, else *fallback*; ``None``
    when a line is valid in neither."""
    try:
        encoding = check_encoding(fallback)
    except ValueError:
        return None
    parts: list[str] = []
    legacy: list[int] = []
    for number, line in enumerate(data.split(b"\n"), 1):
        try:
            parts.append(line.decode("utf-8"))
        except UnicodeDecodeError:
            try:
                parts.append(line.decode(encoding))
            except UnicodeDecodeError:
                return None
            legacy.append(number)
    first = legacy[0]
    warning = (
        f"mixed encodings: {plural(len(legacy), 'line')} (the first on line "
        f"{first}) {'is' if len(legacy) == 1 else 'are'} not valid UTF-8 and "
        f"decoded as {encoding}, the rest as UTF-8 (a "
        "finished -t json log that a later Snaffler run appended to); pass "
        "--encoding if that machine used another code page"
    )
    return DecodedInput("\n".join(parts), f"utf-8+{encoding}", True, (warning,))


def _decode_declared(
    data: bytes, encoding: str, evidence: str, warnings: list[str]
) -> DecodedInput:
    try:
        return DecodedInput(data.decode(encoding), encoding, False, tuple(warnings))
    except UnicodeDecodeError as exc:
        text = data.decode(encoding, errors="replace")
        warnings.append(
            f"{encoding} ({evidence}) input holds undecodable bytes from offset "
            f"{exc.start}; {plural(text.count(chr(0xFFFD)), 'character')} replaced "
            "with U+FFFD"
        )
        return DecodedInput(text, encoding, False, tuple(warnings), damaged=True)
