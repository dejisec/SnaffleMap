"""Status messages, and making untrusted text safe for a terminal."""

from __future__ import annotations

import os
import re
from typing import IO, Any

import click

UNPRINTABLE = re.compile("[\x00-\x1f\x7f-\x9f\ud800-\udfff]")
SURROGATE = re.compile("[\ud800-\udfff]")
_NAMED_ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _escape_char(match: re.Match[str]) -> str:
    c = match.group()
    if c in _NAMED_ESCAPES:
        return _NAMED_ESCAPES[c]
    return f"\\x{ord(c):02x}" if ord(c) < 0x100 else f"\\u{ord(c):04x}"


def safe(text: str) -> str:
    """*text* with C0/C1 control characters and lone surrogates escaped: finding
    paths and log text are attacker-influenced, and a raw ESC sequence could
    retitle, clear or rewrite the operator's terminal.
    """
    return UNPRINTABLE.sub(_escape_char, text)


def colour() -> bool | None:
    """What click's ``color`` should be: off with ``NO_COLOR`` (https://no-color.org),
    else decided by whether the output is a terminal.
    """
    return False if os.environ.get("NO_COLOR") else None


class CommandError(click.ClickException):
    """*cause* as the command shows it: control characters escaped, the prefix
    coloured, and for a usage error where to find help.
    """

    def __init__(self, cause: click.ClickException) -> None:
        super().__init__(cause.format_message())
        self.exit_code = cause.exit_code
        self.ctx = cause.ctx if isinstance(cause, click.UsageError) else None

    def show(self, file: IO[Any] | None = None) -> None:
        # Our own messages indent every line after the first (a query with its caret, a
        # sidecar's problems). Any other newline is from a name, and could forge a line.
        text = "\n".join(safe(line) for line in re.split(r"\n(?=  )", self.message))
        lines = [f"{click.style('Error:', fg='red', bold=True)} {text}"]
        if self.ctx is not None:
            lines.insert(0, f"{self.ctx.get_usage()}\n")
            lines.append("\nRun 'snafflemap -h' for help.")
        click.echo("\n".join(lines), file=file, err=file is None, color=colour())


class Console:
    """Status messages on standard error, silenced by ``-q``.

    :meth:`warn` and :meth:`detail` escape control characters (:func:`safe`);
    :meth:`info` callers escape the parts that come from inputs.
    """

    def __init__(self, *, quiet: bool, verbose: bool) -> None:
        self.quiet = quiet
        self.verbose = verbose

    def info(self, message: str) -> None:
        if not self.quiet:
            click.echo(message, err=True)

    def warn(self, message: str) -> None:
        self.info(f"{click.style('Warning:', fg='yellow')} {safe(message)}")

    def detail(self, message: str) -> None:
        if self.verbose and not self.quiet:
            click.echo(safe(message), err=True)
