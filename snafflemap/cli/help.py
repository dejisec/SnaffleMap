"""The help pages: ``-h`` with the common options, ``--help`` with all of them.

An option's text is declared once, with the option (:mod:`snafflemap.cli.command`);
this module has the text around the options and lays out both pages.
"""

from __future__ import annotations

import textwrap
from collections.abc import Iterable, Sequence
from typing import Any

import click

from snafflemap.cli.console import CommandError, colour
from snafflemap.exporters import FORMATS

EXIT_FAIL_ON = 3

OUTPUT = "Output"
FILTER = "Filter findings"
SORT = "Sort"
TRIAGE = "Triage and suppression"
DELTA = "Compare with an earlier run"
AUTOMATION = "Automation"
INPUT = "Reading input"
MESSAGES = "Messages and help"

#: In page order, each with a note for its heading.
SECTIONS: dict[str, str] = {
    OUTPUT: "",
    FILTER: "combined with AND",
    SORT: "",
    TRIAGE: "",
    DELTA: "",
    AUTOMATION: "",
    INPUT: "most logs need none of these",
    MESSAGES: "",
}

_SUMMARY = "Turn Snaffler logs into reports you can search, sort and share."

_INPUTS = (
    "INPUT_FILES can be plain, TSV (-y) or JSON (-t json) logs, console captures, or "
    "JSONL that SnaffleMap exported. Unfinished logs work too. Use '-' for standard "
    "input. Several inputs are merged, and the format is detected from the content."
)

_COMMON_EXAMPLES = (
    ("snafflemap snaffler.log", "Write snaffler.txt here"),
    ("snafflemap snaffler.log -f report -o out", "Build the interactive report"),
    ("snafflemap a.log b.json -f all -n corp", "Merge two logs into five formats"),
    (
        "snafflemap snaffler.log --query 'sev:>=red ext:.kdbx|.pfx'",
        "Only Black and Red .kdbx and .pfx",
    ),
)

_MORE_EXAMPLES = (
    (
        "snafflemap new.log --delta old.jsonl --delta-only new,escalated",
        "Only new or escalated findings",
    ),
    ("snafflemap snaffler.log --fail-on Black,Red -q", "Exit 3 on serious findings"),
)

_OUTPUT_NOTES = (
    "With --split, names become NAME-Black.txt and so on. A new run replaces files of "
    "the same name. For each format it writes, it also removes files left by a run with "
    "the other --split or --evidence-split setting. Files in other formats stay, "
    "including unredacted ones. --no-clobber stops instead of replacing or removing "
    "anything. SnaffleMap never overwrites a file it is reading."
)

_EXIT_CODES = (
    ("0", "Finished"),
    (
        "1",
        "Couldn't read, understand or write a file, an output would overwrite an "
        "input, or --no-clobber stopped the run",
    ),
    ("2", "Bad option, value or query, or a missing input file"),
    (str(EXIT_FAIL_ON), "--fail-on matched. Files were still written"),
)

_OPTION_COLUMN = 30
_EXAMPLE_COLUMN = 45
_MAX_WIDTH = 100
_DEFAULT = "[default: "
#: Defaults up to this length stay on one line.
_UNBROKEN = 28
_NBSP = "\xa0"


class HelpfulOption(click.Option):
    """An option that knows its place in the help.

    *section* is a key of :data:`SECTIONS`; *common* options are also on the ``-h``
    page, with *brief* as their text if given. *default_note* is the default as shown.
    *choices* are values worth a line each on the full page.
    """

    def __init__(
        self,
        *args: Any,
        section: str,
        common: bool = False,
        brief: str | None = None,
        default_note: str | None = None,
        choices: Sequence[tuple[str, str]] = (),
        **attrs: Any,
    ) -> None:
        super().__init__(*args, **attrs)
        self.section = section
        self.common = common
        self.brief = brief
        self.default_note = default_note
        self.choices = choices

    def row(self, *, short: bool) -> tuple[str, str]:
        """The option's names and text; long-only names are indented to line up."""
        names = ", ".join(sorted(self.opts, key=len))
        if names.startswith("--"):
            names = "    " + names
        if self.metavar:
            names += f" {self.metavar}"
        text = (self.brief if short else None) or self.help or ""
        if self.default_note:
            default = f"{_DEFAULT}{self.default_note}]"
            if len(default) <= _UNBROKEN:
                default = default.replace(" ", _NBSP)
            text += f"  {default}"
        return names, text


def _wrap(text: str, width: int) -> list[str]:
    """Lines of *text*, never broken inside an option name or path."""
    lines = textwrap.wrap(text, width, break_long_words=False, break_on_hyphens=False)
    return [line.replace(_NBSP, " ") for line in lines]


def _dim_default(lines: list[str]) -> list[str]:
    """*lines* with the closing ``[default: ...]`` dimmed, over a line break too."""
    text = "\n".join(lines)
    start = text.rfind(_DEFAULT.rstrip())
    if start < 0 or not text.endswith("]"):
        return lines
    dimmed = [click.style(part, dim=True) for part in text[start:].split("\n")]
    return (text[:start] + "\n".join(dimmed)).split("\n")


def _style_names(names: str, metavar: str | None) -> str:
    if metavar:
        flags = names.removesuffix(metavar)
        return click.style(flags, fg="cyan") + click.style(metavar, dim=True)
    return click.style(names, fg="cyan")


class _Page:
    """Help text laid out for one terminal width.

    Text is wrapped before it is styled, so escape codes do not count as width.
    """

    def __init__(self, width: int) -> None:
        self.width = width
        self.lines: list[str] = []

    def blank(self) -> None:
        self.lines.append("")

    def heading(self, title: str, note: str = "") -> None:
        self.blank()
        self.lines.append(
            click.style(title, bold=True) + (f" ({note})" if note else "") + ":"
        )

    def paragraph(self, text: str, indent: int = 2) -> None:
        self.lines += [" " * indent + x for x in _wrap(text, self.width - indent)]

    def row(
        self,
        first: str,
        text: str,
        column: int,
        *,
        indent: int = 2,
        metavar: str | None = None,
    ) -> None:
        """*first*, and *text* from *column* on: below *first* if that is too long."""
        lines = _dim_default(_wrap(text, max(self.width - column, 20)))
        styled = " " * indent + _style_names(first, metavar)
        used = indent + len(first)
        if used + 2 <= column and lines:
            styled += " " * (column - used) + lines.pop(0)
        self.lines.append(styled)
        self.lines += [" " * column + line for line in lines]

    def examples(self, examples: Iterable[tuple[str, str]]) -> None:
        self.heading("Examples")
        for command, what in examples:
            self.row(command, what, _EXAMPLE_COLUMN)

    def option(self, option: HelpfulOption, *, short: bool) -> None:
        names, text = option.row(short=short)
        self.row(names, text, _OPTION_COLUMN, metavar=option.metavar)
        if not short and option.choices:
            column = _OPTION_COLUMN + max(len(n) for n, _ in option.choices) + 2
            for name, what in option.choices:
                self.row(name, what, column, indent=_OPTION_COLUMN)

    def text(self) -> str:
        return "\n".join(self.lines)


class HelpfulCommand(click.Command):
    """The command with a short and a full help page.

    Its parameters besides the argument must be :class:`HelpfulOption`. Its errors are
    shown as :class:`snafflemap.cli.console.CommandError`.
    """

    def make_context(
        self,
        info_name: str | None,
        args: list[str],
        parent: click.Context | None = None,
        **extra: Any,
    ) -> click.Context:
        extra.setdefault("max_content_width", _MAX_WIDTH)
        extra.setdefault("color", colour())
        try:
            return super().make_context(info_name, args, parent, **extra)
        except click.ClickException as exc:
            raise CommandError(exc) from None

    def invoke(self, ctx: click.Context) -> Any:
        try:
            return super().invoke(ctx)
        except click.ClickException as exc:
            raise CommandError(exc) from None

    def parse_args(self, ctx: click.Context, args: list[str]) -> list[str]:
        if not args and not ctx.resilient_parsing:
            click.echo(self.short_help_page(ctx), err=True, color=ctx.color)
            ctx.exit(2)
        return super().parse_args(ctx, args)

    @property
    def options(self) -> list[HelpfulOption]:
        return [p for p in self.params if isinstance(p, HelpfulOption)]

    def _start(self, ctx: click.Context) -> _Page:
        page = _Page(ctx.make_formatter().width)
        usage = " ".join([ctx.command_path, *self.collect_usage_pieces(ctx)])
        page.lines.append(f"{click.style('Usage:', bold=True)} {usage}")
        page.blank()
        page.paragraph(_SUMMARY)
        return page

    def short_help_page(self, ctx: click.Context) -> str:
        page = self._start(ctx)
        page.examples(_COMMON_EXAMPLES)
        page.heading("Common options")
        for option in self.options:
            if option.common:
                page.option(option, short=True)
        page.blank()
        page.paragraph(
            "Run 'snafflemap --help' for every option, output file names and exit "
            "codes.",
            indent=0,
        )
        return page.text()

    def get_help(self, ctx: click.Context) -> str:
        page = self._start(ctx)
        page.blank()
        page.paragraph(_INPUTS)
        page.examples((*_COMMON_EXAMPLES, *_MORE_EXAMPLES))
        for section, note in SECTIONS.items():
            page.heading(section, note)
            for option in self.options:
                if option.section == section:
                    page.option(option, short=False)
        page.heading("Output files", "NAME is set by -n")
        for spec in FORMATS.values():
            files = (f"NAME{s}" for s in (spec.suffix, *spec.extra_suffixes))
            page.row(spec.name, ", ".join(files), 12)
        page.blank()
        page.paragraph(_OUTPUT_NOTES)
        page.heading("Exit codes")
        for code, meaning in _EXIT_CODES:
            page.row(code, meaning, 5)
        return page.text()


def show_short_help(ctx: click.Context, param: click.Parameter, value: bool) -> None:
    if value and not ctx.resilient_parsing:
        assert isinstance(ctx.command, HelpfulCommand)
        click.echo(ctx.command.short_help_page(ctx), color=ctx.color)
        ctx.exit()


def show_full_help(ctx: click.Context, param: click.Parameter, value: bool) -> None:
    if value and not ctx.resilient_parsing:
        click.echo(ctx.get_help(), color=ctx.color)
        ctx.exit()
