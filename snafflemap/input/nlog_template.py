"""Undoing what NLog and FixJSONOutput did to the text of a ``-t json`` log (see
:mod:`snafflemap.input.snaffler_json`): message templates rendered with the message
class name, and non-ASCII characters lost from eventProperties.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from snafflemap.input.grammar import FileFields
from snafflemap.snaffler_rules import rule_info

_NEWLINES = re.compile(r"\r\n?|\n")
#: The class name NLog renders for the SnafflerMessage argument
#: (SnaffCore/Concurrency/SnafflerMessage.cs:6). A build that renames it
#: (Invoke-Scramble) is read by shape: its name is learned from the input,
#: where NLog rendered it for ``{Triage}`` or for a default rule pattern's
#: ``{0,n}``, and a template hole also matches any :data:`_TYPE_NAME`.
MESSAGE_CLASSES = frozenset({"SnaffCore.Concurrency.SnafflerMessage"})
#: A namespace-qualified .NET type name, as NLog renders an object.
_TYPE_NAME = r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+"
#: Padded the way an aligned hole (``.{0,300}``) pads it: rule regexes almost
#: never hold two literal spaces against a dotted name.
PADDED_TYPE = re.compile(
    rf"(?<!\S) {{2,}}(?P<right>{_TYPE_NAME})(?![\w.])|(?<![\w.])(?P<left>{_TYPE_NAME}) {{2,}}"
)
#: What NLog 4.7 rewrites in a message template whose holes are all positional:
#: escaped braces, and ``{0}`` with an optional alignment and format (ignored
#: for a value that is not IFormattable).
_TEMPLATE_TOKEN = re.compile(r"\{\{|\}\}|\{0(?:,(-?[0-9]+))?(?::[^{}]*)?\}")
#: A hole of any name, as NLog 4.7 parses it: ``{Name}``, ``{0}``, with an
#: optional ``@``/``$`` capture prefix, alignment and format. NLog renders a
#: template only when it has exactly one hole for the one argument (checked
#: against NLog.dll 4.7.15), as the argument's class name, quoted after ``@``
#: or ``$``.
_HOLE_TOKEN = re.compile(
    r"\{\{|\}\}|\{(?P<capture>[@$]?)[^{}:,]+(?:,(?P<width>-?[0-9]+))?(?::[^{}]*)?\}"
)


class ExactText:
    """Repairs strings FixJSONOutput damaged in eventProperties with the same field
    read from the message.

    FixJSONOutput re-reads the ANSI log as UTF-8 (SnaffleRunner.cs:582-610), so each
    non-ASCII character NLog wrote raw into eventProperties became part of a U+FFFD, one
    per invalid sequence of up to three bytes, while the message, JSON-escaped, kept it.
    A captured value the message lacks is no evidence of damage: rendering the message
    turns ``{{``/``}}`` into single braces and a ``{Name}`` hole into the message class
    name. A captured value with U+FFFD takes the characters the message has there when
    everything else agrees, compared as rendered.

    A character outside the ANSI code page never reached the file at all: the
    FileTarget's encoder wrote ``?`` or a best-fit letter (``Ł`` as ``L``) for it. So a
    captured value other than the message's (contexts aside) also takes the message's
    non-ASCII character wherever it holds a ``?`` or an ASCII letter or digit and
    everything else agrees.
    """

    def __init__(self, classes: Iterable[str] = MESSAGE_CLASSES) -> None:
        self.used = False
        self._classes = tuple(classes)

    def __call__(
        self, captured: str | None, derived: str | None, *, context: bool = False
    ) -> str | None:
        if captured is None or derived is None:
            return captured
        if "\ufffd" not in captured:
            if context or captured == derived or derived.isascii():
                return captured
            return self._substituted(captured, derived)
        parts = captured.split("\ufffd")
        # The text writers turn every newline of a context into "\\n"
        # (SnaffleRunner.cs:454); NLog captures the original.
        probes = [
            self._rendered(_NEWLINES.sub(r"\\n", part) if context else part)
            for part in parts
        ]
        found = re.fullmatch(r"([^\x00-\x7f]{1,3}?)".join(probes), derived, re.DOTALL)
        if found is None:
            return captured
        self.used = True
        lost = (*found.groups(), "")
        return "".join(part + chars for part, chars in zip(parts, lost, strict=True))

    def _substituted(self, captured: str, derived: str) -> str:
        """*captured* with each ``?`` or ASCII letter or digit the encoder may have
        put for a non-ASCII character of *derived* restored.
        """
        slots: list[int] = []
        probe = self._rendered(captured, slots)
        found = re.fullmatch(probe, derived, re.DOTALL)
        if found is None:
            return captured
        chars = list(captured)
        changed = False
        for group, index in enumerate(slots, 1):
            got = found[group]
            if got != chars[index]:
                chars[index] = got
                changed = True
        if not changed:
            return captured
        self.used = True
        return "".join(chars)

    def _rendered(self, text: str, slots: list[int] | None = None) -> str:
        """A regex for *text* as NLog renders it in the message: escaped braces as
        single ones, the template hole as the message class name (or the hole
        itself, should NLog have left it). With *slots*, each ``?`` or ASCII
        letter or digit of the literal text is a group that also matches one
        non-ASCII character, and its index in *text* is appended to *slots*.
        """

        def literal(start: int, end: int) -> str:
            if slots is None:
                return re.escape(text[start:end])
            pieces = []
            for i in range(start, end):
                c = text[i]
                if c == "?" or (c.isascii() and c.isalnum()):
                    slots.append(i)
                    pieces.append(f"({re.escape(c)}|[^\\x00-\\x7f])")
                else:
                    pieces.append(re.escape(c))
            return "".join(pieces)

        def token(found: re.Match[str]) -> str:
            hole = found[0]
            if hole in ("{{", "}}"):
                return re.escape(hole[0])
            width = int(found["width"] or 0)
            quote = '"' if found["capture"] else ""
            names = (f"{quote}{name}{quote}" for name in self._classes)
            aligned = (
                name.rjust(width) if width >= 0 else name.ljust(-width)
                for name in names
            )
            # A build that renamed the message class (Invoke-Scramble) renders its own
            # name, possibly not yet seen.
            other = f"{quote}{_TYPE_NAME}{quote}"
            padded = f" *{other}" if width > 0 else f"{other} *" if width < 0 else other
            return "(?:" + "|".join((*map(re.escape, (*aligned, hole)), padded)) + ")"

        out: list[str] = []
        end = 0
        for found in _HOLE_TOKEN.finditer(text):
            out.append(literal(end, found.start()))
            out.append(token(found))
            end = found.end()
        out.append(literal(end, len(text)))
        return "".join(out)


def _render(template: str, value: str) -> str:
    """*template* as NLog renders a message whose only holes are ``{0}``, bound to an
    object that formats as *value*: alignment pads it like ``string.Format``
    (right-aligned when positive).
    """

    def token(found: re.Match[str]) -> str:
        text = found[0]
        if text in ("{{", "}}"):
            return text[0]
        width = int(found[1] or 0)
        return value.rjust(width) if width >= 0 else value.ljust(-width)

    return _TEMPLATE_TOKEN.sub(token, template)


def restore_pattern(
    fields: FileFields, classes: Iterable[str]
) -> tuple[str, str] | None:
    """The default-rule pattern NLog rendered to *fields*' rule pattern and the class
    name it rendered for its ``{0}`` holes: one of *classes*, or any type name a
    pattern with a hole renders to it with.
    """
    info = rule_info(fields.rule_name)
    if info is None or not fields.rule_pattern:
        return None
    names = tuple(classes)
    for pattern in info.patterns:
        if not any(t[0] not in ("{{", "}}") for t in _TEMPLATE_TOKEN.finditer(pattern)):
            continue
        name = next(
            (n for n in names if _render(pattern, n) == fields.rule_pattern),
            None,
        ) or _rendered_name(pattern, fields.rule_pattern)
        if name is not None:
            return pattern, name
    return None


def _rendered_name(template: str, rendered: str) -> str | None:
    """The type name NLog rendered for every ``{0}`` hole of *template* to give
    *rendered*, or None.
    """
    out: list[str] = []
    end = 0
    for found in _TEMPLATE_TOKEN.finditer(template):
        out.append(re.escape(template[end : found.start()]))
        if found[0] in ("{{", "}}"):
            out.append(re.escape(found[0][0]))
        else:
            name = "(?P=name)" if any("(?P<name>" in p for p in out) else None
            out.append(" *" + (name or f"(?P<name>{_TYPE_NAME})") + " *")
        end = found.end()
    out.append(re.escape(template[end:]))
    found = re.fullmatch("".join(out), rendered)
    if found is None or _render(template, found["name"]) != rendered:
        return None
    return found["name"]
