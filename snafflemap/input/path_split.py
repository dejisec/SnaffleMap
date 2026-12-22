"""Finding where the path ends in a ``[File]`` payload whose format does not mark it
unambiguously.
"""

from __future__ import annotations

import itertools
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from snafflemap.dotnet_regex import could_be_escaped, is_escaped_form
from snafflemap.input.context import NAME_LOCATIONS, is_name_context


@dataclass(frozen=True, slots=True)
class PathSplit:
    path: str
    alt_path: str | None
    context: str


@dataclass(frozen=True, slots=True)
class PathCut:
    """A candidate end of the path in a payload tail *rest*: the path is
    ``rest[:path_end]``, the altname ``rest[alt_start:alt_end]`` when *alt_start*
    is set, and the context ``rest[context_start:]``. Offsets keep a line with
    thousands of candidates linear in memory.
    """

    path_end: int
    context_start: int
    alt_start: int | None = None
    alt_end: int = 0

    def split(self, rest: str) -> PathSplit:
        alt = None if self.alt_start is None else rest[self.alt_start : self.alt_end]
        return PathSplit(rest[: self.path_end], alt or None, rest[self.context_start :])

    def names_context(self, rest: str) -> bool:
        """:func:`is_name_context` for this cut. A name rule's context is never
        longer than the path it was taken from, so a longer one is rejected
        without copying it.
        """
        logical = (
            self.path_end
            if self.alt_start is None or self.alt_start == self.alt_end
            else self.alt_end - self.alt_start
        )
        if len(rest) - self.context_start > logical:
            return False
        split = self.split(rest)
        return is_name_context(split.context, split.path, split.alt_path)


class _Balance:
    """Whether prefixes of *text* nest their parentheses; one forward scan serves
    prefixes asked about in increasing order.
    """

    def __init__(self, text: str) -> None:
        self._text = text
        self._pos = 0
        self._depth = 0
        self._broken = False

    def nested(self, end: int) -> bool:
        if end < self._pos:
            self._pos, self._depth, self._broken = 0, 0, False
        for char in self._text[self._pos : end]:
            if char == "(":
                self._depth += 1
            elif char == ")":
                self._depth -= 1
                self._broken = self._broken or self._depth < 0
        self._pos = end
        return not self._broken and self._depth == 0


#: The most candidates whose context length is near the file size that are
#: measured; more leave the size test inconclusive, keeping it linear.
_SIZE_CANDIDATE_LIMIT = 64


def _fits_size(context: str, low: int, high: int) -> bool:
    """Whether a raw *context* can be the whole of a file of *low* to *high* bytes.

    A raw content context is the file as ``File.ReadAllText`` returned it
    (TextClassifier.cs:85-88), without a BOM, with each ``\\r\\n``, ``\\r`` or ``\\n``
    written as the two characters ``\\n`` (SnaffleRunner.cs:454). Each character took
    one byte (ANSI) or its UTF-8 bytes after an up to 3-byte BOM, or two bytes after a
    2-byte BOM (UTF-16); each literal ``\\n`` at least one.
    """
    chars = len(context)
    least = chars - context.count("\\n")
    most = len(context.encode("utf-8", "surrogatepass")) + 3
    return (least <= high and low <= most) or (
        2 * least + 2 <= high and low <= 2 * chars + 2
    )


def choose_split(
    rest: str,
    cuts: Callable[[], Iterator[PathCut]],
    location: str | None,
    *,
    boundary_escaped: bool,
    content_size: tuple[int, int] | None,
) -> tuple[PathSplit, bool]:
    """Pick where the path ends in *rest*; ``(split, certain)``.

    Used when the input does not mark the end of the path unambiguously: the plain
    template's ``({path}{alt}) {context}`` when a path or raw context contains ``") "``,
    and TSV with a separator that can occur in a path. *cuts* yields the candidate ends
    (at least one) in order of position; *content_size* is the range the file's byte
    count lies in when the rule may match content. The tests, in order:

    * the context of a name rule is the matched name, path or extension
      (FileClassifier.cs:47-101);
    * a cut inside the path leaves the real boundary in its context. When that boundary
      holds a character ``Regex.Escape`` always escapes (*boundary_escaped*: the plain
      ``") "``, a space or tab separator), such a context is never escaped form, so the
      first cut whose context is (TextClassifier.cs:95-102) ends the path;
    * a raw content context is the whole file, so its length fits the file's byte count;
      when no candidate's does, the context is escaped, and the first cut whose context
      merely tokenizes as escaped form (``AAAA`` from base64) ends the path.

    A test passed by one candidate decides, one passed by several narrows the candidates
    to those. With none deciding, as for a raw context with bare spaces in a non-content
    result, the first remaining cut leaving the path's parentheses balanced is taken,
    and the result is uncertain.
    """
    first, *more = itertools.islice(cuts(), 2)
    if not more:
        return first.split(rest), True
    pool = cuts
    if location is None or location in NAME_LOCATIONS:
        named = [cut for cut in cuts() if cut.names_context(rest)]
        if len(named) == 1:
            return named[0].split(rest), True
        if named:
            pool = named.__iter__

    def first_escaped(
        test: Callable[[str, int], bool],
    ) -> tuple[PathSplit, bool] | None:
        found = list(
            itertools.islice((c for c in pool() if test(rest, c.context_start)), 2)
        )
        if not found:
            return None
        return found[0].split(rest), boundary_escaped or len(found) == 1

    decided = first_escaped(is_escaped_form)
    if decided is not None:
        return decided
    if content_size is not None:
        low, high = content_size
        # Only contexts whose length _fits_size could accept are measured.
        window = (
            cut
            for cut in pool()
            if (low - 3) // 3 <= len(rest) - cut.context_start <= 2 * high
        )
        near = list(itertools.islice(window, _SIZE_CANDIDATE_LIMIT + 1))
        if len(near) <= _SIZE_CANDIDATE_LIMIT:
            fitting = [
                cut for cut in near if _fits_size(rest[cut.context_start :], low, high)
            ]
            if len(fitting) == 1:
                return fitting[0].split(rest), True
            if fitting:
                pool = fitting.__iter__
            else:
                decided = first_escaped(could_be_escaped)
                if decided is not None:
                    return decided
    balance = _Balance(rest)
    chosen = next((cut for cut in pool() if balance.nested(cut.path_end)), None)
    return (chosen or next(pool())).split(rest), False
