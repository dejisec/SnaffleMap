"""SnaffleMap's query language: one grammar for the CLI and the HTML report.

This package is the reference implementation. The report's JavaScript port
(``templates/report/js/query.js``) must accept the same strings, reject the
same strings and select the same findings; ``tests/conformance/
query_vectors.json`` holds the cases both run.

Syntax
======

A query is a sequence of *terms* separated by whitespace (space, tab, CR or
LF; no other characters count as whitespace). A finding matches when it
matches **every** term (AND). The empty query matches everything. Positions in
error messages are 0-based offsets into the query string counted in Unicode
code points ("characters" throughout this specification are code points: a
JavaScript port iterates with ``Array.from`` or the regex ``u`` flag, never
UTF-16 code units).

Scanning one term, starting at a non-whitespace character:

1. An optional ``-`` negates the term. It must be followed by a term
   (``-`` alone, or followed by whitespace, is an error).
2. If the text continues with ``NAME:`` where NAME matches
   ``[A-Za-z][A-Za-z_]+`` (two or more characters), the term is a *field
   term* on field NAME (case-insensitive). An unknown NAME is an error that
   suggests the nearest field name (Levenshtein distance <= 2, ties broken by
   the order of :data:`FIELD_NAMES`). A one-letter prefix is never a field,
   so ``C:\\Windows`` is free text. Otherwise the term is a *free-text term*.
3. The value is one or more *alternatives* separated by ``|`` (OR)::

       value       := alternative ("|" alternative)*
       alternative := [op] (quoted | bare)
       op          := ">=" | "<=" | ">" | "<" | "="      (field terms only)
       quoted      := '"' any characters except '"' '"'
       bare        := one or more characters, none of them whitespace or "|"

   A quoted alternative must be followed by whitespace, ``|`` or the end of
   the query. There are no escape sequences: inside quotes, ``\\``, ``|``,
   ``:`` and whitespace are literal (Windows names cannot contain ``"``). A
   ``"`` that is not the first character of an alternative is literal. An
   unterminated quote, an empty alternative (``a||b``, ``a|``, ``""``) and a
   field with no value (``path:``) are errors.

So ``-path:"Program Files"|*\\Users\\*`` is a negated field term with two
alternatives, ``C:\\x`` and ``"http://x"`` are free text and ``http://x`` is an
error (unknown field ``http``; quote it to search for it).

Matching
========

All text comparisons are case-insensitive: both sides are lower-cased with the
Unicode default mapping (Python ``str.lower``, JavaScript ``toLowerCase``).

Text alternatives (free text and the text fields below):

* with op ``=``: the field equals the value exactly (wildcards are literal);
* otherwise, a value containing ``*`` or ``?`` is a glob anchored on the
  whole field: ``*`` matches any run of characters (including ``\\`` and
  newlines), ``?`` exactly one; every other character is literal (``[`` is
  not special). ``/`` and ``\\`` are different characters here. Globs are
  matched with the segment algorithm of :mod:`snafflemap.glob`;
  implementations must not translate them into backtracking regular
  expressions, which take minutes on a hostile file name;
* otherwise the value is a substring of the field.

A field that is absent or empty never matches a positive alternative (so
``alt:*`` means "has an alternative name" and ``-alt:*`` "has none"). A
multi-valued field matches when any of its values does. A term matches when
any alternative matches; a negated term when none does.

Fields
------

========== ========= ========================================================
field      kind      value / notes
========== ========= ========================================================
sev        severity  Snaffler triage: black, red, yellow, green, gray.
                     Ordered Black > Red > Yellow > Green > Gray:
                     ``sev:>=red`` is Black or Red. Alias ``severity``.
type       enum      file, share, dir
host       text      UNC host (the scanning host for a local path)
share      text      UNC share name
path       text      logical path (the SCCM original name when Snaffler
                     classified by it) and the reported path
name       text      final component of the logical path *(file-only)*
rule       text      Snaffler rule name of a file or of a share rule hit
                     (``KeepDollarShares``, inferred from the share's level
                     and name); ``-rule:X`` matches only findings with a rule
pattern    text      the rule regex Snaffler reports (``rule_pattern``)
                     *(file-only)*
ctx        text      decoded match context *(file-only)*; alias ``context``
alt        text      SCCM alternative (original) path *(file-only)*
ext        ext       effective extension (``vault.kdbx.bak`` is ``.kdbx``),
                     exact unless the value has wildcards; the leading dot is
                     optional *(file-only)*
size       size      bytes; ``N`` or ``N.N`` with optional 1024-based unit
                     b, k, kb, kib, m, mb, mib, g, gb, gib, t, tb, tib
                     *(file-only)*
modified   date      last write time *(file-only)*
found      date      time Snaffler logged the finding
source     text      input file the finding was read from
score      number    integer 0-100 *(enrichment)*
tier       tier      low, medium, high, critical, ordered in that direction
                     *(enrichment)*
detector   text      ids of the detectors that fired *(enrichment)*
crackable  bool      a detector hit or extracted credential needs offline
                     cracking *(enrichment)*
status     enum      triage status: new, triaged, confirmed-loot,
                     false-positive, reported; a finding with no entry is
                     ``new`` *(triage)*
star       bool      the triage entry's ``starred``; default false *(triage)*
note       text      triage note texts *(triage)*
delta      enum      new, persisted, escalated, changed, resolved,
                     unverified *(delta)*
========== ========= ========================================================

Free text (no field) matches the text the operator sees: the logical and
reported paths, the decoded context and rule name of a file, and the comment
and rule name of a share, never the rule regex or the escaped raw context.

*File-only* fields restrict the term to files: shares and directories never
match such a term, negated or not (``-ext:.kdbx`` is "files that are not
.kdbx"). Fields marked *(enrichment)*, *(triage)* or *(delta)* read data from
the :class:`QueryContext`; without it the field has no value (``status`` is
then ``new`` and ``star`` false). :attr:`Query.requires` lists what a query
needs.

Operators: ``=`` is accepted by every field (exact match). ``>``, ``>=``,
``<`` and ``<=`` are accepted by sev, tier, score, size, modified and found.
Enum and bool values are exact. Bool values are true/false/yes/no/1/0. Wildcards
are an error in enum, bool, number, size and date values. Digits are the ASCII
digits 0-9 only.

Dates are ``YYYY-MM-DD``, optionally followed by ``T`` (or a space, inside
quotes) and ``HH:MM``, ``HH:MM:SS`` or ``HH:MM:SS.f`` (1-3 fraction digits),
optionally followed by ``Z`` or an offset ``+HH:MM``/``-HH:MM``/``+HHMM``
(time required for an offset); ``T`` and ``Z`` may be lower-case. The date
must exist in the proleptic Gregorian calendar (``2024-02-30`` is an
error, never rolled over), hours are 00-23, minutes and seconds 00-59, offset
hours 00-23 and offset minutes 00-59, and the start of the interval below
and its exclusive end must both lie in years 0001-9999 in UTC
(``9999-12-31``, whose end is year 10000, and ``0001-01-01T00:00+01:00`` are
errors). A value without an offset is UTC. A value denotes the interval from
its instant to the end of its precision (a whole day, minute, second or
fraction step, never finer than a millisecond): ``=`` is inside the
interval, ``>=`` from its start, ``>`` from its end, ``<`` before its start,
``<=`` before its end. ``modified:2024-01-01`` is that whole UTC day,
``modified:<=2024-01-01`` includes it. Because every bound is a whole
millisecond, comparing finding times truncated to milliseconds (as
JavaScript ``Date`` does) gives the same result as comparing them exactly.

Canonical form
==============

:meth:`Query.to_string` renders terms separated by one space, field names in
canonical spelling (aliases resolved), enum and bool values lower-cased and
other values as written. An alternative is quoted when it is empty, contains
whitespace, ``|`` or ``:``, or starts with ``-``, ``=``, ``<``, ``>`` or
``"`` (a value containing ``"`` came from a bare token and is never quoted).
Parsing the canonical form gives the same query.
"""

from __future__ import annotations

from snafflemap.query.engine import Query, parse
from snafflemap.query.fields import FIELD_NAMES, QueryContext
from snafflemap.query.syntax import Alternative, QueryError, Term, quote
from snafflemap.query.values import parse_date, parse_size

__all__ = [
    "Alternative",
    "FIELD_NAMES",
    "Query",
    "QueryContext",
    "QueryError",
    "Term",
    "parse",
    "parse_date",
    "parse_size",
    "quote",
]
