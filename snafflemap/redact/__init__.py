"""Redaction of findings for human-facing outputs (``--redact``).

A :class:`Redactor` turns a finding and its enrichment into redacted *copies* (the
:attr:`~snafflemap.models.Finding.finding_id` is unchanged), so exporters need not know
about redaction. JSONL is never redacted: it is the raw machine baseline.

Snaffler puts the secret in ``TextResult.MatchContext`` (a window around the match,
``Regex.Escape``\\ d only for files of at least ``2 * -j`` characters,
TextClassifier.cs:75-110) and, for certificates, in the reason list (``PasswordCracked:
<pw>``, FileClassifier.cs:345-372). Extractors miss many real shapes, so redaction never
depends on them alone:

* ``full``: every context that could hold file content (decoded and raw) becomes a
  placeholder naming the rule and the context's length, every share comment one naming
  its length, the matched text is dropped, and every credential secret is replaced by
  :data:`MASK`. This is the mode that guarantees no captured free text is shown.
* ``partial``: shows the structure of the context and hides values. In the decoded
  context, the raw context, the matched text, analyzer notes and share comments it masks
  every occurrence of an extracted secret (as found and in its ``Regex.Escape`` form)
  and every value the generic masker recognises (:mod:`snafflemap.redact.patterns`). In
  the context of a file-content rule it also masks every quoted string literal that the
  generic masker left whole, and every token after each of the rule's matches, on every
  line the rule matches, so a secret in a quoted argument (``mysql_connect($h, 'root',
  'x')``) or right after the match (``pac key 0 x``) is hidden whatever its shape;
  harmless quoted text on those lines is masked as well. A secret in a shape none of
  these know (bare, or quoted in another call) on a line the rule does not match can
  still show: use ``full`` when that matters. A setting named after a secret that holds
  a small number or a boolean (``MinimumPasswordLength = 14``) is policy and stays. When
  it cannot be told whether a raw context was escaped, the masker runs over both
  readings. Masked spans are merged before replacement, so a secret that contains
  another is masked whole.

A context that is only the matched name, path or extension (name rules) shows nothing
the unredacted path does not, so it is left as is in both modes.

A masked value in ``partial`` mode keeps at most ``min(2, len // 12)`` characters at
each end (nothing below 12 characters), so at most a sixth of any value is shown;
``full`` shows none.

Rendered actions are rendered again from their template
(:class:`~snafflemap.analysis.models.DetectorHit`) with the masked secret. Paths, the
SCCM original name (``alt_path``) and the rule pattern (never a secret) are left
untouched.

The ``--query`` text the human-facing formats show can name a secret too
(``ctx:*Hunter2*``), so :meth:`Redactor.query` redacts it term by term: the values of
:data:`QUERY_KEPT_FIELDS` stay, and so does an ``ext`` value that is a plain extension
holding no extracted secret; every other value (free text, every text field, and an
``ext`` glob, which the grammar accepts as any text) is masked like free text in
``partial`` and becomes :data:`MASK` in ``full``. The result is still a valid query with
the same field and ``delta:`` terms, so the report still knows whether the CLI filter
asked for gone findings.
"""

from __future__ import annotations

from snafflemap.redact.redactor import (
    MASK,
    QUERY_KEPT_FIELDS,
    REDACT_MODES,
    RedactMode,
    Redactor,
    comment_placeholder,
    context_placeholder,
    run_secrets,
)

__all__ = [
    "MASK",
    "QUERY_KEPT_FIELDS",
    "REDACT_MODES",
    "RedactMode",
    "Redactor",
    "comment_placeholder",
    "context_placeholder",
    "run_secrets",
]
