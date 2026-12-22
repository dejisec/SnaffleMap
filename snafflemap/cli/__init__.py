"""The ``snafflemap`` command: read Snaffler output, select findings, export.

The pipeline runs in this order, so that no step sees less than it needs:

1. options are checked and every output path is planned and checked
   (:mod:`snafflemap.exporters.plan`) before anything is read or written;
2. the catalog, the triage/suppression sidecars and the ``--delta`` baseline are loaded,
   then every input is parsed, and the results are merged;
3. every finding is enriched and the delta is computed on the full set, so findings the
   filters drop are never reported as resolved;
4. suppressions (``--suppress`` plus those in the ``--triage`` sidecar) are matched;
5. one query, ``--query`` AND the shorthand filter flags, selects current findings and
   gone baseline findings alike;
6. the selection is sorted and exported; ``--fail-on`` looks at the selected findings
   that are not suppressed.
"""

from __future__ import annotations

from snafflemap.cli.command import main

__all__ = ["main"]
