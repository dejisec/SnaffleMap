"""Run a catalog's detectors against a finding.

The primary signal is the Snaffler rule that produced the finding. File findings carry
it (``RuleName``); for share findings the default share rule that would have reported
the share is inferred (ShareClassifier.cs:17-49). Secondary signals are the logical
name, effective extension and logical path. Context patterns read only decoded file
content (:func:`snafflemap.analysis.text.content_text`).
"""

from __future__ import annotations

from dataclasses import dataclass

from snafflemap.analysis.actions import ActionValues, render_action
from snafflemap.analysis.analyzers import ANALYZERS, NO_REFINEMENT
from snafflemap.analysis.models import (
    Catalog,
    Credential,
    Detector,
    DetectorHit,
    Signal,
)
from snafflemap.analysis.text import content_text
from snafflemap.models import (
    DirResult,
    FileResult,
    Finding,
    ShareResult,
    share_readable,
)
from snafflemap.snaffler_rules import share_rule


def share_rule_name(share: ShareResult) -> str | None:
    return share_rule(share.share_path, share.severity.value)


@dataclass(frozen=True, slots=True)
class _Facts:
    rule: str
    name: str
    ext: str
    path: str
    content: str | None


def _facts(finding: Finding) -> _Facts | None:
    match finding:
        case FileResult():
            return _Facts(
                rule=finding.rule_name.casefold(),
                name=finding.name,
                ext=finding.effective_extension,
                path=finding.logical_path,
                content=content_text(finding),
            )
        case ShareResult():
            if not share_readable(finding.severity, finding.can_read):
                return None  # LogDeniedShares output: nothing to act on
            rule = share_rule_name(finding) or ""
            return _Facts(
                rule=rule.casefold(),
                name=finding.name,
                ext="",
                path=finding.share_path,
                content=None,
            )
        case DirResult():
            return _Facts(
                rule="", name=finding.name, ext="", path=finding.dir_path, content=None
            )
    return None


def _signal(detector: Detector, facts: _Facts) -> Signal | None:
    if facts.rule and facts.rule in detector.rule_keys:
        return "rule"
    if any(rx.search(facts.name) for rx in detector.filename_res):
        return "filename"
    if facts.ext and facts.ext in detector.ext_keys:
        return "ext"
    if any(rx.search(facts.path) for rx in detector.path_res):
        return "path"
    return None


def action_values(
    finding: Finding, secret: str | None, user: str | None = None
) -> ActionValues:
    file = None
    if isinstance(finding, FileResult):
        # The physical file's name, which a download of {path} is saved as.
        file = finding.file_path.replace("/", "\\").rstrip("\\").rpartition("\\")[2]
    return ActionValues(
        path=finding.path,
        file=file,
        host=finding.hostname,
        share=finding.share_name,
        secret=secret,
        user=user,
    )


def _credential(
    detector: Detector, credentials: tuple[Credential, ...]
) -> Credential | None:
    """The credential that fills ``{secret}`` and ``{user}``: the first usable one
    among the detector's *secret_types* (any type when it has none), else the
    first.
    """
    pool = [
        c
        for c in credentials
        if not detector.secret_types or c.type in detector.secret_types
    ]
    return next((c for c in pool if c.usable), pool[0] if pool else None)


def _hit(
    detector: Detector,
    finding: Finding,
    signal: Signal,
    confirmed: bool,
    credentials: tuple[Credential, ...],
) -> DetectorHit:
    ref = ANALYZERS[detector.analyzer](finding) if detector.analyzer else NO_REFINEMENT
    if ref.secret is not None:
        values = action_values(finding, ref.secret)
    else:
        cred = _credential(detector, credentials)
        values = action_values(
            finding, cred.secret if cred else None, cred.username if cred else None
        )
    template = ref.action or detector.action
    return DetectorHit(
        detector=detector,
        signal=signal,
        confidence="confirmed" if confirmed else "signal",
        weight=min(100, detector.weight + ref.weight_bonus),
        weight_reason=ref.weight_reason,
        crackable=detector.crackable if ref.crackable is None else ref.crackable,
        usable=detector.usable if ref.usable is None else ref.usable,
        action=render_action(template, values),
        action_template=template,
        action_values=values,
        notes=ref.notes,
    )


def classify(
    finding: Finding,
    catalog: Catalog,
    credentials: tuple[Credential, ...] = (),
) -> tuple[DetectorHit, ...]:
    """Return the detectors that fire for *finding*, highest weight first.

    *credentials* supply ``{secret}`` and ``{user}`` to the detectors' actions. Shares
    that Snaffler could not read get no hits.
    """
    facts = _facts(finding)
    if facts is None:
        return ()
    hits: list[DetectorHit] = []
    for detector in catalog.detectors:
        signal = _signal(detector, facts)
        if signal is None:
            continue
        confirmed = facts.content is not None and any(
            rx.search(facts.content) for rx in detector.context_res
        )
        if detector.require_context and facts.content is not None and not confirmed:
            continue
        hits.append(_hit(detector, finding, signal, confirmed, credentials))
    superseded = {s for h in hits for s in h.detector.supersedes}
    kept = [h for h in hits if h.id not in superseded]
    kept.sort(key=lambda h: -h.weight)
    return tuple(kept)
