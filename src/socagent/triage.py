"""Triage logic with a hard safety invariant.

The rule that matters most is negative: NEVER return FALSE_POSITIVE (auto-close)
for an alert that carries any true-positive signal (IOC hits, known-bad source,
prior TPs on this key, critical severity on a crown-jewel). When in doubt, ABSTAIN.
"""
from __future__ import annotations

from .model import Alert, Disposition, Enrichment, TriageResult

_SEVERITY_WEIGHT = {"critical": 1.0, "high": 0.75, "medium": 0.4, "low": 0.2}


def _has_true_positive_signal(alert: Alert, enr: Enrichment) -> list[str]:
    """Any reason this MIGHT be real. If non-empty, auto-close is forbidden."""
    signals: list[str] = []
    if enr.ioc_hits > 0:
        signals.append(f"{enr.ioc_hits} indicator(s) match threat intel")
    if enr.source_is_known_bad:
        signals.append("source is on a known-bad list")
    if enr.prior_true_positives > 0:
        signals.append(f"{enr.prior_true_positives} prior true positive(s) on this key")
    if alert.severity == "critical" and enr.asset_criticality == 0:
        signals.append("critical severity on a crown-jewel asset")
    return signals


def triage(alert: Alert, enr: Enrichment, *, confidence_threshold: float = 0.8
           ) -> TriageResult:
    tp_signals = _has_true_positive_signal(alert, enr)

    # Strong TP evidence -> escalate.
    tp_confidence = min(1.0, 0.4 * len(tp_signals)
                        + 0.3 * _SEVERITY_WEIGHT.get(alert.severity, 0.2)
                        + 0.3 * alert.raw_score)
    if tp_signals and tp_confidence >= confidence_threshold:
        return TriageResult(alert.id, Disposition.TRUE_POSITIVE,
                            round(tp_confidence, 3),
                            tuple(["escalate:", *tp_signals]))

    # Auto-close is only allowed with NO true-positive signal AND positive
    # benign evidence AND high confidence.
    if not tp_signals:
        fp_signals: list[str] = []
        if enr.source_is_known_good:
            fp_signals.append("source is a sanctioned/known-good origin")
        if alert.severity in ("low", "medium") and enr.asset_criticality >= 2:
            fp_signals.append("low/medium severity on a non-critical asset")
        fp_confidence = min(1.0, 0.5 * len(fp_signals)
                            + 0.3 * (1.0 - alert.raw_score)
                            + 0.2 * (1.0 - _SEVERITY_WEIGHT.get(alert.severity, 0.2)))
        if fp_signals and fp_confidence >= confidence_threshold:
            return TriageResult(alert.id, Disposition.FALSE_POSITIVE,
                                round(fp_confidence, 3),
                                tuple(["auto-close:", *fp_signals]))

    # Anything else: abstain. This includes every case with TP signal that isn't
    # confident enough to escalate — we never silently close those.
    reason = (["abstain: true-positive signal present but not conclusive",
               *tp_signals]
              if tp_signals else
              ["abstain: insufficient evidence to auto-close safely"])
    return TriageResult(alert.id, Disposition.ABSTAIN,
                        round(1.0 - abs(tp_confidence - 0.5) * 2, 3),
                        tuple(reason))
