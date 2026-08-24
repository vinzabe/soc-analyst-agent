"""The triage pipeline: dedupe a batch of alerts, triage each, and report metrics
including the all-important abstain rate and the never-auto-closed-a-TP invariant.
"""
from __future__ import annotations

import dataclasses

from .model import Alert, Disposition, Enrichment, TriageResult
from .triage import triage


@dataclasses.dataclass(frozen=True, slots=True)
class BatchReport:
    results: tuple[TriageResult, ...]
    duplicates_collapsed: int

    def _count(self, d: Disposition) -> int:
        return sum(1 for r in self.results if r.disposition is d)

    @property
    def escalated(self) -> int:
        return self._count(Disposition.TRUE_POSITIVE)

    @property
    def auto_closed(self) -> int:
        return self._count(Disposition.FALSE_POSITIVE)

    @property
    def abstained(self) -> int:
        return self._count(Disposition.ABSTAIN)

    @property
    def abstain_rate(self) -> float:
        return self.abstained / len(self.results) if self.results else 0.0

    @property
    def automation_rate(self) -> float:
        """Fraction the copilot handled without a human."""
        n = len(self.results)
        return (self.escalated + self.auto_closed) / n if n else 0.0


def run_batch(alerts: list[tuple[Alert, Enrichment]], *,
              confidence_threshold: float = 0.8) -> BatchReport:
    # dedupe: keep the first of each key, but merge enrichment (max signals)
    seen: dict[str, tuple[Alert, Enrichment]] = {}
    collapsed = 0
    for alert, enr in alerts:
        key = alert.dedupe_key()
        if key in seen:
            collapsed += 1
            _, prev = seen[key]
            merged = Enrichment(
                ioc_hits=max(prev.ioc_hits, enr.ioc_hits),
                asset_criticality=min(prev.asset_criticality,
                                      enr.asset_criticality),
                source_is_known_bad=prev.source_is_known_bad or enr.source_is_known_bad,
                source_is_known_good=prev.source_is_known_good and enr.source_is_known_good,
                prior_true_positives=max(prev.prior_true_positives,
                                         enr.prior_true_positives))
            seen[key] = (seen[key][0], merged)
        else:
            seen[key] = (alert, enr)
    results = tuple(triage(a, e, confidence_threshold=confidence_threshold)
                    for a, e in seen.values())
    return BatchReport(results=results, duplicates_collapsed=collapsed)
