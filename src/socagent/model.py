"""Alerts, enrichment, and dispositions."""
from __future__ import annotations

import dataclasses
import enum


class Disposition(enum.Enum):
    TRUE_POSITIVE = "true_positive"     # escalate to IR
    FALSE_POSITIVE = "false_positive"   # safe to close
    ABSTAIN = "abstain"                 # not confident -> human review


@dataclasses.dataclass(frozen=True, slots=True)
class Alert:
    id: str
    rule: str
    severity: str                 # "critical" | "high" | "medium" | "low"
    source_ip: str = ""
    user: str = ""
    asset: str = ""
    indicators: tuple[str, ...] = ()   # IOCs referenced
    raw_score: float = 0.0             # detector's own confidence [0,1]

    def dedupe_key(self) -> str:
        return f"{self.rule}\x1f{self.source_ip}\x1f{self.asset}\x1f{self.user}"


@dataclasses.dataclass(frozen=True, slots=True)
class Enrichment:
    """Context attached to an alert during triage."""
    ioc_hits: int = 0             # indicators matching threat intel
    asset_criticality: int = 1    # 0 crown-jewel .. higher = less critical
    source_is_known_bad: bool = False
    source_is_known_good: bool = False   # e.g. a sanctioned scanner
    prior_true_positives: int = 0        # history for this dedupe key


@dataclasses.dataclass(frozen=True, slots=True)
class TriageResult:
    alert_id: str
    disposition: Disposition
    confidence: float
    rationale: tuple[str, ...]

    @property
    def auto_actioned(self) -> bool:
        return self.disposition is not Disposition.ABSTAIN
