"""End-to-end triage pipeline.

``TriagePipeline.run(records)`` takes a list of normalised dicts (each
with an ``_source`` key) and returns a :class:`TriageReport` with:

- raw normalised alerts
- correlated incidents (with ATT&CK techniques mapped)
- a per-incident playbook
- summary counts and the top-severity incident
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

from .alert import Alert, Incident, normalize_many
from .attack import AttackMapper
from .correlate import IncidentCorrelator
from .playbook import Playbook, PlaybookGenerator
from .score import score_incident


@dataclass
class TriageReport:
    alerts: list[Alert] = field(default_factory=list)
    incidents: list[Incident] = field(default_factory=list)
    playbooks: list[Playbook] = field(default_factory=list)

    def by_severity(self) -> dict[str, int]:
        out = {"info": 0, "low": 0, "medium": 0,
               "high": 0, "critical": 0}
        for inc in self.incidents:
            out[inc.severity] = out.get(inc.severity, 0) + 1
        return out

    def top_incident(self) -> Incident | None:
        if not self.incidents:
            return None
        return max(self.incidents, key=lambda i: i.score)

    def to_dict(self) -> dict:
        return {
            "alert_count": len(self.alerts),
            "incident_count": len(self.incidents),
            "by_severity": self.by_severity(),
            "incidents": [i.to_dict() for i in self.incidents],
            "playbooks": [p.to_dict() for p in self.playbooks],
        }


@dataclass
class TriagePipeline:
    correlator: IncidentCorrelator = field(
        default_factory=IncidentCorrelator)
    mapper: AttackMapper = field(default_factory=AttackMapper)
    playbook_gen: PlaybookGenerator | None = None
    llm: Any = None

    def __post_init__(self):
        if self.playbook_gen is None:
            self.playbook_gen = PlaybookGenerator(llm=self.llm)

    def run(self, records: Iterable[dict]) -> TriageReport:
        alerts = normalize_many(records)
        return self.run_alerts(alerts)

    def run_alerts(self, alerts: Iterable[Alert]) -> TriageReport:
        alerts = list(alerts)
        incidents = self.correlator.correlate(alerts)
        playbooks: list[Playbook] = []
        for inc in incidents:
            self.mapper.map_incident(inc)
            score_incident(inc)
            playbooks.append(self.playbook_gen.generate(inc))
        return TriageReport(alerts=alerts, incidents=incidents,
                            playbooks=playbooks)
