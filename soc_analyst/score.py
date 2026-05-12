"""Severity scoring for incidents.

We compute a 0..100 score from:

- max alert severity in the incident
- count of distinct ATT&CK tactics covered (kill-chain breadth)
- count of distinct hosts (lateral movement signal)
- presence of "high-leverage" techniques (T1003.001 lsass dump,
  T1486 ransomware impact, T1190 public-facing exploit)

The integer score is then mapped to a discrete severity label.
"""
from __future__ import annotations

from .alert import Incident
from .attack import ATTACK_LIBRARY


_SEV_BASE = {
    "info": 5, "low": 15, "medium": 35,
    "high": 60, "critical": 85,
}

_HIGH_LEVERAGE = {"T1003.001", "T1486", "T1190", "T1078"}


def _label(score: int) -> str:
    if score >= 85:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    if score >= 10:
        return "low"
    return "info"


def score_incident(incident: Incident) -> tuple[int, str]:
    if not incident.alerts:
        incident.score = 0
        incident.severity = "info"
        return 0, "info"
    base = max(_SEV_BASE.get(a.severity, 5) for a in incident.alerts)
    breadth_bonus = 0
    tactics: set[str] = set()
    for tid in incident.techniques:
        for pat in ATTACK_LIBRARY:
            if pat.technique_id == tid:
                tactics.add(pat.tactic)
                if tid in _HIGH_LEVERAGE:
                    breadth_bonus += 10
                break
    breadth_bonus += min(15, 3 * (len(tactics) - 1))
    host_bonus = min(15, 3 * max(0, len(incident.hosts) - 1))
    user_bonus = min(8, 2 * max(0, len(incident.users) - 1))
    score = min(100, base + breadth_bonus + host_bonus + user_bonus)
    incident.score = score
    incident.severity = _label(score)
    return score, incident.severity
