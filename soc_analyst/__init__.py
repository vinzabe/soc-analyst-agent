"""soc-analyst-agent — autonomous SOC analyst pipeline.

Ingests SIEM alerts (Splunk/Elastic/Sentinel/CrowdStrike-style JSON),
normalises them into a canonical ``Alert`` schema, correlates related
alerts into ``Incident`` clusters, maps each incident to MITRE ATT&CK
techniques, scores severity, and emits an LLM-generated **IR playbook**
that is post-processed against a deterministic action whitelist.

Modules:

- :mod:`soc_analyst.alert` — Alert/Incident schema, normalisers.
- :mod:`soc_analyst.correlate` — heuristic correlation by host/user/time.
- :mod:`soc_analyst.attack` — MITRE ATT&CK technique mapping.
- :mod:`soc_analyst.score` — severity scoring (0..100).
- :mod:`soc_analyst.playbook` — LLM-generated IR steps + safety filter.
- :mod:`soc_analyst.lambda_handler` — AWS Lambda entrypoint shim.
- :mod:`soc_analyst.cli` — `python -m soc_analyst.cli triage <path>`.
"""
from __future__ import annotations

from .alert import (
    Alert,
    Incident,
    normalize,
    normalize_crowdstrike,
    normalize_elastic,
    normalize_sentinel,
    normalize_splunk,
)
from .attack import ATTACK_LIBRARY, AttackMapper
from .correlate import IncidentCorrelator
from .playbook import Playbook, PlaybookGenerator, PlaybookStep
from .score import score_incident
from .triage import TriageReport, TriagePipeline

__all__ = [
    "Alert",
    "ATTACK_LIBRARY",
    "AttackMapper",
    "Incident",
    "IncidentCorrelator",
    "Playbook",
    "PlaybookGenerator",
    "PlaybookStep",
    "TriagePipeline",
    "TriageReport",
    "normalize",
    "normalize_crowdstrike",
    "normalize_elastic",
    "normalize_sentinel",
    "normalize_splunk",
    "score_incident",
]
