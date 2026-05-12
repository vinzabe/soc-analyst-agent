"""LLM_LIVE: 5 tests covering LLM-driven playbook generation."""
from __future__ import annotations

import json
import os

import pytest

from soc_analyst.alert import Alert, Incident
from soc_analyst.playbook import PlaybookGenerator

LIVE = os.environ.get("LLM_LIVE", "0") == "1"
pytestmark = pytest.mark.skipif(not LIVE, reason="LLM_LIVE not set")


_INCIDENT = Incident(
    incident_id="i-live",
    alerts=[
        Alert.make("splunk", "PowerShell -EncodedCommand from WS-01",
                   severity="high", host="WS-01", user="alice",
                   process="powershell.exe",
                   command_line="powershell -enc SQBFAFgA"),
        Alert.make("crowdstrike",
                   "lsass memory dump via procdump",
                   severity="critical", host="WS-01", user="alice",
                   process="procdump.exe",
                   command_line="procdump -ma lsass.exe lsass.dmp"),
    ],
    techniques=["T1059.001", "T1003.001"],
)
_INCIDENT.severity = "critical"
_INCIDENT.score = 95


class _LiveCache:
    _llm = None
    _pb = None

    @classmethod
    def llm(cls):
        if cls._llm is None:
            from soc_analyst.llm_client import LLMClient
            cls._llm = LLMClient(timeout=180.0)
        return cls._llm

    @classmethod
    def pb(cls):
        if cls._pb is None:
            cls._pb = PlaybookGenerator(llm=cls.llm()).generate(
                _INCIDENT)
        return cls._pb


def test_live_playbook_used_llm():
    pb = _LiveCache.pb()
    assert pb.used_llm


def test_live_playbook_includes_open_ticket():
    pb = _LiveCache.pb()
    ids = [s.action_id for s in pb.steps]
    assert "open_ticket" in ids


def test_live_playbook_includes_collect_logs():
    pb = _LiveCache.pb()
    ids = [s.action_id for s in pb.steps]
    assert "collect_logs" in ids


def test_live_playbook_has_no_invented_actions():
    """Anti-hallucination: every emitted step must be in the catalog."""
    from soc_analyst.playbook import _load_catalog
    pb = _LiveCache.pb()
    cat = _load_catalog()
    for s in pb.steps:
        assert s.action_id in cat


def test_live_playbook_serialisable():
    pb = _LiveCache.pb()
    d = pb.to_dict()
    assert json.dumps(d, default=str)
    assert d["used_llm"] is True
    assert len(d["steps"]) >= 2
