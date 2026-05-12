"""End-to-end pipeline tests."""
from __future__ import annotations

import json

from soc_analyst.triage import TriagePipeline


def test_pipeline_runs_on_example_records(example_records):
    r = TriagePipeline().run(example_records)
    assert len(r.alerts) == len(example_records)
    assert len(r.incidents) >= 1
    assert len(r.playbooks) == len(r.incidents)


def test_top_incident_is_critical(example_records):
    r = TriagePipeline().run(example_records)
    top = r.top_incident()
    assert top is not None
    assert top.severity in ("high", "critical")


def test_top_incident_maps_powershell_and_lsass(example_records):
    r = TriagePipeline().run(example_records)
    top = r.top_incident()
    assert "T1059.001" in top.techniques
    assert "T1003.001" in top.techniques


def test_top_incident_playbook_includes_isolate(example_records):
    r = TriagePipeline().run(example_records)
    top = r.top_incident()
    pb = next(p for p in r.playbooks if p.incident_id == top.incident_id)
    ids = [s.action_id for s in pb.steps]
    assert "isolate_host" in ids
    assert "rotate_credentials" in ids


def test_report_summary_counts_match(example_records):
    r = TriagePipeline().run(example_records)
    counts = r.by_severity()
    assert sum(counts.values()) == len(r.incidents)


def test_report_to_dict_serialisable(example_records):
    r = TriagePipeline().run(example_records)
    d = r.to_dict()
    assert json.dumps(d, default=str)
    assert d["alert_count"] == len(example_records)


def test_pipeline_handles_empty_input():
    r = TriagePipeline().run([])
    assert r.alerts == []
    assert r.incidents == []
    assert r.top_incident() is None


def test_pipeline_skips_records_without_source():
    r = TriagePipeline().run([{"no_source": True}])
    assert r.alerts == []
