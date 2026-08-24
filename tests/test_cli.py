import json

import pytest

from socagent.cli import EXIT_ESCALATED, EXIT_OK, main


def _alerts(tmp_path, data):
    p = tmp_path / "a.json"
    p.write_text(json.dumps(data))
    return str(p)


def test_escalation_exit_code(tmp_path, capsys):
    data = [{"id": "a1", "rule": "r", "severity": "critical", "raw_score": 0.9,
             "enrichment": {"ioc_hits": 3, "asset_criticality": 0,
                            "source_is_known_bad": True}}]
    assert main(["triage", _alerts(tmp_path, data)]) == EXIT_ESCALATED
    assert "ESCALATE" in capsys.readouterr().out


def test_benign_batch_exit_ok(tmp_path, capsys):
    data = [{"id": "a1", "rule": "r", "severity": "low", "raw_score": 0.05,
             "enrichment": {"asset_criticality": 3, "source_is_known_good": True}}]
    assert main(["triage", _alerts(tmp_path, data)]) == EXIT_OK


def test_json_reports_abstain_rate(tmp_path, capsys):
    data = [{"id": "a1", "rule": "r", "severity": "medium",
             "enrichment": {"ioc_hits": 1}}]
    main(["triage", _alerts(tmp_path, data), "--json"])
    d = json.loads(capsys.readouterr().out)
    assert "abstain_rate" in d and d["abstained"] == 1


def test_version():
    with pytest.raises(SystemExit) as e:
        main(["--version"])
    assert e.value.code == 0
