"""Playbook generator tests."""
from __future__ import annotations

import json

from soc_analyst.alert import Alert, Incident
from soc_analyst.playbook import PlaybookGenerator, _load_catalog


class _StubLLM:
    def __init__(self, payload):
        self.payload = payload
        self.last_prompt = None

    def chat_simple(self, prompt, **kw):
        self.last_prompt = prompt
        return self.payload


def _inc(techniques=("T1059.001",), host="WS-01", user="alice",
         severity="high"):
    a = Alert.make("splunk", "t", severity=severity,
                   host=host, user=user)
    inc = Incident(incident_id="i1", alerts=[a],
                   techniques=list(techniques))
    inc.severity = severity
    return inc


def test_catalog_has_required_actions():
    cat = _load_catalog()
    assert "isolate_host" in cat
    assert "open_ticket" in cat
    assert "collect_logs" in cat


def test_heuristic_emits_default_when_no_techniques():
    pb = PlaybookGenerator().generate(_inc(techniques=()))
    ids = [s.action_id for s in pb.steps]
    assert "isolate_host" in ids


def test_heuristic_for_lsass_dump_includes_credential_steps():
    pb = PlaybookGenerator().generate(_inc(techniques=("T1003.001",)))
    ids = [s.action_id for s in pb.steps]
    assert "rotate_credentials" in ids
    assert "force_reauth" in ids


def test_heuristic_for_ransomware_includes_restore():
    pb = PlaybookGenerator().generate(_inc(techniques=("T1486",)))
    ids = [s.action_id for s in pb.steps]
    assert "restore_from_backup" in ids
    assert "isolate_host" in ids


def test_steps_always_start_with_open_ticket():
    pb = PlaybookGenerator().generate(_inc())
    assert pb.steps[0].action_id == "open_ticket"


def test_steps_end_with_collect_logs():
    pb = PlaybookGenerator().generate(_inc())
    assert pb.steps[-1].action_id == "collect_logs"


def test_command_template_filled_with_host():
    pb = PlaybookGenerator().generate(_inc(host="MY-HOST"))
    isolate = next(s for s in pb.steps
                   if s.action_id == "isolate_host")
    assert "MY-HOST" in isolate.command
    assert isolate.needs_input is False


def test_unknown_field_marks_needs_input():
    inc = _inc(techniques=("T1059.001",), host=None, user=None)
    pb = PlaybookGenerator().generate(inc)
    kill = next((s for s in pb.steps
                 if s.action_id == "kill_process"), None)
    if kill is not None:
        assert kill.needs_input is True
        assert "<unknown>" in kill.command


def test_llm_action_whitelist_drops_unknown():
    payload = json.dumps({"steps": [
        {"action_id": "isolate_host", "rationale": "ok"},
        {"action_id": "DROP_TABLE_USERS", "rationale": "evil"},
    ]})
    pb = PlaybookGenerator(llm=_StubLLM(payload)).generate(_inc())
    ids = [s.action_id for s in pb.steps]
    assert "isolate_host" in ids
    assert "DROP_TABLE_USERS" not in ids
    assert "DROP_TABLE_USERS" in pb.rejected_actions
    assert pb.used_llm


def test_llm_invalid_json_falls_back_to_heuristic():
    pb = PlaybookGenerator(
        llm=_StubLLM("not json")).generate(_inc(("T1486",)))
    assert not pb.used_llm
    ids = [s.action_id for s in pb.steps]
    assert "restore_from_backup" in ids


def test_llm_error_falls_back():
    class _Boom:
        def chat_simple(self, *a, **kw):
            raise RuntimeError("net")
    pb = PlaybookGenerator(llm=_Boom()).generate(_inc(("T1486",)))
    assert not pb.used_llm
    assert any(s.action_id == "open_ticket" for s in pb.steps)


def test_llm_dedupes_repeated_actions():
    payload = json.dumps({"steps": [
        {"action_id": "isolate_host", "rationale": "1"},
        {"action_id": "isolate_host", "rationale": "2"},
    ]})
    pb = PlaybookGenerator(llm=_StubLLM(payload)).generate(_inc())
    ids = [s.action_id for s in pb.steps]
    assert ids.count("isolate_host") == 1


def test_max_steps_enforced():
    techniques = [
        "T1059.001", "T1059.003", "T1003.001",
        "T1486", "T1190", "T1078", "T1110",
        "T1021.001", "T1021.002", "T1547.001"]
    pb = PlaybookGenerator(max_steps=5).generate(
        _inc(techniques=techniques))
    assert len(pb.steps) <= 5


def test_playbook_to_dict_serialisable():
    pb = PlaybookGenerator().generate(_inc())
    d = pb.to_dict()
    assert json.dumps(d, default=str)
    assert "steps" in d
    assert all("action_id" in s for s in d["steps"])


def test_open_ticket_not_double_added():
    payload = json.dumps({"steps": [
        {"action_id": "open_ticket", "rationale": "yes"},
    ]})
    pb = PlaybookGenerator(llm=_StubLLM(payload)).generate(_inc())
    ids = [s.action_id for s in pb.steps]
    assert ids.count("open_ticket") == 1


def test_collect_logs_not_double_added():
    payload = json.dumps({"steps": [
        {"action_id": "collect_logs", "rationale": "yes"},
    ]})
    pb = PlaybookGenerator(llm=_StubLLM(payload)).generate(_inc())
    ids = [s.action_id for s in pb.steps]
    assert ids.count("collect_logs") == 1


def test_callable_llm():
    payload = json.dumps({"steps": [
        {"action_id": "block_ip", "rationale": "x"}]})
    pb = PlaybookGenerator(
        llm=lambda p: payload).generate(_inc(("T1190",)))
    assert pb.used_llm
    assert any(s.action_id == "block_ip" for s in pb.steps)
