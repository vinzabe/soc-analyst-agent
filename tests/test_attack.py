"""ATT&CK mapper tests."""
from __future__ import annotations

from soc_analyst.alert import Alert, Incident
from soc_analyst.attack import ATTACK_LIBRARY, AttackMapper


def _a(**kw):
    kw.setdefault("source", "splunk")
    kw.setdefault("title", "")
    return Alert.make(**kw)


def test_library_nonempty():
    assert len(ATTACK_LIBRARY) >= 10
    ids = {p.technique_id for p in ATTACK_LIBRARY}
    assert "T1059.001" in ids
    assert "T1486" in ids
    assert "T1003.001" in ids


def test_map_text_powershell_encoded():
    m = AttackMapper().map_text(
        "powershell.exe -EncodedCommand SQBFAFgA")
    ids = [p.technique_id for p in m]
    assert "T1059.001" in ids


def test_map_text_lsass_dump():
    m = AttackMapper().map_text(
        "procdump.exe -ma lsass.exe lsass.dmp")
    ids = [p.technique_id for p in m]
    assert "T1003.001" in ids


def test_map_text_ransomware():
    m = AttackMapper().map_text(
        "vssadmin delete shadows /all /quiet")
    ids = [p.technique_id for p in m]
    assert "T1486" in ids


def test_map_text_smb_admin_shares():
    m = AttackMapper().map_text(r"net use \\WS-02\C$ /user:admin")
    ids = [p.technique_id for p in m]
    assert "T1021.002" in ids


def test_map_text_sqli():
    m = AttackMapper().map_text("SQLi attempt on /api/login")
    ids = [p.technique_id for p in m]
    assert "T1190" in ids


def test_map_text_brute_force():
    m = AttackMapper().map_text("many failed authentication events")
    ids = [p.technique_id for p in m]
    assert "T1110" in ids


def test_map_text_no_match():
    m = AttackMapper().map_text("just a normal log entry")
    assert m == []


def test_map_text_empty():
    assert AttackMapper().map_text("") == []
    assert AttackMapper().map_text(None) == []


def test_map_alert_uses_all_text_fields():
    a = _a(title="x", process="powershell.exe",
           command_line="powershell -enc SQBFAFgA")
    m = AttackMapper().map_alert(a)
    assert any(p.technique_id == "T1059.001" for p in m)


def test_map_incident_dedupes_techniques():
    a1 = _a(title="powershell encoded",
            command_line="powershell -enc x")
    a2 = _a(title="powershell encoded",
            command_line="powershell -EncodedCommand y")
    inc = Incident(incident_id="i1", alerts=[a1, a2])
    techs = AttackMapper().map_incident(inc)
    assert techs.count("T1059.001") == 1


def test_map_incident_writes_into_incident():
    a = _a(title="ransomware behaviour",
           command_line="vssadmin delete shadows")
    inc = Incident(incident_id="i", alerts=[a])
    AttackMapper().map_incident(inc)
    assert "T1486" in inc.techniques


def test_attack_pattern_to_dict():
    p = ATTACK_LIBRARY[0]
    d = p.to_dict()
    assert "technique_id" in d and "name" in d and "tactic" in d
