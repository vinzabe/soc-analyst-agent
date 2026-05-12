"""Severity scoring tests."""
from __future__ import annotations

from soc_analyst.alert import Alert, Incident
from soc_analyst.score import score_incident


def _inc(alerts, techniques=()):
    inc = Incident(incident_id="i1", alerts=list(alerts),
                   techniques=list(techniques))
    return inc


def _a(severity="low", host=None, user=None):
    return Alert.make("splunk", "t", severity=severity,
                      host=host, user=user)


def test_empty_incident_zero_score():
    s, lbl = score_incident(_inc([]))
    assert s == 0 and lbl == "info"


def test_low_severity_alert_low_label():
    s, lbl = score_incident(_inc([_a("low")]))
    assert lbl == "low"


def test_critical_alert_high_or_critical():
    s, lbl = score_incident(_inc([_a("critical")]))
    assert lbl in ("high", "critical")


def test_high_leverage_technique_boosts_score():
    base, _ = score_incident(_inc([_a("medium", host="A")],
                                  techniques=["T1547.001"]))
    boosted, _ = score_incident(_inc([_a("medium", host="A")],
                                     techniques=["T1003.001"]))
    assert boosted > base


def test_multiple_hosts_boost_score():
    one_host = _inc([_a("medium", host="A")], techniques=["T1059.001"])
    two_hosts = _inc([_a("medium", host="A"), _a("medium", host="B")],
                     techniques=["T1059.001"])
    s1, _ = score_incident(one_host)
    s2, _ = score_incident(two_hosts)
    assert s2 > s1


def test_multiple_users_boost_score():
    one_u = _inc([_a("medium", host="A", user="alice")])
    two_u = _inc([_a("medium", host="A", user="alice"),
                  _a("medium", host="A", user="bob")])
    assert score_incident(two_u)[0] > score_incident(one_u)[0]


def test_multiple_tactics_boost_score():
    one_t = _inc([_a("medium")], techniques=["T1059.001"])
    multi = _inc([_a("medium")],
                 techniques=["T1059.001", "T1486", "T1110"])
    assert score_incident(multi)[0] > score_incident(one_t)[0]


def test_score_capped_at_100():
    big = _inc([_a("critical", host=f"H{i}", user=f"u{i}")
                for i in range(50)],
               techniques=["T1003.001", "T1486", "T1190", "T1078",
                           "T1059.001", "T1021.001"])
    s, _ = score_incident(big)
    assert s == 100


def test_score_writes_into_incident():
    inc = _inc([_a("critical")])
    score_incident(inc)
    assert inc.score > 0
    assert inc.severity in ("info", "low", "medium",
                            "high", "critical")


def test_unknown_technique_does_not_crash():
    inc = _inc([_a("medium")], techniques=["T9999.999"])
    s, _ = score_incident(inc)
    assert isinstance(s, int)
