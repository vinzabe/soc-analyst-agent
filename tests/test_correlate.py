"""IncidentCorrelator tests."""
from __future__ import annotations

from soc_analyst.alert import Alert
from soc_analyst.correlate import IncidentCorrelator


def _alert(**kw):
    kw.setdefault("source", "splunk")
    kw.setdefault("title", "t")
    kw.setdefault("timestamp", 1000.0)
    return Alert.make(**kw)


def test_empty_input():
    assert IncidentCorrelator().correlate([]) == []


def test_singleton_alert_one_incident():
    inc = IncidentCorrelator().correlate([_alert(host="A")])
    assert len(inc) == 1
    assert len(inc[0].alerts) == 1


def test_two_alerts_same_host_join():
    a = _alert(title="t1", host="A", timestamp=1000.0)
    b = _alert(title="t2", host="A", timestamp=1100.0)
    inc = IncidentCorrelator().correlate([a, b])
    assert len(inc) == 1
    assert len(inc[0].alerts) == 2


def test_two_alerts_different_host_split():
    a = _alert(title="t1", host="A", timestamp=1000.0)
    b = _alert(title="t2", host="B", timestamp=1100.0)
    inc = IncidentCorrelator().correlate([a, b])
    assert len(inc) == 2


def test_two_alerts_outside_window_split():
    a = _alert(title="t1", host="A", timestamp=1000.0)
    b = _alert(title="t2", host="A", timestamp=10000.0)
    inc = IncidentCorrelator(window_seconds=600).correlate([a, b])
    assert len(inc) == 2


def test_user_join_key():
    a = _alert(title="t1", user="alice", timestamp=1000.0)
    b = _alert(title="t2", user="alice", timestamp=1100.0)
    inc = IncidentCorrelator().correlate([a, b])
    assert len(inc) == 1


def test_src_ip_join_key():
    a = _alert(title="t1", src_ip="1.1.1.1", timestamp=1000.0)
    b = _alert(title="t2", src_ip="1.1.1.1", timestamp=1100.0)
    inc = IncidentCorrelator().correlate([a, b])
    assert len(inc) == 1


def test_file_hash_join_key():
    a = _alert(title="t1", file_hash="abc", timestamp=1000.0)
    b = _alert(title="t2", file_hash="abc", timestamp=1100.0)
    inc = IncidentCorrelator().correlate([a, b])
    assert len(inc) == 1


def test_dedupe_identical_alerts():
    a = _alert(host="H", title="x", user="u", timestamp=1000.0)
    b = _alert(host="H", title="x", user="u", timestamp=1010.0)
    # Same fingerprint -> dedup keeps one.
    inc = IncidentCorrelator().correlate([a, b])
    assert sum(len(i.alerts) for i in inc) == 1


def test_dedupe_disabled_keeps_both():
    a = _alert(host="H", title="x", user="u", timestamp=1000.0)
    b = _alert(host="H", title="x", user="u", timestamp=1010.0)
    inc = IncidentCorrelator(dedupe=False).correlate([a, b])
    assert sum(len(i.alerts) for i in inc) == 2


def test_chain_of_three_alerts_via_transitivity():
    """A-B share host, B-C share user; all 3 should join."""
    a = _alert(host="H", user="alice", timestamp=1000.0)
    b = _alert(host="H", user="bob", timestamp=1100.0)
    c = _alert(host="X", user="bob", timestamp=1200.0)
    inc = IncidentCorrelator().correlate([a, b, c])
    assert len(inc) == 1
    assert len(inc[0].alerts) == 3


def test_incident_hosts_users_collated():
    a = _alert(host="A", user="u1", timestamp=1000.0)
    b = _alert(host="B", user="u2",
               src_ip=None, file_hash=None, timestamp=1100.0)
    # a has host A, b has host B -> separate.
    incs = IncidentCorrelator().correlate([a, b])
    assert len(incs) == 2


def test_incident_id_unique_per_group():
    a = _alert(host="A", timestamp=1000.0)
    b = _alert(host="B", timestamp=1100.0)
    incs = IncidentCorrelator().correlate([a, b])
    assert incs[0].incident_id != incs[1].incident_id


def test_correlator_sorted_by_first_alert_time():
    a = _alert(host="A", timestamp=2000.0)
    b = _alert(host="B", timestamp=1000.0)
    incs = IncidentCorrelator().correlate([a, b])
    assert incs[0].alerts[0].timestamp <= incs[1].alerts[0].timestamp
