"""Alert + normaliser tests."""
from __future__ import annotations

import datetime as dt

import pytest

from soc_analyst.alert import (
    Alert,
    fingerprint,
    normalize,
    normalize_crowdstrike,
    normalize_elastic,
    normalize_many,
    normalize_sentinel,
    normalize_splunk,
)


def test_alert_make_default_id():
    a = Alert.make("splunk", "t")
    assert len(a.alert_id) == 12
    assert a.severity == "low"


def test_alert_make_with_severity_int():
    a = Alert.make("splunk", "t", severity=85)
    assert a.severity == "high"
    a2 = Alert.make("splunk", "t", severity=95)
    assert a2.severity == "critical"


@pytest.mark.parametrize("input,expected", [
    ("informational", "info"), ("warn", "low"), ("Severe", "high"),
    ("medium", "medium"), ("HIGH", "high"), ("critical", "critical"),
    ("3", "medium"), ("5", "critical"),
    ("garbage", "low"),
])
def test_severity_coercion(input, expected):
    a = Alert.make("splunk", "t", severity=input)
    assert a.severity == expected


def test_alert_to_dict_round_trip():
    a = Alert.make("splunk", "t", severity="high",
                   host="HOST", user="alice", src_ip="1.2.3.4")
    d = a.to_dict()
    assert d["severity"] == "high"
    assert d["host"] == "HOST"
    assert d["user"] == "alice"


def test_normalize_splunk_basic():
    e = {"_time": "2025-01-10T12:00:00Z", "host": "WS-01",
         "src_ip": "10.0.0.1", "user": "bob", "severity": "medium",
         "title": "test", "process": "cmd.exe",
         "command_line": "cmd /c whoami"}
    a = normalize_splunk(e)
    assert a.source == "splunk"
    assert a.host == "WS-01"
    assert a.severity == "medium"
    assert a.command_line.startswith("cmd /c")


def test_normalize_elastic_ecs():
    e = {"@timestamp": "2025-01-10T12:00:00Z",
         "event": {"id": "x1", "severity": "high",
                   "action": "process create"},
         "host": {"name": "h"}, "user": {"name": "u"},
         "process": {"name": "powershell.exe",
                     "command_line": "ps -e"}}
    a = normalize_elastic(e)
    assert a.alert_id == "x1"
    assert a.host == "h" and a.user == "u"
    assert a.process == "powershell.exe"


def test_normalize_sentinel_basic():
    e = {"TimeGenerated": "2025-01-10T12:00:00Z",
         "SystemAlertId": "s1", "Severity": "critical",
         "AlertName": "alert", "ComputerName": "WIN-01",
         "AccountName": "alice", "CommandLine": "x"}
    a = normalize_sentinel(e)
    assert a.severity == "critical"
    assert a.host == "WIN-01"
    assert a.command_line == "x"


def test_normalize_crowdstrike_basic():
    e = {"created_timestamp": "2025-01-10T12:00:00Z",
         "detection_id": "cs1", "severity": "high",
         "description": "ransomware", "device_name": "WS-1",
         "user_name": "u", "filename": "vssadmin.exe",
         "cmdline": "vssadmin delete shadows", "sha256": "deadbeef"}
    a = normalize_crowdstrike(e)
    assert a.alert_id == "cs1"
    assert a.process == "vssadmin.exe"
    assert a.file_hash == "deadbeef"


def test_normalize_unknown_source_raises():
    with pytest.raises(ValueError):
        normalize("unknown", {})


def test_normalize_many_via_source_key():
    recs = [
        {"_source": "splunk", "title": "x", "severity": "low"},
        {"_source": "elastic", "event": {"action": "y"}},
    ]
    out = normalize_many(recs)
    assert len(out) == 2
    assert out[0].source == "splunk"
    assert out[1].source == "elastic"


def test_normalize_many_skips_records_without_source():
    out = normalize_many([{"no_source": True}])
    assert out == []


def test_fingerprint_stable():
    a1 = Alert.make("s", "t", host="h", user="u", src_ip="1.1.1.1")
    a2 = Alert.make("s", "t", host="h", user="u", src_ip="1.1.1.1",
                    timestamp=999999.0)  # different ts
    assert fingerprint(a1) == fingerprint(a2)


def test_fingerprint_distinguishes_users():
    a1 = Alert.make("s", "t", host="h", user="alice")
    a2 = Alert.make("s", "t", host="h", user="bob")
    assert fingerprint(a1) != fingerprint(a2)


def test_parse_timestamp_iso_z():
    a = normalize("splunk", {"_time": "2025-01-10T12:00:00Z",
                              "title": "x"})
    assert isinstance(a.timestamp, float)
    assert a.timestamp > 0


def test_parse_timestamp_datetime_object():
    ts = dt.datetime(2025, 1, 10, 12, 0,
                     tzinfo=dt.timezone.utc)
    a = normalize("splunk", {"_time": ts, "title": "x"})
    assert abs(a.timestamp - ts.timestamp()) < 1e-3


def test_normalize_handles_missing_fields_gracefully():
    a = normalize("splunk", {})
    assert a.source == "splunk"
    assert a.severity == "low"
    assert a.title  # has fallback
