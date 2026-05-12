"""Canonical alert schema + per-vendor normalisers.

Every SIEM stores its alerts in a different shape. We normalise into:

::

    Alert(
        alert_id, source, timestamp, severity, title,
        host=None, user=None, src_ip=None, dst_ip=None,
        process=None, command_line=None, file_hash=None,
        domain=None, raw=...,  # original event for forensics
    )

An :class:`Incident` is a list of correlated Alerts plus mapped ATT&CK
technique ids and a computed severity.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import uuid
from dataclasses import dataclass, field
from typing import Any, Iterable


_VALID_SEVERITY = ("info", "low", "medium", "high", "critical")


def _coerce_severity(value: Any) -> str:
    if value is None:
        return "low"
    if isinstance(value, (int, float)):
        v = int(value)
        if v >= 90:
            return "critical"
        if v >= 70:
            return "high"
        if v >= 40:
            return "medium"
        if v >= 10:
            return "low"
        return "info"
    s = str(value).strip().lower()
    aliases = {
        "informational": "info", "warn": "low", "warning": "low",
        "moderate": "medium", "severe": "high",
        "1": "low", "2": "low", "3": "medium", "4": "high",
        "5": "critical",
    }
    s = aliases.get(s, s)
    return s if s in _VALID_SEVERITY else "low"


def _parse_ts(value: Any) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, dt.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=dt.timezone.utc)
        return value.timestamp()
    if isinstance(value, str) and value:
        # Try common ISO-8601 forms.
        v = value.replace("Z", "+00:00")
        try:
            return dt.datetime.fromisoformat(v).timestamp()
        except ValueError:
            pass
    return dt.datetime.now(dt.timezone.utc).timestamp()


@dataclass
class Alert:
    alert_id: str
    source: str
    timestamp: float
    severity: str
    title: str
    host: str | None = None
    user: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    process: str | None = None
    command_line: str | None = None
    file_hash: str | None = None
    domain: str | None = None
    raw: dict = field(default_factory=dict)

    def __post_init__(self):
        self.severity = _coerce_severity(self.severity)

    def to_dict(self) -> dict:
        return {k: getattr(self, k) for k in (
            "alert_id", "source", "timestamp", "severity", "title",
            "host", "user", "src_ip", "dst_ip", "process",
            "command_line", "file_hash", "domain", "raw")}

    @classmethod
    def make(cls, source: str, title: str,
             severity: str = "low", **kw) -> "Alert":
        return cls(
            alert_id=kw.pop("alert_id", uuid.uuid4().hex[:12]),
            source=source,
            timestamp=kw.pop("timestamp", _parse_ts(None)),
            severity=severity, title=title, **kw)


@dataclass
class Incident:
    incident_id: str
    alerts: list[Alert] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)
    severity: str = "low"
    score: int = 0

    @property
    def hosts(self) -> list[str]:
        return sorted({a.host for a in self.alerts if a.host})

    @property
    def users(self) -> list[str]:
        return sorted({a.user for a in self.alerts if a.user})

    @property
    def src_ips(self) -> list[str]:
        return sorted({a.src_ip for a in self.alerts if a.src_ip})

    def to_dict(self) -> dict:
        return {
            "incident_id": self.incident_id,
            "alert_count": len(self.alerts),
            "alerts": [a.to_dict() for a in self.alerts],
            "techniques": list(self.techniques),
            "severity": self.severity,
            "score": int(self.score),
            "hosts": self.hosts,
            "users": self.users,
            "src_ips": self.src_ips,
        }


# ---- normalisers ----------------------------------------------------
def normalize_splunk(event: dict) -> Alert:
    """Splunk-style: ``{_time, sourcetype, event_id, severity, ...}``."""
    raw = dict(event)
    return Alert.make(
        source="splunk",
        alert_id=str(event.get("event_id") or event.get("_cd") or
                     uuid.uuid4().hex[:12]),
        timestamp=_parse_ts(event.get("_time") or event.get("timestamp")),
        severity=event.get("severity", "low"),
        title=event.get("title") or event.get("signature")
              or event.get("sourcetype") or "splunk-event",
        host=event.get("host") or event.get("dest"),
        user=event.get("user"),
        src_ip=event.get("src_ip") or event.get("src"),
        dst_ip=event.get("dest_ip") or event.get("dest"),
        process=event.get("process"),
        command_line=event.get("command_line"),
        file_hash=event.get("file_hash") or event.get("md5"),
        domain=event.get("domain") or event.get("query"),
        raw=raw,
    )


def normalize_elastic(event: dict) -> Alert:
    """Elastic ECS-ish:
    ``{event:{...}, host:{name}, user:{name}, source:{ip}, ...}``."""
    raw = dict(event)
    e = event.get("event", {})
    h = event.get("host", {})
    u = event.get("user", {})
    src = event.get("source", {})
    dst = event.get("destination", {})
    proc = event.get("process", {})
    file = event.get("file", {})
    return Alert.make(
        source="elastic",
        alert_id=str(e.get("id") or event.get("_id") or
                     uuid.uuid4().hex[:12]),
        timestamp=_parse_ts(event.get("@timestamp")),
        severity=e.get("severity", "low"),
        title=e.get("action") or event.get("message") or "elastic-event",
        host=h.get("name") or h.get("hostname"),
        user=u.get("name"),
        src_ip=src.get("ip"),
        dst_ip=dst.get("ip"),
        process=proc.get("name"),
        command_line=proc.get("command_line"),
        file_hash=(file.get("hash", {}).get("sha256")
                   or file.get("hash", {}).get("md5")),
        domain=(event.get("dns", {}) or {}).get("question",
                                                {}).get("name"),
        raw=raw,
    )


def normalize_sentinel(event: dict) -> Alert:
    """Microsoft Sentinel-style:
    ``{TimeGenerated, AlertName, Severity, ComputerName, ...}``."""
    raw = dict(event)
    return Alert.make(
        source="sentinel",
        alert_id=str(event.get("SystemAlertId")
                     or uuid.uuid4().hex[:12]),
        timestamp=_parse_ts(event.get("TimeGenerated")),
        severity=event.get("Severity", "low"),
        title=event.get("AlertName") or event.get("DisplayName")
              or "sentinel-alert",
        host=event.get("ComputerName"),
        user=event.get("AccountName") or event.get("UserPrincipalName"),
        src_ip=event.get("SourceIp"),
        dst_ip=event.get("DestinationIp"),
        process=event.get("ProcessName"),
        command_line=event.get("CommandLine"),
        file_hash=event.get("FileHash"),
        domain=event.get("Url") or event.get("Domain"),
        raw=raw,
    )


def normalize_crowdstrike(event: dict) -> Alert:
    """CrowdStrike-Falcon-ish detection schema."""
    raw = dict(event)
    return Alert.make(
        source="crowdstrike",
        alert_id=str(event.get("detection_id")
                     or event.get("composite_id")
                     or uuid.uuid4().hex[:12]),
        timestamp=_parse_ts(
            event.get("created_timestamp") or event.get("timestamp")),
        severity=event.get("severity", "low"),
        title=event.get("description") or event.get("technique")
              or event.get("name") or "falcon-detection",
        host=event.get("device_name") or event.get("hostname"),
        user=event.get("user_name"),
        src_ip=event.get("local_ip"),
        dst_ip=event.get("external_ip"),
        process=event.get("filename"),
        command_line=event.get("cmdline"),
        file_hash=event.get("sha256")
                  or event.get("md5"),
        domain=event.get("domain"),
        raw=raw,
    )


_NORMALISERS = {
    "splunk": normalize_splunk,
    "elastic": normalize_elastic,
    "sentinel": normalize_sentinel,
    "crowdstrike": normalize_crowdstrike,
}


def normalize(source: str, event: dict) -> Alert:
    fn = _NORMALISERS.get(source)
    if fn is None:
        raise ValueError(f"unknown SIEM source: {source!r}")
    return fn(event)


def normalize_many(records: Iterable[dict]) -> list[Alert]:
    """Best-effort: each record must have ``_source`` selecting the
    normaliser, e.g. ``{"_source": "splunk", ...vendor fields...}``."""
    out = []
    for rec in records:
        src = rec.get("_source")
        if src is None:
            continue
        body = {k: v for k, v in rec.items() if k != "_source"}
        out.append(normalize(src, body))
    return out


def fingerprint(alert: Alert) -> str:
    """Stable hash for dedupe across re-emitted alerts."""
    parts = "|".join(str(x) for x in (
        alert.source, alert.title, alert.host, alert.user,
        alert.src_ip, alert.dst_ip, alert.process,
        alert.command_line, alert.file_hash, alert.domain))
    return hashlib.blake2b(parts.encode("utf-8"),
                           digest_size=8).hexdigest()
