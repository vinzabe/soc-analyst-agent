"""Correlate alerts into incidents.

Heuristic clustering — no ML. Two alerts join the same incident if
they share at least one of: ``host``, ``user``, ``src_ip``, or
``file_hash`` AND their timestamps are within ``window_seconds`` of
each other.

Disconnected sets become separate incidents. Alerts that share nothing
with any other alert form a singleton incident.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Iterable

from .alert import Alert, Incident, fingerprint


@dataclass
class IncidentCorrelator:
    window_seconds: float = 30 * 60.0  # 30 minutes
    join_keys: tuple[str, ...] = (
        "host", "user", "src_ip", "file_hash")
    dedupe: bool = True

    def correlate(self, alerts: Iterable[Alert]) -> list[Incident]:
        alerts = sorted(list(alerts), key=lambda a: a.timestamp)
        if self.dedupe:
            seen: dict[str, Alert] = {}
            for a in alerts:
                fp = fingerprint(a)
                if fp not in seen:
                    seen[fp] = a
            alerts = sorted(seen.values(), key=lambda a: a.timestamp)
        n = len(alerts)
        parent = list(range(n))

        def find(i):
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        def union(i, j):
            ri, rj = find(i), find(j)
            if ri != rj:
                parent[ri] = rj

        for i in range(n):
            for j in range(i + 1, n):
                a, b = alerts[i], alerts[j]
                if abs(a.timestamp - b.timestamp) > self.window_seconds:
                    continue
                if any(getattr(a, k) and getattr(a, k) == getattr(b, k)
                       for k in self.join_keys):
                    union(i, j)

        groups: dict[int, list[Alert]] = {}
        for i in range(n):
            r = find(i)
            groups.setdefault(r, []).append(alerts[i])

        incidents = []
        for grp in groups.values():
            inc = Incident(
                incident_id="inc-" + uuid.uuid4().hex[:10],
                alerts=sorted(grp, key=lambda a: a.timestamp))
            incidents.append(inc)
        # Sort by first alert time for stable output.
        incidents.sort(
            key=lambda i: (i.alerts[0].timestamp if i.alerts else 0))
        return incidents
