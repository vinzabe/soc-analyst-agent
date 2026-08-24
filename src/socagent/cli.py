"""CLI: triage a batch of alerts from JSON. Exit codes: 0 (no escalations),
2 (escalations present — a human should look), 1 error.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .model import Alert, Disposition, Enrichment
from .pipeline import run_batch

EXIT_OK, EXIT_ERROR, EXIT_ESCALATED = 0, 1, 2


def _load(path: str) -> list[tuple[Alert, Enrichment]]:
    data: list[dict[str, Any]] = json.loads(Path(path).read_text())
    out = []
    for d in data:
        a = Alert(id=d["id"], rule=d["rule"], severity=d.get("severity", "medium"),
                  source_ip=d.get("source_ip", ""), user=d.get("user", ""),
                  asset=d.get("asset", ""),
                  indicators=tuple(d.get("indicators", [])),
                  raw_score=float(d.get("raw_score", 0.0)))
        e = d.get("enrichment", {})
        enr = Enrichment(
            ioc_hits=int(e.get("ioc_hits", 0)),
            asset_criticality=int(e.get("asset_criticality", 1)),
            source_is_known_bad=bool(e.get("source_is_known_bad", False)),
            source_is_known_good=bool(e.get("source_is_known_good", False)),
            prior_true_positives=int(e.get("prior_true_positives", 0)))
        out.append((a, enr))
    return out


def cmd_triage(a: argparse.Namespace) -> int:
    report = run_batch(_load(a.alerts), confidence_threshold=a.threshold)
    if a.json:
        print(json.dumps({
            "escalated": report.escalated, "auto_closed": report.auto_closed,
            "abstained": report.abstained, "abstain_rate": report.abstain_rate,
            "automation_rate": report.automation_rate,
            "duplicates_collapsed": report.duplicates_collapsed,
            "results": [{"alert": r.alert_id, "disposition": r.disposition.value,
                         "confidence": r.confidence, "rationale": list(r.rationale)}
                        for r in report.results]}, indent=2))
    else:
        print(f"triaged {len(report.results)} unique alerts "
              f"({report.duplicates_collapsed} duplicates collapsed)")
        print(f"  escalated: {report.escalated}  auto-closed: {report.auto_closed}"
              f"  abstained: {report.abstained}")
        print(f"  automation rate: {report.automation_rate:.0%}  "
              f"abstain rate: {report.abstain_rate:.0%}\n")
        for r in report.results:
            if r.disposition is Disposition.TRUE_POSITIVE:
                mark = "🔴 ESCALATE"
            elif r.disposition is Disposition.FALSE_POSITIVE:
                mark = "⚪ auto-close"
            else:
                mark = "🟡 review"
            print(f"  {mark}  {r.alert_id} ({r.confidence:.2f}): {r.rationale[0]}")
    return EXIT_ESCALATED if report.escalated else EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="socagent", description=__doc__)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("triage", help="triage a batch of alerts")
    t.add_argument("alerts", help="JSON array of alert objects")
    t.add_argument("--threshold", type=float, default=0.8,
                   help="confidence needed to auto-action (else abstain)")
    t.add_argument("--json", action="store_true")
    t.set_defaults(func=cmd_triage)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        rc: int = args.func(args)
        return rc
    except (OSError, ValueError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
