"""``python -m soc_analyst.cli triage <records.json>``."""
from __future__ import annotations

import argparse
import json
import os
import sys

from .triage import TriagePipeline


def _maybe_llm():
    if not (os.environ.get("LLM_API_KEY")
            and os.environ.get("LLM_BASE_URL")):
        return None
    try:
        from .llm_client import LLMClient
        return LLMClient(timeout=180.0)
    except Exception:
        return None


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="soc-analyst", description="autonomous SOC triage")
    sub = p.add_subparsers(dest="cmd", required=True)
    tri = sub.add_parser("triage",
                         help="run triage on a JSON list of records")
    tri.add_argument("path", help="path to records.json or '-' for stdin")
    tri.add_argument("--use-llm", action="store_true")
    tri.add_argument("--out", default="-")
    sub.add_parser("list-actions", help="list playbook actions")
    return p


def cmd_triage(args) -> int:
    if args.path == "-":
        records = json.load(sys.stdin)
    else:
        with open(args.path) as fh:
            records = json.load(fh)
    if not isinstance(records, list):
        sys.stderr.write("input must be a JSON array of records\n")
        return 2
    llm = _maybe_llm() if args.use_llm else None
    report = TriagePipeline(llm=llm).run(records)
    text = json.dumps(report.to_dict(), indent=2, default=str)
    if args.out == "-":
        sys.stdout.write(text + "\n")
    else:
        with open(args.out, "w") as fh:
            fh.write(text)
    return 0


def cmd_list_actions(args) -> int:
    from .playbook import _load_catalog
    cat = _load_catalog()
    for aid, info in sorted(cat.items()):
        sys.stdout.write(
            f"{aid}\t{info['category']}\t{info['summary']}\n")
    return 0


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "triage":
        return cmd_triage(args)
    if args.cmd == "list-actions":
        return cmd_list_actions(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
