"""LLM-generated IR playbook with deterministic safety filter.

The LLM is asked to choose actions from the bundled action catalog
(``playbooks/base.json``). Output is post-processed to:

1. Drop any action id not in the catalog.
2. Render its command from the catalog template using incident
   metadata (host/user/etc.). Missing metadata is replaced with
   ``<unknown>`` and the step is flagged ``needs_input=True``.
3. Always prepend ``open_ticket`` and append
   ``collect_logs`` for evidence preservation, regardless of LLM
   output (defense-in-depth defaults).

If no LLM is configured we use a deterministic mapping from ATT&CK
technique id -> action ids.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any

from .alert import Incident


_BASE = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    "playbooks", "base.json")


@dataclass
class PlaybookStep:
    action_id: str
    summary: str
    command: str
    category: str
    needs_input: bool = False
    rationale: str = ""

    def to_dict(self) -> dict:
        return {
            "action_id": self.action_id,
            "summary": self.summary,
            "command": self.command,
            "category": self.category,
            "needs_input": self.needs_input,
            "rationale": self.rationale,
        }


@dataclass
class Playbook:
    incident_id: str
    steps: list[PlaybookStep] = field(default_factory=list)
    used_llm: bool = False
    rejected_actions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "incident_id": self.incident_id,
            "used_llm": self.used_llm,
            "steps": [s.to_dict() for s in self.steps],
            "rejected_actions": list(self.rejected_actions),
        }


def _load_catalog(path: str = _BASE) -> dict[str, dict]:
    with open(path) as fh:
        data = json.load(fh)
    return {a["id"]: a for a in data["actions"]}


_TECHNIQUE_DEFAULTS: dict[str, list[str]] = {
    "T1059.001": ["isolate_host", "kill_process", "collect_memory"],
    "T1059.003": ["isolate_host", "kill_process"],
    "T1218.011": ["isolate_host", "collect_logs"],
    "T1218.005": ["isolate_host", "collect_logs"],
    "T1003.001": ["isolate_host", "rotate_credentials",
                  "force_reauth", "collect_memory"],
    "T1110": ["disable_account", "force_reauth", "block_ip"],
    "T1021.001": ["isolate_host", "force_reauth"],
    "T1021.002": ["isolate_host", "force_reauth", "check_persistence"],
    "T1486": ["isolate_host", "restore_from_backup",
              "scan_for_ioc", "notify_user"],
    "T1190": ["block_ip", "isolate_host", "collect_logs"],
    "T1055": ["isolate_host", "collect_memory", "kill_process"],
    "T1547.001": ["check_persistence", "isolate_host"],
    "T1071.001": ["block_domain", "block_ip", "scan_for_ioc"],
    "T1568.002": ["block_domain"],
    "T1105": ["isolate_host", "scan_for_ioc"],
    "T1078": ["disable_account", "force_reauth", "rotate_credentials"],
}


@dataclass
class PlaybookGenerator:
    llm: Any = None
    catalog: dict[str, dict] = field(default_factory=_load_catalog)
    max_steps: int = 12

    SYSTEM = (
        "You are an incident response coordinator. Given an incident "
        "with mapped MITRE ATT&CK techniques, output a JSON list of "
        "action steps. Each step must be one of the action ids in the "
        "provided catalog. Reply STRICTLY as JSON of the form:\n"
        '{{"steps": [{{"action_id": "...", "rationale": "..."}}, '
        '...]}}\n'
        "Catalog actions: {actions}\n"
        "Incident JSON:\n{incident}\n"
    )

    def generate(self, incident: Incident) -> Playbook:
        pb = Playbook(incident_id=incident.incident_id)
        if self.llm is None:
            self._heuristic(incident, pb)
        else:
            try:
                self._llm_steps(incident, pb)
            except Exception as exc:
                self._heuristic(
                    incident, pb,
                    rationale_suffix=f" [llm error: {exc!r}]")
        # Always prepend open_ticket and append collect_logs.
        self._prepend_default(pb, incident, "open_ticket",
                              "default: open IR ticket")
        self._append_default(pb, incident, "collect_logs",
                             "default: preserve evidence")
        # Trim to max_steps.
        pb.steps = pb.steps[: self.max_steps]
        return pb

    # ----- internals -----------------------------------------------
    def _heuristic(self, incident: Incident, pb: Playbook,
                   rationale_suffix: str = "") -> None:
        ids: list[str] = []
        for tid in incident.techniques:
            for aid in _TECHNIQUE_DEFAULTS.get(tid, []):
                if aid not in ids:
                    ids.append(aid)
        if not ids:
            ids = ["isolate_host", "scan_for_ioc"]
        for aid in ids:
            step = self._build_step(
                aid, incident,
                rationale=f"heuristic for techniques {','.join(incident.techniques) or 'n/a'}{rationale_suffix}")
            if step is not None:
                pb.steps.append(step)

    def _llm_steps(self, incident: Incident, pb: Playbook) -> None:
        prompt = self.SYSTEM.format(
            actions=", ".join(sorted(self.catalog)),
            incident=json.dumps(incident.to_dict(), default=str)[:3000])
        if hasattr(self.llm, "chat_simple"):
            raw = self.llm.chat_simple(
                prompt, max_tokens=600, temperature=0.0)
        else:
            raw = str(self.llm(prompt))
        m = re.search(r"\{.*\}", raw, re.DOTALL)
        if not m:
            raise ValueError("no JSON object in LLM output")
        try:
            obj = json.loads(m.group(0))
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON: {exc}")
        steps = obj.get("steps") or []
        pb.used_llm = True
        for entry in steps:
            aid = str(entry.get("action_id", "")).strip()
            rationale = str(entry.get("rationale", ""))[:300]
            if aid not in self.catalog:
                pb.rejected_actions.append(aid)
                continue
            step = self._build_step(aid, incident, rationale=rationale)
            if step is not None and not any(
                    s.action_id == aid for s in pb.steps):
                pb.steps.append(step)

    def _build_step(self, action_id: str, incident: Incident,
                    rationale: str = "") -> PlaybookStep | None:
        action = self.catalog.get(action_id)
        if action is None:
            return None
        ctx: dict[str, Any] = {
            "host": (incident.hosts[0] if incident.hosts
                     else "<unknown>"),
            "user": (incident.users[0] if incident.users
                     else "<unknown>"),
            "src_ip": (incident.src_ips[0] if incident.src_ips
                       else "<unknown>"),
            "domain": next(
                (a.domain for a in incident.alerts if a.domain),
                "<unknown>"),
            "file_hash": next(
                (a.file_hash for a in incident.alerts if a.file_hash),
                "<unknown>"),
            "pid": "<unknown>",
            "severity": incident.severity,
        }
        cmd = action["command_template"].format(**ctx)
        needs_input = "<unknown>" in cmd
        return PlaybookStep(
            action_id=action_id,
            summary=action["summary"],
            command=cmd,
            category=action["category"],
            needs_input=needs_input,
            rationale=rationale,
        )

    def _prepend_default(self, pb: Playbook, inc: Incident,
                         action_id: str, rationale: str) -> None:
        if any(s.action_id == action_id for s in pb.steps):
            return
        step = self._build_step(action_id, inc, rationale=rationale)
        if step is not None:
            pb.steps.insert(0, step)

    def _append_default(self, pb: Playbook, inc: Incident,
                        action_id: str, rationale: str) -> None:
        if any(s.action_id == action_id for s in pb.steps):
            return
        step = self._build_step(action_id, inc, rationale=rationale)
        if step is not None:
            pb.steps.append(step)
