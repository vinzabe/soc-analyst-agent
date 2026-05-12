# Security Policy

## Reporting a Vulnerability

Report privately to **g@abejar.net** — do not open a public issue.

We acknowledge within 72 hours and target a fix or mitigation in 30
days for high-severity issues.

## Scope

`soc-analyst-agent` is an alert-triage pipeline that consumes SIEM
JSON, correlates incidents, maps MITRE ATT&CK techniques, scores
severity, and emits an IR playbook. The playbook generator restricts
output to a fixed action catalog (`playbooks/base.json`) — any LLM
attempt to emit an action id outside the catalog is dropped and
recorded under `Playbook.rejected_actions`.

Reports demonstrating ways to bypass the action whitelist (e.g.,
through prompt injection, JSON encoding tricks, or unicode lookalikes
of catalog ids) are in scope and welcomed.

## Out of Scope

- Findings about the bundled fixture data (illustrative only).
- Generic LLM-jailbreak topics that do not relate to the action
  whitelist or template injection.
- Findings that require write access to a real SIEM (this project
  never writes to upstream SIEMs).
