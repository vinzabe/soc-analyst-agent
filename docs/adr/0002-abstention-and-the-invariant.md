# 2. Calibrated abstention + a hard never-auto-close-a-TP invariant

Date: 2026-08-24
Status: Accepted

## Context
Alert triage failures are asymmetric: a wrongly-closed false positive costs a
minute; a wrongly-closed true positive is a breach. Any design that treats
"close" and "escalate" as symmetric decisions will eventually auto-close the one
that mattered.

## Decision
- Three outcomes: escalate (TP), auto-close (FP), or ABSTAIN. Auto-action requires
  confidence above a threshold; below it, abstain and route to a human.
- A hard invariant: auto-close is FORBIDDEN whenever any true-positive signal is
  present (IOC hit, known-bad source, prior TP on the key, critical-on-crown-jewel).
  Such alerts can only escalate or abstain, never silently close.
- Abstain rate and automation rate are first-class reported metrics.

## Consequences
- The dangerous error (auto-closing a real threat) is structurally excluded and
  directly tested for every TP signal type.
- Tuning is honest: raising the threshold raises the abstain rate visibly, so an
  operator sees the automation/safety trade-off instead of it being buried.
- Cost: the copilot abstains on genuinely ambiguous alerts, so it does not automate
  100% of the queue. That is the correct behaviour, not a limitation to hide.
