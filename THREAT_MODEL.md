# Threat model & scope

## What this is
A decision-support copilot for SOC alert triage: enrich, dedupe, and propose a
disposition, abstaining when not confident. It reduces analyst load on the
obvious cases while guaranteeing it never silently closes a potential incident.

## The safety property
**Auto-close is forbidden when any true-positive signal is present.** This is the
core guarantee, enforced in `triage` and tested for every signal type. The failure
mode this category is infamous for — auto-closing the real alert — is structurally
excluded.

## Trust boundaries & limits
- **Enrichment is trusted input.** IOC hits, known-good/bad lists, asset
  criticality, and prior-TP history come from your threat-intel/CMDB upstream.
  Wrong enrichment yields wrong triage; the copilot is only as good as its context.
- **It proposes, it does not act.** "Escalate" routes to IR; "auto-close" is a
  recommendation your SOAR/analyst confirms. This library does not close tickets or
  block IPs itself.
- **Heuristic confidence, not calibrated probability.** The confidence score orders
  decisions and gates abstention; it is not a calibrated P(true positive). For that,
  train a classifier and feed it in behind the same interface (and see the
  prompt-auditor project for how to validate calibration).

## Non-goals
- Automated response (blocking, disabling, ticket-closing) — deliberately out of
  scope; the copilot informs a human/SOAR.
- Detecting novel attacks — it triages alerts your detections already raised.
- Replacing an analyst — it triages the obvious, abstains on the rest.

## Reporting
Any path that could auto-close an alert with a true-positive signal is a critical
bug — report to **gabejar@usa.com** with the alert + enrichment.
