"""socagent — an alert-triage copilot whose core feature is knowing when to shut up.

A SOC drowns in alerts, and the tempting fix — auto-close the ones that "look
benign" — is how you close the one real breach in a flood of noise. The asymmetry
is everything: auto-closing a false positive saves a minute; auto-closing a true
positive is the incident you read about later.

So this copilot's headline capability is **calibrated abstention**. It enriches
and dedupes alerts, and proposes a disposition only when its confidence clears a
threshold; otherwise it abstains and escalates to a human. A hard invariant,
enforced and tested, is that it NEVER auto-closes an alert carrying any
true-positive signal. Precision is measured on the alerts it chose to judge — and
the abstain rate is a headline metric, not hidden.
"""
__version__ = "1.0.0"
