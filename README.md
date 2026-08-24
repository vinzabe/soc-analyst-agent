# soc-analyst-agent

**An alert-triage copilot whose headline feature is knowing when to shut up.**

A SOC drowns in alerts, and the tempting fix — auto-close everything that "looks benign" — is exactly how you close the one real breach hiding in the flood. The asymmetry is the whole problem: auto-closing a false positive saves a minute; auto-closing a true positive is the incident in next quarter's post-mortem.

So this copilot is built around **calibrated abstention**. It enriches and dedupes alerts and proposes a disposition *only* when confident; otherwise it abstains and escalates to a human. And a hard, tested invariant governs everything: **it never auto-closes an alert carrying any true-positive signal.**

```
$ socagent triage alerts.json
triaged 3 unique alerts (0 duplicates collapsed)
  escalated: 1  auto-closed: 1  abstained: 1
  automation rate: 67%  abstain rate: 33%

  🔴 ESCALATE   A-1 (1.00): 3 indicators match threat intel; source known-bad
  ⚪ auto-close  A-2 (1.00): sanctioned/known-good origin
  🟡 review     A-3 (0.72): true-positive signal present but not conclusive
```

A-3 has an IOC hit but weak corroboration. A naive tool would guess. This one **abstains** — the correct, safe call.

## The safety invariant

`triage` returns `FALSE_POSITIVE` (auto-close) **only** when there is *zero* true-positive signal AND positive benign evidence AND high confidence. Any of these forbid auto-close: an IOC match, a known-bad source, prior true positives on the same key, or critical severity on a crown-jewel. When a TP signal exists but isn't conclusive, the result is `ABSTAIN`, never a silent close. Tested directly (`test_ioc_hit_never_auto_closed`, `test_prior_tp_never_auto_closed`, …).

## Metrics that tell the truth

The **abstain rate is a headline metric**, not hidden — because a copilot that abstains on 90% of alerts isn't helping, and one that abstains on 0% is probably reckless. You see automation rate and abstain rate every run, so you can tune the confidence threshold to your risk tolerance. Precision is meant to be measured on the alerts it *chose* to judge, not diluted by the ones it abstained on.

## Enrichment & dedupe

Alerts are deduplicated by `(rule, source_ip, asset, user)`, and duplicates **merge to the worst enrichment** — if any copy of a collapsed alert carries an IOC hit, the merged alert keeps it, so dedupe can never hide a signal. Enrichment (IOC hits, asset criticality, known-good/bad source, prior-TP history) is supplied per alert; wire it to your threat-intel and CMDB upstream.

## Quickstart (60 seconds)

```bash
git clone https://github.com/vinzabe/soc-analyst-agent && cd soc-analyst-agent
python -m pip install -e ".[dev]"

socagent triage alerts.json                 # human-readable
socagent triage alerts.json --json          # metrics + per-alert dispositions
socagent triage alerts.json --threshold 0.9 # more conservative -> more abstain
```

Exit codes: `0` nothing escalated, `2` escalations present (a human should look), `1` error.

## Development

```bash
python -m pip install -e ".[dev]"
pytest --cov=socagent      # 20 tests, ~95% coverage
mypy --strict src/socagent # clean
ruff check src tests       # clean
```

## License

MIT © vinzabe
