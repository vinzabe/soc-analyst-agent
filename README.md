# soc-analyst-agent

An autonomous SOC analyst pipeline:

```
SIEM JSON  ->  normalise  ->  correlate  ->  ATT&CK map  ->  score  ->
LLM IR playbook (whitelisted actions)
```

## Features

- **Multi-SIEM normalisers**: Splunk, Elastic ECS, Microsoft Sentinel,
  CrowdStrike Falcon. Add more by writing a function that returns an
  `Alert`.
- **Heuristic correlation**: union-find over shared host/user/src_ip/
  file_hash within a configurable time window. Alerts are deduped by
  fingerprint.
- **Deterministic ATT&CK mapping**: ~16 curated patterns covering the
  techniques most often seen in the wild (PowerShell, lsass dump,
  ransomware, lateral movement, brute force, public-facing exploits,
  C2 web protocols, etc.). The LLM cannot introduce new techniques.
- **Severity scoring**: 0..100 score based on alert severities,
  kill-chain breadth, host count, and high-leverage techniques.
- **LLM-generated IR playbooks** with a hard **action whitelist**: the
  LLM may only emit action ids from `playbooks/base.json`; any other
  id is dropped into `Playbook.rejected_actions`. Defense-in-depth:
  `open_ticket` is always added first and `collect_logs` is always
  added last.
- **AWS Lambda packaging**: drop-in `lambda_handler.handler(event,
  context)` for SQS / EventBridge / direct invocation.

## Install

```sh
pip install -r requirements.txt
```

## Usage

```sh
python -m soc_analyst.cli list-actions
python -m soc_analyst.cli triage fixtures/example_alerts.json
python -m soc_analyst.cli triage fixtures/example_alerts.json --use-llm \
    --out report.json
cat fixtures/example_alerts.json | python -m soc_analyst.cli triage -
```

## Programmatic use

```python
from soc_analyst import TriagePipeline
report = TriagePipeline().run(records)
top = report.top_incident()
print(top.severity, top.score, top.techniques)
print(report.playbooks[0].steps)
```

## Lambda

```python
from soc_analyst.lambda_handler import handler
resp = handler({"records": [...], "use_llm": True})
```

The Lambda function never calls AWS APIs; package as:

```sh
zip -r soc_analyst.zip soc_analyst/ playbooks/
```

## Anti-hallucination guards

1. **ATT&CK mapping** is regex-driven — the LLM never selects techniques.
2. **Playbook actions** are restricted to the JSON catalog at
   `playbooks/base.json`. Any LLM-emitted id outside the catalog is
   dropped and exposed under `Playbook.rejected_actions`.
3. **Command templates** are filled from incident metadata; missing
   fields are replaced with `<unknown>` and the step is flagged
   `needs_input=True` so a human must confirm before execution.

## Testing

```sh
pytest -q                                  # mocked
LLM_LIVE=1 pytest tests/test_llm_live.py   # 5 live LLM smoke tests
```

## License

MIT — see [LICENSE](LICENSE).
