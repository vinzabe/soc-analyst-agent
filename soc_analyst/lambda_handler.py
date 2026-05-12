"""AWS Lambda entrypoint shim.

Accepts an event of the form:

::

    {
      "records": [{"_source": "splunk", ...}, ...],
      "use_llm": false
    }

Returns the triage report as JSON. Designed for SQS / EventBridge
batch invocation with read-only Lambda role; the function never calls
out to AWS APIs itself.
"""
from __future__ import annotations

import json
import os
from typing import Any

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


def handler(event: dict, context: Any = None) -> dict:
    records = event.get("records") or []
    if not isinstance(records, list):
        return {"statusCode": 400,
                "body": json.dumps({"error": "records must be a list"})}
    llm = _maybe_llm() if event.get("use_llm") else None
    pipeline = TriagePipeline(llm=llm)
    report = pipeline.run(records)
    return {"statusCode": 200,
            "body": json.dumps(report.to_dict(), default=str)}
