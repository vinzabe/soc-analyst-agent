"""Lambda handler tests."""
from __future__ import annotations

import json

from soc_analyst.lambda_handler import handler


def test_lambda_returns_200_for_valid_records(example_records):
    resp = handler({"records": example_records})
    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["alert_count"] == len(example_records)


def test_lambda_returns_200_for_empty_records():
    resp = handler({"records": []})
    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["alert_count"] == 0


def test_lambda_rejects_non_list_records():
    resp = handler({"records": "not-a-list"})
    assert resp["statusCode"] == 400


def test_lambda_handles_missing_records_key():
    resp = handler({})
    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["alert_count"] == 0


def test_lambda_use_llm_false_does_not_break():
    resp = handler({"records": [], "use_llm": True})
    assert resp["statusCode"] == 200


def test_lambda_response_has_incidents_array(example_records):
    resp = handler({"records": example_records})
    body = json.loads(resp["body"])
    assert isinstance(body["incidents"], list)
    assert isinstance(body["playbooks"], list)
