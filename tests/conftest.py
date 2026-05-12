"""Shared fixtures."""
from __future__ import annotations

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

_FIXTURES = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "fixtures")


@pytest.fixture
def example_records():
    with open(os.path.join(_FIXTURES, "example_alerts.json")) as fh:
        return json.load(fh)
