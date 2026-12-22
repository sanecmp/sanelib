"""Data-backed fixtures for shared protocol tests."""

import json
from collections.abc import Callable
from typing import Any

import pytest

@pytest.fixture
def config_payload(datafix_read: Callable[[str], str]) -> dict[str, Any]:
    return json.loads(datafix_read("config.json"))

@pytest.fixture
def sync_payload(datafix_read: Callable[[str], str]) -> dict[str, Any]:
    return json.loads(datafix_read("sync.json"))

@pytest.fixture
def registration_payload(datafix_read: Callable[[str], str]) -> dict[str, Any]:
    return json.loads(datafix_read("registration.json"))
