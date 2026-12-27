"""Tests for the shared synchronization contract."""

import json
from traceback import format_exception
from typing import Any

import pytest
from pydantic import ValidationError

from sanelib.exceptions import ProtocolError
from sanelib.protocol import (
    UpdateCommandPayload,
    encode_sync_request,
    encode_sync_response,
    parse_sync_request,
    parse_sync_response,
)

def test_sync_messages_round_trip(sync_payload: dict[str, Any]) -> None:
    request = parse_sync_request(json.dumps(sync_payload["request"]))
    response = parse_sync_response(json.dumps(sync_payload["response"]))

    assert parse_sync_request(encode_sync_request(request)) == request
    assert parse_sync_response(encode_sync_response(response)) == response

def test_sync_request_discards_unknown_metadata(sync_payload: dict[str, Any]) -> None:
    payload = sync_payload["request"] | {"diagnostics": {"uptime": 120}}

    request = parse_sync_request(json.dumps(payload))

    assert json.loads(encode_sync_request(request)) == sync_payload["request"]

@pytest.mark.parametrize("field", ["accounts", "command_results"])
def test_sync_request_rejects_unknown_nested_fields(sync_payload: dict[str, Any], field: str) -> None:
    payload = sync_payload["request"]
    payload[field][0]["unexpected"] = True

    with pytest.raises(ProtocolError, match=rf"{field}\[0\]\.unexpected: Extra inputs are not permitted"):
        parse_sync_request(json.dumps(payload))

def test_full_sync_preserves_catalogue_and_pending_commands(
    sync_payload: dict[str, Any], config_payload: dict[str, Any],
) -> None:
    config_payload["applications"][0]["detections"].append({"app_id": "desktop:browser"})
    payload = sync_payload["response"] | {"config": config_payload}

    response = parse_sync_response(encode_sync_response(parse_sync_response(json.dumps(payload))))

    assert response.config is not None
    assert response.config.get_application(701).detections[1].app_id == "desktop:browser"
    assert [command.model_dump(mode="json") for command in response.commands] == payload["commands"]

    config_payload["schedules"] = []

    with pytest.raises(ProtocolError, match=r"\$\.config: Account 1001 references unknown Schedule 601"):
        parse_sync_response(json.dumps(payload))

def test_invalid_sync_response_traceback_omits_input_values() -> None:
    secret = "IDLE_TEST_SYNTHETIC_SECRET"
    payload = json.dumps({"config": None, "commands": [], "audit_secret": secret})

    with pytest.raises(ProtocolError, match=r"\$\.audit_secret: Extra inputs are not permitted") as raised:
        parse_sync_response(payload)

    traceback = "".join(format_exception(raised.value))

    assert secret not in traceback
    assert "input_value=" not in traceback

def test_sync_omits_unavailable_account_snapshot(
    sync_payload: dict[str, Any],
) -> None:
    sync_payload["request"].pop("accounts")

    request = parse_sync_request(json.dumps(sync_payload["request"]))

    assert json.loads(encode_sync_request(request)) == sync_payload["request"]

    sync_payload["request"]["accounts"] = []
    empty = parse_sync_request(json.dumps(sync_payload["request"]))
    assert json.loads(encode_sync_request(empty))["accounts"] == []

    sync_payload["request"]["accounts"] = None

    with pytest.raises(ProtocolError, match="omitted instead of null"):
        parse_sync_request(json.dumps(sync_payload["request"]))

@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        pytest.param("config_ident", None, "config_ident", id="missing-config-id"),
        pytest.param("config_ident", "1", "config_ident", id="string-config-id"),
        pytest.param(
            "command_results",
            [{"ident": 91, "status": "failed", "error": "x" * 1_025}],
            "between 1 and 1024",
            id="long-command-error",
        ),
    ],
)
def test_sync_request_rejects_invalid_fields(
    sync_payload: dict[str, Any],
    field: str,
    value: object,
    message: str,
) -> None:
    payload = sync_payload["request"]
    payload[field] = value

    with pytest.raises(ProtocolError, match=message):
        parse_sync_request(json.dumps(payload))

@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        pytest.param("version", "not a version", "version must conform to PEP 440", id="invalid-version"),
        pytest.param("index_url", "https://example.test/simple/", "Extra inputs", id="source"),
    ],
)
def test_update_command_payload_rejects_unsafe_values(
    field: str,
    value: str,
    message: str,
) -> None:
    payload = {"version": "0.3.0", field: value}

    with pytest.raises(ValidationError, match=message):
        UpdateCommandPayload.model_validate(payload)

def test_update_command_payload_compares_pep440_versions() -> None:
    payload = UpdateCommandPayload(version="0.3.0rc1")

    assert payload.model_dump() == {"version": "0.3.0rc1"}
    assert payload.matches_version("0.3rc1")
    assert not payload.matches_version("unknown")
