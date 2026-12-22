"""Tests for the shared configuration contract."""

from typing import Any

import pytest

from sanelib.exceptions import ProtocolError
from sanelib.protocol import decode_config, encode_config, parse_config

def test_configuration_round_trip(config_payload: dict[str, Any]) -> None:
    config_payload["accounts"].extend([
        {"uid": 1002, "mode": "restrict", "schedule": 601},
        {"uid": 1003, "mode": "observe"},
        {"uid": 1004, "mode": "disabled"},
    ])
    config = decode_config(config_payload)
    first, second, observed, disabled = config.accounts
    schedule, = config.schedules
    application, = config.applications

    assert parse_config(encode_config(config)) == config
    assert config.get_schedule(first) == config.get_schedule(second) == schedule
    assert config.get_application(schedule.intervals[0].apps[0].application) == application
    assert config.get_schedule(observed) is config.get_schedule(disabled) is None
    assert observed.collect
    assert not observed.apply
    assert not disabled.collect
    assert not disabled.apply
    assert config.ignored_prcs == ("nautilus",)

@pytest.mark.parametrize(("mode", "schedule"), [("restrict", None), ("observe", 601), ("disabled", 601)])
def test_schedule_assignment_requires_restrictions(
    config_payload: dict[str, Any], mode: str, schedule: int | None,
) -> None:
    config_payload["accounts"][0].update(mode=mode, schedule=schedule)

    with pytest.raises(ProtocolError, match=r"accounts\[0\].*schedule is required exactly when mode is restrict"):
        decode_config(config_payload)

@pytest.mark.parametrize(("field", "message"), [
    ("accounts", "duplicate Account uid"),
    ("schedules", "duplicate Schedule ident"),
    ("applications", "duplicate Application ident"),
])
def test_configuration_rejects_duplicate_ids(config_payload: dict[str, Any], field: str, message: str) -> None:
    config_payload[field] *= 2

    with pytest.raises(ProtocolError, match=message):
        decode_config(config_payload)

def test_interval_ids_must_be_unique_across_schedules(config_payload: dict[str, Any]) -> None:
    config_payload["accounts"].append({"uid": 1002, "mode": "restrict", "schedule": 602})
    config_payload["schedules"].append(dict(config_payload["schedules"][0], ident=602))

    with pytest.raises(ProtocolError, match="duplicate Interval ident 501"):
        decode_config(config_payload)

@pytest.mark.parametrize(("changes", "message"), [
    pytest.param({"accounts": []}, "unassigned schedule", id="no-recipients"),
    pytest.param({"schedules": [{"ident": 601, "intervals": []}]}, "Schedule 601 has no intervals", id="empty-week"),
    pytest.param({"applications": []}, "Interval 501 references unknown Application 701", id="missing-application"),
    pytest.param({"accounts": [], "schedules": []}, "unused application", id="no-quotas"),
])
def test_configuration_rejects_incomplete_or_unused_data(
    config_payload: dict[str, Any], changes: dict[str, Any], message: str,
) -> None:

    with pytest.raises(ProtocolError, match=message):
        decode_config(config_payload | changes)

def test_application_id_is_a_recognition_condition(config_payload: dict[str, Any]) -> None:
    rule = config_payload["applications"][0]["detections"][0]
    rule.update(app_id="gjs:/apps/editor.js", prc_name=None, prc_name_match=None, exe=None, exe_match=None)

    config = parse_config(encode_config(decode_config(config_payload)))

    assert config.get_application(701).detections[0].app_id == "gjs:/apps/editor.js"

def test_configuration_requires_ignored_processes(
    config_payload: dict[str, Any],
) -> None:
    config_payload.pop("ignored_prcs")

    with pytest.raises(ProtocolError, match=r"\$\.ignored_prcs: Field required"):
        decode_config(config_payload)

def test_configuration_accepts_explicit_empty_ignored_processes(
    config_payload: dict[str, Any],
) -> None:
    config_payload["ignored_prcs"] = []

    config = decode_config(config_payload)

    assert config.ignored_prcs == ()

@pytest.mark.parametrize(
    "names",
    [
        pytest.param(["nautilus", "nautilus"], id="duplicate-process-name"),
        pytest.param(["a-process-name-too-long"], id="long-process-name"),
    ],
)
def test_configuration_rejects_invalid_ignored_process_names(
    config_payload: dict[str, Any],
    names: list[str],
) -> None:
    config_payload["ignored_prcs"] = names

    with pytest.raises(ProtocolError, match=r"ignored_prcs|ignored process name"):
        decode_config(config_payload)

def test_configuration_validates_cross_references(
    config_payload: dict[str, Any],
) -> None:
    config_payload["accounts"][0]["schedule"] = 999

    with pytest.raises(ProtocolError, match="references unknown Schedule 999"):
        decode_config(config_payload)

def test_configuration_rejects_ambiguous_json() -> None:

    with pytest.raises(ProtocolError, match="duplicate object key 'ident'"):
        parse_config("{\"ident\":1,\"ident\":2}")
