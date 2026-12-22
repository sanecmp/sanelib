"""Weekly schedules, application quotas and recognition conditions."""

import pytest

from sanelib.exceptions import ProtocolError
from sanelib.protocol import MatchType
from sanelib.protocol.schedule import Application, AppLimit, DetectionRule, Schedule
from sanelib.utils.validation import decode_json_model, parse_json_model

def _make_interval(**changes: object) -> dict[str, object]:
    return {
        "ident": 1,
        "weekdays": [0, 3, 6],
        "since": 0,
        "till": 600,
        "max_sessions": 2,
        "max_duration": 1_800,
        "break_duration": 300,
        "apps": [{"application": 10, "max_time": 0}, {"application": 11, "max_launches": 0}],
        **changes,
    }

def test_schedule_round_trip_preserves_adjacent_and_independent_intervals() -> None:
    intervals = [
        _make_interval(ident=2, weekdays=[3, 6], since=600, till=1_440),
        _make_interval(ident=3, weekdays=[1, 2, 4, 5], till=1_440),
        _make_interval(),
    ]

    schedule = decode_json_model(Schedule, {"ident": 4, "intervals": intervals})

    assert parse_json_model(Schedule, schedule.model_dump_json()) == schedule
    assert schedule.intervals[0].weekdays == (3, 6)
    assert schedule.intervals[0].till == 1_440
    assert schedule.intervals[0].apps == (
        AppLimit(application=10, max_time=0, max_launches=None),
        AppLimit(application=11, max_time=None, max_launches=0),
    )

@pytest.mark.parametrize(
    ("changes", "message"),
    [
        pytest.param({"ident": 1}, "duplicate Interval ident", id="duplicate-id"),
        pytest.param({"weekdays": []}, "weekdays", id="empty-days"),
        pytest.param({"weekdays": [2, 2]}, "duplicate weekday", id="duplicate-day"),
        pytest.param({"weekdays": [7]}, "weekdays", id="invalid-day"),
        pytest.param({"weekdays": [True]}, "valid integer", id="boolean-day"),
        pytest.param({"since": "0"}, "valid integer", id="numeric-string"),
        pytest.param({"since": -1}, "since", id="before-midnight"),
        pytest.param({"since": 600}, "since < till", id="empty-interval"),
        pytest.param({"till": 1_441}, "till", id="after-midnight"),
        pytest.param({"weekdays": [2, 6], "since": 599, "till": 900}, "overlaps.*weekday 6", id="one-shared-day"),
        pytest.param({"apps": [{"application": 10}]}, "at least one application limit", id="no-quota"),
        pytest.param({"apps": [{"application": 10, "max_time": -1}]}, "max_time", id="negative-time"),
        pytest.param({"apps": [{"application": "desktop:game", "max_time": 0}]}, "valid integer", id="source-id"),
        pytest.param(
            {"apps": [{"application": 10, "max_time": 10}, {"application": 10, "max_launches": 1}]},
            "duplicate application",
            id="two-quotas",
        ),
    ],
)
def test_schedule_rejects_invalid_interval(changes: dict[str, object], message: str) -> None:
    other = _make_interval(ident=2, weekdays=[2]) | changes

    with pytest.raises(ProtocolError, match=message):
        decode_json_model(Schedule, {"ident": 4, "intervals": [_make_interval(), other]})

def test_application_round_trip_preserves_alternatives_and_combined_conditions() -> None:
    application = Application(
        ident=10,
        name="Game",
        detections=(
            DetectionRule(app_id="desktop:game"),
            DetectionRule(
                app_id="flatpak:org.example.Game",
                prc_name="game",
                prc_name_match=MatchType.EXACT,
                exe="/bin/",
                exe_match=MatchType.CONTAINS,
                wnd_title="^Game [0-9]+$",
                wnd_title_match=MatchType.REGEX,
            ),
        ),
    )

    assert parse_json_model(Application, application.model_dump_json()) == application

@pytest.mark.parametrize(
    ("detections", "message"),
    [
        pytest.param([], "detections", id="no-alternatives"),
        pytest.param([{}], "recognition condition", id="empty-rule"),
        pytest.param([{"app_id": 10}], "valid string", id="catalogue-id"),
        pytest.param([{"app_id": "desktop:game", "exe": "/game"}], "exe and exe_match", id="missing-method"),
        pytest.param([{"prc_name_match": "exact"}], "prc_name and prc_name_match", id="missing-value"),
        pytest.param([{"wnd_title": "[", "wnd_title_match": "regex"}], "not a valid regular expression", id="regex"),
        pytest.param([{"app_id": "desktop:game"}] * 2, "duplicate detection rule", id="duplicate-rule"),
    ],
)
def test_application_rejects_invalid_detections(detections: list[dict[str, object]], message: str) -> None:

    with pytest.raises(ProtocolError, match=message):
        decode_json_model(Application, {"ident": 10, "name": "Game", "detections": detections})
