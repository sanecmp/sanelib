"""Public snapshot, acknowledgement and recovery contracts."""

import json
from uuid import UUID

import pytest

from sanelib.exceptions import PayloadTooLargeError, ProtocolError
from sanelib.protocol import (
    MAX_ACTIVITY_PACKET_SIZE,
    MAX_ACTIVITY_RECORDS,
    ActivityBatch,
    ActivityLookup,
    ActivityLookupResult,
    ActivityReceipt,
    ActivityResult,
    Actor,
    ApplicationIdentity,
    ApplicationSnapshot,
    EnforcementFailure,
    EnforcementFailureReason,
    ObservationSource,
    RecoveryNotice,
    SessionSnapshot,
    encode_activity_batch,
    encode_activity_lookup,
    encode_activity_lookup_result,
    encode_activity_receipt,
    parse_activity_batch,
    parse_activity_lookup_result,
    parse_activity_receipt,
    parse_activity_request,
)

@pytest.fixture
def session() -> SessionSnapshot:
    return SessionSnapshot(
        ident=UUID(int=1), revision=2, started=100, observed_at=120, sess_ident="c1",
        segments=((100, 110), (80, 90), (100, 110)),
    )

def test_activity_batch_preserves_observation_order_and_issue_keys(session: SessionSnapshot) -> None:
    batch = ActivityBatch(records=(
        session,
        ApplicationSnapshot(
            ident=UUID(int=2), revision=1, started=105, observed_at=105, finished=105, actor=Actor.UNKNOWN,
            segments=(), prc_name="editor", exe="/editor", observed_via=ObservationSource.PROCESS,
            application=ApplicationIdentity(ident="desktop:editor", name="Editor"),
        ),
        EnforcementFailure(
            ident=UUID(int=3), timestamp=120, reason=EnforcementFailureReason.CLOSE_FAILED,
            application_ident=13, wnd_ident=11,
        ),
        RecoveryNotice(ident=UUID(int=4), timestamp=121, reason="reset"),
        EnforcementFailure(
            ident=UUID(int=5), timestamp=122, reason=EnforcementFailureReason.WINDOW_UNAVAILABLE, application_ident=13,
        ),
    ))

    data = encode_activity_batch(batch)

    assert parse_activity_request(data) == batch
    assert parse_activity_batch(data) == batch
    assert json.loads(data)["records"][-1]["wnd_ident"] is None

def test_activity_discards_unknown_diagnostic_details() -> None:
    batch = ActivityBatch(records=(
        EnforcementFailure(
            ident=UUID(int=1), timestamp=120, reason=EnforcementFailureReason.CLOSE_FAILED,
            application_ident=13, wnd_ident=11,
        ),
        RecoveryNotice(ident=UUID(int=2), timestamp=121, reason="reset"),
    ))
    payload = batch.model_dump(mode="json")

    for record in payload["records"]:
        record["details"] = {"attempt": 2}

    received = parse_activity_request(json.dumps(payload).encode())

    assert received == batch

@pytest.mark.parametrize(("reason", "window"), [
    ("window_unavailable", 0),
    ("close_failed", None),
    ("close_timeout", None),
    ("close_unsupported", None),
])
def test_window_identity_must_agree_with_enforcement_action(reason: str, window: int | None) -> None:
    record = {
        "kind": "app_failure", "ident": f"{UUID(int=3)}", "timestamp": 120,
        "reason": reason, "application_ident": 13, "wnd_ident": window,
    }

    with pytest.raises(ProtocolError, match="window identity does not match enforcement failure reason"):
        parse_activity_request(json.dumps({"kind": "batch", "records": [record]}).encode())

@pytest.mark.parametrize(("changes", "message"), [
    ({"ident": "not-uuid"}, "ident"),
    ({"revision": 0}, "revision"),
    ({"revision": 2**63}, "revision"),
    ({"started": False}, "started"),
    ({"observed_at": 253_402_300_800}, "observed_at"),
    ({"finished": 10}, "actor"),
    ({"actor": "user"}, "finished"),
    ({"segments": [[10, 10]]}, "positive duration"),
    ({"segments": [[-1, 0]]}, "segments"),
    ({"segments": [[10, 9]]}, "positive duration"),
    ({"segments": [[1, "2"]]}, "segments"),
    ({"exe": "/other"}, "exe"),
])
def test_bad_snapshot_is_rejected(session: SessionSnapshot, changes: dict, message: str) -> None:
    record = session.model_dump(mode="json") | changes
    data = json.dumps({"kind": "batch", "records": [record]}).encode()

    with pytest.raises(ProtocolError, match=message):
        parse_activity_request(data)

def test_activity_limits_and_unique_keys(session: SessionSnapshot) -> None:
    record = session.model_dump_json().encode()
    records = b",".join(
        RecoveryNotice(ident=UUID(int=idx), timestamp=1, reason="reset").model_dump_json().encode()
        for idx in range(MAX_ACTIVITY_RECORDS)
    )
    prefix = b"{\"kind\":\"batch\",\"records\":["
    maximum = prefix + records + b"]}"

    assert len(parse_activity_batch(maximum).records) == MAX_ACTIVITY_RECORDS

    with pytest.raises(ProtocolError, match="records"):
        parse_activity_batch(prefix + records + b"," + record + b"]}")

    with pytest.raises(ProtocolError, match="duplicate activity key"):
        parse_activity_batch(prefix + record + b"," + record + b"]}")

    with pytest.raises(ProtocolError, match="duplicate object key"):
        parse_activity_request(b"{\"kind\":\"batch\",\"kind\":\"lookup\"}")

    with pytest.raises(PayloadTooLargeError, match="6 MiB"):
        parse_activity_request(b" " * (MAX_ACTIVITY_PACKET_SIZE + 1))

def test_receipt_must_match_every_submitted_revision(session: SessionSnapshot) -> None:
    issue = RecoveryNotice(ident=UUID(int=2), timestamp=123, reason="restored")
    batch = ActivityBatch(records=(session, issue))
    first = ActivityResult(ident=session.ident, revision=2, status="stored")
    second = ActivityResult(ident=issue.ident, revision=1, status="duplicate")
    receipt = ActivityReceipt(results=(second, first))

    assert parse_activity_receipt(encode_activity_receipt(receipt), batch) == receipt

    for wrong in [(first,), (second, first.model_copy(update={"revision": 1})), (second, first, first.model_copy(
        update={"ident": UUID(int=3)},
    ))]:
        data = encode_activity_receipt(ActivityReceipt(results=wrong))

        with pytest.raises(ProtocolError, match="does not match"):
            parse_activity_receipt(data, batch)

def test_lookup_distinguishes_absence_and_verifies_identity(session: SessionSnapshot) -> None:
    request = ActivityLookup(ident=session.ident)
    result = ActivityLookupResult(ident=session.ident, record=session)
    missing = ActivityLookupResult(ident=session.ident, record=None)

    assert parse_activity_request(encode_activity_lookup(request)) == request
    assert parse_activity_lookup_result(encode_activity_lookup_result(result), request) == result
    assert parse_activity_lookup_result(encode_activity_lookup_result(missing), request) == missing

    with pytest.raises(ProtocolError, match="does not match request"):
        parse_activity_lookup_result(encode_activity_lookup_result(result), ActivityLookup(ident=UUID(int=2)))

def test_largest_snapshot_fits_both_request_and_lookup(session: SessionSnapshot) -> None:
    result = ActivityLookupResult(ident=session.ident, record=session)
    padding = "x" * (MAX_ACTIVITY_PACKET_SIZE - len(encode_activity_lookup_result(result)))
    largest = session.model_copy(update={"sess_ident": session.sess_ident + padding})
    batch = ActivityBatch(records=(largest,))
    request = ActivityLookup(ident=largest.ident)

    record, = parse_activity_request(encode_activity_batch(batch)).records
    response = encode_activity_lookup_result(ActivityLookupResult(ident=record.ident, record=record))

    assert len(response) == MAX_ACTIVITY_PACKET_SIZE
    assert parse_activity_lookup_result(response, request).record == largest

    oversized = largest.model_copy(update={"sess_ident": largest.sess_ident + "x"})
    data = ActivityBatch(records=(oversized,)).model_dump_json().encode()

    with pytest.raises(PayloadTooLargeError, match="snapshot"):
        parse_activity_request(data)
