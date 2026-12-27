"""Bounded activity snapshots and per-record acknowledgements."""

from collections import Counter
from enum import StrEnum
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import ConfigDict, Field, TypeAdapter, model_validator

from ..exceptions import PayloadTooLargeError, ProtocolError
from ..utils.validation import NonEmptyString, parse_json_adapter, require_unique
from .application import ApplicationIdentity
from .base import ProtocolModel

MAX_ACTIVITY_RECORDS = 5_000
MAX_ACTIVITY_PACKET_SIZE = 6 * 1024 * 1024
# A lookup wraps the snapshot with its UUID, even for a single record.
MAX_ACTIVITY_SNAPSHOT_SIZE = MAX_ACTIVITY_PACKET_SIZE - len(b"{\"ident\":\"\",\"record\":}") - 36
_MAX_INTEGER = 2**63 - 1
Timestamp = Annotated[int, Field(ge=0, le=253_402_214_399, strict=True)]
Identifier = Annotated[int, Field(ge=0, le=_MAX_INTEGER, strict=True)]
Revision = Annotated[int, Field(gt=0, le=_MAX_INTEGER, strict=True)]
Segment = tuple[Timestamp, Timestamp]

class Actor(StrEnum):
    """Actors that may finish a session or application run."""

    USER = "user"
    SANEX = "sanex"
    SYSTEM = "system"
    UNKNOWN = "unknown"

class EnforcementFailureReason(StrEnum):
    """Supported window enforcement failure reasons."""

    CLOSE_UNSUPPORTED = "close_unsupported"
    CLOSE_FAILED = "close_failed"
    CLOSE_TIMEOUT = "close_timeout"
    WINDOW_UNAVAILABLE = "window_unavailable"

class ObservationSource(StrEnum):
    """Supported application observation sources."""

    ATSPI = "atspi"
    EWMH = "ewmh"
    PROCESS = "process"

class _Snapshot(ProtocolModel):
    ident: UUID
    revision: Revision
    started: Timestamp
    observed_at: Timestamp
    finished: Timestamp | None = None
    actor: Actor | None = None
    segments: tuple[Segment, ...]

    @model_validator(mode="after")
    def validate_history(self) -> Self:
        """A clock correction can reorder segments, but not reverse an individual segment."""

        if (self.finished is None) != (self.actor is None):
            raise ValueError("finished and actor must be supplied together")

        if any(start >= end for start, end in self.segments):
            raise ValueError("each segment must have positive duration")

        return self

class SessionSnapshot(_Snapshot):
    """One login session with its observed history."""

    kind: Literal["session"] = "session"
    sess_ident: NonEmptyString

class ApplicationSnapshot(_Snapshot):
    """One application run, optionally associated with a login session."""

    kind: Literal["application"] = "application"
    session_ident: UUID | None = None
    prc_name: NonEmptyString
    exe: NonEmptyString
    observed_via: ObservationSource
    application: ApplicationIdentity | None = None

class _Issue(ProtocolModel):
    """Accept new diagnostic details without changing the recorded issue."""

    model_config = ConfigDict(extra="ignore")

    ident: UUID
    revision: Annotated[int, Field(strict=True, ge=1, le=1)] = 1
    timestamp: Timestamp

class EnforcementFailure(_Issue):
    """An immutable report of a failed window enforcement action."""

    kind: Literal["app_failure"] = "app_failure"
    application_ident: Identifier
    wnd_ident: Identifier | None = None
    reason: EnforcementFailureReason

    @model_validator(mode="after")
    def validate_window(self) -> Self:
        """A missing window is not a failed close request."""

        if (self.wnd_ident is None) != (self.reason is EnforcementFailureReason.WINDOW_UNAVAILABLE):
            raise ValueError("window identity does not match enforcement failure reason")

        return self

class RecoveryNotice(_Issue):
    """An account state recovery or undeliverable activity record."""

    kind: Literal["recovery"] = "recovery"
    last_observed_at: Timestamp | None = None
    reason: Literal["restored", "reset", "conflict", "oversize", "corrupt"]

RunSnapshot = Annotated[SessionSnapshot | ApplicationSnapshot, Field(discriminator="kind")]
ActivityRecord = Annotated[
    SessionSnapshot | ApplicationSnapshot | EnforcementFailure | RecoveryNotice, Field(discriminator="kind")
]

def can_extend_history(
    previous: tuple[Segment, ...], current: tuple[Segment, ...], *, finished: bool = False,
) -> bool:
    """Preserve every closed span, including repeats after a clock correction."""

    if finished:
        return Counter(previous) == Counter(current)

    if not previous:
        return True

    remaining = Counter(current)
    remaining.subtract(previous[:-1])

    if any(count < 0 for count in remaining.values()):
        return False

    start, end = previous[-1]
    return any(count and left == start and right >= end for (left, right), count in remaining.items())

class ActivityBatch(ProtocolModel):
    """Updates for one authenticated account."""

    kind: Literal["batch"] = "batch"
    records: Annotated[tuple[ActivityRecord, ...], Field(min_length=1, max_length=MAX_ACTIVITY_RECORDS)]

    @model_validator(mode="after")
    def validate_keys(self) -> Self:
        """There is at most one update per key, even across record kinds."""
        require_unique((record.ident for record in self.records), "activity key")
        return self

class ActivityLookup(ProtocolModel):
    """Read one known run after local state recovery."""

    kind: Literal["lookup"] = "lookup"
    ident: UUID

class ActivityLookupResult(ProtocolModel):
    """The last stored state or explicit absence of one run."""

    ident: UUID
    record: RunSnapshot | None

    @model_validator(mode="after")
    def validate_record(self) -> Self:
        """Never associate an unrelated snapshot with a lookup."""

        if self.record is not None and self.record.ident != self.ident:
            raise ValueError("lookup record does not match key")

        return self

class ActivityResult(ProtocolModel):
    """Disposition of the submitted revision, not the current server revision."""

    ident: UUID
    revision: Revision
    status: Literal["stored", "duplicate", "stale", "conflict"]

class ActivityReceipt(ProtocolModel):
    """One result for each submitted record."""

    results: Annotated[tuple[ActivityResult, ...], Field(min_length=1, max_length=MAX_ACTIVITY_RECORDS)]

    @model_validator(mode="after")
    def validate_keys(self) -> Self:
        """Reject ambiguous acknowledgements."""
        require_unique((result.ident for result in self.results), "receipt key")
        return self

_REQUEST = TypeAdapter(Annotated[ActivityBatch | ActivityLookup, Field(discriminator="kind")])
_BATCH = TypeAdapter(ActivityBatch)
_RECEIPT = TypeAdapter(ActivityReceipt)
_LOOKUP_RESULT = TypeAdapter(ActivityLookupResult)

def _check_size(data: bytes) -> bytes:

    if len(data) > MAX_ACTIVITY_PACKET_SIZE:
        raise PayloadTooLargeError("$", "activity message exceeds 6 MiB")

    return data

def _parse[Value](adapter: TypeAdapter[Value], data: bytes) -> Value:
    try:
        return parse_json_adapter(adapter, _check_size(data))

    except (RecursionError, ValueError) as error:
        raise ProtocolError("$", "invalid activity JSON") from error

def _check_snapshots(batch: ActivityBatch) -> None:
    # Validate canonical JSON too: the request may omit default fields.

    for record in batch.records:

        if isinstance(record, _Snapshot) and len(record.model_dump_json().encode()) > MAX_ACTIVITY_SNAPSHOT_SIZE:
            raise PayloadTooLargeError("$.records", "activity snapshot exceeds lookup size limit")

def encode_activity_batch(batch: ActivityBatch) -> bytes:
    """Encode a bounded batch of activity records."""
    _check_snapshots(batch)
    return _check_size(batch.model_dump_json().encode())

def parse_activity_batch(data: bytes) -> ActivityBatch:
    """Decode a batch without accepting a lookup request."""
    batch = _parse(_BATCH, data)
    _check_snapshots(batch)
    return batch

def parse_activity_request(data: bytes) -> ActivityBatch | ActivityLookup:
    """Decode a request before performing any database writes."""
    message = _parse(_REQUEST, data)

    if isinstance(message, ActivityBatch):
        _check_snapshots(message)

    return message

def encode_activity_receipt(receipt: ActivityReceipt) -> bytes:
    """Encode the result of a committed batch."""
    return _check_size(receipt.model_dump_json().encode())

def parse_activity_receipt(data: bytes, batch: ActivityBatch) -> ActivityReceipt:
    """Require an exact match to the transmitted keys and revisions in any order."""
    receipt = _parse(_RECEIPT, data)

    if {(item.ident, item.revision) for item in receipt.results} != {
        (item.ident, item.revision) for item in batch.records
    }:
        raise ProtocolError("$.results", "receipt does not match submitted batch")

    return receipt

def encode_activity_lookup(request: ActivityLookup) -> bytes:
    """Encode a single-key recovery request."""
    return request.model_dump_json().encode()

def encode_activity_lookup_result(result: ActivityLookupResult) -> bytes:
    """Encode a snapshot for recovery."""
    return _check_size(result.model_dump_json().encode())

def parse_activity_lookup_result(data: bytes, request: ActivityLookup) -> ActivityLookupResult:
    """Verify that the response belongs to the requested run."""
    result = _parse(_LOOKUP_RESULT, data)

    if result.ident != request.ident:
        raise ProtocolError("$.ident", "lookup result does not match request")

    return result
