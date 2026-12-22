"""Shared weekly schedules and application recognition rules."""

import re
from enum import StrEnum
from itertools import pairwise
from typing import Annotated, Self

from pydantic import Field, model_validator

from ..utils.validation import NonEmptyString, NonNegativeInt, require_unique
from .application import ApplicationId
from .base import ProtocolModel

Weekday = Annotated[int, Field(ge=0, le=6, strict=True)]

class MatchType(StrEnum):
    """Supported application recognition methods."""

    EXACT = "exact"
    CONTAINS = "contains"
    REGEX = "regex"

class Mode(StrEnum):
    """Observation and restriction policy of a local account."""

    DISABLED = "disabled"
    OBSERVE = "observe"
    RESTRICT = "restrict"

class DetectionRule(ProtocolModel):
    """All supplied conditions must match the same application."""

    app_id: ApplicationId | None = None
    prc_name: NonEmptyString | None = None
    prc_name_match: MatchType | None = None
    exe: NonEmptyString | None = None
    exe_match: MatchType | None = None
    wnd_title: NonEmptyString | None = None
    wnd_title_match: MatchType | None = None

    @model_validator(mode="after")
    def validate_conditions(self) -> Self:
        """Require a source ID or at least one complete recognition condition."""
        conditions = (
            ("prc_name", self.prc_name, self.prc_name_match),
            ("exe", self.exe, self.exe_match),
            ("wnd_title", self.wnd_title, self.wnd_title_match),
        )

        for name, value, match_type in conditions:

            if (value is None) != (match_type is None):
                raise ValueError(f"{name} and {name}_match must be set together")

            if value is not None and match_type is MatchType.REGEX:
                try:
                    re.compile(value)

                except (re.error, OverflowError, RecursionError) as error:
                    raise ValueError(f"{name} is not a valid regular expression") from error

        if self.app_id is None and not any(value is not None for _, value, _ in conditions):
            raise ValueError("at least one recognition condition is required")

        return self

class Application(ProtocolModel):
    """One catalogue entry recognised by any of its alternative rules."""

    ident: NonNegativeInt
    name: NonEmptyString
    detections: tuple[DetectionRule, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_detections(self) -> Self:
        """Reject repeated alternatives without disclosing their contents."""

        if len(set(self.detections)) != len(self.detections):
            raise ValueError("duplicate detection rule")

        return self

class AppLimit(ProtocolModel):
    """Seconds and launches available to one catalogue entry in an interval."""

    application: NonNegativeInt
    max_time: NonNegativeInt | None = None
    max_launches: NonNegativeInt | None = None

    @model_validator(mode="after")
    def validate_limits(self) -> Self:
        """Require at least one limit, including an explicit zero."""

        if self.max_time is None and self.max_launches is None:
            raise ValueError("at least one application limit is required")

        return self

class Interval(ProtocolModel):
    """A half-open range of local minutes with durations in seconds."""

    ident: NonNegativeInt
    weekdays: tuple[Weekday, ...] = Field(min_length=1, max_length=7)
    since: Annotated[int, Field(ge=0, le=1_439, strict=True)]
    till: Annotated[int, Field(ge=1, le=1_440, strict=True)]
    max_sessions: NonNegativeInt | None
    max_duration: NonNegativeInt | None
    break_duration: NonNegativeInt
    apps: tuple[AppLimit, ...]

    @model_validator(mode="after")
    def validate_interval(self) -> Self:
        """Require distinct days, a nonempty interval and one quota per application."""

        if self.since >= self.till:
            raise ValueError("must satisfy since < till")

        require_unique(self.weekdays, "weekday")
        require_unique((limit.application for limit in self.apps), "application")
        return self

class Schedule(ProtocolModel):
    """Weekly intervals shared by accounts with independent usage counters."""

    ident: NonNegativeInt
    intervals: tuple[Interval, ...]

    @model_validator(mode="after")
    def validate_intervals(self) -> Self:
        """Allow adjacent intervals but never two choices for the same minute."""
        require_unique((interval.ident for interval in self.intervals), "Interval ident")
        ordered = sorted(self.intervals, key=lambda interval: interval.since)

        for weekday in range(7):
            daily = (interval for interval in ordered if weekday in interval.weekdays)

            for previous, current in pairwise(daily):

                if current.since < previous.till:
                    raise ValueError(
                        f"Interval {current.ident} overlaps Interval {previous.ident} on weekday {weekday}"
                    )

        return self
