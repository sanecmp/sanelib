"""Immutable sanex configuration wire models."""

from functools import cached_property
from typing import Annotated, Self
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import Field, field_validator, model_validator

from ..utils.validation import (
    NonEmptyString,
    NonNegativeInt,
    decode_json_model,
    parse_json_model,
    require_unique,
)
from .base import ProtocolModel
from .schedule import Application, Mode, Schedule

class Account(ProtocolModel):
    """Policy of a local UID, without embedding a copy of the schedule."""

    uid: NonNegativeInt
    mode: Mode
    schedule: NonNegativeInt | None = None

    @property
    def collect(self) -> bool:
        """Whether to observe sessions and processes."""
        return self.mode is not Mode.DISABLED

    @property
    def apply(self) -> bool:
        """Whether to enforce a schedule."""
        return self.mode is Mode.RESTRICT

    @model_validator(mode="after")
    def validate_assignment(self) -> Self:
        """Only restricted accounts receive a schedule."""

        if self.apply != (self.schedule is not None):
            raise ValueError("a schedule is required exactly when mode is restrict")

        return self

class Config(ProtocolModel):
    """Complete immutable configuration snapshot for one computer."""

    ident: NonNegativeInt
    timezone: NonEmptyString
    sync_interval: Annotated[int, Field(ge=10, le=86_400, strict=True)]
    discovery_interval: Annotated[int, Field(ge=1, strict=True)]
    walk_interval: Annotated[int, Field(ge=1, strict=True)]
    save_interval: Annotated[int, Field(ge=1, le=300, strict=True)]
    min_prc_duration: Annotated[int, Field(ge=0, le=60, strict=True)]
    ignored_prcs: tuple[
        Annotated[str, Field(min_length=1, max_length=15)], ...
    ]
    accounts: tuple[Account, ...]
    schedules: tuple[Schedule, ...] = ()
    applications: tuple[Application, ...] = ()

    @cached_property
    def _schedules(self) -> dict[int, Schedule]:
        return {schedule.ident: schedule for schedule in self.schedules}

    @cached_property
    def _applications(self) -> dict[int, Application]:
        return {app.ident: app for app in self.applications}

    def get_schedule(self, account: Account) -> Schedule | None:
        """Return the shared schedule for this account, if restricted."""
        return self._schedules[account.schedule] if account.schedule is not None else None

    def get_application(self, ident: int) -> Application:
        """Resolve a quota's application in this computer's catalogue."""
        return self._applications[ident]

    @field_validator("timezone")
    @classmethod
    def validate_timezone(cls, value: str) -> str:
        """Require an available IANA timezone name."""
        try:
            ZoneInfo(value)

        except (ValueError, ZoneInfoNotFoundError) as error:
            raise ValueError("unknown IANA timezone") from error

        return value

    @model_validator(mode="after")
    def validate_intervals_and_accounts(self) -> Self:
        """Validate root intervals and account identities."""

        if self.discovery_interval > self.sync_interval:
            raise ValueError("discovery_interval must not exceed sync_interval")

        if self.walk_interval > self.save_interval:
            raise ValueError("walk_interval must not exceed save_interval")

        require_unique(self.ignored_prcs, "ignored process name")
        require_unique((account.uid for account in self.accounts), "Account uid")
        require_unique((schedule.ident for schedule in self.schedules), "Schedule ident")
        require_unique((app.ident for app in self.applications), "Application ident")
        require_unique((entry.ident for schedule in self.schedules for entry in schedule.intervals), "Interval ident")

        for account in self.accounts:

            if account.schedule is not None and account.schedule not in self._schedules:
                raise ValueError(f"Account {account.uid} references unknown Schedule {account.schedule}")

        if {account.schedule for account in self.accounts if account.apply} != self._schedules.keys():
            raise ValueError("unassigned schedule")

        referenced = set()

        for schedule in self.schedules:

            if not schedule.intervals:
                raise ValueError(f"Schedule {schedule.ident} has no intervals")

            for interval in schedule.intervals:

                for limit in interval.apps:

                    if limit.application not in self._applications:
                        raise ValueError(
                            f"Interval {interval.ident} references unknown Application {limit.application}"
                        )

                    referenced.add(limit.application)

        if referenced != self._applications.keys():
            raise ValueError("unused application")

        return self

def parse_config(data: str | bytes | bytearray) -> Config:
    """Decode and validate a complete JSON configuration snapshot."""
    return parse_json_model(Config, data)

def decode_config(value: object) -> Config:
    """Validate a JSON-compatible configuration value."""
    return decode_json_model(Config, value)

def encode_config(config: Config) -> bytes:
    """Serialize a validated configuration as compact UTF-8 JSON."""
    return config.model_dump_json().encode()
