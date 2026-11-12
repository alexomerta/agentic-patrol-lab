"""Strictly synthetic SailPoint provisioning history for the local lab."""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Protocol, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)


SYNTHETIC_PROVISIONING_SOURCE = "MOCK/SYNTHETIC SailPoint Provisioning History"
MAX_FIXTURE_EVENTS = 100
MAX_IDENTITY_EVENTS = 20
MAX_FIXTURE_BYTES = 256 * 1024
_IDENTITY_KEY_PATTERN = re.compile(r"mock-sp-[a-z0-9-]{1,48}")
_EVENT_ID_PATTERN = re.compile(r"mock-prov-[a-z0-9-]{1,48}")
_UTC_TIMESTAMP_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")

ProvisioningOperation = Literal["disable_account"]
ProvisioningTarget = Literal["microsoft_entra_id"]
ProvisioningStatus = Literal["attempted", "failed", "retry", "completed"]
FailureCategory = Literal[
    "connector_unavailable",
    "target_rejected",
    "rate_limited",
    "validation_failure",
    "unknown_sanitized",
]


class ProvisioningEvidenceAuthorizationError(ValueError):
    """Raised before fixture access when identity authorization does not match."""


class ProvisioningFixtureError(RuntimeError):
    """Raised when the synthetic fixture cannot provide trustworthy evidence."""


class SyntheticProvisioningEvent(BaseModel):
    """Strict local event; correlation fields never cross the model boundary."""

    model_config = ConfigDict(extra="forbid", strict=True)

    event_id: str
    identity_correlation_key: str
    occurred_at: str
    operation: ProvisioningOperation
    target: ProvisioningTarget
    status: ProvisioningStatus
    failure_category: FailureCategory | None
    source: Literal["MOCK/SYNTHETIC SailPoint Provisioning History"]

    @field_validator("event_id")
    @classmethod
    def validate_event_id(cls, value: str) -> str:
        if _EVENT_ID_PATTERN.fullmatch(value) is None:
            raise ValueError("Synthetic provisioning event ID is malformed.")
        return value

    @field_validator("identity_correlation_key")
    @classmethod
    def validate_identity_key(cls, value: str) -> str:
        return validate_mock_identity_key(value)

    @field_validator("occurred_at")
    @classmethod
    def validate_timestamp(cls, value: str) -> str:
        _parse_utc_timestamp(value)
        return value

    @model_validator(mode="after")
    def validate_failure_semantics(self) -> Self:
        if self.status == "failed" and self.failure_category is None:
            raise ValueError("Failed provisioning events require a failure category.")
        if self.status != "failed" and self.failure_category is not None:
            raise ValueError(
                "Only failed provisioning events may contain a failure category."
            )
        return self


class SyntheticProvisioningFixture(BaseModel):
    """Versioned envelope for the application-owned synthetic fixture."""

    model_config = ConfigDict(extra="forbid", strict=True)

    schema_version: Literal[1]
    source: Literal["MOCK/SYNTHETIC SailPoint Provisioning History"]
    events: list[SyntheticProvisioningEvent] = Field(max_length=MAX_FIXTURE_EVENTS)


class ProvisioningEventEvidence(BaseModel):
    """Enum-only event data safe to expose to the investigator model."""

    model_config = ConfigDict(extra="forbid")

    occurred_at: str
    operation: ProvisioningOperation
    target: ProvisioningTarget
    status: ProvisioningStatus
    failure_category: FailureCategory | None


class SailPointProvisioningEvidence(BaseModel):
    """Minimized synthetic provisioning evidence with explicit absence semantics."""

    model_config = ConfigDict(extra="forbid")

    source: Literal["MOCK/SYNTHETIC SailPoint Provisioning History"]
    evidence_type: Literal["synthetic"] = "synthetic"
    retrieval_status: Literal["retrieved", "not_found", "failed"]
    event_count: int | None = Field(default=None, ge=0, le=MAX_IDENTITY_EVENTS)
    results_complete: bool
    events: list[ProvisioningEventEvidence] = Field(max_length=MAX_IDENTITY_EVENTS)
    completion_recorded: bool | None
    completion_scope: Literal["synthetic_fixture_record_only"] = (
        "synthetic_fixture_record_only"
    )
    retrieved_at: str

    @model_validator(mode="after")
    def validate_outcome_semantics(self) -> Self:
        if self.retrieval_status == "retrieved":
            if (
                not self.results_complete
                or self.event_count is None
                or self.event_count != len(self.events)
                or not self.events
                or self.completion_recorded is None
            ):
                raise ValueError("Retrieved provisioning evidence must be complete.")
        elif self.retrieval_status == "not_found":
            if (
                not self.results_complete
                or self.event_count != 0
                or self.events
                or self.completion_recorded is not None
            ):
                raise ValueError("Missing provisioning evidence cannot assert completion.")
        elif (
            self.results_complete
            or self.event_count is not None
            or self.events
            or self.completion_recorded is not None
        ):
            raise ValueError("Failed provisioning evidence cannot assert history state.")
        return self


class ProvisioningHistoryRepository(Protocol):
    def get_events(
        self, identity_key: str, *, retrieval_time: datetime
    ) -> tuple[SyntheticProvisioningEvent, ...]: ...


class LocalSyntheticProvisioningRepository:
    """Read and fully validate one fixed local fixture on each uncached lookup."""

    def __init__(self, fixture_path: Path) -> None:
        self._fixture_path = fixture_path

    def get_events(
        self, identity_key: str, *, retrieval_time: datetime
    ) -> tuple[SyntheticProvisioningEvent, ...]:
        validate_mock_identity_key(identity_key)
        fixture = self._load_fixture()
        _validate_fixture_history(fixture, retrieval_time=retrieval_time)
        return tuple(
            event
            for event in fixture.events
            if event.identity_correlation_key == identity_key
        )

    def _load_fixture(self) -> SyntheticProvisioningFixture:
        try:
            if self._fixture_path.stat().st_size > MAX_FIXTURE_BYTES:
                raise ProvisioningFixtureError(
                    "Synthetic provisioning fixture exceeds the byte limit."
                )
            with self._fixture_path.open("rb") as fixture_file:
                fixture_bytes = fixture_file.read(MAX_FIXTURE_BYTES + 1)
            if len(fixture_bytes) > MAX_FIXTURE_BYTES:
                raise ProvisioningFixtureError(
                    "Synthetic provisioning fixture exceeds the byte limit."
                )
            document = json.loads(fixture_bytes.decode("utf-8"))
            return SyntheticProvisioningFixture.model_validate(document)
        except (OSError, UnicodeError, json.JSONDecodeError, ValidationError) as exc:
            raise ProvisioningFixtureError(
                "Synthetic provisioning fixture validation failed."
            ) from exc


def get_sailpoint_provisioning_history(
    repository: ProvisioningHistoryRepository,
    *,
    authorized_identity_key: str,
    requested_identity_key: str,
    clock: Callable[[], datetime] | None = None,
) -> SailPointProvisioningEvidence:
    """Retrieve synthetic history only for the exact authorized MOCK identity."""
    authorized = validate_mock_identity_key(authorized_identity_key)
    requested = validate_mock_identity_key(requested_identity_key)
    if requested != authorized:
        raise ProvisioningEvidenceAuthorizationError(
            "Requested identity does not match the authorized investigation finding."
        )

    now = (clock or (lambda: datetime.now(timezone.utc)))()
    retrieved_at = _utc_timestamp(now)
    try:
        events = repository.get_events(authorized, retrieval_time=now)
    except ProvisioningFixtureError:
        return _empty_evidence("failed", retrieved_at)

    if not events:
        return _empty_evidence("not_found", retrieved_at)

    model_events = [
        ProvisioningEventEvidence(
            occurred_at=event.occurred_at,
            operation=event.operation,
            target=event.target,
            status=event.status,
            failure_category=event.failure_category,
        )
        for event in events
    ]
    return SailPointProvisioningEvidence(
        source=SYNTHETIC_PROVISIONING_SOURCE,
        retrieval_status="retrieved",
        event_count=len(model_events),
        results_complete=True,
        events=model_events,
        completion_recorded=events[-1].status == "completed",
        retrieved_at=retrieved_at,
    )


def serialize_sailpoint_provisioning_evidence(
    evidence: SailPointProvisioningEvidence,
) -> str:
    """Serialize only the typed synthetic model-evidence contract."""
    return evidence.model_dump_json()


def validate_mock_identity_key(value: str) -> str:
    """Validate the immutable synthetic identity key without normalization."""
    if not isinstance(value, str) or _IDENTITY_KEY_PATTERN.fullmatch(value) is None:
        raise ValueError("The investigation finding has a malformed MOCK identity ID.")
    return value


def _validate_fixture_history(
    fixture: SyntheticProvisioningFixture,
    *,
    retrieval_time: datetime,
) -> None:
    if retrieval_time.tzinfo is None:
        raise ValueError("Provisioning evidence clock must be timezone-aware.")
    retrieval_utc = retrieval_time.astimezone(timezone.utc)

    event_ids = [event.event_id for event in fixture.events]
    if len(set(event_ids)) != len(event_ids):
        raise ProvisioningFixtureError(
            "Synthetic provisioning fixture contains duplicate event IDs."
        )

    parsed_times = [_parse_utc_timestamp(event.occurred_at) for event in fixture.events]
    if parsed_times != sorted(parsed_times) or len(set(parsed_times)) != len(parsed_times):
        raise ProvisioningFixtureError(
            "Synthetic provisioning fixture is not strictly chronological."
        )
    if any(timestamp > retrieval_utc for timestamp in parsed_times):
        raise ProvisioningFixtureError(
            "Synthetic provisioning fixture contains a future historical event."
        )

    identity_counts = Counter(
        event.identity_correlation_key for event in fixture.events
    )
    if any(count > MAX_IDENTITY_EVENTS for count in identity_counts.values()):
        raise ProvisioningFixtureError(
            "Synthetic provisioning fixture exceeds the per-identity event limit."
        )

    states: dict[tuple[str, str, str], str] = {}
    for event in fixture.events:
        workflow_key = (
            event.identity_correlation_key,
            event.operation,
            event.target,
        )
        previous = states.get(workflow_key)
        if previous is None:
            if event.status != "attempted":
                raise ProvisioningFixtureError(
                    "Synthetic provisioning history has an invalid initial transition."
                )
            states[workflow_key] = "active"
        elif previous == "active" and event.status in {"failed", "completed"}:
            states[workflow_key] = event.status
        elif previous == "failed" and event.status == "retry":
            states[workflow_key] = "active"
        else:
            raise ProvisioningFixtureError(
                "Synthetic provisioning history contains a contradictory transition."
            )


def _parse_utc_timestamp(value: str) -> datetime:
    if not isinstance(value, str) or _UTC_TIMESTAMP_PATTERN.fullmatch(value) is None:
        raise ValueError("Synthetic provisioning timestamps must use strict UTC format.")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        )
    except ValueError as exc:
        raise ValueError("Synthetic provisioning timestamp is invalid.") from exc


def _utc_timestamp(value: datetime) -> str:
    if value.tzinfo is None:
        raise ValueError("Provisioning evidence clock must be timezone-aware.")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _empty_evidence(
    status: Literal["not_found", "failed"],
    retrieved_at: str,
) -> SailPointProvisioningEvidence:
    return SailPointProvisioningEvidence(
        source=SYNTHETIC_PROVISIONING_SOURCE,
        retrieval_status=status,
        event_count=0 if status == "not_found" else None,
        results_complete=status == "not_found",
        events=[],
        completion_recorded=None,
        retrieved_at=retrieved_at,
    )
