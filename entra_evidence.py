"""Authorized, read-only Microsoft Entra evidence retrieval."""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Literal, Protocol, Self

from pydantic import BaseModel, ConfigDict, Field, StrictBool, model_validator

from graph_client import (
    GraphGroupMembershipResult,
    MAX_GROUP_MEMBERSHIPS,
    GraphPermissionDeniedError,
    GraphRequestError,
    GraphUser,
)


ENTRA_EVIDENCE_SOURCE = "Microsoft Entra ID"
MAX_RETAINED_GROUP_NAMES = 20
MAX_RETAINED_GROUP_NAME_LENGTH = 128
_LOCAL_PART_PATTERN = re.compile(r"[A-Za-z0-9.!#$%&'*+\-/=?^_`{|}~]+")
_DOMAIN_LABEL_PATTERN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


class EvidenceAuthorizationError(ValueError):
    """Raised before Graph access when a request exceeds its identity boundary."""


class MalformedIdentityError(ValueError):
    """Raised before Graph access when a UPN is not safe for this prototype."""


class EntraStatusClient(Protocol):
    def get_user_by_upn(self, user_principal_name: str) -> GraphUser | None: ...


class EntraGroupMembershipClient(Protocol):
    def list_direct_group_memberships(
        self, user_principal_name: str
    ) -> GraphGroupMembershipResult | None: ...


class EntraEvidenceClient(EntraStatusClient, EntraGroupMembershipClient, Protocol):
    """Graph operations available to the read-only investigator."""


class EntraUserStatusEvidence(BaseModel):
    """PII-minimized evidence safe to return to the investigator model."""

    model_config = ConfigDict(extra="forbid")

    source: Literal["Microsoft Entra ID"]
    account_enabled: StrictBool | None
    retrieval_status: Literal["retrieved", "not_found", "failed"]
    retrieved_at: str

    @model_validator(mode="after")
    def validate_status_semantics(self) -> Self:
        if self.retrieval_status == "retrieved" and type(self.account_enabled) is not bool:
            raise ValueError(
                "Retrieved account-status evidence requires a boolean state."
            )
        if self.retrieval_status != "retrieved" and self.account_enabled is not None:
            raise ValueError(
                "Unsuccessful lookups cannot assert an account-enabled state."
            )
        return self


class EntraGroupMembershipEvidence(BaseModel):
    """Bounded direct-group evidence retained inside the application boundary."""

    model_config = ConfigDict(extra="forbid")

    source: Literal["Microsoft Entra ID"]
    retrieval_status: Literal[
        "retrieved", "not_found", "permission_denied", "failed", "truncated"
    ]
    returned_group_count: int | None = Field(default=None, ge=0, le=MAX_GROUP_MEMBERSHIPS)
    unnamed_group_count: int | None = Field(default=None, ge=0, le=MAX_GROUP_MEMBERSHIPS)
    group_display_names: list[str]
    group_names_limited: bool
    results_complete: bool
    membership_scope: Literal["direct_only"] = "direct_only"
    group_names_data_classification: Literal["untrusted_external_data"] = (
        "untrusted_external_data"
    )
    effective_access_status: Literal["not_determined"] = "not_determined"
    retrieved_at: str

    @model_validator(mode="after")
    def validate_result_semantics(self) -> Self:
        if len(self.group_display_names) > MAX_RETAINED_GROUP_NAMES:
            raise ValueError("Too many group display names for local evidence.")
        if any(
            not name or len(name) > MAX_RETAINED_GROUP_NAME_LENGTH
            for name in self.group_display_names
        ):
            raise ValueError("Group display names exceed the local evidence limits.")

        if self.retrieval_status == "retrieved":
            if (
                not self.results_complete
                or self.returned_group_count is None
                or self.unnamed_group_count is None
            ):
                raise ValueError("Retrieved group evidence must be complete and counted.")
        elif self.retrieval_status == "truncated":
            if (
                self.results_complete
                or self.returned_group_count is None
                or self.unnamed_group_count is None
            ):
                raise ValueError("Truncated group evidence must be incomplete and counted.")
        elif (
            self.results_complete
            or self.returned_group_count is not None
            or self.unnamed_group_count is not None
            or self.group_display_names
            or self.group_names_limited
        ):
            raise ValueError(
                "Unsuccessful group lookups cannot assert membership evidence."
            )

        if (
            self.returned_group_count is not None
            and self.returned_group_count < len(self.group_display_names)
        ):
            raise ValueError("Group display names cannot exceed the returned count.")
        if (
            self.returned_group_count is not None
            and self.unnamed_group_count is not None
            and (
                self.unnamed_group_count > self.returned_group_count
                or self.unnamed_group_count + len(self.group_display_names)
                > self.returned_group_count
            )
        ):
            raise ValueError("Named and unnamed groups cannot exceed the returned count.")
        return self


class EntraGroupMembershipModelEvidence(BaseModel):
    """Count-only direct-group evidence exposed to the lifecycle investigator."""

    model_config = ConfigDict(extra="forbid")

    source: Literal["Microsoft Entra ID"]
    retrieval_status: Literal[
        "retrieved", "not_found", "permission_denied", "failed", "truncated"
    ]
    returned_group_count: int | None
    unnamed_group_count: int | None
    results_complete: bool
    membership_scope: Literal["direct_only"]
    group_name_visibility: Literal["not_exposed_for_lifecycle_rule"] = (
        "not_exposed_for_lifecycle_rule"
    )
    effective_access_status: Literal["not_determined"]
    retrieved_at: str


def get_entra_user_status(
    graph_client: EntraStatusClient,
    *,
    authorized_upn: str,
    requested_upn: str,
    clock: Callable[[], datetime] | None = None,
) -> EntraUserStatusEvidence:
    """Retrieve status only when the requested UPN matches the authorized finding."""
    normalized_authorized = _validate_and_normalize_upn(authorized_upn)
    normalized_requested = _validate_and_normalize_upn(requested_upn)
    if normalized_requested != normalized_authorized:
        raise EvidenceAuthorizationError(
            "Requested identity does not match the authorized investigation finding."
        )

    timestamp = _utc_timestamp((clock or (lambda: datetime.now(timezone.utc)))())
    try:
        user = graph_client.get_user_by_upn(normalized_authorized)
    except GraphRequestError:
        return EntraUserStatusEvidence(
            source=ENTRA_EVIDENCE_SOURCE,
            account_enabled=None,
            retrieval_status="failed",
            retrieved_at=timestamp,
        )

    if user is None:
        return EntraUserStatusEvidence(
            source=ENTRA_EVIDENCE_SOURCE,
            account_enabled=None,
            retrieval_status="not_found",
            retrieved_at=timestamp,
        )

    returned_upn = _normalize_upn(user.user_principal_name)
    if returned_upn != normalized_authorized:
        return EntraUserStatusEvidence(
            source=ENTRA_EVIDENCE_SOURCE,
            account_enabled=None,
            retrieval_status="failed",
            retrieved_at=timestamp,
        )

    if type(user.account_enabled) is not bool:
        return EntraUserStatusEvidence(
            source=ENTRA_EVIDENCE_SOURCE,
            account_enabled=None,
            retrieval_status="failed",
            retrieved_at=timestamp,
        )

    return EntraUserStatusEvidence(
        source=ENTRA_EVIDENCE_SOURCE,
        account_enabled=user.account_enabled,
        retrieval_status="retrieved",
        retrieved_at=timestamp,
    )


def get_entra_group_memberships(
    graph_client: EntraGroupMembershipClient,
    *,
    authorized_upn: str,
    requested_upn: str,
    clock: Callable[[], datetime] | None = None,
) -> EntraGroupMembershipEvidence:
    """Retrieve bounded direct-group evidence for only the authorized finding UPN."""
    normalized_authorized = _validate_and_normalize_upn(authorized_upn)
    normalized_requested = _validate_and_normalize_upn(requested_upn)
    if normalized_requested != normalized_authorized:
        raise EvidenceAuthorizationError(
            "Requested identity does not match the authorized investigation finding."
        )

    timestamp = _utc_timestamp((clock or (lambda: datetime.now(timezone.utc)))())
    try:
        result = graph_client.list_direct_group_memberships(normalized_authorized)
    except GraphPermissionDeniedError:
        return _empty_group_evidence("permission_denied", timestamp)
    except GraphRequestError:
        return _empty_group_evidence("failed", timestamp)

    if result is None:
        return _empty_group_evidence("not_found", timestamp)

    display_names: list[str] = []
    names_limited = False
    unnamed_group_count = 0
    for group in result.groups:
        name = group.display_name.strip() if group.display_name else ""
        if not name:
            unnamed_group_count += 1
            names_limited = True
            continue
        if len(display_names) >= MAX_RETAINED_GROUP_NAMES:
            names_limited = True
            continue
        if len(name) > MAX_RETAINED_GROUP_NAME_LENGTH:
            name = name[:MAX_RETAINED_GROUP_NAME_LENGTH]
            names_limited = True
        display_names.append(name)

    return EntraGroupMembershipEvidence(
        source=ENTRA_EVIDENCE_SOURCE,
        retrieval_status="truncated" if result.truncated else "retrieved",
        returned_group_count=len(result.groups),
        unnamed_group_count=unnamed_group_count,
        group_display_names=display_names,
        group_names_limited=names_limited,
        results_complete=not result.truncated,
        membership_scope="direct_only",
        group_names_data_classification="untrusted_external_data",
        effective_access_status="not_determined",
        retrieved_at=timestamp,
    )


def serialize_entra_status_evidence(evidence: EntraUserStatusEvidence) -> str:
    """Serialize only the typed, allowlisted model-facing evidence fields."""
    return evidence.model_dump_json()


def serialize_entra_group_membership_evidence(
    evidence: EntraGroupMembershipEvidence,
) -> str:
    """Serialize count-only evidence for the AISL-ENTRA-001 model boundary."""
    model_evidence = EntraGroupMembershipModelEvidence(
        source=evidence.source,
        retrieval_status=evidence.retrieval_status,
        returned_group_count=evidence.returned_group_count,
        unnamed_group_count=evidence.unnamed_group_count,
        results_complete=evidence.results_complete,
        membership_scope=evidence.membership_scope,
        effective_access_status=evidence.effective_access_status,
        retrieved_at=evidence.retrieved_at,
    )
    return model_evidence.model_dump_json()


def validate_entra_upn(value: str) -> str:
    """Return the normalized UPN or reject it before any Graph request."""
    return _validate_and_normalize_upn(value)


def _validate_and_normalize_upn(value: str) -> str:
    normalized = _normalize_upn(value)
    if normalized is None or len(normalized) > 254 or normalized.count("@") != 1:
        raise MalformedIdentityError("The investigation finding contains a malformed UPN.")

    local_part, domain = normalized.rsplit("@", 1)
    domain_labels = domain.split(".")
    if (
        len(local_part) > 64
        or _LOCAL_PART_PATTERN.fullmatch(local_part) is None
        or len(domain_labels) < 2
        or any(_DOMAIN_LABEL_PATTERN.fullmatch(label) is None for label in domain_labels)
    ):
        raise MalformedIdentityError("The investigation finding contains a malformed UPN.")
    return normalized


def _normalize_upn(value: str | None) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip().casefold()
    return normalized or None


def _utc_timestamp(value: datetime) -> str:
    if value.tzinfo is None:
        raise ValueError("Evidence clock must return a timezone-aware datetime.")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _empty_group_evidence(
    status: Literal["not_found", "permission_denied", "failed"],
    timestamp: str,
) -> EntraGroupMembershipEvidence:
    return EntraGroupMembershipEvidence(
        source=ENTRA_EVIDENCE_SOURCE,
        retrieval_status=status,
        returned_group_count=None,
        unnamed_group_count=None,
        group_display_names=[],
        group_names_limited=False,
        results_complete=False,
        membership_scope="direct_only",
        group_names_data_classification="untrusted_external_data",
        effective_access_status="not_determined",
        retrieved_at=timestamp,
    )
