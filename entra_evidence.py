"""Authorized, read-only Microsoft Entra status evidence retrieval."""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Literal, Protocol, Self

from pydantic import BaseModel, ConfigDict, model_validator

from graph_client import GraphRequestError, GraphUser


ENTRA_EVIDENCE_SOURCE = "Microsoft Entra ID"
_LOCAL_PART_PATTERN = re.compile(r"[A-Za-z0-9.!#$%&'*+\-/=?^_`{|}~]+")
_DOMAIN_LABEL_PATTERN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


class EvidenceAuthorizationError(ValueError):
    """Raised before Graph access when a request exceeds its identity boundary."""


class MalformedIdentityError(ValueError):
    """Raised before Graph access when a UPN is not safe for this prototype."""


class EntraStatusClient(Protocol):
    def get_user_by_upn(self, user_principal_name: str) -> GraphUser | None: ...


class EntraUserStatusEvidence(BaseModel):
    """PII-minimized evidence safe to return to the investigator model."""

    model_config = ConfigDict(extra="forbid")

    source: Literal["Microsoft Entra ID"]
    account_enabled: bool | None
    retrieval_status: Literal["retrieved", "not_found", "failed"]
    retrieved_at: str

    @model_validator(mode="after")
    def reject_false_status_for_unsuccessful_lookup(self) -> Self:
        if self.retrieval_status != "retrieved" and self.account_enabled is not None:
            raise ValueError(
                "Unsuccessful lookups cannot assert an account-enabled state."
            )
        return self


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

    return EntraUserStatusEvidence(
        source=ENTRA_EVIDENCE_SOURCE,
        account_enabled=user.account_enabled,
        retrieval_status="retrieved",
        retrieved_at=timestamp,
    )


def serialize_entra_status_evidence(evidence: EntraUserStatusEvidence) -> str:
    """Serialize only the typed, allowlisted model-facing evidence fields."""
    return evidence.model_dump_json()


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
