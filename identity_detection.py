"""Read-only identity correlation and lifecycle-state security detection."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from graph_client import GraphUser
from mock_sailpoint import SailPointIdentity


RULE_ID = "AISL-ENTRA-001"
TARGET_NAME = "Microsoft Entra ID"
CONFIRMED_RULE_MATCH = "confirmed_rule_match"
LEGACY_CONFIRMED_VIOLATION = "confirmed violation"
# Preserve the old import name while making newly emitted findings unambiguous.
CONFIRMED_VIOLATION = CONFIRMED_RULE_MATCH
NEEDS_INVESTIGATION = "needs investigation"
REASON_MISSING_UPN = "The terminated identity has no Entra UPN for correlation."
REASON_NO_MATCH = "No Microsoft Entra account exactly matched the normalized UPN."
REASON_AMBIGUOUS_MATCH = (
    "Multiple Microsoft Entra accounts matched the normalized UPN."
)
REASON_CONFIRMED_RULE_MATCH = (
    "The MOCK SailPoint lifecycle state is terminated and the matched Microsoft "
    "Entra account is enabled."
)
REASON_STATUS_UNAVAILABLE = (
    "The matched Microsoft Entra account status is unavailable."
)


def normalize_upn(value: str | None) -> str | None:
    """Normalize surrounding whitespace and case, without fuzzy matching."""
    if value is None:
        return None
    normalized = value.strip().casefold()
    return normalized or None


@dataclass(frozen=True)
class DetectionFinding:
    """Structured output from a read-only identity security rule."""

    rule_id: str
    identity: Mapping[str, str | None]
    source: str
    target: str
    observed_states: Mapping[str, Any]
    severity: str
    classification: str
    detected_at: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "identity": dict(self.identity),
            "source": self.source,
            "target": self.target,
            "observed_states": dict(self.observed_states),
            "severity": self.severity,
            "classification": self.classification,
            "detected_at": self.detected_at,
            "reason": self.reason,
        }


def detect_lifecycle_state_risks(
    sailpoint_identities: Iterable[SailPointIdentity],
    entra_users: Iterable[GraphUser],
    *,
    clock: Callable[[], datetime] | None = None,
) -> list[DetectionFinding]:
    """Detect terminated identities whose uniquely matched Entra account is enabled."""
    now = (clock or (lambda: datetime.now(timezone.utc)))()
    detected_at = _utc_timestamp(now)

    users_by_upn: defaultdict[str, list[GraphUser]] = defaultdict(list)
    for user in entra_users:
        normalized_upn = normalize_upn(user.user_principal_name)
        if normalized_upn is not None:
            users_by_upn[normalized_upn].append(user)

    findings: list[DetectionFinding] = []
    for identity in sailpoint_identities:
        if identity.lifecycle_state.strip().casefold() != "terminated":
            continue

        normalized_upn = normalize_upn(identity.entra_upn)
        matches = users_by_upn.get(normalized_upn, []) if normalized_upn else []

        if normalized_upn is None:
            findings.append(
                _finding(
                    identity,
                    matches,
                    detected_at,
                    severity="medium",
                    classification=NEEDS_INVESTIGATION,
                    reason=REASON_MISSING_UPN,
                )
            )
        elif not matches:
            findings.append(
                _finding(
                    identity,
                    matches,
                    detected_at,
                    severity="medium",
                    classification=NEEDS_INVESTIGATION,
                    reason=REASON_NO_MATCH,
                )
            )
        elif len(matches) > 1:
            findings.append(
                _finding(
                    identity,
                    matches,
                    detected_at,
                    severity="medium",
                    classification=NEEDS_INVESTIGATION,
                    reason=REASON_AMBIGUOUS_MATCH,
                )
            )
        elif matches[0].account_enabled is True:
            findings.append(
                _finding(
                    identity,
                    matches,
                    detected_at,
                    severity="high",
                    classification=CONFIRMED_RULE_MATCH,
                    reason=REASON_CONFIRMED_RULE_MATCH,
                )
            )
        elif matches[0].account_enabled is None:
            findings.append(
                _finding(
                    identity,
                    matches,
                    detected_at,
                    severity="medium",
                    classification=NEEDS_INVESTIGATION,
                    reason=REASON_STATUS_UNAVAILABLE,
                )
            )

    return findings


def _finding(
    identity: SailPointIdentity,
    matches: list[GraphUser],
    detected_at: str,
    *,
    severity: str,
    classification: str,
    reason: str,
) -> DetectionFinding:
    matched_status: bool | None = matches[0].account_enabled if len(matches) == 1 else None
    return DetectionFinding(
        rule_id=RULE_ID,
        identity={
            "id": identity.identity_id,
            "display_name": identity.display_name,
            "correlation_upn": normalize_upn(identity.entra_upn),
        },
        source=identity.source,
        target=TARGET_NAME,
        observed_states={
            "sailpoint_lifecycle_state": identity.lifecycle_state,
            "entra_account_enabled": matched_status,
            "entra_match_count": len(matches),
            "entra_user_ids": [user.id for user in matches],
        },
        severity=severity,
        classification=classification,
        detected_at=detected_at,
        reason=reason,
    )


def _utc_timestamp(value: datetime) -> str:
    if value.tzinfo is None:
        raise ValueError("Detection clock must return a timezone-aware datetime.")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
