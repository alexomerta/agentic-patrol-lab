"""Application-authorized context for one saved IAM investigation finding.

Registry consistency is a lab-owned allowlist boundary, not cryptographic
provenance for a saved detector artifact.
"""

from __future__ import annotations

from dataclasses import dataclass

from identity_detection import (
    CONFIRMED_RULE_MATCH,
    LEGACY_CONFIRMED_VIOLATION,
    NEEDS_INVESTIGATION,
    REASON_AMBIGUOUS_MATCH,
    REASON_CONFIRMED_RULE_MATCH,
    REASON_NO_MATCH,
    REASON_STATUS_UNAVAILABLE,
    RULE_ID,
    TARGET_NAME,
    normalize_upn,
)
from investigator_input import (
    InvestigatorFinding,
    canonical_utc_timestamp,
    compute_finding_id,
    validate_finding_id,
)
from mock_sailpoint import MOCK_SOURCE_NAME, load_mock_sailpoint_identities
from sailpoint_provisioning_evidence import validate_mock_identity_key


@dataclass(frozen=True, slots=True)
class AuthorizedInvestigationContext:
    """Immutable values resolved from the application-owned MOCK registry."""

    finding_id: str
    finding_id_correlation_upn: str
    finding_id_classification: str
    rule_id: str
    source: str
    target: str
    mock_identity_id: str
    display_name: str
    entra_upn: str
    lifecycle_state: str
    classification: str
    severity: str
    reason: str
    entra_account_enabled: bool | None
    entra_match_count: int
    detected_at: str


def authorize_investigation_finding(
    finding: InvestigatorFinding,
) -> AuthorizedInvestigationContext:
    """Fail closed unless a saved finding exactly matches the MOCK registry and rule."""
    if not isinstance(finding, InvestigatorFinding):
        raise ValueError("Public evidence tools require a validated investigation finding.")
    if finding.rule_id != RULE_ID:
        raise ValueError("The finding rule is not authorized for investigation.")
    if finding.source != MOCK_SOURCE_NAME:
        raise ValueError("The finding source is not authorized for investigation.")
    if finding.target != TARGET_NAME:
        raise ValueError("The finding target conflicts with the authorized registry.")

    identity_key = validate_mock_identity_key(finding.identity.get("id") or "")
    registry_matches = [
        identity
        for identity in load_mock_sailpoint_identities()
        if identity.identity_id == identity_key
    ]
    if len(registry_matches) != 1:
        raise ValueError("The finding identity is not authorized by the MOCK registry.")
    registry_identity = registry_matches[0]

    registry_upn = normalize_upn(registry_identity.entra_upn)
    finding_upn = normalize_upn(finding.identity.get("correlation_upn"))
    lifecycle_state = finding.observed_states.get("sailpoint_lifecycle_state")
    if (
        registry_upn is None
        or finding.identity.get("display_name") != registry_identity.display_name
        or finding_upn != registry_upn
        or not isinstance(lifecycle_state, str)
        or lifecycle_state.strip().casefold()
        != registry_identity.lifecycle_state.strip().casefold()
        or registry_identity.source != finding.source
    ):
        raise ValueError("The finding identity conflicts with the MOCK identity registry.")

    account_enabled = finding.observed_states.get("entra_account_enabled")
    match_count = finding.observed_states.get("entra_match_count")
    if account_enabled is not None and type(account_enabled) is not bool:
        raise ValueError("The finding contains an invalid Entra account state.")
    if type(match_count) is not int or match_count < 0:
        raise ValueError("The finding contains an invalid Entra match count.")

    _validate_detector_result(
        classification=finding.classification,
        severity=finding.severity,
        account_enabled=account_enabled,
        match_count=match_count,
        reason=finding.reason,
    )
    validate_finding_id(finding)

    return AuthorizedInvestigationContext(
        finding_id=finding.finding_id,
        finding_id_correlation_upn=finding.identity["correlation_upn"],
        finding_id_classification=(
            finding.classification
            if finding.id_classification is None
            else finding.id_classification
        ),
        rule_id=RULE_ID,
        source=MOCK_SOURCE_NAME,
        target=TARGET_NAME,
        mock_identity_id=registry_identity.identity_id,
        display_name=registry_identity.display_name,
        entra_upn=registry_upn,
        lifecycle_state=registry_identity.lifecycle_state.strip().casefold(),
        classification=finding.classification,
        severity=finding.severity,
        reason=finding.reason,
        entra_account_enabled=account_enabled,
        entra_match_count=match_count,
        detected_at=canonical_utc_timestamp(finding.detected_at),
    )


def validate_authorized_investigation_context(
    context: AuthorizedInvestigationContext,
) -> AuthorizedInvestigationContext:
    """Revalidate a context before any context-bound helper can access evidence."""
    if not isinstance(context, AuthorizedInvestigationContext):
        raise ValueError("Evidence access requires an authorized investigation context.")
    if (
        context.rule_id != RULE_ID
        or context.source != MOCK_SOURCE_NAME
        or context.target != TARGET_NAME
    ):
        raise ValueError("The investigation context is not authorized for evidence access.")

    identity_key = validate_mock_identity_key(context.mock_identity_id)
    registry_matches = [
        identity
        for identity in load_mock_sailpoint_identities()
        if identity.identity_id == identity_key
    ]
    if len(registry_matches) != 1:
        raise ValueError("The investigation context identity is not registry-authorized.")
    registry_identity = registry_matches[0]
    registry_upn = normalize_upn(registry_identity.entra_upn)
    if (
        registry_upn is None
        or normalize_upn(context.finding_id_correlation_upn) != registry_upn
        or context.display_name != registry_identity.display_name
        or context.entra_upn != registry_upn
        or context.lifecycle_state
        != registry_identity.lifecycle_state.strip().casefold()
        or registry_identity.source != context.source
    ):
        raise ValueError("The investigation context conflicts with the MOCK registry.")

    if context.entra_account_enabled is not None and type(
        context.entra_account_enabled
    ) is not bool:
        raise ValueError("The investigation context has an invalid account state.")
    if type(context.entra_match_count) is not int or context.entra_match_count < 0:
        raise ValueError("The investigation context has an invalid match count.")
    _validate_detector_result(
        classification=context.classification,
        severity=context.severity,
        account_enabled=context.entra_account_enabled,
        match_count=context.entra_match_count,
        reason=context.reason,
    )
    if context.detected_at != canonical_utc_timestamp(context.detected_at):
        raise ValueError("The investigation context timestamp is not canonical UTC.")
    _validate_context_finding_id(context)
    return context


def _validate_context_finding_id(context: AuthorizedInvestigationContext) -> None:
    """Recompute the canonical ID from retained parse-time identity inputs."""
    identity = {
        "id": context.mock_identity_id,
        "display_name": context.display_name,
        "correlation_upn": context.entra_upn,
    }
    observed_states = {
        "sailpoint_lifecycle_state": context.lifecycle_state,
        "entra_account_enabled": context.entra_account_enabled,
        "entra_match_count": context.entra_match_count,
    }
    permitted_id_classifications = {context.classification}
    if context.classification == CONFIRMED_RULE_MATCH:
        permitted_id_classifications.add(LEGACY_CONFIRMED_VIOLATION)
    if context.finding_id_classification not in permitted_id_classifications:
        raise ValueError("The investigation context ID classification is inconsistent.")
    identity["correlation_upn"] = context.finding_id_correlation_upn
    expected_id = compute_finding_id(
        rule_id=context.rule_id,
        identity=identity,
        source=context.source,
        target=context.target,
        observed_states=observed_states,
        severity=context.severity,
        classification=context.classification,
        detected_at=context.detected_at,
        reason=context.reason,
        id_classification=context.finding_id_classification,
    )
    if context.finding_id != expected_id:
        raise ValueError("The investigation context finding ID is inconsistent.")


def _validate_detector_result(
    *,
    classification: str,
    severity: str,
    account_enabled: bool | None,
    match_count: int,
    reason: str,
) -> None:
    if classification == CONFIRMED_RULE_MATCH:
        valid = (
            severity == "high"
            and account_enabled is True
            and match_count == 1
            and reason == REASON_CONFIRMED_RULE_MATCH
        )
    elif classification == NEEDS_INVESTIGATION:
        expected_reason: str | None = None
        if account_enabled is None and match_count == 0:
            expected_reason = REASON_NO_MATCH
        elif account_enabled is None and match_count > 1:
            expected_reason = REASON_AMBIGUOUS_MATCH
        elif account_enabled is None and match_count == 1:
            expected_reason = REASON_STATUS_UNAVAILABLE
        valid = severity == "medium" and reason == expected_reason
    else:
        raise ValueError("The finding classification is not authorized.")

    if not valid:
        raise ValueError("The finding detector state is internally inconsistent.")
