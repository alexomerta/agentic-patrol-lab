"""Validate and minimize detector findings before any model invocation."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from identity_detection import (
    CONFIRMED_RULE_MATCH,
    LEGACY_CONFIRMED_VIOLATION,
)
from mock_sailpoint import MOCK_SOURCE_NAME


MAX_FINDING_INPUT_BYTES = 256 * 1024
MAX_FINDINGS = 25
MAX_MODEL_STRING_LENGTH = 512
_FINDING_FIELDS = frozenset(
    {
        "rule_id",
        "identity",
        "source",
        "target",
        "observed_states",
        "severity",
        "classification",
        "detected_at",
        "reason",
    }
)
_IDENTITY_FIELDS = frozenset({"id", "display_name", "correlation_upn"})
_STATE_FIELDS = frozenset(
    {
        "sailpoint_lifecycle_state",
        "entra_account_enabled",
        "entra_match_count",
        "entra_user_ids",
    }
)
_ENVELOPE_FIELDS = frozenset({"data_source", "target", "mode", "findings"})
_MODEL_STRING_FIELDS = frozenset(
    {"rule_id", "source", "target", "severity", "classification", "reason"}
)
_CREDENTIAL_VALUE_PATTERNS = (
    re.compile(r"(?i)\bbearer\s+[a-z0-9._~+/=-]{8,}"),
    re.compile(r"\beyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\b"),
    re.compile(r"\bsk-[a-zA-Z0-9_-]{16,}\b"),
    re.compile(
        r"(?i)\b(?:api[_ -]?key|access[_ -]?token|client[_ -]?secret|"
        r"password|passwd)\s*[:=]\s*\S+"
    ),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)
_DIRECT_IDENTIFIER_PATTERNS = (
    re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b"),
    re.compile(r"\bmock-(?:sp|prov)-[a-z0-9-]+\b"),
    re.compile(
        r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-"
        r"[89ab][0-9a-f]{3}-[0-9a-f]{12}\b"
    ),
)

_SECRET_KEY_FRAGMENTS = (
    "accesstoken",
    "apikey",
    "authorization",
    "clientsecret",
    "credential",
    "passwd",
    "password",
    "secret",
)


class FindingInputError(ValueError):
    """Raised when a finding document is unsafe or malformed."""


@dataclass(frozen=True)
class InvestigatorFinding:
    """Allowlisted detector evidence that is safe to provide to the model."""

    finding_id: str
    rule_id: str
    identity: Mapping[str, str | None]
    source: str
    target: str
    observed_states: Mapping[str, Any]
    severity: str
    classification: str
    detected_at: str
    reason: str
    id_classification: str | None = None

    def to_model_dict(self) -> dict[str, Any]:
        """Return evidence needed for reasoning, excluding local identity PII."""
        return {
            "finding_id": self.finding_id,
            "rule_id": self.rule_id,
            "source": self.source,
            "target": self.target,
            "observed_states": dict(self.observed_states),
            "severity": self.severity,
            "classification": self.classification,
            "detected_at": self.detected_at,
            "reason": self.reason,
        }


def load_findings(path: Path) -> list[InvestigatorFinding]:
    try:
        if path.stat().st_size > MAX_FINDING_INPUT_BYTES:
            raise FindingInputError("Finding file exceeds the configured size limit.")
        with path.open("rb") as finding_file:
            payload = finding_file.read(MAX_FINDING_INPUT_BYTES + 1)
        if len(payload) > MAX_FINDING_INPUT_BYTES:
            raise FindingInputError("Finding file exceeds the configured size limit.")
        document = json.loads(payload.decode("utf-8"))
    except OSError as exc:
        raise FindingInputError("Could not read the finding file.") from exc
    except UnicodeError as exc:
        raise FindingInputError("Finding file is not valid UTF-8.") from exc
    except json.JSONDecodeError as exc:
        raise FindingInputError("Finding file is not valid JSON.") from exc
    return parse_findings(document)


def parse_findings(document: Any) -> list[InvestigatorFinding]:
    """Parse the detector's envelope or a raw list of structured findings."""
    _enforce_in_memory_size(document)
    _reject_secret_like_keys(document)

    if isinstance(document, Mapping):
        if not set(document).issubset(_ENVELOPE_FIELDS):
            raise FindingInputError("Finding envelope contains unexpected fields.")
        _validate_optional_envelope_metadata(document)
        raw_findings = document.get("findings")
    else:
        raw_findings = document
    if not isinstance(raw_findings, list):
        raise FindingInputError("Expected a JSON list or an object containing 'findings'.")
    if len(raw_findings) > MAX_FINDINGS:
        raise FindingInputError("Finding document exceeds the finding-count limit.")

    return [_parse_finding(value, index) for index, value in enumerate(raw_findings)]


def synthetic_demo_document() -> dict[str, Any]:
    """Return fictional detector output for the network-free demo."""
    return {
        "data_source": MOCK_SOURCE_NAME,
        "target": "Microsoft Entra ID",
        "mode": "read-only detection",
        "findings": [
            {
                "rule_id": "AISL-ENTRA-001",
                "identity": {
                    "id": "mock-sp-1001",
                    "display_name": "John Doe",
                    "correlation_upn": "jdoe@example.invalid",
                },
                "source": MOCK_SOURCE_NAME,
                "target": "Microsoft Entra ID",
                "observed_states": {
                    "sailpoint_lifecycle_state": "terminated",
                    "entra_account_enabled": True,
                    "entra_match_count": 1,
                },
                "severity": "high",
                "classification": CONFIRMED_RULE_MATCH,
                "detected_at": "2026-10-19T16:30:00Z",
                "reason": (
                    "The MOCK SailPoint lifecycle state is terminated and the "
                    "matched Microsoft Entra account is enabled."
                ),
            }
        ],
    }


def _parse_finding(value: Any, index: int) -> InvestigatorFinding:
    if not isinstance(value, Mapping):
        raise FindingInputError(f"Finding at index {index} must be a JSON object.")
    if set(value) != _FINDING_FIELDS:
        raise FindingInputError(f"Finding at index {index} has unexpected or missing fields.")

    rule_id = _required_string(value, "rule_id", index)
    source = _required_string(value, "source", index)
    if source != MOCK_SOURCE_NAME:
        raise FindingInputError(
            f"Finding at index {index} must identify its source as {MOCK_SOURCE_NAME!r}."
        )

    identity_value = value.get("identity")
    states_value = value.get("observed_states")
    if not isinstance(identity_value, Mapping):
        raise FindingInputError(f"Finding at index {index} has invalid identity data.")
    if not isinstance(states_value, Mapping):
        raise FindingInputError(f"Finding at index {index} has invalid observed states.")
    if set(identity_value) != _IDENTITY_FIELDS:
        raise FindingInputError(f"Finding at index {index} has invalid identity fields.")
    if not set(states_value).issubset(_STATE_FIELDS) or not (
        _STATE_FIELDS - {"entra_user_ids"}
    ).issubset(states_value):
        raise FindingInputError(f"Finding at index {index} has invalid observed-state fields.")

    identity = {
        "id": _optional_string(identity_value.get("id")),
        "display_name": _optional_string(identity_value.get("display_name")),
        "correlation_upn": _optional_string(identity_value.get("correlation_upn")),
    }
    lifecycle_state = states_value.get("sailpoint_lifecycle_state")
    account_enabled = states_value.get("entra_account_enabled")
    match_count = states_value.get("entra_match_count")
    if not isinstance(lifecycle_state, str) or not lifecycle_state.strip():
        raise FindingInputError(f"Finding at index {index} has invalid lifecycle state.")
    if account_enabled is not None and type(account_enabled) is not bool:
        raise FindingInputError(f"Finding at index {index} has invalid account state.")
    if type(match_count) is not int or match_count < 0:
        raise FindingInputError(f"Finding at index {index} has invalid match count.")
    _validate_optional_user_ids(states_value.get("entra_user_ids"), index=index)
    observed_states = {
        "sailpoint_lifecycle_state": _safe_model_string(
            lifecycle_state, field_name="sailpoint_lifecycle_state", index=index
        ).strip().casefold(),
        "entra_account_enabled": account_enabled,
        "entra_match_count": match_count,
    }
    raw_classification = _required_string(value, "classification", index)
    classification = (
        CONFIRMED_RULE_MATCH
        if raw_classification == LEGACY_CONFIRMED_VIOLATION
        else raw_classification
    )
    minimized = {
        "rule_id": rule_id,
        "identity": identity,
        "source": source,
        "target": _required_string(value, "target", index),
        "observed_states": observed_states,
        "severity": _required_string(value, "severity", index),
        "classification": classification,
        "detected_at": canonical_utc_timestamp(
            _required_string(value, "detected_at", index)
        ),
        "reason": _required_string(value, "reason", index),
    }
    for field_name in _MODEL_STRING_FIELDS:
        minimized[field_name] = _safe_model_string(
            minimized[field_name], field_name=field_name, index=index
        )
    finding_id = compute_finding_id(
        **minimized,
        id_classification=raw_classification,
    )
    return InvestigatorFinding(
        finding_id=finding_id,
        id_classification=raw_classification,
        **minimized,
    )


def _reject_secret_like_keys(value: Any, path: str = "$") -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            normalized_key = re.sub(r"[^a-z0-9]", "", str(key).casefold())
            if any(fragment in normalized_key for fragment in _SECRET_KEY_FRAGMENTS):
                raise FindingInputError(
                    "Secret-like field is not allowed in the finding document."
                )
            _reject_secret_like_keys(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _reject_secret_like_keys(child, f"{path}[{index}]")


def _required_string(value: Mapping[str, Any], key: str, index: int) -> str:
    result = value.get(key)
    if not isinstance(result, str) or not result.strip():
        raise FindingInputError(
            f"Finding at index {index} requires a non-empty string field {key!r}."
        )
    return result.strip()


def _optional_string(value: Any) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def canonical_utc_timestamp(value: str) -> str:
    """Validate a timezone-aware UTC timestamp and return canonical Z form."""
    if not isinstance(value, str) or not value.strip():
        raise FindingInputError("Finding timestamp must be a non-empty UTC string.")
    candidate = value.strip()
    try:
        parsed = datetime.fromisoformat(
            candidate[:-1] + "+00:00" if candidate.endswith("Z") else candidate
        )
    except ValueError as exc:
        raise FindingInputError("Finding timestamp is not valid UTC.") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise FindingInputError("Finding timestamp must include a UTC offset.")
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def compute_finding_id(
    *,
    rule_id: str,
    identity: Mapping[str, str | None],
    source: str,
    target: str,
    observed_states: Mapping[str, Any],
    severity: str,
    classification: str,
    detected_at: str,
    reason: str,
    id_classification: str | None = None,
) -> str:
    """Return the single canonical deterministic ID used for saved findings."""
    canonical_input = {
        "rule_id": rule_id,
        "identity": dict(identity),
        "source": source,
        "target": target,
        "observed_states": dict(observed_states),
        "severity": severity,
        # Legacy saved findings retain their original stable ID while presenting
        # the normalized classification to the model.
        "classification": (
            classification if id_classification is None else id_classification
        ),
        "detected_at": detected_at,
        "reason": reason,
    }
    canonical = json.dumps(canonical_input, sort_keys=True, separators=(",", ":"))
    return f"{rule_id}-{hashlib.sha256(canonical.encode()).hexdigest()[:12]}"


def validate_finding_id(finding: InvestigatorFinding) -> None:
    """Reject manually constructed or modified findings with stale IDs."""
    id_classification = (
        finding.classification
        if finding.id_classification is None
        else finding.id_classification
    )
    permitted_id_classifications = {finding.classification}
    if finding.classification == CONFIRMED_RULE_MATCH:
        permitted_id_classifications.add(LEGACY_CONFIRMED_VIOLATION)
    if id_classification not in permitted_id_classifications:
        raise FindingInputError(
            "The finding ID classification is inconsistent with the finding."
        )
    expected = compute_finding_id(
        rule_id=finding.rule_id,
        identity=finding.identity,
        source=finding.source,
        target=finding.target,
        observed_states=finding.observed_states,
        severity=finding.severity,
        classification=finding.classification,
        detected_at=finding.detected_at,
        reason=finding.reason,
        id_classification=id_classification,
    )
    if finding.finding_id != expected:
        raise FindingInputError("The finding ID is inconsistent with its canonical data.")


def _enforce_in_memory_size(document: Any) -> None:
    try:
        payload = json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )
    except (TypeError, ValueError, UnicodeError) as exc:
        raise FindingInputError("Finding document is not valid JSON data.") from exc
    if len(payload) > MAX_FINDING_INPUT_BYTES:
        raise FindingInputError("Finding document exceeds the configured size limit.")


def _validate_optional_envelope_metadata(document: Mapping[str, Any]) -> None:
    expected = {
        "data_source": MOCK_SOURCE_NAME,
        "target": "Microsoft Entra ID",
        "mode": "read-only detection",
    }
    for field_name, expected_value in expected.items():
        if field_name in document and document[field_name] != expected_value:
            raise FindingInputError("Finding envelope metadata is invalid.")


def _validate_optional_user_ids(value: Any, *, index: int) -> None:
    if value is None:
        return
    if not isinstance(value, list) or len(value) > 50:
        raise FindingInputError(f"Finding at index {index} has invalid directory IDs.")
    if any(
        item is not None
        and (
            not isinstance(item, str)
            or not item
            or len(item) > 128
            or _has_unsafe_control_character(item)
        )
        for item in value
    ):
        raise FindingInputError(f"Finding at index {index} has invalid directory IDs.")


def _safe_model_string(value: str, *, field_name: str, index: int) -> str:
    result = value.strip()
    if len(result) > MAX_MODEL_STRING_LENGTH:
        raise FindingInputError(
            f"Finding at index {index} has an over-limit model-visible field."
        )
    if _has_unsafe_control_character(result):
        raise FindingInputError(
            f"Finding at index {index} has an unsafe model-visible field."
        )
    if any(pattern.search(result) for pattern in _CREDENTIAL_VALUE_PATTERNS):
        raise FindingInputError(
            f"Finding at index {index} contains a credential-shaped value."
        )
    if field_name != "rule_id" and any(
        pattern.search(result) for pattern in _DIRECT_IDENTIFIER_PATTERNS
    ):
        raise FindingInputError(
            f"Finding at index {index} contains an identity identifier in model-visible data."
        )
    return result


def _has_unsafe_control_character(value: str) -> bool:
    return any(unicodedata.category(character).startswith("C") for character in value)
