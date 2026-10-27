"""Validate and minimize detector findings before any model invocation."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from identity_detection import (
    CONFIRMED_RULE_MATCH,
    LEGACY_CONFIRMED_VIOLATION,
)
from mock_sailpoint import MOCK_SOURCE_NAME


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
        document = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise FindingInputError(f"Could not read finding file: {path}") from exc
    except json.JSONDecodeError as exc:
        raise FindingInputError(f"Finding file is not valid JSON: {path}") from exc
    return parse_findings(document)


def parse_findings(document: Any) -> list[InvestigatorFinding]:
    """Parse the detector's envelope or a raw list of structured findings."""
    _reject_secret_like_keys(document)

    if isinstance(document, Mapping):
        raw_findings = document.get("findings")
    else:
        raw_findings = document
    if not isinstance(raw_findings, list):
        raise FindingInputError("Expected a JSON list or an object containing 'findings'.")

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

    identity = {
        "id": _optional_string(identity_value.get("id")),
        "display_name": _optional_string(identity_value.get("display_name")),
        "correlation_upn": _optional_string(identity_value.get("correlation_upn")),
    }
    observed_states = {
        "sailpoint_lifecycle_state": states_value.get("sailpoint_lifecycle_state"),
        "entra_account_enabled": states_value.get("entra_account_enabled"),
        "entra_match_count": states_value.get("entra_match_count"),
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
        "detected_at": _required_string(value, "detected_at", index),
        "reason": _required_string(value, "reason", index),
    }
    canonical_input = dict(minimized)
    # Keep IDs stable when loading an existing legacy finding while presenting the
    # normalized classification to the model.
    canonical_input["classification"] = raw_classification
    canonical = json.dumps(canonical_input, sort_keys=True, separators=(",", ":"))
    finding_id = f"{rule_id}-{hashlib.sha256(canonical.encode()).hexdigest()[:12]}"
    return InvestigatorFinding(finding_id=finding_id, **minimized)


def _reject_secret_like_keys(value: Any, path: str = "$") -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            normalized_key = re.sub(r"[^a-z0-9]", "", str(key).casefold())
            if any(fragment in normalized_key for fragment in _SECRET_KEY_FRAGMENTS):
                raise FindingInputError(f"Secret-like field is not allowed at {path}.{key}.")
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
