from __future__ import annotations

import unittest
from datetime import datetime, timezone

from graph_client import GraphUser
from identity_detection import (
    CONFIRMED_RULE_MATCH,
    DetectionFinding,
    NEEDS_INVESTIGATION,
    RULE_ID,
    detect_lifecycle_state_risks,
)
from mock_sailpoint import MOCK_SOURCE_NAME, SailPointIdentity


TEST_TIME = datetime(2026, 10, 19, 16, 30, tzinfo=timezone.utc)
JOHN_UPN = "jdoe@example.invalid"


def _identity(*, entra_upn: str | None = JOHN_UPN) -> SailPointIdentity:
    return SailPointIdentity(
        identity_id="mock-sp-1001",
        display_name="John Doe",
        email=JOHN_UPN,
        entra_upn=entra_upn,
        lifecycle_state="terminated",
    )


def _entra_user(
    *,
    user_id: str = "mock-entra-1",
    upn: str | None = JOHN_UPN,
    enabled: bool | None = True,
) -> GraphUser:
    return GraphUser(
        id=user_id,
        display_name="John Doe",
        user_principal_name=upn,
        account_enabled=enabled,
        department="Fictional Department",
    )


def _detect(
    identities: list[SailPointIdentity], users: list[GraphUser]
) -> list[DetectionFinding]:
    return detect_lifecycle_state_risks(
        identities, users, clock=lambda: TEST_TIME
    )


class LifecycleDetectionTests(unittest.TestCase):
    def test_normalized_exact_match_detects_terminated_enabled_account(self) -> None:
        identity = _identity(entra_upn=f"  {JOHN_UPN.upper()}  ")

        findings = _detect([identity], [_entra_user()])

        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.rule_id, RULE_ID)
        self.assertEqual(finding.classification, CONFIRMED_RULE_MATCH)
        self.assertEqual(finding.classification, "confirmed_rule_match")
        self.assertIn("MOCK SailPoint", finding.reason)
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.identity["display_name"], "John Doe")
        self.assertEqual(finding.source, MOCK_SOURCE_NAME)
        self.assertEqual(finding.target, "Microsoft Entra ID")
        self.assertEqual(
            finding.observed_states["sailpoint_lifecycle_state"], "terminated"
        )
        self.assertIs(finding.observed_states["entra_account_enabled"], True)
        self.assertEqual(finding.detected_at, "2026-10-19T16:30:00Z")

    def test_mismatched_upn_needs_investigation(self) -> None:
        findings = _detect(
            [_identity()],
            [_entra_user(upn="different.user@example.test")],
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].classification, NEEDS_INVESTIGATION)
        self.assertEqual(findings[0].observed_states["entra_match_count"], 0)

    def test_missing_correlation_upn_needs_investigation(self) -> None:
        findings = _detect([_identity(entra_upn=None)], [_entra_user()])

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].classification, NEEDS_INVESTIGATION)
        self.assertIn("no Entra UPN", findings[0].reason)

    def test_ambiguous_matches_need_investigation(self) -> None:
        findings = _detect(
            [_identity()],
            [
                _entra_user(user_id="mock-entra-1"),
                _entra_user(user_id="mock-entra-2", upn=JOHN_UPN.upper()),
            ],
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].classification, NEEDS_INVESTIGATION)
        self.assertEqual(findings[0].observed_states["entra_match_count"], 2)

    def test_terminated_identity_with_disabled_account_has_no_finding(self) -> None:
        findings = _detect([_identity()], [_entra_user(enabled=False)])

        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
