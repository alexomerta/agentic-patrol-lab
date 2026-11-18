from __future__ import annotations

import json
import unittest
from datetime import datetime, timezone
from unittest.mock import Mock

from pydantic import ValidationError

from entra_evidence import (
    EntraUserStatusEvidence,
    EvidenceAuthorizationError,
    MalformedIdentityError,
    get_entra_user_status,
    serialize_entra_status_evidence,
)
from graph_client import GraphRequestError, GraphUser


TEST_TIME = datetime(2026, 10, 26, 14, 15, tzinfo=timezone.utc)
AUTHORIZED_UPN = "jdoe@example.invalid"


class EntraEvidenceTests(unittest.TestCase):
    def test_authorized_retrieval_returns_typed_status(self) -> None:
        graph_client = Mock()
        graph_client.get_user_by_upn.return_value = GraphUser(
            id=None,
            display_name=None,
            user_principal_name=AUTHORIZED_UPN,
            account_enabled=True,
            department=None,
        )

        evidence = get_entra_user_status(
            graph_client,
            authorized_upn=f"  {AUTHORIZED_UPN.upper()}  ",
            requested_upn=AUTHORIZED_UPN,
            clock=lambda: TEST_TIME,
        )

        graph_client.get_user_by_upn.assert_called_once_with(AUTHORIZED_UPN)
        self.assertEqual(evidence.source, "Microsoft Entra ID")
        self.assertIs(evidence.account_enabled, True)
        self.assertEqual(evidence.retrieval_status, "retrieved")
        self.assertEqual(evidence.retrieved_at, "2026-10-26T14:15:00Z")

    def test_mismatched_identity_is_rejected_before_graph_request(self) -> None:
        graph_client = Mock()

        with self.assertRaisesRegex(EvidenceAuthorizationError, "does not match"):
            get_entra_user_status(
                graph_client,
                authorized_upn=AUTHORIZED_UPN,
                requested_upn="another.user@example.test",
            )

        graph_client.get_user_by_upn.assert_not_called()

    def test_malformed_identity_is_rejected_before_graph_request(self) -> None:
        graph_client = Mock()

        with self.assertRaisesRegex(MalformedIdentityError, "malformed UPN"):
            get_entra_user_status(
                graph_client,
                authorized_upn="not a user principal name",
                requested_upn="not a user principal name",
            )

        graph_client.get_user_by_upn.assert_not_called()

    def test_not_found_is_not_interpreted_as_disabled(self) -> None:
        graph_client = Mock()
        graph_client.get_user_by_upn.return_value = None

        evidence = get_entra_user_status(
            graph_client,
            authorized_upn=AUTHORIZED_UPN,
            requested_upn=AUTHORIZED_UPN,
            clock=lambda: TEST_TIME,
        )

        self.assertEqual(evidence.retrieval_status, "not_found")
        self.assertIsNone(evidence.account_enabled)

    def test_graph_error_is_failed_not_disabled(self) -> None:
        graph_client = Mock()
        graph_client.get_user_by_upn.side_effect = GraphRequestError(
            "Microsoft Graph request failed with HTTP status 503."
        )

        evidence = get_entra_user_status(
            graph_client,
            authorized_upn=AUTHORIZED_UPN,
            requested_upn=AUTHORIZED_UPN,
            clock=lambda: TEST_TIME,
        )

        self.assertEqual(evidence.retrieval_status, "failed")
        self.assertIsNone(evidence.account_enabled)

    def test_failed_evidence_cannot_claim_account_is_disabled(self) -> None:
        with self.assertRaisesRegex(ValidationError, "cannot assert"):
            EntraUserStatusEvidence(
                source="Microsoft Entra ID",
                account_enabled=False,
                retrieval_status="failed",
                retrieved_at="2026-10-26T14:15:00Z",
            )

    def test_retrieved_evidence_requires_boolean_account_state(self) -> None:
        for malformed_value in (None, "true", 1, 0):
            with self.subTest(account_enabled=malformed_value):
                with self.assertRaises(ValidationError):
                    EntraUserStatusEvidence(
                        source="Microsoft Entra ID",
                        account_enabled=malformed_value,
                        retrieval_status="retrieved",
                        retrieved_at="2026-10-26T14:15:00Z",
                    )

    def test_missing_or_malformed_graph_account_state_fails_closed(self) -> None:
        malformed_values = (None, "true", 1, 0)
        for malformed_value in malformed_values:
            with self.subTest(accountEnabled=malformed_value):
                graph_client = Mock()
                graph_client.get_user_by_upn.return_value = GraphUser.from_graph(
                    {
                        "userPrincipalName": AUTHORIZED_UPN,
                        "accountEnabled": malformed_value,
                    }
                )

                evidence = get_entra_user_status(
                    graph_client,
                    authorized_upn=AUTHORIZED_UPN,
                    requested_upn=AUTHORIZED_UPN,
                    clock=lambda: TEST_TIME,
                )

                self.assertEqual(evidence.retrieval_status, "failed")
                self.assertIsNone(evidence.account_enabled)

    def test_safe_serialization_contains_only_allowlisted_evidence(self) -> None:
        graph_client = Mock()
        graph_client.get_user_by_upn.return_value = GraphUser(
            id="directory-object-id",
            display_name="Fictional Person",
            user_principal_name=AUTHORIZED_UPN,
            account_enabled=False,
            department="Fictional Department",
        )
        evidence = get_entra_user_status(
            graph_client,
            authorized_upn=AUTHORIZED_UPN,
            requested_upn=AUTHORIZED_UPN,
            clock=lambda: TEST_TIME,
        )

        serialized = serialize_entra_status_evidence(evidence)
        payload = json.loads(serialized)

        self.assertEqual(
            set(payload),
            {"source", "account_enabled", "retrieval_status", "retrieved_at"},
        )
        self.assertNotIn(AUTHORIZED_UPN, serialized)
        self.assertNotIn("directory-object-id", serialized)
        self.assertNotIn("Fictional Person", serialized)


if __name__ == "__main__":
    unittest.main()
