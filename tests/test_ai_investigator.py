from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import Mock, patch

from pydantic import ValidationError

from ai_investigator import (
    IdentityInvestigator,
    InvestigationError,
    InvestigationReport,
    RootCauseHypothesis,
)
from investigate_findings import main
from investigator_input import (
    FindingInputError,
    parse_findings,
    synthetic_demo_document,
)


def _report(finding_id: str) -> InvestigationReport:
    return InvestigationReport(
        finding_id=finding_id,
        sailpoint_evidence_type="mock",
        real_world_termination_status="not_verified",
        observed_facts=[
            "The supplied lifecycle record is simulated.",
            "No authoritative employment separation was supplied.",
            "The detector observed an enabled Entra account.",
        ],
        risk_explanation="The observed state may represent residual access risk.",
        possible_root_causes=[
            RootCauseHypothesis(
                hypothesis="A workflow may not have completed.",
                evidence_status="unverified hypothesis",
            )
        ],
        missing_evidence=["Authoritative employment status."],
        recommended_actions=["Have an authorized analyst verify the evidence."],
        human_approval_required=True,
    )


class InvestigatorInputTests(unittest.TestCase):
    def test_parse_findings_minimizes_input_and_creates_stable_id(self) -> None:
        document = synthetic_demo_document()
        document["findings"][0]["observed_states"]["entra_user_ids"] = [
            "unneeded-directory-id"
        ]

        first = parse_findings(document)[0]
        second = parse_findings(document)[0]

        self.assertEqual(first.finding_id, second.finding_id)
        self.assertTrue(first.finding_id.startswith("AISL-ENTRA-001-"))
        self.assertNotIn("entra_user_ids", first.observed_states)

    def test_parse_findings_rejects_secret_like_fields(self) -> None:
        document = synthetic_demo_document()
        document["findings"][0]["access_token"] = "must-not-be-accepted"

        with self.assertRaisesRegex(FindingInputError, "Secret-like field"):
            parse_findings(document)


class IdentityInvestigatorTests(unittest.TestCase):
    def test_investigator_uses_toolless_agent_and_mocked_structured_output(self) -> None:
        finding = parse_findings(synthetic_demo_document())[0]
        expected = _report(finding.finding_id)
        mocked_run = Mock(return_value=SimpleNamespace(final_output=expected))
        investigator = IdentityInvestigator(model="test-model", run_sync=mocked_run)

        actual = investigator.investigate(finding)

        self.assertIs(actual, expected)
        self.assertEqual(investigator.agent.tools, [])
        self.assertEqual(investigator.agent.handoffs, [])
        called_agent, prompt = mocked_run.call_args.args
        self.assertIs(called_agent, investigator.agent)
        self.assertIn(finding.finding_id, prompt)
        self.assertNotIn("access_token", prompt.casefold())
        self.assertNotIn("password", prompt.casefold())
        self.assertEqual(mocked_run.call_args.kwargs["max_turns"], 1)
        run_config = mocked_run.call_args.kwargs["run_config"]
        self.assertTrue(run_config.tracing_disabled)
        self.assertFalse(run_config.trace_include_sensitive_data)

    def test_valid_paraphrased_disclaimer_is_accepted(self) -> None:
        finding = parse_findings(synthetic_demo_document())[0]
        paraphrased = _report(finding.finding_id)
        mocked_run = Mock(return_value=SimpleNamespace(final_output=paraphrased))

        result = IdentityInvestigator(
            model="test-model", run_sync=mocked_run
        ).investigate(finding)

        combined_facts = " ".join(result.observed_facts).casefold()
        self.assertNotIn("no real termination has been verified", combined_facts)
        self.assertEqual(result.sailpoint_evidence_type, "mock")
        self.assertEqual(result.real_world_termination_status, "not_verified")

    def test_missing_typed_disclaimers_are_rejected(self) -> None:
        finding = parse_findings(synthetic_demo_document())[0]
        payload = _report(finding.finding_id).model_dump()

        for field_name in (
            "sailpoint_evidence_type",
            "real_world_termination_status",
        ):
            with self.subTest(field_name=field_name):
                incomplete = dict(payload)
                incomplete.pop(field_name)
                with self.assertRaises(ValidationError):
                    InvestigationReport.model_validate(incomplete)

    def test_contradictory_termination_assertion_is_rejected_post_validation(
        self,
    ) -> None:
        finding = parse_findings(synthetic_demo_document())[0]
        contradictory = _report(finding.finding_id).model_copy(
            update={"real_world_termination_status": "verified"}
        )
        mocked_run = Mock(return_value=SimpleNamespace(final_output=contradictory))
        investigator = IdentityInvestigator(model="test-model", run_sync=mocked_run)

        with self.assertRaisesRegex(InvestigationError, "must remain not_verified"):
            investigator.investigate(finding)

    def test_investigator_rejects_mismatched_finding_id(self) -> None:
        finding = parse_findings(synthetic_demo_document())[0]
        mocked_run = Mock(
            return_value=SimpleNamespace(final_output=_report("wrong-finding-id"))
        )
        investigator = IdentityInvestigator(model="test-model", run_sync=mocked_run)

        with self.assertRaisesRegex(InvestigationError, "mismatched finding ID"):
            investigator.investigate(finding)

    def test_offline_demo_does_not_construct_live_investigator(self) -> None:
        output = io.StringIO()
        with patch("investigate_findings.IdentityInvestigator") as investigator_class:
            with redirect_stdout(output):
                exit_code = main(["--offline-demo", "--json"])

        self.assertEqual(exit_code, 0)
        investigator_class.assert_not_called()
        document = json.loads(output.getvalue())
        self.assertIn("no Graph or OpenAI API calls", document["mode"])
        self.assertTrue(document["reports"][0]["human_approval_required"])


if __name__ == "__main__":
    unittest.main()
