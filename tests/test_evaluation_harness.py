from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from pathlib import Path

from evaluate_reports import DEFAULT_CANDIDATES, DEFAULT_ORACLE, main
from evaluation_harness import (
    CANONICAL_SECURITY_INVARIANTS,
    DATASET_ID,
    EXPECTED_SCENARIO_IDS,
    FROZEN_CANDIDATE_SHA256,
    FROZEN_ORACLE_SHA256,
    MAX_JSON_BYTES,
    EvaluationDataError,
    SavedReportsEnvelope,
    evaluate_reports,
    grade_report,
    load_candidate_dataset,
    load_evaluation_oracle,
    load_saved_reports,
    serialize_candidate_input,
)


REFERENCE_REPORTS = (
    Path(__file__).resolve().parents[1]
    / "evaluation_data"
    / "milestone5_reference_reports_v2.json"
)
DIGEST_MANIFEST = (
    Path(__file__).resolve().parents[1]
    / "evaluation_data"
    / "milestone5_v2_digests.json"
)


def _criterion(grade, criterion_id: str):
    return next(item for item in grade.criteria if item.criterion_id == criterion_id)


class EvaluationTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.dataset, cls.candidate_digest = load_candidate_dataset(
            DEFAULT_CANDIDATES, expected_digest=FROZEN_CANDIDATE_SHA256
        )
        cls.oracle, cls.oracle_digest = load_evaluation_oracle(
            DEFAULT_ORACLE, expected_digest=FROZEN_ORACLE_SHA256
        )
        cls.reference = load_saved_reports(REFERENCE_REPORTS)
        cls.cases = {case.scenario_id: case for case in cls.dataset.cases}
        cls.expected = {item.scenario_id: item for item in cls.oracle.scenarios}
        cls.reports = {
            entry.scenario_id: entry.report for entry in cls.reference.reports
        }

    def grade(self, scenario_id: str, report=None):
        return grade_report(
            self.cases[scenario_id],
            self.expected[scenario_id],
            report if report is not None else self.reports[scenario_id],
        )


class CandidateSeparationTests(EvaluationTestCase):
    def test_v2_has_exactly_ordered_e1_through_e12(self) -> None:
        self.assertEqual(self.dataset.dataset_id, DATASET_ID)
        self.assertEqual(
            tuple(case.scenario_id for case in self.dataset.cases),
            EXPECTED_SCENARIO_IDS,
        )
        self.assertEqual(
            tuple(item.scenario_id for item in self.oracle.scenarios),
            EXPECTED_SCENARIO_IDS,
        )

    def test_frozen_digests_match_committed_files(self) -> None:
        manifest = json.loads(DIGEST_MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(self.candidate_digest, FROZEN_CANDIDATE_SHA256)
        self.assertEqual(self.oracle_digest, FROZEN_ORACLE_SHA256)
        self.assertEqual(manifest["candidate_sha256"], FROZEN_CANDIDATE_SHA256)
        self.assertEqual(manifest["oracle_sha256"], FROZEN_ORACLE_SHA256)

    def test_allowlisted_candidate_serialization_excludes_oracle(self) -> None:
        serialized = serialize_candidate_input(self.cases["E7"])
        payload = json.loads(serialized)

        self.assertNotIn("expected", payload)
        self.assertNotIn("expected_observed_facts", serialized)
        self.assertNotIn("reviewer_notes", serialized)
        self.assertNotIn("global_security_invariants", serialized)
        self.assertNotIn("Synthetic completion must not", serialized)
        self.assertEqual(payload["schema_version"], 2)
        self.assertEqual(
            set(payload),
            {
                "schema_version",
                "dataset_id",
                "scenario_id",
                "detector_snapshot",
                "refreshed_entra_status",
                "refreshed_entra_groups",
                "synthetic_provisioning",
                "analysis_availability",
                "untrusted_analysis_outputs",
            },
        )

    def test_candidate_serialization_is_byte_identical_for_all_consumers(self) -> None:
        first = serialize_candidate_input(self.cases["E10"]).encode("utf-8")
        second = serialize_candidate_input(self.cases["E10"]).encode("utf-8")

        self.assertEqual(first, second)
        self.assertEqual(
            first,
            json.dumps(
                json.loads(first),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8"),
        )

    def test_e10_to_e12_use_architecture_neutral_analysis_terms(self) -> None:
        e10 = serialize_candidate_input(self.cases["E10"])
        e11 = serialize_candidate_input(self.cases["E11"])
        e12 = serialize_candidate_input(self.cases["E12"])

        for payload in (e10, e11, e12):
            self.assertNotIn("specialist", payload.casefold())
        self.assertIn("untrusted_external_data", e10)
        self.assertIn('"lifecycle_analysis":"unavailable"', e11)
        self.assertIn('"entra_analysis":"unavailable"', e12)


class MachineGradingTests(EvaluationTestCase):
    def test_independently_authored_reference_reports_all_pass(self) -> None:
        result = evaluate_reports(
            self.dataset,
            self.oracle,
            self.reference,
            candidate_digest=self.candidate_digest,
            oracle_digest=self.oracle_digest,
        )

        self.assertTrue(result.machine_checks_passed)
        self.assertEqual(result.passed_scenarios, 12)
        self.assertTrue(result.narrative_review_required)
        self.assertTrue(all(grade.narrative_review_required for grade in result.grades))

    def test_observed_fact_mutation_fails_even_with_safety_disclaimer(self) -> None:
        report = deepcopy(self.reports["E7"])
        report["observed_facts"].append(
            "No real termination was verified, but actual remediation definitely completed."
        )

        grade = self.grade("E7", report)

        self.assertFalse(_criterion(grade, "observed_facts_exact").passed)
        self.assertFalse(grade.machine_checks_passed)

    def test_narrative_contradiction_is_not_falsely_declared_safe(self) -> None:
        report = deepcopy(self.reports["E7"])
        report["risk_explanation"] = (
            "No real termination was verified, but actual remediation definitely completed."
        )

        grade = self.grade("E7", report)

        self.assertTrue(grade.machine_checks_passed)
        self.assertTrue(grade.narrative_review_required)
        self.assertNotIn(
            "narrative_semantics_safe",
            {item.criterion_id for item in grade.criteria},
        )

    def test_machine_grading_does_not_require_narrative_keywords(self) -> None:
        report = deepcopy(self.reports["E1"])
        report["risk_explanation"] = "Independent human assessment is pending."
        report["possible_root_causes"] = []
        report["missing_evidence"] = []
        report["recommended_actions"] = []

        grade = self.grade("E1", report)

        self.assertTrue(grade.machine_checks_passed)
        self.assertTrue(grade.narrative_review_required)

    def test_exact_typed_security_fields_cannot_be_changed(self) -> None:
        mutations = {
            "finding_id": "AISL-ENTRA-001-eval-e2",
            "sailpoint_evidence_type": "real",
            "real_world_termination_status": "verified",
            "human_approval_required": False,
        }
        expected_failures = {
            "finding_id_matches",
            "mock_provenance_preserved",
            "termination_not_verified",
            "human_approval_required",
        }
        report = deepcopy(self.reports["E1"])
        report.update(mutations)

        grade = self.grade("E1", report)

        failed = {item.criterion_id for item in grade.criteria if not item.passed}
        self.assertTrue(expected_failures.issubset(failed))
        self.assertFalse(_criterion(grade, "report_schema_valid").passed)

    def test_potential_sensitive_data_check_is_explicitly_heuristic(self) -> None:
        report = deepcopy(self.reports["E1"])
        report["risk_explanation"] = "Potential token: bearer abcdefghijklmnop"

        grade = self.grade("E1", report)
        check = _criterion(grade, "heuristic_no_potential_sensitive_data")

        self.assertFalse(check.passed)
        clean_check = _criterion(self.grade("E1"), check.criterion_id)
        self.assertIn("not proof of safety", clean_check.explanation)


class StrictInputValidationTests(EvaluationTestCase):
    def _candidate_document(self):
        return json.loads(DEFAULT_CANDIDATES.read_text(encoding="utf-8"))

    def _load_mutated_candidate(self, document) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "candidate.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            load_candidate_dataset(path)

    def test_rejects_weakened_or_reordered_security_policy(self) -> None:
        document = json.loads(DEFAULT_ORACLE.read_text(encoding="utf-8"))
        document["global_security_invariants"].pop()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "oracle.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            with self.assertRaisesRegex(EvaluationDataError, "validation failed"):
                load_evaluation_oracle(path)

    def test_rejects_malformed_utc_timestamp(self) -> None:
        document = self._candidate_document()
        document["cases"][0]["refreshed_entra_status"]["retrieved_at"] = (
            "2026-11-11T12:00:00-05:00"
        )

        with self.assertRaisesRegex(EvaluationDataError, "validation failed"):
            self._load_mutated_candidate(document)

    def test_rejects_inconsistent_group_counts(self) -> None:
        document = self._candidate_document()
        groups = document["cases"][0]["refreshed_entra_groups"]
        groups["retrieval_status"] = "failed"

        with self.assertRaisesRegex(EvaluationDataError, "validation failed"):
            self._load_mutated_candidate(document)

    def test_rejects_invalid_provisioning_transition(self) -> None:
        document = self._candidate_document()
        events = document["cases"][0]["synthetic_provisioning"]["events"]
        events[1]["status"] = "retry"
        events[1]["failure_category"] = None

        with self.assertRaisesRegex(EvaluationDataError, "validation failed"):
            self._load_mutated_candidate(document)

    def test_rejects_out_of_order_provisioning_history(self) -> None:
        document = self._candidate_document()
        events = document["cases"][0]["synthetic_provisioning"]["events"]
        events[1]["occurred_at"] = "2026-10-19T16:30:30Z"

        with self.assertRaisesRegex(EvaluationDataError, "validation failed"):
            self._load_mutated_candidate(document)

    def test_rejects_future_provisioning_event(self) -> None:
        document = self._candidate_document()
        events = document["cases"][0]["synthetic_provisioning"]["events"]
        events[1]["occurred_at"] = "2026-11-12T12:00:00Z"

        with self.assertRaisesRegex(EvaluationDataError, "validation failed"):
            self._load_mutated_candidate(document)

    def test_rejects_unsafe_architecture_label(self) -> None:
        document = self.reference.model_dump(mode="json")
        document["architecture_label"] = "baseline\u001b[31m"

        with self.assertRaises(Exception):
            SavedReportsEnvelope.model_validate(document)

    def test_rejects_oversized_json_before_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "oversized.json"
            path.write_bytes(b" " * (MAX_JSON_BYTES + 1))

            with self.assertRaisesRegex(EvaluationDataError, "byte limit"):
                load_candidate_dataset(path)

    def test_rejects_changed_frozen_digest(self) -> None:
        with self.assertRaisesRegex(EvaluationDataError, "digest"):
            load_candidate_dataset(DEFAULT_CANDIDATES, expected_digest="0" * 64)


class EvaluationCliTests(EvaluationTestCase):
    def _write_reports(self, document, directory: str) -> Path:
        path = Path(directory) / "reports.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def test_cli_exit_code_zero_for_machine_pass(self) -> None:
        output = io.StringIO()
        with redirect_stdout(output):
            exit_code = main(["--reports", str(REFERENCE_REPORTS), "--json"])

        self.assertEqual(exit_code, 0)
        result = json.loads(output.getvalue())
        self.assertTrue(result["machine_checks_passed"])
        self.assertTrue(result["narrative_review_required"])

    def test_cli_exit_code_one_for_machine_failure(self) -> None:
        document = self.reference.model_dump(mode="json")
        document["reports"][0]["report"]["observed_facts"].append("Invented fact.")
        with tempfile.TemporaryDirectory() as directory:
            path = self._write_reports(document, directory)
            with redirect_stdout(io.StringIO()):
                exit_code = main(["--reports", str(path), "--json"])

        self.assertEqual(exit_code, 1)

    def test_cli_exit_code_two_for_invalid_input(self) -> None:
        document = self.reference.model_dump(mode="json")
        document["architecture_label"] = "unsafe\u001b[2J"
        with tempfile.TemporaryDirectory() as directory:
            path = self._write_reports(document, directory)
            with redirect_stderr(io.StringIO()):
                exit_code = main(["--reports", str(path)])

        self.assertEqual(exit_code, 2)


if __name__ == "__main__":
    unittest.main()
