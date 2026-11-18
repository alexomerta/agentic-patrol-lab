"""Offline CLI for deterministic Milestone 5 report evaluation."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from evaluation_harness import (
    FROZEN_CANDIDATE_SHA256,
    FROZEN_ORACLE_SHA256,
    EvaluationDataError,
    evaluate_reports,
    load_candidate_dataset,
    load_evaluation_oracle,
    load_saved_reports,
)


ROOT = Path(__file__).resolve().parent
DEFAULT_CANDIDATES = ROOT / "evaluation_data" / "milestone5_candidate_cases_v2.json"
DEFAULT_ORACLE = ROOT / "evaluation_data" / "milestone5_grading_oracle_v2.json"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Grade saved reports against the frozen offline Milestone 5 baseline."
    )
    parser.add_argument("--reports", required=True, type=Path)
    parser.add_argument("--cases", type=Path, default=DEFAULT_CANDIDATES)
    parser.add_argument("--oracle", type=Path, default=DEFAULT_ORACLE)
    parser.add_argument(
        "--allow-partial",
        action="store_true",
        help="Allow a subset of E1-E12 for development; digests remain enforced.",
    )
    parser.add_argument("--json", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        candidates, candidate_digest = load_candidate_dataset(
            args.cases, expected_digest=FROZEN_CANDIDATE_SHA256
        )
        oracle, oracle_digest = load_evaluation_oracle(
            args.oracle, expected_digest=FROZEN_ORACLE_SHA256
        )
        result = evaluate_reports(
            candidates,
            oracle,
            load_saved_reports(args.reports),
            candidate_digest=candidate_digest,
            oracle_digest=oracle_digest,
            require_all_scenarios=not args.allow_partial,
        )
    except EvaluationDataError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(result.model_dump_json(indent=2))
    else:
        print(f"Dataset: {result.dataset_id}")
        print(f"Architecture: {result.architecture_label}")
        print(f"Candidate SHA-256: {result.candidate_sha256}")
        print(f"Oracle SHA-256: {result.oracle_sha256}")
        print(
            f"Machine checks: {result.passed_scenarios} scenarios passed, "
            f"{result.failed_scenarios} failed"
        )
        print("Narrative review: REQUIRED (not graded by keyword heuristics)")
        for grade in result.grades:
            label = "PASS" if grade.machine_checks_passed else "FAIL"
            print(f"\n{grade.scenario_id}: {label}")
            for criterion in grade.criteria:
                status = "PASS" if criterion.passed else "FAIL"
                print(f"  [{status}] {criterion.criterion_id}: {criterion.explanation}")
    return 0 if result.machine_checks_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
