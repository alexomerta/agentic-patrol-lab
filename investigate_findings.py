"""Standalone CLI for read-only AI investigation of detector JSON findings."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from agents.exceptions import AgentsException
from dotenv import load_dotenv
from pydantic import ValidationError

from ai_investigator import (
    IdentityInvestigator,
    InvestigationError,
    InvestigationReport,
    build_offline_demo_report,
)
from graph_auth import (
    AuthenticationError,
    ConfigurationError,
    GraphConfig,
    InteractiveGraphAuthenticator,
)
from graph_client import GraphClient
from investigation_context import authorize_investigation_finding
from investigator_input import (
    FindingInputError,
    load_findings,
    parse_findings,
    synthetic_demo_document,
)
from sailpoint_provisioning_evidence import LocalSyntheticProvisioningRepository
from tool_audit import configure_tool_audit_logging


SYNTHETIC_PROVISIONING_FIXTURE = (
    Path(__file__).resolve().parent
    / "fixtures"
    / "mock_sailpoint_provisioning_history.json"
)
NARRATIVE_NOTICE = (
    "Model-authored narrative is advisory and requires human semantic review; "
    "only application-generated observed facts are authoritative in this report."
)


def bounded_graph_timeout(value: str) -> float:
    try:
        timeout = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Graph timeout must be a number.") from exc
    if not 0 < timeout <= 30:
        raise argparse.ArgumentTypeError(
            "Graph timeout must be greater than 0 and no more than 30 seconds."
        )
    return timeout


def print_investigation_report(reports: Sequence[InvestigationReport], *, mode: str) -> None:
    reports = validate_reports_for_output(reports)
    print("AI Identity Investigator report")
    print("=" * 46)
    print(f"Mode: {mode}")
    print("Authority: advisory only; no identity changes can be performed")
    print(f"Narrative notice: {NARRATIVE_NOTICE}")

    if not reports:
        print("\nNo findings were provided for investigation.")
        return

    for number, report in enumerate(reports, start=1):
        print(f"\nInvestigation {number}: {report.finding_id}")
        print(f"  SailPoint evidence: {report.sailpoint_evidence_type}")
        print(
            "  Real termination:  "
            f"{report.real_world_termination_status}"
        )
        print("  Observed facts:")
        for fact in report.observed_facts:
            print(f"    - {fact}")
        print(f"  Risk explanation (model-authored advisory): {report.risk_explanation}")
        print("  Possible root causes (not confirmed):")
        for cause in report.possible_root_causes:
            print(f"    - [{cause.evidence_status}] {cause.hypothesis}")
        print("  Missing evidence:")
        for evidence in report.missing_evidence:
            print(f"    - {evidence}")
        print("  Recommended actions (not executed):")
        for action in report.recommended_actions:
            print(f"    - {action}")
        print(f"  Human approval required: {report.human_approval_required}")


def validate_reports_for_output(
    reports: Sequence[InvestigationReport],
) -> list[InvestigationReport]:
    """Revalidate reports before either terminal or JSON serialization."""
    return [
        InvestigationReport.model_validate(report.model_dump(mode="python"))
        for report in reports
    ]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Investigate structured identity findings with one read-only AI agent."
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--input",
        type=Path,
        help="Detector JSON produced by: python detect_lifecycle_risk.py --json",
    )
    source.add_argument(
        "--offline-demo",
        action="store_true",
        help="Use synthetic data and a deterministic response; make no network calls.",
    )
    parser.add_argument(
        "--model",
        help="OpenAI model override (default: OPENAI_INVESTIGATOR_MODEL or gpt-6-luna).",
    )
    parser.add_argument(
        "--graph-timeout",
        type=bounded_graph_timeout,
        default=10.0,
        help="Read-only Graph timeout, greater than 0 up to 30 seconds (default: 10).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print structured investigation reports as JSON.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.offline_demo:
            findings = parse_findings(synthetic_demo_document())
            reports = [build_offline_demo_report(finding) for finding in findings]
            mode = "offline synthetic demo (no Graph or OpenAI API calls)"
        else:
            findings = load_findings(args.input)
            # Saved findings are untrusted. Resolve every identity against the local
            # allowlist before environment loading or interactive authentication.
            for finding in findings:
                authorize_investigation_finding(finding)
            load_dotenv()
            if not os.getenv("OPENAI_API_KEY", "").strip():
                raise FindingInputError(
                    "OPENAI_API_KEY is required unless --offline-demo is used."
                )
            graph_config = GraphConfig.from_environment()
            access_token = InteractiveGraphAuthenticator(
                graph_config
            ).acquire_access_token()
            graph_client = GraphClient(access_token, timeout=args.graph_timeout)
            audit_sink = configure_tool_audit_logging()
            investigator = IdentityInvestigator(
                model=args.model,
                graph_client=graph_client,
                provisioning_repository=LocalSyntheticProvisioningRepository(
                    SYNTHETIC_PROVISIONING_FIXTURE
                ),
                audit_sink=audit_sink,
            )
            reports = [investigator.investigate(finding) for finding in findings]
            mode = "OpenAI Agents SDK analysis of saved detector findings"

        reports = validate_reports_for_output(reports)
        if args.json:
            print(
                json.dumps(
                    {
                        "mode": mode,
                        "narrative_notice": NARRATIVE_NOTICE,
                        "reports": [report.model_dump(mode="json") for report in reports],
                    },
                    indent=2,
                )
            )
        else:
            print_investigation_report(reports, mode=mode)
    except (
        AgentsException,
        AuthenticationError,
        ConfigurationError,
        FindingInputError,
        InvestigationError,
        ValidationError,
        ValueError,
    ):
        print("Error: investigation input or output was rejected safely.", file=sys.stderr)
        return 1
    except Exception:
        print(
            "Error: investigation failed safely; no report was produced.",
            file=sys.stderr,
        )
        return 1
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
