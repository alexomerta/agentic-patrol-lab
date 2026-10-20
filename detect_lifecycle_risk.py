"""CLI for the read-only MOCK SailPoint versus Entra lifecycle rule."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from graph_auth import (
    AuthenticationError,
    ConfigurationError,
    GraphConfig,
    InteractiveGraphAuthenticator,
)
from graph_client import GraphClient, GraphRequestError
from identity_detection import DetectionFinding, detect_lifecycle_state_risks
from mock_sailpoint import MOCK_SOURCE_NAME, load_mock_sailpoint_identities


def print_detection_report(findings: Sequence[DetectionFinding]) -> None:
    print("Identity lifecycle-state detection report")
    print("=" * 46)
    print(f"Source: {MOCK_SOURCE_NAME} (fictional local data only)")
    print("Target: Microsoft Entra ID (read-only inventory)")
    print("Action: Detection only; no accounts or access were modified.")

    if not findings:
        print("\nNo lifecycle-state findings detected.")
        return

    for number, finding in enumerate(findings, start=1):
        identity_name = finding.identity.get("display_name") or "(not provided)"
        identity_upn = finding.identity.get("correlation_upn") or "(not provided)"
        states = finding.observed_states
        print(f"\nFinding {number}: {finding.rule_id}")
        print(f"  Classification: {finding.classification}")
        print(f"  Severity:       {finding.severity}")
        print(f"  Identity:       {identity_name} ({identity_upn})")
        print(f"  Source:         {finding.source}")
        print(f"  Target:         {finding.target}")
        print(
            "  Observed:       "
            f"lifecycle={states['sailpoint_lifecycle_state']}, "
            f"accountEnabled={states['entra_account_enabled']}, "
            f"matches={states['entra_match_count']}"
        )
        print(f"  Detected (UTC): {finding.detected_at}")
        print(f"  Reason:         {finding.reason}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Detect terminated MOCK SailPoint identities with enabled Entra accounts."
        )
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Microsoft Graph request timeout in seconds (default: 10).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print structured findings as JSON instead of the readable report.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        config = GraphConfig.from_environment()
        token = InteractiveGraphAuthenticator(config).acquire_access_token()
        entra_users = GraphClient(token, timeout=args.timeout).list_users()
        findings = detect_lifecycle_state_risks(
            load_mock_sailpoint_identities(), entra_users
        )
        if args.json:
            print(
                json.dumps(
                    {
                        "data_source": MOCK_SOURCE_NAME,
                        "target": "Microsoft Entra ID",
                        "mode": "read-only detection",
                        "findings": [finding.to_dict() for finding in findings],
                    },
                    indent=2,
                )
            )
        else:
            print_detection_report(findings)
    except (ConfigurationError, AuthenticationError, GraphRequestError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
