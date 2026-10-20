"""Command-line user inventory backed by read-only Microsoft Graph requests."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from graph_auth import (
    AuthenticationError,
    ConfigurationError,
    GraphConfig,
    InteractiveGraphAuthenticator,
)
from graph_client import GraphClient, GraphRequestError, GraphUser


def _display(value: str | None) -> str:
    return value or "(not provided)"


def _status(user: GraphUser) -> str:
    if user.account_enabled is True:
        return "enabled"
    if user.account_enabled is False:
        return "disabled"
    return "unknown"


def print_inventory(users: Sequence[GraphUser]) -> None:
    print(f"Microsoft Graph user inventory ({len(users)} users)")
    print("=" * 46)
    for number, user in enumerate(users, start=1):
        print(f"{number}. {_display(user.display_name)}")
        print(f"   UPN:        {_display(user.user_principal_name)}")
        print(f"   Department: {_display(user.department)}")
        print(f"   Status:     {_status(user)}")
        print(f"   ID:         {_display(user.id)}")

    enabled = sum(user.account_enabled is True for user in users)
    disabled = sum(user.account_enabled is False for user in users)
    unknown = len(users) - enabled - disabled
    print("-" * 46)
    print(f"Summary: {enabled} enabled, {disabled} disabled, {unknown} unknown")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Print a read-only Microsoft Graph user inventory."
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="HTTP request timeout in seconds (default: 10).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        config = GraphConfig.from_environment()
        token = InteractiveGraphAuthenticator(config).acquire_access_token()
        users = GraphClient(token, timeout=args.timeout).list_users()
        print_inventory(users)
    except (ConfigurationError, AuthenticationError, GraphRequestError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
