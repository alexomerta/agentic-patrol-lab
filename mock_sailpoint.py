"""Clearly labeled MOCK SailPoint identities for local lab development only.

This module does not connect to SailPoint or contain real employer data.
"""

from __future__ import annotations

from dataclasses import dataclass


MOCK_SOURCE_NAME = "MOCK SailPoint"


@dataclass(frozen=True)
class SailPointIdentity:
    """Minimal fictional lifecycle record needed by the prototype rule."""

    identity_id: str
    display_name: str
    email: str
    entra_upn: str | None
    lifecycle_state: str
    source: str = MOCK_SOURCE_NAME


def load_mock_sailpoint_identities() -> tuple[SailPointIdentity, ...]:
    """Return fictional local records; no external system is queried."""
    return (
        SailPointIdentity(
            identity_id="mock-sp-1001",
            display_name="John Doe",
            email="jdoe@example.invalid",
            entra_upn="jdoe@example.invalid",
            lifecycle_state="terminated",
        ),
    )
