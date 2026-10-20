"""Interactive Microsoft Graph authentication for the identity lab."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Mapping

import msal
from dotenv import load_dotenv


GRAPH_SCOPES = ("User.Read", "User.Read.All")


class ConfigurationError(ValueError):
    """Raised when required local configuration is missing."""


class AuthenticationError(RuntimeError):
    """Raised when interactive Microsoft authentication fails."""


@dataclass(frozen=True)
class GraphConfig:
    """Non-secret identifiers needed by the MSAL public client."""

    tenant_id: str
    client_id: str

    @classmethod
    def from_environment(
        cls,
        environment: Mapping[str, str] | None = None,
        *,
        load_env_file: bool = True,
    ) -> "GraphConfig":
        if load_env_file:
            load_dotenv()

        values = os.environ if environment is None else environment
        tenant_id = values.get("AZURE_TENANT_ID", "").strip()
        client_id = values.get("AZURE_CLIENT_ID", "").strip()

        missing = [
            name
            for name, value in (
                ("AZURE_TENANT_ID", tenant_id),
                ("AZURE_CLIENT_ID", client_id),
            )
            if not value
        ]
        if missing:
            raise ConfigurationError(
                "Missing required environment variable(s): " + ", ".join(missing)
            )

        return cls(tenant_id=tenant_id, client_id=client_id)

    @property
    def authority(self) -> str:
        return f"https://login.microsoftonline.com/{self.tenant_id}"


class InteractiveGraphAuthenticator:
    """Acquire a delegated Graph token without storing or displaying it."""

    def __init__(self, config: GraphConfig) -> None:
        self._application = msal.PublicClientApplication(
            client_id=config.client_id,
            authority=config.authority,
        )

    def acquire_access_token(self) -> str:
        result = self._application.acquire_token_interactive(scopes=list(GRAPH_SCOPES))
        access_token = result.get("access_token")
        if isinstance(access_token, str) and access_token:
            return access_token

        error = result.get("error", "authentication_failed")
        description = result.get(
            "error_description", "Microsoft authentication did not return an access token."
        )
        raise AuthenticationError(f"{error}: {description}")
