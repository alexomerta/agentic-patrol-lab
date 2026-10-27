"""Read-only Microsoft Graph client for user inventory."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping
from urllib.parse import quote, urlparse

import requests


GRAPH_USERS_URL = "https://graph.microsoft.com/v1.0/users"
USER_FIELDS = (
    "id",
    "displayName",
    "userPrincipalName",
    "accountEnabled",
    "department",
)
USER_STATUS_FIELDS = ("userPrincipalName", "accountEnabled")


class GraphRequestError(RuntimeError):
    """Raised when Microsoft Graph cannot return a valid user inventory."""


@dataclass(frozen=True)
class GraphUser:
    """The selected user fields, each tolerant of an absent Graph value."""

    id: str | None
    display_name: str | None
    user_principal_name: str | None
    account_enabled: bool | None
    department: str | None

    @classmethod
    def from_graph(cls, value: Mapping[str, Any]) -> "GraphUser":
        enabled = value.get("accountEnabled")
        return cls(
            id=_optional_string(value.get("id")),
            display_name=_optional_string(value.get("displayName")),
            user_principal_name=_optional_string(value.get("userPrincipalName")),
            account_enabled=enabled if isinstance(enabled, bool) else None,
            department=_optional_string(value.get("department")),
        )


def _optional_string(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


class GraphClient:
    """Retrieve users from Microsoft Graph using delegated authentication."""

    def __init__(
        self,
        access_token: str,
        *,
        timeout: float = 10.0,
        session: requests.Session | None = None,
    ) -> None:
        if not access_token:
            raise ValueError("An access token is required.")
        if timeout <= 0:
            raise ValueError("Timeout must be greater than zero.")

        self._access_token = access_token
        self._timeout = timeout
        self._session = session or requests.Session()

    def list_users(self) -> list[GraphUser]:
        """Return all users by following Microsoft Graph pagination links."""
        users: list[GraphUser] = []
        url: str | None = GRAPH_USERS_URL
        params: dict[str, str] | None = {"$select": ",".join(USER_FIELDS)}
        visited_urls: set[str] = set()

        while url is not None:
            self._validate_graph_url(url)
            if url in visited_urls:
                raise GraphRequestError("Microsoft Graph returned a repeated pagination link.")
            visited_urls.add(url)

            payload = self._get_json(url, params=params)
            if payload is None:  # The collection endpoint never allows a 404 result.
                raise GraphRequestError("Microsoft Graph user inventory was not found.")
            params = None  # @odata.nextLink already contains the query parameters.

            page_users = payload.get("value")
            if not isinstance(page_users, list):
                raise GraphRequestError("Microsoft Graph response is missing a user list.")
            for value in page_users:
                if not isinstance(value, Mapping):
                    raise GraphRequestError("Microsoft Graph returned an invalid user record.")
                users.append(GraphUser.from_graph(value))

            next_link = payload.get("@odata.nextLink")
            if next_link is None:
                url = None
            elif isinstance(next_link, str) and next_link:
                url = next_link
            else:
                raise GraphRequestError("Microsoft Graph returned an invalid pagination link.")

        return users

    def get_user_by_upn(self, user_principal_name: str) -> GraphUser | None:
        """Retrieve one user with the minimum fields needed for status evidence."""
        if not user_principal_name:
            raise ValueError("A user principal name is required.")

        encoded_upn = quote(user_principal_name, safe="")
        payload = self._get_json(
            f"{GRAPH_USERS_URL}/{encoded_upn}",
            params={"$select": ",".join(USER_STATUS_FIELDS)},
            allow_not_found=True,
        )
        return None if payload is None else GraphUser.from_graph(payload)

    def _get_json(
        self,
        url: str,
        *,
        params: dict[str, str] | None,
        allow_not_found: bool = False,
    ) -> Mapping[str, Any] | None:
        try:
            response = self._session.get(
                url,
                headers={
                    "Authorization": f"Bearer {self._access_token}",
                    "Accept": "application/json",
                },
                params=params,
                timeout=self._timeout,
            )
            if allow_not_found and response.status_code == 404:
                return None
            response.raise_for_status()
        except requests.Timeout as exc:
            raise GraphRequestError(
                f"Microsoft Graph request timed out after {self._timeout:g} seconds."
            ) from exc
        except requests.RequestException as exc:
            status = getattr(exc.response, "status_code", None)
            detail = f" with HTTP status {status}" if status is not None else ""
            raise GraphRequestError(f"Microsoft Graph request failed{detail}.") from exc

        try:
            payload = response.json()
        except (requests.JSONDecodeError, ValueError) as exc:
            raise GraphRequestError("Microsoft Graph returned invalid JSON.") from exc
        if not isinstance(payload, Mapping):
            raise GraphRequestError("Microsoft Graph returned an invalid response object.")
        return payload

    @staticmethod
    def _validate_graph_url(url: str) -> None:
        parsed = urlparse(url)
        if parsed.scheme != "https" or parsed.hostname != "graph.microsoft.com":
            raise GraphRequestError("Refusing a pagination link outside Microsoft Graph.")
