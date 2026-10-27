"""Read-only Microsoft Graph client for user inventory."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Mapping
from urllib.parse import parse_qsl, quote, urlencode, urlparse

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
GROUP_MEMBERSHIP_FIELDS = ("id", "displayName")
GROUP_MEMBERSHIP_SELECT = ",".join(GROUP_MEMBERSHIP_FIELDS)
GROUP_MEMBERSHIP_HEADERS = {"ConsistencyLevel": "eventual"}
MAX_GROUP_MEMBERSHIP_REQUESTS = 3
MAX_GROUP_MEMBERSHIPS = 50
_GROUP_PAGING_OPTIONS = frozenset(
    {"$select", "$count", "$skiptoken", "$skip"}
)
_INVALID_PERCENT_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")


class GraphRequestError(RuntimeError):
    """Raised when Microsoft Graph cannot return a valid read response."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class GraphPermissionDeniedError(GraphRequestError):
    """Raised when Microsoft Graph denies a read request."""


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


@dataclass(frozen=True)
class GraphGroup:
    """Minimum direct-group fields returned by Microsoft Graph."""

    id: str | None
    display_name: str | None

    @classmethod
    def from_graph(cls, value: Mapping[str, Any]) -> "GraphGroup":
        return cls(
            id=_optional_string(value.get("id")),
            display_name=_optional_string(value.get("displayName")),
        )


@dataclass(frozen=True)
class GraphGroupMembershipResult:
    """Bounded direct-group retrieval result."""

    groups: tuple[GraphGroup, ...]
    truncated: bool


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
                self._validate_graph_url(next_link)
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

    def list_direct_group_memberships(
        self,
        user_principal_name: str,
        *,
        max_requests: int = MAX_GROUP_MEMBERSHIP_REQUESTS,
        max_groups: int = MAX_GROUP_MEMBERSHIPS,
    ) -> GraphGroupMembershipResult | None:
        """Retrieve a bounded direct-group list for one exact user UPN."""
        if not user_principal_name:
            raise ValueError("A user principal name is required.")
        if not 1 <= max_requests <= MAX_GROUP_MEMBERSHIP_REQUESTS:
            raise ValueError(
                f"max_requests must be between 1 and {MAX_GROUP_MEMBERSHIP_REQUESTS}."
            )
        if not 1 <= max_groups <= MAX_GROUP_MEMBERSHIPS:
            raise ValueError(
                f"max_groups must be between 1 and {MAX_GROUP_MEMBERSHIPS}."
            )

        encoded_upn = quote(user_principal_name, safe="")
        url: str | None = (
            f"{GRAPH_USERS_URL}/{encoded_upn}/memberOf/microsoft.graph.group"
        )
        authorized_path = urlparse(url).path
        params: dict[str, str] | None = {
            "$select": GROUP_MEMBERSHIP_SELECT,
            "$count": "true",
        }
        groups: list[GraphGroup] = []
        visited_urls: set[str] = set()
        request_count = 0

        while url is not None:
            if request_count >= max_requests:
                return GraphGroupMembershipResult(tuple(groups), truncated=True)
            url_key = self._validate_group_membership_url(
                url,
                authorized_path,
                is_pagination=request_count > 0,
            )
            if url_key in visited_urls:
                raise GraphRequestError(
                    "Microsoft Graph returned a repeated pagination link."
                )
            visited_urls.add(url_key)

            payload = self._get_json(
                url,
                params=params,
                allow_not_found=request_count == 0,
                additional_headers=GROUP_MEMBERSHIP_HEADERS,
            )
            request_count += 1
            if payload is None:
                return None
            params = None

            page_groups = payload.get("value")
            if not isinstance(page_groups, list):
                raise GraphRequestError(
                    "Microsoft Graph response is missing a group list."
                )

            remaining = max_groups - len(groups)
            selected_groups = page_groups[:remaining]
            for value in selected_groups:
                if not isinstance(value, Mapping):
                    raise GraphRequestError(
                        "Microsoft Graph returned an invalid group record."
                    )
                groups.append(GraphGroup.from_graph(value))

            next_link = payload.get("@odata.nextLink")
            if next_link is None:
                url = None
            elif isinstance(next_link, str) and next_link:
                self._validate_group_membership_url(
                    next_link,
                    authorized_path,
                    is_pagination=True,
                )
                url = next_link
            else:
                raise GraphRequestError(
                    "Microsoft Graph returned an invalid pagination link."
                )

            if len(page_groups) > remaining or (
                len(groups) >= max_groups and url is not None
            ):
                return GraphGroupMembershipResult(tuple(groups), truncated=True)

        return GraphGroupMembershipResult(tuple(groups), truncated=False)

    def _get_json(
        self,
        url: str,
        *,
        params: dict[str, str] | None,
        allow_not_found: bool = False,
        additional_headers: Mapping[str, str] | None = None,
    ) -> Mapping[str, Any] | None:
        self._validate_graph_url(url)
        headers = {
            "Authorization": f"Bearer {self._access_token}",
            "Accept": "application/json",
        }
        if additional_headers:
            headers.update(additional_headers)
        try:
            response = self._session.get(
                url,
                headers=headers,
                params=params,
                timeout=self._timeout,
                allow_redirects=False,
            )
            if 300 <= response.status_code < 400:
                raise GraphRequestError(
                    "Microsoft Graph returned a redirect, which was refused.",
                    status_code=response.status_code,
                )
            if allow_not_found and response.status_code == 404:
                return None
            if response.status_code == 403:
                raise GraphPermissionDeniedError(
                    "Microsoft Graph denied the read request with HTTP status 403.",
                    status_code=403,
                )
            response.raise_for_status()
        except requests.Timeout as exc:
            raise GraphRequestError(
                f"Microsoft Graph request timed out after {self._timeout:g} seconds."
            ) from exc
        except requests.RequestException as exc:
            status = getattr(exc.response, "status_code", None)
            detail = f" with HTTP status {status}" if status is not None else ""
            raise GraphRequestError(
                f"Microsoft Graph request failed{detail}.", status_code=status
            ) from exc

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
        if (
            parsed.scheme != "https"
            or parsed.netloc.casefold() != "graph.microsoft.com"
            or parsed.fragment
        ):
            raise GraphRequestError("Refusing a pagination link outside Microsoft Graph.")

    @classmethod
    def _validate_group_membership_url(
        cls,
        url: str,
        authorized_path: str,
        *,
        is_pagination: bool,
    ) -> str:
        cls._validate_graph_url(url)
        parsed = urlparse(url)
        if parsed.path != authorized_path:
            raise GraphRequestError(
                "Refusing a pagination link outside the authorized group endpoint."
            )
        if not is_pagination:
            if parsed.query:
                raise GraphRequestError(
                    "Refusing an unexpected query on the authorized group endpoint."
                )
            return url

        if not parsed.query or _INVALID_PERCENT_ESCAPE.search(parsed.query):
            raise GraphRequestError(
                "Microsoft Graph returned an invalid pagination query."
            )
        try:
            pairs = parse_qsl(
                parsed.query,
                keep_blank_values=True,
                strict_parsing=True,
                max_num_fields=len(_GROUP_PAGING_OPTIONS),
            )
        except ValueError as exc:
            raise GraphRequestError(
                "Microsoft Graph returned an invalid pagination query."
            ) from exc

        options: dict[str, str] = {}
        for name, value in pairs:
            if name not in _GROUP_PAGING_OPTIONS or name in options or not value:
                raise GraphRequestError(
                    "Microsoft Graph returned an unauthorized pagination query."
                )
            options[name] = value

        paging_keys = {"$skiptoken", "$skip"}.intersection(options)
        if (
            options.get("$select") != GROUP_MEMBERSHIP_SELECT
            or options.get("$count") != "true"
            or len(paging_keys) != 1
            or ("$skip" in options and not options["$skip"].isdigit())
        ):
            raise GraphRequestError(
                "Microsoft Graph returned an unauthorized pagination query."
            )

        # Canonicalization is used only for loop detection and is never logged.
        canonical_query = urlencode(sorted(options.items()))
        return parsed._replace(query=canonical_query).geturl()
