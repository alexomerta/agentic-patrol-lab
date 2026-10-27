from __future__ import annotations

import unittest
from unittest.mock import Mock

import requests

from graph_client import (
    GraphClient,
    GraphPermissionDeniedError,
    GraphRequestError,
)


def _response(
    payload: object,
    *,
    status_code: int = 200,
    location: str | None = None,
) -> Mock:
    response = Mock()
    response.status_code = status_code
    response.headers = {"Location": location} if location else {}
    response.json.return_value = payload
    if status_code >= 400:
        response.raise_for_status.side_effect = requests.HTTPError(response=response)
    return response


def _group_next_link(
    *,
    upn: str = "user%40example.test",
    token: str = "next",
) -> str:
    return (
        f"https://graph.microsoft.com/v1.0/users/{upn}/"
        "memberOf/microsoft.graph.group?"
        f"$select=id%2CdisplayName&$count=true&$skiptoken={token}"
    )


class GraphClientTests(unittest.TestCase):
    def test_direct_groups_use_encoded_identity_minimal_fields_and_pagination(self) -> None:
        next_link = _group_next_link(upn="user%2Blab%40example.test")
        session = Mock()
        session.get.side_effect = [
            _response(
                {
                    "value": [{"id": "group-1", "displayName": "Security Readers"}],
                    "@odata.nextLink": next_link,
                }
            ),
            _response(
                {"value": [{"id": "group-2", "displayName": "Lab Reviewers"}]}
            ),
        ]

        result = GraphClient(
            "test-token", timeout=4, session=session
        ).list_direct_group_memberships("user+lab@example.test")

        self.assertIsNotNone(result)
        self.assertFalse(result.truncated)
        self.assertEqual(
            [group.display_name for group in result.groups],
            ["Security Readers", "Lab Reviewers"],
        )
        first_call, second_call = session.get.call_args_list
        self.assertEqual(
            first_call.args[0],
            "https://graph.microsoft.com/v1.0/users/"
            "user%2Blab%40example.test/memberOf/microsoft.graph.group",
        )
        self.assertEqual(
            first_call.kwargs["params"],
            {"$select": "id,displayName", "$count": "true"},
        )
        self.assertEqual(first_call.kwargs["timeout"], 4)
        self.assertEqual(
            first_call.kwargs["headers"]["ConsistencyLevel"], "eventual"
        )
        self.assertFalse(first_call.kwargs["allow_redirects"])
        self.assertEqual(second_call.args[0], next_link)
        self.assertIsNone(second_call.kwargs["params"])
        self.assertEqual(
            second_call.kwargs["headers"]["ConsistencyLevel"], "eventual"
        )

    def test_direct_groups_return_empty_complete_result(self) -> None:
        session = Mock()
        session.get.return_value = _response({"value": []})

        result = GraphClient(
            "test-token", session=session
        ).list_direct_group_memberships("user@example.test")

        self.assertIsNotNone(result)
        self.assertEqual(result.groups, ())
        self.assertFalse(result.truncated)

    def test_direct_groups_preserve_missing_display_name_as_none(self) -> None:
        session = Mock()
        session.get.return_value = _response(
            {"value": [{"id": "group-with-limited-properties"}]}
        )

        result = GraphClient(
            "test-token", session=session
        ).list_direct_group_memberships("user@example.test")

        self.assertIsNotNone(result)
        self.assertEqual(len(result.groups), 1)
        self.assertIsNone(result.groups[0].display_name)
        self.assertFalse(result.truncated)

    def test_direct_groups_return_none_for_not_found(self) -> None:
        session = Mock()
        session.get.return_value = _response({}, status_code=404)

        result = GraphClient(
            "test-token", session=session
        ).list_direct_group_memberships("missing@example.test")

        self.assertIsNone(result)

    def test_direct_groups_distinguish_permission_denied(self) -> None:
        session = Mock()
        session.get.return_value = _response({}, status_code=403)

        with self.assertRaises(GraphPermissionDeniedError):
            GraphClient(
                "test-token", session=session
            ).list_direct_group_memberships("user@example.test")

    def test_direct_groups_reject_malformed_next_link(self) -> None:
        session = Mock()
        session.get.return_value = _response(
            {
                "value": [{"id": "group-1", "displayName": "Readers"}],
                "@odata.nextLink": "https://attacker.example/groups?page=2",
            }
        )

        with self.assertRaisesRegex(GraphRequestError, "outside Microsoft Graph"):
            GraphClient(
                "test-token", session=session
            ).list_direct_group_memberships("user@example.test")

        self.assertEqual(session.get.call_count, 1)

    def test_direct_groups_reject_next_link_for_another_graph_path(self) -> None:
        session = Mock()
        session.get.return_value = _response(
            {
                "value": [],
                "@odata.nextLink": (
                    "https://graph.microsoft.com/v1.0/users/another%40example.test/"
                    "memberOf/microsoft.graph.group?"
                    "$select=id%2CdisplayName&$count=true&$skiptoken=next"
                ),
            }
        )

        with self.assertRaisesRegex(GraphRequestError, "authorized group endpoint"):
            GraphClient(
                "test-token", session=session
            ).list_direct_group_memberships("user@example.test")

        self.assertEqual(session.get.call_count, 1)

    def test_direct_group_limits_cannot_exceed_hard_bounds(self) -> None:
        client = GraphClient("test-token", session=Mock())

        with self.assertRaisesRegex(ValueError, "max_requests"):
            client.list_direct_group_memberships(
                "user@example.test", max_requests=4
            )
        with self.assertRaisesRegex(ValueError, "max_groups"):
            client.list_direct_group_memberships(
                "user@example.test", max_groups=51
            )

    def test_direct_groups_report_request_bound_truncation(self) -> None:
        session = Mock()
        session.get.return_value = _response(
            {
                "value": [{"id": "group-1", "displayName": "Readers"}],
                "@odata.nextLink": _group_next_link(),
            }
        )

        result = GraphClient(
            "test-token", session=session
        ).list_direct_group_memberships(
            "user@example.test", max_requests=1
        )

        self.assertTrue(result.truncated)
        self.assertEqual(len(result.groups), 1)
        self.assertEqual(session.get.call_count, 1)

    def test_direct_groups_report_group_bound_truncation(self) -> None:
        session = Mock()
        session.get.return_value = _response(
            {
                "value": [
                    {"id": "group-1", "displayName": "Readers"},
                    {"id": "group-2", "displayName": "Reviewers"},
                ]
            }
        )

        result = GraphClient(
            "test-token", session=session
        ).list_direct_group_memberships("user@example.test", max_groups=1)

        self.assertTrue(result.truncated)
        self.assertEqual(len(result.groups), 1)

    def test_direct_groups_translate_generic_failure(self) -> None:
        session = Mock()
        session.get.return_value = _response({}, status_code=500)

        with self.assertRaisesRegex(GraphRequestError, "HTTP status 500"):
            GraphClient(
                "test-token", session=session
            ).list_direct_group_memberships("user@example.test")

    def test_direct_groups_reject_redirect_without_following_location(self) -> None:
        session = Mock()
        session.get.side_effect = [
            _response(
                {},
                status_code=302,
                location="https://attacker.example/collect",
            ),
            _response({"value": []}),
        ]

        with self.assertRaisesRegex(GraphRequestError, "redirect"):
            GraphClient("test-token", session=session).list_direct_group_memberships(
                "user@example.test"
            )

        self.assertEqual(session.get.call_count, 1)
        self.assertFalse(session.get.call_args.kwargs["allow_redirects"])

    def test_status_rejects_redirect_to_another_graph_path(self) -> None:
        session = Mock()
        session.get.side_effect = [
            _response(
                {},
                status_code=307,
                location="https://graph.microsoft.com/v1.0/users",
            ),
            _response({"value": []}),
        ]

        with self.assertRaisesRegex(GraphRequestError, "redirect"):
            GraphClient("test-token", session=session).get_user_by_upn(
                "user@example.test"
            )

        self.assertEqual(session.get.call_count, 1)
        self.assertFalse(session.get.call_args.kwargs["allow_redirects"])

    def test_direct_groups_reject_query_that_changes_selected_fields(self) -> None:
        session = Mock()
        session.get.return_value = _response(
            {
                "value": [],
                "@odata.nextLink": (
                    "https://graph.microsoft.com/v1.0/users/user%40example.test/"
                    "memberOf/microsoft.graph.group?"
                    "$select=id%2CdisplayName%2Cdescription&$count=true&"
                    "$skiptoken=next"
                ),
            }
        )

        with self.assertRaisesRegex(GraphRequestError, "unauthorized pagination query"):
            GraphClient("test-token", session=session).list_direct_group_memberships(
                "user@example.test"
            )

        self.assertEqual(session.get.call_count, 1)

    def test_direct_groups_reject_expand_in_next_link(self) -> None:
        session = Mock()
        session.get.return_value = _response(
            {
                "value": [],
                "@odata.nextLink": _group_next_link() + "&$expand=members",
            }
        )

        with self.assertRaisesRegex(GraphRequestError, "pagination query"):
            GraphClient("test-token", session=session).list_direct_group_memberships(
                "user@example.test"
            )

        self.assertEqual(session.get.call_count, 1)

    def test_direct_groups_reject_repeated_reordered_next_link(self) -> None:
        first_link = _group_next_link()
        reordered_link = (
            "https://graph.microsoft.com/v1.0/users/user%40example.test/"
            "memberOf/microsoft.graph.group?"
            "$skiptoken=next&$count=true&$select=id%2CdisplayName"
        )
        session = Mock()
        session.get.side_effect = [
            _response({"value": [], "@odata.nextLink": first_link}),
            _response({"value": [], "@odata.nextLink": reordered_link}),
        ]

        with self.assertRaisesRegex(GraphRequestError, "repeated pagination link"):
            GraphClient("test-token", session=session).list_direct_group_memberships(
                "user@example.test"
            )

        self.assertEqual(session.get.call_count, 2)

    def test_direct_groups_reject_malformed_pagination_query(self) -> None:
        session = Mock()
        session.get.return_value = _response(
            {
                "value": [],
                "@odata.nextLink": (
                    "https://graph.microsoft.com/v1.0/users/user%40example.test/"
                    "memberOf/microsoft.graph.group?"
                    "$select=id%2CdisplayName&$count=true&$skiptoken=%ZZ"
                ),
            }
        )

        with self.assertRaisesRegex(GraphRequestError, "invalid pagination query"):
            GraphClient("test-token", session=session).list_direct_group_memberships(
                "user@example.test"
            )

        self.assertEqual(session.get.call_count, 1)

    def test_direct_groups_reject_non_string_pagination_data(self) -> None:
        session = Mock()
        session.get.return_value = _response(
            {"value": [], "@odata.nextLink": {"$skiptoken": "secret-token"}}
        )

        with self.assertRaisesRegex(GraphRequestError, "invalid pagination link"):
            GraphClient("test-token", session=session).list_direct_group_memberships(
                "user@example.test"
            )

        self.assertEqual(session.get.call_count, 1)

    def test_get_user_by_upn_uses_encoded_path_and_minimal_fields(self) -> None:
        session = Mock()
        session.get.return_value = _response(
            {
                "userPrincipalName": "john+lab@example.test",
                "accountEnabled": True,
            }
        )

        user = GraphClient("test-token", timeout=4, session=session).get_user_by_upn(
            "john+lab@example.test"
        )

        self.assertIsNotNone(user)
        self.assertIs(user.account_enabled, True)
        call = session.get.call_args
        self.assertEqual(
            call.args[0],
            "https://graph.microsoft.com/v1.0/users/john%2Blab%40example.test",
        )
        self.assertEqual(
            call.kwargs["params"],
            {"$select": "userPrincipalName,accountEnabled"},
        )
        self.assertEqual(call.kwargs["timeout"], 4)
        self.assertFalse(call.kwargs["allow_redirects"])

    def test_get_user_by_upn_returns_none_for_not_found(self) -> None:
        session = Mock()
        session.get.return_value = _response({}, status_code=404)

        user = GraphClient("test-token", session=session).get_user_by_upn(
            "missing@example.test"
        )

        self.assertIsNone(user)

    def test_list_users_follows_pagination_and_selects_required_fields(self) -> None:
        next_link = "https://graph.microsoft.com/v1.0/users?$skiptoken=next-page"
        session = Mock()
        session.get.side_effect = [
            _response(
                {
                    "value": [
                        {
                            "id": "user-1",
                            "displayName": "Ada Lovelace",
                            "userPrincipalName": "ada@example.com",
                            "accountEnabled": True,
                            "department": "Engineering",
                        }
                    ],
                    "@odata.nextLink": next_link,
                }
            ),
            _response(
                {
                    "value": [
                        {
                            "id": "user-2",
                            "displayName": "Grace Hopper",
                            "userPrincipalName": "grace@example.com",
                            "accountEnabled": False,
                            "department": "Research",
                        }
                    ]
                }
            ),
        ]

        users = GraphClient("test-token", timeout=5, session=session).list_users()

        self.assertEqual([user.id for user in users], ["user-1", "user-2"])
        self.assertEqual(users[0].department, "Engineering")
        self.assertIs(users[1].account_enabled, False)
        first_call, second_call = session.get.call_args_list
        self.assertEqual(
            first_call.kwargs["params"],
            {"$select": "id,displayName,userPrincipalName,accountEnabled,department"},
        )
        self.assertEqual(first_call.kwargs["timeout"], 5)
        self.assertEqual(
            first_call.kwargs["headers"]["Authorization"], "Bearer test-token"
        )
        self.assertEqual(second_call.args[0], next_link)
        self.assertIsNone(second_call.kwargs["params"])

    def test_list_users_normalizes_missing_fields(self) -> None:
        session = Mock()
        session.get.return_value = _response({"value": [{"id": "user-1"}]})

        user = GraphClient("test-token", session=session).list_users()[0]

        self.assertEqual(user.id, "user-1")
        self.assertIsNone(user.display_name)
        self.assertIsNone(user.user_principal_name)
        self.assertIsNone(user.account_enabled)
        self.assertIsNone(user.department)

    def test_list_users_translates_http_failure(self) -> None:
        session = Mock()
        session.get.return_value = _response({}, status_code=403)

        with self.assertRaisesRegex(GraphRequestError, "HTTP status 403"):
            GraphClient("test-token", session=session).list_users()

    def test_list_users_translates_timeout(self) -> None:
        session = Mock()
        session.get.side_effect = requests.Timeout("timed out")

        with self.assertRaisesRegex(GraphRequestError, "timed out after 3 seconds"):
            GraphClient("test-token", timeout=3, session=session).list_users()


if __name__ == "__main__":
    unittest.main()
