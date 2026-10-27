from __future__ import annotations

import unittest
from unittest.mock import Mock

import requests

from graph_client import GraphClient, GraphRequestError


def _response(payload: object, *, status_code: int = 200) -> Mock:
    response = Mock()
    response.status_code = status_code
    response.json.return_value = payload
    if status_code >= 400:
        response.raise_for_status.side_effect = requests.HTTPError(response=response)
    return response


class GraphClientTests(unittest.TestCase):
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
