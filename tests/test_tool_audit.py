from __future__ import annotations

import io
import json
import logging
import unittest
from datetime import datetime, timezone

from tool_audit import (
    AUDIT_LOGGER_NAME,
    build_tool_audit_event,
    configure_tool_audit_logging,
    emit_tool_audit_event,
)


TEST_TIME = datetime(2026, 10, 26, 19, 5, tzinfo=timezone.utc)


class ToolAuditTests(unittest.TestCase):
    def test_application_logger_emits_only_allowlisted_fields(self) -> None:
        stream = io.StringIO()
        logger = logging.getLogger(AUDIT_LOGGER_NAME)
        original_handlers = list(logger.handlers)
        original_level = logger.level
        original_propagate = logger.propagate
        try:
            logger.handlers.clear()
            configure_tool_audit_logging(stream=stream)
            event = build_tool_audit_event(
                retrieval_status="retrieved",
                from_cache=False,
                clock=lambda: TEST_TIME,
            )

            emit_tool_audit_event(event)

            serialized = stream.getvalue().strip()
            payload = json.loads(serialized)
            self.assertEqual(
                set(payload),
                {
                    "event_type",
                    "tool_name",
                    "retrieval_status",
                    "timestamp_utc",
                    "from_cache",
                    "graph_request_performed",
                },
            )
            self.assertEqual(payload["retrieval_status"], "retrieved")
            self.assertTrue(payload["graph_request_performed"])
            for forbidden in (
                "jdoe@example.invalid",
                "Fictional Person",
                "directory-object-id",
                "secret-access-token",
                "sk-test-api-key",
            ):
                self.assertNotIn(forbidden, serialized)
        finally:
            logger.handlers[:] = original_handlers
            logger.setLevel(original_level)
            logger.propagate = original_propagate

    def test_cached_event_explicitly_records_no_graph_request(self) -> None:
        event = build_tool_audit_event(
            retrieval_status="failed",
            from_cache=True,
            clock=lambda: TEST_TIME,
        )

        self.assertTrue(event.from_cache)
        self.assertFalse(event.graph_request_performed)
        self.assertEqual(event.timestamp_utc, "2026-10-26T19:05:00Z")

    def test_group_tool_audit_contains_no_group_or_identity_data(self) -> None:
        event = build_tool_audit_event(
            tool_name="get_entra_group_memberships",
            retrieval_status="permission_denied",
            from_cache=False,
            clock=lambda: TEST_TIME,
        )

        serialized = event.model_dump_json()

        self.assertEqual(event.tool_name, "get_entra_group_memberships")
        self.assertEqual(event.retrieval_status, "permission_denied")
        self.assertTrue(event.graph_request_performed)
        for forbidden in (
            "jdoe@example.test",
            "Security Readers",
            "group-object-id",
            "raw Graph exception",
        ):
            self.assertNotIn(forbidden, serialized)


if __name__ == "__main__":
    unittest.main()
