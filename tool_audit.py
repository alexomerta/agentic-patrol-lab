"""Sanitized application-side audit events for read-only investigator tools."""

from __future__ import annotations

import sys
import threading
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Literal, Self, TextIO

from pydantic import BaseModel, ConfigDict, model_validator


ToolName = Literal[
    "get_entra_user_status",
    "get_entra_group_memberships",
    "get_sailpoint_provisioning_history",
]
RetrievalStatus = Literal[
    "retrieved", "not_found", "permission_denied", "failed", "truncated"
]
AccessKind = Literal["graph_request", "local_fixture_read", "cache_hit"]


class ToolExecutionAuditEvent(BaseModel):
    """Identity-free record emitted by application code for each tool invocation."""

    model_config = ConfigDict(extra="forbid")

    event_type: Literal["tool_invocation"] = "tool_invocation"
    tool_name: ToolName
    retrieval_status: RetrievalStatus
    timestamp_utc: str
    access_kind: AccessKind
    from_cache: bool
    graph_request_performed: bool
    local_fixture_read_performed: bool

    @model_validator(mode="after")
    def require_consistent_request_source(self) -> Self:
        expected = {
            "graph_request": (False, True, False),
            "local_fixture_read": (False, False, True),
            "cache_hit": (True, False, False),
        }[self.access_kind]
        actual = (
            self.from_cache,
            self.graph_request_performed,
            self.local_fixture_read_performed,
        )
        if actual != expected:
            raise ValueError(
                "Audit cache and source-read fields do not match the access kind."
            )
        is_sailpoint_tool = self.tool_name == "get_sailpoint_provisioning_history"
        if self.access_kind == "graph_request" and is_sailpoint_tool:
            raise ValueError("The synthetic SailPoint tool cannot perform Graph requests.")
        if self.access_kind == "local_fixture_read" and not is_sailpoint_tool:
            raise ValueError("Entra tools cannot read the synthetic SailPoint fixture.")
        return self


AuditSink = Callable[[ToolExecutionAuditEvent], None]


class AuditDeliveryError(RuntimeError):
    """Raised when a sanitized process-local audit event cannot be delivered."""


class _StreamAuditSink:
    """Synchronously write and flush one sanitized JSON event per invocation."""

    def __init__(self, stream: TextIO) -> None:
        self._stream = stream
        self._lock = threading.Lock()

    def __call__(self, event: ToolExecutionAuditEvent) -> None:
        payload = event.model_dump_json() + "\n"
        try:
            with self._lock:
                written = self._stream.write(payload)
                if written is not None and written != len(payload):
                    raise OSError("The audit stream accepted only part of the event.")
                self._stream.flush()
        except Exception as exc:
            raise AuditDeliveryError(
                "The sanitized audit event could not be delivered."
            ) from exc


def build_tool_audit_event(
    *,
    tool_name: ToolName = "get_entra_user_status",
    retrieval_status: RetrievalStatus,
    from_cache: bool,
    access_kind: AccessKind | None = None,
    clock: Callable[[], datetime] | None = None,
) -> ToolExecutionAuditEvent:
    """Build an allowlisted audit event without accepting identity or secret fields."""
    now = (clock or (lambda: datetime.now(timezone.utc)))()
    if now.tzinfo is None:
        raise ValueError("Audit clock must return a timezone-aware datetime.")
    timestamp = now.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    selected_access = access_kind or (
        "cache_hit"
        if from_cache
        else (
            "local_fixture_read"
            if tool_name == "get_sailpoint_provisioning_history"
            else "graph_request"
        )
    )
    return ToolExecutionAuditEvent(
        tool_name=tool_name,
        retrieval_status=retrieval_status,
        timestamp_utc=timestamp,
        access_kind=selected_access,
        from_cache=from_cache,
        graph_request_performed=selected_access == "graph_request",
        local_fixture_read_performed=selected_access == "local_fixture_read",
    )


def emit_tool_audit_event(event: ToolExecutionAuditEvent) -> None:
    """Fail closed when a live caller did not provide an explicit audit sink."""
    del event
    raise AuditDeliveryError("A process-local audit sink is not configured.")


def configure_tool_audit_logging(*, stream: TextIO | None = None) -> AuditSink:
    """Return an explicit process-local JSON sink with observable write failures.

    Successful return from the sink means that the event was written and flushed to
    the configured process stream. It does not provide durable or tamper-evident
    retention.
    """
    return _StreamAuditSink(stream or sys.stderr)
