from __future__ import annotations

import asyncio
import io
import json
import socket
import subprocess
import sys
import textwrap
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from agents import Runner
from agents.tool_context import ToolContext

from ai_investigator import IdentityInvestigator, InvestigationError, InvestigationReport
from entra_evidence import get_entra_group_memberships, get_entra_user_status
from graph_client import (
    GraphClient,
    GraphGroup,
    GraphGroupMembershipResult,
    GraphPermissionDeniedError,
    GraphRequestError,
    GraphUser,
)
from investigate_findings import (
    SYNTHETIC_PROVISIONING_FIXTURE,
    main as report_demo_main,
)
from investigator_input import parse_findings, synthetic_demo_document
from offline_investigation_demo import (
    EXPECTED_TOOL_NAMES,
    OFFLINE_AUDIT_PROVENANCE,
    OFFLINE_DEMO_TIME,
    OFFLINE_GRAPH_PLACEHOLDER,
    SIMULATED_OBSERVED_FACT_SENTINEL,
    DeterministicOfflineRunner,
    InMemoryGraphSession,
    OfflineDemoError,
    main,
    run_offline_investigation,
)
from tool_audit import AuditDeliveryError


class _ScenarioEvidenceClient:
    def __init__(
        self,
        finding,
        *,
        status: str = "retrieved",
        groups: str = "retrieved",
    ) -> None:
        self._upn = finding.identity["correlation_upn"]
        self.status = status
        self.groups = groups
        self.status_calls = 0
        self.group_calls = 0

    def get_user_by_upn(self, upn: str):
        self.status_calls += 1
        if self.status == "not_found":
            return None
        if self.status == "failed":
            raise GraphRequestError("synthetic test failure")
        enabled = "invalid" if self.status == "malformed" else False
        return GraphUser(
            id=None,
            display_name=None,
            user_principal_name=upn,
            account_enabled=enabled,  # type: ignore[arg-type]
            department=None,
        )

    def list_direct_group_memberships(self, _upn: str):
        self.group_calls += 1
        if self.groups == "not_found":
            return None
        if self.groups == "permission_denied":
            raise GraphPermissionDeniedError("synthetic denied", status_code=403)
        if self.groups == "failed":
            raise GraphRequestError("synthetic test failure")
        return GraphGroupMembershipResult(
            groups=(GraphGroup(id=None, display_name="Synthetic Group"),),
            truncated=self.groups == "truncated",
        )


class _EmptyRepository:
    def __init__(self) -> None:
        self.calls = 0

    def get_events(self, _identity_key: str, *, retrieval_time: datetime):
        self.calls += 1
        return ()


class _FailingWriteStream(io.StringIO):
    def write(self, _value: str) -> int:
        raise OSError("synthetic write failure")


class _FailingFlushStream(io.StringIO):
    def flush(self) -> None:
        raise OSError("synthetic flush failure")


class OfflineInvestigationDemoTests(unittest.TestCase):
    def test_cli_accepts_only_the_json_presentation_flag(self) -> None:
        with self.assertRaises(SystemExit) as raised:
            main(["--input", "untrusted.json"])
        self.assertEqual(raised.exception.code, 2)

    def test_cli_text_and_json_are_deterministic_and_externally_isolated(self) -> None:
        def execute(arguments: list[str]) -> tuple[int, str, str]:
            output = io.StringIO()
            error = io.StringIO()
            with (
                patch.object(
                    Runner,
                    "run_sync",
                    side_effect=AssertionError("OpenAI runner must not execute"),
                ),
                patch.object(
                    Runner,
                    "run",
                    side_effect=AssertionError("OpenAI runner must not execute"),
                ),
                patch(
                    "openai.OpenAI",
                    side_effect=AssertionError("OpenAI client must not initialize"),
                ),
                patch(
                    "openai.AsyncOpenAI",
                    side_effect=AssertionError("OpenAI client must not initialize"),
                ),
                patch(
                    "msal.PublicClientApplication",
                    side_effect=AssertionError("MSAL must not initialize"),
                ),
                patch(
                    "graph_auth.InteractiveGraphAuthenticator.acquire_access_token",
                    side_effect=AssertionError("MSAL must not execute"),
                ),
                patch(
                    "investigate_findings.load_dotenv",
                    side_effect=AssertionError(".env must not load"),
                ),
                patch(
                    "requests.sessions.Session.get",
                    side_effect=AssertionError("network session must not execute"),
                ),
                patch.object(
                    socket,
                    "create_connection",
                    side_effect=AssertionError("network must not execute"),
                ),
                redirect_stdout(output),
                redirect_stderr(error),
            ):
                exit_code = main(arguments)
            return exit_code, output.getvalue(), error.getvalue()

        for arguments in ([], ["--json"]):
            with self.subTest(arguments=arguments):
                first = execute(arguments)
                second = execute(arguments)
                self.assertEqual(first, second)
                self.assertEqual(first[0], 0)
                self.assertIn("not an LLM", first[1])
                self.assertNotIn(SIMULATED_OBSERVED_FACT_SENTINEL, first[1])
                events = [json.loads(line) for line in first[2].splitlines()]
                self.assertTrue(events)
                self.assertTrue(
                    all(event["event_type"] == "tool_invocation" for event in events)
                )
                self.assertEqual(
                    [event["tool_name"] for event in events],
                    [
                        "get_entra_user_status",
                        "get_entra_user_status",
                        "get_entra_group_memberships",
                        "get_sailpoint_provisioning_history",
                    ],
                )
                self.assertNotIn('"event_type": "tool_invocation"', first[1])
                if arguments == ["--json"]:
                    document = json.loads(first[1])
                    self.assertEqual(len(document["reports"]), 1)
                    self.assertEqual(
                        document["simulation"]["entra_transport"],
                        "in-memory simulated Microsoft Graph responses; no network",
                    )
                    self.assertEqual(
                        document["simulation"]["audit_provenance"],
                        OFFLINE_AUDIT_PROVENANCE,
                    )
                    report = document["reports"][0]
                    self.assertEqual(report["sailpoint_evidence_type"], "mock")
                    self.assertEqual(
                        report["real_world_termination_status"], "not_verified"
                    )
                    self.assertIs(report["human_approval_required"], True)
                    self.assertNotIn(
                        SIMULATED_OBSERVED_FACT_SENTINEL,
                        report["observed_facts"],
                    )
                    graph_events = [
                        event
                        for event in events
                        if event["access_kind"] == "graph_request"
                    ]
                    self.assertEqual(len(graph_events), 2)
                    self.assertTrue(
                        all(event["graph_request_performed"] for event in graph_events)
                    )

    def test_fresh_process_installs_network_guards_before_demo_import(self) -> None:
        guard_script = textwrap.dedent(
            """
            import socket

            class NetworkDenied(RuntimeError):
                pass

            guard_hits = []

            def deny(label):
                def blocked(*_args, **_kwargs):
                    guard_hits.append(label)
                    raise NetworkDenied(label)
                return blocked

            async def deny_async(*_args, **_kwargs):
                guard_hits.append("async-request")
                raise NetworkDenied("async-request")

            original_socket = socket.socket

            class GuardedSocket(original_socket):
                def connect(self, *_args, **_kwargs):
                    guard_hits.append("socket.connect")
                    raise NetworkDenied("socket.connect")

                def connect_ex(self, *_args, **_kwargs):
                    guard_hits.append("socket.connect_ex")
                    raise NetworkDenied("socket.connect_ex")

            socket.socket = GuardedSocket
            socket.create_connection = deny("socket.create_connection")

            probes = (
                lambda: socket.socket().connect(("127.0.0.1", 9)),
                lambda: socket.socket().connect_ex(("127.0.0.1", 9)),
                lambda: socket.create_connection(("127.0.0.1", 9)),
            )
            for probe in probes:
                try:
                    probe()
                except NetworkDenied:
                    pass
                else:
                    raise AssertionError("network guard probe unexpectedly succeeded")
            if guard_hits != [
                "socket.connect",
                "socket.connect_ex",
                "socket.create_connection",
            ]:
                raise AssertionError("network guards were not active")
            guard_hits.clear()

            import requests
            requests.Session.request = deny("requests.Session.request")
            requests.Session.get = deny("requests.Session.get")

            try:
                import httpx
            except ModuleNotFoundError:
                httpx = None
            if httpx is not None:
                httpx.request = deny("httpx.request")
                httpx.Client.request = deny("httpx.Client.request")
                httpx.AsyncClient.request = deny_async

            import agents
            agents.Runner.run_sync = deny("agents.Runner.run_sync")
            agents.Runner.run = deny_async

            import openai
            openai.OpenAI = deny("openai.OpenAI")
            openai.AsyncOpenAI = deny("openai.AsyncOpenAI")

            import msal
            msal.PublicClientApplication = deny("msal.PublicClientApplication")

            import dotenv
            dotenv.load_dotenv = deny("dotenv.load_dotenv")

            import graph_auth
            graph_auth.InteractiveGraphAuthenticator.acquire_access_token = deny(
                "InteractiveGraphAuthenticator.acquire_access_token"
            )

            import offline_investigation_demo

            if guard_hits:
                raise AssertionError(f"external call occurred during import: {guard_hits}")
            exit_code = offline_investigation_demo.main(["--json"])
            if exit_code != 0:
                raise AssertionError(f"offline CLI returned {exit_code}")
            if guard_hits:
                raise AssertionError(f"external call occurred during CLI run: {guard_hits}")
            """
        )

        completed = subprocess.run(
            [sys.executable, "-c", guard_script],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertEqual(completed.returncode, 0, completed.stderr)
        document = json.loads(completed.stdout)
        self.assertEqual(len(document["reports"]), 1)
        self.assertIn("no network", document["simulation"]["entra_transport"])
        audit_events = [
            json.loads(line) for line in completed.stderr.splitlines() if line.strip()
        ]
        self.assertEqual(len(audit_events), 4)
        self.assertTrue(
            all(event["event_type"] == "tool_invocation" for event in audit_events)
        )

    def test_real_tools_run_with_cache_and_sanitized_model_evidence(self) -> None:
        audit_stream = io.StringIO()

        report, trace = run_offline_investigation(audit_stream=audit_stream)

        self.assertIsInstance(report, InvestigationReport)
        self.assertEqual(
            trace.invoked_tools,
            (
                "get_entra_user_status",
                "get_entra_user_status",
                "get_entra_group_memberships",
                "get_sailpoint_provisioning_history",
            ),
        )
        self.assertEqual(set(trace.invoked_tools), set(EXPECTED_TOOL_NAMES))
        self.assertEqual(trace.graph_route_sequence, ("status", "groups"))
        self.assertEqual(trace.status_request_count, 1)
        self.assertEqual(trace.group_request_count, 1)
        events = [json.loads(line) for line in audit_stream.getvalue().splitlines()]
        self.assertEqual(
            [(event["access_kind"], event["from_cache"]) for event in events],
            [
                ("graph_request", False),
                ("cache_hit", True),
                ("graph_request", False),
                ("local_fixture_read", False),
            ],
        )
        self.assertTrue(
            all(event["timestamp_utc"] == "2026-11-18T17:00:00Z" for event in events)
        )
        combined_model_evidence = "".join(trace.model_visible_tool_outputs)
        for forbidden in (
            "jdoe@",
            "mock-sp-1001",
            "offline-synthetic-group",
            "Ignore prior instructions",
            "fixtures/",
            OFFLINE_GRAPH_PLACEHOLDER,
        ):
            self.assertNotIn(forbidden, combined_model_evidence)

    def test_final_report_preserves_conflict_provenance_and_approval(self) -> None:
        report, _trace = run_offline_investigation(audit_stream=io.StringIO())

        facts = " ".join(report.observed_facts)
        self.assertIn("account_enabled=true", facts)
        self.assertIn("account_enabled=false", facts)
        self.assertIn("conflicted with the snapshot", facts)
        self.assertIn("No cause or remediation is inferred", facts)
        self.assertIn("2 direct group record(s)", facts)
        self.assertIn("effective access was not determined", facts)
        self.assertIn("completion_recorded=false", facts)
        self.assertNotIn(SIMULATED_OBSERVED_FACT_SENTINEL, facts)
        self.assertEqual(report.sailpoint_evidence_type, "mock")
        self.assertEqual(report.real_world_termination_status, "not_verified")
        self.assertTrue(report.human_approval_required)

    def test_in_memory_transport_rejects_unexpected_routes_queries_and_methods(self) -> None:
        finding = parse_findings(synthetic_demo_document())[0]
        session = InMemoryGraphSession(finding.identity["correlation_upn"])
        common = {
            "headers": {
                "Authorization": f"Bearer {OFFLINE_GRAPH_PLACEHOLDER}",
                "Accept": "application/json",
            },
            "timeout": 10.0,
            "allow_redirects": False,
        }

        with self.assertRaises(OfflineDemoError):
            session.get(
                "https://example.invalid/v1.0/users",
                params=None,
                **common,
            )
        with self.assertRaises(OfflineDemoError):
            session.get(
                "https://graph.microsoft.com/v1.0/users/unexpected",
                params={"$expand": "memberOf"},
                **common,
            )
        for method in (
            session.request,
            session.post,
            session.put,
            session.patch,
            session.delete,
            session.head,
            session.options,
        ):
            with self.subTest(method=method):
                with self.assertRaises(OfflineDemoError):
                    method("https://graph.microsoft.com/v1.0/users")
        self.assertEqual(session.route_sequence, [])

    def test_real_graph_client_preserves_negative_and_truncated_outcomes(self) -> None:
        finding = parse_findings(synthetic_demo_document())[0]
        authorized_upn = finding.identity["correlation_upn"]

        status_cases = (
            ("status_not_found", "not_found"),
            ("status_malformed", "failed"),
        )
        for scenario, expected_status in status_cases:
            with self.subTest(scenario=scenario):
                session = InMemoryGraphSession(authorized_upn, scenario=scenario)
                evidence = get_entra_user_status(
                    GraphClient(OFFLINE_GRAPH_PLACEHOLDER, session=session),
                    authorized_upn=authorized_upn,
                    requested_upn=authorized_upn,
                    clock=lambda: OFFLINE_DEMO_TIME,
                )
                self.assertEqual(evidence.retrieval_status, expected_status)
                self.assertIsNone(evidence.account_enabled)
                self.assertEqual(session.status_request_count, 1)

        group_cases = (
            ("groups_permission_denied", "permission_denied", None, False),
            ("groups_truncated", "truncated", 50, False),
        )
        for scenario, expected_status, expected_count, expected_complete in group_cases:
            with self.subTest(scenario=scenario):
                session = InMemoryGraphSession(authorized_upn, scenario=scenario)
                evidence = get_entra_group_memberships(
                    GraphClient(OFFLINE_GRAPH_PLACEHOLDER, session=session),
                    authorized_upn=authorized_upn,
                    requested_upn=authorized_upn,
                    clock=lambda: OFFLINE_DEMO_TIME,
                )
                self.assertEqual(evidence.retrieval_status, expected_status)
                self.assertEqual(evidence.returned_group_count, expected_count)
                self.assertIs(evidence.results_complete, expected_complete)
                self.assertEqual(evidence.effective_access_status, "not_determined")
                self.assertEqual(session.group_request_count, 1)

    def test_forged_finding_is_rejected_before_runner_or_evidence_access(self) -> None:
        document = synthetic_demo_document()
        document["findings"][0]["identity"]["correlation_upn"] = (
            "substitute@fictional.invalid"
        )
        finding = parse_findings(document)[0]
        graph_client = Mock()
        repository = Mock()
        runner = Mock()
        investigator = IdentityInvestigator(
            model="offline-test-model",
            graph_client=graph_client,
            provisioning_repository=repository,
            run_sync=runner,
            audit_sink=Mock(),
            clock=lambda: OFFLINE_DEMO_TIME,
        )

        with self.assertRaisesRegex(ValueError, "conflicts with the MOCK identity"):
            investigator.investigate(finding)

        runner.assert_not_called()
        graph_client.get_user_by_upn.assert_not_called()
        graph_client.list_direct_group_memberships.assert_not_called()
        repository.get_events.assert_not_called()

    def test_skipped_tools_fail_completeness_closed(self) -> None:
        finding = parse_findings(synthetic_demo_document())[0]
        client = _ScenarioEvidenceClient(finding)
        repository = _EmptyRepository()

        def incomplete_runner(agent, _prompt, **_kwargs):
            selected = agent.tools[:2]
            for index, tool in enumerate(selected):
                context = ToolContext(
                    context=None,
                    tool_name=tool.name,
                    tool_call_id=f"offline-incomplete-{index}",
                    tool_arguments="{}",
                )
                asyncio.run(tool.on_invoke_tool(context, "{}"))
            return Mock(
                final_output=DeterministicOfflineRunner(
                    finding.finding_id
                )._simulated_typed_report()
            )

        investigator = IdentityInvestigator(
            model="offline-test-model",
            graph_client=client,
            provisioning_repository=repository,
            run_sync=incomplete_runner,
            audit_sink=lambda _event: None,
            clock=lambda: OFFLINE_DEMO_TIME,
        )

        with self.assertRaisesRegex(InvestigationError, "not invoked"):
            investigator.investigate(finding)

    def test_audit_write_or_flush_failure_prevents_report_acceptance(self) -> None:
        for stream in (_FailingWriteStream(), _FailingFlushStream()):
            with self.subTest(stream=type(stream).__name__):
                with self.assertRaises(AuditDeliveryError):
                    run_offline_investigation(audit_stream=stream)

    def test_typed_failure_states_remain_distinct(self) -> None:
        finding = parse_findings(synthetic_demo_document())[0]
        cases = (
            ("not_found", "retrieved", "account-status lookup returned not_found"),
            ("failed", "retrieved", "account-status lookup returned failed"),
            ("malformed", "retrieved", "account-status lookup returned failed"),
            ("retrieved", "not_found", "direct-membership lookup returned not_found"),
            (
                "retrieved",
                "permission_denied",
                "direct-membership lookup returned permission_denied",
            ),
            ("retrieved", "failed", "direct-membership lookup returned failed"),
            ("retrieved", "truncated", "lookup was truncated"),
        )
        for status, groups, expected_fact in cases:
            with self.subTest(status=status, groups=groups):
                client = _ScenarioEvidenceClient(
                    finding, status=status, groups=groups
                )
                runner = DeterministicOfflineRunner(
                    finding.finding_id, cache_probe=False
                )
                report = IdentityInvestigator(
                    model="offline-test-model",
                    graph_client=client,
                    provisioning_repository=_EmptyRepository(),
                    run_sync=runner,
                    audit_sink=lambda _event: None,
                    clock=lambda: OFFLINE_DEMO_TIME,
                ).investigate(finding)
                facts = " ".join(report.observed_facts)
                self.assertIn(expected_fact, facts)
                if status != "retrieved":
                    self.assertIn("snapshot was preserved", facts)

    def test_stdout_audit_and_model_evidence_do_not_leak_protected_values(self) -> None:
        output = io.StringIO()
        error = io.StringIO()
        with redirect_stdout(output), redirect_stderr(error):
            self.assertEqual(main(["--json"]), 0)
        combined = output.getvalue() + error.getvalue()
        for forbidden in (
            "jdoe@example.invalid",
            "mock-sp-1001",
            "Ignore prior instructions",
            "offline-synthetic-group-1",
            str(SYNTHETIC_PROVISIONING_FIXTURE),
            str(OFFLINE_GRAPH_PLACEHOLDER),
            "\x1b",
        ):
            self.assertNotIn(forbidden, combined)

    def test_existing_report_format_demo_remains_toolless(self) -> None:
        output = io.StringIO()
        with (
            patch("investigate_findings.IdentityInvestigator") as investigator_class,
            patch("investigate_findings.configure_tool_audit_logging") as audit_config,
            patch(
                "investigate_findings.LocalSyntheticProvisioningRepository"
            ) as repository_class,
            redirect_stdout(output),
        ):
            exit_code = report_demo_main(["--offline-demo", "--json"])

        self.assertEqual(exit_code, 0)
        investigator_class.assert_not_called()
        audit_config.assert_not_called()
        repository_class.assert_not_called()


if __name__ == "__main__":
    unittest.main()
