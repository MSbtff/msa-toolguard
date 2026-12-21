"""Regression tests for security, resilience error paths, concurrency, and contract hardening."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import http.client
import json
from pathlib import Path
import tempfile
from threading import Barrier, Thread
import unittest
from uuid import uuid4

from msa_toolguard import (
    A2A_VERSION,
    AccessLevel,
    AgentOutput,
    AuditLogFormatter,
    CircuitBreakerDecision,
    CircuitBreakerPolicy,
    CircuitBreakerState,
    EvidenceLedger,
    GuardrailError,
    InMemoryApprovalGate,
    LoopbackA2AServer,
    LoopbackMcpServer,
    OutputVerifier,
    SQLiteApprovalGate,
    ToolExecutionOutcome,
    ToolExecutionStatus,
    ToolPolicy,
    ToolSession,
    ToolTranscriptRecorder,
    ViolationCode,
    build_agent_card,
    session_dispatcher,
)
from msa_toolguard.approval import ApprovalRequest


class SecurityAndHardeningTest(unittest.TestCase):
    def test_session_preserves_guardrail_error_and_releases_budget_when_breaker_or_listener_fails(self) -> None:
        observed = []

        class FailingReleaseBreaker:
            def try_acquire_permission(self, scope_key: str, tool_name: str, policy: CircuitBreakerPolicy) -> CircuitBreakerDecision:
                return CircuitBreakerDecision.allow(CircuitBreakerState.HALF_OPEN)

            def record_success(self, scope_key: str, tool_name: str) -> None:
                pass

            def record_failure(self, scope_key: str, tool_name: str, policy: CircuitBreakerPolicy) -> None:
                raise AssertionError("record_failure must not run on guardrail denial")

            def release_permission(self, scope_key: str, tool_name: str) -> None:
                raise RuntimeError("breaker release failure")

            def state_of(self, scope_key: str, tool_name: str) -> CircuitBreakerState:
                return CircuitBreakerState.HALF_OPEN

        def broken_listener(event) -> None:
            observed.append(event)
            raise RuntimeError("listener failure")

        session = ToolSession(
            max_access_level=AccessLevel.MUTATING,
            max_total_calls=1,
            circuit_breaker=FailingReleaseBreaker(),
            listeners=[broken_listener],
        )
        session.register_tool(
            ToolPolicy(
                name="guarded_mutation",
                access_level=AccessLevel.MUTATING,
                max_calls=1,
                require_approval=True,
                circuit_breaker=CircuitBreakerPolicy(failure_threshold=2, open_duration_ms=10_000),
            ),
            lambda args: ToolExecutionOutcome.completed({"ok": True}),
        )

        with self.assertRaises(GuardrailError) as ctx:
            session.execute("guarded_mutation", {"amount": 10}, request_id="req-1")
        self.assertEqual(ViolationCode.APPROVAL_REQUIRED, ctx.exception.violation.code)
        self.assertEqual(0, session.total_call_count)
        self.assertEqual(1, len(observed))
        self.assertEqual(ViolationCode.APPROVAL_REQUIRED, observed[0].violation_code)

    def test_session_preserves_handler_error_and_never_records_failure_after_success(self) -> None:
        record_failure_calls = {"count": 0}
        observed = []

        class FlakyBreaker:
            def try_acquire_permission(self, scope_key: str, tool_name: str, policy: CircuitBreakerPolicy) -> CircuitBreakerDecision:
                return CircuitBreakerDecision.allow(CircuitBreakerState.CLOSED)

            def record_success(self, scope_key: str, tool_name: str) -> None:
                raise RuntimeError("breaker record_success failure")

            def record_failure(self, scope_key: str, tool_name: str, policy: CircuitBreakerPolicy) -> None:
                record_failure_calls["count"] += 1
                raise RuntimeError("breaker record_failure failure")

            def release_permission(self, scope_key: str, tool_name: str) -> None:
                pass

            def state_of(self, scope_key: str, tool_name: str) -> CircuitBreakerState:
                return CircuitBreakerState.CLOSED

        policy = ToolPolicy(
            name="flaky_tool",
            max_calls=5,
            circuit_breaker=CircuitBreakerPolicy(failure_threshold=2, open_duration_ms=10_000),
        )

        crash_session = ToolSession(circuit_breaker=FlakyBreaker(), listeners=[observed.append])
        crash_session.register_tool(policy, lambda args: (_ for _ in ()).throw(ValueError("downstream boom")))
        with self.assertRaisesRegex(ValueError, "downstream boom"):
            crash_session.execute("flaky_tool", {})
        self.assertEqual(1, record_failure_calls["count"])
        self.assertEqual(1, len(observed))

        record_failure_calls["count"] = 0
        ok_session = ToolSession(circuit_breaker=FlakyBreaker())
        ok_session.register_tool(policy, lambda args: ToolExecutionOutcome.completed({"ok": True}))
        with self.assertRaisesRegex(RuntimeError, "breaker record_success failure"):
            ok_session.execute("flaky_tool", {})
        self.assertEqual(0, record_failure_calls["count"])

    def test_output_verifier_detects_secret_patterns_in_dict_keys_without_echoing_secret(self) -> None:
        ledger = EvidenceLedger()
        rec = ledger.record("E", "get_info", ToolExecutionStatus.COMPLETED, None, {"ok": True})
        verifier = OutputVerifier(forbid_default_secrets=True)

        root_secret = "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig123"
        root_res = verifier.verify(
            AgentOutput(conclusion="done", cited_evidence_ids=(rec.evidence_id,), attributes={root_secret: True}),
            ledger,
        )
        self.assertFalse(root_res.verified)
        self.assertEqual("SECRET_LEAK_DETECTED", root_res.failures[0].code)
        self.assertIn("attributes.<key>", root_res.failures[0].message)
        self.assertNotIn("eyJhbGci", root_res.failures[0].message)

        nested_secret = "sk-live-secret1234567890abcd"
        nested_res = verifier.verify(
            AgentOutput(
                conclusion="done",
                cited_evidence_ids=(rec.evidence_id,),
                attributes={"nested": {nested_secret: "ok"}},
            ),
            ledger,
        )
        self.assertFalse(nested_res.verified)
        self.assertEqual("SECRET_LEAK_DETECTED", nested_res.failures[0].code)
        self.assertIn("attributes.nested.<key>", nested_res.failures[0].message)
        self.assertNotIn("sk-live-secret", nested_res.failures[0].message)

    def test_tool_policy_from_contract_dict_rejects_unexpected_fields(self) -> None:
        with self.assertRaisesRegex(ValueError, "requireAproval"):
            ToolPolicy.from_contract_dict(
                {
                    "name": "refund_order",
                    "accessLevel": "MUTATING",
                    "maxCalls": 1,
                    "requireAproval": True,
                }
            )

    def test_audit_and_vcr_bound_deep_nesting_and_vcr_rejects_non_boolean_replayed(self) -> None:
        deep: dict = {}
        cursor = deep
        for _ in range(70):
            nxt: dict = {}
            cursor["level"] = nxt
            cursor = nxt
        cursor["leaf"] = "hidden-deep"

        redacted = AuditLogFormatter().redact(deep)
        rendered = json.dumps(redacted)
        self.assertNotIn("hidden-deep", rendered)
        self.assertIn("[REDACTED]", rendered)

        recorder = ToolTranscriptRecorder()
        wrapped = recorder.record("deep_tool", lambda args: ToolExecutionOutcome.completed(deep))
        wrapped({})
        cassette_json = recorder.to_json()
        self.assertNotIn("hidden-deep", cassette_json)
        self.assertIn("[REDACTED]", cassette_json)

        bad_replayed = json.dumps(
            {
                "version": 1,
                "entries": [
                    {
                        "toolName": "t",
                        "arguments": {},
                        "outcome": {"status": "COMPLETED", "replayed": "yes", "facts": {}},
                    }
                ],
            }
        )
        with self.assertRaisesRegex(ValueError, "outcome.replayed"):
            ToolTranscriptRecorder.from_json(bad_replayed)

    def test_approval_gates_reject_blank_approver_and_deduplicate_concurrent_auto_pending(self) -> None:
        mem_gate = InMemoryApprovalGate(auto_pending_ticket_ttl_seconds=60.0)
        with self.assertRaises(ValueError):
            mem_gate.grant_by_digest("s1", "tool_a", "d1", "   ", 60.0)

        req = ApprovalRequest(
            session_id="sess-1",
            scope_key="s1",
            tool_name="tool_a",
            request_id="req-1",
            payload_digest="d1",
            arguments={"x": 1},
        )
        barrier = Barrier(8)
        with ThreadPoolExecutor(max_workers=8) as pool:
            decisions = list(pool.map(lambda _: (barrier.wait(), mem_gate.check(req))[1], range(8)))
        ticket_ids = {d.approval_id for d in decisions}
        self.assertEqual(1, len(ticket_ids))
        ticket_id = next(iter(ticket_ids))
        assert ticket_id is not None
        with self.assertRaises(ValueError):
            mem_gate.approve_ticket(ticket_id, "", 60.0)
        with self.assertRaises(ValueError):
            mem_gate.reject_ticket(ticket_id, "  ", "nope")

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "approvals.db"
            with SQLiteApprovalGate(db_path, auto_pending_ticket_ttl_seconds=60.0) as sql_gate:
                with self.assertRaises(ValueError):
                    sql_gate.grant_by_digest("s1", "tool_a", "d1", " ", 60.0)

                sql_barrier = Barrier(8)
                with ThreadPoolExecutor(max_workers=8) as pool:
                    sql_decisions = list(
                        pool.map(lambda _: (sql_barrier.wait(), sql_gate.check(req))[1], range(8))
                    )
                sql_ids = {d.approval_id for d in sql_decisions}
                self.assertEqual(1, len(sql_ids))
                sql_id = next(iter(sql_ids))
                assert sql_id is not None
                with self.assertRaises(ValueError):
                    sql_gate.approve_ticket(sql_id, "  ", 60.0)
                with self.assertRaises(ValueError):
                    sql_gate.reject_ticket(sql_id, "", "nope")

    def test_mcp_and_a2a_reject_empty_origin_header_and_mcp_rejects_non_string_request_id(self) -> None:
        session = ToolSession(max_access_level=AccessLevel.MUTATING)
        session.register_tool(
            ToolPolicy(name="do_work", access_level=AccessLevel.MUTATING, max_calls=3),
            lambda args: ToolExecutionOutcome.completed({"ok": True}),
        )
        dispatcher = session_dispatcher(session)
        bad_req_id = dispatcher("do_work", {"requestId": 12345})
        self.assertEqual("POLICY_DENIED", bad_req_id["code"])
        self.assertIn("requestId", bad_req_id["error"])

        with LoopbackMcpServer.for_session(session) as mcp_server:
            conn = http.client.HTTPConnection("127.0.0.1", mcp_server.port, timeout=3)
            try:
                conn.request(
                    "POST",
                    "/mcp",
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8"),
                    {
                        "Content-Type": "application/json",
                        "Authorization": f"Bearer {mcp_server.secret}",
                        "Origin": "",
                    },
                )
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(403, resp.status)
            finally:
                conn.close()

        token = "hardening-a2a-shared-token-1234567890"
        a2a_server = LoopbackA2AServer(
            0,
            token,
            card_supplier=lambda port: build_agent_card(
                name="Test",
                description="Test",
                port=port,
                skill_id="s1",
                skill_name="S1",
            ),
            task_lookup=lambda task_id: None,
            message_handler=lambda payload: {"id": str(uuid4())},
        )
        thread = Thread(target=a2a_server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(a2a_server.server_close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(a2a_server.shutdown)

        conn = http.client.HTTPConnection("127.0.0.1", a2a_server.server_port, timeout=3)
        try:
            conn.request(
                "GET",
                f"/tasks/{uuid4()}",
                headers={
                    "Authorization": f"Bearer {token}",
                    "A2A-Version": A2A_VERSION,
                    "Origin": "",
                },
            )
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(401, resp.status)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
