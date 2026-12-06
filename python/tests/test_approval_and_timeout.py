"""Human-in-the-Loop approval gate, execution timeout, and session deadline tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import time
import unittest

from msa_toolguard import (
    AccessLevel,
    ApprovalDecision,
    AuditLogFormatter,
    AuditTrailListener,
    GuardrailError,
    InMemoryApprovalGate,
    InMemoryToolExecutionStore,
    ToolExecutionOutcome,
    ToolExecutionStatus,
    ToolPolicy,
    ToolSession,
    UncertainExecutionError,
    ViolationCode,
)

CONTRACTS_DIR = Path(__file__).resolve().parents[2] / "contracts"


class ApprovalAndTimeoutTest(unittest.TestCase):
    def test_fail_closed_payload_digest_binding_single_use_and_idempotent_retry(self) -> None:
        now = [datetime(2026, 11, 22, 0, 0, 0, tzinfo=timezone.utc)]
        gate = InMemoryApprovalGate(clock=lambda: now[0])
        calls = 0

        policy = ToolPolicy(
            name="refund_payment",
            access_level=AccessLevel.MUTATING,
            max_calls=5,
            bound_parameters=("accountId",),
            require_approval=True,
        )

        fail_closed = ToolSession(
            scope_key="acct-py-7",
            max_access_level=AccessLevel.MUTATING,
            bound_parameters={"accountId": 7},
        )
        fail_closed.register_tool(policy, lambda args: ToolExecutionOutcome.completed({"refunded": True}))
        with self.assertRaises(GuardrailError) as denied_default:
            fail_closed.execute("refund_payment", {"amount": 500}, request_id="req-0")
        self.assertEqual(ViolationCode.APPROVAL_REQUIRED, denied_default.exception.violation.code)
        self.assertIn("payloadDigest=", denied_default.exception.violation.repair_hint)
        self.assertEqual(0, fail_closed.total_call_count)

        def refund_handler(args: dict) -> ToolExecutionOutcome:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise UncertainExecutionError("gateway timeout")
            return ToolExecutionOutcome.completed({"amount": args["amount"], "refunded": True})

        session = ToolSession(
            scope_key="acct-py-7",
            max_access_level=AccessLevel.MUTATING,
            bound_parameters={"accountId": 7},
            approval_gate=gate,
            clock=lambda: now[0],
        )
        session.register_tool(policy, refund_handler)

        approval_id = gate.grant("acct-py-7", "refund_payment", {"accountId": 7, "amount": 500}, "ops", 300.0)
        self.assertTrue(approval_id.startswith("apr-"))

        with self.assertRaises(GuardrailError) as tampered:
            session.execute("refund_payment", {"amount": 99999}, request_id="req-1")
        self.assertEqual(ViolationCode.APPROVAL_REQUIRED, tampered.exception.violation.code)
        self.assertEqual(0, calls)

        pending = session.execute("refund_payment", {"amount": 500}, request_id="req-1")
        self.assertEqual(ToolExecutionStatus.PENDING, pending.status)

        completed = session.execute("refund_payment", {"amount": 500}, request_id="req-1")
        self.assertEqual(ToolExecutionStatus.COMPLETED, completed.status)
        self.assertEqual(2, calls)

        with self.assertRaises(GuardrailError) as reused:
            session.execute("refund_payment", {"amount": 500}, request_id="req-2")
        self.assertEqual(ViolationCode.APPROVAL_REQUIRED, reused.exception.violation.code)

        exp_id = gate.grant("acct-py-7", "refund_payment", {"accountId": 7, "amount": 300}, "ops", 10.0)
        now[0] += timedelta(seconds=11)
        with self.assertRaises(GuardrailError):
            session.execute("refund_payment", {"amount": 300}, request_id="req-exp")
        self.assertTrue(gate.revoke(exp_id))
        self.assertFalse(gate.revoke(exp_id))

        rev_id = gate.grant("acct-py-7", "refund_payment", {"accountId": 7, "amount": 200}, "ops", 300.0)
        self.assertTrue(gate.revoke(rev_id))
        with self.assertRaises(GuardrailError):
            session.execute("refund_payment", {"amount": 200}, request_id="req-rev")

    def test_conditional_approval_predicate_and_pending_ticket_hint(self) -> None:
        class TicketGate:
            def check(self, request):
                return ApprovalDecision.pending_approval("ticket-99", "Needs finance approval")

        policy = ToolPolicy(
            name="dispose_stock",
            access_level=AccessLevel.MUTATING,
            max_calls=5,
            approval_predicate=lambda _tool, args: int(args.get("qty", 0)) >= 50,
        )
        session = ToolSession(max_access_level=AccessLevel.MUTATING, approval_gate=TicketGate())
        session.register_tool(policy, lambda args: ToolExecutionOutcome.completed({"qty": args["qty"]}))

        small = session.execute("dispose_stock", {"qty": 10}, request_id="req-small")
        self.assertEqual(ToolExecutionStatus.COMPLETED, small.status)

        with self.assertRaises(GuardrailError) as ctx:
            session.execute("dispose_stock", {"qty": 100}, request_id="req-large")
        self.assertEqual(ViolationCode.APPROVAL_REQUIRED, ctx.exception.violation.code)
        self.assertIn("ticket-99", ctx.exception.violation.repair_hint)
        self.assertIn("payloadDigest=", ctx.exception.violation.repair_hint)

    def test_execution_timeout_converts_hung_call_to_pending_and_recovers_on_retry(self) -> None:
        store = InMemoryToolExecutionStore()
        calls = 0

        def slow_handler(args: dict) -> ToolExecutionOutcome:
            nonlocal calls
            calls += 1
            if calls == 1:
                time.sleep(1.5)
                return ToolExecutionOutcome.completed({"late": True})
            return ToolExecutionOutcome.completed({"recovered": True})

        session = ToolSession(max_access_level=AccessLevel.MUTATING, execution_store=store)
        session.register_tool(
            ToolPolicy(
                name="slow_downstream",
                access_level=AccessLevel.MUTATING,
                max_calls=5,
                execution_timeout_ms=80,
            ),
            slow_handler,
        )

        started = time.monotonic()
        pending = session.execute("slow_downstream", {"id": 1}, request_id="req-slow-py")
        elapsed = time.monotonic() - started
        self.assertEqual(ToolExecutionStatus.PENDING, pending.status)
        self.assertIn("exceeded execution timeout", pending.message or "")
        self.assertEqual("E1", pending.evidence_id)
        self.assertLess(elapsed, 0.8)

        recovered = session.execute("slow_downstream", {"id": 1}, request_id="req-slow-py")
        self.assertEqual(ToolExecutionStatus.COMPLETED, recovered.status)
        self.assertTrue(recovered.facts["recovered"])

    def test_session_timeout_and_contract_schema_alignment(self) -> None:
        now = [datetime(2026, 11, 22, 1, 0, 0, tzinfo=timezone.utc)]
        audit = AuditTrailListener(AuditLogFormatter(), clock=lambda: now[0])
        policy = ToolPolicy(
            name="high_risk_write",
            access_level=AccessLevel.MUTATING,
            max_calls=3,
            require_approval=True,
            execution_timeout_ms=2500,
        )

        policy_schema = json.loads((CONTRACTS_DIR / "tool-policy-v1.schema.json").read_text(encoding="utf-8"))
        policy_dict = policy.to_contract_dict()
        self.assertTrue(set(policy_dict).issubset(policy_schema["properties"]))
        self.assertTrue(policy_dict["requireApproval"])
        self.assertEqual(2500, policy_dict["executionTimeoutMs"])
        self.assertEqual(policy, ToolPolicy.from_contract_dict(policy_dict))

        session = ToolSession(
            session_id="sess-py-deadline",
            max_access_level=AccessLevel.MUTATING,
            session_timeout_seconds=5.0,
            clock=lambda: now[0],
            listeners=[audit],
        )
        session.register_tool(policy, lambda args: ToolExecutionOutcome.completed({"ok": True}))

        with self.assertRaises(GuardrailError):
            session.execute("high_risk_write", {}, request_id="req-1")

        now[0] += timedelta(seconds=6)
        with self.assertRaises(GuardrailError) as timeout_ctx:
            session.execute("high_risk_write", {}, request_id="req-1")
        self.assertEqual(ViolationCode.SESSION_TIMEOUT, timeout_ctx.exception.violation.code)

        audit_schema = json.loads((CONTRACTS_DIR / "audit-event-v1.schema.json").read_text(encoding="utf-8"))
        violation_enum = audit_schema["properties"]["violationCode"]["enum"]
        lines = [json.loads(line) for line in audit.to_json_lines()]
        self.assertEqual(["APPROVAL_REQUIRED", "SESSION_TIMEOUT"], [line["violationCode"] for line in lines])
        for line in lines:
            self.assertIn(line["violationCode"], violation_enum)

    def test_preserves_single_use_grant_on_budget_exceeded_and_replays_completed_without_reapproval(self) -> None:
        now = [datetime(2026, 12, 3, 0, 0, 0, tzinfo=timezone.utc)]
        store = InMemoryToolExecutionStore(entry_ttl_seconds=3600.0)
        gate = InMemoryApprovalGate(clock=lambda: now[0])
        calls = 0

        read_policy = ToolPolicy(name="read_item", access_level=AccessLevel.READ_ONLY, max_calls=5)
        approve_policy = ToolPolicy(
            name="refund_payment",
            access_level=AccessLevel.MUTATING,
            max_calls=5,
            bound_parameters=("accountId",),
            require_approval=True,
        )

        gate.grant("acct-py-b", "refund_payment", {"accountId": 7, "amount": 500}, "ops", 300.0)

        exhausted = ToolSession(
            scope_key="acct-py-b",
            max_access_level=AccessLevel.MUTATING,
            max_total_calls=1,
            bound_parameters={"accountId": 7},
            execution_store=store,
            approval_gate=gate,
            clock=lambda: now[0],
        )
        exhausted.register_tool(read_policy, lambda args: ToolExecutionOutcome.completed({"ok": True}))

        def do_refund(args: dict) -> ToolExecutionOutcome:
            nonlocal calls
            calls += 1
            return ToolExecutionOutcome.completed({"refunded": True, "amount": args["amount"]})

        exhausted.register_tool(approve_policy, do_refund)
        exhausted.execute("read_item", {})
        with self.assertRaises(GuardrailError) as budget_ctx:
            exhausted.execute("refund_payment", {"amount": 500}, request_id="req-py-b-1")
        self.assertEqual(ViolationCode.CALL_BUDGET_EXCEEDED, budget_ctx.exception.violation.code)
        self.assertEqual(0, calls)

        active = ToolSession(
            scope_key="acct-py-b",
            max_access_level=AccessLevel.MUTATING,
            bound_parameters={"accountId": 7},
            execution_store=store,
            approval_gate=gate,
            clock=lambda: now[0],
        )
        active.register_tool(approve_policy, do_refund)
        first = active.execute("refund_payment", {"amount": 500}, request_id="req-py-b-1")
        self.assertEqual(ToolExecutionStatus.COMPLETED, first.status)
        self.assertFalse(first.replayed)
        self.assertEqual(1, calls)

        now[0] += timedelta(minutes=10)

        restarted = ToolSession(
            scope_key="acct-py-b",
            max_access_level=AccessLevel.MUTATING,
            bound_parameters={"accountId": 7},
            execution_store=store,
            clock=lambda: now[0],
        )
        restarted.register_tool(
            approve_policy,
            lambda args: (_ for _ in ()).throw(AssertionError("must not invoke downstream on completed replay")),
        )

        with self.assertRaises(GuardrailError) as conflict_ctx:
            restarted.execute("refund_payment", {"amount": 999}, request_id="req-py-b-1")
        self.assertEqual(ViolationCode.IDEMPOTENCY_CONFLICT, conflict_ctx.exception.violation.code)
        self.assertEqual(0, restarted.total_call_count)

        replayed = restarted.execute("refund_payment", {"amount": 500}, request_id="req-py-b-1")
        self.assertTrue(replayed.replayed)
        self.assertEqual(ToolExecutionStatus.COMPLETED, replayed.status)
        self.assertEqual(500, replayed.facts["amount"])
        self.assertTrue(restarted.evidence_ledger.has_completed_tool("refund_payment"))

        with self.assertRaises(GuardrailError) as new_req_ctx:
            restarted.execute("refund_payment", {"amount": 500}, request_id="req-py-b-2")
        self.assertEqual(ViolationCode.APPROVAL_REQUIRED, new_req_ctx.exception.violation.code)

    def test_in_memory_approval_gate_capacity_bounds_and_pruning(self) -> None:
        now = [datetime(2026, 12, 3, 1, 0, 0, tzinfo=timezone.utc)]
        with self.assertRaises(ValueError):
            InMemoryApprovalGate(clock=lambda: now[0], max_grants=0)

        gate = InMemoryApprovalGate(clock=lambda: now[0], max_grants=2)
        g1 = gate.grant("s", "t", {"k": 1}, "ops", 10.0)
        g2 = gate.grant("s", "t", {"k": 2}, "ops", 300.0)
        self.assertEqual(2, gate.size())

        now[0] += timedelta(seconds=11)
        self.assertEqual(1, gate.prune_expired())
        self.assertEqual(1, gate.size())
        self.assertFalse(gate.revoke(g1))

        gate.grant("s", "t", {"k": 3}, "ops", 300.0)
        from msa_toolguard import ApprovalRequest, canonical_sha256

        self.assertTrue(
            gate.check(ApprovalRequest("s1", "s", "t", "r2", canonical_sha256({"k": 2}), {"k": 2})).approved
        )
        gate.grant("s", "t", {"k": 4}, "ops", 300.0)
        self.assertEqual(2, gate.size())
        self.assertFalse(gate.revoke(g2))

        gate.grant("s", "t", {"k": 5}, "ops", 300.0)
        gate.grant("s", "t", {"k": 6}, "ops", 300.0)
        self.assertEqual(2, gate.size())

    def test_in_memory_approval_gate_hitl_ticket_workflow_and_secret_redaction(self) -> None:
        from msa_toolguard import ApprovalRequest, ApprovalTicketStatus, canonical_sha256

        now = [datetime(2026, 12, 6, 0, 0, 0, tzinfo=timezone.utc)]
        gate = InMemoryApprovalGate(clock=lambda: now[0], auto_pending_ticket_ttl_seconds=600.0)
        policy = ToolPolicy(name="refund_payment", access_level=AccessLevel.MUTATING, max_calls=5, require_approval=True)
        session = ToolSession(
            scope_key="acct-py-t",
            max_access_level=AccessLevel.MUTATING,
            approval_gate=gate,
            clock=lambda: now[0],
        )
        session.register_tool(policy, lambda args: ToolExecutionOutcome.completed({"amount": args["amount"]}))

        args = {"amount": 500, "authorization": "Bearer py-secret"}
        with self.assertRaises(GuardrailError) as b1:
            session.execute("refund_payment", args, request_id="req-t1")
        self.assertEqual(ViolationCode.APPROVAL_REQUIRED, b1.exception.violation.code)

        pending = gate.list_pending("acct-py-t")
        self.assertEqual(1, len(pending))
        ticket = pending[0]
        self.assertEqual(ApprovalTicketStatus.PENDING, ticket.status)
        self.assertEqual("[REDACTED]", ticket.arguments["authorization"])
        self.assertIn(ticket.approval_id, b1.exception.violation.repair_hint)

        with self.assertRaises(GuardrailError) as b2:
            session.execute("refund_payment", args, request_id="req-t1")
        self.assertIn(ticket.approval_id, b2.exception.violation.repair_hint)
        self.assertEqual(1, len(gate.list_pending()))

        approved = gate.approve_ticket(ticket.approval_id, "ops-py", 300.0)
        self.assertEqual(ApprovalTicketStatus.APPROVED, approved.status)
        self.assertEqual(0, len(gate.list_pending("acct-py-t")))

        done = session.execute("refund_payment", args, request_id="req-t1")
        self.assertEqual(ToolExecutionStatus.COMPLETED, done.status)
        found = gate.find_ticket(ticket.approval_id)
        self.assertIsNotNone(found)
        assert found is not None
        self.assertEqual(ApprovalTicketStatus.CONSUMED, found.status)

        to_reject = gate.request_approval(
            ApprovalRequest("s", "acct-py-t", "refund_payment", "req-t2", canonical_sha256({"amount": 900}), {"amount": 900}),
            600.0,
        )
        rejected = gate.reject_ticket(to_reject.approval_id, "sec-py", "denied")
        self.assertEqual(ApprovalTicketStatus.REJECTED, rejected.status)
        self.assertFalse(gate.revoke(to_reject.approval_id))

        now[0] += timedelta(hours=1)
        purged = gate.purge_inactive_before(now[0])
        self.assertEqual(2, purged)


if __name__ == "__main__":
    unittest.main()
