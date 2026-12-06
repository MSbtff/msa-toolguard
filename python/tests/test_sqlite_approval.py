"""Durable SQLiteApprovalGate HITL ticket workflow, restart persistence, and concurrency tests."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest

from msa_toolguard import (
    AccessLevel,
    ApprovalRequest,
    ApprovalTicketStatus,
    GuardrailError,
    SQLiteApprovalGate,
    ToolExecutionOutcome,
    ToolExecutionStatus,
    ToolPolicy,
    ToolSession,
    UncertainExecutionError,
    ViolationCode,
    canonical_sha256,
)


class SQLiteApprovalGateTest(unittest.TestCase):
    def test_persists_tickets_across_restarts_redacts_secrets_and_purges(self) -> None:
        with TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "approvals.db"
            now_ms = [int(datetime(2026, 12, 6, 0, 0, 0, tzinfo=timezone.utc).timestamp() * 1000)]

            gate1 = SQLiteApprovalGate(
                db_path,
                auto_pending_ticket_ttl_seconds=600.0,
                clock_ms=lambda: now_ms[0],
            )
            gate1.initialize_schema()

            policy = ToolPolicy(
                name="refund_payment",
                access_level=AccessLevel.MUTATING,
                max_calls=5,
                require_approval=True,
            )
            calls = 0

            def handler(args: dict) -> ToolExecutionOutcome:
                nonlocal calls
                calls += 1
                if calls == 1:
                    raise UncertainExecutionError("gateway timeout")
                return ToolExecutionOutcome.completed({"amount": args["amount"]})

            session = ToolSession(
                scope_key="acct-sq-apr",
                max_access_level=AccessLevel.MUTATING,
                approval_gate=gate1,
            )
            session.register_tool(policy, handler)

            args = {"amount": 500, "api_key": "sqlite-secret"}
            with self.assertRaises(GuardrailError) as b1:
                session.execute("refund_payment", args, request_id="req-sq-1")
            self.assertEqual(ViolationCode.APPROVAL_REQUIRED, b1.exception.violation.code)

            gate2 = SQLiteApprovalGate(
                db_path,
                initialize_schema=False,
                auto_pending_ticket_ttl_seconds=600.0,
                clock_ms=lambda: now_ms[0],
            )
            pending = gate2.list_pending("acct-sq-apr")
            self.assertEqual(1, len(pending))
            ticket = pending[0]
            self.assertEqual(ApprovalTicketStatus.PENDING, ticket.status)
            self.assertEqual("[REDACTED]", ticket.arguments["api_key"])
            self.assertIn(ticket.approval_id, b1.exception.violation.repair_hint)

            approved = gate2.approve_ticket(ticket.approval_id, "ops-sqlite", 300.0)
            self.assertEqual(ApprovalTicketStatus.APPROVED, approved.status)
            self.assertEqual(0, len(gate2.list_pending("acct-sq-apr")))

            first = session.execute("refund_payment", args, request_id="req-sq-1")
            self.assertEqual(ToolExecutionStatus.PENDING, first.status)
            second = session.execute("refund_payment", args, request_id="req-sq-1")
            self.assertEqual(ToolExecutionStatus.COMPLETED, second.status)
            self.assertEqual(2, calls)

            found = gate2.find_ticket(ticket.approval_id)
            assert found is not None
            self.assertEqual(ApprovalTicketStatus.CONSUMED, found.status)

            with self.assertRaises(GuardrailError):
                session.execute("refund_payment", args, request_id="req-sq-2")
            next_pending = gate2.list_pending("acct-sq-apr")
            self.assertEqual(1, len(next_pending))
            rejected = gate2.reject_ticket(next_pending[0].approval_id, "sec-sq", "blocked")
            self.assertEqual(ApprovalTicketStatus.REJECTED, rejected.status)
            self.assertFalse(gate2.revoke(rejected.approval_id))

            now_ms[0] += 3_600_000
            purged = gate2.purge_inactive_before(now_ms[0])
            self.assertEqual(2, purged)
            self.assertIsNone(gate2.find_ticket(ticket.approval_id))

    def test_in_memory_sqlite_approval_gate_and_16_thread_atomic_single_use(self) -> None:
        with self.assertRaises(ValueError):
            SQLiteApprovalGate(":memory:", table_name="bad; DROP TABLE x")
        with self.assertRaises(ValueError):
            SQLiteApprovalGate(":memory:", lock_timeout_seconds=0)

        with SQLiteApprovalGate(":memory:", auto_pending_ticket_ttl_seconds=300.0) as mem_gate:
            digest = canonical_sha256({"qty": 7})
            req = ApprovalRequest("s", "acct-mem", "dispose", "r1", digest, {"qty": 7})
            d1 = mem_gate.check(req)
            self.assertFalse(d1.approved)
            assert d1.approval_id is not None
            mem_gate.approve_ticket(d1.approval_id, "ops-mem", 300.0)
            self.assertTrue(mem_gate.check(req).approved)
            self.assertFalse(
                mem_gate.check(ApprovalRequest("s", "acct-mem", "dispose", "r2", digest, {"qty": 7})).approved
            )

        with self.assertRaises(RuntimeError):
            mem_gate.list_pending()

        with TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "race.db"
            gate = SQLiteApprovalGate(db_path)
            args = {"amount": 1000}
            digest = canonical_sha256(args)
            gate.grant_by_digest("acct-race", "refund_payment", digest, "ops", 300.0)

            concurrency = 16
            barrier = Barrier(concurrency)

            def worker(idx: int) -> bool:
                barrier.wait(timeout=10)
                return gate.check(
                    ApprovalRequest(f"s-{idx}", "acct-race", "refund_payment", f"req-{idx}", digest, args)
                ).approved

            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                results = [f.result(timeout=15) for f in [pool.submit(worker, i) for i in range(concurrency)]]

            self.assertEqual(1, sum(1 for r in results if r))
            self.assertEqual(concurrency - 1, sum(1 for r in results if not r))


if __name__ == "__main__":
    unittest.main()
