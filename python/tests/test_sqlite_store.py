"""Durable SQLiteToolExecutionStore restart recovery, purge, concurrency, and lock-timeout tests."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Barrier
import time
import unittest

from msa_toolguard import (
    AccessLevel,
    AgentOutput,
    GuardrailError,
    OutputVerifier,
    SQLiteToolExecutionStore,
    ToolExecutionOutcome,
    ToolExecutionStatus,
    ToolPolicy,
    ToolSession,
    UncertainExecutionError,
    ViolationCode,
)


class SQLiteToolExecutionStoreTest(unittest.TestCase):
    def test_restart_recovery_conflict_replay_ledger_sync_and_purge(self) -> None:
        with TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "nested" / "toolguard.db"
            t0 = datetime(2026, 11, 26, 0, 0, 0, tzinfo=timezone.utc)
            t0_ms = int(t0.timestamp() * 1000)

            retry_policy = ToolPolicy(name="retry_disposal", access_level=AccessLevel.MUTATING, max_calls=5)
            calls = 0

            store1 = SQLiteToolExecutionStore(db_path, clock_ms=lambda: t0_ms)
            store1.initialize_schema()
            s1 = ToolSession(
                scope_key="acct-sqlite-1",
                max_access_level=AccessLevel.MUTATING,
                execution_store=store1,
            )

            def fail_uncertain(_args: dict) -> ToolExecutionOutcome:
                nonlocal calls
                calls += 1
                raise UncertainExecutionError("response dropped")

            s1.register_tool(retry_policy, fail_uncertain)
            pending = s1.execute("retry_disposal", {"qty": 3}, request_id="req-sq-1")
            self.assertEqual(ToolExecutionStatus.PENDING, pending.status)
            self.assertFalse(pending.replayed)
            self.assertEqual(ToolExecutionStatus.PENDING, store1.find("acct-sqlite-1", "retry_disposal", "req-sq-1").status)

            store2 = SQLiteToolExecutionStore(db_path, initialize_schema=False, clock_ms=lambda: t0_ms)
            s2 = ToolSession(
                scope_key="acct-sqlite-1",
                max_access_level=AccessLevel.MUTATING,
                execution_store=store2,
            )

            def succeed(_args: dict) -> ToolExecutionOutcome:
                nonlocal calls
                calls += 1
                return ToolExecutionOutcome.completed({"movementId": 9901, "quantityAfter": 14})

            s2.register_tool(retry_policy, succeed)
            with self.assertRaises(GuardrailError) as conflict:
                s2.execute("retry_disposal", {"qty": 99}, request_id="req-sq-1")
            self.assertEqual(ViolationCode.IDEMPOTENCY_CONFLICT, conflict.exception.violation.code)
            self.assertEqual(0, s2.total_call_count)

            completed = s2.execute("retry_disposal", {"qty": 3}, request_id="req-sq-1")
            self.assertEqual(ToolExecutionStatus.COMPLETED, completed.status)
            self.assertFalse(completed.replayed)
            self.assertEqual(9901, completed.facts["movementId"])
            self.assertEqual(2, calls)

            store3 = SQLiteToolExecutionStore(db_path, clock_ms=lambda: t0_ms)
            s3 = ToolSession(
                scope_key="acct-sqlite-1",
                max_access_level=AccessLevel.MUTATING,
                execution_store=store3,
            )
            s3.register_tool(
                retry_policy,
                lambda _args: (_ for _ in ()).throw(AssertionError("must not invoke downstream on SQLite replay")),
            )
            s3.register_tool(
                ToolPolicy(name="confirm_sqlite", requires=("retry_disposal",), max_calls=1),
                lambda _args: ToolExecutionOutcome.completed({"confirmed": True}),
            )

            replayed = s3.execute("retry_disposal", {"qty": 3}, request_id="req-sq-1")
            self.assertTrue(replayed.replayed)
            self.assertEqual(completed.evidence_id, replayed.evidence_id)
            self.assertTrue(s3.evidence_ledger.has_completed_tool("retry_disposal"))

            confirmed = s3.execute("confirm_sqlite", {})
            vr = OutputVerifier(required_tools=["retry_disposal", "confirm_sqlite"]).verify(
                AgentOutput("confirmed", (replayed.evidence_id or "", confirmed.evidence_id or "")),
                s3.evidence_ledger,
            )
            self.assertTrue(vr.verified)

            store3.execute_idempotent(
                "acct-sqlite-1",
                "retry_disposal",
                "req-sq-rej",
                "digest-rej",
                lambda: ToolExecutionOutcome.rejected("NO_STOCK", "empty", {"available": 0}),
            )
            rej_replay = store3.execute_idempotent(
                "acct-sqlite-1",
                "retry_disposal",
                "req-sq-rej",
                "digest-rej",
                lambda: (_ for _ in ()).throw(AssertionError("rejected should replay")),
            )
            self.assertTrue(rej_replay.replayed)
            self.assertEqual(ToolExecutionStatus.REJECTED, rej_replay.status)
            self.assertEqual("NO_STOCK", rej_replay.rejection_code)

            store3.execute_idempotent(
                "acct-sqlite-1",
                "retry_disposal",
                "req-sq-pend",
                "digest-pend",
                lambda: ToolExecutionOutcome.pending("req-sq-pend", "waiting"),
            )

            purged = store3.purge_terminal_before(t0 + timedelta(hours=1))
            self.assertEqual(2, purged)
            self.assertIsNone(store3.find("acct-sqlite-1", "retry_disposal", "req-sq-1"))
            self.assertIsNone(store3.find("acct-sqlite-1", "retry_disposal", "req-sq-rej"))
            self.assertEqual(
                ToolExecutionStatus.PENDING,
                store3.find("acct-sqlite-1", "retry_disposal", "req-sq-pend").status,
            )

    def test_serializes_16_concurrent_threads_with_zero_duplicate_mutations(self) -> None:
        with TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "concurrent.db"
            store = SQLiteToolExecutionStore(db_path)
            policy = ToolPolicy(name="retry_disposal", access_level=AccessLevel.MUTATING, max_calls=32)
            concurrency = 16
            barrier = Barrier(concurrency)
            executions = [0]

            def worker() -> ToolExecutionOutcome:
                session = ToolSession(
                    scope_key="acct-sq-16",
                    max_access_level=AccessLevel.MUTATING,
                    execution_store=store,
                )

                def handler(_args: dict) -> ToolExecutionOutcome:
                    executions[0] += 1
                    time.sleep(0.05)
                    return ToolExecutionOutcome.completed({"movementId": 1616})

                session.register_tool(policy, handler)
                barrier.wait(timeout=10)
                return session.execute("retry_disposal", {"id": 16}, request_id="req-sq-16")

            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                outcomes = [f.result(timeout=15) for f in [pool.submit(worker) for _ in range(concurrency)]]

            fresh = sum(1 for o in outcomes if not o.replayed)
            replayed = sum(1 for o in outcomes if o.replayed)
            self.assertEqual(1, executions[0])
            self.assertEqual(1, fresh)
            self.assertEqual(concurrency - 1, replayed)

    def test_returns_pending_on_external_lock_timeout_and_rejects_invalid_table_name(self) -> None:
        with self.assertRaises(ValueError):
            SQLiteToolExecutionStore(":memory:", table_name="bad; DROP TABLE x")
        with self.assertRaises(ValueError):
            SQLiteToolExecutionStore(":memory:", lock_timeout_seconds=0)

        with TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "lock_timeout.db"
            store = SQLiteToolExecutionStore(db_path, lock_timeout_seconds=0.1)

            blocker = sqlite3.connect(str(db_path), isolation_level=None)
            try:
                blocker.execute("BEGIN EXCLUSIVE")
                outcome = store.execute_idempotent(
                    "acct-lock",
                    "retry_disposal",
                    "req-lock-1",
                    "digest-lock",
                    lambda: ToolExecutionOutcome.completed({"shouldNotRun": True}),
                )
                self.assertEqual(ToolExecutionStatus.PENDING, outcome.status)
                self.assertIn("Timed out waiting for SQLite execution lock", outcome.message or "")
            finally:
                blocker.execute("ROLLBACK")
                blocker.close()

    def test_in_memory_sqlite_store_persists_across_operations_and_closes_cleanly(self) -> None:
        t0 = datetime(2026, 12, 3, 0, 0, 0, tzinfo=timezone.utc)
        t0_ms = int(t0.timestamp() * 1000)
        with SQLiteToolExecutionStore(":memory:", clock_ms=lambda: t0_ms) as store:
            policy = ToolPolicy(name="retry_disposal", access_level=AccessLevel.MUTATING, max_calls=5)
            calls = 0

            def handler(_args: dict) -> ToolExecutionOutcome:
                nonlocal calls
                calls += 1
                if calls == 1:
                    raise UncertainExecutionError("network drop")
                return ToolExecutionOutcome.completed({"movementId": 701})

            session = ToolSession(
                scope_key="acct-mem",
                max_access_level=AccessLevel.MUTATING,
                execution_store=store,
            )
            session.register_tool(policy, handler)

            pending = session.execute("retry_disposal", {"qty": 2}, request_id="req-mem-1")
            self.assertEqual(ToolExecutionStatus.PENDING, pending.status)

            with self.assertRaises(GuardrailError) as conflict:
                session.execute("retry_disposal", {"qty": 9}, request_id="req-mem-1")
            self.assertEqual(ViolationCode.IDEMPOTENCY_CONFLICT, conflict.exception.violation.code)

            completed = session.execute("retry_disposal", {"qty": 2}, request_id="req-mem-1")
            self.assertEqual(ToolExecutionStatus.COMPLETED, completed.status)
            self.assertFalse(completed.replayed)

            replayed = session.execute("retry_disposal", {"qty": 2}, request_id="req-mem-1")
            self.assertTrue(replayed.replayed)
            self.assertEqual(2, calls)
            self.assertEqual(1, store.purge_terminal_before(t0 + timedelta(hours=1)))
            self.assertIsNone(store.find("acct-mem", "retry_disposal", "req-mem-1"))

        with self.assertRaises(RuntimeError):
            store.find("acct-mem", "retry_disposal", "req-mem-1")

    def test_concurrent_lock_timeout_returns_pending_promptly_for_file_and_memory_stores(self) -> None:
        from threading import Event

        def verify_lock_timeout(store: SQLiteToolExecutionStore) -> None:
            entered = Event()
            release = Event()

            def slow_action() -> ToolExecutionOutcome:
                entered.set()
                release.wait(timeout=3.0)
                return ToolExecutionOutcome.completed({"ok": True})

            with ThreadPoolExecutor(max_workers=2) as pool:
                holder = pool.submit(
                    store.execute_idempotent, "acct-lt", "retry_disposal", "req-a", "d-a", slow_action
                )
                self.assertTrue(entered.wait(timeout=2.0))
                started = time.monotonic()
                waiter = store.execute_idempotent(
                    "acct-lt",
                    "retry_disposal",
                    "req-b",
                    "d-b",
                    lambda: ToolExecutionOutcome.completed({"shouldNotRun": True}),
                )
                elapsed = time.monotonic() - started
                self.assertEqual(ToolExecutionStatus.PENDING, waiter.status)
                self.assertIn("Timed out waiting for SQLite execution lock", waiter.message or "")
                self.assertLess(elapsed, 0.8)
                release.set()
                self.assertEqual(ToolExecutionStatus.COMPLETED, holder.result(timeout=5.0).status)

        with TemporaryDirectory() as tmp:
            verify_lock_timeout(SQLiteToolExecutionStore(Path(tmp) / "file_lt.db", lock_timeout_seconds=0.1))
        with SQLiteToolExecutionStore(":memory:", lock_timeout_seconds=0.1) as mem_store:
            verify_lock_timeout(mem_store)

    def test_replays_completed_execution_after_restart_without_reapproval(self) -> None:
        from msa_toolguard import InMemoryApprovalGate

        with TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "approval_replay.db"
            policy = ToolPolicy(
                name="approve_write",
                access_level=AccessLevel.MUTATING,
                max_calls=5,
                require_approval=True,
            )
            gate = InMemoryApprovalGate()
            gate.grant("acct-sq-apr", "approve_write", {"qty": 4}, "ops", 300.0)

            s1 = ToolSession(
                scope_key="acct-sq-apr",
                max_access_level=AccessLevel.MUTATING,
                execution_store=SQLiteToolExecutionStore(db_path),
                approval_gate=gate,
            )
            s1.register_tool(policy, lambda args: ToolExecutionOutcome.completed({"qty": args["qty"]}))
            first = s1.execute("approve_write", {"qty": 4}, request_id="req-sq-apr-1")
            self.assertEqual(ToolExecutionStatus.COMPLETED, first.status)

            restarted = ToolSession(
                scope_key="acct-sq-apr",
                max_access_level=AccessLevel.MUTATING,
                execution_store=SQLiteToolExecutionStore(db_path, initialize_schema=False),
            )
            restarted.register_tool(
                policy,
                lambda args: (_ for _ in ()).throw(AssertionError("must not invoke downstream on SQLite replay")),
            )
            replayed = restarted.execute("approve_write", {"qty": 4}, request_id="req-sq-apr-1")
            self.assertTrue(replayed.replayed)
            self.assertEqual(ToolExecutionStatus.COMPLETED, replayed.status)
            self.assertTrue(restarted.evidence_ledger.has_completed_tool("approve_write"))


if __name__ == "__main__":
    unittest.main()
