"""Unit tests for sliding-window ToolRateLimiter and 3-state ToolCircuitBreaker."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import threading
import unittest

from msa_toolguard import (
    AccessLevel,
    AuditLogFormatter,
    AuditTrailListener,
    CircuitBreakerDecision,
    CircuitBreakerPolicy,
    CircuitBreakerState,
    GuardrailError,
    InMemoryApprovalGate,
    InMemoryToolCircuitBreaker,
    InMemoryToolRateLimiter,
    RateLimitDecision,
    RateLimitPolicy,
    ToolExecutionOutcome,
    ToolExecutionStatus,
    ToolPolicy,
    ToolSession,
    UncertainExecutionError,
    ViolationCode,
)

CONTRACTS_DIR = Path(__file__).resolve().parents[2] / "contracts"


class MutableClock:
    def __init__(self, start: datetime) -> None:
        self._now = start

    def __call__(self) -> datetime:
        return self._now

    def advance(self, delta: timedelta) -> None:
        self._now = self._now + delta


class ResilienceGuardrailsTest(unittest.TestCase):
    def test_validates_policy_and_store_parameters(self) -> None:
        with self.assertRaises(ValueError):
            RateLimitPolicy(max_calls=0, window_ms=1000)
        with self.assertRaises(ValueError):
            RateLimitPolicy(max_calls=True, window_ms=1000)
        with self.assertRaises(ValueError):
            RateLimitPolicy(max_calls=1, window_ms=0)
        with self.assertRaises(ValueError):
            CircuitBreakerPolicy(failure_threshold=0, open_duration_ms=1000)
        with self.assertRaises(ValueError):
            CircuitBreakerPolicy(failure_threshold=1, open_duration_ms=0)
        with self.assertRaises(ValueError):
            InMemoryToolRateLimiter(max_buckets=0)
        with self.assertRaises(ValueError):
            InMemoryToolCircuitBreaker(max_circuits=0)

        self.assertEqual(0, RateLimitDecision.reject(-5).retry_after_ms)
        self.assertEqual(0, CircuitBreakerDecision.reject(CircuitBreakerState.OPEN, -5).retry_after_ms)

    def test_sliding_window_rate_limiter_window_expiry_scope_isolation_and_eviction(self) -> None:
        clock = MutableClock(datetime(2026, 12, 8, 10, 0, 0, tzinfo=timezone.utc))
        limiter = InMemoryToolRateLimiter(max_buckets=2, clock=clock)
        policy = RateLimitPolicy(max_calls=2, window_ms=10_000)

        d1 = limiter.try_acquire("acct-1", "query_orders", policy)
        self.assertTrue(d1.allowed)
        self.assertEqual(1, d1.remaining)

        clock.advance(timedelta(seconds=4))
        d2 = limiter.try_acquire("acct-1", "query_orders", policy)
        self.assertTrue(d2.allowed)
        self.assertEqual(0, d2.remaining)

        clock.advance(timedelta(seconds=2))
        d3 = limiter.try_acquire("acct-1", "query_orders", policy)
        self.assertFalse(d3.allowed)
        self.assertEqual(4000, d3.retry_after_ms)

        self.assertTrue(limiter.try_acquire("acct-2", "query_orders", policy).allowed)
        self.assertEqual(2, limiter.bucket_count())

        clock.advance(timedelta(seconds=4))
        d4 = limiter.try_acquire("acct-1", "query_orders", policy)
        self.assertTrue(d4.allowed)
        self.assertEqual(0, d4.remaining)

        self.assertTrue(limiter.try_acquire("acct-3", "query_orders", policy).allowed)
        self.assertEqual(2, limiter.bucket_count())

    def test_session_rate_limiter_rolls_back_budget_and_preserves_approval_grant(self) -> None:
        clock = MutableClock(datetime(2026, 12, 8, 10, 0, 0, tzinfo=timezone.utc))
        gate = InMemoryApprovalGate(clock=clock)
        calls = 0

        def charge(args: dict) -> ToolExecutionOutcome:
            nonlocal calls
            calls += 1
            return ToolExecutionOutcome.completed({"charged": args["amount"]})

        session = ToolSession(
            scope_key="acct-rl",
            clock=clock,
            max_access_level=AccessLevel.MUTATING,
            max_total_calls=5,
            approval_gate=gate,
        )
        session.register_tool(
            ToolPolicy(
                name="charge_card",
                access_level=AccessLevel.MUTATING,
                max_calls=2,
                require_approval=True,
                rate_limit=RateLimitPolicy(max_calls=1, window_ms=5000),
            ),
            charge,
        )

        gate.grant("acct-rl", "charge_card", {"amount": 10}, "ops", ttl_seconds=300)
        first = session.execute("charge_card", {"amount": 10}, request_id="req-1")
        self.assertEqual(ToolExecutionStatus.COMPLETED, first.status)

        gate.grant("acct-rl", "charge_card", {"amount": 20}, "ops", ttl_seconds=300)
        with self.assertRaises(GuardrailError) as limited:
            session.execute("charge_card", {"amount": 20}, request_id="req-2")
        self.assertEqual(ViolationCode.RATE_LIMITED, limited.exception.violation.code)
        self.assertIn("5000ms", limited.exception.violation.repair_hint)
        self.assertEqual(1, session.total_call_count)

        clock.advance(timedelta(seconds=5))
        second = session.execute("charge_card", {"amount": 20}, request_id="req-2")
        self.assertEqual(ToolExecutionStatus.COMPLETED, second.status)
        self.assertEqual(2, calls)
        self.assertEqual(2, session.total_call_count)

    def test_circuit_breaker_transitions_and_eviction(self) -> None:
        clock = MutableClock(datetime(2026, 12, 8, 10, 0, 0, tzinfo=timezone.utc))
        breaker = InMemoryToolCircuitBreaker(max_circuits=2, clock=clock)
        policy = CircuitBreakerPolicy(failure_threshold=2, open_duration_ms=10_000)

        self.assertEqual(CircuitBreakerState.CLOSED, breaker.state_of("s1", "t1"))
        breaker.record_success("s1", "unknown")
        breaker.release_permission("s1", "unknown")

        self.assertTrue(breaker.try_acquire_permission("s1", "t1", policy).allowed)
        breaker.record_failure("s1", "t1", policy)
        self.assertEqual(CircuitBreakerState.CLOSED, breaker.state_of("s1", "t1"))

        breaker.record_failure("s1", "t1", policy)
        self.assertEqual(CircuitBreakerState.OPEN, breaker.state_of("s1", "t1"))

        blocked = breaker.try_acquire_permission("s1", "t1", policy)
        self.assertFalse(blocked.allowed)
        self.assertEqual(CircuitBreakerState.OPEN, blocked.state)
        self.assertEqual(10_000, blocked.retry_after_ms)

        clock.advance(timedelta(seconds=10))
        self.assertEqual(CircuitBreakerState.HALF_OPEN, breaker.state_of("s1", "t1"))

        probe = breaker.try_acquire_permission("s1", "t1", policy)
        self.assertTrue(probe.allowed)
        self.assertEqual(CircuitBreakerState.HALF_OPEN, probe.state)

        while_probe = breaker.try_acquire_permission("s1", "t1", policy)
        self.assertFalse(while_probe.allowed)
        self.assertEqual(CircuitBreakerState.HALF_OPEN, while_probe.state)
        self.assertEqual(100, while_probe.retry_after_ms)

        breaker.release_permission("s1", "t1")
        self.assertTrue(breaker.try_acquire_permission("s1", "t1", policy).allowed)

        breaker.record_failure("s1", "t1", policy)
        self.assertEqual(CircuitBreakerState.OPEN, breaker.state_of("s1", "t1"))

        clock.advance(timedelta(seconds=10))
        self.assertTrue(breaker.try_acquire_permission("s1", "t1", policy).allowed)
        breaker.record_success("s1", "t1")
        self.assertEqual(CircuitBreakerState.CLOSED, breaker.state_of("s1", "t1"))

        breaker.record_failure("s1", "t1", policy)
        breaker.record_failure("s1", "t1", policy)
        self.assertTrue(breaker.try_acquire_permission("s2", "t2", policy).allowed)
        self.assertTrue(breaker.try_acquire_permission("s3", "t3", policy).allowed)
        self.assertEqual(2, breaker.circuit_count())
        self.assertEqual(CircuitBreakerState.OPEN, breaker.state_of("s1", "t1"))

        breaker.record_failure("s3", "t3", policy)
        breaker.record_failure("s3", "t3", policy)
        self.assertTrue(breaker.try_acquire_permission("s4", "t4", policy).allowed)
        self.assertEqual(2, breaker.circuit_count())

    def test_session_circuit_breaker_handles_pending_exceptions_rejected_replay_and_concurrency(self) -> None:
        clock = MutableClock(datetime(2026, 12, 8, 10, 0, 0, tzinfo=timezone.utc))
        breaker = InMemoryToolCircuitBreaker(clock=clock)
        limiter = InMemoryToolRateLimiter(clock=clock)
        gate = InMemoryApprovalGate(clock=clock)
        mode = {"value": 0}

        def sync_inventory(args: dict) -> ToolExecutionOutcome:
            m = mode["value"]
            if m == 0:
                return ToolExecutionOutcome.completed({"synced": True})
            if m == 1:
                return ToolExecutionOutcome.rejected("INSUFFICIENT_STOCK", "out of stock", {})
            if m == 2:
                raise UncertainExecutionError("upstream socket closed")
            raise RuntimeError("downstream 503")

        session = ToolSession(
            scope_key="acct-cb",
            clock=clock,
            max_access_level=AccessLevel.MUTATING,
            max_total_calls=20,
            approval_gate=gate,
            rate_limiter=limiter,
            circuit_breaker=breaker,
        )
        session.register_tool(
            ToolPolicy(
                name="sync_inventory",
                access_level=AccessLevel.MUTATING,
                max_calls=15,
                require_approval=True,
                rate_limit=RateLimitPolicy(max_calls=10, window_ms=60_000),
                circuit_breaker=CircuitBreakerPolicy(failure_threshold=2, open_duration_ms=15_000),
            ),
            sync_inventory,
        )

        gate.grant("acct-cb", "sync_inventory", {"sku": "A"}, "ops", ttl_seconds=300)
        ok = session.execute("sync_inventory", {"sku": "A"}, request_id="req-ok")
        self.assertEqual(ToolExecutionStatus.COMPLETED, ok.status)

        mode["value"] = 2
        gate.grant("acct-cb", "sync_inventory", {"sku": "B"}, "ops", ttl_seconds=300)
        self.assertEqual(
            ToolExecutionStatus.PENDING,
            session.execute("sync_inventory", {"sku": "B"}, request_id="req-p1").status,
        )
        self.assertEqual(CircuitBreakerState.CLOSED, breaker.state_of("acct-cb", "sync_inventory"))

        mode["value"] = 1
        gate.grant("acct-cb", "sync_inventory", {"sku": "C"}, "ops", ttl_seconds=300)
        self.assertEqual(
            ToolExecutionStatus.REJECTED,
            session.execute("sync_inventory", {"sku": "C"}, request_id="req-r1").status,
        )
        self.assertEqual(CircuitBreakerState.CLOSED, breaker.state_of("acct-cb", "sync_inventory"))

        mode["value"] = 2
        gate.grant("acct-cb", "sync_inventory", {"sku": "D"}, "ops", ttl_seconds=300)
        self.assertEqual(
            ToolExecutionStatus.PENDING,
            session.execute("sync_inventory", {"sku": "D"}, request_id="req-p2").status,
        )

        mode["value"] = 3
        gate.grant("acct-cb", "sync_inventory", {"sku": "E"}, "ops", ttl_seconds=300)
        with self.assertRaises(RuntimeError):
            session.execute("sync_inventory", {"sku": "E"}, request_id="req-e1")
        self.assertEqual(CircuitBreakerState.OPEN, breaker.state_of("acct-cb", "sync_inventory"))

        gate.grant("acct-cb", "sync_inventory", {"sku": "F"}, "ops", ttl_seconds=300)
        calls_before = session.total_call_count
        with self.assertRaises(GuardrailError) as open_ctx:
            session.execute("sync_inventory", {"sku": "F"}, request_id="req-open")
        self.assertEqual(ViolationCode.CIRCUIT_OPEN, open_ctx.exception.violation.code)
        self.assertEqual(calls_before, session.total_call_count)

        replayed = session.execute("sync_inventory", {"sku": "A"}, request_id="req-ok")
        self.assertTrue(replayed.replayed)
        self.assertEqual(ToolExecutionStatus.COMPLETED, replayed.status)

        clock.advance(timedelta(seconds=15))
        with self.assertRaises(GuardrailError) as unapproved_ctx:
            session.execute("sync_inventory", {"sku": "G"}, request_id="req-unapproved")
        self.assertEqual(ViolationCode.APPROVAL_REQUIRED, unapproved_ctx.exception.violation.code)
        self.assertEqual(CircuitBreakerState.HALF_OPEN, breaker.state_of("acct-cb", "sync_inventory"))

        mode["value"] = 0
        recovered = session.execute("sync_inventory", {"sku": "F"}, request_id="req-open")
        self.assertEqual(ToolExecutionStatus.COMPLETED, recovered.status)
        self.assertEqual(CircuitBreakerState.CLOSED, breaker.state_of("acct-cb", "sync_inventory"))

        conc_breaker = InMemoryToolCircuitBreaker(clock=clock)
        inside_probe = threading.Event()
        release_probe = threading.Event()
        fail_flag = {"fail": True}

        def fetch_price(args: dict) -> ToolExecutionOutcome:
            if fail_flag["fail"]:
                raise UncertainExecutionError("timeout")
            inside_probe.set()
            release_probe.wait(timeout=5.0)
            return ToolExecutionOutcome.completed({"price": 42})

        conc_session = ToolSession(
            scope_key="acct-conc",
            clock=clock,
            max_total_calls=10,
            circuit_breaker=conc_breaker,
        )
        conc_session.register_tool(
            ToolPolicy(
                name="fetch_price",
                max_calls=10,
                circuit_breaker=CircuitBreakerPolicy(failure_threshold=1, open_duration_ms=5000),
            ),
            fetch_price,
        )

        self.assertEqual(ToolExecutionStatus.PENDING, conc_session.execute("fetch_price", {}).status)
        clock.advance(timedelta(seconds=5))
        fail_flag["fail"] = False

        probe_result: list[ToolExecutionOutcome] = []

        def run_probe() -> None:
            probe_result.append(conc_session.execute("fetch_price", {}))

        worker = threading.Thread(target=run_probe)
        worker.start()
        self.assertTrue(inside_probe.wait(timeout=5.0))

        with self.assertRaises(GuardrailError) as half_open_blocked:
            conc_session.execute("fetch_price", {})
        self.assertEqual(ViolationCode.CIRCUIT_OPEN, half_open_blocked.exception.violation.code)
        self.assertIn("HALF_OPEN", half_open_blocked.exception.violation.message)

        release_probe.set()
        worker.join(timeout=5.0)
        self.assertEqual(1, len(probe_result))
        self.assertEqual(ToolExecutionStatus.COMPLETED, probe_result[0].status)
        self.assertEqual(CircuitBreakerState.CLOSED, conc_breaker.state_of("acct-conc", "fetch_price"))

    def test_contracts_alignment_for_resilience_policy_and_audit_violation_codes(self) -> None:
        policy_schema = json.loads((CONTRACTS_DIR / "tool-policy-v1.schema.json").read_text(encoding="utf-8"))
        audit_schema = json.loads((CONTRACTS_DIR / "audit-event-v1.schema.json").read_text(encoding="utf-8"))

        policy = ToolPolicy(
            name="query_ledger",
            access_level=AccessLevel.READ_ONLY,
            max_calls=5,
            rate_limit=RateLimitPolicy(max_calls=3, window_ms=30_000),
            circuit_breaker=CircuitBreakerPolicy(failure_threshold=4, open_duration_ms=60_000),
        )
        contract_dict = policy.to_contract_dict()
        self.assertTrue(set(contract_dict).issubset(policy_schema["properties"]))
        self.assertEqual(3, contract_dict["rateLimitMaxCalls"])
        self.assertEqual(30_000, contract_dict["rateLimitWindowMs"])
        self.assertEqual(4, contract_dict["circuitBreakerFailureThreshold"])
        self.assertEqual(60_000, contract_dict["circuitBreakerOpenDurationMs"])
        self.assertEqual(policy, ToolPolicy.from_contract_dict(contract_dict))

        for bad_payload in [
            {"name": "bad_rl_1", "accessLevel": "READ_ONLY", "maxCalls": 1, "rateLimitMaxCalls": 3},
            {"name": "bad_rl_2", "accessLevel": "READ_ONLY", "maxCalls": 1, "rateLimitWindowMs": 3000},
            {"name": "bad_cb_1", "accessLevel": "READ_ONLY", "maxCalls": 1, "circuitBreakerFailureThreshold": 2},
            {"name": "bad_cb_2", "accessLevel": "READ_ONLY", "maxCalls": 1, "circuitBreakerOpenDurationMs": 5000},
            {
                "name": "bad_cb_3",
                "accessLevel": "READ_ONLY",
                "maxCalls": 1,
                "circuitBreakerFailureThreshold": 0,
                "circuitBreakerOpenDurationMs": 5000,
            },
        ]:
            with self.assertRaises(ValueError):
                ToolPolicy.from_contract_dict(bad_payload)

        clock = MutableClock(datetime(2026, 12, 8, 10, 0, 0, tzinfo=timezone.utc))
        audit = AuditTrailListener(AuditLogFormatter(), clock=clock)
        session = ToolSession(clock=clock, listeners=[audit])
        session.register_tool(
            ToolPolicy(name="rl_tool", max_calls=5, rate_limit=RateLimitPolicy(1, 10_000)),
            lambda args: ToolExecutionOutcome.completed({"ok": True}),
        )
        session.register_tool(
            ToolPolicy(name="cb_tool", max_calls=5, circuit_breaker=CircuitBreakerPolicy(1, 10_000)),
            lambda args: (_ for _ in ()).throw(UncertainExecutionError("timeout")),
        )

        session.execute("rl_tool", {})
        with self.assertRaises(GuardrailError):
            session.execute("rl_tool", {})
        session.execute("cb_tool", {})
        with self.assertRaises(GuardrailError):
            session.execute("cb_tool", {})

        lines = [json.loads(line) for line in audit.to_json_lines()]
        self.assertEqual("RATE_LIMITED", lines[1]["violationCode"])
        self.assertEqual("CIRCUIT_OPEN", lines[3]["violationCode"])
        violation_enum = audit_schema["properties"]["violationCode"]["enum"]
        self.assertIn("RATE_LIMITED", violation_enum)
        self.assertIn("CIRCUIT_OPEN", violation_enum)


if __name__ == "__main__":
    unittest.main()
