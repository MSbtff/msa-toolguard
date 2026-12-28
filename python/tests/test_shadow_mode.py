"""Unit and contract alignment tests for Shadow / Dry-Run EnforcementMode."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import unittest

from msa_toolguard import (
    AccessLevel,
    AuditLogFormatter,
    AuditTrailListener,
    CircuitBreakerPolicy,
    CircuitBreakerState,
    EnforcementMode,
    GuardrailError,
    InMemoryApprovalGate,
    InMemoryToolCircuitBreaker,
    InMemoryToolRateLimiter,
    RateLimitPolicy,
    SessionDefaults,
    ToolExecutionOutcome,
    ToolExecutionStatus,
    ToolPolicy,
    ToolPolicyBundle,
    ToolSession,
    ViolationCode,
    integer_range_rule,
)

CONTRACTS_DIR = Path(__file__).resolve().parents[2] / "contracts"


class _MutableClock:
    def __init__(self, start: datetime) -> None:
        self._now = start

    def __call__(self) -> datetime:
        return self._now

    def advance(self, seconds: float) -> None:
        self._now = self._now + timedelta(seconds=seconds)


class ShadowEnforcementModeTest(unittest.TestCase):
    def test_violation_code_classifies_critical_isolation_boundaries_as_non_shadowable(self) -> None:
        self.assertFalse(ViolationCode.UNREGISTERED_TOOL.is_shadowable)
        self.assertFalse(ViolationCode.ACCESS_DENIED.is_shadowable)
        self.assertFalse(ViolationCode.SCOPE_VIOLATION.is_shadowable)
        self.assertFalse(ViolationCode.IDEMPOTENCY_CONFLICT.is_shadowable)
        self.assertFalse(ViolationCode.SESSION_TIMEOUT.is_shadowable)

        self.assertTrue(ViolationCode.PREREQUISITE_NOT_MET.is_shadowable)
        self.assertTrue(ViolationCode.POLICY_DENIED.is_shadowable)
        self.assertTrue(ViolationCode.MISSING_IDEMPOTENCY_KEY.is_shadowable)
        self.assertTrue(ViolationCode.CALL_BUDGET_EXCEEDED.is_shadowable)
        self.assertTrue(ViolationCode.CIRCUIT_OPEN.is_shadowable)
        self.assertTrue(ViolationCode.RATE_LIMITED.is_shadowable)
        self.assertTrue(ViolationCode.APPROVAL_REQUIRED.is_shadowable)

    def test_shadow_mode_audits_shadowable_violations_while_allowing_execution(self) -> None:
        clock = _MutableClock(datetime(2026, 12, 21, 10, 0, 0, tzinfo=timezone.utc))
        audit = AuditTrailListener(AuditLogFormatter(), clock=clock)
        breaker = InMemoryToolCircuitBreaker(clock=clock)
        rate_limiter = InMemoryToolRateLimiter(clock=clock)
        approval_gate = InMemoryApprovalGate(clock=clock, auto_pending_ticket_ttl_seconds=300.0)
        calls = {"count": 0}

        cb_policy = CircuitBreakerPolicy(failure_threshold=1, open_duration_ms=60_000)
        breaker.record_failure("acct-shadow", "mutate_order", cb_policy)
        self.assertEqual(CircuitBreakerState.OPEN, breaker.state_of("acct-shadow", "mutate_order"))

        rl_policy = RateLimitPolicy(max_calls=1, window_ms=60_000)
        self.assertTrue(rate_limiter.try_acquire("acct-shadow", "mutate_order", rl_policy).allowed)

        def flaky_shadow_listener(event) -> None:
            if event.shadowed:
                raise RuntimeError("shadow listener crash must not break live call")

        session = ToolSession(
            session_id="sess-shadow-py-1",
            scope_key="acct-shadow",
            max_access_level=AccessLevel.MUTATING,
            enforcement_mode=EnforcementMode.SHADOW,
            max_total_calls=1,
            bound_parameters={"tenantId": "t-1"},
            circuit_breaker=breaker,
            rate_limiter=rate_limiter,
            approval_gate=approval_gate,
            listeners=[audit, flaky_shadow_listener],
            clock=clock,
        )
        session.register_tool(
            ToolPolicy(name="read_order", max_calls=1),
            lambda args: ToolExecutionOutcome.completed({"ok": True}),
        )
        session.register_tool(
            ToolPolicy(
                name="mutate_order",
                access_level=AccessLevel.MUTATING,
                max_calls=1,
                requires=("read_order",),
                bound_parameters=("tenantId",),
                require_idempotency_key=True,
                require_approval=True,
                rate_limit=rl_policy,
                circuit_breaker=cb_policy,
                deny_rules=(integer_range_rule("amount", 1, 100),),
            ),
            lambda args: (
                calls.__setitem__("count", calls["count"] + 1),
                ToolExecutionOutcome.completed({"amount": args["amount"], "tenantId": args["tenantId"]}),
            )[1],
        )

        self.assertEqual(EnforcementMode.SHADOW, session.enforcement_mode)
        first = session.execute("mutate_order", {"amount": 500})
        self.assertEqual(ToolExecutionStatus.COMPLETED, first.status)
        self.assertEqual(1, calls["count"])
        self.assertEqual(1, session.total_call_count)
        self.assertEqual(CircuitBreakerState.OPEN, breaker.state_of("acct-shadow", "mutate_order"))
        self.assertEqual(1, len(approval_gate.list_pending("acct-shadow")))

        shadow_codes = [e.event.violation_code for e in audit.entries() if e.event.shadowed]
        self.assertEqual(
            [
                ViolationCode.PREREQUISITE_NOT_MET,
                ViolationCode.POLICY_DENIED,
                ViolationCode.MISSING_IDEMPOTENCY_KEY,
                ViolationCode.CIRCUIT_OPEN,
                ViolationCode.RATE_LIMITED,
                ViolationCode.APPROVAL_REQUIRED,
            ],
            shadow_codes,
        )

        second = session.execute("mutate_order", {"amount": 50}, request_id="req-shadow-2")
        self.assertEqual(ToolExecutionStatus.COMPLETED, second.status)
        self.assertEqual(2, calls["count"])
        self.assertEqual(2, session.total_call_count)
        self.assertTrue(
            any(e.event.shadowed and e.event.violation_code == ViolationCode.CALL_BUDGET_EXCEEDED for e in audit.entries())
        )

        audit_schema = json.loads((CONTRACTS_DIR / "audit-event-v1.schema.json").read_text(encoding="utf-8"))
        for line in audit.to_json_lines():
            parsed = json.loads(line)
            self.assertTrue(set(parsed).issubset(audit_schema["properties"]))
            self.assertIsInstance(parsed["shadowed"], bool)

        markdown = AuditLogFormatter().format_session_markdown(
            session.session_id,
            audit.entries(),
            session.evidence_ledger,
            None,
        )
        self.assertIn("Shadowed:", markdown)
        self.assertIn("SHADOW:POLICY_DENIED", markdown)
        self.assertIn("SHADOW:CALL_BUDGET_EXCEEDED", markdown)

    def test_shadow_mode_always_fails_closed_on_critical_boundaries(self) -> None:
        clock = _MutableClock(datetime(2026, 12, 21, 11, 0, 0, tzinfo=timezone.utc))
        read_policy = ToolPolicy(name="read_item", access_level=AccessLevel.READ_ONLY, bound_parameters=("tenantId",), max_calls=5)
        mutate_policy = ToolPolicy(name="mutate_item", access_level=AccessLevel.MUTATING, bound_parameters=("tenantId",), max_calls=5)

        ro_shadow = ToolSession(
            scope_key="acct-crit",
            max_access_level=AccessLevel.READ_ONLY,
            enforcement_mode=EnforcementMode.SHADOW,
            bound_parameters={"tenantId": "t-1"},
            clock=clock,
        )
        ro_shadow.register_tool(read_policy, lambda args: ToolExecutionOutcome.completed({"ok": True}))
        ro_shadow.register_tool(mutate_policy, lambda args: ToolExecutionOutcome.completed({"ok": True}))

        with self.assertRaises(GuardrailError) as unreg:
            ro_shadow.execute("unknown_tool", {})
        self.assertEqual(ViolationCode.UNREGISTERED_TOOL, unreg.exception.violation.code)

        with self.assertRaises(GuardrailError) as access:
            ro_shadow.execute("mutate_item", {}, request_id="req-1")
        self.assertEqual(ViolationCode.ACCESS_DENIED, access.exception.violation.code)

        with self.assertRaises(GuardrailError) as scope:
            ro_shadow.execute("read_item", {"tenantId": "t-other"})
        self.assertEqual(ViolationCode.SCOPE_VIOLATION, scope.exception.violation.code)

        mut_shadow = ToolSession(
            scope_key="acct-crit-mut",
            max_access_level=AccessLevel.MUTATING,
            enforcement_mode=EnforcementMode.SHADOW,
            session_timeout_seconds=10.0,
            bound_parameters={"tenantId": "t-1"},
            clock=clock,
        )
        mut_shadow.register_tool(mutate_policy, lambda args: ToolExecutionOutcome.completed({"amount": args["amount"]}))

        self.assertEqual(
            ToolExecutionStatus.COMPLETED,
            mut_shadow.execute("mutate_item", {"amount": 10}, request_id="req-idem").status,
        )
        with self.assertRaises(GuardrailError) as conflict:
            mut_shadow.execute("mutate_item", {"amount": 20}, request_id="req-idem")
        self.assertEqual(ViolationCode.IDEMPOTENCY_CONFLICT, conflict.exception.violation.code)

        clock.advance(15.0)
        with self.assertRaises(GuardrailError) as timeout:
            mut_shadow.execute("mutate_item", {"amount": 10}, request_id="req-after")
        self.assertEqual(ViolationCode.SESSION_TIMEOUT, timeout.exception.violation.code)

    def test_policy_bundle_defaults_enforcement_mode_round_trip_and_schema_alignment(self) -> None:
        bundle_schema = json.loads((CONTRACTS_DIR / "tool-policy-bundle-v1.schema.json").read_text(encoding="utf-8"))
        self.assertIn("enforcementMode", bundle_schema["properties"]["defaults"]["properties"])

        refund = ToolPolicy(name="refund_order", access_level=AccessLevel.MUTATING, max_calls=2, require_approval=True)
        bundle = ToolPolicyBundle(
            name="shadow-rollout",
            defaults=SessionDefaults(
                max_access_level=AccessLevel.MUTATING,
                max_total_calls=10,
                session_timeout_ms=30_000,
                enforcement_mode=EnforcementMode.SHADOW,
            ),
            policies=(refund,),
        )

        round_tripped = ToolPolicyBundle.from_contract_json(bundle.to_contract_json())
        self.assertEqual(bundle, round_tripped)
        self.assertEqual(EnforcementMode.SHADOW, round_tripped.defaults.enforcement_mode)
        self.assertEqual(bundle.canonical_digest(), round_tripped.canonical_digest())

        events = []
        session = round_tripped.create_session(
            {"refund_order": lambda args: ToolExecutionOutcome.completed({"ok": True})},
            scope_key="acct-b-shadow",
            listeners=[events.append],
        )
        self.assertEqual(EnforcementMode.SHADOW, session.enforcement_mode)
        out = session.execute("refund_order", {"id": 1}, request_id="req-s-1")
        self.assertEqual(ToolExecutionStatus.COMPLETED, out.status)
        self.assertTrue(any(e.shadowed and e.violation_code == ViolationCode.APPROVAL_REQUIRED for e in events))

        with self.assertRaises(ValueError):
            ToolPolicyBundle.from_contract_dict(
                {"bundleVersion": 1, "defaults": {"enforcementMode": 123}, "policies": [refund.to_contract_dict()]}
            )
        with self.assertRaises(ValueError):
            ToolPolicyBundle.from_contract_dict(
                {"bundleVersion": 1, "defaults": {"enforcementMode": "INVALID"}, "policies": [refund.to_contract_dict()]}
            )
        with self.assertRaises(ValueError):
            ToolSession(enforcement_mode="SHADOW")

    def test_per_tool_enforcement_mode_overrides_session_default_in_both_directions(self) -> None:
        policy_schema = json.loads((CONTRACTS_DIR / "tool-policy-v1.schema.json").read_text(encoding="utf-8"))
        self.assertIn("enforcementMode", policy_schema["properties"])

        default_policy = ToolPolicy(name="legacy_tool", access_level=AccessLevel.READ_ONLY, max_calls=2)
        self.assertIsNone(default_policy.enforcement_mode)
        self.assertNotIn("enforcementMode", default_policy.to_contract_dict())
        self.assertEqual(EnforcementMode.SHADOW, default_policy.effective_enforcement_mode(EnforcementMode.SHADOW))
        self.assertEqual(EnforcementMode.ENFORCE, default_policy.effective_enforcement_mode(EnforcementMode.ENFORCE))

        clock = _MutableClock(datetime(2026, 12, 28, 9, 0, 0, tzinfo=timezone.utc))
        breaker = InMemoryToolCircuitBreaker(clock=clock)
        rate_limiter = InMemoryToolRateLimiter(clock=clock)
        approval_gate = InMemoryApprovalGate(clock=clock, auto_pending_ticket_ttl_seconds=300.0)
        cb_policy = CircuitBreakerPolicy(failure_threshold=1, open_duration_ms=60_000)
        rl_policy = RateLimitPolicy(max_calls=1, window_ms=60_000)

        breaker.record_failure("acct-canary", "canary_write", cb_policy)
        self.assertTrue(rate_limiter.try_acquire("acct-canary", "canary_write", rl_policy).allowed)

        enforced_read = ToolPolicy(
            name="stable_read",
            access_level=AccessLevel.READ_ONLY,
            max_calls=1,
            bound_parameters=("tenantId",),
            deny_rules=(integer_range_rule("limit", 1, 10),),
        )
        canary_write = ToolPolicy(
            name="canary_write",
            access_level=AccessLevel.MUTATING,
            max_calls=1,
            requires=("stable_read",),
            bound_parameters=("tenantId",),
            require_idempotency_key=True,
            require_approval=True,
            rate_limit=rl_policy,
            circuit_breaker=cb_policy,
            deny_rules=(integer_range_rule("amount", 1, 100),),
            enforcement_mode=EnforcementMode.SHADOW,
        )

        enforce_events = []
        enforce_session = ToolSession(
            session_id="sess-enforce-with-canary-py",
            scope_key="acct-canary",
            max_access_level=AccessLevel.MUTATING,
            enforcement_mode=EnforcementMode.ENFORCE,
            max_total_calls=1,
            session_timeout_seconds=30.0,
            bound_parameters={"tenantId": "t-1"},
            circuit_breaker=breaker,
            rate_limiter=rate_limiter,
            approval_gate=approval_gate,
            listeners=[enforce_events.append],
            clock=clock,
        )
        enforce_session.register_tool(enforced_read, lambda args: ToolExecutionOutcome.completed({"ok": True}))
        enforce_session.register_tool(canary_write, lambda args: ToolExecutionOutcome.completed({"amount": args["amount"]}))

        self.assertEqual(EnforcementMode.ENFORCE, enforce_session.effective_enforcement_mode("stable_read"))
        self.assertEqual(EnforcementMode.SHADOW, enforce_session.effective_enforcement_mode("canary_write"))
        with self.assertRaises(ValueError):
            enforce_session.effective_enforcement_mode("unknown")

        with self.assertRaises(GuardrailError) as enforced_denied:
            enforce_session.execute("stable_read", {"limit": 99})
        self.assertEqual(ViolationCode.POLICY_DENIED, enforced_denied.exception.violation.code)
        self.assertEqual(0, enforce_session.total_call_count)

        canary_first = enforce_session.execute("canary_write", {"amount": 500})
        self.assertEqual(ToolExecutionStatus.COMPLETED, canary_first.status)
        self.assertEqual(1, enforce_session.total_call_count)
        self.assertEqual(
            [
                ViolationCode.PREREQUISITE_NOT_MET,
                ViolationCode.POLICY_DENIED,
                ViolationCode.MISSING_IDEMPOTENCY_KEY,
                ViolationCode.CIRCUIT_OPEN,
                ViolationCode.RATE_LIMITED,
                ViolationCode.APPROVAL_REQUIRED,
            ],
            [e.violation_code for e in enforce_events if e.shadowed],
        )

        canary_second = enforce_session.execute("canary_write", {"amount": 50}, request_id="req-c-1")
        self.assertEqual(ToolExecutionStatus.COMPLETED, canary_second.status)
        self.assertTrue(
            any(e.shadowed and e.violation_code == ViolationCode.CALL_BUDGET_EXCEEDED for e in enforce_events)
        )

        with self.assertRaises(GuardrailError) as enforced_budget:
            enforce_session.execute("stable_read", {"limit": 1})
        self.assertEqual(ViolationCode.CALL_BUDGET_EXCEEDED, enforced_budget.exception.violation.code)

        with self.assertRaises(GuardrailError) as canary_scope:
            enforce_session.execute("canary_write", {"tenantId": "t-other", "amount": 10}, request_id="req-c-2")
        self.assertEqual(ViolationCode.SCOPE_VIOLATION, canary_scope.exception.violation.code)

        with self.assertRaises(GuardrailError) as canary_conflict:
            enforce_session.execute("canary_write", {"amount": 99}, request_id="req-c-1")
        self.assertEqual(ViolationCode.IDEMPOTENCY_CONFLICT, canary_conflict.exception.violation.code)

        ro_with_canary = ToolSession(
            scope_key="acct-ro-canary",
            max_access_level=AccessLevel.READ_ONLY,
            enforcement_mode=EnforcementMode.ENFORCE,
            bound_parameters={"tenantId": "t-1"},
        )
        ro_with_canary.register_tool(canary_write, lambda args: ToolExecutionOutcome.completed({"ok": True}))
        with self.assertRaises(GuardrailError) as access_denied:
            ro_with_canary.execute("canary_write", {"amount": 10}, request_id="req-ro-1")
        self.assertEqual(ViolationCode.ACCESS_DENIED, access_denied.exception.violation.code)

        clock.advance(40.0)
        with self.assertRaises(GuardrailError) as session_timeout:
            enforce_session.execute("canary_write", {"amount": 10}, request_id="req-c-after")
        self.assertEqual(ViolationCode.SESSION_TIMEOUT, session_timeout.exception.violation.code)

        shadow_clock = _MutableClock(datetime(2026, 12, 28, 10, 0, 0, tzinfo=timezone.utc))
        shadow_breaker = InMemoryToolCircuitBreaker(clock=shadow_clock)
        shadow_limiter = InMemoryToolRateLimiter(clock=shadow_clock)
        inherited_audit = ToolPolicy(
            name="audit_read",
            access_level=AccessLevel.READ_ONLY,
            max_calls=1,
            deny_rules=(integer_range_rule("limit", 1, 5),),
        )
        strict_delete = ToolPolicy(
            name="strict_delete",
            access_level=AccessLevel.MUTATING,
            max_calls=1,
            requires=("audit_read",),
            require_idempotency_key=True,
            require_approval=True,
            rate_limit=rl_policy,
            circuit_breaker=cb_policy,
            deny_rules=(integer_range_rule("count", 1, 5),),
            enforcement_mode=EnforcementMode.ENFORCE,
        )

        shadow_events = []
        shadow_session = ToolSession(
            session_id="sess-shadow-with-strict-py",
            scope_key="acct-strict",
            max_access_level=AccessLevel.MUTATING,
            enforcement_mode=EnforcementMode.SHADOW,
            max_total_calls=1,
            circuit_breaker=shadow_breaker,
            rate_limiter=shadow_limiter,
            listeners=[shadow_events.append],
            clock=shadow_clock,
        )
        shadow_session.register_tool(inherited_audit, lambda args: ToolExecutionOutcome.completed({"ok": True}))
        shadow_session.register_tool(strict_delete, lambda args: ToolExecutionOutcome.completed({"deleted": True}))

        self.assertEqual(EnforcementMode.SHADOW, shadow_session.effective_enforcement_mode("audit_read"))
        self.assertEqual(EnforcementMode.ENFORCE, shadow_session.effective_enforcement_mode("strict_delete"))

        with self.assertRaises(GuardrailError) as strict_prereq:
            shadow_session.execute("strict_delete", {"count": 1}, request_id="req-s-1")
        self.assertEqual(ViolationCode.PREREQUISITE_NOT_MET, strict_prereq.exception.violation.code)

        self.assertEqual(ToolExecutionStatus.COMPLETED, shadow_session.execute("audit_read", {"limit": 99}).status)
        self.assertTrue(
            any(
                e.tool_name == "audit_read" and e.shadowed and e.violation_code == ViolationCode.POLICY_DENIED
                for e in shadow_events
            )
        )

        with self.assertRaises(GuardrailError) as strict_policy:
            shadow_session.execute("strict_delete", {"count": 99}, request_id="req-s-1")
        self.assertEqual(ViolationCode.POLICY_DENIED, strict_policy.exception.violation.code)

        with self.assertRaises(GuardrailError) as strict_missing_key:
            shadow_session.execute("strict_delete", {"count": 1})
        self.assertEqual(ViolationCode.MISSING_IDEMPOTENCY_KEY, strict_missing_key.exception.violation.code)

        with self.assertRaises(GuardrailError) as strict_budget:
            shadow_session.execute("strict_delete", {"count": 1}, request_id="req-s-1")
        self.assertEqual(ViolationCode.CALL_BUDGET_EXCEEDED, strict_budget.exception.violation.code)

        strict_res_session = ToolSession(
            scope_key="acct-strict-res",
            max_access_level=AccessLevel.MUTATING,
            enforcement_mode=EnforcementMode.SHADOW,
            max_total_calls=10,
            circuit_breaker=shadow_breaker,
            rate_limiter=shadow_limiter,
            clock=shadow_clock,
        )
        strict_res_session.register_tool(inherited_audit, lambda args: ToolExecutionOutcome.completed({"ok": True}))
        strict_res_session.register_tool(strict_delete, lambda args: ToolExecutionOutcome.completed({"deleted": True}))
        strict_res_session.execute("audit_read", {"limit": 1})

        shadow_breaker.record_failure("acct-strict-res", "strict_delete", cb_policy)
        with self.assertRaises(GuardrailError) as strict_circuit:
            strict_res_session.execute("strict_delete", {"count": 1}, request_id="req-r-1")
        self.assertEqual(ViolationCode.CIRCUIT_OPEN, strict_circuit.exception.violation.code)
        self.assertEqual(1, strict_res_session.total_call_count)

        shadow_clock.advance(120.0)
        self.assertTrue(shadow_limiter.try_acquire("acct-strict-res", "strict_delete", rl_policy).allowed)
        with self.assertRaises(GuardrailError) as strict_rate:
            strict_res_session.execute("strict_delete", {"count": 1}, request_id="req-r-1")
        self.assertEqual(ViolationCode.RATE_LIMITED, strict_rate.exception.violation.code)
        self.assertEqual(CircuitBreakerState.HALF_OPEN, shadow_breaker.state_of("acct-strict-res", "strict_delete"))
        self.assertEqual(1, strict_res_session.total_call_count)

        shadow_clock.advance(120.0)
        with self.assertRaises(GuardrailError) as strict_approval:
            strict_res_session.execute("strict_delete", {"count": 1}, request_id="req-r-1")
        self.assertEqual(ViolationCode.APPROVAL_REQUIRED, strict_approval.exception.violation.code)
        self.assertEqual(1, strict_res_session.total_call_count)

        bundle_stable = ToolPolicy(name="stable_read", access_level=AccessLevel.READ_ONLY, max_calls=5)
        bundle_canary = ToolPolicy(
            name="canary_write",
            access_level=AccessLevel.MUTATING,
            max_calls=2,
            requires=("stable_read",),
            require_approval=True,
            enforcement_mode=EnforcementMode.SHADOW,
        )
        bundle_strict = ToolPolicy(
            name="strict_delete",
            access_level=AccessLevel.MUTATING,
            max_calls=1,
            require_approval=True,
            enforcement_mode=EnforcementMode.ENFORCE,
        )
        rollout_bundle = ToolPolicyBundle(
            name="per-tool-rollout",
            defaults=SessionDefaults(
                max_access_level=AccessLevel.MUTATING,
                max_total_calls=10,
                session_timeout_ms=30_000,
                enforcement_mode=EnforcementMode.ENFORCE,
            ),
            policies=(bundle_stable, bundle_canary, bundle_strict),
        )
        round_tripped = ToolPolicyBundle.from_contract_json(rollout_bundle.to_contract_json())
        self.assertEqual(rollout_bundle, round_tripped)
        self.assertIsNone(round_tripped.require_policy("stable_read").enforcement_mode)
        self.assertEqual(EnforcementMode.SHADOW, round_tripped.require_policy("canary_write").enforcement_mode)
        self.assertEqual(EnforcementMode.ENFORCE, round_tripped.require_policy("strict_delete").enforcement_mode)
        self.assertEqual(rollout_bundle.canonical_digest(), round_tripped.canonical_digest())
        self.assertEqual(
            "2f202067bdd6ca8409bb243dc9b3af3e4d6af679de124263c8823d004f4809f3",
            round_tripped.canonical_digest(),
        )
        bundle_session = round_tripped.create_session(
            {
                "stable_read": lambda args: ToolExecutionOutcome.completed({"ok": True}),
                "canary_write": lambda args: ToolExecutionOutcome.completed({"ok": True}),
                "strict_delete": lambda args: ToolExecutionOutcome.completed({"ok": True}),
            },
            scope_key="acct-bundle-rollout",
        )
        self.assertEqual(EnforcementMode.ENFORCE, bundle_session.effective_enforcement_mode("stable_read"))
        self.assertEqual(EnforcementMode.SHADOW, bundle_session.effective_enforcement_mode("canary_write"))
        self.assertEqual(EnforcementMode.ENFORCE, bundle_session.effective_enforcement_mode("strict_delete"))

        with self.assertRaises(ValueError):
            ToolPolicy(name="bad_mode_ctor", enforcement_mode="SHADOW")
        with self.assertRaises(ValueError):
            default_policy.effective_enforcement_mode("ENFORCE")
        with self.assertRaises(ValueError):
            ToolPolicy.from_contract_dict(
                {"name": "bad_mode_type", "accessLevel": "READ_ONLY", "maxCalls": 1, "enforcementMode": 123}
            )
        with self.assertRaises(ValueError):
            ToolPolicy.from_contract_dict(
                {"name": "bad_mode_blank", "accessLevel": "READ_ONLY", "maxCalls": 1, "enforcementMode": " "}
            )
        with self.assertRaises(ValueError):
            ToolPolicy.from_contract_dict(
                {"name": "bad_mode_enum", "accessLevel": "READ_ONLY", "maxCalls": 1, "enforcementMode": "DRY_RUN"}
            )


if __name__ == "__main__":
    unittest.main()
