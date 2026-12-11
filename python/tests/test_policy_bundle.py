"""Unit and cross-language contract tests for declarative DenyRules and ToolPolicyBundle."""

from __future__ import annotations

import json
from pathlib import Path
import re
import tempfile
import unittest

from msa_toolguard import (
    POLICY_BUNDLE_VERSION,
    AccessLevel,
    CircuitBreakerPolicy,
    GuardrailError,
    InMemoryApprovalGate,
    RateLimitPolicy,
    SessionDefaults,
    ToolExecutionOutcome,
    ToolExecutionStatus,
    ToolPolicy,
    ToolPolicyBundle,
    ViolationCode,
    allowed_keys_rule,
    declarative_deny_rule_from_dict,
    forbid_keys_rule,
    forbid_value_pattern_rule,
    integer_range_rule,
)

CONTRACTS_DIR = Path(__file__).resolve().parents[2] / "contracts"


def _sample_bundle() -> ToolPolicyBundle:
    read_policy = ToolPolicy(
        name="get_disposal",
        access_level=AccessLevel.READ_ONLY,
        max_calls=2,
        bound_parameters=("accountId", "disposalId"),
        deny_rules=(
            forbid_keys_rule(["Authorization", " api_key "]),
            integer_range_rule("page", 0, 10),
        ),
    )
    mutate_policy = ToolPolicy(
        name="retry_disposal",
        access_level=AccessLevel.MUTATING,
        max_calls=3,
        requires=("get_disposal",),
        bound_parameters=("accountId", "disposalId"),
        require_idempotency_key=True,
        evidence_prefix="RT",
        require_approval=True,
        execution_timeout_ms=5000,
        rate_limit=RateLimitPolicy(max_calls=5, window_ms=60_000),
        circuit_breaker=CircuitBreakerPolicy(failure_threshold=3, open_duration_ms=30_000),
        deny_rules=(
            allowed_keys_rule(["reason", "disposalId", "accountId"]),
            forbid_value_pattern_rule("reason", r"(?i)drop\s+table", "SQL injection blocked"),
        ),
    )
    return ToolPolicyBundle(
        name="disposal-agent",
        defaults=SessionDefaults(
            max_access_level=AccessLevel.READ_ONLY,
            max_total_calls=20,
            session_timeout_ms=60_000,
        ),
        policies=(read_policy, mutate_policy),
    )


class PolicyBundleContractTest(unittest.TestCase):
    def test_bundle_and_declarative_deny_rules_round_trip_align_with_schemas_and_execute(self) -> None:
        bundle_schema = json.loads(
            (CONTRACTS_DIR / "tool-policy-bundle-v1.schema.json").read_text(encoding="utf-8")
        )
        policy_schema = json.loads(
            (CONTRACTS_DIR / "tool-policy-v1.schema.json").read_text(encoding="utf-8")
        )

        bundle = _sample_bundle()
        serialized = json.loads(bundle.to_contract_json())
        self.assertTrue(set(serialized).issubset(bundle_schema["properties"]))
        self.assertEqual(POLICY_BUNDLE_VERSION, serialized["bundleVersion"])
        self.assertEqual("disposal-agent", serialized["name"])
        self.assertEqual(2, len(serialized["policies"]))
        for pol in serialized["policies"]:
            self.assertTrue(set(pol).issubset(policy_schema["properties"]))
            self.assertIsInstance(pol["denyRules"], list)

        with tempfile.TemporaryDirectory() as tmpdir:
            file_path = Path(tmpdir) / "nested" / "policies.json"
            bundle.save(file_path)
            loaded = ToolPolicyBundle.load(file_path)

        self.assertEqual(bundle, loaded)
        self.assertEqual(bundle.canonical_digest(), loaded.canonical_digest())
        self.assertEqual(
            "863763e0b453cffc90f15448d6184de23885d673dcd0d8e45083976ba1d0658c",
            loaded.canonical_digest(),
        )
        self.assertEqual(("get_disposal", "retry_disposal"), loaded.policy_names)
        self.assertIsNotNone(loaded.find_policy("get_disposal"))
        self.assertIsNone(loaded.find_policy("missing"))
        self.assertEqual("retry_disposal", loaded.require_policy("retry_disposal").name)
        with self.assertRaises(ValueError):
            loaded.require_policy("missing")

        gate = InMemoryApprovalGate()
        handlers = {
            "get_disposal": lambda args: ToolExecutionOutcome.completed({"status": "PENDING"}),
            "retry_disposal": lambda args: ToolExecutionOutcome.completed({"retried": True}),
        }
        ro_session = loaded.create_session(
            handlers,
            scope_key="acct-bundle",
            approval_gate=gate,
            bound_parameters={"accountId": 7, "disposalId": "disp-1"},
        )

        with self.assertRaises(GuardrailError) as forbidden_ctx:
            ro_session.execute("get_disposal", {"headers": {"API_KEY": "sk-1"}})
        self.assertEqual(ViolationCode.POLICY_DENIED, forbidden_ctx.exception.violation.code)

        with self.assertRaises(GuardrailError) as range_ctx:
            ro_session.execute("get_disposal", {"page": 99})
        self.assertEqual(ViolationCode.POLICY_DENIED, range_ctx.exception.violation.code)

        self.assertEqual(ToolExecutionStatus.COMPLETED, ro_session.execute("get_disposal", {"page": 1}).status)

        with self.assertRaises(GuardrailError) as access_ctx:
            ro_session.execute("retry_disposal", {"reason": "retry"}, request_id="req-1")
        self.assertEqual(ViolationCode.ACCESS_DENIED, access_ctx.exception.violation.code)

        mut_session = loaded.create_session(
            handlers,
            scope_key="acct-bundle",
            max_access_level=AccessLevel.MUTATING,
            approval_gate=gate,
            bound_parameters={"accountId": 7, "disposalId": "disp-1"},
        )
        mut_session.execute("get_disposal", {})

        with self.assertRaises(GuardrailError) as extra_ctx:
            mut_session.execute("retry_disposal", {"reason": "ok", "extra": 1}, request_id="req-2")
        self.assertEqual(ViolationCode.POLICY_DENIED, extra_ctx.exception.violation.code)

        with self.assertRaises(GuardrailError) as pattern_ctx:
            mut_session.execute("retry_disposal", {"reason": "DROP TABLE orders"}, request_id="req-2")
        self.assertEqual(ViolationCode.POLICY_DENIED, pattern_ctx.exception.violation.code)
        self.assertEqual("SQL injection blocked", pattern_ctx.exception.violation.message)

        gate.grant(
            "acct-bundle",
            "retry_disposal",
            {"accountId": 7, "disposalId": "disp-1", "reason": "expired"},
            "ops",
            ttl_seconds=300,
        )
        retried = mut_session.execute("retry_disposal", {"reason": "expired"}, request_id="req-2")
        self.assertEqual(ToolExecutionStatus.COMPLETED, retried.status)
        self.assertEqual("RT1", retried.evidence_id)

    def test_declarative_deny_rules_fail_closed_on_custom_external_flags_or_invalid_dicts(self) -> None:
        custom_policy = ToolPolicy(name="custom_tool", deny_rules=(lambda _t, _a: None,))
        with self.assertRaises(ValueError):
            custom_policy.to_contract_dict()

        ext_flag_rule = forbid_value_pattern_rule("query", re.compile("drop", re.IGNORECASE), "blocked")
        self.assertEqual("blocked", ext_flag_rule("t", {"query": "DROP"}))
        with self.assertRaises(ValueError):
            ext_flag_rule.to_contract_dict()

        inline_flag_rule = forbid_value_pattern_rule("query", re.compile(r"(?i)drop"), "blocked")
        self.assertEqual("(?i)drop", inline_flag_rule.to_contract_dict()["pattern"])

        for bad_rule in [
            {"type": "UNKNOWN"},
            {"type": "FORBID_KEYS", "keys": ["a"], "extra": 1},
            {"type": "FORBID_KEYS", "keys": "not_a_list"},
            {"type": "ALLOWED_KEYS", "keys": [" "]},
            {"type": "INTEGER_RANGE", "key": "page", "min": True, "max": 10},
            {"type": "INTEGER_RANGE", "key": "page", "min": 10, "max": 5},
            {"type": "FORBID_VALUE_PATTERN", "key": "q", "pattern": "[unclosed", "reason": "bad"},
        ]:
            with self.assertRaises(ValueError):
                declarative_deny_rule_from_dict(bad_rule)

    def test_policy_bundle_rejects_invalid_structure_duplicates_cycles_and_mismatched_handlers(self) -> None:
        simple = ToolPolicy(name="read_one")
        minimal = ToolPolicyBundle(policies=(simple,))
        self.assertEqual(minimal, ToolPolicyBundle.from_contract_json(minimal.to_contract_json()))

        with self.assertRaises(ValueError):
            ToolPolicyBundle(policies=())
        with self.assertRaises(ValueError):
            ToolPolicyBundle(policies=(simple,), name=" ")
        with self.assertRaises(ValueError):
            ToolPolicyBundle(policies=(simple, simple))
        with self.assertRaises(ValueError):
            ToolPolicyBundle(policies=(ToolPolicy(name="step_two", requires=("missing",)),))
        with self.assertRaises(ValueError):
            ToolPolicyBundle(policies=(ToolPolicy(name="loop_self", requires=("loop_self",)),))
        with self.assertRaises(ValueError):
            ToolPolicyBundle(
                policies=(
                    ToolPolicy(name="cyc_a", requires=("cyc_b",)),
                    ToolPolicy(name="cyc_b", requires=("cyc_c",)),
                    ToolPolicy(name="cyc_c", requires=("cyc_a",)),
                )
            )
        with self.assertRaises(ValueError):
            SessionDefaults(max_total_calls=0)
        with self.assertRaises(ValueError):
            SessionDefaults(session_timeout_ms=0)

        for bad_bundle in [
            {"bundleVersion": 2, "policies": [simple.to_contract_dict()]},
            {"policies": [simple.to_contract_dict()]},
            {"bundleVersion": 1, "extra": True, "policies": [simple.to_contract_dict()]},
            {"bundleVersion": 1, "name": 123, "policies": [simple.to_contract_dict()]},
            {"bundleVersion": 1, "defaults": "bad", "policies": [simple.to_contract_dict()]},
            {"bundleVersion": 1, "defaults": {"unknown": 1}, "policies": [simple.to_contract_dict()]},
            {"bundleVersion": 1, "policies": []},
        ]:
            with self.assertRaises(ValueError):
                ToolPolicyBundle.from_contract_dict(bad_bundle)

        bundle = _sample_bundle()
        with self.assertRaises(ValueError):
            bundle.create_session({"get_disposal": lambda args: ToolExecutionOutcome.completed({})})
        with self.assertRaises(ValueError):
            bundle.create_session(
                {
                    "get_disposal": lambda args: ToolExecutionOutcome.completed({}),
                    "retry_disposal": lambda args: ToolExecutionOutcome.completed({}),
                    "undeclared_tool": lambda args: ToolExecutionOutcome.completed({}),
                }
            )


if __name__ == "__main__":
    unittest.main()
