"""Unit, cross-language parity, and CLI tests for PolicyBundleDiff and toolguard diff."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from msa_toolguard import (
    AccessLevel,
    ChangeSeverity,
    CircuitBreakerPolicy,
    EnforcementMode,
    RateLimitPolicy,
    SessionDefaults,
    ToolPolicy,
    ToolPolicyBundle,
    allowed_keys_rule,
    canonical_sha256,
    diff_policy_bundles,
    forbid_keys_rule,
    forbid_value_pattern_rule,
    integer_range_rule,
)
from msa_toolguard.cli import main as cli_main

PYTHON_SRC = Path(__file__).resolve().parents[1] / "src"


def _run_cli(*argv: str) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    code = cli_main(list(argv), stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


class PolicyBundleDiffTest(unittest.TestCase):
    def test_identical_bundles_report_no_changes(self) -> None:
        read = ToolPolicy(
            name="get_order",
            access_level=AccessLevel.READ_ONLY,
            max_calls=3,
            bound_parameters=("tenantId",),
        )
        bundle = ToolPolicyBundle(
            name="orders-v1",
            defaults=SessionDefaults(
                max_access_level=AccessLevel.READ_ONLY,
                max_total_calls=10,
                session_timeout_ms=30_000,
                enforcement_mode=EnforcementMode.ENFORCE,
            ),
            policies=(read,),
        )

        diff = bundle.diff(bundle)
        self.assertFalse(diff.has_changes)
        self.assertFalse(diff.has_relaxations)
        self.assertEqual((), diff.changes)
        self.assertEqual(bundle.canonical_digest(), diff.base_digest)
        self.assertEqual(bundle.canonical_digest(), diff.target_digest)
        self.assertIn("Status: NO CHANGES", diff.to_text())
        self.assertIn("**NO CHANGES**", diff.to_markdown())
        self.assertIn("_No policy differences detected._", diff.to_markdown())
        parsed = json.loads(diff.to_json())
        self.assertFalse(parsed["hasChanges"])
        self.assertFalse(parsed["hasRelaxations"])

    def test_detects_all_security_relaxations_across_defaults_tools_resilience_and_deny_rules(self) -> None:
        base_read = ToolPolicy(
            name="get_disposal",
            access_level=AccessLevel.READ_ONLY,
            max_calls=2,
            bound_parameters=("accountId", "disposalId"),
            execution_timeout_ms=3000,
            rate_limit=RateLimitPolicy(max_calls=5, window_ms=60_000),
            circuit_breaker=CircuitBreakerPolicy(failure_threshold=2, open_duration_ms=60_000),
            enforcement_mode=EnforcementMode.ENFORCE,
            deny_rules=(
                forbid_keys_rule(["authorization", "api_key"]),
                allowed_keys_rule(["accountId", "disposalId", "page"]),
                integer_range_rule("page", 1, 10),
                forbid_value_pattern_rule("query", r"(?i)drop\s+table", "SQLi blocked"),
            ),
        )
        base_mutate = ToolPolicy(
            name="retry_disposal",
            access_level=AccessLevel.MUTATING,
            max_calls=2,
            requires=("get_disposal",),
            bound_parameters=("accountId",),
            require_idempotency_key=True,
            require_approval=True,
            execution_timeout_ms=5000,
            rate_limit=RateLimitPolicy(max_calls=5, window_ms=60_000),
            circuit_breaker=CircuitBreakerPolicy(failure_threshold=3, open_duration_ms=30_000),
            deny_rules=(
                allowed_keys_rule(["accountId", "mode"]),
                integer_range_rule("retries", 1, 3),
            ),
        )
        base = ToolPolicyBundle(
            name="disposal-v1",
            defaults=SessionDefaults(
                max_access_level=AccessLevel.READ_ONLY,
                max_total_calls=10,
                session_timeout_ms=30_000,
                enforcement_mode=EnforcementMode.ENFORCE,
            ),
            policies=(base_read, base_mutate),
        )

        relaxed_read = ToolPolicy(
            name="get_disposal",
            access_level=AccessLevel.MUTATING,
            max_calls=5,
            bound_parameters=("accountId",),
            require_idempotency_key=False,
            execution_timeout_ms=10_000,
            rate_limit=RateLimitPolicy(max_calls=10, window_ms=120_000),
            circuit_breaker=CircuitBreakerPolicy(failure_threshold=4, open_duration_ms=15_000),
            enforcement_mode=EnforcementMode.SHADOW,
            deny_rules=(
                forbid_keys_rule(["authorization"]),
                allowed_keys_rule(["accountId", "disposalId", "page", "debug"]),
                integer_range_rule("page", 0, 20),
            ),
        )
        relaxed_mutate = ToolPolicy(
            name="retry_disposal",
            access_level=AccessLevel.MUTATING,
            max_calls=2,
            bound_parameters=("accountId",),
            require_idempotency_key=False,
            require_approval=False,
        )
        added_mutating = ToolPolicy(name="delete_disposal", access_level=AccessLevel.MUTATING, max_calls=1)
        added_shadow_read = ToolPolicy(
            name="beta_search",
            access_level=AccessLevel.READ_ONLY,
            max_calls=5,
            enforcement_mode=EnforcementMode.SHADOW,
        )
        added_safe_read = ToolPolicy(name="health_check", access_level=AccessLevel.READ_ONLY, max_calls=5)

        target = ToolPolicyBundle(
            name="disposal-v2",
            defaults=SessionDefaults(
                max_access_level=AccessLevel.MUTATING,
                max_total_calls=25,
                session_timeout_ms=90_000,
                enforcement_mode=EnforcementMode.SHADOW,
            ),
            policies=(relaxed_read, relaxed_mutate, added_mutating, added_shadow_read, added_safe_read),
        )

        diff = diff_policy_bundles(base, target)
        self.assertTrue(diff.has_changes)
        self.assertTrue(diff.has_relaxations)
        self.assertEqual(("beta_search", "delete_disposal", "health_check"), diff.added_tools)
        self.assertEqual((), diff.removed_tools)
        self.assertEqual(("get_disposal", "retry_disposal"), diff.modified_tools)

        relaxation_codes = {c.code for c in diff.relaxations}
        expected_codes = {
            "DEFAULTS_ACCESS_LEVEL_RELAXED",
            "DEFAULTS_MAX_TOTAL_CALLS_RELAXED",
            "DEFAULTS_SESSION_TIMEOUT_RELAXED",
            "DEFAULTS_ENFORCEMENT_MODE_RELAXED",
            "ACCESS_LEVEL_ESCALATED",
            "ENFORCEMENT_MODE_RELAXED",
            "MAX_CALLS_INCREASED",
            "APPROVAL_DISABLED",
            "IDEMPOTENCY_DISABLED",
            "BOUND_PARAMETERS_REMOVED",
            "PREREQUISITES_REMOVED",
            "EXECUTION_TIMEOUT_RELAXED",
            "RATE_LIMIT_RELAXED",
            "RATE_LIMIT_REMOVED",
            "CIRCUIT_BREAKER_RELAXED",
            "CIRCUIT_BREAKER_REMOVED",
            "FORBID_KEYS_REMOVED",
            "ALLOWED_KEYS_EXPANDED",
            "ALLOWED_KEYS_REMOVED",
            "INTEGER_RANGE_WIDENED",
            "INTEGER_RANGE_REMOVED",
            "FORBID_PATTERN_REMOVED",
            "TOOL_ADDED",
        }
        self.assertTrue(expected_codes.issubset(relaxation_codes))
        self.assertTrue(any(c.code == "TOOL_ADDED" and c.target == "delete_disposal" for c in diff.relaxations))
        self.assertTrue(any(c.code == "TOOL_ADDED" and c.target == "beta_search" for c in diff.relaxations))
        self.assertTrue(any(c.code == "TOOL_ADDED" and c.target == "health_check" for c in diff.infos))
        self.assertIn("Status: RELAXATIONS DETECTED", diff.to_text())
        self.assertIn("| **RELAXATION** | `retry_disposal` | `requireApproval` | `APPROVAL_DISABLED` |", diff.to_markdown())

    def test_detects_all_tightenings_and_info_changes_as_safe(self) -> None:
        base = ToolPolicyBundle(
            name="items-v1",
            defaults=SessionDefaults(
                max_access_level=AccessLevel.MUTATING,
                max_total_calls=50,
                session_timeout_ms=120_000,
                enforcement_mode=EnforcementMode.SHADOW,
            ),
            policies=(
                ToolPolicy(name="get_item", access_level=AccessLevel.READ_ONLY, max_calls=5),
                ToolPolicy(
                    name="update_item",
                    access_level=AccessLevel.MUTATING,
                    max_calls=5,
                    require_idempotency_key=False,
                    require_approval=False,
                    evidence_prefix="UP",
                    enforcement_mode=EnforcementMode.SHADOW,
                    rate_limit=RateLimitPolicy(max_calls=10, window_ms=60_000),
                    circuit_breaker=CircuitBreakerPolicy(failure_threshold=5, open_duration_ms=10_000),
                    deny_rules=(
                        allowed_keys_rule(["id", "note", "extra"]),
                        integer_range_rule("qty", 1, 100),
                        forbid_value_pattern_rule("note", r"(?i)drop", "old reason"),
                    ),
                ),
                ToolPolicy(name="obsolete_tool", access_level=AccessLevel.MUTATING, max_calls=1),
            ),
        )
        target = ToolPolicyBundle(
            name="items-v1",
            defaults=SessionDefaults(
                max_access_level=AccessLevel.READ_ONLY,
                max_total_calls=20,
                session_timeout_ms=30_000,
                enforcement_mode=EnforcementMode.ENFORCE,
            ),
            policies=(
                ToolPolicy(
                    name="get_item",
                    access_level=AccessLevel.READ_ONLY,
                    max_calls=3,
                    bound_parameters=("tenantId",),
                    execution_timeout_ms=5000,
                    rate_limit=RateLimitPolicy(max_calls=10, window_ms=60_000),
                    circuit_breaker=CircuitBreakerPolicy(failure_threshold=3, open_duration_ms=30_000),
                    deny_rules=(
                        forbid_keys_rule(["authorization"]),
                        allowed_keys_rule(["tenantId", "id"]),
                        integer_range_rule("limit", 1, 20),
                        forbid_value_pattern_rule("q", r"(?i)select", "blocked"),
                    ),
                ),
                ToolPolicy(
                    name="update_item",
                    access_level=AccessLevel.READ_ONLY,
                    max_calls=2,
                    requires=("get_item",),
                    bound_parameters=("tenantId",),
                    require_idempotency_key=True,
                    require_approval=True,
                    evidence_prefix="UI",
                    enforcement_mode=EnforcementMode.ENFORCE,
                    execution_timeout_ms=4000,
                    rate_limit=RateLimitPolicy(max_calls=5, window_ms=30_000),
                    circuit_breaker=CircuitBreakerPolicy(failure_threshold=2, open_duration_ms=30_000),
                    deny_rules=(
                        allowed_keys_rule(["id", "note"]),
                        integer_range_rule("qty", 1, 50),
                        forbid_value_pattern_rule("note", r"(?i)drop", "updated clearer reason"),
                    ),
                ),
            ),
        )

        diff = base.diff(target)
        self.assertTrue(diff.has_changes)
        self.assertFalse(diff.has_relaxations)
        self.assertEqual(("obsolete_tool",), diff.removed_tools)
        self.assertEqual(("get_item", "update_item"), diff.modified_tools)
        self.assertEqual({"EVIDENCE_PREFIX_CHANGED", "FORBID_PATTERN_REASON_CHANGED"}, {c.code for c in diff.infos})
        self.assertIn("Status: SAFE (no relaxations)", diff.to_text())
        self.assertIn("**SAFE (no relaxations)**", diff.to_markdown())

    def test_handles_custom_rules_and_cross_language_parity(self) -> None:
        custom_base = ToolPolicyBundle(
            policies=(
                ToolPolicy(
                    name="custom_tool",
                    deny_rules=(
                        lambda _t, _a: None,
                        allowed_keys_rule(["a", "b"]),
                        allowed_keys_rule(["b", "c"]),
                        integer_range_rule("x", 10, 20),
                        integer_range_rule("x", 30, 40),
                    ),
                ),
            )
        )
        custom_target = ToolPolicyBundle(
            policies=(
                ToolPolicy(
                    name="custom_tool",
                    deny_rules=(
                        lambda _t, _a: "denied",
                        allowed_keys_rule(["b", "d"]),
                        integer_range_rule("x", 1, 5),
                    ),
                ),
            )
        )
        custom_diff = custom_base.diff(custom_target)
        self.assertIsNone(custom_diff.base_digest)
        self.assertIsNone(custom_diff.target_digest)
        self.assertTrue(custom_diff.has_relaxations)
        self.assertTrue(any(c.code == "CUSTOM_DENY_RULE_CHANGED" for c in custom_diff.relaxations))
        self.assertIn("<unnamed> (<non-serializable>)", custom_diff.to_text())
        self.assertIn("`<non-serializable>`", custom_diff.to_markdown())

        with self.assertRaises(ValueError):
            diff_policy_bundles("not-a-bundle", custom_target)

        parity_base = ToolPolicyBundle(
            name="parity-base",
            defaults=None,
            policies=(
                ToolPolicy(
                    name="get_disposal",
                    access_level=AccessLevel.READ_ONLY,
                    max_calls=2,
                    bound_parameters=("accountId",),
                    deny_rules=(forbid_keys_rule(["authorization"]),),
                ),
                ToolPolicy(
                    name="retry_disposal",
                    access_level=AccessLevel.MUTATING,
                    max_calls=2,
                    requires=("get_disposal",),
                    bound_parameters=("accountId",),
                    require_approval=True,
                    enforcement_mode=EnforcementMode.ENFORCE,
                ),
            ),
        )
        parity_target = ToolPolicyBundle(
            name="parity-target",
            defaults=SessionDefaults(
                max_access_level=AccessLevel.READ_ONLY,
                max_total_calls=10,
                session_timeout_ms=30_000,
                enforcement_mode=EnforcementMode.ENFORCE,
            ),
            policies=(
                ToolPolicy(
                    name="get_disposal",
                    access_level=AccessLevel.READ_ONLY,
                    max_calls=2,
                    bound_parameters=("accountId", "disposalId"),
                    deny_rules=(forbid_keys_rule(["authorization", "api_key"]),),
                ),
                ToolPolicy(
                    name="retry_disposal",
                    access_level=AccessLevel.MUTATING,
                    max_calls=4,
                    requires=("get_disposal",),
                    bound_parameters=("accountId",),
                    require_approval=False,
                    enforcement_mode=EnforcementMode.SHADOW,
                ),
            ),
        )
        parity_diff = parity_base.diff(parity_target)
        self.assertEqual(3, len(parity_diff.relaxations))
        self.assertEqual(6, len(parity_diff.tightenings))
        self.assertEqual(1, len(parity_diff.infos))
        self.assertEqual(ChangeSeverity.RELAXATION, parity_diff.relaxations[0].severity)
        self.assertEqual(
            "704fc3d2d3a948e49e2b43aefa90de1e04de9ab8c003c2f19c4f4f7dfa1506c3",
            canonical_sha256(parity_diff.to_dict()),
        )

    def test_cli_diff_formats_and_ci_gate_exit_codes(self) -> None:
        base = ToolPolicyBundle(
            name="prod-v1",
            defaults=SessionDefaults(
                max_access_level=AccessLevel.MUTATING,
                max_total_calls=10,
                enforcement_mode=EnforcementMode.ENFORCE,
            ),
            policies=(
                ToolPolicy(name="read_item", access_level=AccessLevel.READ_ONLY, max_calls=5),
                ToolPolicy(
                    name="retry_item",
                    access_level=AccessLevel.MUTATING,
                    max_calls=2,
                    requires=("read_item",),
                    require_approval=True,
                ),
            ),
        )
        tightened = ToolPolicyBundle(
            name="prod-v2-tight",
            defaults=SessionDefaults(
                max_access_level=AccessLevel.MUTATING,
                max_total_calls=8,
                enforcement_mode=EnforcementMode.ENFORCE,
            ),
            policies=(
                ToolPolicy(name="read_item", access_level=AccessLevel.READ_ONLY, max_calls=3),
                ToolPolicy(
                    name="retry_item",
                    access_level=AccessLevel.MUTATING,
                    max_calls=2,
                    requires=("read_item",),
                    require_approval=True,
                ),
            ),
        )
        relaxed = ToolPolicyBundle(
            name="prod-v2-relaxed",
            defaults=SessionDefaults(
                max_access_level=AccessLevel.MUTATING,
                max_total_calls=10,
                enforcement_mode=EnforcementMode.ENFORCE,
            ),
            policies=(
                ToolPolicy(name="read_item", access_level=AccessLevel.READ_ONLY, max_calls=5),
                ToolPolicy(
                    name="retry_item",
                    access_level=AccessLevel.MUTATING,
                    max_calls=2,
                    requires=("read_item",),
                    require_approval=False,
                    enforcement_mode=EnforcementMode.SHADOW,
                ),
            ),
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            base_path = tmp / "base.json"
            tight_path = tmp / "tight.json"
            relaxed_path = tmp / "relaxed.json"
            base.save(base_path)
            tightened.save(tight_path)
            relaxed.save(relaxed_path)

            code, out, err = _run_cli("diff", str(base_path), str(base_path), "--fail-on-change", "--fail-on-relaxation")
            self.assertEqual(0, code, err)
            self.assertIn("Status: NO CHANGES", out)

            code, out, err = _run_cli("diff", str(base_path), str(tight_path), "--fail-on-relaxation")
            self.assertEqual(0, code, err)
            self.assertIn("Status: SAFE (no relaxations)", out)

            code, out, err = _run_cli("diff", str(base_path), str(tight_path), "--fail-on-change")
            self.assertEqual(1, code, err)

            code, out, err = _run_cli(
                "diff",
                str(base_path),
                str(relaxed_path),
                "--format",
                "json",
                "--fail-on-relaxation",
            )
            self.assertEqual(1, code, err)
            parsed = json.loads(out)
            self.assertTrue(parsed["hasRelaxations"])
            self.assertEqual(2, parsed["summary"]["relaxations"])

            code, out, err = _run_cli("diff", str(base_path), str(relaxed_path), "--format", "markdown")
            self.assertEqual(0, code, err)
            self.assertIn("## ToolGuard Policy Bundle Diff", out)
            self.assertIn("`APPROVAL_DISABLED`", out)
            self.assertIn("`ENFORCEMENT_MODE_RELAXED`", out)

            env = dict(os.environ)
            env["PYTHONPATH"] = str(PYTHON_SRC)
            proc = subprocess.run(
                [sys.executable, "-m", "msa_toolguard", "diff", str(base_path), str(relaxed_path), "--fail-on-relaxation"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(1, proc.returncode)
            self.assertIn("RELAXATIONS DETECTED", proc.stdout)

            code, _out, err = _run_cli("diff", str(tmp / "missing.json"), str(base_path))
            self.assertEqual(1, code)
            self.assertIn("Error:", err)


if __name__ == "__main__":
    unittest.main()
