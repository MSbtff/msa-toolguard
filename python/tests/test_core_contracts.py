"""Contract compatibility and core guardrail unit tests for msa_toolguard."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import re
import unittest

from msa_toolguard import (
    AccessLevel,
    AgentOutput,
    AuditLogFormatter,
    AuditTrailListener,
    GuardrailError,
    InMemoryToolExecutionStore,
    OutputVerifier,
    ToolExecutionOutcome,
    ToolExecutionStatus,
    ToolPolicy,
    ToolSession,
    UncertainExecutionError,
    VerificationExhaustedError,
    VerifiedAgentRunner,
    ViolationCode,
    allowed_keys_rule,
    canonical_json,
    canonical_sha256,
    forbid_keys_rule,
    integer_range_rule,
)

CONTRACTS_DIR = Path(__file__).resolve().parents[2] / "contracts"


class CoreContractsTest(unittest.TestCase):
    def test_contracts_json_schema_alignment(self) -> None:
        policy_schema = json.loads((CONTRACTS_DIR / "tool-policy-v1.schema.json").read_text(encoding="utf-8"))
        evidence_schema = json.loads((CONTRACTS_DIR / "evidence-record-v1.schema.json").read_text(encoding="utf-8"))
        audit_schema = json.loads((CONTRACTS_DIR / "audit-event-v1.schema.json").read_text(encoding="utf-8"))

        policy = ToolPolicy(
            name="get_stock_movements",
            access_level=AccessLevel.READ_ONLY,
            max_calls=3,
            requires=("get_disposal",),
            bound_parameters=("accountId",),
            evidence_prefix="E",
        )
        policy_dict = policy.to_contract_dict()
        self.assertTrue(set(policy_schema["required"]).issubset(policy_dict))
        self.assertTrue(set(policy_dict).issubset(policy_schema["properties"]))
        self.assertRegex(policy_dict["name"], policy_schema["properties"]["name"]["pattern"])
        self.assertIn(policy_dict["accessLevel"], policy_schema["properties"]["accessLevel"]["enum"])
        self.assertRegex(policy_dict["evidencePrefix"], policy_schema["properties"]["evidencePrefix"]["pattern"])
        self.assertEqual(policy, ToolPolicy.from_contract_dict(policy_dict))

        fixed_time = datetime(2026, 11, 19, 9, 0, 0, tzinfo=timezone.utc)
        audit = AuditTrailListener(AuditLogFormatter(), clock=lambda: fixed_time)
        session = ToolSession(
            session_id="sess-py-1",
            clock=lambda: fixed_time,
            listeners=[audit],
        )
        session.register_tool(
            ToolPolicy(name="get_disposal", max_calls=1),
            lambda args: ToolExecutionOutcome.completed({"status": "PENDING", "authorization": "Bearer secret-val"}),
        )
        session.execute("get_disposal", {})

        evidence_dict = json.loads(AuditLogFormatter().format_evidence_json(session.evidence_ledger.all()[0]))
        self.assertTrue(set(evidence_schema["required"]).issubset(evidence_dict))
        self.assertTrue(set(evidence_dict).issubset(evidence_schema["properties"]))
        self.assertRegex(evidence_dict["evidenceId"], evidence_schema["properties"]["evidenceId"]["pattern"])
        self.assertRegex(evidence_dict["digest"], evidence_schema["properties"]["digest"]["pattern"])
        self.assertEqual("[REDACTED]", evidence_dict["facts"]["authorization"])

        audit_dict = json.loads(audit.to_json_lines()[0])
        self.assertTrue(set(audit_schema["required"]).issubset(audit_dict))
        self.assertTrue(set(audit_dict).issubset(audit_schema["properties"]))
        self.assertIn(audit_dict["status"], audit_schema["properties"]["status"]["enum"])
        self.assertTrue(audit_dict["allowed"])

    def test_session_enforces_policy_scope_deny_rules_and_idempotency(self) -> None:
        attempts = 0
        store = InMemoryToolExecutionStore()
        session = ToolSession(
            scope_key="acct-1",
            max_access_level=AccessLevel.MUTATING,
            max_total_calls=10,
            bound_parameters={"accountId": 7, "disposalId": "disp-1"},
            execution_store=store,
        )
        session.register_tool(
            ToolPolicy(
                name="get_disposal",
                access_level=AccessLevel.READ_ONLY,
                max_calls=1,
                bound_parameters=("accountId", "disposalId"),
            ),
            lambda args: ToolExecutionOutcome.completed({"status": "PENDING", "accountId": args["accountId"]}),
        )
        session.register_tool(
            ToolPolicy(
                name="get_stock_movements",
                access_level=AccessLevel.READ_ONLY,
                max_calls=2,
                requires=("get_disposal",),
                deny_rules=(integer_range_rule("page", 0, 10), forbid_keys_rule(["authorization"])),
            ),
            lambda args: ToolExecutionOutcome.completed({"page": args["page"], "matched": True}),
        )

        def retry_handler(args: dict) -> ToolExecutionOutcome:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise UncertainExecutionError("response lost")
            return ToolExecutionOutcome.completed({"movementId": 9001, "quantityAfter": 17})

        session.register_tool(
            ToolPolicy(
                name="retry_disposal",
                access_level=AccessLevel.MUTATING,
                max_calls=5,
                requires=("get_disposal",),
                bound_parameters=("accountId", "disposalId"),
            ),
            retry_handler,
        )

        with self.assertRaises(GuardrailError) as ctx:
            session.execute("get_stock_movements", {"page": 0})
        self.assertEqual(ViolationCode.PREREQUISITE_NOT_MET, ctx.exception.violation.code)

        with self.assertRaises(GuardrailError) as ctx:
            session.execute("get_disposal", {"disposalId": "disp-other"})
        self.assertEqual(ViolationCode.SCOPE_VIOLATION, ctx.exception.violation.code)

        detail = session.execute("get_disposal", {})
        self.assertEqual("E1", detail.evidence_id)
        self.assertEqual(7, detail.facts["accountId"])

        with self.assertRaises(GuardrailError) as ctx:
            session.execute("get_stock_movements", {"page": -1})
        self.assertEqual(ViolationCode.POLICY_DENIED, ctx.exception.violation.code)

        with self.assertRaises(GuardrailError) as ctx:
            session.execute("get_stock_movements", {"page": 0, "authorization": "Bearer x"})
        self.assertEqual(ViolationCode.POLICY_DENIED, ctx.exception.violation.code)

        with self.assertRaises(GuardrailError) as ctx:
            session.execute("retry_disposal", {})
        self.assertEqual(ViolationCode.MISSING_IDEMPOTENCY_KEY, ctx.exception.violation.code)

        first = session.execute("retry_disposal", {"reason": "expired"}, request_id="req-1")
        self.assertEqual(ToolExecutionStatus.PENDING, first.status)
        self.assertFalse(first.replayed)

        with self.assertRaises(GuardrailError) as ctx:
            session.execute("retry_disposal", {"reason": "different"}, request_id="req-1")
        self.assertEqual(ViolationCode.IDEMPOTENCY_CONFLICT, ctx.exception.violation.code)

        second = session.execute("retry_disposal", {"reason": "expired"}, request_id="req-1")
        self.assertEqual(ToolExecutionStatus.COMPLETED, second.status)
        self.assertFalse(second.replayed)
        self.assertEqual(9001, second.facts["movementId"])

        third = session.execute("retry_disposal", {"reason": "expired"}, request_id="req-1")
        self.assertEqual(ToolExecutionStatus.COMPLETED, third.status)
        self.assertTrue(third.replayed)
        self.assertEqual(2, attempts)

    def test_verified_agent_runner_auto_repairs_and_exhausts(self) -> None:
        session = ToolSession()
        session.register_tool(
            ToolPolicy(name="get_disposal", max_calls=1),
            lambda args: ToolExecutionOutcome.completed({"status": "PENDING"}),
        )
        verifier = OutputVerifier(
            required_tools=["get_disposal"],
            invariants=[
                (
                    "STATUS_MATCH",
                    lambda out, ledger: out.conclusion == "pending",
                    "Conclusion must match evidence",
                    "Set conclusion to 'pending'.",
                )
            ],
        )
        runner = VerifiedAgentRunner(verifier, max_attempts=3)

        def attempt(sess: ToolSession, prior: tuple, num: int) -> AgentOutput:
            if num == 1:
                sess.execute("get_disposal", {})
                return AgentOutput(conclusion="completed", cited_evidence_ids=("E99",))
            self.assertTrue(any(f.code == "UNKNOWN_EVIDENCE_ID" for f in prior))
            return AgentOutput(conclusion="pending", cited_evidence_ids=tuple(sess.evidence_ledger.all_ids()))

        result = runner.run_or_raise(session, attempt)
        self.assertTrue(result.verified)
        self.assertEqual(2, result.attempts)
        self.assertEqual(("E1",), result.output.cited_evidence_ids)

        failing_runner = VerifiedAgentRunner(verifier, max_attempts=2)
        with self.assertRaises(VerificationExhaustedError) as ctx:
            failing_runner.run_or_raise(session, lambda s, p, n: AgentOutput("wrong", ("E99",)))
        self.assertEqual(2, ctx.exception.result.attempts)

    def test_canonical_digest_matches_shared_contract_vectors(self) -> None:
        doc = json.loads((CONTRACTS_DIR / "canonical-digest-vectors-v1.json").read_text(encoding="utf-8"))
        vectors = doc["vectors"]
        self.assertGreater(len(vectors), 0)
        for vector in vectors:
            name = vector["name"]
            self.assertEqual(
                vector["expectedCanonicalJson"],
                canonical_json(vector["input"]),
                f"canonical JSON mismatch for {name}",
            )
            self.assertEqual(
                vector["expectedSha256"],
                canonical_sha256(vector["input"]),
                f"SHA-256 mismatch for {name}",
            )

    def test_case_insensitive_forbid_keys_and_allowed_keys_rules(self) -> None:
        session = ToolSession(bound_parameters={"accountId": 7})
        session.register_tool(
            ToolPolicy(
                name="search_items",
                max_calls=5,
                bound_parameters=("accountId",),
                deny_rules=(
                    forbid_keys_rule(["authorization", "api_key"]),
                    allowed_keys_rule(["accountId", "query"]),
                ),
            ),
            lambda args: ToolExecutionOutcome.completed({"query": args.get("query")}),
        )

        with self.assertRaises(GuardrailError) as auth_ctx:
            session.execute("search_items", {"Authorization": "Bearer secret", "query": "milk"})
        self.assertEqual(ViolationCode.POLICY_DENIED, auth_ctx.exception.violation.code)

        with self.assertRaises(GuardrailError) as extra_ctx:
            session.execute("search_items", {"query": "milk", "unexpected": True})
        self.assertEqual(ViolationCode.POLICY_DENIED, extra_ctx.exception.violation.code)

        ok = session.execute("search_items", {"query": "milk"})
        self.assertEqual(ToolExecutionStatus.COMPLETED, ok.status)

    def test_audit_log_formatter_markdown_table_escaping_and_session_json_parity(self) -> None:
        fixed_time = datetime(2026, 12, 3, 2, 0, 0, tzinfo=timezone.utc)
        formatter = AuditLogFormatter()
        audit = AuditTrailListener(formatter, clock=lambda: fixed_time)
        session = ToolSession(
            session_id="sess`md",
            max_access_level=AccessLevel.MUTATING,
            clock=lambda: fixed_time,
            listeners=[audit],
        )
        session.register_tool(
            ToolPolicy(name="get_disposal", max_calls=2),
            lambda args: ToolExecutionOutcome.completed({"note": "a|b\nc", "token": "secret-123"}),
        )
        session.execute("get_disposal", {}, request_id="req|1\n2")

        verifier = OutputVerifier(required_tools=["get_disposal", "missing_tool"])
        verification = verifier.verify(AgentOutput("done", ("E1",)), session.evidence_ledger)
        self.assertFalse(verification.verified)

        md = formatter.format_session_markdown("sess`md", audit.entries(), session.evidence_ledger, verification)
        self.assertIn("## ToolGuard Audit Report (`sess'md`)", md)
        self.assertIn("|---|---|---|---|---|---|", md)
        self.assertNotIn("|---|---|---|---|---|---\n", md)
        self.assertIn("| Evidence ID | Tool | Status | Request ID | Digest (prefix) | Facts |", md)
        self.assertIn("`req\\|1 2`", md)
        self.assertIn("a\\|b\\nc", md)
        self.assertIn("[REDACTED]", md)
        self.assertNotIn("secret-123", md)
        self.assertIn("### Verification Failures", md)
        self.assertIn("REQUIRED_TOOL_MISSING", md)

        session_doc = json.loads(
            formatter.format_session_json("sess`md", audit.entries(), session.evidence_ledger, verification)
        )
        self.assertEqual("sess`md", session_doc["sessionId"])
        self.assertEqual(1, len(session_doc["events"]))
        self.assertEqual(1, len(session_doc["evidence"]))
        self.assertEqual("[REDACTED]", session_doc["evidence"][0]["facts"]["token"])
        self.assertFalse(session_doc["verification"]["verified"])
        self.assertEqual(1, len(session_doc["verification"]["failures"]))

    def test_bound_parameter_rejects_bool_for_int_and_preserves_handler_error_on_listener_failure(self) -> None:
        def failing_listener(_event) -> None:
            raise KeyError("listener broken")

        session = ToolSession(
            bound_parameters={"accountId": 1},
            listeners=[failing_listener],
        )
        session.register_tool(
            ToolPolicy(name="get_account", bound_parameters=("accountId",), max_calls=5),
            lambda args: ToolExecutionOutcome.completed({"accountId": args["accountId"]}),
        )
        session.register_tool(
            ToolPolicy(name="crash_tool", max_calls=2),
            lambda args: (_ for _ in ()).throw(ValueError("original handler failure")),
        )

        with self.assertRaises(ValueError) as err_ctx:
            session.execute("crash_tool", {})
        self.assertEqual("original handler failure", str(err_ctx.exception))

        clean_session = ToolSession(bound_parameters={"accountId": 1})
        clean_session.register_tool(
            ToolPolicy(name="get_account", bound_parameters=("accountId",), max_calls=5),
            lambda args: ToolExecutionOutcome.completed({"accountId": args["accountId"]}),
        )
        with self.assertRaises(GuardrailError) as bool_ctx:
            clean_session.execute("get_account", {"accountId": True})
        self.assertEqual(ViolationCode.SCOPE_VIOLATION, bool_ctx.exception.violation.code)

        ok = clean_session.execute("get_account", {"accountId": 1})
        self.assertEqual(ToolExecutionStatus.COMPLETED, ok.status)

    def test_canonical_json_rejects_non_finite_and_deny_rules_inspect_nested_keys_and_patterns(self) -> None:
        from msa_toolguard import forbid_value_pattern_rule

        with self.assertRaises(ValueError):
            canonical_json({"x": float("nan")})
        with self.assertRaises(ValueError):
            canonical_json({"x": float("inf")})

        session = ToolSession()
        session.register_tool(
            ToolPolicy(
                name="search_docs",
                max_calls=5,
                deny_rules=(
                    forbid_keys_rule(["authorization", "api_key"]),
                    forbid_value_pattern_rule("query", r"DROP\s+TABLE", "SQL injection blocked"),
                ),
            ),
            lambda args: ToolExecutionOutcome.completed({"query": args.get("query")}),
        )

        with self.assertRaises(GuardrailError) as nested_dict:
            session.execute("search_docs", {"headers": {"Authorization": "Bearer secret"}})
        self.assertEqual(ViolationCode.POLICY_DENIED, nested_dict.exception.violation.code)
        self.assertIn("headers.Authorization", nested_dict.exception.violation.message)

        with self.assertRaises(GuardrailError) as nested_list:
            session.execute("search_docs", {"items": [{" API_KEY ": "sk-1"}]})
        self.assertEqual(ViolationCode.POLICY_DENIED, nested_list.exception.violation.code)

        with self.assertRaises(GuardrailError) as pattern_ctx:
            session.execute("search_docs", {"query": "SELECT 1; DROP TABLE users"})
        self.assertEqual(ViolationCode.POLICY_DENIED, pattern_ctx.exception.violation.code)
        self.assertIn("SQL injection blocked", pattern_ctx.exception.violation.message)

        with self.assertRaises(ValueError):
            ToolPolicy.from_contract_dict({"name": "ok_tool", "accessLevel": "READ_ONLY", "maxCalls": 1, "requires": [""]})
        with self.assertRaises(ValueError):
            ToolPolicy.from_contract_dict({"name": "ok_tool", "accessLevel": "READ_ONLY", "maxCalls": 1, "requireApproval": "yes"})

    def test_output_verifier_blocks_secret_leaks_and_triggers_auto_repair(self) -> None:
        session = ToolSession()
        session.register_tool(
            ToolPolicy(name="get_disposal", max_calls=2),
            lambda args: ToolExecutionOutcome.completed({"status": "PENDING"}),
        )
        session.execute("get_disposal", {})

        verifier = OutputVerifier(
            required_tools=["get_disposal"],
            forbid_default_secrets=True,
            forbid_output_patterns=[(r"\bSSN-\d{3}-\d{2}-\d{4}\b", "PII pattern blocked")],
        )

        secret_value = "Bearer super-secret-jwt-token-98765"
        leaked = AgentOutput(
            conclusion=f"Checked with {secret_value} and SSN-123-45-6789",
            cited_evidence_ids=("E1",),
            attributes={"nested": [{"authorization": "hidden", "pem": "-----BEGIN PRIVATE KEY-----"}]},
        )
        res = verifier.verify(leaked, session.evidence_ledger)
        self.assertFalse(res.verified)
        codes = {f.code for f in res.failures}
        self.assertIn("FORBIDDEN_OUTPUT_KEY", codes)
        self.assertIn("SECRET_LEAK_DETECTED", codes)
        self.assertIn("FORBIDDEN_OUTPUT_PATTERN", codes)
        for f in res.failures:
            self.assertNotIn("super-secret-jwt-token-98765", f.message)
            self.assertNotIn("SSN-123-45-6789", f.message)

        runner = VerifiedAgentRunner(verifier, max_attempts=2)

        def repair_attempt(sess: ToolSession, prior: tuple, num: int) -> AgentOutput:
            if num == 1:
                return AgentOutput(
                    conclusion="Leaked key sk-live-abcdef1234567890",
                    cited_evidence_ids=("E1",),
                )
            self.assertTrue(any(f.code == "SECRET_LEAK_DETECTED" for f in prior))
            return AgentOutput(
                conclusion="Disposal is pending verification.",
                cited_evidence_ids=("E1",),
                attributes={"status": "PENDING"},
            )

        repaired = runner.run_or_raise(session, repair_attempt)
        self.assertTrue(repaired.verified)
        self.assertEqual(2, repaired.attempts)


if __name__ == "__main__":
    unittest.main()
