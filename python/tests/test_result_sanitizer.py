"""Unit tests for ToolResultSanitizer and ToolSession post-execution sanitization."""

from __future__ import annotations

import unittest

from msa_toolguard import (
    NOOP_RESULT_SANITIZER,
    AccessLevel,
    InMemoryToolExecutionStore,
    ToolExecutionOutcome,
    ToolExecutionStatus,
    ToolPolicy,
    ToolResultSanitizer,
    ToolSession,
    UncertainExecutionError,
    canonical_json,
)


class ToolResultSanitizerTest(unittest.TestCase):
    def test_noop_passes_through_and_validates_arguments(self) -> None:
        self.assertTrue(NOOP_RESULT_SANITIZER.is_noop)
        self.assertTrue(ToolResultSanitizer.noop().is_noop)
        self.assertTrue(ToolResultSanitizer().is_noop)

        raw = ToolExecutionOutcome.completed({"authorization": "Bearer secret-1234567890"})
        self.assertIs(raw, NOOP_RESULT_SANITIZER.sanitize(raw))
        self.assertEqual("raw", NOOP_RESULT_SANITIZER.sanitize_text("raw"))
        self.assertEqual(raw.facts, NOOP_RESULT_SANITIZER.sanitize_facts(raw.facts))
        self.assertEqual("val", NOOP_RESULT_SANITIZER.sanitize_value("val"))
        self.assertIsNone(ToolResultSanitizer.defaults().sanitize_text(None))
        self.assertIsNone(ToolResultSanitizer.defaults().sanitize_value(None))
        self.assertEqual({}, ToolResultSanitizer.defaults().sanitize_facts({}))
        self.assertEqual({}, ToolResultSanitizer.defaults().sanitize_facts(None))

        with self.assertRaises(ValueError):
            ToolResultSanitizer(max_string_length=0)
        with self.assertRaises(ValueError):
            ToolResultSanitizer(max_string_length=True)
        with self.assertRaises(ValueError):
            ToolResultSanitizer(max_collection_items=0)
        with self.assertRaises(ValueError):
            ToolResultSanitizer(redact_patterns=[" "])
        with self.assertRaises(ValueError):
            ToolSession(result_sanitizer="invalid")

    def test_redacts_keys_multiline_pem_secret_keys_and_truncates_idempotently(self) -> None:
        sanitizer = ToolResultSanitizer(
            redact_default_secrets=True,
            redact_keys=["custom_pin"],
            redact_patterns=[r"\bSSN-\d{3}-\d{2}-\d{4}\b"],
            max_string_length=48,
            max_collection_items=2,
        )
        self.assertFalse(sanitizer.is_noop)
        self.assertIn("custom_pin", sanitizer.redacted_keys)
        self.assertGreater(len(sanitizer.redacted_patterns), 0)
        self.assertEqual(48, sanitizer.max_string_length)
        self.assertEqual(2, sanitizer.max_collection_items)

        pem_block = (
            "key:\n-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEAsecretBodyLine1\nsecretBodyLine2\n"
            "-----END RSA PRIVATE KEY-----\nend"
        )
        unclosed_pem = "-----BEGIN PRIVATE KEY-----\nunclosedSecretBodyData"

        raw = ToolExecutionOutcome.rejected(
            "UPSTREAM_FAIL",
            "Upstream rejected password=supersecretvalue with long detail " + ("x" * 60),
            {
                "Authorization": "Bearer top-secret-token-99999999",
                "custom_pin": "9876",
                "sk-live-abcdef1234567890": "value-under-secret-key",
                "pem": pem_block,
                "unclosedPem": unclosed_pem,
                "inline": "user SSN-123-45-6789 ghp_1234567890abcdefghij",
                "longNote": "Bearer secret-token-1234567890 " + ("a" * 80),
                "items": ["first", "AKIA1234567890ABCDEF", "dropped-third"],
                "nested": ({"password": "hunter2"}, "keep", "drop"),
                "count": 42,
            },
        )

        sanitized = sanitizer.sanitize(raw)
        self.assertEqual(ToolExecutionStatus.REJECTED, sanitized.status)
        self.assertEqual("UPSTREAM_FAIL", sanitized.rejection_code)
        assert sanitized.message is not None
        self.assertNotIn("supersecretvalue", sanitized.message)
        self.assertIn("[REDACTED]", sanitized.message)
        self.assertTrue(sanitized.message.endswith("...[TRUNCATED]"))
        self.assertLessEqual(len(sanitized.message), 48)

        facts = sanitized.facts
        self.assertEqual("[REDACTED]", facts["Authorization"])
        self.assertEqual("[REDACTED]", facts["custom_pin"])
        self.assertNotIn("sk-live-abcdef1234567890", facts)
        self.assertEqual("[REDACTED]", facts["[REDACTED_KEY]"])
        self.assertNotIn("secretBodyLine1", facts["pem"])
        self.assertNotIn("secretBodyLine2", facts["pem"])
        self.assertIn("[REDACTED]", facts["pem"])
        self.assertEqual("[REDACTED]", facts["unclosedPem"])
        self.assertNotIn("SSN-123-45-6789", facts["inline"])
        self.assertNotIn("ghp_1234567890abcdefghij", facts["inline"])
        self.assertNotIn("secret-token-1234567890", facts["longNote"])
        self.assertEqual(48, len(facts["longNote"]))
        self.assertTrue(facts["longNote"].endswith("...[TRUNCATED]"))
        self.assertEqual(["first", "[REDACTED]"], facts["items"])
        self.assertEqual([{"password": "[REDACTED]"}, "keep"], facts["nested"])
        self.assertEqual(42, facts["count"])

        self.assertEqual(sanitized, sanitizer.sanitize(sanitized))

        tiny = ToolResultSanitizer(max_string_length=5)
        self.assertEqual("abcde", tiny.sanitize_text("abcdefghij"))
        self.assertEqual("abcde", tiny.sanitize_text(tiny.sanitize_text("abcdefghij")))

        deep: dict = {"leaf": "ok"}
        for _ in range(70):
            deep = {"n": deep}
        sanitized_deep = sanitizer.sanitize_facts(deep)
        self.assertIn("[REDACTED]", canonical_json(sanitized_deep))

    def test_integrates_with_tool_session_across_completed_pending_and_replayed(self) -> None:
        shared_store = InMemoryToolExecutionStore()
        read_policy = ToolPolicy(name="fetch_profile", max_calls=5)
        mutate_policy = ToolPolicy(name="sync_profile", access_level=AccessLevel.MUTATING, max_calls=5)

        unsanitized = ToolSession(
            scope_key="tenant-san",
            max_access_level=AccessLevel.MUTATING,
            execution_store=shared_store,
        )
        unsanitized.register_tool(
            mutate_policy,
            lambda args: ToolExecutionOutcome.completed({"authorization": "Bearer raw-stored-secret-9999"}),
        )
        stored_raw = unsanitized.execute("sync_profile", {"id": 1}, request_id="req-replay-1")
        self.assertEqual("Bearer raw-stored-secret-9999", stored_raw.facts["authorization"])

        sanitizer = ToolResultSanitizer.defaults(max_string_length=80)
        sanitized_session = ToolSession(
            scope_key="tenant-san",
            max_access_level=AccessLevel.MUTATING,
            execution_store=shared_store,
            result_sanitizer=sanitizer,
        )
        self.assertIs(sanitizer, sanitized_session.result_sanitizer)

        sanitized_session.register_tool(
            read_policy,
            lambda args: ToolExecutionOutcome.completed(
                {
                    "user": "alice",
                    "api_key": "sk-live-secret1234567890",
                    "note": "Token Bearer hidden-bearer-token-12345",
                }
            ),
        )

        def fail_uncertain(_args: dict) -> ToolExecutionOutcome:
            raise UncertainExecutionError("Upstream timeout with Bearer leaked-pending-token-12345")

        sanitized_session.register_tool(mutate_policy, fail_uncertain)

        read_out = sanitized_session.execute("fetch_profile", {})
        self.assertEqual("alice", read_out.facts["user"])
        self.assertEqual("[REDACTED]", read_out.facts["api_key"])
        self.assertEqual("Token [REDACTED]", read_out.facts["note"])
        assert read_out.evidence_id is not None
        read_evidence = sanitized_session.evidence_ledger.find(read_out.evidence_id)
        assert read_evidence is not None
        self.assertEqual("[REDACTED]", read_evidence.facts["api_key"])
        self.assertEqual("Token [REDACTED]", read_evidence.facts["note"])

        pending_out = sanitized_session.execute("sync_profile", {"id": 2}, request_id="req-pending-1")
        self.assertEqual(ToolExecutionStatus.PENDING, pending_out.status)
        assert pending_out.message is not None
        self.assertNotIn("leaked-pending-token-12345", pending_out.message)
        self.assertIn("[REDACTED]", pending_out.message)
        assert pending_out.evidence_id is not None
        pending_evidence = sanitized_session.evidence_ledger.find(pending_out.evidence_id)
        assert pending_evidence is not None
        self.assertEqual(pending_out.message, pending_evidence.facts["reason"])

        replayed_out = sanitized_session.execute("sync_profile", {"id": 1}, request_id="req-replay-1")
        self.assertTrue(replayed_out.replayed)
        self.assertEqual("[REDACTED]", replayed_out.facts["authorization"])
        assert replayed_out.evidence_id is not None
        replayed_evidence = sanitized_session.evidence_ledger.find(replayed_out.evidence_id)
        assert replayed_evidence is not None
        self.assertEqual("[REDACTED]", replayed_evidence.facts["authorization"])


if __name__ == "__main__":
    unittest.main()
