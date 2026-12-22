"""Unit and subprocess tests for toolguard audit verify and audit summary CLI commands."""

from __future__ import annotations

from datetime import datetime, timezone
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
    EnforcementMode,
    GuardrailError,
    InMemoryToolExecutionStore,
    JsonlFileAuditSink,
    ToolExecutionOutcome,
    ToolPolicy,
    ToolSession,
    summarize_audit_jsonl,
    verify_audit_jsonl,
)
from msa_toolguard.cli import main as cli_main

PYTHON_SRC = Path(__file__).resolve().parents[1] / "src"


def _run_cli(*argv: str) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    code = cli_main(list(argv), stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


class AuditCliAnalysisTest(unittest.TestCase):
    def test_verify_and_summary_on_live_enforce_and_shadow_jsonl_logs(self) -> None:
        fixed = datetime(2026, 12, 22, 10, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            enforce_log = tmp / "enforce.jsonl"
            shadow_log = tmp / "shadow.jsonl"

            with JsonlFileAuditSink(enforce_log, clock=lambda: fixed) as sink:
                store = InMemoryToolExecutionStore()
                session = ToolSession(
                    session_id="sess-enforce",
                    max_access_level=AccessLevel.MUTATING,
                    execution_store=store,
                    listeners=[sink],
                    clock=lambda: fixed,
                )
                session.register_tool(
                    ToolPolicy(name="read_order", max_calls=5),
                    lambda args: ToolExecutionOutcome.completed({"id": 1, "authorization": "Bearer top-secret-val"}),
                )
                session.register_tool(
                    ToolPolicy(name="refund_order", access_level=AccessLevel.MUTATING, max_calls=5, require_approval=True),
                    lambda args: ToolExecutionOutcome.completed({"refunded": True}),
                )
                session.register_tool(
                    ToolPolicy(name="update_note", access_level=AccessLevel.MUTATING, max_calls=5),
                    lambda args: ToolExecutionOutcome.completed({"updated": True}),
                )

                session.execute("read_order", {})
                session.execute("update_note", {"note": "hi"}, request_id="req-note-1")
                session.execute("update_note", {"note": "hi"}, request_id="req-note-1")
                with self.assertRaises(GuardrailError):
                    session.execute("refund_order", {"amount": 50}, request_id="req-ref-1")
                sink.write_evidence(session.evidence_ledger.all()[0])

            with JsonlFileAuditSink(shadow_log, clock=lambda: fixed) as sink:
                shadow_session = ToolSession(
                    session_id="sess-shadow",
                    max_access_level=AccessLevel.MUTATING,
                    enforcement_mode=EnforcementMode.SHADOW,
                    listeners=[sink],
                    clock=lambda: fixed,
                )
                shadow_session.register_tool(
                    ToolPolicy(
                        name="refund_order",
                        access_level=AccessLevel.MUTATING,
                        requires=("read_order",),
                        require_approval=True,
                    ),
                    lambda args: ToolExecutionOutcome.completed({"dryRun": True}),
                )
                shadow_session.execute("refund_order", {"amount": 99}, request_id="req-sh-1")

            code, out, err = _run_cli("audit", "verify", str(enforce_log), str(shadow_log), "--check-secrets")
            self.assertEqual(0, code, err)
            self.assertIn("VALID files=2", out)
            self.assertIn("events=7", out)
            self.assertIn("evidence=1", out)

            code, out, err = _run_cli("audit", "verify", str(enforce_log), str(shadow_log), "--json")
            self.assertEqual(0, code, err)
            report = json.loads(out)
            self.assertTrue(report["valid"])
            self.assertEqual(7, report["eventCount"])
            self.assertEqual(1, report["evidenceCount"])

            code, _out, err = _run_cli("audit", "verify", str(enforce_log), "--events-only")
            self.assertEqual(1, code)
            self.assertIn("UNEXPECTED_EVIDENCE_RECORD", err)

            code, out, err = _run_cli("audit", "verify", str(shadow_log), "--events-only")
            self.assertEqual(0, code, err)
            self.assertIn("VALID files=1", out)

            code, out, err = _run_cli("audit", "summary", str(enforce_log), str(shadow_log), "--format", "json")
            self.assertEqual(0, code, err)
            summary = json.loads(out)
            self.assertEqual(2, summary["filesAnalyzed"])
            self.assertEqual(2, summary["uniqueSessions"])
            self.assertEqual(7, summary["totalEvents"])
            self.assertEqual(5, summary["totalExecutions"])
            self.assertEqual(4, summary["allowedExecutions"])
            self.assertEqual(1, summary["blockedExecutions"])
            self.assertEqual(1, summary["replayedExecutions"])
            self.assertEqual(2, summary["shadowedViolations"])
            self.assertEqual(1, summary["evidenceRecords"])
            self.assertFalse(summary["readyToEnforce"])
            self.assertEqual({"APPROVAL_REQUIRED": 1}, summary["byViolation"])
            self.assertEqual(
                {"APPROVAL_REQUIRED": 1, "PREREQUISITE_NOT_MET": 1},
                summary["byShadowViolation"],
            )
            self.assertEqual(2, summary["byTool"]["refund_order"]["shadowed"])

            code, out, err = _run_cli(
                "audit", "summary", str(enforce_log), str(shadow_log), "--format", "text", "--fail-on-shadow"
            )
            self.assertEqual(1, code)
            self.assertIn("Shadow Violations: 2 (readyToEnforce=False)", out)
            self.assertIn("Shadowed Violations: APPROVAL_REQUIRED=1, PREREQUISITE_NOT_MET=1", out)

            code, out, err = _run_cli(
                "audit", "summary", str(enforce_log), "--session", "sess-enforce", "--fail-on-shadow"
            )
            self.assertEqual(0, code, err)
            self.assertIn("readyToEnforce=True", out)

            code, _out, _err = _run_cli(
                "audit", "summary", str(enforce_log), "--tool", "refund_order", "--fail-on-blocked"
            )
            self.assertEqual(1, code)

            code, md_out, err = _run_cli(
                "audit", "summary", str(enforce_log), str(shadow_log), "--format", "markdown"
            )
            self.assertEqual(0, code, err)
            self.assertIn("## ToolGuard Audit Log Summary", md_out)
            self.assertIn("### Shadow Violations by Code", md_out)
            self.assertIn("| `APPROVAL_REQUIRED` | 1 |", md_out)
            self.assertIn("### Per-Tool Breakdown", md_out)

            env = dict(os.environ)
            env["PYTHONPATH"] = str(PYTHON_SRC)
            proc = subprocess.run(
                [sys.executable, "-m", "msa_toolguard", "audit", "summary", str(shadow_log), "--format", "json"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(0, proc.returncode, proc.stderr)
            self.assertEqual(2, json.loads(proc.stdout)["shadowedViolations"])

    def test_verify_detects_malformed_lines_schema_violations_and_unredacted_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bad_log = tmp / "bad.jsonl"
            bad_log.write_text(
                "\n".join(
                    [
                        "not-json",
                        "[1, 2, 3]",
                        '{"timestamp":"2026-12-22T10:00:00Z","sessionId":"s1","toolName":"t","allowed":true,"replayed":false,"elapsedMs":NaN}',
                        '{"timestamp":"bad-date","sessionId":"","toolName":123,"allowed":"yes","replayed":0,"shadowed":"no","violationCode":"BOGUS","status":"BOGUS","elapsedMs":-1,"extra":1}',
                        '{"evidenceId":"bad-id","toolName":"","status":"BOGUS","requestId":99,"recordedAt":"not-a-date","digest":"short","facts":[],"unknown":true}',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            code, out, err = _run_cli("audit", "verify", str(bad_log), "--json")
            self.assertEqual(1, code)
            self.assertEqual("", err)
            report = json.loads(out)
            self.assertFalse(report["valid"])
            codes = {item["code"] for item in report["errors"]}
            self.assertIn("INVALID_JSON", codes)
            self.assertIn("INVALID_JSON_TYPE", codes)
            self.assertIn("SCHEMA_UNEXPECTED_FIELD", codes)
            self.assertIn("SCHEMA_INVALID_FIELD", codes)

            with self.assertRaises(ValueError):
                summarize_audit_jsonl([bad_log])
            with self.assertRaises(ValueError):
                verify_audit_jsonl([])
            with self.assertRaises(ValueError):
                summarize_audit_jsonl([])

            leak_log = tmp / "leak.jsonl"
            leaked_token = "sk-live-unredacted1234567890"
            leak_log.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "evidenceId": "E1",
                                "toolName": "get_secret",
                                "status": "COMPLETED",
                                "requestId": None,
                                "recordedAt": "2026-12-22T10:00:00Z",
                                "digest": "a" * 64,
                                "facts": {"password": "plain-password-123"},
                            }
                        ),
                        json.dumps(
                            {
                                "evidenceId": "E2",
                                "toolName": "get_key",
                                "status": "COMPLETED",
                                "requestId": None,
                                "recordedAt": "2026-12-22T10:00:00Z",
                                "digest": "b" * 64,
                                "facts": {leaked_token: "ok"},
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            plain_report = verify_audit_jsonl([leak_log], check_secrets=False)
            self.assertTrue(plain_report.valid)

            code, out, _err = _run_cli("audit", "verify", str(leak_log), "--check-secrets", "--json")
            self.assertEqual(1, code)
            secret_report = json.loads(out)
            self.assertFalse(secret_report["valid"])
            self.assertEqual(2, secret_report["errorCount"])
            self.assertTrue(all(e["code"] == "UNREDACTED_SECRET_DETECTED" for e in secret_report["errors"]))
            self.assertNotIn("plain-password-123", out)
            self.assertNotIn(leaked_token, out)
            self.assertIn("$.facts.password", secret_report["errors"][0]["message"])
            self.assertIn("$.facts.<key>", secret_report["errors"][1]["message"])


if __name__ == "__main__":
    unittest.main()
