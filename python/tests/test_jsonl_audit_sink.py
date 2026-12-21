"""Unit and concurrency tests for JsonlFileAuditSink."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
from threading import Barrier
import unittest

from msa_toolguard import (
    AccessLevel,
    AuditLogFormatter,
    AuditTrailListener,
    GuardrailError,
    JsonlFileAuditSink,
    ToolExecutionEvent,
    ToolExecutionOutcome,
    ToolExecutionStatus,
    ToolPolicy,
    ToolSession,
)

CONTRACTS_DIR = Path(__file__).resolve().parents[2] / "contracts"


class JsonlFileAuditSinkTest(unittest.TestCase):
    def test_streams_session_events_evidence_and_raw_lines_with_redaction(self) -> None:
        fixed = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            audit_file = Path(tmpdir) / "nested" / "audit" / "events.jsonl"
            with JsonlFileAuditSink(audit_file, formatter=AuditLogFormatter(), clock=lambda: fixed, flush_on_write=False) as sink:
                audit_trail = AuditTrailListener(AuditLogFormatter(), clock=lambda: fixed, sink=sink)
                session = ToolSession(
                    session_id="sess-jsonl-py-1",
                    max_access_level=AccessLevel.READ_ONLY,
                    clock=lambda: fixed,
                    listeners=[audit_trail],
                )
                session.register_tool(
                    ToolPolicy(name="read_item", max_calls=2),
                    lambda args: ToolExecutionOutcome.completed({"authorization": "Bearer py-secret", "id": 7}),
                )
                session.register_tool(
                    ToolPolicy(name="mutate_item", access_level=AccessLevel.MUTATING),
                    lambda args: ToolExecutionOutcome.completed({"ok": True}),
                )

                session.execute("read_item", {})
                with self.assertRaises(GuardrailError):
                    session.execute("mutate_item", {}, request_id="req-1")

                sink.write_evidence(session.evidence_ledger.all()[0])
                sink('{"custom":"line1\nline2"}')
                sink.flush()

            lines = audit_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(4, len(lines))

            audit_schema = json.loads((CONTRACTS_DIR / "audit-event-v1.schema.json").read_text(encoding="utf-8"))
            allowed = json.loads(lines[0])
            self.assertTrue(set(allowed).issubset(audit_schema["properties"]))
            self.assertEqual("read_item", allowed["toolName"])
            self.assertTrue(allowed["allowed"])
            self.assertFalse(allowed["shadowed"])

            blocked = json.loads(lines[1])
            self.assertFalse(blocked["allowed"])
            self.assertEqual("ACCESS_DENIED", blocked["violationCode"])

            evidence = json.loads(lines[2])
            self.assertEqual("E1", evidence["evidenceId"])
            self.assertNotIn("py-secret", lines[2])
            self.assertIn("[REDACTED]", lines[2])

            self.assertEqual({"custom": "line1 line2"}, json.loads(lines[3]))

            with self.assertRaises(RuntimeError):
                sink.write_line('{"after":"close"}')

            with JsonlFileAuditSink(audit_file) as type_sink:
                with self.assertRaises(TypeError):
                    type_sink(123)

    def test_writes_400_valid_json_lines_without_interleaving_under_16_threads(self) -> None:
        fixed = datetime(2026, 12, 21, 12, 30, 0, tzinfo=timezone.utc)
        threads = 16
        per_thread = 25
        with tempfile.TemporaryDirectory() as tmpdir:
            audit_file = Path(tmpdir) / "concurrent.jsonl"
            barrier = Barrier(threads)

            with JsonlFileAuditSink(audit_file, clock=lambda: fixed, flush_on_write=True) as sink:
                def worker(worker_id: int) -> None:
                    barrier.wait(timeout=10)
                    for idx in range(per_thread):
                        sink(
                            ToolExecutionEvent(
                                session_id=f"sess-{worker_id}",
                                tool_name=f"tool_{idx}",
                                allowed=True,
                                violation_code=None,
                                status=ToolExecutionStatus.COMPLETED,
                                replayed=False,
                                elapsed_ms=float(idx),
                                shadowed=False,
                            )
                        )

                with ThreadPoolExecutor(max_workers=threads) as pool:
                    list(pool.map(worker, range(threads)))

            lines = audit_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(threads * per_thread, len(lines))
            for line in lines:
                parsed = json.loads(line)
                self.assertTrue(parsed["allowed"])
                self.assertEqual("COMPLETED", parsed["status"])


if __name__ == "__main__":
    unittest.main()
