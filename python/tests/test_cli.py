"""Unit and subprocess tests for the python -m msa_toolguard CLI utility."""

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
    ApprovalRequest,
    GuardrailError,
    SQLiteApprovalGate,
    ToolExecutionOutcome,
    ToolExecutionStatus,
    ToolPolicy,
    ToolPolicyBundle,
    ToolSession,
    ViolationCode,
    allowed_keys_rule,
    canonical_sha256,
    forbid_keys_rule,
    integer_range_rule,
)
from msa_toolguard.cli import main as cli_main

PYTHON_SRC = Path(__file__).resolve().parents[1] / "src"


def _sample_bundle() -> ToolPolicyBundle:
    return ToolPolicyBundle(
        name="cli-demo",
        policies=(
            ToolPolicy(
                name="get_item",
                access_level=AccessLevel.READ_ONLY,
                max_calls=3,
                bound_parameters=("accountId",),
                deny_rules=(
                    forbid_keys_rule(["authorization"]),
                    integer_range_rule("page", 1, 10),
                ),
            ),
            ToolPolicy(
                name="delete_item",
                access_level=AccessLevel.MUTATING,
                max_calls=2,
                requires=("get_item",),
                bound_parameters=("accountId",),
                require_approval=True,
                deny_rules=(allowed_keys_rule(["accountId", "itemId"]),),
            ),
        ),
    )


def _run_cli(*argv: str) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    code = cli_main(list(argv), stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


class ToolGuardCliTest(unittest.TestCase):
    def test_validate_digest_and_export_schema_commands(self) -> None:
        bundle = _sample_bundle()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bundle_path = tmp / "bundle.json"
            bundle.save(bundle_path)

            code, out, err = _run_cli("validate", str(bundle_path))
            self.assertEqual(0, code, err)
            self.assertIn("VALID bundle=cli-demo", out)
            self.assertIn(bundle.canonical_digest(), out)

            code, out, err = _run_cli("validate", str(bundle_path), "--json")
            self.assertEqual(0, code, err)
            summary = json.loads(out)
            self.assertTrue(summary["valid"])
            self.assertEqual(2, summary["policyCount"])
            self.assertEqual(bundle.canonical_digest(), summary["canonicalDigest"])

            code, out, err = _run_cli("digest", str(bundle_path))
            self.assertEqual(0, code, err)
            self.assertEqual(bundle.canonical_digest(), out.strip())

            for fmt in ("mcp", "openai", "anthropic"):
                code, out, err = _run_cli("export-schema", str(bundle_path), "--format", fmt)
                self.assertEqual(0, code, err)
                exported = json.loads(out)
                self.assertEqual(2, len(exported))

            schema_out = tmp / "out" / "mcp-tools.json"
            code, out, err = _run_cli(
                "export-schema",
                str(bundle_path),
                "--format",
                "mcp",
                "--pretty",
                "--output",
                str(schema_out),
            )
            self.assertEqual(0, code, err)
            self.assertEqual("", out)
            saved_tools = json.loads(schema_out.read_text(encoding="utf-8"))
            self.assertEqual("delete_item", saved_tools[1]["name"])
            self.assertEqual(["requestId"], saved_tools[1]["inputSchema"]["required"])

            bad_path = tmp / "bad.json"
            bad_path.write_text('{"bundleVersion": 99, "policies": []}', encoding="utf-8")
            code, _out, err = _run_cli("validate", str(bad_path))
            self.assertEqual(1, code)
            self.assertIn("Error:", err)

    def test_approvals_cli_workflow_against_sqlite_gate_and_live_session(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "approvals.db"
            gate = SQLiteApprovalGate(db_path, auto_pending_ticket_ttl_seconds=600)
            session = ToolSession(
                scope_key="tenant-cli",
                max_access_level=AccessLevel.MUTATING,
                approval_gate=gate,
            )
            session.register_tool(
                ToolPolicy(name="refund", access_level=AccessLevel.MUTATING, require_approval=True),
                lambda args: ToolExecutionOutcome.completed({"refunded": args["amount"]}),
            )

            with self.assertRaises(GuardrailError) as blocked:
                session.execute("refund", {"amount": 500, "api_key": "secret-val"}, request_id="req-cli-1")
            self.assertEqual(ViolationCode.APPROVAL_REQUIRED, blocked.exception.violation.code)

            code, out, err = _run_cli("approvals", "list", "--db", str(db_path), "--scope", "tenant-cli")
            self.assertEqual(0, code, err)
            pending = json.loads(out)
            self.assertEqual(1, len(pending))
            ticket_id = pending[0]["approvalId"]
            self.assertEqual("[REDACTED]", pending[0]["arguments"]["api_key"])

            code, out, err = _run_cli("approvals", "show", ticket_id, "--db", str(db_path))
            self.assertEqual(0, code, err)
            self.assertEqual("PENDING", json.loads(out)["status"])

            code, _out, err = _run_cli("approvals", "show", "apr-does-not-exist", "--db", str(db_path))
            self.assertEqual(1, code)
            self.assertIn("not found", err)

            code, out, err = _run_cli(
                "approvals",
                "approve",
                ticket_id,
                "--db",
                str(db_path),
                "--approver",
                "ops-cli",
                "--ttl-seconds",
                "120",
            )
            self.assertEqual(0, code, err)
            approved = json.loads(out)
            self.assertEqual("APPROVED", approved["status"])
            self.assertEqual("ops-cli", approved["approver"])

            outcome = session.execute("refund", {"amount": 500, "api_key": "secret-val"}, request_id="req-cli-1")
            self.assertEqual(ToolExecutionStatus.COMPLETED, outcome.status)
            self.assertEqual(500, outcome.facts["refunded"])

            req_reject = gate.request_approval(
                ApprovalRequest("s-2", "tenant-cli", "refund", "req-cli-2", canonical_sha256({"amount": 999}), {"amount": 999}),
                600,
            )
            code, out, err = _run_cli(
                "approvals",
                "reject",
                req_reject.approval_id,
                "--db",
                str(db_path),
                "--approver",
                "sec-cli",
                "--reason",
                "exceeds limit",
            )
            self.assertEqual(0, code, err)
            rejected = json.loads(out)
            self.assertEqual("REJECTED", rejected["status"])
            self.assertEqual("exceeds limit", rejected["reason"])

            req_revoke = gate.request_approval(
                ApprovalRequest("s-3", "tenant-cli", "refund", "req-cli-3", canonical_sha256({"amount": 777}), {"amount": 777}),
                600,
            )
            code, out, err = _run_cli("approvals", "revoke", req_revoke.approval_id, "--db", str(db_path))
            self.assertEqual(0, code, err)
            self.assertTrue(json.loads(out)["revoked"])

            code, out, _err = _run_cli("approvals", "revoke", req_revoke.approval_id, "--db", str(db_path))
            self.assertEqual(1, code)
            self.assertFalse(json.loads(out)["revoked"])

            code, out, err = _run_cli("approvals", "purge", "--db", str(db_path), "--older-than-seconds", "0")
            self.assertEqual(0, code, err)
            self.assertGreaterEqual(json.loads(out)["purged"], 2)

            code, _out, err = _run_cli("approvals", "purge", "--db", str(db_path), "--older-than-seconds", "-5")
            self.assertEqual(1, code)
            self.assertIn("Error:", err)

    def test_module_subprocess_entrypoint(self) -> None:
        bundle = _sample_bundle()
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_path = Path(tmpdir) / "bundle.json"
            bundle.save(bundle_path)
            env = dict(os.environ)
            env["PYTHONPATH"] = str(PYTHON_SRC)
            proc = subprocess.run(
                [sys.executable, "-m", "msa_toolguard", "digest", str(bundle_path)],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(0, proc.returncode, proc.stderr)
            self.assertEqual(bundle.canonical_digest(), proc.stdout.strip())


if __name__ == "__main__":
    unittest.main()
