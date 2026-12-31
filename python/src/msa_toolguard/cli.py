"""Operational and CI command-line interface for msa-toolguard (python -m msa_toolguard)."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
from typing import Any, Sequence, TextIO

from .approval import ApprovalTicket
from .audit_analysis import summarize_audit_jsonl, verify_audit_jsonl
from .policy import ToolPolicyBundle
from .policy_diff import diff_policy_bundles
from .schema import export_tools_json, to_anthropic_tools, to_mcp_tools, to_openai_tools
from .sqlite_approval import DEFAULT_APPROVAL_TABLE_NAME, SQLiteApprovalGate


def _iso_utc(dt: datetime) -> str:
    utc = dt.astimezone(timezone.utc) if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    return utc.isoformat().replace("+00:00", "Z")


def _serialize_ticket(ticket: ApprovalTicket) -> dict[str, Any]:
    return {
        "approvalId": ticket.approval_id,
        "scopeKey": ticket.scope_key,
        "toolName": ticket.tool_name,
        "payloadDigest": ticket.payload_digest,
        "status": ticket.status.value,
        "approver": ticket.approver,
        "reason": ticket.reason,
        "createdAt": _iso_utc(ticket.created_at),
        "expiresAt": _iso_utc(ticket.expires_at),
        "consumedRequestId": ticket.consumed_request_id,
        "arguments": dict(ticket.arguments),
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="toolguard",
        description="Validate ToolPolicyBundle contracts, export LLM tool schemas, analyze JSONL audit logs, and manage SQLite HITL approvals.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_validate = sub.add_parser("validate", help="Validate a ToolPolicyBundle v1 JSON file.")
    p_validate.add_argument("bundle", help="Path to the policy bundle JSON file.")
    p_validate.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON summary.")

    p_digest = sub.add_parser("digest", help="Print the canonical SHA-256 digest of a ToolPolicyBundle.")
    p_digest.add_argument("bundle", help="Path to the policy bundle JSON file.")

    p_diff = sub.add_parser(
        "diff",
        help="Compare two ToolPolicyBundle files and classify security relaxations and tightenings.",
    )
    p_diff.add_argument("base", help="Path to the baseline policy bundle JSON file.")
    p_diff.add_argument("target", help="Path to the candidate target policy bundle JSON file.")
    p_diff.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Output format (default: text).",
    )
    p_diff.add_argument(
        "--fail-on-relaxation",
        action="store_true",
        help="Exit with code 1 if any security relaxation is detected.",
    )
    p_diff.add_argument(
        "--fail-on-change",
        action="store_true",
        help="Exit with code 1 if any policy change is detected.",
    )

    p_export = sub.add_parser("export-schema", help="Export MCP, OpenAI, or Anthropic tool JSON Schema.")
    p_export.add_argument("bundle", help="Path to the policy bundle JSON file.")
    p_export.add_argument(
        "--format",
        choices=("mcp", "openai", "anthropic"),
        default="mcp",
        help="Target tool schema format (default: mcp).",
    )
    p_export.add_argument("--output", help="Optional destination file path; writes to stdout when omitted.")
    p_export.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    p_approvals = sub.add_parser("approvals", help="Manage durable SQLite HITL approval tickets.")
    appr_sub = p_approvals.add_subparsers(dest="approvals_command", required=True)

    p_list = appr_sub.add_parser("list", help="List active PENDING approval tickets.")
    p_list.add_argument("--db", required=True, help="Path to the SQLite approvals database.")
    p_list.add_argument("--table", default=DEFAULT_APPROVAL_TABLE_NAME, help="Approvals table name.")
    p_list.add_argument("--scope", default=None, help="Optional scopeKey filter.")

    p_show = appr_sub.add_parser("show", help="Show a single approval ticket by ID.")
    p_show.add_argument("approval_id", help="Approval ticket ID.")
    p_show.add_argument("--db", required=True, help="Path to the SQLite approvals database.")
    p_show.add_argument("--table", default=DEFAULT_APPROVAL_TABLE_NAME, help="Approvals table name.")

    p_approve = appr_sub.add_parser("approve", help="Approve a PENDING ticket into a single-use grant.")
    p_approve.add_argument("approval_id", help="Approval ticket ID.")
    p_approve.add_argument("--db", required=True, help="Path to the SQLite approvals database.")
    p_approve.add_argument("--table", default=DEFAULT_APPROVAL_TABLE_NAME, help="Approvals table name.")
    p_approve.add_argument("--approver", required=True, help="Operator identity approving the ticket.")
    p_approve.add_argument(
        "--ttl-seconds",
        type=float,
        default=300.0,
        help="Grant validity window in seconds (default: 300).",
    )

    p_reject = appr_sub.add_parser("reject", help="Reject a PENDING ticket.")
    p_reject.add_argument("approval_id", help="Approval ticket ID.")
    p_reject.add_argument("--db", required=True, help="Path to the SQLite approvals database.")
    p_reject.add_argument("--table", default=DEFAULT_APPROVAL_TABLE_NAME, help="Approvals table name.")
    p_reject.add_argument("--approver", required=True, help="Operator identity rejecting the ticket.")
    p_reject.add_argument("--reason", default="", help="Rejection reason.")

    p_revoke = appr_sub.add_parser("revoke", help="Revoke an active ticket or grant.")
    p_revoke.add_argument("approval_id", help="Approval ticket ID.")
    p_revoke.add_argument("--db", required=True, help="Path to the SQLite approvals database.")
    p_revoke.add_argument("--table", default=DEFAULT_APPROVAL_TABLE_NAME, help="Approvals table name.")

    p_purge = appr_sub.add_parser("purge", help="Purge inactive or expired approval tickets.")
    p_purge.add_argument("--db", required=True, help="Path to the SQLite approvals database.")
    p_purge.add_argument("--table", default=DEFAULT_APPROVAL_TABLE_NAME, help="Approvals table name.")
    p_purge.add_argument(
        "--older-than-seconds",
        type=float,
        default=0.0,
        help="Delete inactive/expired tickets updated before now minus this many seconds (default: 0).",
    )

    p_audit = sub.add_parser("audit", help="Verify and summarize JSONL audit log files.")
    audit_sub = p_audit.add_subparsers(dest="audit_command", required=True)

    p_audit_verify = audit_sub.add_parser(
        "verify",
        help="Verify JSONL audit log files against audit-event-v1 and evidence-record-v1 schemas.",
    )
    p_audit_verify.add_argument("files", nargs="+", help="Path(s) to JSONL audit log files.")
    p_audit_verify.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON verification report.")
    p_audit_verify.add_argument(
        "--check-secrets",
        action="store_true",
        help="Fail verification if unredacted secret patterns or unmasked sensitive keys appear.",
    )
    p_audit_verify.add_argument(
        "--events-only",
        action="store_true",
        help="Reject evidence records and require strictly audit-event-v1 lines.",
    )

    p_audit_summary = audit_sub.add_parser(
        "summary",
        help="Summarize executions, blocked violations, shadow violations, and rollout readiness.",
    )
    p_audit_summary.add_argument("files", nargs="+", help="Path(s) to JSONL audit log files.")
    p_audit_summary.add_argument("--session", default=None, help="Optional sessionId filter.")
    p_audit_summary.add_argument("--tool", default=None, help="Optional toolName filter.")
    p_audit_summary.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Output format (default: text).",
    )
    p_audit_summary.add_argument(
        "--fail-on-shadow",
        action="store_true",
        help="Exit with code 1 if any shadowed policy violation is present.",
    )
    p_audit_summary.add_argument(
        "--fail-on-blocked",
        action="store_true",
        help="Exit with code 1 if any blocked violation is present.",
    )

    return parser


def _write_json(stream: TextIO, payload: Any, *, pretty: bool = True) -> None:
    if pretty:
        stream.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    else:
        stream.write(json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n")


def _handle_validate(args: argparse.Namespace, out: TextIO) -> int:
    bundle = ToolPolicyBundle.load(args.bundle)
    digest = bundle.canonical_digest()
    if args.as_json:
        _write_json(
            out,
            {
                "valid": True,
                "bundleVersion": bundle.bundle_version,
                "name": bundle.name,
                "policyCount": len(bundle.policies),
                "policies": list(bundle.policy_names),
                "canonicalDigest": digest,
            },
        )
    else:
        label = bundle.name or "<unnamed>"
        out.write(
            f"VALID bundle={label} version={bundle.bundle_version} "
            f"policies={len(bundle.policies)} digest={digest}\n"
        )
    return 0


def _handle_digest(args: argparse.Namespace, out: TextIO) -> int:
    bundle = ToolPolicyBundle.load(args.bundle)
    out.write(bundle.canonical_digest() + "\n")
    return 0


def _handle_diff(args: argparse.Namespace, out: TextIO) -> int:
    base_bundle = ToolPolicyBundle.load(args.base)
    target_bundle = ToolPolicyBundle.load(args.target)
    report = diff_policy_bundles(base_bundle, target_bundle)
    if args.format == "json":
        _write_json(out, report.to_dict())
    elif args.format == "markdown":
        out.write(report.to_markdown())
    else:
        out.write(report.to_text())
    if args.fail_on_relaxation and report.has_relaxations:
        return 1
    if args.fail_on_change and report.has_changes:
        return 1
    return 0


def _handle_export_schema(args: argparse.Namespace, out: TextIO) -> int:
    bundle = ToolPolicyBundle.load(args.bundle)
    if args.format == "mcp":
        tools = to_mcp_tools(bundle)
    elif args.format == "openai":
        tools = to_openai_tools(bundle)
    else:
        tools = to_anthropic_tools(bundle)

    rendered = json.dumps(tools, indent=2, ensure_ascii=False) if args.pretty else export_tools_json(tools)
    if args.output:
        target = Path(args.output)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(rendered + "\n", encoding="utf-8")
    else:
        out.write(rendered + "\n")
    return 0


def _handle_approvals(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    subcmd = args.approvals_command
    with SQLiteApprovalGate(args.db, table_name=args.table) as gate:
        if subcmd == "list":
            tickets = [_serialize_ticket(t) for t in gate.list_pending(args.scope)]
            _write_json(out, tickets)
            return 0
        if subcmd == "show":
            ticket = gate.find_ticket(args.approval_id)
            if ticket is None:
                err.write(f"Approval ticket not found: {args.approval_id}\n")
                return 1
            _write_json(out, _serialize_ticket(ticket))
            return 0
        if subcmd == "approve":
            ticket = gate.approve_ticket(args.approval_id, args.approver, args.ttl_seconds)
            _write_json(out, _serialize_ticket(ticket))
            return 0
        if subcmd == "reject":
            ticket = gate.reject_ticket(args.approval_id, args.approver, args.reason)
            _write_json(out, _serialize_ticket(ticket))
            return 0
        if subcmd == "revoke":
            revoked = gate.revoke(args.approval_id)
            _write_json(out, {"approvalId": args.approval_id, "revoked": revoked})
            return 0 if revoked else 1
        if subcmd == "purge":
            if args.older_than_seconds < 0:
                raise ValueError("--older-than-seconds must be >= 0")
            cutoff = datetime.now(timezone.utc) - timedelta(seconds=args.older_than_seconds)
            purged = gate.purge_inactive_before(cutoff)
            _write_json(out, {"purged": purged, "cutoff": _iso_utc(cutoff)})
            return 0
    err.write(f"Unsupported approvals subcommand: {subcmd}\n")
    return 2


def _handle_audit(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    subcmd = args.audit_command
    if subcmd == "verify":
        report = verify_audit_jsonl(
            args.files,
            check_secrets=args.check_secrets,
            allow_evidence=not args.events_only,
        )
        if args.as_json:
            _write_json(out, report.to_dict())
        elif report.valid:
            out.write(
                f"VALID files={report.files_checked} lines={report.total_lines} "
                f"events={report.event_count} evidence={report.evidence_count}\n"
            )
        else:
            err.write(
                f"INVALID files={report.files_checked} lines={report.total_lines} "
                f"errors={len(report.errors)}\n"
            )
            for item in report.errors:
                err.write(f"  {item.file}:{item.line} [{item.code}] {item.message}\n")
        return 0 if report.valid else 1

    if subcmd == "summary":
        summary = summarize_audit_jsonl(
            args.files,
            session_id=args.session,
            tool_name=args.tool,
        )
        if args.format == "json":
            _write_json(out, summary.to_dict())
        elif args.format == "markdown":
            out.write(summary.to_markdown())
        else:
            out.write(summary.to_text())
        if args.fail_on_shadow and summary.shadowed_violations > 0:
            return 1
        if args.fail_on_blocked and summary.blocked_executions > 0:
            return 1
        return 0

    err.write(f"Unsupported audit subcommand: {subcmd}\n")
    return 2


def main(
    argv: Sequence[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    parser = _build_parser()
    try:
        parsed = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        if parsed.command == "validate":
            return _handle_validate(parsed, out)
        if parsed.command == "digest":
            return _handle_digest(parsed, out)
        if parsed.command == "diff":
            return _handle_diff(parsed, out)
        if parsed.command == "export-schema":
            return _handle_export_schema(parsed, out)
        if parsed.command == "approvals":
            return _handle_approvals(parsed, out, err)
        if parsed.command == "audit":
            return _handle_audit(parsed, out, err)
        err.write(f"Unknown command: {parsed.command}\n")
        return 2
    except Exception as exc:
        err.write(f"Error: {exc}\n")
        return 1
