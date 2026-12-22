"""JSONL audit log schema validator and shadow-rollout summary analyzer."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime
import json
import math
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from .audit import DEFAULT_REDACTED_KEYS
from .models import ToolExecutionStatus, ViolationCode
from .verifier import DEFAULT_SECRET_PATTERNS

_AUDIT_EVENT_REQUIRED = frozenset({"timestamp", "sessionId", "toolName", "allowed", "replayed", "elapsedMs"})
_AUDIT_EVENT_ALLOWED = _AUDIT_EVENT_REQUIRED | frozenset({"violationCode", "status", "shadowed"})
_EVIDENCE_REQUIRED = frozenset({"evidenceId", "toolName", "status", "recordedAt", "digest", "facts"})
_EVIDENCE_ALLOWED = _EVIDENCE_REQUIRED | frozenset({"requestId"})

_EVIDENCE_ID_RE = re.compile(r"^[A-Z]{1,4}[1-9][0-9]*$")
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
_VALID_VIOLATION_CODES = frozenset(code.value for code in ViolationCode)
_VALID_STATUSES = frozenset(status.value for status in ToolExecutionStatus)
_MAX_DEPTH = 64


@dataclass(frozen=True)
class AuditLineError:
    file: str
    line: int
    code: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "line": self.line,
            "code": self.code,
            "message": self.message,
        }


@dataclass(frozen=True)
class AuditVerificationReport:
    valid: bool
    files_checked: int
    total_lines: int
    event_count: int
    evidence_count: int
    errors: tuple[AuditLineError, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "filesChecked": self.files_checked,
            "totalLines": self.total_lines,
            "eventCount": self.event_count,
            "evidenceCount": self.evidence_count,
            "errorCount": len(self.errors),
            "errors": [err.to_dict() for err in self.errors],
        }


@dataclass(frozen=True)
class AuditSummary:
    files_analyzed: int
    total_events: int
    total_executions: int
    allowed_executions: int
    blocked_executions: int
    replayed_executions: int
    shadowed_violations: int
    evidence_records: int
    unique_sessions: int
    ready_to_enforce: bool
    by_status: Mapping[str, int]
    by_violation: Mapping[str, int]
    by_shadow_violation: Mapping[str, int]
    by_tool: Mapping[str, Mapping[str, Any]]
    elapsed_ms_avg: float
    elapsed_ms_p95: float
    elapsed_ms_max: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "filesAnalyzed": self.files_analyzed,
            "totalEvents": self.total_events,
            "totalExecutions": self.total_executions,
            "allowedExecutions": self.allowed_executions,
            "blockedExecutions": self.blocked_executions,
            "replayedExecutions": self.replayed_executions,
            "shadowedViolations": self.shadowed_violations,
            "evidenceRecords": self.evidence_records,
            "uniqueSessions": self.unique_sessions,
            "readyToEnforce": self.ready_to_enforce,
            "byStatus": dict(self.by_status),
            "byViolation": dict(self.by_violation),
            "byShadowViolation": dict(self.by_shadow_violation),
            "byTool": {tool: dict(stats) for tool, stats in self.by_tool.items()},
            "elapsedMs": {
                "avg": self.elapsed_ms_avg,
                "p95": self.elapsed_ms_p95,
                "max": self.elapsed_ms_max,
            },
        }

    def to_text(self) -> str:
        lines = [
            f"Audit Summary (files={self.files_analyzed}, sessions={self.unique_sessions}, evidence={self.evidence_records})",
            f"Executions: total={self.total_executions} allowed={self.allowed_executions} "
            f"blocked={self.blocked_executions} replayed={self.replayed_executions}",
            f"Shadow Violations: {self.shadowed_violations} (readyToEnforce={self.ready_to_enforce})",
            f"Latency (ms): avg={self.elapsed_ms_avg:.3f} p95={self.elapsed_ms_p95:.3f} max={self.elapsed_ms_max:.3f}",
        ]
        if self.by_violation:
            formatted = ", ".join(f"{k}={v}" for k, v in self.by_violation.items())
            lines.append(f"Blocked Violations: {formatted}")
        if self.by_shadow_violation:
            formatted = ", ".join(f"{k}={v}" for k, v in self.by_shadow_violation.items())
            lines.append(f"Shadowed Violations: {formatted}")
        if self.by_tool:
            lines.append("Tools:")
            for tool, stats in self.by_tool.items():
                lines.append(
                    f"  - {tool}: executions={stats['executions']} allowed={stats['allowed']} "
                    f"blocked={stats['blocked']} replayed={stats['replayed']} shadowed={stats['shadowed']}"
                )
        return "\n".join(lines) + "\n"

    def to_markdown(self) -> str:
        readiness = "READY (0 shadow violations)" if self.ready_to_enforce else f"NOT READY ({self.shadowed_violations} shadow violation(s))"
        lines = [
            "## ToolGuard Audit Log Summary",
            "",
            f"- **Files Analyzed**: {self.files_analyzed} (Unique Sessions: {self.unique_sessions}, Evidence Records: {self.evidence_records})",
            f"- **Executions**: {self.total_executions} (Allowed: {self.allowed_executions}, Blocked: {self.blocked_executions}, Replayed: {self.replayed_executions})",
            f"- **Shadow Violations**: {self.shadowed_violations} — Enforcement Readiness: **{readiness}**",
            f"- **Latency (ms)**: avg `{self.elapsed_ms_avg:.3f}`, p95 `{self.elapsed_ms_p95:.3f}`, max `{self.elapsed_ms_max:.3f}`",
        ]
        if self.by_shadow_violation:
            lines.extend(["", "### Shadow Violations by Code", "", "| Violation Code | Count |", "|---|---|"])
            for code, count in self.by_shadow_violation.items():
                lines.append(f"| `{code}` | {count} |")
        if self.by_violation:
            lines.extend(["", "### Blocked Violations by Code", "", "| Violation Code | Count |", "|---|---|"])
            for code, count in self.by_violation.items():
                lines.append(f"| `{code}` | {count} |")
        if self.by_tool:
            lines.extend(
                [
                    "",
                    "### Per-Tool Breakdown",
                    "",
                    "| Tool | Executions | Allowed | Blocked | Replayed | Shadowed |",
                    "|---|---|---|---|---|---|",
                ]
            )
            for tool, stats in self.by_tool.items():
                safe_tool = tool.replace("|", "\\|").replace("`", "'")
                lines.append(
                    f"| `{safe_tool}` | {stats['executions']} | {stats['allowed']} | "
                    f"{stats['blocked']} | {stats['replayed']} | {stats['shadowed']} |"
                )
        return "\n".join(lines) + "\n"


def _reject_non_finite_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant '{token}' is not allowed")


def _is_valid_iso_datetime(value: Any) -> bool:
    if not isinstance(value, str) or "T" not in value:
        return False
    candidate = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return False
    return parsed.tzinfo is not None


def _validate_audit_event(record: dict[str, Any]) -> list[tuple[str, str]]:
    issues: list[tuple[str, str]] = []
    missing = sorted(_AUDIT_EVENT_REQUIRED - set(record))
    if missing:
        issues.append(("SCHEMA_MISSING_FIELD", f"Missing required audit event field(s): {', '.join(missing)}"))
    extra = sorted(set(record) - _AUDIT_EVENT_ALLOWED)
    if extra:
        issues.append(("SCHEMA_UNEXPECTED_FIELD", f"Unexpected audit event field(s): {', '.join(extra)}"))
    if "timestamp" in record and not _is_valid_iso_datetime(record["timestamp"]):
        issues.append(("SCHEMA_INVALID_FIELD", "Field 'timestamp' must be an RFC 3339 date-time string"))
    if "sessionId" in record and (not isinstance(record["sessionId"], str) or not record["sessionId"]):
        issues.append(("SCHEMA_INVALID_FIELD", "Field 'sessionId' must be a non-empty string"))
    if "toolName" in record and not isinstance(record["toolName"], str):
        issues.append(("SCHEMA_INVALID_FIELD", "Field 'toolName' must be a string"))
    if "allowed" in record and type(record["allowed"]) is not bool:
        issues.append(("SCHEMA_INVALID_FIELD", "Field 'allowed' must be a boolean"))
    if "replayed" in record and type(record["replayed"]) is not bool:
        issues.append(("SCHEMA_INVALID_FIELD", "Field 'replayed' must be a boolean"))
    if "shadowed" in record and type(record["shadowed"]) is not bool:
        issues.append(("SCHEMA_INVALID_FIELD", "Field 'shadowed' must be a boolean"))
    if "violationCode" in record:
        vc = record["violationCode"]
        if vc is not None and (not isinstance(vc, str) or vc not in _VALID_VIOLATION_CODES):
            issues.append(("SCHEMA_INVALID_FIELD", f"Field 'violationCode' has invalid value {vc!r}"))
    if "status" in record:
        st = record["status"]
        if st is not None and (not isinstance(st, str) or st not in _VALID_STATUSES):
            issues.append(("SCHEMA_INVALID_FIELD", f"Field 'status' has invalid value {st!r}"))
    if "elapsedMs" in record:
        elapsed = record["elapsedMs"]
        if (
            type(elapsed) not in (int, float)
            or not math.isfinite(float(elapsed))
            or float(elapsed) < 0.0
        ):
            issues.append(("SCHEMA_INVALID_FIELD", "Field 'elapsedMs' must be a finite number >= 0"))
    return issues


def _validate_evidence_record(record: dict[str, Any]) -> list[tuple[str, str]]:
    issues: list[tuple[str, str]] = []
    missing = sorted(_EVIDENCE_REQUIRED - set(record))
    if missing:
        issues.append(("SCHEMA_MISSING_FIELD", f"Missing required evidence field(s): {', '.join(missing)}"))
    extra = sorted(set(record) - _EVIDENCE_ALLOWED)
    if extra:
        issues.append(("SCHEMA_UNEXPECTED_FIELD", f"Unexpected evidence field(s): {', '.join(extra)}"))
    if "evidenceId" in record:
        ev_id = record["evidenceId"]
        if not isinstance(ev_id, str) or not _EVIDENCE_ID_RE.fullmatch(ev_id):
            issues.append(("SCHEMA_INVALID_FIELD", f"Field 'evidenceId' has invalid format {ev_id!r}"))
    if "toolName" in record and (not isinstance(record["toolName"], str) or not record["toolName"]):
        issues.append(("SCHEMA_INVALID_FIELD", "Field 'toolName' must be a non-empty string"))
    if "status" in record:
        st = record["status"]
        if not isinstance(st, str) or st not in _VALID_STATUSES:
            issues.append(("SCHEMA_INVALID_FIELD", f"Field 'status' has invalid value {st!r}"))
    if "requestId" in record:
        req = record["requestId"]
        if req is not None and not isinstance(req, str):
            issues.append(("SCHEMA_INVALID_FIELD", "Field 'requestId' must be a string or null"))
    if "recordedAt" in record and not _is_valid_iso_datetime(record["recordedAt"]):
        issues.append(("SCHEMA_INVALID_FIELD", "Field 'recordedAt' must be an RFC 3339 date-time string"))
    if "digest" in record:
        digest = record["digest"]
        if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
            issues.append(("SCHEMA_INVALID_FIELD", "Field 'digest' must be a 64-character lowercase SHA-256 hex string"))
    if "facts" in record and not isinstance(record["facts"], dict):
        issues.append(("SCHEMA_INVALID_FIELD", "Field 'facts' must be a JSON object"))
    return issues


def _find_secret_leak(value: Any, path: str, depth: int = 0) -> str | None:
    if value is None or depth > _MAX_DEPTH:
        return None
    if isinstance(value, str):
        for pattern in DEFAULT_SECRET_PATTERNS:
            if pattern.search(value):
                return path
        return None
    if isinstance(value, dict):
        for key, nested in value.items():
            key_str = str(key)
            for pattern in DEFAULT_SECRET_PATTERNS:
                if pattern.search(key_str):
                    return f"{path}.<key>"
            child_path = f"{path}.{key_str}" if path else key_str
            if key_str.strip().lower() in DEFAULT_REDACTED_KEYS and nested != "[REDACTED]" and nested is not None:
                return child_path
            found = _find_secret_leak(nested, child_path, depth + 1)
            if found is not None:
                return found
        return None
    if isinstance(value, list):
        for idx, item in enumerate(value):
            found = _find_secret_leak(item, f"{path}[{idx}]", depth + 1)
            if found is not None:
                return found
    return None


def verify_audit_jsonl(
    paths: Sequence[str | Path],
    *,
    check_secrets: bool = False,
    allow_evidence: bool = True,
) -> AuditVerificationReport:
    if not paths:
        raise ValueError("At least one JSONL file path is required")
    errors: list[AuditLineError] = []
    total_lines = 0
    event_count = 0
    evidence_count = 0

    for raw_path in paths:
        file_path = Path(raw_path)
        label = str(file_path)
        with file_path.open("r", encoding="utf-8") as handle:
            for line_no, raw_line in enumerate(handle, start=1):
                stripped = raw_line.strip()
                if not stripped:
                    continue
                total_lines += 1
                try:
                    parsed = json.loads(stripped, parse_constant=_reject_non_finite_constant)
                except ValueError as exc:
                    errors.append(AuditLineError(file=label, line=line_no, code="INVALID_JSON", message=str(exc)))
                    continue
                if not isinstance(parsed, dict):
                    errors.append(
                        AuditLineError(
                            file=label,
                            line=line_no,
                            code="INVALID_JSON_TYPE",
                            message="Each JSONL line must be a JSON object",
                        )
                    )
                    continue

                is_evidence = "evidenceId" in parsed
                if is_evidence:
                    if not allow_evidence:
                        errors.append(
                            AuditLineError(
                                file=label,
                                line=line_no,
                                code="UNEXPECTED_EVIDENCE_RECORD",
                                message="Evidence records are disallowed in --events-only mode",
                            )
                        )
                        continue
                    issues = _validate_evidence_record(parsed)
                    if issues:
                        for code, msg in issues:
                            errors.append(AuditLineError(file=label, line=line_no, code=code, message=msg))
                    else:
                        evidence_count += 1
                else:
                    issues = _validate_audit_event(parsed)
                    if issues:
                        for code, msg in issues:
                            errors.append(AuditLineError(file=label, line=line_no, code=code, message=msg))
                    else:
                        event_count += 1

                if check_secrets:
                    leaked_loc = _find_secret_leak(parsed, "$")
                    if leaked_loc is not None:
                        errors.append(
                            AuditLineError(
                                file=label,
                                line=line_no,
                                code="UNREDACTED_SECRET_DETECTED",
                                message=f"Potential unredacted secret detected at {leaked_loc}",
                            )
                        )

    return AuditVerificationReport(
        valid=len(errors) == 0,
        files_checked=len(paths),
        total_lines=total_lines,
        event_count=event_count,
        evidence_count=evidence_count,
        errors=tuple(errors),
    )


def summarize_audit_jsonl(
    paths: Sequence[str | Path],
    *,
    session_id: str | None = None,
    tool_name: str | None = None,
) -> AuditSummary:
    if not paths:
        raise ValueError("At least one JSONL file path is required")
    total_events = 0
    total_executions = 0
    allowed_executions = 0
    blocked_executions = 0
    replayed_executions = 0
    shadowed_violations = 0
    evidence_records = 0
    sessions: set[str] = set()
    by_status: Counter[str] = Counter()
    by_violation: Counter[str] = Counter()
    by_shadow_violation: Counter[str] = Counter()
    tool_stats: dict[str, dict[str, Any]] = {}
    latencies: list[float] = []

    for raw_path in paths:
        file_path = Path(raw_path)
        with file_path.open("r", encoding="utf-8") as handle:
            for line_no, raw_line in enumerate(handle, start=1):
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    parsed = json.loads(stripped, parse_constant=_reject_non_finite_constant)
                except ValueError as exc:
                    raise ValueError(f"{file_path}:{line_no}: invalid JSON ({exc})") from exc
                if not isinstance(parsed, dict):
                    raise ValueError(f"{file_path}:{line_no}: expected JSON object")

                if "evidenceId" in parsed:
                    issues = _validate_evidence_record(parsed)
                    if issues:
                        raise ValueError(f"{file_path}:{line_no}: {issues[0][1]}")
                    if tool_name is None or parsed["toolName"] == tool_name:
                        evidence_records += 1
                    continue

                issues = _validate_audit_event(parsed)
                if issues:
                    raise ValueError(f"{file_path}:{line_no}: {issues[0][1]}")

                ev_session = parsed["sessionId"]
                ev_tool = parsed["toolName"] or "<unknown>"
                if session_id is not None and ev_session != session_id:
                    continue
                if tool_name is not None and parsed["toolName"] != tool_name:
                    continue

                total_events += 1
                sessions.add(ev_session)
                stats = tool_stats.setdefault(
                    ev_tool,
                    {
                        "executions": 0,
                        "allowed": 0,
                        "blocked": 0,
                        "replayed": 0,
                        "shadowed": 0,
                        "violations": {},
                        "shadowViolations": {},
                    },
                )
                is_shadowed = bool(parsed.get("shadowed", False))
                vc = parsed.get("violationCode")
                if is_shadowed:
                    shadowed_violations += 1
                    stats["shadowed"] += 1
                    code_key = vc or "UNKNOWN"
                    by_shadow_violation[code_key] += 1
                    stats["shadowViolations"][code_key] = stats["shadowViolations"].get(code_key, 0) + 1
                    continue

                total_executions += 1
                stats["executions"] += 1
                latencies.append(float(parsed["elapsedMs"]))
                if parsed["allowed"]:
                    allowed_executions += 1
                    stats["allowed"] += 1
                    if parsed["replayed"]:
                        replayed_executions += 1
                        stats["replayed"] += 1
                    status = parsed.get("status")
                    if status is not None:
                        by_status[status] += 1
                else:
                    blocked_executions += 1
                    stats["blocked"] += 1
                    code_key = vc or "BLOCKED"
                    by_violation[code_key] += 1
                    stats["violations"][code_key] = stats["violations"].get(code_key, 0) + 1

    sorted_latencies = sorted(latencies)
    if sorted_latencies:
        avg_ms = round(sum(sorted_latencies) / len(sorted_latencies), 3)
        max_ms = round(sorted_latencies[-1], 3)
        p95_idx = min(len(sorted_latencies) - 1, max(0, math.ceil(0.95 * len(sorted_latencies)) - 1))
        p95_ms = round(sorted_latencies[p95_idx], 3)
    else:
        avg_ms = 0.0
        max_ms = 0.0
        p95_ms = 0.0

    ordered_tools = {
        name: {
            **stats,
            "violations": dict(sorted(stats["violations"].items())),
            "shadowViolations": dict(sorted(stats["shadowViolations"].items())),
        }
        for name, stats in sorted(tool_stats.items())
    }

    return AuditSummary(
        files_analyzed=len(paths),
        total_events=total_events,
        total_executions=total_executions,
        allowed_executions=allowed_executions,
        blocked_executions=blocked_executions,
        replayed_executions=replayed_executions,
        shadowed_violations=shadowed_violations,
        evidence_records=evidence_records,
        unique_sessions=len(sessions),
        ready_to_enforce=shadowed_violations == 0,
        by_status=dict(sorted(by_status.items())),
        by_violation=dict(sorted(by_violation.items())),
        by_shadow_violation=dict(sorted(by_shadow_violation.items())),
        by_tool=ordered_tools,
        elapsed_ms_avg=avg_ms,
        elapsed_ms_p95=p95_ms,
        elapsed_ms_max=max_ms,
    )
