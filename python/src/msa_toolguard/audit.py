"""Audit log JSONL and Markdown formatter matching contracts/audit-event-v1.schema.json."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from threading import Lock
from typing import Any, Callable, Iterable, TextIO

from .evidence import EvidenceLedger
from .models import EvidenceRecord, ToolExecutionEvent, VerificationResult

DEFAULT_REDACTED_KEYS: frozenset[str] = frozenset(
    {
        "authorization",
        "password",
        "token",
        "access_token",
        "refresh_token",
        "secret",
        "apikey",
        "api_key",
        "cookie",
        "credential",
        "private_key",
    }
)


_MAX_DEPTH = 64


@dataclass(frozen=True)
class AuditEntry:
    timestamp: datetime
    event: ToolExecutionEvent


class AuditLogFormatter:
    def __init__(self, redacted_keys: Iterable[str] = DEFAULT_REDACTED_KEYS) -> None:
        self.redacted_keys = frozenset(k.strip().lower() for k in redacted_keys if k and k.strip())

    def redact(self, value: Any, _depth: int = 0) -> Any:
        if value is None:
            return None
        if _depth >= _MAX_DEPTH:
            return "[REDACTED]"
        if isinstance(value, dict):
            return {
                str(k): "[REDACTED]" if str(k).strip().lower() in self.redacted_keys else self.redact(v, _depth + 1)
                for k, v in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [self.redact(item, _depth + 1) for item in value]
        return value

    def format_event_dict(self, event: ToolExecutionEvent, timestamp: datetime) -> dict[str, Any]:
        return {
            "timestamp": timestamp.isoformat().replace("+00:00", "Z"),
            "sessionId": event.session_id,
            "toolName": event.tool_name,
            "allowed": event.allowed,
            "violationCode": event.violation_code.value if event.violation_code else None,
            "status": event.status.value if event.status else None,
            "replayed": event.replayed,
            "shadowed": bool(event.shadowed),
            "elapsedMs": round(max(0.0, float(event.elapsed_ms)), 3),
        }

    def format_event_json(self, event: ToolExecutionEvent, timestamp: datetime) -> str:
        return json.dumps(self.format_event_dict(event, timestamp), separators=(",", ":"), ensure_ascii=False, allow_nan=False)

    def format_evidence_json(self, record: EvidenceRecord) -> str:
        payload = record.to_contract_dict()
        payload["facts"] = self.redact(payload["facts"])
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=False, allow_nan=False)

    def format_session_json(
        self,
        session_id: str,
        entries: list[AuditEntry],
        ledger: EvidenceLedger,
        verification: VerificationResult | None = None,
    ) -> str:
        root: dict[str, Any] = {
            "sessionId": session_id,
            "events": [self.format_event_dict(entry.event, entry.timestamp) for entry in entries],
            "evidence": [
                {**record.to_contract_dict(), "facts": self.redact(record.facts)}
                for record in ledger.all()
            ],
        }
        if verification is not None:
            root["verification"] = {
                "verified": verification.verified,
                "failures": [
                    {
                        "code": failure.code,
                        "message": failure.message,
                        "repairHint": failure.repair_hint,
                    }
                    for failure in verification.failures
                ],
            }
        else:
            root["verification"] = None
        return json.dumps(root, separators=(",", ":"), ensure_ascii=False, allow_nan=False)

    def format_session_markdown(
        self,
        session_id: str,
        entries: list[AuditEntry],
        ledger: EvidenceLedger,
        verification: VerificationResult | None = None,
    ) -> str:
        shadowed_count = sum(1 for item in entries if item.event.shadowed)
        execution_entries = len(entries) - shadowed_count
        allowed_count = sum(1 for item in entries if not item.event.shadowed and item.event.allowed)
        blocked_count = execution_entries - allowed_count
        replayed_count = sum(1 for item in entries if not item.event.shadowed and item.event.replayed)
        summary_suffix = f", Shadowed: {shadowed_count}" if shadowed_count > 0 else ""
        lines = [
            f"## ToolGuard Audit Report (`{self._escape_inline(session_id)}`)",
            "",
            f"- **Total Tool Calls**: {execution_entries} (Allowed: {allowed_count}, Blocked: {blocked_count}, Replayed: {replayed_count}{summary_suffix})",
            f"- **Evidence Records**: {len(ledger.all())}",
        ]
        if verification is not None:
            status = "PASSED" if verification.verified else f"FAILED ({len(verification.failures)} issue(s))"
            lines.append(f"- **Verification**: {status}")
        lines.extend(["", "### Execution Timeline", ""])
        if not entries:
            lines.append("_No tool invocations recorded._")
        else:
            lines.append("| Timestamp | Tool | Allowed | Status / Violation | Replayed | Elapsed (ms) |")
            lines.append("|---|---|---|---|---|---|")
            for item in entries:
                ev = item.event
                if ev.shadowed:
                    code = f"SHADOW:{ev.violation_code.value if ev.violation_code else 'VIOLATION'}"
                elif ev.allowed:
                    code = ev.status.value if ev.status else "-"
                else:
                    code = ev.violation_code.value if ev.violation_code else "BLOCKED"
                ts = item.timestamp.isoformat().replace("+00:00", "Z")
                lines.append(
                    f"| {ts} | `{self._escape_cell(ev.tool_name)}` | {'YES' if ev.allowed else 'NO'} "
                    f"| {self._escape_cell(code)} | {'YES' if ev.replayed else 'NO'} | {ev.elapsed_ms:.3f} |"
                )
        lines.extend(["", "### Evidence Ledger", ""])
        records = ledger.all()
        if not records:
            lines.append("_No evidence recorded._")
        else:
            lines.append("| Evidence ID | Tool | Status | Request ID | Digest (prefix) | Facts |")
            lines.append("|---|---|---|---|---|---|")
            for record in records:
                facts_json = json.dumps(self.redact(record.facts), separators=(",", ":"), ensure_ascii=False, allow_nan=False)
                req_cell = "-" if record.request_id is None else f"`{self._escape_cell(record.request_id)}`"
                lines.append(
                    f"| `{self._escape_cell(record.evidence_id)}` | `{self._escape_cell(record.tool_name)}` "
                    f"| {record.status.value} | {req_cell} | `{record.digest[:12]}` "
                    f"| `{self._escape_cell(facts_json)}` |"
                )
        if verification is not None and not verification.verified:
            lines.extend(["", "### Verification Failures", ""])
            for failure in verification.failures:
                line = f"- **{self._escape_inline(failure.code)}**: {failure.message}"
                if failure.repair_hint.strip():
                    line += f" _(Repair: {failure.repair_hint})_"
                lines.append(line)
        return "\n".join(lines) + "\n"

    @staticmethod
    def _escape_cell(value: str | None) -> str:
        if value is None:
            return ""
        return value.replace("|", "\\|").replace("\n", " ").replace("\r", " ")

    @staticmethod
    def _escape_inline(value: str | None) -> str:
        if value is None:
            return ""
        return value.replace("`", "'").replace("\n", " ")


class AuditTrailListener:
    def __init__(
        self,
        formatter: AuditLogFormatter | None = None,
        clock: Callable[[], datetime] | None = None,
        sink: Callable[[str], None] | None = None,
    ) -> None:
        self.formatter = formatter or AuditLogFormatter()
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._sink = sink
        self._lock = Lock()
        self._entries: list[AuditEntry] = []

    def __call__(self, event: ToolExecutionEvent) -> None:
        entry = AuditEntry(timestamp=self._clock(), event=event)
        with self._lock:
            self._entries.append(entry)
        if self._sink is not None:
            self._sink(self.formatter.format_event_json(event, entry.timestamp))

    def entries(self) -> list[AuditEntry]:
        with self._lock:
            return list(self._entries)

    def to_json_lines(self) -> list[str]:
        return [self.formatter.format_event_json(e.event, e.timestamp) for e in self.entries()]


class JsonlFileAuditSink:
    """Thread-safe, append-only JSONL file sink usable as a ToolExecutionListener or string line sink."""

    def __init__(
        self,
        file_path: str | Path,
        *,
        formatter: AuditLogFormatter | None = None,
        clock: Callable[[], datetime] | None = None,
        flush_on_write: bool = True,
    ) -> None:
        self.file_path = Path(file_path)
        self.formatter = formatter or AuditLogFormatter()
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._flush_on_write = bool(flush_on_write)
        self._lock = Lock()
        self._closed = False
        self.file_path.parent.mkdir(parents=True, exist_ok=True)
        self._stream: TextIO = self.file_path.open("a", encoding="utf-8")

    def __call__(self, item: ToolExecutionEvent | str) -> None:
        if isinstance(item, ToolExecutionEvent):
            self.write_line(self.formatter.format_event_json(item, self._clock()))
        elif isinstance(item, str):
            self.write_line(item)
        else:
            raise TypeError(f"Expected ToolExecutionEvent or str, got {type(item).__name__}")

    def write_evidence(self, record: EvidenceRecord) -> None:
        self.write_line(self.formatter.format_evidence_json(record))

    def write_line(self, json_line: str) -> None:
        single_line = json_line.replace("\r", " ").replace("\n", " ")
        with self._lock:
            if self._closed:
                raise RuntimeError(f"JsonlFileAuditSink is closed: {self.file_path}")
            self._stream.write(single_line + "\n")
            if self._flush_on_write:
                self._stream.flush()

    def flush(self) -> None:
        with self._lock:
            if not self._closed:
                self._stream.flush()

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self._stream.flush()
                self._stream.close()

    def __enter__(self) -> "JsonlFileAuditSink":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()
