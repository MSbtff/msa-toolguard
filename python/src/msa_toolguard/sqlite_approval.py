"""SQLite-backed durable ApprovalGate with atomic single-use grant consumption and HITL ticket workflows."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3
from threading import Lock
import time
from typing import Any, Callable
from uuid import uuid4

from .approval import (
    ApprovalDecision,
    ApprovalRequest,
    ApprovalTicket,
    ApprovalTicketStatus,
    _redact_value,
    _require_non_blank,
)
from .digest import canonical_sha256

DEFAULT_APPROVAL_TABLE_NAME = "toolguard_approvals"
DEFAULT_LOCK_TIMEOUT_SECONDS = 10.0
_SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _validate_table_name(table_name: str) -> str:
    if not isinstance(table_name, str) or not _SAFE_IDENTIFIER_RE.fullmatch(table_name):
        raise ValueError(f"Invalid SQL table identifier: {table_name!r}")
    return table_name


def _index_name(table_name: str, suffix: str) -> str:
    candidate = f"idx_{table_name}{suffix}"
    if len(candidate) <= 63:
        return candidate
    return f"idx_{table_name}"[: 63 - len(suffix)] + suffix


def _is_lock_timeout(error: sqlite3.OperationalError) -> bool:
    msg = str(error).lower()
    return "locked" in msg or "busy" in msg


def _to_epoch_ms(value: datetime | int) -> int:
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return int(dt.timestamp() * 1000)
    return int(value)


class SQLiteApprovalGate:
    """Durable, restart-safe ApprovalGate backed by stdlib sqlite3 (WAL + BEGIN IMMEDIATE).

    Mirrors Java's JdbcApprovalGate:
    - Atomically consumes single-use APPROVED grants under BEGIN IMMEDIATE + CAS update
    - Persists PENDING / APPROVED / CONSUMED / REJECTED / REVOKED tickets across restarts
    - Supports both file-backed (WAL) and persistent ':memory:' databases
    - Automatically redacts secret keys before persisting argument snapshots
    """

    def __init__(
        self,
        db_path: str | Path,
        *,
        table_name: str = DEFAULT_APPROVAL_TABLE_NAME,
        initialize_schema: bool = True,
        lock_timeout_seconds: float = DEFAULT_LOCK_TIMEOUT_SECONDS,
        auto_pending_ticket_ttl_seconds: float | None = None,
        clock_ms: Callable[[], int] | None = None,
    ) -> None:
        if lock_timeout_seconds <= 0:
            raise ValueError("lock_timeout_seconds must be positive")
        if auto_pending_ticket_ttl_seconds is not None and auto_pending_ticket_ttl_seconds <= 0:
            raise ValueError("auto_pending_ticket_ttl_seconds must be positive")
        self._db_path = str(db_path)
        self._is_memory = self._db_path == ":memory:"
        self._table_name = _validate_table_name(table_name)
        self._lock_timeout_seconds = float(lock_timeout_seconds)
        self._auto_pending_ttl = auto_pending_ticket_ttl_seconds
        self._clock_ms = clock_ms or (lambda: int(time.time() * 1000))
        self._memory_lock = Lock()
        self._memory_conn: sqlite3.Connection | None = None
        if self._is_memory:
            self._memory_conn = self._open_connection()
        else:
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        if initialize_schema:
            self.initialize_schema()

    def close(self) -> None:
        if not self._is_memory:
            return
        with self._memory_lock:
            if self._memory_conn is not None:
                self._memory_conn.close()
                self._memory_conn = None

    def __enter__(self) -> "SQLiteApprovalGate":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def _open_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self._db_path,
            timeout=self._lock_timeout_seconds,
            isolation_level=None,
            check_same_thread=False,
        )
        busy_ms = max(1, int(self._lock_timeout_seconds * 1000))
        conn.execute(f"PRAGMA busy_timeout = {busy_ms}")
        return conn

    def _require_memory_conn(self) -> sqlite3.Connection:
        if self._memory_conn is None:
            raise RuntimeError("SQLiteApprovalGate is closed")
        return self._memory_conn

    def _run(self, fn: Callable[[sqlite3.Connection], Any]) -> Any:
        if self._is_memory:
            with self._memory_lock:
                return fn(self._require_memory_conn())
        conn = self._open_connection()
        try:
            return fn(conn)
        finally:
            conn.close()

    def initialize_schema(self) -> None:
        lookup_idx = _index_name(self._table_name, "_lookup")
        status_idx = _index_name(self._table_name, "_status_updated")

        def op(conn: sqlite3.Connection) -> None:
            if not self._is_memory:
                conn.execute("PRAGMA journal_mode = WAL")
            conn.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {self._table_name} (
                    approval_id         TEXT    NOT NULL PRIMARY KEY,
                    scope_key           TEXT    NOT NULL,
                    tool_name           TEXT    NOT NULL,
                    payload_digest      TEXT    NOT NULL,
                    status              TEXT    NOT NULL,
                    approver            TEXT,
                    reason              TEXT,
                    arguments_json      TEXT    NOT NULL,
                    consumed_request_id TEXT,
                    created_at_ms       INTEGER NOT NULL,
                    updated_at_ms       INTEGER NOT NULL,
                    expires_at_ms       INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                f"CREATE INDEX IF NOT EXISTS {lookup_idx} "
                f"ON {self._table_name} (scope_key, tool_name, payload_digest, status)"
            )
            conn.execute(
                f"CREATE INDEX IF NOT EXISTS {status_idx} "
                f"ON {self._table_name} (status, updated_at_ms)"
            )

        self._run(op)

    def grant(
        self,
        scope_key: str,
        tool_name: str,
        expected_arguments: dict[str, Any],
        approver: str,
        ttl_seconds: float,
    ) -> str:
        return self.grant_by_digest(
            scope_key=scope_key,
            tool_name=tool_name,
            payload_digest=canonical_sha256(expected_arguments),
            approver=approver,
            ttl_seconds=ttl_seconds,
        )

    def grant_by_digest(
        self,
        scope_key: str,
        tool_name: str,
        payload_digest: str,
        approver: str,
        ttl_seconds: float,
    ) -> str:
        _require_non_blank(approver, "approver")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        approval_id = f"apr-{uuid4()}"
        now_ms = self._clock_ms()
        expires_at_ms = now_ms + int(round(ttl_seconds * 1000))

        def op(conn: sqlite3.Connection) -> str:
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    f"INSERT INTO {self._table_name} "
                    f"(approval_id, scope_key, tool_name, payload_digest, status, approver, reason, "
                    f"arguments_json, consumed_request_id, created_at_ms, updated_at_ms, expires_at_ms) "
                    f"VALUES (?, ?, ?, ?, ?, ?, NULL, ?, NULL, ?, ?, ?)",
                    (
                        approval_id,
                        scope_key,
                        tool_name,
                        payload_digest,
                        ApprovalTicketStatus.APPROVED.value,
                        approver,
                        "{}",
                        now_ms,
                        now_ms,
                        expires_at_ms,
                    ),
                )
                conn.execute("COMMIT")
                return approval_id
            except BaseException:
                self._rollback_quietly(conn)
                raise

        return self._run(op)

    def request_approval(self, request: ApprovalRequest, ticket_ttl_seconds: float) -> ApprovalTicket:
        if ticket_ttl_seconds <= 0:
            raise ValueError("ticket_ttl_seconds must be positive")
        now_ms = self._clock_ms()
        expires_at_ms = now_ms + int(round(ticket_ttl_seconds * 1000))
        redacted = _redact_value(dict(request.arguments))
        redacted_dict = redacted if isinstance(redacted, dict) else {}
        args_json = json.dumps(redacted_dict, separators=(",", ":"), ensure_ascii=False, allow_nan=False)

        def op(conn: sqlite3.Connection) -> ApprovalTicket:
            try:
                conn.execute("BEGIN IMMEDIATE")
                existing = conn.execute(
                    f"SELECT approval_id, scope_key, tool_name, payload_digest, status, approver, reason, "
                    f"arguments_json, consumed_request_id, created_at_ms, expires_at_ms FROM {self._table_name} "
                    f"WHERE scope_key = ? AND tool_name = ? AND payload_digest = ? "
                    f"AND status = ? AND expires_at_ms >= ? ORDER BY created_at_ms ASC LIMIT 1",
                    (
                        request.scope_key,
                        request.tool_name,
                        request.payload_digest,
                        ApprovalTicketStatus.PENDING.value,
                        now_ms,
                    ),
                ).fetchone()
                if existing is not None:
                    conn.execute("ROLLBACK")
                    return self._row_to_ticket(existing, now_ms)
                approval_id = f"apr-{uuid4()}"
                conn.execute(
                    f"INSERT INTO {self._table_name} "
                    f"(approval_id, scope_key, tool_name, payload_digest, status, approver, reason, "
                    f"arguments_json, consumed_request_id, created_at_ms, updated_at_ms, expires_at_ms) "
                    f"VALUES (?, ?, ?, ?, ?, NULL, NULL, ?, NULL, ?, ?, ?)",
                    (
                        approval_id,
                        request.scope_key,
                        request.tool_name,
                        request.payload_digest,
                        ApprovalTicketStatus.PENDING.value,
                        args_json,
                        now_ms,
                        now_ms,
                        expires_at_ms,
                    ),
                )
                conn.execute("COMMIT")
                return ApprovalTicket(
                    approval_id=approval_id,
                    scope_key=request.scope_key,
                    tool_name=request.tool_name,
                    payload_digest=request.payload_digest,
                    status=ApprovalTicketStatus.PENDING,
                    approver=None,
                    reason=None,
                    created_at=datetime.fromtimestamp(now_ms / 1000.0, tz=timezone.utc),
                    expires_at=datetime.fromtimestamp(expires_at_ms / 1000.0, tz=timezone.utc),
                    consumed_request_id=None,
                    arguments=redacted_dict,
                )
            except BaseException:
                self._rollback_quietly(conn)
                raise

        return self._run(op)

    def approve_ticket(self, approval_id: str, approver: str, grant_ttl_seconds: float) -> ApprovalTicket:
        _require_non_blank(approver, "approver")
        if grant_ttl_seconds <= 0:
            raise ValueError("grant_ttl_seconds must be positive")
        now_ms = self._clock_ms()
        new_expires_ms = now_ms + int(round(grant_ttl_seconds * 1000))

        def op(conn: sqlite3.Connection) -> ApprovalTicket:
            try:
                conn.execute("BEGIN IMMEDIATE")
                cursor = conn.execute(
                    f"UPDATE {self._table_name} "
                    f"SET status = ?, approver = ?, reason = NULL, expires_at_ms = ?, updated_at_ms = ? "
                    f"WHERE approval_id = ? AND status = ? AND expires_at_ms >= ?",
                    (
                        ApprovalTicketStatus.APPROVED.value,
                        approver,
                        new_expires_ms,
                        now_ms,
                        approval_id,
                        ApprovalTicketStatus.PENDING.value,
                        now_ms,
                    ),
                )
                if cursor.rowcount == 0:
                    row = self._select_ticket_row(conn, approval_id)
                    conn.execute("ROLLBACK")
                    if row is None:
                        raise KeyError(f"Approval ticket not found: {approval_id}")
                    ticket = self._row_to_ticket(row, now_ms)
                    raise RuntimeError(
                        f"Approval ticket '{approval_id}' is not pending (status={ticket.status.value})"
                    )
                row = self._select_ticket_row(conn, approval_id)
                conn.execute("COMMIT")
                assert row is not None
                return self._row_to_ticket(row, now_ms)
            except BaseException:
                self._rollback_quietly(conn)
                raise

        return self._run(op)

    def reject_ticket(self, approval_id: str, approver: str, reason: str = "") -> ApprovalTicket:
        _require_non_blank(approver, "approver")
        now_ms = self._clock_ms()

        def op(conn: sqlite3.Connection) -> ApprovalTicket:
            try:
                conn.execute("BEGIN IMMEDIATE")
                cursor = conn.execute(
                    f"UPDATE {self._table_name} "
                    f"SET status = ?, approver = ?, reason = ?, updated_at_ms = ? "
                    f"WHERE approval_id = ? AND status = ? AND expires_at_ms >= ?",
                    (
                        ApprovalTicketStatus.REJECTED.value,
                        approver,
                        reason,
                        now_ms,
                        approval_id,
                        ApprovalTicketStatus.PENDING.value,
                        now_ms,
                    ),
                )
                if cursor.rowcount == 0:
                    row = self._select_ticket_row(conn, approval_id)
                    conn.execute("ROLLBACK")
                    if row is None:
                        raise KeyError(f"Approval ticket not found: {approval_id}")
                    ticket = self._row_to_ticket(row, now_ms)
                    raise RuntimeError(
                        f"Approval ticket '{approval_id}' is not pending (status={ticket.status.value})"
                    )
                row = self._select_ticket_row(conn, approval_id)
                conn.execute("COMMIT")
                assert row is not None
                return self._row_to_ticket(row, now_ms)
            except BaseException:
                self._rollback_quietly(conn)
                raise

        return self._run(op)

    def revoke(self, approval_id: str) -> bool:
        now_ms = self._clock_ms()

        def op(conn: sqlite3.Connection) -> bool:
            try:
                conn.execute("BEGIN IMMEDIATE")
                cursor = conn.execute(
                    f"UPDATE {self._table_name} SET status = ?, updated_at_ms = ? "
                    f"WHERE approval_id = ? AND status IN (?, ?, ?)",
                    (
                        ApprovalTicketStatus.REVOKED.value,
                        now_ms,
                        approval_id,
                        ApprovalTicketStatus.PENDING.value,
                        ApprovalTicketStatus.APPROVED.value,
                        ApprovalTicketStatus.CONSUMED.value,
                    ),
                )
                changed = cursor.rowcount > 0
                conn.execute("COMMIT")
                return changed
            except BaseException:
                self._rollback_quietly(conn)
                raise

        return self._run(op)

    def find_ticket(self, approval_id: str) -> ApprovalTicket | None:
        now_ms = self._clock_ms()

        def op(conn: sqlite3.Connection) -> ApprovalTicket | None:
            row = self._select_ticket_row(conn, approval_id)
            return None if row is None else self._row_to_ticket(row, now_ms)

        return self._run(op)

    def list_pending(self, scope_key: str | None = None) -> list[ApprovalTicket]:
        now_ms = self._clock_ms()

        def op(conn: sqlite3.Connection) -> list[ApprovalTicket]:
            base = (
                f"SELECT approval_id, scope_key, tool_name, payload_digest, status, approver, reason, "
                f"arguments_json, consumed_request_id, created_at_ms, expires_at_ms FROM {self._table_name} "
                f"WHERE status = ? AND expires_at_ms >= ?"
            )
            if scope_key is None:
                rows = conn.execute(
                    base + " ORDER BY created_at_ms ASC",
                    (ApprovalTicketStatus.PENDING.value, now_ms),
                ).fetchall()
            else:
                rows = conn.execute(
                    base + " AND scope_key = ? ORDER BY created_at_ms ASC",
                    (ApprovalTicketStatus.PENDING.value, now_ms, scope_key),
                ).fetchall()
            return [self._row_to_ticket(row, now_ms) for row in rows]

        return self._run(op)

    def purge_inactive_before(self, cutoff: datetime | int) -> int:
        cutoff_ms = _to_epoch_ms(cutoff)

        def op(conn: sqlite3.Connection) -> int:
            try:
                conn.execute("BEGIN IMMEDIATE")
                cursor = conn.execute(
                    f"DELETE FROM {self._table_name} "
                    f"WHERE (status IN (?, ?, ?) AND updated_at_ms < ?) "
                    f"OR (status IN (?, ?) AND expires_at_ms < ?)",
                    (
                        ApprovalTicketStatus.CONSUMED.value,
                        ApprovalTicketStatus.REJECTED.value,
                        ApprovalTicketStatus.REVOKED.value,
                        cutoff_ms,
                        ApprovalTicketStatus.PENDING.value,
                        ApprovalTicketStatus.APPROVED.value,
                        cutoff_ms,
                    ),
                )
                deleted = cursor.rowcount
                conn.execute("COMMIT")
                return deleted
            except BaseException:
                self._rollback_quietly(conn)
                raise

        return self._run(op)

    def check(self, request: ApprovalRequest) -> ApprovalDecision:
        now_ms = self._clock_ms()

        def op(conn: sqlite3.Connection) -> ApprovalDecision | None:
            try:
                conn.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError as err:
                if _is_lock_timeout(err):
                    return ApprovalDecision.deny(
                        f"Timed out waiting for SQLite approval lock for tool '{request.tool_name}'"
                    )
                raise
            try:
                if request.request_id is not None:
                    retry_row = conn.execute(
                        f"SELECT approval_id, approver FROM {self._table_name} "
                        f"WHERE scope_key = ? AND tool_name = ? AND payload_digest = ? "
                        f"AND status = ? AND consumed_request_id = ? AND expires_at_ms >= ? "
                        f"ORDER BY created_at_ms ASC LIMIT 1",
                        (
                            request.scope_key,
                            request.tool_name,
                            request.payload_digest,
                            ApprovalTicketStatus.CONSUMED.value,
                            request.request_id,
                            now_ms,
                        ),
                    ).fetchone()
                    if retry_row is not None:
                        conn.execute("ROLLBACK")
                        return ApprovalDecision.approve(retry_row[0], retry_row[1])

                approved_row = conn.execute(
                    f"SELECT approval_id, approver FROM {self._table_name} "
                    f"WHERE scope_key = ? AND tool_name = ? AND payload_digest = ? "
                    f"AND status = ? AND expires_at_ms >= ? "
                    f"ORDER BY created_at_ms ASC LIMIT 1",
                    (
                        request.scope_key,
                        request.tool_name,
                        request.payload_digest,
                        ApprovalTicketStatus.APPROVED.value,
                        now_ms,
                    ),
                ).fetchone()
                if approved_row is not None:
                    approval_id, approver = approved_row
                    cursor = conn.execute(
                        f"UPDATE {self._table_name} "
                        f"SET status = ?, consumed_request_id = ?, updated_at_ms = ? "
                        f"WHERE approval_id = ? AND status = ?",
                        (
                            ApprovalTicketStatus.CONSUMED.value,
                            request.request_id,
                            now_ms,
                            approval_id,
                            ApprovalTicketStatus.APPROVED.value,
                        ),
                    )
                    if cursor.rowcount == 1:
                        conn.execute("COMMIT")
                        return ApprovalDecision.approve(approval_id, approver)

                pending_row = conn.execute(
                    f"SELECT approval_id FROM {self._table_name} "
                    f"WHERE scope_key = ? AND tool_name = ? AND payload_digest = ? "
                    f"AND status = ? AND expires_at_ms >= ? "
                    f"ORDER BY created_at_ms ASC LIMIT 1",
                    (
                        request.scope_key,
                        request.tool_name,
                        request.payload_digest,
                        ApprovalTicketStatus.PENDING.value,
                        now_ms,
                    ),
                ).fetchone()
                if pending_row is not None:
                    conn.execute("ROLLBACK")
                    return ApprovalDecision.pending_approval(
                        pending_row[0],
                        f"Approval pending for tool '{request.tool_name}' (ticket {pending_row[0]})",
                    )
                if self._auto_pending_ttl is not None:
                    approval_id = f"apr-{uuid4()}"
                    expires_at_ms = now_ms + int(round(self._auto_pending_ttl * 1000))
                    redacted = _redact_value(dict(request.arguments))
                    redacted_dict = redacted if isinstance(redacted, dict) else {}
                    args_json = json.dumps(redacted_dict, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
                    conn.execute(
                        f"INSERT INTO {self._table_name} "
                        f"(approval_id, scope_key, tool_name, payload_digest, status, approver, reason, "
                        f"arguments_json, consumed_request_id, created_at_ms, updated_at_ms, expires_at_ms) "
                        f"VALUES (?, ?, ?, ?, ?, NULL, NULL, ?, NULL, ?, ?, ?)",
                        (
                            approval_id,
                            request.scope_key,
                            request.tool_name,
                            request.payload_digest,
                            ApprovalTicketStatus.PENDING.value,
                            args_json,
                            now_ms,
                            now_ms,
                            expires_at_ms,
                        ),
                    )
                    conn.execute("COMMIT")
                    return ApprovalDecision.pending_approval(
                        approval_id,
                        f"Approval pending for tool '{request.tool_name}' (ticket {approval_id})",
                    )
                conn.execute("ROLLBACK")
                return ApprovalDecision.deny(
                    f"No valid approval grant for tool '{request.tool_name}' "
                    f"in scope '{request.scope_key}' with payload digest {request.payload_digest}"
                )
            except sqlite3.OperationalError as err:
                self._rollback_quietly(conn)
                if _is_lock_timeout(err):
                    return ApprovalDecision.deny(
                        f"Timed out waiting for SQLite approval lock for tool '{request.tool_name}'"
                    )
                raise
            except BaseException:
                self._rollback_quietly(conn)
                raise

        return self._run(op)

    def _select_ticket_row(self, conn: sqlite3.Connection, approval_id: str) -> tuple[Any, ...] | None:
        return conn.execute(
            f"SELECT approval_id, scope_key, tool_name, payload_digest, status, approver, reason, "
            f"arguments_json, consumed_request_id, created_at_ms, expires_at_ms FROM {self._table_name} "
            f"WHERE approval_id = ?",
            (approval_id,),
        ).fetchone()

    @staticmethod
    def _row_to_ticket(row: tuple[Any, ...], now_ms: int) -> ApprovalTicket:
        (
            approval_id,
            scope_key,
            tool_name,
            payload_digest,
            raw_status,
            approver,
            reason,
            arguments_json,
            consumed_request_id,
            created_at_ms,
            expires_at_ms,
        ) = row
        status = ApprovalTicketStatus(raw_status)
        effective = (
            ApprovalTicketStatus.EXPIRED
            if status in (ApprovalTicketStatus.PENDING, ApprovalTicketStatus.APPROVED) and now_ms > expires_at_ms
            else status
        )
        args = json.loads(arguments_json) if arguments_json else {}
        return ApprovalTicket(
            approval_id=approval_id,
            scope_key=scope_key,
            tool_name=tool_name,
            payload_digest=payload_digest,
            status=effective,
            approver=approver,
            reason=reason,
            created_at=datetime.fromtimestamp(created_at_ms / 1000.0, tz=timezone.utc),
            expires_at=datetime.fromtimestamp(expires_at_ms / 1000.0, tz=timezone.utc),
            consumed_request_id=consumed_request_id,
            arguments=args if isinstance(args, dict) else {},
        )

    @staticmethod
    def _rollback_quietly(conn: sqlite3.Connection) -> None:
        try:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
