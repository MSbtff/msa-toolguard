"""Human-in-the-Loop (HITL) approval gate and ticket workflow primitives matching Java toolguard-core."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from threading import Lock
from typing import Any, Callable, Protocol
from uuid import uuid4

from .digest import canonical_sha256

ApprovalPredicate = Callable[[str, dict[str, Any]], bool]

_DEFAULT_REDACTED_KEYS: frozenset[str] = frozenset(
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


def _redact_value(value: Any, _depth: int = 0) -> Any:
    if value is None:
        return None
    if _depth >= _MAX_DEPTH:
        return "[REDACTED]"
    if isinstance(value, dict):
        return {
            str(k): "[REDACTED]" if str(k).strip().lower() in _DEFAULT_REDACTED_KEYS else _redact_value(v, _depth + 1)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_redact_value(item, _depth + 1) for item in value]
    return value


def _require_non_blank(value: str, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must not be blank")
    return value


class ApprovalTicketStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    CONSUMED = "CONSUMED"
    REJECTED = "REJECTED"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"


@dataclass(frozen=True)
class ApprovalRequest:
    session_id: str
    scope_key: str
    tool_name: str
    request_id: str | None
    payload_digest: str
    arguments: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ApprovalDecision:
    approved: bool
    approval_id: str | None = None
    approver: str | None = None
    reason: str = ""

    @classmethod
    def approve(cls, approval_id: str, approver: str | None = None) -> "ApprovalDecision":
        if not approval_id:
            raise ValueError("approval_id must not be empty")
        return cls(approved=True, approval_id=approval_id, approver=approver, reason="")

    @classmethod
    def deny(cls, reason: str) -> "ApprovalDecision":
        return cls(approved=False, approval_id=None, approver=None, reason=reason)

    @classmethod
    def pending_approval(cls, approval_id: str, reason: str) -> "ApprovalDecision":
        if not approval_id:
            raise ValueError("approval_id must not be empty")
        return cls(approved=False, approval_id=approval_id, approver=None, reason=reason)


@dataclass(frozen=True)
class ApprovalTicket:
    approval_id: str
    scope_key: str
    tool_name: str
    payload_digest: str
    status: ApprovalTicketStatus
    approver: str | None
    reason: str | None
    created_at: datetime
    expires_at: datetime
    consumed_request_id: str | None = None
    arguments: dict[str, Any] = field(default_factory=dict)

    def is_expired_at(self, now: datetime) -> bool:
        return now > self.expires_at


class ApprovalGate(Protocol):
    def check(self, request: ApprovalRequest) -> ApprovalDecision: ...


class _DenyAllApprovalGate:
    def check(self, request: ApprovalRequest) -> ApprovalDecision:
        return ApprovalDecision.deny(
            f"Tool '{request.tool_name}' requires explicit approval for payload digest {request.payload_digest}"
        )


DENY_ALL_APPROVAL_GATE: ApprovalGate = _DenyAllApprovalGate()


@dataclass
class _Grant:
    approval_id: str
    scope_key: str
    tool_name: str
    payload_digest: str
    status: ApprovalTicketStatus
    approver: str | None
    reason: str | None
    created_at: datetime
    updated_at: datetime
    expires_at: datetime
    consumed_request_id: str | None = None
    arguments: dict[str, Any] = field(default_factory=dict)

    def to_ticket(self, now: datetime) -> ApprovalTicket:
        effective = (
            ApprovalTicketStatus.EXPIRED
            if self.status in (ApprovalTicketStatus.PENDING, ApprovalTicketStatus.APPROVED) and now > self.expires_at
            else self.status
        )
        return ApprovalTicket(
            approval_id=self.approval_id,
            scope_key=self.scope_key,
            tool_name=self.tool_name,
            payload_digest=self.payload_digest,
            status=effective,
            approver=self.approver,
            reason=self.reason,
            created_at=self.created_at,
            expires_at=self.expires_at,
            consumed_request_id=self.consumed_request_id,
            arguments=dict(self.arguments),
        )


DEFAULT_MAX_GRANTS = 10_000


class InMemoryApprovalGate:
    """Thread-safe, bounded payload-digest-bound, TTL-bounded, single-use approval gate with ticket workflows."""

    def __init__(
        self,
        clock: Callable[[], datetime] | None = None,
        *,
        max_grants: int = DEFAULT_MAX_GRANTS,
        auto_pending_ticket_ttl_seconds: float | None = None,
    ) -> None:
        if max_grants < 1:
            raise ValueError("max_grants must be >= 1")
        if auto_pending_ticket_ttl_seconds is not None and auto_pending_ticket_ttl_seconds <= 0:
            raise ValueError("auto_pending_ticket_ttl_seconds must be positive")
        self._max_grants = max_grants
        self._auto_pending_ttl = auto_pending_ticket_ttl_seconds
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = Lock()
        self._grants: dict[str, _Grant] = {}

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
        now = self._clock()
        approval_id = f"apr-{uuid4()}"
        expires_at = now + timedelta(seconds=ttl_seconds)
        with self._lock:
            self._grants[approval_id] = _Grant(
                approval_id=approval_id,
                scope_key=scope_key,
                tool_name=tool_name,
                payload_digest=payload_digest,
                status=ApprovalTicketStatus.APPROVED,
                approver=approver,
                reason=None,
                created_at=now,
                updated_at=now,
                expires_at=expires_at,
                arguments={},
            )
            self._enforce_capacity_locked(approval_id, now)
        return approval_id

    def request_approval(self, request: ApprovalRequest, ticket_ttl_seconds: float) -> ApprovalTicket:
        if ticket_ttl_seconds <= 0:
            raise ValueError("ticket_ttl_seconds must be positive")
        now = self._clock()
        with self._lock:
            return self._request_approval_locked(request, ticket_ttl_seconds, now)

    def _request_approval_locked(
        self,
        request: ApprovalRequest,
        ticket_ttl_seconds: float,
        now: datetime,
    ) -> ApprovalTicket:
        for existing in self._grants.values():
            if (
                self._matches(existing, request)
                and existing.status == ApprovalTicketStatus.PENDING
                and now <= existing.expires_at
            ):
                return existing.to_ticket(now)
        approval_id = f"apr-{uuid4()}"
        redacted = _redact_value(dict(request.arguments))
        grant = _Grant(
            approval_id=approval_id,
            scope_key=request.scope_key,
            tool_name=request.tool_name,
            payload_digest=request.payload_digest,
            status=ApprovalTicketStatus.PENDING,
            approver=None,
            reason=None,
            created_at=now,
            updated_at=now,
            expires_at=now + timedelta(seconds=ticket_ttl_seconds),
            arguments=redacted if isinstance(redacted, dict) else {},
        )
        self._grants[approval_id] = grant
        self._enforce_capacity_locked(approval_id, now)
        return grant.to_ticket(now)

    def approve_ticket(self, approval_id: str, approver: str, grant_ttl_seconds: float) -> ApprovalTicket:
        _require_non_blank(approver, "approver")
        if grant_ttl_seconds <= 0:
            raise ValueError("grant_ttl_seconds must be positive")
        now = self._clock()
        with self._lock:
            grant = self._grants.get(approval_id)
            if grant is None:
                raise KeyError(f"Approval ticket not found: {approval_id}")
            if grant.status != ApprovalTicketStatus.PENDING or now > grant.expires_at:
                raise RuntimeError(
                    f"Approval ticket '{approval_id}' is not pending (status={grant.to_ticket(now).status.value})"
                )
            grant.status = ApprovalTicketStatus.APPROVED
            grant.approver = approver
            grant.reason = None
            grant.expires_at = now + timedelta(seconds=grant_ttl_seconds)
            grant.updated_at = now
            return grant.to_ticket(now)

    def reject_ticket(self, approval_id: str, approver: str, reason: str = "") -> ApprovalTicket:
        _require_non_blank(approver, "approver")
        now = self._clock()
        with self._lock:
            grant = self._grants.get(approval_id)
            if grant is None:
                raise KeyError(f"Approval ticket not found: {approval_id}")
            if grant.status != ApprovalTicketStatus.PENDING or now > grant.expires_at:
                raise RuntimeError(
                    f"Approval ticket '{approval_id}' is not pending (status={grant.to_ticket(now).status.value})"
                )
            grant.status = ApprovalTicketStatus.REJECTED
            grant.approver = approver
            grant.reason = reason
            grant.updated_at = now
            return grant.to_ticket(now)

    def revoke(self, approval_id: str) -> bool:
        with self._lock:
            grant = self._grants.get(approval_id)
            if grant is None or grant.status in (ApprovalTicketStatus.REVOKED, ApprovalTicketStatus.REJECTED):
                return False
            grant.status = ApprovalTicketStatus.REVOKED
            grant.updated_at = self._clock()
            return True

    def find_ticket(self, approval_id: str) -> ApprovalTicket | None:
        with self._lock:
            grant = self._grants.get(approval_id)
            return None if grant is None else grant.to_ticket(self._clock())

    def list_pending(self, scope_key: str | None = None) -> list[ApprovalTicket]:
        now = self._clock()
        with self._lock:
            return [
                grant.to_ticket(now)
                for grant in self._grants.values()
                if grant.status == ApprovalTicketStatus.PENDING
                and now <= grant.expires_at
                and (scope_key is None or grant.scope_key == scope_key)
            ]

    def purge_inactive_before(self, cutoff: datetime) -> int:
        with self._lock:
            stale = [
                grant_id
                for grant_id, grant in self._grants.items()
                if (
                    grant.status
                    in (
                        ApprovalTicketStatus.CONSUMED,
                        ApprovalTicketStatus.REJECTED,
                        ApprovalTicketStatus.REVOKED,
                    )
                    and grant.updated_at < cutoff
                )
                or (
                    grant.status in (ApprovalTicketStatus.PENDING, ApprovalTicketStatus.APPROVED)
                    and grant.expires_at < cutoff
                )
            ]
            for grant_id in stale:
                del self._grants[grant_id]
            return len(stale)

    def prune_expired(self) -> int:
        with self._lock:
            return self._prune_inactive_locked(self._clock())

    def size(self) -> int:
        with self._lock:
            self._prune_inactive_locked(self._clock())
            return len(self._grants)

    def check(self, request: ApprovalRequest) -> ApprovalDecision:
        now = self._clock()
        with self._lock:
            if request.request_id is not None:
                for grant in self._grants.values():
                    if (
                        self._matches(grant, request)
                        and grant.status == ApprovalTicketStatus.CONSUMED
                        and now <= grant.expires_at
                        and grant.consumed_request_id == request.request_id
                    ):
                        return ApprovalDecision.approve(grant.approval_id, grant.approver)
            for grant in self._grants.values():
                if (
                    self._matches(grant, request)
                    and grant.status == ApprovalTicketStatus.APPROVED
                    and now <= grant.expires_at
                ):
                    grant.status = ApprovalTicketStatus.CONSUMED
                    grant.consumed_request_id = request.request_id
                    grant.updated_at = now
                    return ApprovalDecision.approve(grant.approval_id, grant.approver)
            for grant in self._grants.values():
                if (
                    self._matches(grant, request)
                    and grant.status == ApprovalTicketStatus.PENDING
                    and now <= grant.expires_at
                ):
                    return ApprovalDecision.pending_approval(
                        grant.approval_id,
                        f"Approval pending for tool '{request.tool_name}' (ticket {grant.approval_id})",
                    )
            if self._auto_pending_ttl is not None:
                created = self._request_approval_locked(request, self._auto_pending_ttl, now)
                return ApprovalDecision.pending_approval(
                    created.approval_id,
                    f"Approval pending for tool '{request.tool_name}' (ticket {created.approval_id})",
                )
        return ApprovalDecision.deny(
            f"No valid approval grant for tool '{request.tool_name}' "
            f"in scope '{request.scope_key}' with payload digest {request.payload_digest}"
        )

    def _enforce_capacity_locked(self, protected_id: str, now: datetime) -> None:
        if len(self._grants) <= self._max_grants:
            return
        self._prune_inactive_locked(now)
        if len(self._grants) > self._max_grants:
            for candidate_id in list(self._grants.keys()):
                if len(self._grants) <= self._max_grants:
                    break
                if (
                    candidate_id != protected_id
                    and self._grants[candidate_id].status == ApprovalTicketStatus.CONSUMED
                ):
                    del self._grants[candidate_id]
        if len(self._grants) > self._max_grants:
            for candidate_id in list(self._grants.keys()):
                if len(self._grants) <= self._max_grants:
                    break
                if candidate_id != protected_id:
                    del self._grants[candidate_id]

    def _prune_inactive_locked(self, now: datetime) -> int:
        stale_ids = [
            grant_id
            for grant_id, grant in self._grants.items()
            if grant.status in (ApprovalTicketStatus.REVOKED, ApprovalTicketStatus.REJECTED)
            or now > grant.expires_at
        ]
        for grant_id in stale_ids:
            del self._grants[grant_id]
        return len(stale_ids)

    @staticmethod
    def _matches(grant: _Grant, request: ApprovalRequest) -> bool:
        return (
            grant.scope_key == request.scope_key
            and grant.tool_name == request.tool_name
            and grant.payload_digest == request.payload_digest
        )
