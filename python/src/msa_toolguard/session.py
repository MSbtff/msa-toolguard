"""Deterministic ToolSession guardrail boundary matching Java toolguard-core."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from threading import Event, Lock, Thread
import time
from typing import Any, Callable
from uuid import uuid4

from .approval import DENY_ALL_APPROVAL_GATE, ApprovalGate, ApprovalRequest
from .digest import canonical_sha256
from .evidence import EvidenceLedger
from .models import (
    AccessLevel,
    EnforcementMode,
    GuardrailError,
    GuardrailViolation,
    ToolExecutionEvent,
    ToolExecutionOutcome,
    ToolExecutionStatus,
    UncertainExecutionError,
    ViolationCode,
)
from .policy import ToolPolicy
from .resilience import (
    InMemoryToolCircuitBreaker,
    InMemoryToolRateLimiter,
    ToolCircuitBreaker,
    ToolRateLimiter,
)
from .sanitizer import NOOP_RESULT_SANITIZER, ToolResultSanitizer
from .store import InMemoryToolExecutionStore, ToolExecutionStore

ToolHandler = Callable[[dict[str, Any]], ToolExecutionOutcome]
ToolExecutionListener = Callable[[ToolExecutionEvent], None]


class ToolSession:
    def __init__(
        self,
        *,
        session_id: str | None = None,
        scope_key: str = "default",
        max_access_level: AccessLevel = AccessLevel.READ_ONLY,
        enforcement_mode: EnforcementMode = EnforcementMode.ENFORCE,
        max_total_calls: int = 50,
        bound_parameters: dict[str, Any] | None = None,
        execution_store: ToolExecutionStore | None = None,
        listeners: list[ToolExecutionListener] | None = None,
        approval_gate: ApprovalGate | None = None,
        rate_limiter: ToolRateLimiter | None = None,
        circuit_breaker: ToolCircuitBreaker | None = None,
        result_sanitizer: ToolResultSanitizer | None = None,
        session_timeout_seconds: float | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if max_total_calls < 1:
            raise ValueError("max_total_calls must be >= 1")
        if session_timeout_seconds is not None and session_timeout_seconds <= 0:
            raise ValueError("session_timeout_seconds must be positive")
        if not isinstance(enforcement_mode, EnforcementMode):
            raise ValueError("enforcement_mode must be an EnforcementMode")
        if result_sanitizer is not None and not isinstance(result_sanitizer, ToolResultSanitizer):
            raise ValueError("result_sanitizer must be a ToolResultSanitizer")
        self.session_id = session_id or str(uuid4())
        self.scope_key = scope_key
        self.max_access_level = max_access_level
        self.enforcement_mode = enforcement_mode
        self.max_total_calls = max_total_calls
        self.bound_parameters: dict[str, Any] = dict(bound_parameters or {})
        self.execution_store: ToolExecutionStore = execution_store or InMemoryToolExecutionStore()
        self._listeners: list[ToolExecutionListener] = list(listeners or [])
        self._approval_gate: ApprovalGate = approval_gate or DENY_ALL_APPROVAL_GATE
        self._clock: Callable[[], datetime] = clock or (lambda: datetime.now(timezone.utc))
        self._rate_limiter: ToolRateLimiter = rate_limiter or InMemoryToolRateLimiter(clock=self._clock)
        self._circuit_breaker: ToolCircuitBreaker = circuit_breaker or InMemoryToolCircuitBreaker(clock=self._clock)
        self._result_sanitizer: ToolResultSanitizer = (
            NOOP_RESULT_SANITIZER if result_sanitizer is None else result_sanitizer
        )
        self._session_deadline: datetime | None = (
            self._clock() + timedelta(seconds=session_timeout_seconds)
            if session_timeout_seconds is not None
            else None
        )
        self.evidence_ledger = EvidenceLedger(self._clock)
        self._tools: dict[str, tuple[ToolPolicy, ToolHandler]] = {}
        self._budget_lock = Lock()
        self._total_calls = 0
        self._tool_calls: dict[str, int] = {}

    def register_tool(self, policy: ToolPolicy, handler: ToolHandler) -> "ToolSession":
        self._tools[policy.name] = (policy, handler)
        return self

    def add_listener(self, listener: ToolExecutionListener) -> "ToolSession":
        self._listeners.append(listener)
        return self

    def effective_enforcement_mode(self, tool_name: str) -> EnforcementMode:
        registered = self._tools.get(tool_name)
        if registered is None:
            raise ValueError(f"Tool '{tool_name}' is not registered in this session")
        return registered[0].effective_enforcement_mode(self.enforcement_mode)

    @property
    def total_call_count(self) -> int:
        with self._budget_lock:
            return self._total_calls

    @property
    def result_sanitizer(self) -> ToolResultSanitizer:
        return self._result_sanitizer

    @property
    def registered_policies(self) -> tuple[ToolPolicy, ...]:
        return tuple(policy for policy, _ in self._tools.values())

    @property
    def accessible_policies(self) -> tuple[ToolPolicy, ...]:
        return tuple(
            policy
            for policy, _ in self._tools.values()
            if not (self.max_access_level == AccessLevel.READ_ONLY and policy.access_level == AccessLevel.MUTATING)
        )

    def execute(
        self,
        tool_name: str,
        raw_arguments: dict[str, Any] | None = None,
        request_id: str | None = None,
    ) -> ToolExecutionOutcome:
        started = time.perf_counter()
        safe_name = "" if tool_name is None else str(tool_name)
        policy: ToolPolicy | None = None
        budget_reserved = False
        circuit_acquired = False
        try:
            if self._session_deadline is not None and self._clock() >= self._session_deadline:
                raise self._deny(
                    ViolationCode.SESSION_TIMEOUT,
                    safe_name,
                    f"Session '{self.session_id}' has exceeded its execution deadline",
                    "Stop calling additional tools and produce a final report with the collected evidence.",
                )

            registered = self._tools.get(safe_name)
            if registered is None:
                raise self._deny(
                    ViolationCode.UNREGISTERED_TOOL,
                    safe_name,
                    f"Tool '{safe_name}' is not registered in this session",
                    f"Call only registered tools: {sorted(self._tools)}",
                )
            policy, handler = registered

            if policy.access_level == AccessLevel.MUTATING and self.max_access_level == AccessLevel.READ_ONLY:
                raise self._deny(
                    ViolationCode.ACCESS_DENIED,
                    safe_name,
                    f"Session is READ_ONLY and cannot invoke MUTATING tool '{safe_name}'",
                    "Use read-only tools or escalate to an approved mutating session.",
                )

            for required in policy.requires:
                if not self.evidence_ledger.has_completed_tool(required):
                    if self._is_shadow_mode(policy):
                        self._emit_shadow_violation(safe_name, ViolationCode.PREREQUISITE_NOT_MET, started)
                    else:
                        raise self._deny(
                            ViolationCode.PREREQUISITE_NOT_MET,
                            safe_name,
                            f"Tool '{safe_name}' requires completed prerequisite tool '{required}'",
                            f"Invoke '{required}' and verify its completion before calling '{safe_name}'.",
                        )

            resolved_args = self._resolve_and_validate_arguments(policy, raw_arguments)

            for rule in policy.deny_rules:
                reason = rule(safe_name, resolved_args)
                if reason:
                    if self._is_shadow_mode(policy):
                        self._emit_shadow_violation(safe_name, ViolationCode.POLICY_DENIED, started)
                    else:
                        raise self._deny(
                            ViolationCode.POLICY_DENIED,
                            safe_name,
                            reason,
                            "Adjust tool arguments to comply with deterministic policy constraints.",
                        )

            normalized_request_id = self._normalize_request_id(policy, request_id, started)
            needs_approval = policy.requires_approval_for(resolved_args)
            payload_digest = canonical_sha256(resolved_args) if (needs_approval or normalized_request_id is not None) else None

            budget_shadowed = self._check_and_increment_budgets(policy)
            budget_reserved = True
            if budget_shadowed:
                self._emit_shadow_violation(safe_name, ViolationCode.CALL_BUDGET_EXCEEDED, started)

            if normalized_request_id is not None:
                assert payload_digest is not None
                replayed_lookup = getattr(self.execution_store, "find_replayed_outcome", None)
                replayed = (
                    replayed_lookup(self.scope_key, safe_name, normalized_request_id, payload_digest)
                    if callable(replayed_lookup)
                    else None
                )
                if replayed is not None:
                    outcome = self._sync_replayed_evidence(policy, normalized_request_id, replayed)
                else:
                    circuit_acquired = self._acquire_circuit_permission(policy, started)
                    self._enforce_rate_limit(policy, started)
                    if needs_approval:
                        self._enforce_approval(policy, normalized_request_id, payload_digest, resolved_args, started)
                    outcome = self.execution_store.execute_idempotent(
                        self.scope_key,
                        safe_name,
                        normalized_request_id,
                        payload_digest,
                        lambda: self._invoke_and_record(policy, handler, resolved_args, normalized_request_id),
                    )
                    was_circuit_acquired = circuit_acquired
                    circuit_acquired = False
                    if outcome.replayed:
                        if was_circuit_acquired:
                            self._release_circuit_permission(safe_name)
                    else:
                        self._record_circuit_outcome(policy, was_circuit_acquired, outcome)
                    if outcome.replayed or outcome.evidence_id is None:
                        outcome = self._sync_replayed_evidence(policy, normalized_request_id, outcome)
            else:
                circuit_acquired = self._acquire_circuit_permission(policy, started)
                self._enforce_rate_limit(policy, started)
                if needs_approval:
                    assert payload_digest is not None
                    self._enforce_approval(policy, None, payload_digest, resolved_args, started)
                outcome = self._invoke_and_record(policy, handler, resolved_args, None)
                was_circuit_acquired = circuit_acquired
                circuit_acquired = False
                self._record_circuit_outcome(policy, was_circuit_acquired, outcome)

            self._emit(
                ToolExecutionEvent(
                    session_id=self.session_id,
                    tool_name=safe_name,
                    allowed=True,
                    violation_code=None,
                    status=outcome.status,
                    replayed=outcome.replayed,
                    elapsed_ms=round((time.perf_counter() - started) * 1000.0, 3),
                )
            )
            return outcome
        except GuardrailError as blocked:
            if budget_reserved and policy is not None:
                self._release_budget(policy)
            if circuit_acquired and policy is not None:
                try:
                    self._release_circuit_permission(safe_name)
                except Exception:
                    pass
            try:
                self._emit(
                    ToolExecutionEvent(
                        session_id=self.session_id,
                        tool_name=safe_name,
                        allowed=False,
                        violation_code=blocked.violation.code,
                        status=None,
                        replayed=False,
                        elapsed_ms=round((time.perf_counter() - started) * 1000.0, 3),
                    )
                )
            except Exception:
                pass
            raise
        except Exception:
            if circuit_acquired and policy is not None and policy.circuit_breaker is not None:
                try:
                    self._circuit_breaker.record_failure(self.scope_key, safe_name, policy.circuit_breaker)
                except Exception:
                    pass
            try:
                self._emit(
                    ToolExecutionEvent(
                        session_id=self.session_id,
                        tool_name=safe_name,
                        allowed=True,
                        violation_code=None,
                        status=None,
                        replayed=False,
                        elapsed_ms=round((time.perf_counter() - started) * 1000.0, 3),
                    )
                )
            except Exception:
                pass
            raise

    def _enforce_rate_limit(self, policy: ToolPolicy, started: float) -> None:
        if policy.rate_limit is None:
            return
        decision = self._rate_limiter.try_acquire(self.scope_key, policy.name, policy.rate_limit)
        if not decision.allowed:
            if self._is_shadow_mode(policy):
                self._emit_shadow_violation(policy.name, ViolationCode.RATE_LIMITED, started)
                return
            raise self._deny(
                ViolationCode.RATE_LIMITED,
                policy.name,
                f"Tool '{policy.name}' exceeded rate limit ({policy.rate_limit.max_calls} calls per {policy.rate_limit.window_ms}ms)",
                f"Wait at least {decision.retry_after_ms}ms before retrying '{policy.name}'.",
            )

    def _acquire_circuit_permission(self, policy: ToolPolicy, started: float) -> bool:
        if policy.circuit_breaker is None:
            return False
        decision = self._circuit_breaker.try_acquire_permission(self.scope_key, policy.name, policy.circuit_breaker)
        if not decision.allowed:
            if self._is_shadow_mode(policy):
                self._emit_shadow_violation(policy.name, ViolationCode.CIRCUIT_OPEN, started)
                return False
            raise self._deny(
                ViolationCode.CIRCUIT_OPEN,
                policy.name,
                f"Circuit breaker for tool '{policy.name}' is {decision.state.value}",
                f"Wait at least {decision.retry_after_ms}ms before retrying '{policy.name}'.",
            )
        return True

    def _record_circuit_outcome(self, policy: ToolPolicy, acquired: bool, outcome: ToolExecutionOutcome) -> None:
        if not acquired or policy.circuit_breaker is None:
            return
        if outcome.status == ToolExecutionStatus.PENDING:
            self._circuit_breaker.record_failure(self.scope_key, policy.name, policy.circuit_breaker)
        else:
            self._circuit_breaker.record_success(self.scope_key, policy.name)

    def _release_circuit_permission(self, tool_name: str) -> None:
        releaser = getattr(self._circuit_breaker, "release_permission", None)
        if callable(releaser):
            releaser(self.scope_key, tool_name)

    def _enforce_approval(
        self,
        policy: ToolPolicy,
        normalized_request_id: str | None,
        payload_digest: str,
        resolved_args: dict[str, Any],
        started: float,
    ) -> None:
        safe_name = policy.name
        decision = self._approval_gate.check(
            ApprovalRequest(
                session_id=self.session_id,
                scope_key=self.scope_key,
                tool_name=safe_name,
                request_id=normalized_request_id,
                payload_digest=payload_digest,
                arguments=dict(resolved_args),
            )
        )
        if not decision.approved:
            if self._is_shadow_mode(policy):
                self._emit_shadow_violation(safe_name, ViolationCode.APPROVAL_REQUIRED, started)
                return
            message = decision.reason or f"Tool '{safe_name}' requires explicit approval"
            hint = (
                f"Await approval '{decision.approval_id}' for payloadDigest={payload_digest}"
                if decision.approval_id
                else f"Obtain explicit approval for payloadDigest={payload_digest} before retrying '{safe_name}'."
            )
            raise self._deny(ViolationCode.APPROVAL_REQUIRED, safe_name, message, hint)

    def _sync_replayed_evidence(
        self,
        policy: ToolPolicy,
        request_id: str,
        outcome: ToolExecutionOutcome,
    ) -> ToolExecutionOutcome:
        sanitized = self._result_sanitizer.sanitize(outcome)
        synced = self.evidence_ledger.record_replayed(
            sanitized.evidence_id,
            policy.evidence_prefix,
            policy.name,
            sanitized.status,
            request_id,
            sanitized.facts,
        )
        return sanitized.with_evidence(synced.evidence_id, request_id)

    def _invoke_and_record(
        self,
        policy: ToolPolicy,
        handler: ToolHandler,
        resolved_args: dict[str, Any],
        request_id: str | None,
    ) -> ToolExecutionOutcome:
        try:
            raw = self._invoke_with_timeout(policy, handler, resolved_args)
            if raw is None:
                raise ValueError("tool handler returned None")
            sanitized = self._result_sanitizer.sanitize(raw)
            record = self.evidence_ledger.record(
                policy.evidence_prefix,
                policy.name,
                sanitized.status,
                request_id,
                sanitized.facts,
            )
            return sanitized.with_evidence(record.evidence_id, request_id)
        except UncertainExecutionError as uncertain:
            message = str(uncertain) or "uncertain_execution"
            pending = self._result_sanitizer.sanitize(ToolExecutionOutcome.pending(request_id, message))
            safe_reason = pending.message or "uncertain_execution"
            record = self.evidence_ledger.record(
                policy.evidence_prefix,
                policy.name,
                ToolExecutionStatus.PENDING,
                request_id,
                {"reason": safe_reason},
            )
            return pending.with_evidence(record.evidence_id, request_id)

    def _invoke_with_timeout(
        self,
        policy: ToolPolicy,
        handler: ToolHandler,
        resolved_args: dict[str, Any],
    ) -> ToolExecutionOutcome:
        timeout_seconds = self._compute_effective_timeout_seconds(policy.execution_timeout_ms)
        if timeout_seconds is None:
            return handler(dict(resolved_args))
        if timeout_seconds <= 0:
            raise UncertainExecutionError("Session deadline exceeded before tool invocation")
        done = Event()
        box: dict[str, Any] = {}

        def worker() -> None:
            try:
                box["outcome"] = handler(dict(resolved_args))
            except BaseException as exc:
                box["error"] = exc
            finally:
                done.set()

        Thread(target=worker, name=f"toolguard-exec-{policy.name}", daemon=True).start()
        if not done.wait(timeout_seconds):
            raise UncertainExecutionError(
                f"Tool '{policy.name}' exceeded execution timeout ({int(round(timeout_seconds * 1000))}ms)"
            )
        if "error" in box:
            raise box["error"]
        return box["outcome"]

    def _compute_effective_timeout_seconds(self, tool_timeout_ms: int | None) -> float | None:
        tool_sec = None if tool_timeout_ms is None else tool_timeout_ms / 1000.0
        remaining = (
            None
            if self._session_deadline is None
            else (self._session_deadline - self._clock()).total_seconds()
        )
        if tool_sec is None:
            return remaining
        if remaining is None:
            return tool_sec
        return min(tool_sec, remaining)

    def _resolve_and_validate_arguments(
        self,
        policy: ToolPolicy,
        raw_arguments: dict[str, Any] | None,
    ) -> dict[str, Any]:
        if raw_arguments is not None and not isinstance(raw_arguments, dict):
            raise self._deny(
                ViolationCode.POLICY_DENIED,
                policy.name,
                "Tool arguments must be a JSON object",
                "Pass a mapping of argument names to values.",
            )
        resolved = dict(raw_arguments or {})
        for bound_key in policy.bound_parameters:
            if bound_key not in self.bound_parameters:
                raise self._deny(
                    ViolationCode.SCOPE_VIOLATION,
                    policy.name,
                    f"Required host-bound parameter '{bound_key}' is not configured in session scope",
                    f"Ensure the host session binds '{bound_key}' before invoking this tool.",
                )
            expected = self.bound_parameters[bound_key]
            if bound_key in resolved and not self._bound_values_equal(resolved[bound_key], expected):
                raise self._deny(
                    ViolationCode.SCOPE_VIOLATION,
                    policy.name,
                    f"Parameter '{bound_key}' is host-bound and cannot be overridden by the agent",
                    f"Omit '{bound_key}' or pass only the host-bound scope value.",
                )
            resolved[bound_key] = expected
        return resolved

    @staticmethod
    def _bound_values_equal(actual: Any, expected: Any) -> bool:
        if isinstance(actual, bool) != isinstance(expected, bool):
            return False
        return actual == expected

    def _normalize_request_id(self, policy: ToolPolicy, request_id: str | None, started: float) -> str | None:
        trimmed = request_id.strip() if isinstance(request_id, str) else None
        if trimmed == "":
            trimmed = None
        if policy.require_idempotency_key and trimmed is None:
            if self._is_shadow_mode(policy):
                self._emit_shadow_violation(policy.name, ViolationCode.MISSING_IDEMPOTENCY_KEY, started)
                return None
            raise self._deny(
                ViolationCode.MISSING_IDEMPOTENCY_KEY,
                policy.name,
                f"Tool '{policy.name}' requires a non-blank requestId for idempotent execution",
                "Provide a stable requestId that stays identical across retries of the same operation.",
            )
        return trimmed

    def _check_and_increment_budgets(self, policy: ToolPolicy) -> bool:
        with self._budget_lock:
            shadow_exceeded = False
            shadow = self._is_shadow_mode(policy)
            if self._total_calls >= self.max_total_calls:
                if not shadow:
                    raise self._deny(
                        ViolationCode.CALL_BUDGET_EXCEEDED,
                        policy.name,
                        f"Session total tool call budget ({self.max_total_calls}) exceeded",
                        "Stop calling additional tools and produce a final report with the collected evidence.",
                    )
                shadow_exceeded = True
            used = self._tool_calls.get(policy.name, 0)
            if used >= policy.max_calls:
                if not shadow:
                    raise self._deny(
                        ViolationCode.CALL_BUDGET_EXCEEDED,
                        policy.name,
                        f"Tool '{policy.name}' call budget ({policy.max_calls}) exceeded",
                        f"Do not invoke '{policy.name}' again in this session.",
                    )
                shadow_exceeded = True
            self._total_calls += 1
            self._tool_calls[policy.name] = used + 1
            return shadow_exceeded

    def _is_shadow_mode(self, policy: ToolPolicy) -> bool:
        return policy.effective_enforcement_mode(self.enforcement_mode) == EnforcementMode.SHADOW

    def _emit_shadow_violation(self, tool_name: str, code: ViolationCode, started: float) -> None:
        try:
            self._emit(
                ToolExecutionEvent(
                    session_id=self.session_id,
                    tool_name=tool_name,
                    allowed=True,
                    violation_code=code,
                    status=None,
                    replayed=False,
                    elapsed_ms=round((time.perf_counter() - started) * 1000.0, 3),
                    shadowed=True,
                )
            )
        except Exception:
            pass

    def _release_budget(self, policy: ToolPolicy) -> None:
        with self._budget_lock:
            if self._total_calls > 0:
                self._total_calls -= 1
            used = self._tool_calls.get(policy.name, 0)
            if used > 0:
                self._tool_calls[policy.name] = used - 1

    def _emit(self, event: ToolExecutionEvent) -> None:
        for listener in self._listeners:
            listener(event)

    @staticmethod
    def _deny(code: ViolationCode, tool_name: str, message: str, repair_hint: str) -> GuardrailError:
        return GuardrailError(GuardrailViolation(code=code, tool_name=tool_name, message=message, repair_hint=repair_hint))
