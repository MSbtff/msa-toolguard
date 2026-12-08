"""Sliding-window ToolRateLimiter and 3-state ToolCircuitBreaker matching Java toolguard-core."""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from threading import Lock
from typing import Callable, Protocol

DEFAULT_MAX_BUCKETS = 10_000
DEFAULT_MAX_CIRCUITS = 10_000
_HALF_OPEN_RETRY_AFTER_MS = 100


@dataclass(frozen=True)
class RateLimitPolicy:
    max_calls: int
    window_ms: int

    def __post_init__(self) -> None:
        if type(self.max_calls) is not int or self.max_calls < 1:
            raise ValueError("rate_limit max_calls must be an integer >= 1")
        if type(self.window_ms) is not int or self.window_ms < 1:
            raise ValueError("rate_limit window_ms must be an integer >= 1")


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    remaining: int
    retry_after_ms: int = 0

    @classmethod
    def allow(cls, remaining: int) -> "RateLimitDecision":
        return cls(allowed=True, remaining=max(0, remaining), retry_after_ms=0)

    @classmethod
    def reject(cls, retry_after_ms: int) -> "RateLimitDecision":
        return cls(allowed=False, remaining=0, retry_after_ms=max(0, retry_after_ms))


class ToolRateLimiter(Protocol):
    def try_acquire(self, scope_key: str, tool_name: str, policy: RateLimitPolicy) -> RateLimitDecision: ...


class InMemoryToolRateLimiter:
    """Thread-safe, bounded sliding-window log rate limiter keyed by (scope_key, tool_name)."""

    def __init__(
        self,
        *,
        max_buckets: int = DEFAULT_MAX_BUCKETS,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if type(max_buckets) is not int or max_buckets < 1:
            raise ValueError("max_buckets must be >= 1")
        self._max_buckets = max_buckets
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = Lock()
        self._buckets: OrderedDict[tuple[str, str], deque[datetime]] = OrderedDict()

    def try_acquire(self, scope_key: str, tool_name: str, policy: RateLimitPolicy) -> RateLimitDecision:
        now = self._clock()
        window = timedelta(milliseconds=policy.window_ms)
        cutoff = now - window
        key = (scope_key, tool_name)
        with self._lock:
            timestamps = self._buckets.get(key)
            if timestamps is None:
                timestamps = deque()
                self._buckets[key] = timestamps
                self._evict_if_needed_locked(key)
            else:
                self._buckets.move_to_end(key)

            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()

            if len(timestamps) >= policy.max_calls:
                oldest = timestamps[0]
                retry_ms = max(0, int(((oldest + window) - now).total_seconds() * 1000))
                return RateLimitDecision.reject(retry_ms)

            timestamps.append(now)
            return RateLimitDecision.allow(policy.max_calls - len(timestamps))

    def bucket_count(self) -> int:
        with self._lock:
            return len(self._buckets)

    def _evict_if_needed_locked(self, protected_key: tuple[str, str]) -> None:
        while len(self._buckets) > self._max_buckets:
            for candidate in list(self._buckets.keys()):
                if candidate != protected_key:
                    del self._buckets[candidate]
                    break


class CircuitBreakerState(str, Enum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


@dataclass(frozen=True)
class CircuitBreakerPolicy:
    failure_threshold: int
    open_duration_ms: int

    def __post_init__(self) -> None:
        if type(self.failure_threshold) is not int or self.failure_threshold < 1:
            raise ValueError("circuit_breaker failure_threshold must be an integer >= 1")
        if type(self.open_duration_ms) is not int or self.open_duration_ms < 1:
            raise ValueError("circuit_breaker open_duration_ms must be an integer >= 1")


@dataclass(frozen=True)
class CircuitBreakerDecision:
    allowed: bool
    state: CircuitBreakerState
    retry_after_ms: int = 0

    @classmethod
    def allow(cls, state: CircuitBreakerState) -> "CircuitBreakerDecision":
        return cls(allowed=True, state=state, retry_after_ms=0)

    @classmethod
    def reject(cls, state: CircuitBreakerState, retry_after_ms: int) -> "CircuitBreakerDecision":
        return cls(allowed=False, state=state, retry_after_ms=max(0, retry_after_ms))


class ToolCircuitBreaker(Protocol):
    def try_acquire_permission(
        self, scope_key: str, tool_name: str, policy: CircuitBreakerPolicy
    ) -> CircuitBreakerDecision: ...

    def record_success(self, scope_key: str, tool_name: str) -> None: ...

    def record_failure(self, scope_key: str, tool_name: str, policy: CircuitBreakerPolicy) -> None: ...

    def release_permission(self, scope_key: str, tool_name: str) -> None: ...

    def state_of(self, scope_key: str, tool_name: str) -> CircuitBreakerState: ...


@dataclass
class _Circuit:
    state: CircuitBreakerState = CircuitBreakerState.CLOSED
    consecutive_failures: int = 0
    open_until: datetime | None = None
    probe_in_flight: bool = False


class InMemoryToolCircuitBreaker:
    """Thread-safe, bounded 3-state (CLOSED / OPEN / HALF_OPEN) circuit breaker keyed by (scope_key, tool_name)."""

    def __init__(
        self,
        *,
        max_circuits: int = DEFAULT_MAX_CIRCUITS,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if type(max_circuits) is not int or max_circuits < 1:
            raise ValueError("max_circuits must be >= 1")
        self._max_circuits = max_circuits
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = Lock()
        self._circuits: OrderedDict[tuple[str, str], _Circuit] = OrderedDict()

    def try_acquire_permission(
        self, scope_key: str, tool_name: str, policy: CircuitBreakerPolicy
    ) -> CircuitBreakerDecision:
        key = (scope_key, tool_name)
        now = self._clock()
        with self._lock:
            circuit = self._get_or_create_locked(key)
            if circuit.state == CircuitBreakerState.CLOSED:
                return CircuitBreakerDecision.allow(CircuitBreakerState.CLOSED)
            if circuit.state == CircuitBreakerState.OPEN:
                if circuit.open_until is not None and now < circuit.open_until:
                    retry_ms = max(0, int((circuit.open_until - now).total_seconds() * 1000))
                    return CircuitBreakerDecision.reject(CircuitBreakerState.OPEN, retry_ms)
                circuit.state = CircuitBreakerState.HALF_OPEN
                circuit.probe_in_flight = True
                return CircuitBreakerDecision.allow(CircuitBreakerState.HALF_OPEN)
            if circuit.probe_in_flight:
                return CircuitBreakerDecision.reject(CircuitBreakerState.HALF_OPEN, _HALF_OPEN_RETRY_AFTER_MS)
            circuit.probe_in_flight = True
            return CircuitBreakerDecision.allow(CircuitBreakerState.HALF_OPEN)

    def record_success(self, scope_key: str, tool_name: str) -> None:
        with self._lock:
            circuit = self._circuits.get((scope_key, tool_name))
            if circuit is None:
                return
            circuit.state = CircuitBreakerState.CLOSED
            circuit.consecutive_failures = 0
            circuit.open_until = None
            circuit.probe_in_flight = False

    def record_failure(self, scope_key: str, tool_name: str, policy: CircuitBreakerPolicy) -> None:
        key = (scope_key, tool_name)
        now = self._clock()
        with self._lock:
            circuit = self._get_or_create_locked(key)
            if circuit.state == CircuitBreakerState.HALF_OPEN:
                circuit.state = CircuitBreakerState.OPEN
                circuit.open_until = now + timedelta(milliseconds=policy.open_duration_ms)
                circuit.probe_in_flight = False
                return
            circuit.consecutive_failures += 1
            if circuit.consecutive_failures >= policy.failure_threshold:
                circuit.state = CircuitBreakerState.OPEN
                circuit.open_until = now + timedelta(milliseconds=policy.open_duration_ms)
                circuit.probe_in_flight = False

    def release_permission(self, scope_key: str, tool_name: str) -> None:
        with self._lock:
            circuit = self._circuits.get((scope_key, tool_name))
            if circuit is not None and circuit.state == CircuitBreakerState.HALF_OPEN:
                circuit.probe_in_flight = False

    def state_of(self, scope_key: str, tool_name: str) -> CircuitBreakerState:
        now = self._clock()
        with self._lock:
            circuit = self._circuits.get((scope_key, tool_name))
            if circuit is None:
                return CircuitBreakerState.CLOSED
            if (
                circuit.state == CircuitBreakerState.OPEN
                and circuit.open_until is not None
                and now >= circuit.open_until
            ):
                return CircuitBreakerState.HALF_OPEN
            return circuit.state

    def circuit_count(self) -> int:
        with self._lock:
            return len(self._circuits)

    def _get_or_create_locked(self, key: tuple[str, str]) -> _Circuit:
        existing = self._circuits.get(key)
        if existing is not None:
            self._circuits.move_to_end(key)
            return existing
        created = _Circuit()
        self._circuits[key] = created
        if len(self._circuits) > self._max_circuits:
            for candidate in list(self._circuits.keys()):
                if len(self._circuits) <= self._max_circuits:
                    break
                if candidate != key and self._circuits[candidate].state == CircuitBreakerState.CLOSED:
                    del self._circuits[candidate]
        while len(self._circuits) > self._max_circuits:
            for candidate in list(self._circuits.keys()):
                if candidate != key:
                    del self._circuits[candidate]
                    break
        return created
