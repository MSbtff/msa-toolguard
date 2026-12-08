"""Tool policies and deterministic DenyRules aligned with tool-policy-v1.schema.json."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any, Callable, Iterable

from .approval import ApprovalPredicate
from .models import AccessLevel
from .resilience import CircuitBreakerPolicy, RateLimitPolicy

TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_.-]*$")
EVIDENCE_PREFIX_RE = re.compile(r"^[A-Z]{1,4}$")
_MAX_DEPTH = 64

DenyRule = Callable[[str, dict[str, Any]], str | None]


def integer_range_rule(param: str, minimum: int, maximum: int) -> DenyRule:
    def check(_tool_name: str, args: dict[str, Any]) -> str | None:
        if param not in args or args[param] is None:
            return None
        value = args[param]
        if type(value) is not int or not (minimum <= value <= maximum):
            return f"Parameter '{param}' must be an integer between {minimum} and {maximum}"
        return None

    return check


def _find_forbidden_key(value: Any, normalized_keys: set[str], prefix: str, depth: int) -> str | None:
    if value is None or depth > _MAX_DEPTH:
        return None
    if isinstance(value, dict):
        for raw_key, nested_val in value.items():
            key_str = str(raw_key)
            path = key_str if not prefix else f"{prefix}.{key_str}"
            if key_str.strip().lower() in normalized_keys:
                return path
            found = _find_forbidden_key(nested_val, normalized_keys, path, depth + 1)
            if found is not None:
                return found
        return None
    if isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            found = _find_forbidden_key(item, normalized_keys, f"{prefix}[{idx}]", depth + 1)
            if found is not None:
                return found
    return None


def forbid_keys_rule(forbidden_keys: Iterable[str]) -> DenyRule:
    normalized = {key.strip().lower() for key in forbidden_keys}

    def check(_tool_name: str, args: dict[str, Any]) -> str | None:
        found = _find_forbidden_key(args, normalized, "", 0)
        if found is not None:
            return f"Parameter '{found}' is forbidden by policy"
        return None

    return check


def forbid_value_pattern_rule(param: str, pattern: str | re.Pattern[str], reason: str) -> DenyRule:
    compiled = re.compile(pattern) if isinstance(pattern, str) else pattern

    def check(_tool_name: str, args: dict[str, Any]) -> str | None:
        value = args.get(param)
        if value is not None and compiled.search(str(value)):
            return reason
        return None

    return check


def allowed_keys_rule(allowed_keys: Iterable[str]) -> DenyRule:
    allowed = set(allowed_keys)

    def check(_tool_name: str, args: dict[str, Any]) -> str | None:
        extra = set(args) - allowed
        if extra:
            return f"Unexpected argument(s): {', '.join(sorted(extra))}"
        return None

    return check


def _normalize_non_blank_tuple(items: Any, field_name: str) -> tuple[str, ...]:
    if items is None:
        return ()
    if not isinstance(items, (list, tuple)):
        raise ValueError(f"Field '{field_name}' must be a list of strings")
    seen: dict[str, None] = {}
    for item in items:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"Field '{field_name}' elements must be non-blank strings")
        seen[item] = None
    return tuple(seen.keys())


def _optional_bool(payload: dict[str, Any], key: str, default: bool | None) -> bool | None:
    if key not in payload or payload[key] is None:
        return default
    value = payload[key]
    if type(value) is not bool:
        raise ValueError(f"Field '{key}' must be a boolean")
    return value


@dataclass(frozen=True)
class ToolPolicy:
    name: str
    access_level: AccessLevel = AccessLevel.READ_ONLY
    max_calls: int = 10
    requires: tuple[str, ...] = ()
    bound_parameters: tuple[str, ...] = ()
    require_idempotency_key: bool | None = None
    evidence_prefix: str = "E"
    deny_rules: tuple[DenyRule, ...] = field(default=(), repr=False, compare=False)
    require_approval: bool = False
    approval_predicate: ApprovalPredicate | None = field(default=None, repr=False, compare=False)
    execution_timeout_ms: int | None = None
    rate_limit: RateLimitPolicy | None = None
    circuit_breaker: CircuitBreakerPolicy | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name or not TOOL_NAME_RE.fullmatch(self.name):
            raise ValueError(f"Invalid tool policy name '{self.name}'")
        if type(self.max_calls) is not int or self.max_calls < 1:
            raise ValueError("max_calls must be an integer >= 1")
        object.__setattr__(self, "requires", _normalize_non_blank_tuple(self.requires, "requires"))
        object.__setattr__(
            self,
            "bound_parameters",
            _normalize_non_blank_tuple(self.bound_parameters, "boundParameters"),
        )
        if not isinstance(self.evidence_prefix, str) or not EVIDENCE_PREFIX_RE.fullmatch(self.evidence_prefix):
            raise ValueError(f"Invalid evidence_prefix '{self.evidence_prefix}'")
        if self.execution_timeout_ms is not None and (
            type(self.execution_timeout_ms) is not int or self.execution_timeout_ms < 1
        ):
            raise ValueError("execution_timeout_ms must be an integer >= 1")
        if self.require_idempotency_key is None:
            object.__setattr__(self, "require_idempotency_key", self.access_level == AccessLevel.MUTATING)

    def requires_approval_for(self, resolved_args: dict[str, Any]) -> bool:
        return bool(self.require_approval) or (
            self.approval_predicate is not None and bool(self.approval_predicate(self.name, resolved_args))
        )

    def to_contract_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "accessLevel": self.access_level.value,
            "maxCalls": self.max_calls,
            "requires": list(self.requires),
            "boundParameters": list(self.bound_parameters),
            "requireIdempotencyKey": bool(self.require_idempotency_key),
            "evidencePrefix": self.evidence_prefix,
            "requireApproval": bool(self.require_approval),
            "executionTimeoutMs": self.execution_timeout_ms,
            "rateLimitMaxCalls": None if self.rate_limit is None else self.rate_limit.max_calls,
            "rateLimitWindowMs": None if self.rate_limit is None else self.rate_limit.window_ms,
            "circuitBreakerFailureThreshold": (
                None if self.circuit_breaker is None else self.circuit_breaker.failure_threshold
            ),
            "circuitBreakerOpenDurationMs": (
                None if self.circuit_breaker is None else self.circuit_breaker.open_duration_ms
            ),
        }

    @classmethod
    def from_contract_dict(cls, payload: dict[str, Any]) -> "ToolPolicy":
        if not isinstance(payload, dict):
            raise ValueError("Policy contract payload must be a dict")
        raw_name = payload.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise ValueError("Missing or invalid string field 'name'")
        raw_level = payload.get("accessLevel")
        if not isinstance(raw_level, str):
            raise ValueError("Missing or invalid string field 'accessLevel'")
        raw_prefix = payload.get("evidencePrefix", "E")
        prefix = "E" if raw_prefix is None else raw_prefix
        if not isinstance(prefix, str):
            raise ValueError("Field 'evidencePrefix' must be a string")
        req_approval = _optional_bool(payload, "requireApproval", False)
        assert req_approval is not None
        rl_max = payload.get("rateLimitMaxCalls")
        rl_win = payload.get("rateLimitWindowMs")
        if (rl_max is None) != (rl_win is None):
            raise ValueError("rateLimitMaxCalls and rateLimitWindowMs must either both be set or both be null")
        rate_limit = None if rl_max is None else RateLimitPolicy(max_calls=rl_max, window_ms=rl_win)
        cb_thr = payload.get("circuitBreakerFailureThreshold")
        cb_open = payload.get("circuitBreakerOpenDurationMs")
        if (cb_thr is None) != (cb_open is None):
            raise ValueError(
                "circuitBreakerFailureThreshold and circuitBreakerOpenDurationMs must either both be set or both be null"
            )
        circuit_breaker = None if cb_thr is None else CircuitBreakerPolicy(failure_threshold=cb_thr, open_duration_ms=cb_open)
        return cls(
            name=raw_name,
            access_level=AccessLevel(raw_level),
            max_calls=payload.get("maxCalls"),
            requires=_normalize_non_blank_tuple(payload.get("requires"), "requires"),
            bound_parameters=_normalize_non_blank_tuple(payload.get("boundParameters"), "boundParameters"),
            require_idempotency_key=_optional_bool(payload, "requireIdempotencyKey", None),
            evidence_prefix=prefix,
            require_approval=req_approval,
            execution_timeout_ms=payload.get("executionTimeoutMs"),
            rate_limit=rate_limit,
            circuit_breaker=circuit_breaker,
        )
