"""Tool policies, declarative DenyRules, and validated ToolPolicyBundle aligned with v1 contracts."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import re
from typing import Any, Callable, Iterable, Mapping

from .approval import ApprovalPredicate
from .digest import canonical_json, canonical_sha256
from .models import AccessLevel, EnforcementMode
from .resilience import CircuitBreakerPolicy, RateLimitPolicy

TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_.-]*$")
EVIDENCE_PREFIX_RE = re.compile(r"^[A-Z]{1,4}$")
POLICY_BUNDLE_VERSION = 1
_MAX_DEPTH = 64
_BUNDLE_TOP_KEYS = frozenset({"bundleVersion", "name", "defaults", "policies"})
_DEFAULTS_KEYS = frozenset({"maxAccessLevel", "maxTotalCalls", "sessionTimeoutMs", "enforcementMode"})
_POLICY_KEYS = frozenset(
    {
        "name",
        "accessLevel",
        "maxCalls",
        "requires",
        "boundParameters",
        "requireIdempotencyKey",
        "evidencePrefix",
        "denyRules",
        "requireApproval",
        "executionTimeoutMs",
        "rateLimitMaxCalls",
        "rateLimitWindowMs",
        "circuitBreakerFailureThreshold",
        "circuitBreakerOpenDurationMs",
        "enforcementMode",
    }
)

DenyRule = Callable[[str, dict[str, Any]], str | None]


def _find_forbidden_key(value: Any, normalized_keys: frozenset[str], prefix: str, depth: int) -> str | None:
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


@dataclass(frozen=True)
class ForbidKeysRule:
    keys: tuple[str, ...]

    def __post_init__(self) -> None:
        normalized: set[str] = set()
        for key in self.keys:
            if not isinstance(key, str) or not key.strip():
                raise ValueError("forbid_keys_rule elements must be non-blank strings")
            normalized.add(key.strip().lower())
        object.__setattr__(self, "keys", tuple(sorted(normalized)))

    def __call__(self, _tool_name: str, args: dict[str, Any]) -> str | None:
        found = _find_forbidden_key(args, frozenset(self.keys), "", 0)
        if found is not None:
            return f"Parameter '{found}' is forbidden by policy"
        return None

    def to_contract_dict(self) -> dict[str, Any]:
        return {"type": "FORBID_KEYS", "keys": list(self.keys)}


@dataclass(frozen=True)
class AllowedKeysRule:
    keys: tuple[str, ...]

    def __post_init__(self) -> None:
        cleaned: set[str] = set()
        for key in self.keys:
            if not isinstance(key, str) or not key.strip():
                raise ValueError("allowed_keys_rule elements must be non-blank strings")
            cleaned.add(key)
        object.__setattr__(self, "keys", tuple(sorted(cleaned)))

    def __call__(self, _tool_name: str, args: dict[str, Any]) -> str | None:
        extra = set(args) - set(self.keys)
        if extra:
            return f"Unexpected argument(s): {', '.join(sorted(extra))}"
        return None

    def to_contract_dict(self) -> dict[str, Any]:
        return {"type": "ALLOWED_KEYS", "keys": list(self.keys)}


@dataclass(frozen=True)
class IntegerRangeRule:
    key: str
    minimum: int
    maximum: int

    def __post_init__(self) -> None:
        if not isinstance(self.key, str) or not self.key.strip():
            raise ValueError("integer_range_rule key must be a non-blank string")
        if type(self.minimum) is not int or type(self.maximum) is not int:
            raise ValueError("integer_range_rule min and max must be integers")
        if self.minimum > self.maximum:
            raise ValueError("integer_range_rule min must be <= max")

    def __call__(self, _tool_name: str, args: dict[str, Any]) -> str | None:
        if self.key not in args or args[self.key] is None:
            return None
        value = args[self.key]
        if type(value) is not int or not (self.minimum <= value <= self.maximum):
            return f"Parameter '{self.key}' must be an integer between {self.minimum} and {self.maximum}"
        return None

    def to_contract_dict(self) -> dict[str, Any]:
        return {
            "type": "INTEGER_RANGE",
            "key": self.key,
            "min": self.minimum,
            "max": self.maximum,
        }


@dataclass(frozen=True)
class ForbidValuePatternRule:
    key: str
    pattern: str
    reason: str
    _compiled: re.Pattern[str] = field(repr=False, compare=False)
    _has_external_flags: bool = field(default=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.key, str) or not self.key.strip():
            raise ValueError("forbid_value_pattern_rule key must be a non-blank string")
        if not isinstance(self.pattern, str) or not self.pattern.strip():
            raise ValueError("forbid_value_pattern_rule pattern must be a non-blank string")
        if not isinstance(self.reason, str) or not self.reason.strip():
            raise ValueError("forbid_value_pattern_rule reason must be a non-blank string")

    def __call__(self, _tool_name: str, args: dict[str, Any]) -> str | None:
        value = args.get(self.key)
        if value is not None and self._compiled.search(str(value)):
            return self.reason
        return None

    def to_contract_dict(self) -> dict[str, Any]:
        if self._has_external_flags:
            raise ValueError(
                "Cannot serialize regex Pattern with external flags; embed portable inline flags such as '(?i)'"
            )
        return {
            "type": "FORBID_VALUE_PATTERN",
            "key": self.key,
            "pattern": self.pattern,
            "reason": self.reason,
        }


DeclarativeDenyRule = ForbidKeysRule | AllowedKeysRule | IntegerRangeRule | ForbidValuePatternRule


def integer_range_rule(param: str, minimum: int, maximum: int) -> IntegerRangeRule:
    return IntegerRangeRule(key=param, minimum=minimum, maximum=maximum)


def forbid_keys_rule(forbidden_keys: Iterable[str]) -> ForbidKeysRule:
    return ForbidKeysRule(keys=tuple(forbidden_keys))


def forbid_value_pattern_rule(param: str, pattern: str | re.Pattern[str], reason: str) -> ForbidValuePatternRule:
    if isinstance(pattern, re.Pattern):
        compiled = pattern
        pattern_text = pattern.pattern
        try:
            baseline_flags = re.compile(pattern_text).flags
        except re.error as exc:
            raise ValueError(f"Invalid regex pattern '{pattern_text}': {exc}") from exc
        has_external_flags = compiled.flags != baseline_flags
    else:
        if not isinstance(pattern, str) or not pattern.strip():
            raise ValueError("forbid_value_pattern_rule pattern must be a non-blank string")
        pattern_text = pattern
        try:
            compiled = re.compile(pattern_text)
        except re.error as exc:
            raise ValueError(f"Invalid regex pattern '{pattern_text}': {exc}") from exc
        has_external_flags = False
    return ForbidValuePatternRule(
        key=param,
        pattern=pattern_text,
        reason=reason,
        _compiled=compiled,
        _has_external_flags=has_external_flags,
    )


def allowed_keys_rule(allowed_keys: Iterable[str]) -> AllowedKeysRule:
    return AllowedKeysRule(keys=tuple(allowed_keys))


def declarative_deny_rule_from_dict(payload: dict[str, Any]) -> DeclarativeDenyRule:
    if not isinstance(payload, dict):
        raise ValueError("Field 'denyRules' elements must be JSON objects")
    rule_type = payload.get("type")
    if not isinstance(rule_type, str) or not rule_type.strip():
        raise ValueError("Missing or invalid string field 'type' in denyRule")
    if rule_type == "FORBID_KEYS":
        _reject_unexpected_keys(payload, frozenset({"type", "keys"}), "denyRule")
        return forbid_keys_rule(_require_string_list(payload, "keys"))
    if rule_type == "ALLOWED_KEYS":
        _reject_unexpected_keys(payload, frozenset({"type", "keys"}), "denyRule")
        return allowed_keys_rule(_require_string_list(payload, "keys"))
    if rule_type == "INTEGER_RANGE":
        _reject_unexpected_keys(payload, frozenset({"type", "key", "min", "max"}), "denyRule")
        key = _require_non_blank_str(payload, "key", "denyRule")
        minimum = _require_int(payload, "min", "denyRule")
        maximum = _require_int(payload, "max", "denyRule")
        return integer_range_rule(key, minimum, maximum)
    if rule_type == "FORBID_VALUE_PATTERN":
        _reject_unexpected_keys(payload, frozenset({"type", "key", "pattern", "reason"}), "denyRule")
        key = _require_non_blank_str(payload, "key", "denyRule")
        pattern = _require_non_blank_str(payload, "pattern", "denyRule")
        reason = _require_non_blank_str(payload, "reason", "denyRule")
        return forbid_value_pattern_rule(key, pattern, reason)
    raise ValueError(f"Unsupported denyRule type '{rule_type}'")


def _reject_unexpected_keys(payload: dict[str, Any], allowed: frozenset[str], context: str) -> None:
    for key in payload:
        if key not in allowed:
            raise ValueError(f"Unexpected field '{key}' in {context}")


def _require_non_blank_str(payload: dict[str, Any], key: str, context: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Missing or invalid string field '{key}' in {context}")
    return value


def _require_int(payload: dict[str, Any], key: str, context: str) -> int:
    value = payload.get(key)
    if type(value) is not int:
        raise ValueError(f"Field '{key}' in {context} must be an integer")
    return value


def _require_string_list(payload: dict[str, Any], key: str) -> list[str]:
    value = payload.get(key)
    if not isinstance(value, list):
        raise ValueError(f"Field '{key}' in denyRule must be a list of strings")
    result: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"Field '{key}' in denyRule must contain non-blank strings")
        result.append(item)
    return result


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


def _optional_positive_int(payload: dict[str, Any], key: str) -> int | None:
    if key not in payload or payload[key] is None:
        return None
    value = payload[key]
    if type(value) is not int or value < 1:
        raise ValueError(f"Field '{key}' must be an integer >= 1")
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
    deny_rules: tuple[DenyRule, ...] = ()
    require_approval: bool = False
    approval_predicate: ApprovalPredicate | None = field(default=None, repr=False, compare=False)
    execution_timeout_ms: int | None = None
    rate_limit: RateLimitPolicy | None = None
    circuit_breaker: CircuitBreakerPolicy | None = None
    enforcement_mode: EnforcementMode | None = None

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
        object.__setattr__(self, "deny_rules", tuple(self.deny_rules))
        if self.execution_timeout_ms is not None and (
            type(self.execution_timeout_ms) is not int or self.execution_timeout_ms < 1
        ):
            raise ValueError("execution_timeout_ms must be an integer >= 1")
        if self.enforcement_mode is not None and not isinstance(self.enforcement_mode, EnforcementMode):
            raise ValueError("enforcement_mode must be an EnforcementMode or None")
        if self.require_idempotency_key is None:
            object.__setattr__(self, "require_idempotency_key", self.access_level == AccessLevel.MUTATING)

    def effective_enforcement_mode(self, session_default: EnforcementMode) -> EnforcementMode:
        if not isinstance(session_default, EnforcementMode):
            raise ValueError("session_default must be an EnforcementMode")
        return self.enforcement_mode if self.enforcement_mode is not None else session_default

    def requires_approval_for(self, resolved_args: dict[str, Any]) -> bool:
        return bool(self.require_approval) or (
            self.approval_predicate is not None and bool(self.approval_predicate(self.name, resolved_args))
        )

    def to_contract_dict(self) -> dict[str, Any]:
        serialized_rules: list[dict[str, Any]] = []
        for rule in self.deny_rules:
            if not isinstance(rule, (ForbidKeysRule, AllowedKeysRule, IntegerRangeRule, ForbidValuePatternRule)):
                raise ValueError(
                    f"Cannot serialize non-declarative custom DenyRule for tool '{self.name}'; "
                    "use declarative rule helpers for contract serialization"
                )
            serialized_rules.append(rule.to_contract_dict())
        result: dict[str, Any] = {
            "name": self.name,
            "accessLevel": self.access_level.value,
            "maxCalls": self.max_calls,
            "requires": list(self.requires),
            "boundParameters": list(self.bound_parameters),
            "requireIdempotencyKey": bool(self.require_idempotency_key),
            "evidencePrefix": self.evidence_prefix,
            "denyRules": serialized_rules,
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
        if self.enforcement_mode is not None:
            result["enforcementMode"] = self.enforcement_mode.value
        return result

    def to_contract_json(self) -> str:
        return canonical_json(self.to_contract_dict())

    @classmethod
    def from_contract_dict(cls, payload: dict[str, Any]) -> "ToolPolicy":
        if not isinstance(payload, dict):
            raise ValueError("Policy contract payload must be a dict")
        _reject_unexpected_keys(payload, _POLICY_KEYS, "tool policy")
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
        raw_rules = payload.get("denyRules")
        deny_rules: list[DeclarativeDenyRule] = []
        if raw_rules is not None:
            if not isinstance(raw_rules, list):
                raise ValueError("Field 'denyRules' must be a list of rule objects")
            for item in raw_rules:
                deny_rules.append(declarative_deny_rule_from_dict(item))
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
        raw_mode = payload.get("enforcementMode")
        enforcement_mode = None
        if raw_mode is not None:
            if not isinstance(raw_mode, str) or not raw_mode.strip():
                raise ValueError("Field 'enforcementMode' must be a string")
            enforcement_mode = EnforcementMode(raw_mode)
        return cls(
            name=raw_name,
            access_level=AccessLevel(raw_level),
            max_calls=payload.get("maxCalls"),
            requires=_normalize_non_blank_tuple(payload.get("requires"), "requires"),
            bound_parameters=_normalize_non_blank_tuple(payload.get("boundParameters"), "boundParameters"),
            require_idempotency_key=_optional_bool(payload, "requireIdempotencyKey", None),
            evidence_prefix=prefix,
            deny_rules=tuple(deny_rules),
            require_approval=req_approval,
            execution_timeout_ms=payload.get("executionTimeoutMs"),
            rate_limit=rate_limit,
            circuit_breaker=circuit_breaker,
            enforcement_mode=enforcement_mode,
        )

    @classmethod
    def from_contract_json(cls, raw: str) -> "ToolPolicy":
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError("Policy contract JSON must be an object")
        return cls.from_contract_dict(parsed)


@dataclass(frozen=True)
class SessionDefaults:
    max_access_level: AccessLevel | None = None
    max_total_calls: int | None = None
    session_timeout_ms: int | None = None
    enforcement_mode: EnforcementMode | None = None

    def __post_init__(self) -> None:
        if self.max_total_calls is not None and (type(self.max_total_calls) is not int or self.max_total_calls < 1):
            raise ValueError("defaults.max_total_calls must be an integer >= 1")
        if self.session_timeout_ms is not None and (
            type(self.session_timeout_ms) is not int or self.session_timeout_ms < 1
        ):
            raise ValueError("defaults.session_timeout_ms must be an integer >= 1")
        if self.enforcement_mode is not None and not isinstance(self.enforcement_mode, EnforcementMode):
            raise ValueError("defaults.enforcement_mode must be an EnforcementMode")

    def to_contract_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "maxAccessLevel": None if self.max_access_level is None else self.max_access_level.value,
            "maxTotalCalls": self.max_total_calls,
            "sessionTimeoutMs": self.session_timeout_ms,
        }
        if self.enforcement_mode is not None:
            result["enforcementMode"] = self.enforcement_mode.value
        return result

    @classmethod
    def from_contract_dict(cls, payload: dict[str, Any]) -> "SessionDefaults":
        if not isinstance(payload, dict):
            raise ValueError("Field 'defaults' must be an object or null")
        _reject_unexpected_keys(payload, _DEFAULTS_KEYS, "bundle defaults")
        raw_level = payload.get("maxAccessLevel")
        level = None
        if raw_level is not None:
            if not isinstance(raw_level, str) or not raw_level.strip():
                raise ValueError("Field 'defaults.maxAccessLevel' must be a string")
            level = AccessLevel(raw_level)
        raw_mode = payload.get("enforcementMode")
        mode = None
        if raw_mode is not None:
            if not isinstance(raw_mode, str) or not raw_mode.strip():
                raise ValueError("Field 'defaults.enforcementMode' must be a string")
            mode = EnforcementMode(raw_mode)
        return cls(
            max_access_level=level,
            max_total_calls=_optional_positive_int(payload, "maxTotalCalls"),
            session_timeout_ms=_optional_positive_int(payload, "sessionTimeoutMs"),
            enforcement_mode=mode,
        )


@dataclass(frozen=True)
class ToolPolicyBundle:
    policies: tuple[ToolPolicy, ...]
    name: str | None = None
    defaults: SessionDefaults | None = None
    bundle_version: int = POLICY_BUNDLE_VERSION

    def __post_init__(self) -> None:
        if type(self.bundle_version) is not int or self.bundle_version != POLICY_BUNDLE_VERSION:
            raise ValueError(f"Unsupported policy bundleVersion: {self.bundle_version}")
        if self.name is not None and (not isinstance(self.name, str) or not self.name.strip()):
            raise ValueError("Bundle name must be a non-blank string when provided")
        policies_tuple = tuple(self.policies)
        if not policies_tuple:
            raise ValueError("Policy bundle must contain at least one ToolPolicy")
        indexed: dict[str, ToolPolicy] = {}
        for policy in policies_tuple:
            if not isinstance(policy, ToolPolicy):
                raise ValueError("All items in bundle policies must be ToolPolicy instances")
            if policy.name in indexed:
                raise ValueError(f"Duplicate tool policy name in bundle: '{policy.name}'")
            indexed[policy.name] = policy
        _validate_dependency_dag(indexed)
        object.__setattr__(self, "policies", policies_tuple)

    @property
    def policy_names(self) -> tuple[str, ...]:
        return tuple(policy.name for policy in self.policies)

    def find_policy(self, tool_name: str) -> ToolPolicy | None:
        for policy in self.policies:
            if policy.name == tool_name:
                return policy
        return None

    def require_policy(self, tool_name: str) -> ToolPolicy:
        found = self.find_policy(tool_name)
        if found is None:
            raise ValueError(f"Tool policy '{tool_name}' is not defined in bundle")
        return found

    def register_all(self, session: Any, handlers: Mapping[str, Any]) -> Any:
        expected = set(self.policy_names)
        provided = set(handlers.keys())
        missing = sorted(expected - provided)
        if missing:
            raise ValueError(f"Missing ToolHandler(s) for bundle policies: {', '.join(missing)}")
        extra = sorted(provided - expected)
        if extra:
            raise ValueError(f"Unexpected ToolHandler(s) not declared in policy bundle: {', '.join(extra)}")
        for policy in self.policies:
            handler = handlers[policy.name]
            if handler is None or not callable(handler):
                raise ValueError(f"Handler for bundle policy '{policy.name}' must be callable")
            session.register_tool(policy, handler)
        return session

    def create_session(self, handlers: Mapping[str, Any], **session_kwargs: Any) -> Any:
        from .session import ToolSession

        kwargs = dict(session_kwargs)
        if self.defaults is not None:
            if "max_access_level" not in kwargs and self.defaults.max_access_level is not None:
                kwargs["max_access_level"] = self.defaults.max_access_level
            if "max_total_calls" not in kwargs and self.defaults.max_total_calls is not None:
                kwargs["max_total_calls"] = self.defaults.max_total_calls
            if "session_timeout_seconds" not in kwargs and self.defaults.session_timeout_ms is not None:
                kwargs["session_timeout_seconds"] = self.defaults.session_timeout_ms / 1000.0
            if "enforcement_mode" not in kwargs and self.defaults.enforcement_mode is not None:
                kwargs["enforcement_mode"] = self.defaults.enforcement_mode
        session = ToolSession(**kwargs)
        return self.register_all(session, handlers)

    def to_contract_dict(self) -> dict[str, Any]:
        return {
            "bundleVersion": self.bundle_version,
            "name": self.name,
            "defaults": None if self.defaults is None else self.defaults.to_contract_dict(),
            "policies": [policy.to_contract_dict() for policy in self.policies],
        }

    def to_contract_json(self) -> str:
        return canonical_json(self.to_contract_dict())

    def canonical_digest(self) -> str:
        return canonical_sha256(self.to_contract_dict())

    def diff(self, target: "ToolPolicyBundle") -> Any:
        from .policy_diff import diff_policy_bundles

        return diff_policy_bundles(self, target)

    @classmethod
    def from_contract_dict(cls, payload: dict[str, Any]) -> "ToolPolicyBundle":
        if not isinstance(payload, dict):
            raise ValueError("Policy bundle payload must be a dict")
        _reject_unexpected_keys(payload, _BUNDLE_TOP_KEYS, "policy bundle")
        version = payload.get("bundleVersion")
        if type(version) is not int:
            raise ValueError("Missing required integer field 'bundleVersion'")
        raw_name = payload.get("name")
        if raw_name is not None and not isinstance(raw_name, str):
            raise ValueError("Field 'name' must be a string or null")
        raw_defaults = payload.get("defaults")
        defaults = None if raw_defaults is None else SessionDefaults.from_contract_dict(raw_defaults)
        raw_policies = payload.get("policies")
        if not isinstance(raw_policies, list) or not raw_policies:
            raise ValueError("Field 'policies' must be a non-empty list")
        policies = tuple(ToolPolicy.from_contract_dict(item) for item in raw_policies)
        return cls(policies=policies, name=raw_name, defaults=defaults, bundle_version=version)

    @classmethod
    def from_contract_json(cls, raw: str) -> "ToolPolicyBundle":
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError("Policy bundle JSON must be an object")
        return cls.from_contract_dict(parsed)

    @classmethod
    def load(cls, path: str | Path) -> "ToolPolicyBundle":
        return cls.from_contract_json(Path(path).read_text(encoding="utf-8"))

    def save(self, path: str | Path) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(self.to_contract_json(), encoding="utf-8")


def _validate_dependency_dag(indexed: dict[str, ToolPolicy]) -> None:
    for policy in indexed.values():
        for req in policy.requires:
            if req not in indexed:
                raise ValueError(f"Policy '{policy.name}' requires unknown tool '{req}' not present in bundle")
    state: dict[str, int] = {}

    def dfs(tool: str) -> None:
        state[tool] = 1
        for dep in indexed[tool].requires:
            dep_state = state.get(dep, 0)
            if dep_state == 1:
                raise ValueError(f"Cyclic tool prerequisite dependency detected involving '{tool}' -> '{dep}'")
            if dep_state == 0:
                dfs(dep)
        state[tool] = 2

    for tool_name in indexed:
        if state.get(tool_name, 0) == 0:
            dfs(tool_name)
