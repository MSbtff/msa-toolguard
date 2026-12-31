"""Deterministic security-oriented diff between two ToolPolicyBundle snapshots."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from .digest import canonical_json
from .models import AccessLevel, EnforcementMode
from .policy import (
    AllowedKeysRule,
    ForbidKeysRule,
    ForbidValuePatternRule,
    IntegerRangeRule,
    SessionDefaults,
    ToolPolicy,
    ToolPolicyBundle,
)
from .resilience import CircuitBreakerPolicy, RateLimitPolicy

TARGET_BUNDLE = "$bundle"
TARGET_DEFAULTS = "$defaults"


class ChangeSeverity(str, Enum):
    RELAXATION = "RELAXATION"
    TIGHTENING = "TIGHTENING"
    INFO = "INFO"


@dataclass(frozen=True)
class PolicyChange:
    severity: ChangeSeverity
    code: str
    target: str
    field: str
    before: Any
    after: Any
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity.value,
            "code": self.code,
            "target": self.target,
            "field": self.field,
            "before": self.before,
            "after": self.after,
            "message": self.message,
        }


@dataclass(frozen=True)
class PolicyBundleDiff:
    base_name: str | None
    target_name: str | None
    base_digest: str | None
    target_digest: str | None
    added_tools: tuple[str, ...]
    removed_tools: tuple[str, ...]
    modified_tools: tuple[str, ...]
    changes: tuple[PolicyChange, ...]

    @property
    def relaxations(self) -> tuple[PolicyChange, ...]:
        return tuple(c for c in self.changes if c.severity == ChangeSeverity.RELAXATION)

    @property
    def tightenings(self) -> tuple[PolicyChange, ...]:
        return tuple(c for c in self.changes if c.severity == ChangeSeverity.TIGHTENING)

    @property
    def infos(self) -> tuple[PolicyChange, ...]:
        return tuple(c for c in self.changes if c.severity == ChangeSeverity.INFO)

    @property
    def has_changes(self) -> bool:
        return bool(self.changes)

    @property
    def has_relaxations(self) -> bool:
        return any(c.severity == ChangeSeverity.RELAXATION for c in self.changes)

    def _status_label(self) -> str:
        if not self.has_changes:
            return "NO CHANGES"
        return "RELAXATIONS DETECTED" if self.has_relaxations else "SAFE (no relaxations)"

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseName": self.base_name,
            "targetName": self.target_name,
            "baseDigest": self.base_digest,
            "targetDigest": self.target_digest,
            "hasChanges": self.has_changes,
            "hasRelaxations": self.has_relaxations,
            "summary": {
                "totalChanges": len(self.changes),
                "relaxations": len(self.relaxations),
                "tightenings": len(self.tightenings),
                "info": len(self.infos),
                "addedTools": list(self.added_tools),
                "removedTools": list(self.removed_tools),
                "modifiedTools": list(self.modified_tools),
            },
            "changes": [c.to_dict() for c in self.changes],
        }

    def to_json(self) -> str:
        return canonical_json(self.to_dict())

    def to_text(self) -> str:
        lines = [
            f"Policy Bundle Diff: {_label_name(self.base_name)} ({_short_digest(self.base_digest)}) -> "
            f"{_label_name(self.target_name)} ({_short_digest(self.target_digest)})",
            f"Status: {self._status_label()}",
            f"Summary: total={len(self.changes)} relaxations={len(self.relaxations)} "
            f"tightenings={len(self.tightenings)} info={len(self.infos)} "
            f"addedTools={len(self.added_tools)} removedTools={len(self.removed_tools)} "
            f"modifiedTools={len(self.modified_tools)}",
        ]
        if self.changes:
            lines.append("Changes:")
            for change in self.changes:
                lines.append(
                    f"  - [{change.severity.value}] {change.target}.{change.field} "
                    f"({change.code}): {change.message}"
                )
        return "\n".join(lines) + "\n"

    def to_markdown(self) -> str:
        lines = [
            "## ToolGuard Policy Bundle Diff",
            "",
            f"- **Base**: `{_escape_inline(_label_name(self.base_name))}` (`{_short_digest(self.base_digest)}`)",
            f"- **Target**: `{_escape_inline(_label_name(self.target_name))}` (`{_short_digest(self.target_digest)}`)",
            f"- **Status**: **{self._status_label()}**",
            f"- **Changes**: {len(self.changes)} total "
            f"(Relaxations: {len(self.relaxations)}, Tightenings: {len(self.tightenings)}, Info: {len(self.infos)})",
            f"- **Tools**: Added: {len(self.added_tools)}, Removed: {len(self.removed_tools)}, Modified: {len(self.modified_tools)}",
        ]
        if not self.changes:
            lines.extend(["", "_No policy differences detected._"])
            return "\n".join(lines) + "\n"
        lines.extend(
            [
                "",
                "| Severity | Target | Field | Code | Detail |",
                "|---|---|---|---|---|",
            ]
        )
        for change in self.changes:
            sev_cell = "**RELAXATION**" if change.severity == ChangeSeverity.RELAXATION else change.severity.value
            lines.append(
                f"| {sev_cell} | `{_escape_cell(change.target)}` | `{_escape_cell(change.field)}` "
                f"| `{_escape_cell(change.code)}` | {_escape_cell(change.message)} |"
            )
        return "\n".join(lines) + "\n"


def diff_policy_bundles(base: ToolPolicyBundle, target: ToolPolicyBundle) -> PolicyBundleDiff:
    if not isinstance(base, ToolPolicyBundle) or not isinstance(target, ToolPolicyBundle):
        raise ValueError("base and target must be ToolPolicyBundle instances")

    changes: list[PolicyChange] = []
    if base.name != target.name:
        changes.append(
            PolicyChange(
                severity=ChangeSeverity.INFO,
                code="BUNDLE_NAME_CHANGED",
                target=TARGET_BUNDLE,
                field="name",
                before=base.name,
                after=target.name,
                message=f"Bundle name changed ({_label_name(base.name)} -> {_label_name(target.name)})",
            )
        )

    _compare_defaults(base.defaults, target.defaults, changes)

    base_by_name = {policy.name: policy for policy in base.policies}
    target_by_name = {policy.name: policy for policy in target.policies}
    all_tools = sorted(set(base_by_name) | set(target_by_name))

    added_tools: list[str] = []
    removed_tools: list[str] = []
    modified_tools: list[str] = []

    for tool_name in all_tools:
        before = base_by_name.get(tool_name)
        after = target_by_name.get(tool_name)
        if before is None:
            assert after is not None
            added_tools.append(tool_name)
            relaxes_surface = (
                after.access_level == AccessLevel.MUTATING
                or after.enforcement_mode == EnforcementMode.SHADOW
            )
            severity = ChangeSeverity.RELAXATION if relaxes_surface else ChangeSeverity.INFO
            mode_suffix = "" if after.enforcement_mode is None else f", enforcementMode={after.enforcement_mode.value}"
            changes.append(
                PolicyChange(
                    severity=severity,
                    code="TOOL_ADDED",
                    target=tool_name,
                    field="policy",
                    before=None,
                    after=_tool_summary_dict(after),
                    message=(
                        f"Tool '{tool_name}' added ({after.access_level.value}"
                        f"{mode_suffix}, requireApproval={_bool_label(after.require_approval)})"
                    ),
                )
            )
        elif after is None:
            removed_tools.append(tool_name)
            changes.append(
                PolicyChange(
                    severity=ChangeSeverity.TIGHTENING,
                    code="TOOL_REMOVED",
                    target=tool_name,
                    field="policy",
                    before=_tool_summary_dict(before),
                    after=None,
                    message=f"Tool '{tool_name}' removed ({before.access_level.value})",
                )
            )
        else:
            before_count = len(changes)
            _compare_tool_policies(before, after, changes)
            if len(changes) > before_count:
                modified_tools.append(tool_name)

    return PolicyBundleDiff(
        base_name=base.name,
        target_name=target.name,
        base_digest=_safe_digest(base),
        target_digest=_safe_digest(target),
        added_tools=tuple(added_tools),
        removed_tools=tuple(removed_tools),
        modified_tools=tuple(modified_tools),
        changes=tuple(changes),
    )


def _compare_defaults(
    before: SessionDefaults | None,
    after: SessionDefaults | None,
    changes: list[PolicyChange],
) -> None:
    before_access = None if before is None else before.max_access_level
    after_access = None if after is None else after.max_access_level
    if before_access != after_access:
        relaxed = _access_strictness(after_access) < _access_strictness(before_access)
        changes.append(
            PolicyChange(
                severity=ChangeSeverity.RELAXATION if relaxed else ChangeSeverity.TIGHTENING,
                code="DEFAULTS_ACCESS_LEVEL_RELAXED" if relaxed else "DEFAULTS_ACCESS_LEVEL_TIGHTENED",
                target=TARGET_DEFAULTS,
                field="maxAccessLevel",
                before=None if before_access is None else before_access.value,
                after=None if after_access is None else after_access.value,
                message=f"Session default maxAccessLevel changed ({_enum_label(before_access)} -> {_enum_label(after_access)})",
            )
        )

    before_calls = None if before is None else before.max_total_calls
    after_calls = None if after is None else after.max_total_calls
    if before_calls != after_calls:
        relaxed = _is_optional_upper_bound_relaxed(before_calls, after_calls)
        changes.append(
            PolicyChange(
                severity=ChangeSeverity.RELAXATION if relaxed else ChangeSeverity.TIGHTENING,
                code="DEFAULTS_MAX_TOTAL_CALLS_RELAXED" if relaxed else "DEFAULTS_MAX_TOTAL_CALLS_TIGHTENED",
                target=TARGET_DEFAULTS,
                field="maxTotalCalls",
                before=before_calls,
                after=after_calls,
                message=f"Session default maxTotalCalls changed ({_value_label(before_calls)} -> {_value_label(after_calls)})",
            )
        )

    before_timeout = None if before is None else before.session_timeout_ms
    after_timeout = None if after is None else after.session_timeout_ms
    if before_timeout != after_timeout:
        relaxed = _is_optional_upper_bound_relaxed(before_timeout, after_timeout)
        changes.append(
            PolicyChange(
                severity=ChangeSeverity.RELAXATION if relaxed else ChangeSeverity.TIGHTENING,
                code="DEFAULTS_SESSION_TIMEOUT_RELAXED" if relaxed else "DEFAULTS_SESSION_TIMEOUT_TIGHTENED",
                target=TARGET_DEFAULTS,
                field="sessionTimeoutMs",
                before=before_timeout,
                after=after_timeout,
                message=f"Session default sessionTimeoutMs changed ({_value_label(before_timeout)} -> {_value_label(after_timeout)})",
            )
        )

    before_mode = None if before is None else before.enforcement_mode
    after_mode = None if after is None else after.enforcement_mode
    if before_mode != after_mode:
        relaxed = _enforcement_strictness(after_mode) < _enforcement_strictness(before_mode)
        changes.append(
            PolicyChange(
                severity=ChangeSeverity.RELAXATION if relaxed else ChangeSeverity.TIGHTENING,
                code="DEFAULTS_ENFORCEMENT_MODE_RELAXED" if relaxed else "DEFAULTS_ENFORCEMENT_MODE_TIGHTENED",
                target=TARGET_DEFAULTS,
                field="enforcementMode",
                before=None if before_mode is None else before_mode.value,
                after=None if after_mode is None else after_mode.value,
                message=f"Session default enforcementMode changed ({_enum_label(before_mode)} -> {_enum_label(after_mode)})",
            )
        )


def _compare_tool_policies(before: ToolPolicy, after: ToolPolicy, changes: list[PolicyChange]) -> None:
    tool = before.name

    if before.access_level != after.access_level:
        escalated = after.access_level == AccessLevel.MUTATING
        changes.append(
            PolicyChange(
                severity=ChangeSeverity.RELAXATION if escalated else ChangeSeverity.TIGHTENING,
                code="ACCESS_LEVEL_ESCALATED" if escalated else "ACCESS_LEVEL_RESTRICTED",
                target=tool,
                field="accessLevel",
                before=before.access_level.value,
                after=after.access_level.value,
                message=f"Tool '{tool}' accessLevel changed ({before.access_level.value} -> {after.access_level.value})",
            )
        )

    if before.enforcement_mode != after.enforcement_mode:
        relaxed = _enforcement_strictness(after.enforcement_mode) < _enforcement_strictness(before.enforcement_mode)
        changes.append(
            PolicyChange(
                severity=ChangeSeverity.RELAXATION if relaxed else ChangeSeverity.TIGHTENING,
                code="ENFORCEMENT_MODE_RELAXED" if relaxed else "ENFORCEMENT_MODE_TIGHTENED",
                target=tool,
                field="enforcementMode",
                before=None if before.enforcement_mode is None else before.enforcement_mode.value,
                after=None if after.enforcement_mode is None else after.enforcement_mode.value,
                message=(
                    f"Tool '{tool}' enforcementMode changed "
                    f"({_enum_label(before.enforcement_mode)} -> {_enum_label(after.enforcement_mode)})"
                ),
            )
        )

    if before.max_calls != after.max_calls:
        increased = after.max_calls > before.max_calls
        changes.append(
            PolicyChange(
                severity=ChangeSeverity.RELAXATION if increased else ChangeSeverity.TIGHTENING,
                code="MAX_CALLS_INCREASED" if increased else "MAX_CALLS_DECREASED",
                target=tool,
                field="maxCalls",
                before=before.max_calls,
                after=after.max_calls,
                message=f"Tool '{tool}' maxCalls changed ({before.max_calls} -> {after.max_calls})",
            )
        )

    if bool(before.require_approval) != bool(after.require_approval):
        disabled = not bool(after.require_approval)
        changes.append(
            PolicyChange(
                severity=ChangeSeverity.RELAXATION if disabled else ChangeSeverity.TIGHTENING,
                code="APPROVAL_DISABLED" if disabled else "APPROVAL_ENABLED",
                target=tool,
                field="requireApproval",
                before=bool(before.require_approval),
                after=bool(after.require_approval),
                message=(
                    f"Tool '{tool}' {'disabled' if disabled else 'enabled'} HITL approval requirement "
                    f"({_bool_label(before.require_approval)} -> {_bool_label(after.require_approval)})"
                ),
            )
        )

    if bool(before.require_idempotency_key) != bool(after.require_idempotency_key):
        disabled = not bool(after.require_idempotency_key)
        changes.append(
            PolicyChange(
                severity=ChangeSeverity.RELAXATION if disabled else ChangeSeverity.TIGHTENING,
                code="IDEMPOTENCY_DISABLED" if disabled else "IDEMPOTENCY_ENABLED",
                target=tool,
                field="requireIdempotencyKey",
                before=bool(before.require_idempotency_key),
                after=bool(after.require_idempotency_key),
                message=(
                    f"Tool '{tool}' {'disabled' if disabled else 'enabled'} idempotency key requirement "
                    f"({_bool_label(before.require_idempotency_key)} -> {_bool_label(after.require_idempotency_key)})"
                ),
            )
        )

    _compare_string_set(
        tool,
        "boundParameters",
        set(before.bound_parameters),
        set(after.bound_parameters),
        "BOUND_PARAMETERS_REMOVED",
        "BOUND_PARAMETERS_ADDED",
        "host-bound parameter(s)",
        changes,
    )

    _compare_string_set(
        tool,
        "requires",
        set(before.requires),
        set(after.requires),
        "PREREQUISITES_REMOVED",
        "PREREQUISITES_ADDED",
        "prerequisite tool(s)",
        changes,
    )

    if before.execution_timeout_ms != after.execution_timeout_ms:
        relaxed = _is_optional_upper_bound_relaxed(before.execution_timeout_ms, after.execution_timeout_ms)
        changes.append(
            PolicyChange(
                severity=ChangeSeverity.RELAXATION if relaxed else ChangeSeverity.TIGHTENING,
                code="EXECUTION_TIMEOUT_RELAXED" if relaxed else "EXECUTION_TIMEOUT_TIGHTENED",
                target=tool,
                field="executionTimeoutMs",
                before=before.execution_timeout_ms,
                after=after.execution_timeout_ms,
                message=(
                    f"Tool '{tool}' executionTimeoutMs changed "
                    f"({_value_label(before.execution_timeout_ms)} -> {_value_label(after.execution_timeout_ms)})"
                ),
            )
        )

    _compare_rate_limit(tool, before.rate_limit, after.rate_limit, changes)
    _compare_circuit_breaker(tool, before.circuit_breaker, after.circuit_breaker, changes)
    _compare_deny_rules(tool, before.deny_rules, after.deny_rules, changes)

    if before.evidence_prefix != after.evidence_prefix:
        changes.append(
            PolicyChange(
                severity=ChangeSeverity.INFO,
                code="EVIDENCE_PREFIX_CHANGED",
                target=tool,
                field="evidencePrefix",
                before=before.evidence_prefix,
                after=after.evidence_prefix,
                message=f"Tool '{tool}' evidencePrefix changed ({before.evidence_prefix} -> {after.evidence_prefix})",
            )
        )


def _compare_string_set(
    tool: str,
    field: str,
    before: set[str],
    after: set[str],
    removed_code: str,
    added_code: str,
    noun: str,
    changes: list[PolicyChange],
) -> None:
    removed = sorted(before - after)
    if removed:
        changes.append(
            PolicyChange(
                severity=ChangeSeverity.RELAXATION,
                code=removed_code,
                target=tool,
                field=field,
                before=sorted(before),
                after=sorted(after),
                message=f"Tool '{tool}' removed {noun}: {', '.join(removed)}",
            )
        )
    added = sorted(after - before)
    if added:
        changes.append(
            PolicyChange(
                severity=ChangeSeverity.TIGHTENING,
                code=added_code,
                target=tool,
                field=field,
                before=sorted(before),
                after=sorted(after),
                message=f"Tool '{tool}' added {noun}: {', '.join(added)}",
            )
        )


def _compare_rate_limit(
    tool: str,
    before: RateLimitPolicy | None,
    after: RateLimitPolicy | None,
    changes: list[PolicyChange],
) -> None:
    if before == after:
        return
    before_dict = _rate_limit_dict(before)
    after_dict = _rate_limit_dict(after)
    if before is not None and after is None:
        changes.append(
            PolicyChange(
                severity=ChangeSeverity.RELAXATION,
                code="RATE_LIMIT_REMOVED",
                target=tool,
                field="rateLimit",
                before=before_dict,
                after=None,
                message=f"Tool '{tool}' removed rate limit ({_format_rate_limit(before)} -> null)",
            )
        )
        return
    if before is None:
        assert after is not None
        changes.append(
            PolicyChange(
                severity=ChangeSeverity.TIGHTENING,
                code="RATE_LIMIT_ADDED",
                target=tool,
                field="rateLimit",
                before=None,
                after=after_dict,
                message=f"Tool '{tool}' added rate limit (null -> {_format_rate_limit(after)})",
            )
        )
        return
    assert after is not None
    relaxed = (after.max_calls * before.window_ms > before.max_calls * after.window_ms) or (
        after.max_calls > before.max_calls
    )
    changes.append(
        PolicyChange(
            severity=ChangeSeverity.RELAXATION if relaxed else ChangeSeverity.TIGHTENING,
            code="RATE_LIMIT_RELAXED" if relaxed else "RATE_LIMIT_TIGHTENED",
            target=tool,
            field="rateLimit",
            before=before_dict,
            after=after_dict,
            message=f"Tool '{tool}' rate limit changed ({_format_rate_limit(before)} -> {_format_rate_limit(after)})",
        )
    )


def _compare_circuit_breaker(
    tool: str,
    before: CircuitBreakerPolicy | None,
    after: CircuitBreakerPolicy | None,
    changes: list[PolicyChange],
) -> None:
    if before == after:
        return
    before_dict = _circuit_breaker_dict(before)
    after_dict = _circuit_breaker_dict(after)
    if before is not None and after is None:
        changes.append(
            PolicyChange(
                severity=ChangeSeverity.RELAXATION,
                code="CIRCUIT_BREAKER_REMOVED",
                target=tool,
                field="circuitBreaker",
                before=before_dict,
                after=None,
                message=f"Tool '{tool}' removed circuit breaker ({_format_circuit_breaker(before)} -> null)",
            )
        )
        return
    if before is None:
        assert after is not None
        changes.append(
            PolicyChange(
                severity=ChangeSeverity.TIGHTENING,
                code="CIRCUIT_BREAKER_ADDED",
                target=tool,
                field="circuitBreaker",
                before=None,
                after=after_dict,
                message=f"Tool '{tool}' added circuit breaker (null -> {_format_circuit_breaker(after)})",
            )
        )
        return
    assert after is not None
    relaxed = (after.failure_threshold > before.failure_threshold) or (
        after.open_duration_ms < before.open_duration_ms
    )
    changes.append(
        PolicyChange(
            severity=ChangeSeverity.RELAXATION if relaxed else ChangeSeverity.TIGHTENING,
            code="CIRCUIT_BREAKER_RELAXED" if relaxed else "CIRCUIT_BREAKER_TIGHTENED",
            target=tool,
            field="circuitBreaker",
            before=before_dict,
            after=after_dict,
            message=(
                f"Tool '{tool}' circuit breaker changed "
                f"({_format_circuit_breaker(before)} -> {_format_circuit_breaker(after)})"
            ),
        )
    )


def _summarize_rules(
    rules: tuple[Any, ...],
) -> tuple[set[str], set[str] | None, dict[str, list[int]], dict[tuple[str, str], str], list[Any]]:
    forbid_keys: set[str] = set()
    allowed_keys: set[str] | None = None
    integer_ranges: dict[str, list[int]] = {}
    patterns: dict[tuple[str, str], str] = {}
    custom_rules: list[Any] = []
    for rule in rules:
        if isinstance(rule, ForbidKeysRule):
            forbid_keys.update(rule.keys)
        elif isinstance(rule, AllowedKeysRule):
            if allowed_keys is None:
                allowed_keys = set(rule.keys)
            else:
                allowed_keys &= set(rule.keys)
        elif isinstance(rule, IntegerRangeRule):
            existing = integer_ranges.get(rule.key)
            if existing is None:
                integer_ranges[rule.key] = [rule.minimum, rule.maximum]
            else:
                existing[0] = max(existing[0], rule.minimum)
                existing[1] = min(existing[1], rule.maximum)
        elif isinstance(rule, ForbidValuePatternRule):
            patterns[(rule.key, rule.pattern)] = rule.reason
        else:
            custom_rules.append(rule)
    return forbid_keys, allowed_keys, integer_ranges, patterns, custom_rules


def _compare_deny_rules(
    tool: str,
    before_rules: tuple[Any, ...],
    after_rules: tuple[Any, ...],
    changes: list[PolicyChange],
) -> None:
    b_forbid, b_allowed, b_ranges, b_patterns, b_custom = _summarize_rules(before_rules)
    a_forbid, a_allowed, a_ranges, a_patterns, a_custom = _summarize_rules(after_rules)

    _compare_string_set(
        tool,
        "denyRules.FORBID_KEYS",
        b_forbid,
        a_forbid,
        "FORBID_KEYS_REMOVED",
        "FORBID_KEYS_ADDED",
        "forbidden argument key(s)",
        changes,
    )

    if b_allowed is not None and a_allowed is None:
        changes.append(
            PolicyChange(
                severity=ChangeSeverity.RELAXATION,
                code="ALLOWED_KEYS_REMOVED",
                target=tool,
                field="denyRules.ALLOWED_KEYS",
                before=sorted(b_allowed),
                after=None,
                message=f"Tool '{tool}' removed ALLOWED_KEYS allowlist",
            )
        )
    elif b_allowed is None and a_allowed is not None:
        changes.append(
            PolicyChange(
                severity=ChangeSeverity.TIGHTENING,
                code="ALLOWED_KEYS_ADDED",
                target=tool,
                field="denyRules.ALLOWED_KEYS",
                before=None,
                after=sorted(a_allowed),
                message=f"Tool '{tool}' added ALLOWED_KEYS allowlist: {', '.join(sorted(a_allowed))}",
            )
        )
    elif b_allowed is not None and a_allowed is not None and b_allowed != a_allowed:
        expanded = sorted(a_allowed - b_allowed)
        if expanded:
            changes.append(
                PolicyChange(
                    severity=ChangeSeverity.RELAXATION,
                    code="ALLOWED_KEYS_EXPANDED",
                    target=tool,
                    field="denyRules.ALLOWED_KEYS",
                    before=sorted(b_allowed),
                    after=sorted(a_allowed),
                    message=f"Tool '{tool}' expanded ALLOWED_KEYS allowlist: {', '.join(expanded)}",
                )
            )
        restricted = sorted(b_allowed - a_allowed)
        if restricted:
            changes.append(
                PolicyChange(
                    severity=ChangeSeverity.TIGHTENING,
                    code="ALLOWED_KEYS_RESTRICTED",
                    target=tool,
                    field="denyRules.ALLOWED_KEYS",
                    before=sorted(b_allowed),
                    after=sorted(a_allowed),
                    message=f"Tool '{tool}' restricted ALLOWED_KEYS allowlist: {', '.join(restricted)}",
                )
            )

    for key in sorted(set(b_ranges) | set(a_ranges)):
        prev = b_ranges.get(key)
        nxt = a_ranges.get(key)
        field = f"denyRules.INTEGER_RANGE.{key}"
        if prev is not None and nxt is None:
            changes.append(
                PolicyChange(
                    severity=ChangeSeverity.RELAXATION,
                    code="INTEGER_RANGE_REMOVED",
                    target=tool,
                    field=field,
                    before={"min": prev[0], "max": prev[1]},
                    after=None,
                    message=f"Tool '{tool}' removed integer range on '{key}' ([{prev[0]}, {prev[1]}] -> null)",
                )
            )
        elif prev is None:
            assert nxt is not None
            changes.append(
                PolicyChange(
                    severity=ChangeSeverity.TIGHTENING,
                    code="INTEGER_RANGE_ADDED",
                    target=tool,
                    field=field,
                    before=None,
                    after={"min": nxt[0], "max": nxt[1]},
                    message=f"Tool '{tool}' added integer range on '{key}' (null -> [{nxt[0]}, {nxt[1]}])",
                )
            )
        elif prev != nxt:
            prev_empty = prev[0] > prev[1]
            next_empty = nxt[0] > nxt[1]
            if prev_empty and next_empty:
                continue
            widened = prev_empty or (not next_empty and (nxt[0] < prev[0] or nxt[1] > prev[1]))
            changes.append(
                PolicyChange(
                    severity=ChangeSeverity.RELAXATION if widened else ChangeSeverity.TIGHTENING,
                    code="INTEGER_RANGE_WIDENED" if widened else "INTEGER_RANGE_NARROWED",
                    target=tool,
                    field=field,
                    before={"min": prev[0], "max": prev[1]},
                    after={"min": nxt[0], "max": nxt[1]},
                    message=(
                        f"Tool '{tool}' integer range on '{key}' changed "
                        f"([{prev[0]}, {prev[1]}] -> [{nxt[0]}, {nxt[1]}])"
                    ),
                )
            )

    for pk in sorted(set(b_patterns) | set(a_patterns)):
        prev_reason = b_patterns.get(pk)
        next_reason = a_patterns.get(pk)
        field = f"denyRules.FORBID_VALUE_PATTERN.{pk[0]}"
        if prev_reason is not None and next_reason is None:
            changes.append(
                PolicyChange(
                    severity=ChangeSeverity.RELAXATION,
                    code="FORBID_PATTERN_REMOVED",
                    target=tool,
                    field=field,
                    before=pk[1],
                    after=None,
                    message=f"Tool '{tool}' removed forbidden value pattern on '{pk[0]}': {pk[1]}",
                )
            )
        elif prev_reason is None:
            changes.append(
                PolicyChange(
                    severity=ChangeSeverity.TIGHTENING,
                    code="FORBID_PATTERN_ADDED",
                    target=tool,
                    field=field,
                    before=None,
                    after=pk[1],
                    message=f"Tool '{tool}' added forbidden value pattern on '{pk[0]}': {pk[1]}",
                )
            )
        elif prev_reason != next_reason:
            changes.append(
                PolicyChange(
                    severity=ChangeSeverity.INFO,
                    code="FORBID_PATTERN_REASON_CHANGED",
                    target=tool,
                    field=field,
                    before=prev_reason,
                    after=next_reason,
                    message=f"Tool '{tool}' updated denial reason for pattern '{pk[1]}' on '{pk[0]}'",
                )
            )

    if (b_custom or a_custom) and b_custom != a_custom:
        changes.append(
            PolicyChange(
                severity=ChangeSeverity.RELAXATION,
                code="CUSTOM_DENY_RULE_CHANGED",
                target=tool,
                field="denyRules.custom",
                before=len(b_custom),
                after=len(a_custom),
                message=(
                    f"Tool '{tool}' changed non-declarative custom DenyRule(s) "
                    f"({len(b_custom)} -> {len(a_custom)}); safety preservation cannot be proven statically"
                ),
            )
        )


def _access_strictness(level: AccessLevel | None) -> int:
    if level == AccessLevel.READ_ONLY:
        return 2
    if level is None:
        return 1
    return 0


def _enforcement_strictness(mode: EnforcementMode | None) -> int:
    if mode == EnforcementMode.ENFORCE:
        return 2
    if mode is None:
        return 1
    return 0


def _is_optional_upper_bound_relaxed(before: int | None, after: int | None) -> bool:
    if before is not None and after is None:
        return True
    if before is None:
        return False
    return after > before


def _tool_summary_dict(policy: ToolPolicy) -> dict[str, Any]:
    return {
        "accessLevel": policy.access_level.value,
        "requireApproval": bool(policy.require_approval),
        "enforcementMode": None if policy.enforcement_mode is None else policy.enforcement_mode.value,
    }


def _rate_limit_dict(policy: RateLimitPolicy | None) -> dict[str, Any] | None:
    if policy is None:
        return None
    return {"maxCalls": policy.max_calls, "windowMs": policy.window_ms}


def _circuit_breaker_dict(policy: CircuitBreakerPolicy | None) -> dict[str, Any] | None:
    if policy is None:
        return None
    return {
        "failureThreshold": policy.failure_threshold,
        "openDurationMs": policy.open_duration_ms,
    }


def _format_rate_limit(policy: RateLimitPolicy) -> str:
    return f"{policy.max_calls}/{policy.window_ms}ms"


def _format_circuit_breaker(policy: CircuitBreakerPolicy) -> str:
    return f"threshold={policy.failure_threshold}, open={policy.open_duration_ms}ms"


def _safe_digest(bundle: ToolPolicyBundle) -> str | None:
    try:
        return bundle.canonical_digest()
    except ValueError:
        return None


def _short_digest(digest: str | None) -> str:
    if digest is None:
        return "<non-serializable>"
    return digest[:12]


def _label_name(name: str | None) -> str:
    return "<unnamed>" if name is None else name


def _enum_label(value: Enum | None) -> str:
    return "null" if value is None else str(value.value)


def _value_label(value: Any) -> str:
    return "null" if value is None else str(value)


def _bool_label(value: bool) -> str:
    return "true" if value else "false"


def _escape_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def _escape_inline(value: str) -> str:
    return value.replace("`", "'").replace("\n", " ")
