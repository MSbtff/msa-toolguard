"""Deterministic MCP tools/list, OpenAI, and Anthropic JSON Schema exporter matching Java ToolSchemaExporter."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from .digest import canonical_json
from .models import AccessLevel
from .policy import (
    AllowedKeysRule,
    ForbidKeysRule,
    IntegerRangeRule,
    ToolPolicy,
    ToolPolicyBundle,
)

_REQUEST_ID_KEY = "requestId"
_REQUEST_ID_DESCRIPTION = "Caller-generated idempotency key required for safe retries."


@dataclass(frozen=True)
class ToolMetadata:
    description: str | None = None
    input_properties: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    required_parameters: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.description is not None and not self.description.strip():
            object.__setattr__(self, "description", None)
        cleaned_props: dict[str, dict[str, Any]] = {}
        for prop_name, schema in self.input_properties.items():
            if not isinstance(prop_name, str) or not prop_name.strip():
                raise ValueError("input_properties keys must be non-blank strings")
            if not isinstance(schema, Mapping):
                raise ValueError(f"input_properties schema for '{prop_name}' must be a mapping")
            cleaned_props[prop_name] = dict(schema)
        object.__setattr__(self, "input_properties", cleaned_props)

        cleaned_req: list[str] = []
        seen: set[str] = set()
        for req in self.required_parameters:
            if not isinstance(req, str) or not req.strip():
                raise ValueError("required_parameters elements must be non-blank strings")
            if req not in seen:
                seen.add(req)
                cleaned_req.append(req)
        object.__setattr__(self, "required_parameters", tuple(cleaned_req))


def build_tool_description(policy: ToolPolicy, metadata: ToolMetadata | None = None) -> str:
    safe_meta = metadata or ToolMetadata()
    parts: list[str] = []
    if safe_meta.description is not None:
        parts.append(safe_meta.description.strip())
    else:
        parts.append(f"Guarded tool '{policy.name}' ({policy.access_level.value}).")
    if policy.requires:
        parts.append(f"Requires prerequisite tool(s): {', '.join(policy.requires)}.")
    if policy.require_approval:
        parts.append("Requires explicit approval.")
    if policy.bound_parameters:
        parts.append(
            f"Host-bound parameters (injected automatically, do not pass): {', '.join(policy.bound_parameters)}."
        )
    return " ".join(parts)


def _is_model_visible(
    key: str,
    bound: frozenset[str],
    forbidden_lower: frozenset[str],
    allowed_intersection: set[str] | None,
) -> bool:
    if key in bound:
        return False
    if key.strip().lower() in forbidden_lower:
        return False
    return allowed_intersection is None or key in allowed_intersection


def build_input_schema(policy: ToolPolicy, metadata: ToolMetadata | None = None) -> dict[str, Any]:
    safe_meta = metadata or ToolMetadata()
    bound = frozenset(policy.bound_parameters)
    forbidden_lower: set[str] = set()
    allowed_intersection: set[str] | None = None
    int_ranges: dict[str, list[int]] = {}

    for rule in policy.deny_rules:
        if isinstance(rule, ForbidKeysRule):
            forbidden_lower.update(rule.keys)
        elif isinstance(rule, AllowedKeysRule):
            if allowed_intersection is None:
                allowed_intersection = set(rule.keys)
            else:
                allowed_intersection &= set(rule.keys)
        elif isinstance(rule, IntegerRangeRule):
            existing = int_ranges.get(rule.key)
            if existing is None:
                int_ranges[rule.key] = [rule.minimum, rule.maximum]
            else:
                existing[0] = max(existing[0], rule.minimum)
                existing[1] = min(existing[1], rule.maximum)

    forbidden_frozen = frozenset(forbidden_lower)
    has_allowed_keys = allowed_intersection is not None
    raw_properties: dict[str, dict[str, Any]] = {}

    if has_allowed_keys:
        assert allowed_intersection is not None
        for allowed_key in sorted(allowed_intersection):
            if _is_model_visible(allowed_key, bound, forbidden_frozen, allowed_intersection):
                base = safe_meta.input_properties.get(allowed_key)
                raw_properties[allowed_key] = {} if base is None else dict(base)
    else:
        for prop_key, prop_schema in safe_meta.input_properties.items():
            if _is_model_visible(prop_key, bound, forbidden_frozen, None):
                raw_properties[prop_key] = dict(prop_schema)

    for key, bounds in int_ranges.items():
        if not _is_model_visible(key, bound, forbidden_frozen, allowed_intersection):
            continue
        prop = raw_properties.setdefault(key, {})
        prop["type"] = "integer"
        minimum, maximum = bounds[0], bounds[1]
        if type(prop.get("minimum")) is int:
            minimum = max(minimum, prop["minimum"])
        if type(prop.get("maximum")) is int:
            maximum = min(maximum, prop["maximum"])
        prop["minimum"] = minimum
        prop["maximum"] = maximum

    required: set[str] = set()
    for req in safe_meta.required_parameters:
        if _is_model_visible(req, bound, forbidden_frozen, allowed_intersection):
            required.add(req)
            raw_properties.setdefault(req, {})

    if policy.require_idempotency_key:
        raw_properties[_REQUEST_ID_KEY] = {
            "type": "string",
            "minLength": 1,
            "description": _REQUEST_ID_DESCRIPTION,
        }
        required.add(_REQUEST_ID_KEY)

    sorted_properties = {key: raw_properties[key] for key in sorted(raw_properties)}
    schema: dict[str, Any] = {
        "type": "object",
        "properties": sorted_properties,
    }
    if required:
        schema["required"] = sorted(required)
    schema["additionalProperties"] = not has_allowed_keys
    return schema


def to_mcp_tool(policy: ToolPolicy, metadata: ToolMetadata | None = None) -> dict[str, Any]:
    read_only = policy.access_level == AccessLevel.READ_ONLY
    return {
        "name": policy.name,
        "description": build_tool_description(policy, metadata),
        "inputSchema": build_input_schema(policy, metadata),
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": not read_only,
            "idempotentHint": read_only or bool(policy.require_idempotency_key),
        },
    }


def to_openai_tool(policy: ToolPolicy, metadata: ToolMetadata | None = None) -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": policy.name,
            "description": build_tool_description(policy, metadata),
            "parameters": build_input_schema(policy, metadata),
        },
    }


def to_anthropic_tool(policy: ToolPolicy, metadata: ToolMetadata | None = None) -> dict[str, Any]:
    return {
        "name": policy.name,
        "description": build_tool_description(policy, metadata),
        "input_schema": build_input_schema(policy, metadata),
    }


def _select_policies(source: Any, *, include_inaccessible: bool = False) -> tuple[ToolPolicy, ...]:
    if isinstance(source, ToolPolicyBundle):
        return source.policies
    if hasattr(source, "registered_policies") and hasattr(source, "accessible_policies"):
        return tuple(source.registered_policies if include_inaccessible else source.accessible_policies)
    if isinstance(source, Iterable):
        return tuple(source)
    raise ValueError("Expected ToolSession, ToolPolicyBundle, or iterable of ToolPolicy")


def to_mcp_tools(
    source: Any,
    *,
    metadata: Mapping[str, ToolMetadata] | None = None,
    include_inaccessible: bool = False,
) -> list[dict[str, Any]]:
    meta_map = metadata or {}
    return [
        to_mcp_tool(policy, meta_map.get(policy.name))
        for policy in _select_policies(source, include_inaccessible=include_inaccessible)
    ]


def to_openai_tools(
    source: Any,
    *,
    metadata: Mapping[str, ToolMetadata] | None = None,
    include_inaccessible: bool = False,
) -> list[dict[str, Any]]:
    meta_map = metadata or {}
    return [
        to_openai_tool(policy, meta_map.get(policy.name))
        for policy in _select_policies(source, include_inaccessible=include_inaccessible)
    ]


def to_anthropic_tools(
    source: Any,
    *,
    metadata: Mapping[str, ToolMetadata] | None = None,
    include_inaccessible: bool = False,
) -> list[dict[str, Any]]:
    meta_map = metadata or {}
    return [
        to_anthropic_tool(policy, meta_map.get(policy.name))
        for policy in _select_policies(source, include_inaccessible=include_inaccessible)
    ]


def export_tools_json(tools: list[dict[str, Any]]) -> str:
    return canonical_json(tools)
