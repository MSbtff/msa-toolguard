"""Deterministic post-execution ToolResultSanitizer for ToolExecutionOutcome facts and messages."""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from .audit import DEFAULT_REDACTED_KEYS
from .models import ToolExecutionOutcome

REDACTED = "[REDACTED]"
REDACTED_KEY = "[REDACTED_KEY]"
TRUNCATED_SUFFIX = "...[TRUNCATED]"
_MAX_DEPTH = 64

DEFAULT_SANITIZER_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"),
    re.compile(r"(?i)\b(?:password|passwd|api[_-]?key|secret|access[_-]?token)\s*[:=]\s*['\"]?[^\s'\"]{6,}"),
)


class ToolResultSanitizer:
    def __init__(
        self,
        *,
        redact_keys: Iterable[str] = (),
        redact_patterns: Iterable[str | re.Pattern[str]] = (),
        redact_default_secrets: bool = False,
        max_string_length: int | None = None,
        max_collection_items: int | None = None,
    ) -> None:
        if max_string_length is not None and (type(max_string_length) is not int or max_string_length < 1):
            raise ValueError("max_string_length must be an integer >= 1")
        if max_collection_items is not None and (type(max_collection_items) is not int or max_collection_items < 1):
            raise ValueError("max_collection_items must be an integer >= 1")

        keys: set[str] = set()
        patterns: list[re.Pattern[str]] = []
        if redact_default_secrets:
            keys.update(DEFAULT_REDACTED_KEYS)
            patterns.extend(DEFAULT_SANITIZER_SECRET_PATTERNS)

        for key in redact_keys:
            if isinstance(key, str) and key.strip():
                keys.add(key.strip().lower())

        for raw_pat in redact_patterns:
            if isinstance(raw_pat, re.Pattern):
                patterns.append(raw_pat)
            elif isinstance(raw_pat, str) and raw_pat.strip():
                patterns.append(re.compile(raw_pat))
            else:
                raise ValueError("redact_patterns elements must be non-blank regex strings or compiled patterns")

        self._redacted_keys = frozenset(keys)
        self._redacted_patterns = tuple(patterns)
        self._max_string_length = max_string_length
        self._max_collection_items = max_collection_items
        self._noop = (
            not self._redacted_keys
            and not self._redacted_patterns
            and self._max_string_length is None
            and self._max_collection_items is None
        )

    @classmethod
    def noop(cls) -> "ToolResultSanitizer":
        return NOOP_RESULT_SANITIZER

    @classmethod
    def defaults(
        cls,
        *,
        max_string_length: int | None = None,
        max_collection_items: int | None = None,
    ) -> "ToolResultSanitizer":
        return cls(
            redact_default_secrets=True,
            max_string_length=max_string_length,
            max_collection_items=max_collection_items,
        )

    @property
    def is_noop(self) -> bool:
        return self._noop

    @property
    def redacted_keys(self) -> frozenset[str]:
        return self._redacted_keys

    @property
    def redacted_patterns(self) -> tuple[re.Pattern[str], ...]:
        return self._redacted_patterns

    @property
    def max_string_length(self) -> int | None:
        return self._max_string_length

    @property
    def max_collection_items(self) -> int | None:
        return self._max_collection_items

    def sanitize(self, outcome: ToolExecutionOutcome) -> ToolExecutionOutcome:
        if self._noop:
            return outcome
        sanitized_message = self.sanitize_text(outcome.message)
        sanitized_facts = self.sanitize_facts(outcome.facts)
        return outcome.with_sanitized_content(sanitized_message, sanitized_facts)

    def sanitize_facts(self, facts: Mapping[str, Any] | None) -> dict[str, Any]:
        if not facts:
            return {}
        if self._noop:
            return dict(facts)
        return self._sanitize_mapping(facts, 0)

    def sanitize_text(self, text: str | None) -> str | None:
        if text is None or self._noop:
            return text
        sanitized = text
        for pattern in self._redacted_patterns:
            sanitized = pattern.sub(REDACTED, sanitized)
        if self._max_string_length is not None and len(sanitized) > self._max_string_length:
            if self._max_string_length <= len(TRUNCATED_SUFFIX):
                return sanitized[: self._max_string_length]
            return sanitized[: self._max_string_length - len(TRUNCATED_SUFFIX)] + TRUNCATED_SUFFIX
        return sanitized

    def sanitize_value(self, value: Any) -> Any:
        if self._noop:
            return value
        return self._sanitize_value(value, 0)

    def _sanitize_value(self, value: Any, depth: int) -> Any:
        if value is None:
            return None
        if depth >= _MAX_DEPTH:
            return REDACTED
        if isinstance(value, str):
            return self.sanitize_text(value)
        if isinstance(value, Mapping):
            return self._sanitize_mapping(value, depth)
        if isinstance(value, (list, tuple)):
            items = list(value)
            if self._max_collection_items is not None:
                items = items[: self._max_collection_items]
            return [self._sanitize_value(item, depth + 1) for item in items]
        return value

    def _sanitize_mapping(self, mapping: Mapping[Any, Any], depth: int) -> dict[str, Any]:
        sanitized: dict[str, Any] = {}
        for raw_key, raw_value in mapping.items():
            key = str(raw_key)
            if self._matches_secret_pattern(key):
                sanitized[REDACTED_KEY] = REDACTED
            elif key.strip().lower() in self._redacted_keys:
                sanitized[key] = REDACTED
            else:
                sanitized[key] = self._sanitize_value(raw_value, depth + 1)
        return sanitized

    def _matches_secret_pattern(self, text: str) -> bool:
        return any(pattern.search(text) is not None for pattern in self._redacted_patterns)


NOOP_RESULT_SANITIZER = ToolResultSanitizer()
