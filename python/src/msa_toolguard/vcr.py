"""Deterministic JSON VCR Record/Replay cassette harness matching Java ToolTranscriptRecorder."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import json
from pathlib import Path
from threading import Lock
from typing import Any, Iterable

from .audit import DEFAULT_REDACTED_KEYS
from .digest import canonical_json
from .models import ToolExecutionOutcome, ToolExecutionStatus
from .session import ToolHandler

CASSETTE_VERSION = 1
_REDACTED = "[REDACTED]"
_MAX_DEPTH = 64


@dataclass(frozen=True)
class TranscriptEntry:
    tool_name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    outcome: ToolExecutionOutcome = field(default_factory=lambda: ToolExecutionOutcome.completed({}))


def _normalize_redacted_keys(keys: Iterable[str] | None) -> frozenset[str]:
    if keys is None:
        return frozenset()
    return frozenset(k.strip().lower() for k in keys if k and k.strip())


def _redact_value(value: Any, redacted_keys: frozenset[str], _depth: int = 0) -> Any:
    if value is None or not redacted_keys:
        return value
    if _depth >= _MAX_DEPTH:
        return _REDACTED
    if isinstance(value, dict):
        return {
            str(k): _REDACTED if str(k).strip().lower() in redacted_keys else _redact_value(v, redacted_keys, _depth + 1)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_redact_value(item, redacted_keys, _depth + 1) for item in value]
    return value


def _serialize_outcome(outcome: ToolExecutionOutcome, redacted_keys: frozenset[str]) -> dict[str, Any]:
    return {
        "status": outcome.status.value,
        "evidenceId": outcome.evidence_id,
        "requestId": outcome.request_id,
        "rejectionCode": outcome.rejection_code,
        "message": outcome.message,
        "replayed": bool(outcome.replayed),
        "facts": _redact_value(dict(outcome.facts), redacted_keys),
    }


def _require_non_blank_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Missing or invalid string field '{field_name}'")
    return value


def _optional_str(value: Any, field_name: str) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    raise ValueError(f"Field '{field_name}' must be a string or null")


def _require_dict(value: Any, field_name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"Field '{field_name}' must be a JSON object")
    return dict(value)


def _deserialize_outcome(data: dict[str, Any]) -> ToolExecutionOutcome:
    status = ToolExecutionStatus(_require_non_blank_str(data.get("status"), "outcome.status"))
    evidence_id = _optional_str(data.get("evidenceId"), "outcome.evidenceId")
    request_id = _optional_str(data.get("requestId"), "outcome.requestId")
    rejection_code = _optional_str(data.get("rejectionCode"), "outcome.rejectionCode")
    message = _optional_str(data.get("message"), "outcome.message")
    raw_replayed = data.get("replayed")
    if raw_replayed is None:
        replayed = False
    elif isinstance(raw_replayed, bool):
        replayed = raw_replayed
    else:
        raise ValueError("Field 'outcome.replayed' must be a boolean")
    raw_facts = data.get("facts")
    facts = {} if raw_facts is None else _require_dict(raw_facts, "outcome.facts")
    return ToolExecutionOutcome(
        status=status,
        evidence_id=evidence_id,
        request_id=request_id,
        rejection_code=rejection_code,
        message=message,
        replayed=replayed,
        facts=facts,
    )


class ToolTranscriptRecorder:
    """Thread-safe Record/Replay (VCR) harness sharing JSON cassette format v1 with Java toolguard-test-fixtures."""

    def __init__(self, initial_entries: Iterable[TranscriptEntry] = ()) -> None:
        self._lock = Lock()
        self._entries: list[TranscriptEntry] = list(initial_entries)

    def record(self, tool_name: str, delegate: ToolHandler) -> ToolHandler:
        if not tool_name:
            raise ValueError("tool_name must not be empty")

        def wrapped(resolved_args: dict[str, Any]) -> ToolExecutionOutcome:
            outcome = delegate(resolved_args)
            with self._lock:
                self._entries.append(
                    TranscriptEntry(tool_name=tool_name, arguments=dict(resolved_args or {}), outcome=outcome)
                )
            return outcome

        return wrapped

    def entries(self) -> list[TranscriptEntry]:
        with self._lock:
            return list(self._entries)

    def replay_handler(self, tool_name: str) -> ToolHandler:
        with self._lock:
            queue = deque(entry for entry in self._entries if entry.tool_name == tool_name)
        queue_lock = Lock()

        def replay(resolved_args: dict[str, Any]) -> ToolExecutionOutcome:
            with queue_lock:
                if not queue:
                    raise AssertionError(f"No remaining recorded replay entry for tool '{tool_name}'")
                entry = queue.popleft()
            actual_args = dict(resolved_args or {})
            if canonical_json(entry.arguments) != canonical_json(actual_args):
                raise AssertionError(
                    f"Replay argument mismatch for tool '{tool_name}': expected {entry.arguments} but got {actual_args}"
                )
            return entry.outcome

        return replay

    def to_json(self, redacted_keys: Iterable[str] = DEFAULT_REDACTED_KEYS) -> str:
        normalized = _normalize_redacted_keys(redacted_keys)
        snapshot = self.entries()
        serialized = [
            {
                "toolName": entry.tool_name,
                "arguments": _redact_value(dict(entry.arguments), normalized),
                "outcome": _serialize_outcome(entry.outcome, normalized),
            }
            for entry in snapshot
        ]
        return json.dumps(
            {"version": CASSETTE_VERSION, "entries": serialized},
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )

    def save_to(self, cassette_path: str | Path, redacted_keys: Iterable[str] = DEFAULT_REDACTED_KEYS) -> None:
        path = Path(cassette_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.to_json(redacted_keys), encoding="utf-8")

    @classmethod
    def from_json(cls, raw_json: str) -> "ToolTranscriptRecorder":
        root = json.loads(raw_json)
        if not isinstance(root, dict):
            raise ValueError("Cassette root must be a JSON object")
        raw_version = root.get("version")
        if type(raw_version) is not int or raw_version != CASSETTE_VERSION:
            raise ValueError(f"Unsupported cassette version: {raw_version!r}")
        raw_entries = root.get("entries")
        if not isinstance(raw_entries, list):
            raise ValueError("Cassette field 'entries' must be a JSON array")
        parsed: list[TranscriptEntry] = []
        for element in raw_entries:
            if not isinstance(element, dict):
                raise ValueError("Cassette entry must be a JSON object")
            tool_name = _require_non_blank_str(element.get("toolName"), "toolName")
            raw_args = element.get("arguments")
            args = {} if raw_args is None else _require_dict(raw_args, "arguments")
            outcome_map = _require_dict(element.get("outcome"), "outcome")
            parsed.append(TranscriptEntry(tool_name=tool_name, arguments=args, outcome=_deserialize_outcome(outcome_map)))
        return cls(parsed)

    @classmethod
    def load_from(cls, cassette_path: str | Path) -> "ToolTranscriptRecorder":
        return cls.from_json(Path(cassette_path).read_text(encoding="utf-8"))
