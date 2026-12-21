"""Deterministic OutputVerifier and VerifiedAgentRunner auto-repair loop."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Callable, Iterable

from .audit import DEFAULT_REDACTED_KEYS
from .evidence import EvidenceLedger
from .models import AgentOutput, EvidenceRecord, VerificationFailure, VerificationResult
from .session import ToolSession

DomainPredicate = Callable[[AgentOutput, EvidenceLedger], bool]
AgentAttempt = Callable[[ToolSession, tuple[VerificationFailure, ...], int], AgentOutput]

DEFAULT_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"),
    re.compile(r"(?i)\b(?:password|passwd|api[_-]?key|secret|access[_-]?token)\s*[:=]\s*['\"]?[^\s'\"]{6,}"),
)

_MAX_DEPTH = 64


@dataclass(frozen=True)
class _DomainRule:
    code: str
    predicate: DomainPredicate
    message: str
    repair_hint: str


@dataclass(frozen=True)
class _PatternRule:
    pattern: re.Pattern[str]
    code: str
    message: str
    repair_hint: str


def _find_forbidden_key(value: Any, keys: frozenset[str], prefix: str, depth: int) -> str | None:
    if value is None or depth > _MAX_DEPTH:
        return None
    if isinstance(value, dict):
        for raw_key, nested_val in value.items():
            key_str = str(raw_key)
            path = key_str if not prefix else f"{prefix}.{key_str}"
            if key_str.strip().lower() in keys:
                return path
            found = _find_forbidden_key(nested_val, keys, path, depth + 1)
            if found is not None:
                return found
        return None
    if isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            found = _find_forbidden_key(item, keys, f"{prefix}[{idx}]", depth + 1)
            if found is not None:
                return found
    return None


def _find_pattern_in_value(value: Any, pattern: re.Pattern[str], path: str, depth: int) -> str | None:
    if value is None or depth > _MAX_DEPTH:
        return None
    if isinstance(value, str):
        return path if pattern.search(value) else None
    if isinstance(value, dict):
        for key, nested_val in value.items():
            key_str = str(key)
            if key is not None and pattern.search(key_str):
                return f"{path}.<key>"
            matched = _find_pattern_in_value(nested_val, pattern, f"{path}.{key_str}", depth + 1)
            if matched is not None:
                return matched
        return None
    if isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            matched = _find_pattern_in_value(item, pattern, f"{path}[{idx}]", depth + 1)
            if matched is not None:
                return matched
    return None


class OutputVerifier:
    def __init__(
        self,
        *,
        require_exact_evidence_order: bool = True,
        required_tools: list[str] | tuple[str, ...] = (),
        invariants: list[tuple[str, DomainPredicate, str, str]] | None = None,
        forbid_output_keys: Iterable[str] = (),
        forbid_output_patterns: Iterable[
            tuple[str | re.Pattern[str], str] | tuple[str | re.Pattern[str], str, str, str]
        ] = (),
        forbid_default_secrets: bool = False,
    ) -> None:
        self.require_exact_evidence_order = require_exact_evidence_order
        self.required_tools = tuple(dict.fromkeys(required_tools))
        self._rules = tuple(
            _DomainRule(code=c, predicate=p, message=m, repair_hint=h)
            for c, p, m, h in (invariants or [])
        )
        normalized_keys = {k.strip().lower() for k in forbid_output_keys if k and k.strip()}
        pattern_rules: list[_PatternRule] = []
        if forbid_default_secrets:
            normalized_keys.update(DEFAULT_REDACTED_KEYS)
            for secret_pattern in DEFAULT_SECRET_PATTERNS:
                pattern_rules.append(
                    _PatternRule(
                        pattern=secret_pattern,
                        code="SECRET_LEAK_DETECTED",
                        message="Potential secret or credential pattern detected in output",
                        repair_hint="Redact or remove credentials, tokens, and private keys before submitting the final output.",
                    )
                )
        for entry in forbid_output_patterns:
            raw_pat = entry[0]
            compiled = re.compile(raw_pat) if isinstance(raw_pat, str) else raw_pat
            if len(entry) == 2:
                pattern_rules.append(
                    _PatternRule(
                        pattern=compiled,
                        code="FORBIDDEN_OUTPUT_PATTERN",
                        message=entry[1],
                        repair_hint="Remove forbidden or sensitive values from the final output before resubmitting.",
                    )
                )
            else:
                pattern_rules.append(
                    _PatternRule(
                        pattern=compiled,
                        code=entry[1],
                        message=entry[2],
                        repair_hint=entry[3],
                    )
                )
        self._forbidden_output_keys = frozenset(normalized_keys)
        self._forbidden_output_patterns = tuple(pattern_rules)

    def verify(self, output: AgentOutput, ledger: EvidenceLedger) -> VerificationResult:
        failures: list[VerificationFailure] = []
        recorded_ids = ledger.all_ids()

        if not recorded_ids:
            failures.append(
                VerificationFailure(
                    code="NO_EVIDENCE_COLLECTED",
                    message="No tool evidence was recorded before submitting the final output",
                    repair_hint="Execute the required read tools before submitting a final conclusion.",
                )
            )

        for required_tool in self.required_tools:
            if not ledger.has_completed_tool(required_tool):
                failures.append(
                    VerificationFailure(
                        code="REQUIRED_TOOL_MISSING",
                        message=f"Required tool '{required_tool}' has no completed evidence record",
                        repair_hint=f"Call '{required_tool}' and cite its evidence ID in your final answer.",
                    )
                )

        seen: set[str] = set()
        for cited in output.cited_evidence_ids:
            if ledger.find(cited) is None:
                failures.append(
                    VerificationFailure(
                        code="UNKNOWN_EVIDENCE_ID",
                        message=f"Cited evidence ID '{cited}' does not exist in the session ledger",
                        repair_hint=f"Cite only recorded evidence IDs: {recorded_ids}",
                    )
                )
            elif cited in seen:
                failures.append(
                    VerificationFailure(
                        code="DUPLICATE_EVIDENCE_ID",
                        message=f"Evidence ID '{cited}' was cited multiple times",
                        repair_hint="List each evidence ID once.",
                    )
                )
            else:
                seen.add(cited)

        if self.require_exact_evidence_order and recorded_ids and list(output.cited_evidence_ids) != recorded_ids:
            failures.append(
                VerificationFailure(
                    code="EVIDENCE_MISMATCH",
                    message=f"Cited evidence {list(output.cited_evidence_ids)} does not match recorded evidence {recorded_ids}",
                    repair_hint=f"Set citedEvidenceIds to exactly {recorded_ids} in recorded order.",
                )
            )

        if self._forbidden_output_keys:
            leaked_key = _find_forbidden_key(output.attributes, self._forbidden_output_keys, "", 0)
            if leaked_key is not None:
                failures.append(
                    VerificationFailure(
                        code="FORBIDDEN_OUTPUT_KEY",
                        message=f"Output attributes contains forbidden key '{leaked_key}'",
                        repair_hint=(
                            f"Remove sensitive key '{leaked_key}' from attributes before submitting the final output."
                        ),
                    )
                )

        for rule in self._forbidden_output_patterns:
            matched_location = (
                "conclusion"
                if output.conclusion and rule.pattern.search(output.conclusion)
                else _find_pattern_in_value(output.attributes, rule.pattern, "attributes", 0)
            )
            if matched_location is not None:
                failures.append(
                    VerificationFailure(
                        code=rule.code,
                        message=f"{rule.message} (location: {matched_location})",
                        repair_hint=rule.repair_hint,
                    )
                )

        for rule in self._rules:
            if not rule.predicate(output, ledger):
                failures.append(
                    VerificationFailure(code=rule.code, message=rule.message, repair_hint=rule.repair_hint)
                )

        return VerificationResult.ok() if not failures else VerificationResult.fail(failures)


@dataclass(frozen=True)
class VerifiedRunResult:
    output: AgentOutput
    verification: VerificationResult
    attempts: int
    evidence: tuple[EvidenceRecord, ...]
    failure_history: tuple[tuple[VerificationFailure, ...], ...]

    @property
    def verified(self) -> bool:
        return self.verification.verified


class VerificationExhaustedError(Exception):
    def __init__(self, result: VerifiedRunResult) -> None:
        super().__init__(
            f"Agent output failed deterministic verification after {result.attempts} attempt(s): "
            f"{result.verification.failures}"
        )
        self.result = result


class VerifiedAgentRunner:
    def __init__(
        self,
        verifier: OutputVerifier,
        *,
        max_attempts: int = 3,
        on_failure: Callable[[int, VerificationResult], None] | None = None,
    ) -> None:
        if max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        self.verifier = verifier
        self.max_attempts = max_attempts
        self.on_failure = on_failure

    def run(self, session: ToolSession, attempt: AgentAttempt) -> VerifiedRunResult:
        prior: tuple[VerificationFailure, ...] = ()
        history: list[tuple[VerificationFailure, ...]] = []
        last_output: AgentOutput | None = None
        last_result: VerificationResult | None = None

        for current in range(1, self.max_attempts + 1):
            last_output = attempt(session, prior, current)
            last_result = self.verifier.verify(last_output, session.evidence_ledger)
            if last_result.verified:
                return VerifiedRunResult(
                    output=last_output,
                    verification=last_result,
                    attempts=current,
                    evidence=tuple(session.evidence_ledger.all()),
                    failure_history=tuple(history),
                )
            history.append(last_result.failures)
            prior = last_result.failures
            if self.on_failure is not None:
                self.on_failure(current, last_result)

        assert last_output is not None and last_result is not None
        return VerifiedRunResult(
            output=last_output,
            verification=last_result,
            attempts=self.max_attempts,
            evidence=tuple(session.evidence_ledger.all()),
            failure_history=tuple(history),
        )

    def run_or_raise(self, session: ToolSession, attempt: AgentAttempt) -> VerifiedRunResult:
        result = self.run(session, attempt)
        if not result.verified:
            raise VerificationExhaustedError(result)
        return result

    @staticmethod
    def format_repair_feedback(result: VerificationResult, ledger: EvidenceLedger) -> str:
        if result.verified:
            return "Verification passed. No repair required."
        lines = ["Your previous output failed deterministic verification. Fix every item below:"]
        for idx, failure in enumerate(result.failures, start=1):
            suffix = f" -> Repair: {failure.repair_hint}" if failure.repair_hint else ""
            lines.append(f"{idx}. [{failure.code}] {failure.message}{suffix}")
        lines.append(f"Recorded evidence IDs in order: {ledger.all_ids()}")
        return "\n".join(lines)
