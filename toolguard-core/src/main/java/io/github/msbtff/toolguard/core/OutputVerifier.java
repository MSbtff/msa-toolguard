package io.github.msbtff.toolguard.core;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.BiPredicate;
import java.util.regex.Pattern;

/**
 * Deterministically cross-checks a model's structured output against the session's EvidenceLedger,
 * blocks secret or forbidden-pattern leaks in conclusions and structured fields,
 * and returns structured repair hints when invariants fail.
 */
public final class OutputVerifier {
    public static final List<Pattern> DEFAULT_SECRET_PATTERNS = List.of(
        Pattern.compile("(?i)\\bBearer\\s+[A-Za-z0-9._~+/=-]{8,}"),
        Pattern.compile("-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
        Pattern.compile("\\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\\b"),
        Pattern.compile("(?i)\\b(?:password|passwd|api[_-]?key|secret|access[_-]?token)\\s*[:=]\\s*['\"]?[^\\s'\"]{6,}")
    );

    private static final int MAX_DEPTH = 64;

    private record DomainRule(
        String code,
        BiPredicate<AgentOutput, EvidenceLedger> predicate,
        String message,
        String repairHint
    ) {}

    private record PatternRule(
        Pattern pattern,
        String code,
        String message,
        String repairHint
    ) {}

    private final boolean requireExactEvidenceOrder;
    private final Set<String> requiredTools;
    private final List<DomainRule> domainRules;
    private final Set<String> forbiddenOutputKeys;
    private final List<PatternRule> forbiddenOutputPatterns;

    private OutputVerifier(Builder builder) {
        this.requireExactEvidenceOrder = builder.requireExactEvidenceOrder;
        this.requiredTools = Set.copyOf(builder.requiredTools);
        this.domainRules = List.copyOf(builder.domainRules);
        this.forbiddenOutputKeys = Set.copyOf(builder.forbiddenOutputKeys);
        this.forbiddenOutputPatterns = List.copyOf(builder.forbiddenOutputPatterns);
    }

    public static Builder builder() {
        return new Builder();
    }

    public VerificationResult verify(AgentOutput output, EvidenceLedger ledger) {
        Objects.requireNonNull(output, "output");
        Objects.requireNonNull(ledger, "ledger");

        List<VerificationFailure> failures = new ArrayList<>();
        List<String> recordedIds = ledger.allIds();

        if (recordedIds.isEmpty()) {
            failures.add(new VerificationFailure(
                "NO_EVIDENCE_COLLECTED",
                "No tool evidence was recorded before submitting the final output",
                "Execute the required read tools before submitting a final conclusion."
            ));
        }

        for (String requiredTool : requiredTools) {
            if (!ledger.hasCompletedTool(requiredTool)) {
                failures.add(new VerificationFailure(
                    "REQUIRED_TOOL_MISSING",
                    "Required tool '" + requiredTool + "' has no completed evidence record",
                    "Call '" + requiredTool + "' and cite its evidence ID in your final answer."
                ));
            }
        }

        Set<String> seenCited = new LinkedHashSet<>();
        for (String cited : output.citedEvidenceIds()) {
            if (ledger.find(cited).isEmpty()) {
                failures.add(new VerificationFailure(
                    "UNKNOWN_EVIDENCE_ID",
                    "Cited evidence ID '" + cited + "' does not exist in the session ledger",
                    "Cite only recorded evidence IDs: " + recordedIds
                ));
            } else if (!seenCited.add(cited)) {
                failures.add(new VerificationFailure(
                    "DUPLICATE_EVIDENCE_ID",
                    "Evidence ID '" + cited + "' was cited multiple times",
                    "List each evidence ID once."
                ));
            }
        }

        if (requireExactEvidenceOrder && !recordedIds.isEmpty() && !output.citedEvidenceIds().equals(recordedIds)) {
            failures.add(new VerificationFailure(
                "EVIDENCE_MISMATCH",
                "Cited evidence " + output.citedEvidenceIds() + " does not match recorded evidence " + recordedIds,
                "Set citedEvidenceIds to exactly " + recordedIds + " in recorded order."
            ));
        }

        if (!forbiddenOutputKeys.isEmpty()) {
            findForbiddenKey(output.attributes(), forbiddenOutputKeys, "", 0).ifPresent(path ->
                failures.add(new VerificationFailure(
                    "FORBIDDEN_OUTPUT_KEY",
                    "Output attributes contains forbidden key '" + path + "'",
                    "Remove sensitive key '" + path + "' from attributes before submitting the final output."
                ))
            );
        }

        for (PatternRule rule : forbiddenOutputPatterns) {
            Optional<String> matchedLocation = findPatternMatch(output, rule.pattern());
            if (matchedLocation.isPresent()) {
                failures.add(new VerificationFailure(
                    rule.code(),
                    rule.message() + " (location: " + matchedLocation.get() + ")",
                    rule.repairHint()
                ));
            }
        }

        for (DomainRule rule : domainRules) {
            if (!rule.predicate().test(output, ledger)) {
                failures.add(new VerificationFailure(rule.code(), rule.message(), rule.repairHint()));
            }
        }

        return failures.isEmpty() ? VerificationResult.pass() : VerificationResult.fail(failures);
    }

    private static Optional<String> findForbiddenKey(Object value, Set<String> keys, String prefix, int depth) {
        if (value == null || depth > MAX_DEPTH) {
            return Optional.empty();
        }
        if (value instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (entry.getKey() == null) {
                    continue;
                }
                String rawKey = String.valueOf(entry.getKey());
                String path = prefix.isEmpty() ? rawKey : prefix + "." + rawKey;
                if (keys.contains(rawKey.trim().toLowerCase(Locale.ROOT))) {
                    return Optional.of(path);
                }
                Optional<String> nested = findForbiddenKey(entry.getValue(), keys, path, depth + 1);
                if (nested.isPresent()) {
                    return nested;
                }
            }
            return Optional.empty();
        }
        if (value instanceof Collection<?> collection) {
            int idx = 0;
            for (Object item : collection) {
                Optional<String> nested = findForbiddenKey(item, keys, prefix + "[" + idx + "]", depth + 1);
                if (nested.isPresent()) {
                    return nested;
                }
                idx++;
            }
            return Optional.empty();
        }
        if (value instanceof Object[] array) {
            for (int idx = 0; idx < array.length; idx++) {
                Optional<String> nested = findForbiddenKey(array[idx], keys, prefix + "[" + idx + "]", depth + 1);
                if (nested.isPresent()) {
                    return nested;
                }
            }
        }
        return Optional.empty();
    }

    private static Optional<String> findPatternMatch(AgentOutput output, Pattern pattern) {
        if (output.conclusion() != null && pattern.matcher(output.conclusion()).find()) {
            return Optional.of("conclusion");
        }
        return findPatternInValue(output.attributes(), pattern, "attributes", 0);
    }

    private static Optional<String> findPatternInValue(Object value, Pattern pattern, String path, int depth) {
        if (value == null || depth > MAX_DEPTH) {
            return Optional.empty();
        }
        if (value instanceof CharSequence text) {
            return pattern.matcher(text).find() ? Optional.of(path) : Optional.empty();
        }
        if (value instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                Object rawKey = entry.getKey();
                String keyText = String.valueOf(rawKey);
                if (rawKey != null && pattern.matcher(keyText).find()) {
                    return Optional.of(path + ".<key>");
                }
                String childPath = path + "." + keyText;
                Optional<String> matched = findPatternInValue(entry.getValue(), pattern, childPath, depth + 1);
                if (matched.isPresent()) {
                    return matched;
                }
            }
            return Optional.empty();
        }
        if (value instanceof Collection<?> collection) {
            int idx = 0;
            for (Object item : collection) {
                Optional<String> matched = findPatternInValue(item, pattern, path + "[" + idx + "]", depth + 1);
                if (matched.isPresent()) {
                    return matched;
                }
                idx++;
            }
            return Optional.empty();
        }
        if (value instanceof Object[] array) {
            for (int idx = 0; idx < array.length; idx++) {
                Optional<String> matched = findPatternInValue(array[idx], pattern, path + "[" + idx + "]", depth + 1);
                if (matched.isPresent()) {
                    return matched;
                }
            }
        }
        return Optional.empty();
    }

    public static final class Builder {
        private boolean requireExactEvidenceOrder = true;
        private final Set<String> requiredTools = new LinkedHashSet<>();
        private final List<DomainRule> domainRules = new ArrayList<>();
        private final Set<String> forbiddenOutputKeys = new LinkedHashSet<>();
        private final List<PatternRule> forbiddenOutputPatterns = new ArrayList<>();

        private Builder() {}

        public Builder requireExactEvidenceOrder(boolean required) {
            this.requireExactEvidenceOrder = required;
            return this;
        }

        public Builder requireToolExecuted(String toolName) {
            this.requiredTools.add(Objects.requireNonNull(toolName, "toolName"));
            return this;
        }

        public Builder addInvariant(
            String code,
            BiPredicate<AgentOutput, EvidenceLedger> predicate,
            String message,
            String repairHint
        ) {
            this.domainRules.add(new DomainRule(
                Objects.requireNonNull(code, "code"),
                Objects.requireNonNull(predicate, "predicate"),
                Objects.requireNonNull(message, "message"),
                repairHint
            ));
            return this;
        }

        public Builder forbidOutputKeys(Collection<String> keys) {
            Objects.requireNonNull(keys, "keys");
            for (String key : keys) {
                if (key != null && !key.isBlank()) {
                    this.forbiddenOutputKeys.add(key.trim().toLowerCase(Locale.ROOT));
                }
            }
            return this;
        }

        public Builder forbidOutputPattern(Pattern pattern, String message) {
            return forbidOutputPattern(
                pattern,
                "FORBIDDEN_OUTPUT_PATTERN",
                message,
                "Remove forbidden or sensitive values from the final output before resubmitting."
            );
        }

        public Builder forbidOutputPattern(Pattern pattern, String code, String message, String repairHint) {
            this.forbiddenOutputPatterns.add(new PatternRule(
                Objects.requireNonNull(pattern, "pattern"),
                Objects.requireNonNull(code, "code"),
                Objects.requireNonNull(message, "message"),
                repairHint == null ? "" : repairHint
            ));
            return this;
        }

        /**
         * Enables built-in detection of common leaked credentials (Bearer tokens, PEM private keys,
         * provider API keys, credential key=value strings) and default sensitive structured field keys.
         */
        public Builder forbidDefaultSecrets() {
            forbidOutputKeys(AuditLogFormatter.DEFAULT_REDACTED_KEYS);
            for (Pattern pattern : DEFAULT_SECRET_PATTERNS) {
                forbidOutputPattern(
                    pattern,
                    "SECRET_LEAK_DETECTED",
                    "Potential secret or credential pattern detected in output",
                    "Redact or remove credentials, tokens, and private keys before submitting the final output."
                );
            }
            return this;
        }

        public OutputVerifier build() {
            return new OutputVerifier(this);
        }
    }
}
