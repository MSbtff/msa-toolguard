package io.github.msbtff.toolguard.core;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Deterministic post-execution sanitizer for {@link ToolExecutionOutcome} payloads and messages.
 * Redacts sensitive keys and credential/secret patterns (including multi-line PEM blocks) and
 * optionally truncates oversized strings and collections before facts are recorded into
 * {@link EvidenceLedger}, persisted to {@link ToolExecutionStore}, or returned to an LLM context.
 */
public final class ToolResultSanitizer {
    public static final String REDACTED = "[REDACTED]";
    public static final String REDACTED_KEY = "[REDACTED_KEY]";
    public static final String TRUNCATED_SUFFIX = "...[TRUNCATED]";
    public static final int MAX_DEPTH = 64;

    public static final List<Pattern> DEFAULT_SECRET_PATTERNS = List.of(
        Pattern.compile("(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
        Pattern.compile("(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*"),
        Pattern.compile("(?i)\\bBearer\\s+[A-Za-z0-9._~+/=-]{8,}"),
        Pattern.compile("\\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\\b"),
        Pattern.compile("(?i)\\b(?:password|passwd|api[_-]?key|secret|access[_-]?token)\\s*[:=]\\s*['\"]?[^\\s'\"]{6,}")
    );

    public static final ToolResultSanitizer NOOP = new ToolResultSanitizer(Set.of(), List.of(), null, null, true);

    private static final ToolResultSanitizer DEFAULTS = builder().redactDefaultSecrets().build();

    private final Set<String> redactedKeys;
    private final List<Pattern> redactedPatterns;
    private final Integer maxStringLength;
    private final Integer maxCollectionItems;
    private final boolean noop;

    private ToolResultSanitizer(
        Set<String> redactedKeys,
        List<Pattern> redactedPatterns,
        Integer maxStringLength,
        Integer maxCollectionItems,
        boolean noop
    ) {
        this.redactedKeys = Set.copyOf(redactedKeys);
        this.redactedPatterns = List.copyOf(redactedPatterns);
        this.maxStringLength = maxStringLength;
        this.maxCollectionItems = maxCollectionItems;
        this.noop = noop;
    }

    public static ToolResultSanitizer defaults() {
        return DEFAULTS;
    }

    public static Builder builder() {
        return new Builder();
    }

    public boolean isNoop() {
        return noop;
    }

    public Set<String> redactedKeys() {
        return redactedKeys;
    }

    public List<Pattern> redactedPatterns() {
        return redactedPatterns;
    }

    public Integer maxStringLength() {
        return maxStringLength;
    }

    public Integer maxCollectionItems() {
        return maxCollectionItems;
    }

    public ToolExecutionOutcome sanitize(ToolExecutionOutcome outcome) {
        Objects.requireNonNull(outcome, "outcome");
        if (noop) {
            return outcome;
        }
        String sanitizedMessage = sanitizeText(outcome.message());
        Map<String, Object> sanitizedFacts = sanitizeFacts(outcome.facts());
        return outcome.withSanitizedContent(sanitizedMessage, sanitizedFacts);
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> sanitizeFacts(Map<String, Object> facts) {
        if (facts == null || facts.isEmpty()) {
            return Map.of();
        }
        if (noop) {
            return facts;
        }
        return (Map<String, Object>) sanitizeMap(facts, 0);
    }

    public String sanitizeText(String text) {
        if (text == null || noop) {
            return text;
        }
        String sanitized = text;
        for (Pattern pattern : redactedPatterns) {
            sanitized = pattern.matcher(sanitized).replaceAll(REDACTED);
        }
        if (maxStringLength != null && sanitized.length() > maxStringLength) {
            if (maxStringLength <= TRUNCATED_SUFFIX.length()) {
                return sanitized.substring(0, maxStringLength);
            }
            return sanitized.substring(0, maxStringLength - TRUNCATED_SUFFIX.length()) + TRUNCATED_SUFFIX;
        }
        return sanitized;
    }

    public Object sanitizeValue(Object value) {
        if (noop) {
            return value;
        }
        return sanitizeValue(value, 0);
    }

    private Object sanitizeValue(Object value, int depth) {
        if (value == null) {
            return null;
        }
        if (depth >= MAX_DEPTH) {
            return REDACTED;
        }
        if (value instanceof CharSequence text) {
            return sanitizeText(text.toString());
        }
        if (value instanceof Map<?, ?> map) {
            return sanitizeMap(map, depth);
        }
        if (value instanceof Collection<?> collection) {
            int limit = maxCollectionItems == null
                ? collection.size()
                : Math.min(collection.size(), maxCollectionItems);
            List<Object> sanitized = new ArrayList<>(limit);
            int count = 0;
            for (Object item : collection) {
                if (count >= limit) {
                    break;
                }
                sanitized.add(sanitizeValue(item, depth + 1));
                count++;
            }
            return Collections.unmodifiableList(sanitized);
        }
        if (value instanceof Object[] array) {
            int limit = maxCollectionItems == null
                ? array.length
                : Math.min(array.length, maxCollectionItems);
            List<Object> sanitized = new ArrayList<>(limit);
            for (int idx = 0; idx < limit; idx++) {
                sanitized.add(sanitizeValue(array[idx], depth + 1));
            }
            return Collections.unmodifiableList(sanitized);
        }
        return value;
    }

    private Map<String, Object> sanitizeMap(Map<?, ?> map, int depth) {
        Map<String, Object> sanitized = new LinkedHashMap<>();
        for (Map.Entry<?, ?> entry : map.entrySet()) {
            String key = String.valueOf(entry.getKey());
            if (matchesSecretPattern(key)) {
                sanitized.put(REDACTED_KEY, REDACTED);
            } else if (isRedactedKey(key)) {
                sanitized.put(key, REDACTED);
            } else {
                sanitized.put(key, sanitizeValue(entry.getValue(), depth + 1));
            }
        }
        return Collections.unmodifiableMap(sanitized);
    }

    private boolean isRedactedKey(String key) {
        return redactedKeys.contains(key.trim().toLowerCase(Locale.ROOT));
    }

    private boolean matchesSecretPattern(String text) {
        for (Pattern pattern : redactedPatterns) {
            if (pattern.matcher(text).find()) {
                return true;
            }
        }
        return false;
    }

    public static final class Builder {
        private final Set<String> redactedKeys = new LinkedHashSet<>();
        private final List<Pattern> redactedPatterns = new ArrayList<>();
        private Integer maxStringLength;
        private Integer maxCollectionItems;

        private Builder() {}

        public Builder redactDefaultSecrets() {
            redactKeys(AuditLogFormatter.DEFAULT_REDACTED_KEYS);
            redactedPatterns.addAll(DEFAULT_SECRET_PATTERNS);
            return this;
        }

        public Builder redactKeys(Collection<String> keys) {
            Objects.requireNonNull(keys, "keys");
            for (String key : keys) {
                redactKey(key);
            }
            return this;
        }

        public Builder redactKey(String key) {
            if (key != null && !key.isBlank()) {
                redactedKeys.add(key.trim().toLowerCase(Locale.ROOT));
            }
            return this;
        }

        public Builder redactPattern(Pattern pattern) {
            redactedPatterns.add(Objects.requireNonNull(pattern, "pattern"));
            return this;
        }

        public Builder redactPattern(String regex) {
            if (regex == null || regex.isBlank()) {
                throw new IllegalArgumentException("regex must not be blank");
            }
            return redactPattern(Pattern.compile(regex));
        }

        public Builder maxStringLength(Integer maxStringLength) {
            if (maxStringLength != null && maxStringLength < 1) {
                throw new IllegalArgumentException("maxStringLength must be >= 1");
            }
            this.maxStringLength = maxStringLength;
            return this;
        }

        public Builder maxCollectionItems(Integer maxCollectionItems) {
            if (maxCollectionItems != null && maxCollectionItems < 1) {
                throw new IllegalArgumentException("maxCollectionItems must be >= 1");
            }
            this.maxCollectionItems = maxCollectionItems;
            return this;
        }

        public ToolResultSanitizer build() {
            boolean isNoop = redactedKeys.isEmpty()
                && redactedPatterns.isEmpty()
                && maxStringLength == null
                && maxCollectionItems == null;
            if (isNoop) {
                return NOOP;
            }
            return new ToolResultSanitizer(redactedKeys, redactedPatterns, maxStringLength, maxCollectionItems, false);
        }
    }
}
