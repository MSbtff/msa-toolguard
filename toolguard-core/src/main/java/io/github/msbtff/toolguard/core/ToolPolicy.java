package io.github.msbtff.toolguard.core;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

public record ToolPolicy(
    String name,
    AccessLevel accessLevel,
    int maxCalls,
    Set<String> requires,
    Set<String> boundParameters,
    boolean requireIdempotencyKey,
    String evidencePrefix,
    List<DenyRule> denyRules,
    boolean requireApproval,
    ApprovalPredicate approvalPredicate,
    Duration executionTimeout,
    RateLimitPolicy rateLimit,
    CircuitBreakerPolicy circuitBreaker,
    EnforcementMode enforcementMode
) {
    private static final Pattern TOOL_NAME_PATTERN = Pattern.compile("^[a-z][a-z0-9_.-]*$");
    private static final Pattern EVIDENCE_PREFIX_PATTERN = Pattern.compile("^[A-Z]{1,4}$");
    private static final Set<String> CONTRACT_KEYS = Set.of(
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
        "enforcementMode"
    );

    public ToolPolicy {
        if (name == null || !TOOL_NAME_PATTERN.matcher(name).matches()) {
            throw new IllegalArgumentException(
                "Invalid tool policy name '" + name + "': must match " + TOOL_NAME_PATTERN.pattern()
            );
        }
        Objects.requireNonNull(accessLevel, "accessLevel");
        if (maxCalls < 1) {
            throw new IllegalArgumentException("maxCalls must be >= 1");
        }
        requires = normalizeNonBlankSet(requires, "requires");
        boundParameters = normalizeNonBlankSet(boundParameters, "boundParameters");
        evidencePrefix = (evidencePrefix == null || evidencePrefix.isBlank()) ? "E" : evidencePrefix;
        if (!EVIDENCE_PREFIX_PATTERN.matcher(evidencePrefix).matches()) {
            throw new IllegalArgumentException(
                "Invalid evidencePrefix '" + evidencePrefix + "': must match " + EVIDENCE_PREFIX_PATTERN.pattern()
            );
        }
        denyRules = denyRules == null ? List.of() : List.copyOf(denyRules);
        if (executionTimeout != null && executionTimeout.toMillis() < 1) {
            throw new IllegalArgumentException("executionTimeout must be >= 1ms");
        }
    }

    /**
     * Backwards-compatible 8-argument constructor defaulting approval, timeout, rate limit, and circuit breaker to off.
     */
    public ToolPolicy(
        String name,
        AccessLevel accessLevel,
        int maxCalls,
        Set<String> requires,
        Set<String> boundParameters,
        boolean requireIdempotencyKey,
        String evidencePrefix,
        List<DenyRule> denyRules
    ) {
        this(
            name,
            accessLevel,
            maxCalls,
            requires,
            boundParameters,
            requireIdempotencyKey,
            evidencePrefix,
            denyRules,
            false,
            null,
            null,
            null,
            null,
            null
        );
    }

    /**
     * Backwards-compatible 11-argument constructor defaulting rate limit, circuit breaker, and enforcement mode to null.
     */
    public ToolPolicy(
        String name,
        AccessLevel accessLevel,
        int maxCalls,
        Set<String> requires,
        Set<String> boundParameters,
        boolean requireIdempotencyKey,
        String evidencePrefix,
        List<DenyRule> denyRules,
        boolean requireApproval,
        ApprovalPredicate approvalPredicate,
        Duration executionTimeout
    ) {
        this(
            name,
            accessLevel,
            maxCalls,
            requires,
            boundParameters,
            requireIdempotencyKey,
            evidencePrefix,
            denyRules,
            requireApproval,
            approvalPredicate,
            executionTimeout,
            null,
            null,
            null
        );
    }

    /**
     * Backwards-compatible 13-argument constructor defaulting per-tool enforcement mode to null (inherit session default).
     */
    public ToolPolicy(
        String name,
        AccessLevel accessLevel,
        int maxCalls,
        Set<String> requires,
        Set<String> boundParameters,
        boolean requireIdempotencyKey,
        String evidencePrefix,
        List<DenyRule> denyRules,
        boolean requireApproval,
        ApprovalPredicate approvalPredicate,
        Duration executionTimeout,
        RateLimitPolicy rateLimit,
        CircuitBreakerPolicy circuitBreaker
    ) {
        this(
            name,
            accessLevel,
            maxCalls,
            requires,
            boundParameters,
            requireIdempotencyKey,
            evidencePrefix,
            denyRules,
            requireApproval,
            approvalPredicate,
            executionTimeout,
            rateLimit,
            circuitBreaker,
            null
        );
    }

    /**
     * Resolves the effective enforcement mode for this tool, falling back to {@code sessionDefault}
     * when no per-tool override is configured.
     */
    public EnforcementMode effectiveEnforcementMode(EnforcementMode sessionDefault) {
        Objects.requireNonNull(sessionDefault, "sessionDefault");
        return enforcementMode != null ? enforcementMode : sessionDefault;
    }

    public boolean requiresApprovalFor(Map<String, Object> resolvedArguments) {
        return requireApproval
            || (approvalPredicate != null && approvalPredicate.requiresApproval(name, resolvedArguments));
    }

    public static Builder builder(String name) {
        return new Builder(name);
    }

    /**
     * Converts this policy into a contract map compatible with {@code contracts/tool-policy-v1.schema.json}.
     */
    public Map<String, Object> toContractMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("name", name);
        map.put("accessLevel", accessLevel.name());
        map.put("maxCalls", maxCalls);
        map.put("requires", List.copyOf(requires));
        map.put("boundParameters", List.copyOf(boundParameters));
        map.put("requireIdempotencyKey", requireIdempotencyKey);
        map.put("evidencePrefix", evidencePrefix);
        List<Map<String, Object>> serializedRules = new ArrayList<>(denyRules.size());
        for (DenyRule rule : denyRules) {
            if (!(rule instanceof DeclarativeDenyRule declarative)) {
                throw new IllegalStateException(
                    "Cannot serialize non-declarative custom DenyRule for tool '" + name
                        + "'; use DenyRules.* declarative rules for contract serialization"
                );
            }
            serializedRules.add(declarative.toContractMap());
        }
        map.put("denyRules", Collections.unmodifiableList(serializedRules));
        map.put("requireApproval", requireApproval);
        map.put("executionTimeoutMs", executionTimeout == null ? null : executionTimeout.toMillis());
        map.put("rateLimitMaxCalls", rateLimit == null ? null : rateLimit.maxCalls());
        map.put("rateLimitWindowMs", rateLimit == null ? null : rateLimit.window().toMillis());
        map.put("circuitBreakerFailureThreshold", circuitBreaker == null ? null : circuitBreaker.failureThreshold());
        map.put("circuitBreakerOpenDurationMs", circuitBreaker == null ? null : circuitBreaker.openDuration().toMillis());
        if (enforcementMode != null) {
            map.put("enforcementMode", enforcementMode.name());
        }
        return Collections.unmodifiableMap(map);
    }

    /**
     * Serializes this policy into JSON compatible with {@code contracts/tool-policy-v1.schema.json}.
     */
    public String toContractJson() {
        return CanonicalJson.stringify(toContractMap());
    }

    /**
     * Deserializes a policy from a contract map matching {@code contracts/tool-policy-v1.schema.json}.
     */
    public static ToolPolicy fromContractMap(Map<String, Object> payload) {
        Objects.requireNonNull(payload, "payload");
        for (String key : payload.keySet()) {
            if (!CONTRACT_KEYS.contains(key)) {
                throw new IllegalArgumentException("Unexpected field '" + key + "' in tool policy");
            }
        }
        String name = requireString(payload, "name");
        AccessLevel level = AccessLevel.valueOf(requireString(payload, "accessLevel"));
        int maxCalls = requirePositiveInt(payload, "maxCalls");
        Set<String> requires = optionalStringSet(payload, "requires");
        Set<String> boundParameters = optionalStringSet(payload, "boundParameters");
        boolean requireIdempotencyKey = optionalBoolean(payload, "requireIdempotencyKey", level == AccessLevel.MUTATING);
        String prefix = optionalEvidencePrefix(payload);
        List<DenyRule> denyRules = optionalDenyRules(payload);
        boolean requireApproval = optionalBoolean(payload, "requireApproval", false);
        Duration executionTimeout = optionalPositiveDurationMs(payload, "executionTimeoutMs");
        RateLimitPolicy rateLimit = optionalRateLimit(payload);
        CircuitBreakerPolicy circuitBreaker = optionalCircuitBreaker(payload);
        EnforcementMode enforcementMode = optionalEnforcementMode(payload);
        return new ToolPolicy(
            name,
            level,
            maxCalls,
            requires,
            boundParameters,
            requireIdempotencyKey,
            prefix,
            denyRules,
            requireApproval,
            null,
            executionTimeout,
            rateLimit,
            circuitBreaker,
            enforcementMode
        );
    }

    /**
     * Deserializes a policy from JSON matching {@code contracts/tool-policy-v1.schema.json}.
     */
    public static ToolPolicy fromContractJson(String json) {
        return fromContractMap(CanonicalJson.parseObject(json));
    }

    private static List<DenyRule> optionalDenyRules(Map<String, Object> payload) {
        Object value = payload.get("denyRules");
        if (value == null) {
            return List.of();
        }
        if (!(value instanceof List<?> list)) {
            throw new IllegalArgumentException("Field 'denyRules' must be a list of rule objects");
        }
        List<DenyRule> rules = new ArrayList<>(list.size());
        for (Object item : list) {
            if (!(item instanceof Map<?, ?> rawMap)) {
                throw new IllegalArgumentException("Field 'denyRules' elements must be JSON objects");
            }
            Map<String, Object> ruleMap = new LinkedHashMap<>();
            for (Map.Entry<?, ?> entry : rawMap.entrySet()) {
                ruleMap.put(String.valueOf(entry.getKey()), entry.getValue());
            }
            rules.add(DeclarativeDenyRule.fromContractMap(ruleMap));
        }
        return Collections.unmodifiableList(rules);
    }

    private static RateLimitPolicy optionalRateLimit(Map<String, Object> payload) {
        Integer maxCalls = optionalPositiveInt(payload, "rateLimitMaxCalls");
        Duration window = optionalPositiveDurationMs(payload, "rateLimitWindowMs");
        if (maxCalls == null && window == null) {
            return null;
        }
        if (maxCalls == null || window == null) {
            throw new IllegalArgumentException(
                "rateLimitMaxCalls and rateLimitWindowMs must either both be specified or both be null"
            );
        }
        return new RateLimitPolicy(maxCalls, window);
    }

    private static CircuitBreakerPolicy optionalCircuitBreaker(Map<String, Object> payload) {
        Integer threshold = optionalPositiveInt(payload, "circuitBreakerFailureThreshold");
        Duration openDuration = optionalPositiveDurationMs(payload, "circuitBreakerOpenDurationMs");
        if (threshold == null && openDuration == null) {
            return null;
        }
        if (threshold == null || openDuration == null) {
            throw new IllegalArgumentException(
                "circuitBreakerFailureThreshold and circuitBreakerOpenDurationMs must either both be specified or both be null"
            );
        }
        return new CircuitBreakerPolicy(threshold, openDuration);
    }

    private static EnforcementMode optionalEnforcementMode(Map<String, Object> payload) {
        Object value = payload.get("enforcementMode");
        if (value == null) {
            return null;
        }
        if (!(value instanceof String str) || str.isBlank()) {
            throw new IllegalArgumentException("Field 'enforcementMode' must be a string");
        }
        return EnforcementMode.valueOf(str);
    }

    private static Set<String> normalizeNonBlankSet(Set<String> input, String fieldName) {
        if (input == null || input.isEmpty()) {
            return Set.of();
        }
        Set<String> ordered = new LinkedHashSet<>();
        for (String item : input) {
            if (item == null || item.isBlank()) {
                throw new IllegalArgumentException(fieldName + " elements must not be blank");
            }
            ordered.add(item);
        }
        return Collections.unmodifiableSet(ordered);
    }

    private static String optionalEvidencePrefix(Map<String, Object> payload) {
        Object rawPrefix = payload.get("evidencePrefix");
        if (rawPrefix == null) {
            return "E";
        }
        if (!(rawPrefix instanceof String str) || str.isBlank()) {
            throw new IllegalArgumentException("Field 'evidencePrefix' must be a non-blank string");
        }
        return str;
    }

    private static String requireString(Map<String, Object> payload, String key) {
        Object value = payload.get(key);
        if (!(value instanceof String str) || str.isBlank()) {
            throw new IllegalArgumentException("Missing or invalid string field '" + key + "'");
        }
        return str;
    }

    private static int requirePositiveInt(Map<String, Object> payload, String key) {
        Integer value = optionalPositiveInt(payload, key);
        if (value == null) {
            throw new IllegalArgumentException("Field '" + key + "' must be an integer");
        }
        return value;
    }

    private static Integer optionalPositiveInt(Map<String, Object> payload, String key) {
        Object value = payload.get(key);
        if (value == null) {
            return null;
        }
        if (!(value instanceof Number number) || value instanceof Double || value instanceof Float) {
            throw new IllegalArgumentException("Field '" + key + "' must be an integer");
        }
        long longValue = number.longValue();
        if (longValue < 1 || longValue > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("Field '" + key + "' must be between 1 and Integer.MAX_VALUE");
        }
        return (int) longValue;
    }

    private static boolean optionalBoolean(Map<String, Object> payload, String key, boolean defaultValue) {
        Object value = payload.get(key);
        if (value == null) {
            return defaultValue;
        }
        if (value instanceof Boolean bool) {
            return bool;
        }
        throw new IllegalArgumentException("Field '" + key + "' must be a boolean");
    }

    private static Duration optionalPositiveDurationMs(Map<String, Object> payload, String key) {
        Object value = payload.get(key);
        if (value == null) {
            return null;
        }
        if (!(value instanceof Number number) || value instanceof Double || value instanceof Float) {
            throw new IllegalArgumentException("Field '" + key + "' must be an integer");
        }
        long millis = number.longValue();
        if (millis < 1) {
            throw new IllegalArgumentException("Field '" + key + "' must be >= 1");
        }
        return Duration.ofMillis(millis);
    }

    private static Set<String> optionalStringSet(Map<String, Object> payload, String key) {
        Object value = payload.get(key);
        if (value == null) {
            return Set.of();
        }
        if (!(value instanceof List<?> list)) {
            throw new IllegalArgumentException("Field '" + key + "' must be a list of strings");
        }
        Set<String> result = new LinkedHashSet<>();
        for (Object item : list) {
            if (!(item instanceof String str) || str.isBlank()) {
                throw new IllegalArgumentException("Field '" + key + "' elements must be non-blank strings");
            }
            result.add(str);
        }
        return Collections.unmodifiableSet(result);
    }

    public static final class Builder {
        private final String name;
        private AccessLevel accessLevel = AccessLevel.READ_ONLY;
        private int maxCalls = 10;
        private final Set<String> requires = new LinkedHashSet<>();
        private final Set<String> boundParameters = new LinkedHashSet<>();
        private Boolean requireIdempotencyKey;
        private String evidencePrefix = "E";
        private final List<DenyRule> denyRules = new ArrayList<>();
        private boolean requireApproval;
        private ApprovalPredicate approvalPredicate;
        private Duration executionTimeout;
        private RateLimitPolicy rateLimit;
        private CircuitBreakerPolicy circuitBreaker;
        private EnforcementMode enforcementMode;

        private Builder(String name) {
            this.name = name;
        }

        public Builder accessLevel(AccessLevel accessLevel) {
            this.accessLevel = Objects.requireNonNull(accessLevel, "accessLevel");
            return this;
        }

        public Builder maxCalls(int maxCalls) {
            this.maxCalls = maxCalls;
            return this;
        }

        public Builder requires(String... toolNames) {
            for (String toolName : toolNames) {
                this.requires.add(Objects.requireNonNull(toolName, "toolName"));
            }
            return this;
        }

        public Builder boundParameters(String... paramNames) {
            for (String paramName : paramNames) {
                this.boundParameters.add(Objects.requireNonNull(paramName, "paramName"));
            }
            return this;
        }

        public Builder requireIdempotencyKey(boolean required) {
            this.requireIdempotencyKey = required;
            return this;
        }

        public Builder evidencePrefix(String prefix) {
            this.evidencePrefix = prefix;
            return this;
        }

        public Builder denyRule(DenyRule rule) {
            this.denyRules.add(Objects.requireNonNull(rule, "rule"));
            return this;
        }

        public Builder requireApproval(boolean required) {
            this.requireApproval = required;
            return this;
        }

        public Builder requireApprovalWhen(ApprovalPredicate predicate) {
            this.approvalPredicate = Objects.requireNonNull(predicate, "predicate");
            return this;
        }

        public Builder executionTimeout(Duration timeout) {
            if (timeout != null && timeout.toMillis() < 1) {
                throw new IllegalArgumentException("executionTimeout must be >= 1ms");
            }
            this.executionTimeout = timeout;
            return this;
        }

        public Builder rateLimit(int maxCalls, Duration window) {
            return rateLimit(new RateLimitPolicy(maxCalls, window));
        }

        public Builder rateLimit(RateLimitPolicy rateLimit) {
            this.rateLimit = rateLimit;
            return this;
        }

        public Builder circuitBreaker(int failureThreshold, Duration openDuration) {
            return circuitBreaker(new CircuitBreakerPolicy(failureThreshold, openDuration));
        }

        public Builder circuitBreaker(CircuitBreakerPolicy circuitBreaker) {
            this.circuitBreaker = circuitBreaker;
            return this;
        }

        /**
         * Overrides the session enforcement mode for this tool, or passes {@code null} to inherit the session default.
         */
        public Builder enforcementMode(EnforcementMode enforcementMode) {
            this.enforcementMode = enforcementMode;
            return this;
        }

        public ToolPolicy build() {
            boolean effectiveRequireIdempotency = requireIdempotencyKey != null
                ? requireIdempotencyKey
                : accessLevel == AccessLevel.MUTATING;
            return new ToolPolicy(
                name,
                accessLevel,
                maxCalls,
                requires,
                boundParameters,
                effectiveRequireIdempotency,
                evidencePrefix,
                denyRules,
                requireApproval,
                approvalPredicate,
                executionTimeout,
                rateLimit,
                circuitBreaker,
                enforcementMode
            );
        }
    }
}
