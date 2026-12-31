package io.github.msbtff.toolguard.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * Validated, language-neutral collection of {@link ToolPolicy} definitions and optional session
 * defaults matching {@code contracts/tool-policy-bundle-v1.schema.json}. Validates duplicate
 * tool names, prerequisite references, and DAG acyclicity at load time.
 */
public final class ToolPolicyBundle {
    public static final int BUNDLE_VERSION = 1;

    private static final Set<String> TOP_LEVEL_KEYS = Set.of("bundleVersion", "name", "defaults", "policies");
    private static final Set<String> DEFAULTS_KEYS = Set.of(
        "maxAccessLevel",
        "maxTotalCalls",
        "sessionTimeoutMs",
        "enforcementMode"
    );

    public record SessionDefaults(
        AccessLevel maxAccessLevel,
        Integer maxTotalCalls,
        Duration sessionTimeout,
        EnforcementMode enforcementMode
    ) {
        public SessionDefaults {
            if (maxTotalCalls != null && maxTotalCalls < 1) {
                throw new IllegalArgumentException("defaults.maxTotalCalls must be >= 1");
            }
            if (sessionTimeout != null && sessionTimeout.toMillis() < 1) {
                throw new IllegalArgumentException("defaults.sessionTimeout must be >= 1ms");
            }
        }

        public SessionDefaults(
            AccessLevel maxAccessLevel,
            Integer maxTotalCalls,
            Duration sessionTimeout
        ) {
            this(maxAccessLevel, maxTotalCalls, sessionTimeout, null);
        }

        public Map<String, Object> toContractMap() {
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("maxAccessLevel", maxAccessLevel == null ? null : maxAccessLevel.name());
            map.put("maxTotalCalls", maxTotalCalls);
            map.put("sessionTimeoutMs", sessionTimeout == null ? null : sessionTimeout.toMillis());
            if (enforcementMode != null) {
                map.put("enforcementMode", enforcementMode.name());
            }
            return Collections.unmodifiableMap(map);
        }

        public static SessionDefaults fromContractMap(Map<String, Object> payload) {
            Objects.requireNonNull(payload, "defaults");
            for (String key : payload.keySet()) {
                if (!DEFAULTS_KEYS.contains(key)) {
                    throw new IllegalArgumentException("Unexpected field '" + key + "' in bundle defaults");
                }
            }
            Object rawLevel = payload.get("maxAccessLevel");
            AccessLevel level = null;
            if (rawLevel != null) {
                if (!(rawLevel instanceof String str) || str.isBlank()) {
                    throw new IllegalArgumentException("Field 'defaults.maxAccessLevel' must be a string");
                }
                level = AccessLevel.valueOf(str);
            }
            Integer maxTotalCalls = optionalPositiveInt(payload, "maxTotalCalls");
            Duration timeout = optionalPositiveDurationMs(payload, "sessionTimeoutMs");
            Object rawMode = payload.get("enforcementMode");
            EnforcementMode mode = null;
            if (rawMode != null) {
                if (!(rawMode instanceof String str) || str.isBlank()) {
                    throw new IllegalArgumentException("Field 'defaults.enforcementMode' must be a string");
                }
                mode = EnforcementMode.valueOf(str);
            }
            return new SessionDefaults(level, maxTotalCalls, timeout, mode);
        }
    }

    private final int bundleVersion;
    private final String name;
    private final SessionDefaults defaults;
    private final Map<String, ToolPolicy> policiesByName;
    private final List<ToolPolicy> policies;

    private ToolPolicyBundle(int bundleVersion, String name, SessionDefaults defaults, List<ToolPolicy> policies) {
        if (bundleVersion != BUNDLE_VERSION) {
            throw new IllegalArgumentException("Unsupported policy bundleVersion: " + bundleVersion);
        }
        if (name != null && name.isBlank()) {
            throw new IllegalArgumentException("Bundle name must not be blank when provided");
        }
        Objects.requireNonNull(policies, "policies");
        if (policies.isEmpty()) {
            throw new IllegalArgumentException("Policy bundle must contain at least one ToolPolicy");
        }

        Map<String, ToolPolicy> indexed = new LinkedHashMap<>();
        for (ToolPolicy policy : policies) {
            Objects.requireNonNull(policy, "policy");
            if (indexed.putIfAbsent(policy.name(), policy) != null) {
                throw new IllegalArgumentException("Duplicate tool policy name in bundle: '" + policy.name() + "'");
            }
        }
        validateDependencyDag(indexed);

        this.bundleVersion = bundleVersion;
        this.name = name;
        this.defaults = defaults;
        this.policiesByName = Collections.unmodifiableMap(indexed);
        this.policies = List.copyOf(policies);
    }

    public static ToolPolicyBundle of(List<ToolPolicy> policies) {
        return new ToolPolicyBundle(BUNDLE_VERSION, null, null, policies);
    }

    public static ToolPolicyBundle of(String name, SessionDefaults defaults, List<ToolPolicy> policies) {
        return new ToolPolicyBundle(BUNDLE_VERSION, name, defaults, policies);
    }

    public int bundleVersion() {
        return bundleVersion;
    }

    public String name() {
        return name;
    }

    public SessionDefaults defaults() {
        return defaults;
    }

    public List<ToolPolicy> policies() {
        return policies;
    }

    public Set<String> policyNames() {
        return policiesByName.keySet();
    }

    public Optional<ToolPolicy> findPolicy(String toolName) {
        Objects.requireNonNull(toolName, "toolName");
        return Optional.ofNullable(policiesByName.get(toolName));
    }

    public ToolPolicy requirePolicy(String toolName) {
        return findPolicy(toolName).orElseThrow(
            () -> new IllegalArgumentException("Tool policy '" + toolName + "' is not defined in bundle")
        );
    }

    public void applyDefaults(ToolSession.Builder builder) {
        Objects.requireNonNull(builder, "builder");
        if (defaults == null) {
            return;
        }
        if (defaults.maxAccessLevel() != null) {
            builder.maxAccessLevel(defaults.maxAccessLevel());
        }
        if (defaults.maxTotalCalls() != null) {
            builder.maxTotalCalls(defaults.maxTotalCalls());
        }
        if (defaults.sessionTimeout() != null) {
            builder.sessionTimeout(defaults.sessionTimeout());
        }
        if (defaults.enforcementMode() != null) {
            builder.enforcementMode(defaults.enforcementMode());
        }
    }

    public void registerAll(ToolSession.Builder builder, Map<String, ToolHandler> handlers) {
        Objects.requireNonNull(builder, "builder");
        Objects.requireNonNull(handlers, "handlers");
        Set<String> missing = new TreeSet<>();
        for (ToolPolicy policy : policies) {
            if (!handlers.containsKey(policy.name()) || handlers.get(policy.name()) == null) {
                missing.add(policy.name());
            }
        }
        if (!missing.isEmpty()) {
            throw new IllegalArgumentException("Missing ToolHandler(s) for bundle policies: " + String.join(", ", missing));
        }
        Set<String> extra = new TreeSet<>();
        for (String handlerTool : handlers.keySet()) {
            if (!policiesByName.containsKey(handlerTool)) {
                extra.add(String.valueOf(handlerTool));
            }
        }
        if (!extra.isEmpty()) {
            throw new IllegalArgumentException(
                "Unexpected ToolHandler(s) not declared in policy bundle: " + String.join(", ", extra)
            );
        }
        applyDefaults(builder);
        for (ToolPolicy policy : policies) {
            builder.registerTool(policy, handlers.get(policy.name()));
        }
    }

    public Map<String, Object> toContractMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("bundleVersion", bundleVersion);
        map.put("name", name);
        map.put("defaults", defaults == null ? null : defaults.toContractMap());
        List<Map<String, Object>> serializedPolicies = new ArrayList<>(policies.size());
        for (ToolPolicy policy : policies) {
            serializedPolicies.add(policy.toContractMap());
        }
        map.put("policies", Collections.unmodifiableList(serializedPolicies));
        return Collections.unmodifiableMap(map);
    }

    public String toContractJson() {
        return CanonicalJson.stringify(toContractMap());
    }

    public String toCanonicalDigest() {
        return CanonicalDigest.sha256(toContractMap());
    }

    /**
     * Compares this bundle (as base) against {@code target} and classifies every change by security impact.
     */
    public PolicyBundleDiff diff(ToolPolicyBundle target) {
        return PolicyBundleDiff.compare(this, target);
    }

    public static ToolPolicyBundle fromContractMap(Map<String, Object> payload) {
        Objects.requireNonNull(payload, "payload");
        for (String key : payload.keySet()) {
            if (!TOP_LEVEL_KEYS.contains(key)) {
                throw new IllegalArgumentException("Unexpected field '" + key + "' in policy bundle");
            }
        }
        Integer version = optionalPositiveInt(payload, "bundleVersion");
        if (version == null) {
            throw new IllegalArgumentException("Missing required integer field 'bundleVersion'");
        }
        Object rawName = payload.get("name");
        String name = null;
        if (rawName != null) {
            if (!(rawName instanceof String str)) {
                throw new IllegalArgumentException("Field 'name' must be a string or null");
            }
            name = str;
        }
        Object rawDefaults = payload.get("defaults");
        SessionDefaults defaults = null;
        if (rawDefaults != null) {
            if (!(rawDefaults instanceof Map<?, ?> rawMap)) {
                throw new IllegalArgumentException("Field 'defaults' must be an object or null");
            }
            defaults = SessionDefaults.fromContractMap(toStringKeyMap(rawMap));
        }
        Object rawPolicies = payload.get("policies");
        if (!(rawPolicies instanceof List<?> list) || list.isEmpty()) {
            throw new IllegalArgumentException("Field 'policies' must be a non-empty list");
        }
        List<ToolPolicy> parsed = new ArrayList<>(list.size());
        for (Object item : list) {
            if (!(item instanceof Map<?, ?> rawMap)) {
                throw new IllegalArgumentException("Each item in 'policies' must be a JSON object");
            }
            parsed.add(ToolPolicy.fromContractMap(toStringKeyMap(rawMap)));
        }
        return new ToolPolicyBundle(version, name, defaults, parsed);
    }

    public static ToolPolicyBundle fromContractJson(String json) {
        Objects.requireNonNull(json, "json");
        return fromContractMap(CanonicalJson.parseObject(json));
    }

    public static ToolPolicyBundle load(Path path) throws IOException {
        Objects.requireNonNull(path, "path");
        return fromContractJson(Files.readString(path, StandardCharsets.UTF_8));
    }

    public void save(Path path) throws IOException {
        Objects.requireNonNull(path, "path");
        Path parent = path.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Files.writeString(path, toContractJson(), StandardCharsets.UTF_8);
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof ToolPolicyBundle that)) {
            return false;
        }
        return bundleVersion == that.bundleVersion
            && Objects.equals(name, that.name)
            && Objects.equals(defaults, that.defaults)
            && policies.equals(that.policies);
    }

    @Override
    public int hashCode() {
        return Objects.hash(bundleVersion, name, defaults, policies);
    }

    @Override
    public String toString() {
        return "ToolPolicyBundle[version=" + bundleVersion + ", name=" + name + ", policies=" + policies.size() + "]";
    }

    private static void validateDependencyDag(Map<String, ToolPolicy> indexed) {
        for (ToolPolicy policy : indexed.values()) {
            for (String requiredTool : policy.requires()) {
                if (!indexed.containsKey(requiredTool)) {
                    throw new IllegalArgumentException(
                        "Policy '" + policy.name() + "' requires unknown tool '" + requiredTool + "' not present in bundle"
                    );
                }
            }
        }
        Map<String, Integer> state = new HashMap<>();
        for (String tool : indexed.keySet()) {
            if (state.getOrDefault(tool, 0) == 0) {
                dfsCheckCycle(tool, indexed, state);
            }
        }
    }

    private static void dfsCheckCycle(String tool, Map<String, ToolPolicy> indexed, Map<String, Integer> state) {
        state.put(tool, 1);
        for (String dep : indexed.get(tool).requires()) {
            int depState = state.getOrDefault(dep, 0);
            if (depState == 1) {
                throw new IllegalArgumentException(
                    "Cyclic tool prerequisite dependency detected involving '" + tool + "' -> '" + dep + "'"
                );
            }
            if (depState == 0) {
                dfsCheckCycle(dep, indexed, state);
            }
        }
        state.put(tool, 2);
    }

    private static Map<String, Object> toStringKeyMap(Map<?, ?> rawMap) {
        Map<String, Object> map = new LinkedHashMap<>();
        for (Map.Entry<?, ?> entry : rawMap.entrySet()) {
            map.put(String.valueOf(entry.getKey()), entry.getValue());
        }
        return map;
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
}
