package io.github.msbtff.toolguard.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Generates deterministic MCP {@code tools/list}, OpenAI Function Calling, and Anthropic tool
 * schemas directly from {@link ToolPolicy}, {@link ToolPolicyBundle}, or {@link ToolSession}.
 * Automatically excludes host-bound ({@code boundParameters}) and forbidden ({@code FORBID_KEYS})
 * arguments, enforces {@code ALLOWED_KEYS} ({@code additionalProperties: false}) and
 * {@code INTEGER_RANGE} bounds, and injects {@code requestId} when idempotency is required.
 */
public final class ToolSchemaExporter {
    private static final String REQUEST_ID_KEY = "requestId";
    private static final String REQUEST_ID_DESCRIPTION =
        "Caller-generated idempotency key required for safe retries.";

    private ToolSchemaExporter() {}

    public record ToolMetadata(
        String description,
        Map<String, Map<String, Object>> inputProperties,
        Set<String> requiredParameters
    ) {
        private static final ToolMetadata EMPTY = new ToolMetadata(null, Map.of(), Set.of());

        public ToolMetadata {
            if (description != null && description.isBlank()) {
                description = null;
            }
            if (inputProperties == null || inputProperties.isEmpty()) {
                inputProperties = Map.of();
            } else {
                Map<String, Map<String, Object>> copied = new LinkedHashMap<>();
                for (Map.Entry<String, Map<String, Object>> entry : inputProperties.entrySet()) {
                    String propName = entry.getKey();
                    if (propName == null || propName.isBlank()) {
                        throw new IllegalArgumentException("inputProperties key must not be blank");
                    }
                    Map<String, Object> schema = Objects.requireNonNull(
                        entry.getValue(),
                        "inputProperties schema for '" + propName + "'"
                    );
                    copied.put(propName, Collections.unmodifiableMap(new LinkedHashMap<>(schema)));
                }
                inputProperties = Collections.unmodifiableMap(copied);
            }
            if (requiredParameters == null || requiredParameters.isEmpty()) {
                requiredParameters = Set.of();
            } else {
                Set<String> copied = new LinkedHashSet<>();
                for (String req : requiredParameters) {
                    if (req == null || req.isBlank()) {
                        throw new IllegalArgumentException("requiredParameters elements must not be blank");
                    }
                    copied.add(req);
                }
                requiredParameters = Collections.unmodifiableSet(copied);
            }
        }

        public static ToolMetadata empty() {
            return EMPTY;
        }

        public static ToolMetadata ofDescription(String description) {
            return new ToolMetadata(description, Map.of(), Set.of());
        }
    }

    public static String buildDescription(ToolPolicy policy) {
        return buildDescription(policy, ToolMetadata.empty());
    }

    public static String buildDescription(ToolPolicy policy, ToolMetadata metadata) {
        Objects.requireNonNull(policy, "policy");
        ToolMetadata safeMeta = metadata == null ? ToolMetadata.empty() : metadata;
        StringBuilder sb = new StringBuilder();
        if (safeMeta.description() != null) {
            sb.append(safeMeta.description().trim());
        } else {
            sb.append("Guarded tool '").append(policy.name()).append("' (")
                .append(policy.accessLevel().name()).append(").");
        }
        if (!policy.requires().isEmpty()) {
            sb.append(" Requires prerequisite tool(s): ")
                .append(String.join(", ", policy.requires()))
                .append(".");
        }
        if (policy.requireApproval()) {
            sb.append(" Requires explicit approval.");
        }
        if (!policy.boundParameters().isEmpty()) {
            sb.append(" Host-bound parameters (injected automatically, do not pass): ")
                .append(String.join(", ", policy.boundParameters()))
                .append(".");
        }
        return sb.toString();
    }

    public static Map<String, Object> buildInputSchema(ToolPolicy policy) {
        return buildInputSchema(policy, ToolMetadata.empty());
    }

    public static Map<String, Object> buildInputSchema(ToolPolicy policy, ToolMetadata metadata) {
        Objects.requireNonNull(policy, "policy");
        ToolMetadata safeMeta = metadata == null ? ToolMetadata.empty() : metadata;

        Set<String> bound = policy.boundParameters();
        Set<String> forbiddenLower = new LinkedHashSet<>();
        Set<String> allowedIntersection = null;
        Map<String, long[]> integerRanges = new LinkedHashMap<>();

        for (DenyRule rule : policy.denyRules()) {
            if (rule instanceof DeclarativeDenyRule.ForbidKeys forbidKeys) {
                forbiddenLower.addAll(forbidKeys.keys());
            } else if (rule instanceof DeclarativeDenyRule.AllowedKeys allowedKeys) {
                if (allowedIntersection == null) {
                    allowedIntersection = new TreeSet<>(allowedKeys.keys());
                } else {
                    allowedIntersection.retainAll(allowedKeys.keys());
                }
            } else if (rule instanceof DeclarativeDenyRule.IntegerRange range) {
                long[] existing = integerRanges.get(range.key());
                if (existing == null) {
                    integerRanges.put(range.key(), new long[] {range.min(), range.max()});
                } else {
                    existing[0] = Math.max(existing[0], range.min());
                    existing[1] = Math.min(existing[1], range.max());
                }
            }
        }

        boolean hasAllowedKeys = allowedIntersection != null;
        TreeMap<String, Map<String, Object>> properties = new TreeMap<>();

        if (hasAllowedKeys) {
            for (String allowedKey : allowedIntersection) {
                if (isModelVisible(allowedKey, bound, forbiddenLower, allowedIntersection)) {
                    Map<String, Object> base = safeMeta.inputProperties().get(allowedKey);
                    properties.put(allowedKey, base == null ? new LinkedHashMap<>() : new LinkedHashMap<>(base));
                }
            }
        } else {
            for (Map.Entry<String, Map<String, Object>> entry : safeMeta.inputProperties().entrySet()) {
                if (isModelVisible(entry.getKey(), bound, forbiddenLower, null)) {
                    properties.put(entry.getKey(), new LinkedHashMap<>(entry.getValue()));
                }
            }
        }

        for (Map.Entry<String, long[]> entry : integerRanges.entrySet()) {
            String key = entry.getKey();
            if (!isModelVisible(key, bound, forbiddenLower, allowedIntersection)) {
                continue;
            }
            Map<String, Object> prop = properties.computeIfAbsent(key, ignored -> new LinkedHashMap<>());
            prop.put("type", "integer");
            long min = entry.getValue()[0];
            long max = entry.getValue()[1];
            if (prop.get("minimum") instanceof Number existingMin) {
                min = Math.max(min, existingMin.longValue());
            }
            if (prop.get("maximum") instanceof Number existingMax) {
                max = Math.min(max, existingMax.longValue());
            }
            prop.put("minimum", min);
            prop.put("maximum", max);
        }

        TreeSet<String> required = new TreeSet<>();
        for (String req : safeMeta.requiredParameters()) {
            if (isModelVisible(req, bound, forbiddenLower, allowedIntersection)) {
                required.add(req);
                properties.computeIfAbsent(req, ignored -> new LinkedHashMap<>());
            }
        }

        if (policy.requireIdempotencyKey()) {
            Map<String, Object> requestIdSchema = new LinkedHashMap<>();
            requestIdSchema.put("type", "string");
            requestIdSchema.put("minLength", 1);
            requestIdSchema.put("description", REQUEST_ID_DESCRIPTION);
            properties.put(REQUEST_ID_KEY, requestIdSchema);
            required.add(REQUEST_ID_KEY);
        }

        Map<String, Object> immutableProperties = new LinkedHashMap<>();
        for (Map.Entry<String, Map<String, Object>> entry : properties.entrySet()) {
            immutableProperties.put(entry.getKey(), Collections.unmodifiableMap(entry.getValue()));
        }

        Map<String, Object> schema = new LinkedHashMap<>();
        schema.put("type", "object");
        schema.put("properties", Collections.unmodifiableMap(immutableProperties));
        if (!required.isEmpty()) {
            schema.put("required", List.copyOf(required));
        }
        schema.put("additionalProperties", !hasAllowedKeys);
        return Collections.unmodifiableMap(schema);
    }

    public static Map<String, Object> toMcpTool(ToolPolicy policy) {
        return toMcpTool(policy, ToolMetadata.empty());
    }

    public static Map<String, Object> toMcpTool(ToolPolicy policy, ToolMetadata metadata) {
        Objects.requireNonNull(policy, "policy");
        boolean readOnly = policy.accessLevel() == AccessLevel.READ_ONLY;
        Map<String, Object> annotations = new LinkedHashMap<>();
        annotations.put("readOnlyHint", readOnly);
        annotations.put("destructiveHint", !readOnly);
        annotations.put("idempotentHint", readOnly || policy.requireIdempotencyKey());

        Map<String, Object> tool = new LinkedHashMap<>();
        tool.put("name", policy.name());
        tool.put("description", buildDescription(policy, metadata));
        tool.put("inputSchema", buildInputSchema(policy, metadata));
        tool.put("annotations", Collections.unmodifiableMap(annotations));
        return Collections.unmodifiableMap(tool);
    }

    public static Map<String, Object> toOpenAiTool(ToolPolicy policy) {
        return toOpenAiTool(policy, ToolMetadata.empty());
    }

    public static Map<String, Object> toOpenAiTool(ToolPolicy policy, ToolMetadata metadata) {
        Objects.requireNonNull(policy, "policy");
        Map<String, Object> function = new LinkedHashMap<>();
        function.put("name", policy.name());
        function.put("description", buildDescription(policy, metadata));
        function.put("parameters", buildInputSchema(policy, metadata));

        Map<String, Object> tool = new LinkedHashMap<>();
        tool.put("type", "function");
        tool.put("function", Collections.unmodifiableMap(function));
        return Collections.unmodifiableMap(tool);
    }

    public static Map<String, Object> toAnthropicTool(ToolPolicy policy) {
        return toAnthropicTool(policy, ToolMetadata.empty());
    }

    public static Map<String, Object> toAnthropicTool(ToolPolicy policy, ToolMetadata metadata) {
        Objects.requireNonNull(policy, "policy");
        Map<String, Object> tool = new LinkedHashMap<>();
        tool.put("name", policy.name());
        tool.put("description", buildDescription(policy, metadata));
        tool.put("input_schema", buildInputSchema(policy, metadata));
        return Collections.unmodifiableMap(tool);
    }

    public static List<Map<String, Object>> toMcpTools(ToolPolicyBundle bundle) {
        return toMcpTools(bundle, Map.of());
    }

    public static List<Map<String, Object>> toMcpTools(
        ToolPolicyBundle bundle,
        Map<String, ToolMetadata> metadataByTool
    ) {
        Objects.requireNonNull(bundle, "bundle");
        return exportMcp(bundle.policies(), metadataByTool);
    }

    public static List<Map<String, Object>> toMcpTools(ToolSession session) {
        return toMcpTools(session, Map.of(), false);
    }

    public static List<Map<String, Object>> toMcpTools(
        ToolSession session,
        Map<String, ToolMetadata> metadataByTool,
        boolean includeInaccessible
    ) {
        Objects.requireNonNull(session, "session");
        List<ToolPolicy> selected = includeInaccessible ? session.registeredPolicies() : session.accessiblePolicies();
        return exportMcp(selected, metadataByTool);
    }

    public static List<Map<String, Object>> toOpenAiTools(ToolPolicyBundle bundle) {
        return toOpenAiTools(bundle, Map.of());
    }

    public static List<Map<String, Object>> toOpenAiTools(
        ToolPolicyBundle bundle,
        Map<String, ToolMetadata> metadataByTool
    ) {
        Objects.requireNonNull(bundle, "bundle");
        return exportOpenAi(bundle.policies(), metadataByTool);
    }

    public static List<Map<String, Object>> toOpenAiTools(ToolSession session) {
        return toOpenAiTools(session, Map.of(), false);
    }

    public static List<Map<String, Object>> toOpenAiTools(
        ToolSession session,
        Map<String, ToolMetadata> metadataByTool,
        boolean includeInaccessible
    ) {
        Objects.requireNonNull(session, "session");
        List<ToolPolicy> selected = includeInaccessible ? session.registeredPolicies() : session.accessiblePolicies();
        return exportOpenAi(selected, metadataByTool);
    }

    public static List<Map<String, Object>> toAnthropicTools(ToolPolicyBundle bundle) {
        return toAnthropicTools(bundle, Map.of());
    }

    public static List<Map<String, Object>> toAnthropicTools(
        ToolPolicyBundle bundle,
        Map<String, ToolMetadata> metadataByTool
    ) {
        Objects.requireNonNull(bundle, "bundle");
        return exportAnthropic(bundle.policies(), metadataByTool);
    }

    public static List<Map<String, Object>> toAnthropicTools(ToolSession session) {
        return toAnthropicTools(session, Map.of(), false);
    }

    public static List<Map<String, Object>> toAnthropicTools(
        ToolSession session,
        Map<String, ToolMetadata> metadataByTool,
        boolean includeInaccessible
    ) {
        Objects.requireNonNull(session, "session");
        List<ToolPolicy> selected = includeInaccessible ? session.registeredPolicies() : session.accessiblePolicies();
        return exportAnthropic(selected, metadataByTool);
    }

    public static String toJson(List<Map<String, Object>> tools) {
        Objects.requireNonNull(tools, "tools");
        return CanonicalJson.stringify(tools);
    }

    private static List<Map<String, Object>> exportMcp(
        List<ToolPolicy> policies,
        Map<String, ToolMetadata> metadataByTool
    ) {
        Map<String, ToolMetadata> safeMeta = metadataByTool == null ? Map.of() : metadataByTool;
        List<Map<String, Object>> result = new ArrayList<>(policies.size());
        for (ToolPolicy policy : policies) {
            result.add(toMcpTool(policy, safeMeta.get(policy.name())));
        }
        return Collections.unmodifiableList(result);
    }

    private static List<Map<String, Object>> exportOpenAi(
        List<ToolPolicy> policies,
        Map<String, ToolMetadata> metadataByTool
    ) {
        Map<String, ToolMetadata> safeMeta = metadataByTool == null ? Map.of() : metadataByTool;
        List<Map<String, Object>> result = new ArrayList<>(policies.size());
        for (ToolPolicy policy : policies) {
            result.add(toOpenAiTool(policy, safeMeta.get(policy.name())));
        }
        return Collections.unmodifiableList(result);
    }

    private static List<Map<String, Object>> exportAnthropic(
        List<ToolPolicy> policies,
        Map<String, ToolMetadata> metadataByTool
    ) {
        Map<String, ToolMetadata> safeMeta = metadataByTool == null ? Map.of() : metadataByTool;
        List<Map<String, Object>> result = new ArrayList<>(policies.size());
        for (ToolPolicy policy : policies) {
            result.add(toAnthropicTool(policy, safeMeta.get(policy.name())));
        }
        return Collections.unmodifiableList(result);
    }

    private static boolean isModelVisible(
        String key,
        Set<String> boundParameters,
        Set<String> forbiddenLower,
        Set<String> allowedIntersection
    ) {
        if (boundParameters.contains(key)) {
            return false;
        }
        if (forbiddenLower.contains(key.trim().toLowerCase(Locale.ROOT))) {
            return false;
        }
        return allowedIntersection == null || allowedIntersection.contains(key);
    }
}
