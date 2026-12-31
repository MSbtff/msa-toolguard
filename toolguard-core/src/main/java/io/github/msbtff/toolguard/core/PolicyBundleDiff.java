package io.github.msbtff.toolguard.core;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Deterministic security-oriented diff between two {@link ToolPolicyBundle} snapshots.
 * Classifies every change as {@link Severity#RELAXATION}, {@link Severity#TIGHTENING}, or {@link Severity#INFO}
 * to support CI policy regression gates and pull-request review summaries.
 */
public final class PolicyBundleDiff {
    public static final String TARGET_BUNDLE = "$bundle";
    public static final String TARGET_DEFAULTS = "$defaults";

    public enum Severity {
        RELAXATION,
        TIGHTENING,
        INFO
    }

    public record Change(
        Severity severity,
        String code,
        String target,
        String field,
        Object before,
        Object after,
        String message
    ) {
        public Change {
            Objects.requireNonNull(severity, "severity");
            Objects.requireNonNull(code, "code");
            Objects.requireNonNull(target, "target");
            Objects.requireNonNull(field, "field");
            Objects.requireNonNull(message, "message");
        }

        public Map<String, Object> toMap() {
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("severity", severity.name());
            map.put("code", code);
            map.put("target", target);
            map.put("field", field);
            map.put("before", before);
            map.put("after", after);
            map.put("message", message);
            return Collections.unmodifiableMap(map);
        }
    }

    private final String baseName;
    private final String targetName;
    private final String baseDigest;
    private final String targetDigest;
    private final List<String> addedTools;
    private final List<String> removedTools;
    private final List<String> modifiedTools;
    private final List<Change> changes;

    private PolicyBundleDiff(
        String baseName,
        String targetName,
        String baseDigest,
        String targetDigest,
        List<String> addedTools,
        List<String> removedTools,
        List<String> modifiedTools,
        List<Change> changes
    ) {
        this.baseName = baseName;
        this.targetName = targetName;
        this.baseDigest = baseDigest;
        this.targetDigest = targetDigest;
        this.addedTools = List.copyOf(addedTools);
        this.removedTools = List.copyOf(removedTools);
        this.modifiedTools = List.copyOf(modifiedTools);
        this.changes = List.copyOf(changes);
    }

    public static PolicyBundleDiff compare(ToolPolicyBundle base, ToolPolicyBundle target) {
        Objects.requireNonNull(base, "base");
        Objects.requireNonNull(target, "target");

        List<Change> changes = new ArrayList<>();
        if (!Objects.equals(base.name(), target.name())) {
            changes.add(new Change(
                Severity.INFO,
                "BUNDLE_NAME_CHANGED",
                TARGET_BUNDLE,
                "name",
                base.name(),
                target.name(),
                "Bundle name changed (" + labelName(base.name()) + " -> " + labelName(target.name()) + ")"
            ));
        }

        compareDefaults(base.defaults(), target.defaults(), changes);

        TreeMap<String, ToolPolicy> baseByName = new TreeMap<>();
        for (ToolPolicy policy : base.policies()) {
            baseByName.put(policy.name(), policy);
        }
        TreeMap<String, ToolPolicy> targetByName = new TreeMap<>();
        for (ToolPolicy policy : target.policies()) {
            targetByName.put(policy.name(), policy);
        }

        TreeSet<String> allTools = new TreeSet<>(baseByName.keySet());
        allTools.addAll(targetByName.keySet());

        List<String> addedTools = new ArrayList<>();
        List<String> removedTools = new ArrayList<>();
        List<String> modifiedTools = new ArrayList<>();

        for (String toolName : allTools) {
            ToolPolicy before = baseByName.get(toolName);
            ToolPolicy after = targetByName.get(toolName);
            if (before == null) {
                addedTools.add(toolName);
                boolean relaxesSurface = after.accessLevel() == AccessLevel.MUTATING
                    || after.enforcementMode() == EnforcementMode.SHADOW;
                Severity severity = relaxesSurface ? Severity.RELAXATION : Severity.INFO;
                changes.add(new Change(
                    severity,
                    "TOOL_ADDED",
                    toolName,
                    "policy",
                    null,
                    toolSummaryMap(after),
                    "Tool '" + toolName + "' added (" + after.accessLevel().name()
                        + (after.enforcementMode() == null ? "" : ", enforcementMode=" + after.enforcementMode().name())
                        + ", requireApproval=" + after.requireApproval() + ")"
                ));
            } else if (after == null) {
                removedTools.add(toolName);
                changes.add(new Change(
                    Severity.TIGHTENING,
                    "TOOL_REMOVED",
                    toolName,
                    "policy",
                    toolSummaryMap(before),
                    null,
                    "Tool '" + toolName + "' removed (" + before.accessLevel().name() + ")"
                ));
            } else {
                int beforeCount = changes.size();
                compareToolPolicies(before, after, changes);
                if (changes.size() > beforeCount) {
                    modifiedTools.add(toolName);
                }
            }
        }

        return new PolicyBundleDiff(
            base.name(),
            target.name(),
            safeDigest(base),
            safeDigest(target),
            addedTools,
            removedTools,
            modifiedTools,
            changes
        );
    }

    public String baseName() {
        return baseName;
    }

    public String targetName() {
        return targetName;
    }

    public String baseDigest() {
        return baseDigest;
    }

    public String targetDigest() {
        return targetDigest;
    }

    public List<String> addedTools() {
        return addedTools;
    }

    public List<String> removedTools() {
        return removedTools;
    }

    public List<String> modifiedTools() {
        return modifiedTools;
    }

    public List<Change> changes() {
        return changes;
    }

    public List<Change> relaxations() {
        return changes.stream().filter(c -> c.severity() == Severity.RELAXATION).toList();
    }

    public List<Change> tightenings() {
        return changes.stream().filter(c -> c.severity() == Severity.TIGHTENING).toList();
    }

    public List<Change> infos() {
        return changes.stream().filter(c -> c.severity() == Severity.INFO).toList();
    }

    public boolean hasChanges() {
        return !changes.isEmpty();
    }

    public boolean hasRelaxations() {
        return changes.stream().anyMatch(c -> c.severity() == Severity.RELAXATION);
    }

    public Map<String, Object> toMap() {
        int relaxationCount = relaxations().size();
        int tighteningCount = tightenings().size();
        int infoCount = infos().size();

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("totalChanges", changes.size());
        summary.put("relaxations", relaxationCount);
        summary.put("tightenings", tighteningCount);
        summary.put("info", infoCount);
        summary.put("addedTools", addedTools);
        summary.put("removedTools", removedTools);
        summary.put("modifiedTools", modifiedTools);

        List<Map<String, Object>> serializedChanges = new ArrayList<>(changes.size());
        for (Change change : changes) {
            serializedChanges.add(change.toMap());
        }

        Map<String, Object> root = new LinkedHashMap<>();
        root.put("baseName", baseName);
        root.put("targetName", targetName);
        root.put("baseDigest", baseDigest);
        root.put("targetDigest", targetDigest);
        root.put("hasChanges", hasChanges());
        root.put("hasRelaxations", hasRelaxations());
        root.put("summary", Collections.unmodifiableMap(summary));
        root.put("changes", Collections.unmodifiableList(serializedChanges));
        return Collections.unmodifiableMap(root);
    }

    public String toJson() {
        return CanonicalJson.stringifySorted(toMap());
    }

    public String toText() {
        String status = statusLabel();
        StringBuilder sb = new StringBuilder();
        sb.append("Policy Bundle Diff: ")
            .append(labelName(baseName)).append(" (").append(shortDigest(baseDigest)).append(") -> ")
            .append(labelName(targetName)).append(" (").append(shortDigest(targetDigest)).append(")\n");
        sb.append("Status: ").append(status).append('\n');
        sb.append("Summary: total=").append(changes.size())
            .append(" relaxations=").append(relaxations().size())
            .append(" tightenings=").append(tightenings().size())
            .append(" info=").append(infos().size())
            .append(" addedTools=").append(addedTools.size())
            .append(" removedTools=").append(removedTools.size())
            .append(" modifiedTools=").append(modifiedTools.size())
            .append('\n');
        if (!changes.isEmpty()) {
            sb.append("Changes:\n");
            for (Change change : changes) {
                sb.append("  - [").append(change.severity().name()).append("] ")
                    .append(change.target()).append('.').append(change.field())
                    .append(" (").append(change.code()).append("): ")
                    .append(change.message()).append('\n');
            }
        }
        return sb.toString();
    }

    public String toMarkdown() {
        StringBuilder sb = new StringBuilder();
        sb.append("## ToolGuard Policy Bundle Diff\n\n");
        sb.append("- **Base**: `").append(escapeInline(labelName(baseName)))
            .append("` (`").append(shortDigest(baseDigest)).append("`)\n");
        sb.append("- **Target**: `").append(escapeInline(labelName(targetName)))
            .append("` (`").append(shortDigest(targetDigest)).append("`)\n");
        sb.append("- **Status**: **").append(statusLabel()).append("**\n");
        sb.append("- **Changes**: ").append(changes.size())
            .append(" total (Relaxations: ").append(relaxations().size())
            .append(", Tightenings: ").append(tightenings().size())
            .append(", Info: ").append(infos().size()).append(")\n");
        sb.append("- **Tools**: Added: ").append(addedTools.size())
            .append(", Removed: ").append(removedTools.size())
            .append(", Modified: ").append(modifiedTools.size()).append('\n');

        if (changes.isEmpty()) {
            sb.append("\n_No policy differences detected._\n");
            return sb.toString();
        }

        sb.append("\n| Severity | Target | Field | Code | Detail |\n");
        sb.append("|---|---|---|---|---|\n");
        for (Change change : changes) {
            String severityCell = change.severity() == Severity.RELAXATION
                ? "**RELAXATION**"
                : change.severity().name();
            sb.append("| ").append(severityCell)
                .append(" | `").append(escapeCell(change.target())).append("`")
                .append(" | `").append(escapeCell(change.field())).append("`")
                .append(" | `").append(escapeCell(change.code())).append("`")
                .append(" | ").append(escapeCell(change.message()))
                .append(" |\n");
        }
        return sb.toString();
    }

    private String statusLabel() {
        if (!hasChanges()) {
            return "NO CHANGES";
        }
        return hasRelaxations() ? "RELAXATIONS DETECTED" : "SAFE (no relaxations)";
    }

    private static void compareDefaults(
        ToolPolicyBundle.SessionDefaults before,
        ToolPolicyBundle.SessionDefaults after,
        List<Change> changes
    ) {
        AccessLevel beforeAccess = before == null ? null : before.maxAccessLevel();
        AccessLevel afterAccess = after == null ? null : after.maxAccessLevel();
        if (beforeAccess != afterAccess) {
            boolean relaxed = accessStrictness(afterAccess) < accessStrictness(beforeAccess);
            changes.add(new Change(
                relaxed ? Severity.RELAXATION : Severity.TIGHTENING,
                relaxed ? "DEFAULTS_ACCESS_LEVEL_RELAXED" : "DEFAULTS_ACCESS_LEVEL_TIGHTENED",
                TARGET_DEFAULTS,
                "maxAccessLevel",
                beforeAccess == null ? null : beforeAccess.name(),
                afterAccess == null ? null : afterAccess.name(),
                "Session default maxAccessLevel changed (" + valueLabel(beforeAccess) + " -> " + valueLabel(afterAccess) + ")"
            ));
        }

        Integer beforeCalls = before == null ? null : before.maxTotalCalls();
        Integer afterCalls = after == null ? null : after.maxTotalCalls();
        if (!Objects.equals(beforeCalls, afterCalls)) {
            boolean relaxed = isOptionalUpperBoundRelaxed(
                beforeCalls == null ? null : beforeCalls.longValue(),
                afterCalls == null ? null : afterCalls.longValue()
            );
            changes.add(new Change(
                relaxed ? Severity.RELAXATION : Severity.TIGHTENING,
                relaxed ? "DEFAULTS_MAX_TOTAL_CALLS_RELAXED" : "DEFAULTS_MAX_TOTAL_CALLS_TIGHTENED",
                TARGET_DEFAULTS,
                "maxTotalCalls",
                beforeCalls,
                afterCalls,
                "Session default maxTotalCalls changed (" + valueLabel(beforeCalls) + " -> " + valueLabel(afterCalls) + ")"
            ));
        }

        Long beforeTimeout = (before == null || before.sessionTimeout() == null) ? null : before.sessionTimeout().toMillis();
        Long afterTimeout = (after == null || after.sessionTimeout() == null) ? null : after.sessionTimeout().toMillis();
        if (!Objects.equals(beforeTimeout, afterTimeout)) {
            boolean relaxed = isOptionalUpperBoundRelaxed(beforeTimeout, afterTimeout);
            changes.add(new Change(
                relaxed ? Severity.RELAXATION : Severity.TIGHTENING,
                relaxed ? "DEFAULTS_SESSION_TIMEOUT_RELAXED" : "DEFAULTS_SESSION_TIMEOUT_TIGHTENED",
                TARGET_DEFAULTS,
                "sessionTimeoutMs",
                beforeTimeout,
                afterTimeout,
                "Session default sessionTimeoutMs changed (" + valueLabel(beforeTimeout) + " -> " + valueLabel(afterTimeout) + ")"
            ));
        }

        EnforcementMode beforeMode = before == null ? null : before.enforcementMode();
        EnforcementMode afterMode = after == null ? null : after.enforcementMode();
        if (beforeMode != afterMode) {
            boolean relaxed = enforcementStrictness(afterMode) < enforcementStrictness(beforeMode);
            changes.add(new Change(
                relaxed ? Severity.RELAXATION : Severity.TIGHTENING,
                relaxed ? "DEFAULTS_ENFORCEMENT_MODE_RELAXED" : "DEFAULTS_ENFORCEMENT_MODE_TIGHTENED",
                TARGET_DEFAULTS,
                "enforcementMode",
                beforeMode == null ? null : beforeMode.name(),
                afterMode == null ? null : afterMode.name(),
                "Session default enforcementMode changed (" + valueLabel(beforeMode) + " -> " + valueLabel(afterMode) + ")"
            ));
        }
    }

    private static void compareToolPolicies(ToolPolicy before, ToolPolicy after, List<Change> changes) {
        String tool = before.name();

        if (before.accessLevel() != after.accessLevel()) {
            boolean escalated = after.accessLevel() == AccessLevel.MUTATING;
            changes.add(new Change(
                escalated ? Severity.RELAXATION : Severity.TIGHTENING,
                escalated ? "ACCESS_LEVEL_ESCALATED" : "ACCESS_LEVEL_RESTRICTED",
                tool,
                "accessLevel",
                before.accessLevel().name(),
                after.accessLevel().name(),
                "Tool '" + tool + "' accessLevel changed (" + before.accessLevel().name() + " -> " + after.accessLevel().name() + ")"
            ));
        }

        if (before.enforcementMode() != after.enforcementMode()) {
            boolean relaxed = enforcementStrictness(after.enforcementMode()) < enforcementStrictness(before.enforcementMode());
            changes.add(new Change(
                relaxed ? Severity.RELAXATION : Severity.TIGHTENING,
                relaxed ? "ENFORCEMENT_MODE_RELAXED" : "ENFORCEMENT_MODE_TIGHTENED",
                tool,
                "enforcementMode",
                before.enforcementMode() == null ? null : before.enforcementMode().name(),
                after.enforcementMode() == null ? null : after.enforcementMode().name(),
                "Tool '" + tool + "' enforcementMode changed ("
                    + valueLabel(before.enforcementMode()) + " -> " + valueLabel(after.enforcementMode()) + ")"
            ));
        }

        if (before.maxCalls() != after.maxCalls()) {
            boolean increased = after.maxCalls() > before.maxCalls();
            changes.add(new Change(
                increased ? Severity.RELAXATION : Severity.TIGHTENING,
                increased ? "MAX_CALLS_INCREASED" : "MAX_CALLS_DECREASED",
                tool,
                "maxCalls",
                before.maxCalls(),
                after.maxCalls(),
                "Tool '" + tool + "' maxCalls changed (" + before.maxCalls() + " -> " + after.maxCalls() + ")"
            ));
        }

        if (before.requireApproval() != after.requireApproval()) {
            boolean disabled = !after.requireApproval();
            changes.add(new Change(
                disabled ? Severity.RELAXATION : Severity.TIGHTENING,
                disabled ? "APPROVAL_DISABLED" : "APPROVAL_ENABLED",
                tool,
                "requireApproval",
                before.requireApproval(),
                after.requireApproval(),
                "Tool '" + tool + "' " + (disabled ? "disabled" : "enabled")
                    + " HITL approval requirement (" + before.requireApproval() + " -> " + after.requireApproval() + ")"
            ));
        }

        if (before.requireIdempotencyKey() != after.requireIdempotencyKey()) {
            boolean disabled = !after.requireIdempotencyKey();
            changes.add(new Change(
                disabled ? Severity.RELAXATION : Severity.TIGHTENING,
                disabled ? "IDEMPOTENCY_DISABLED" : "IDEMPOTENCY_ENABLED",
                tool,
                "requireIdempotencyKey",
                before.requireIdempotencyKey(),
                after.requireIdempotencyKey(),
                "Tool '" + tool + "' " + (disabled ? "disabled" : "enabled")
                    + " idempotency key requirement (" + before.requireIdempotencyKey() + " -> " + after.requireIdempotencyKey() + ")"
            ));
        }

        compareStringSet(
            tool,
            "boundParameters",
            before.boundParameters(),
            after.boundParameters(),
            "BOUND_PARAMETERS_REMOVED",
            "BOUND_PARAMETERS_ADDED",
            "host-bound parameter(s)",
            changes
        );

        compareStringSet(
            tool,
            "requires",
            before.requires(),
            after.requires(),
            "PREREQUISITES_REMOVED",
            "PREREQUISITES_ADDED",
            "prerequisite tool(s)",
            changes
        );

        Long beforeTimeout = before.executionTimeout() == null ? null : before.executionTimeout().toMillis();
        Long afterTimeout = after.executionTimeout() == null ? null : after.executionTimeout().toMillis();
        if (!Objects.equals(beforeTimeout, afterTimeout)) {
            boolean relaxed = isOptionalUpperBoundRelaxed(beforeTimeout, afterTimeout);
            changes.add(new Change(
                relaxed ? Severity.RELAXATION : Severity.TIGHTENING,
                relaxed ? "EXECUTION_TIMEOUT_RELAXED" : "EXECUTION_TIMEOUT_TIGHTENED",
                tool,
                "executionTimeoutMs",
                beforeTimeout,
                afterTimeout,
                "Tool '" + tool + "' executionTimeoutMs changed (" + valueLabel(beforeTimeout) + " -> " + valueLabel(afterTimeout) + ")"
            ));
        }

        compareRateLimit(tool, before.rateLimit(), after.rateLimit(), changes);
        compareCircuitBreaker(tool, before.circuitBreaker(), after.circuitBreaker(), changes);
        compareDenyRules(tool, before.denyRules(), after.denyRules(), changes);

        if (!before.evidencePrefix().equals(after.evidencePrefix())) {
            changes.add(new Change(
                Severity.INFO,
                "EVIDENCE_PREFIX_CHANGED",
                tool,
                "evidencePrefix",
                before.evidencePrefix(),
                after.evidencePrefix(),
                "Tool '" + tool + "' evidencePrefix changed (" + before.evidencePrefix() + " -> " + after.evidencePrefix() + ")"
            ));
        }
    }

    private static void compareStringSet(
        String tool,
        String field,
        Set<String> before,
        Set<String> after,
        String removedCode,
        String addedCode,
        String noun,
        List<Change> changes
    ) {
        TreeSet<String> removed = new TreeSet<>(before);
        removed.removeAll(after);
        if (!removed.isEmpty()) {
            changes.add(new Change(
                Severity.RELAXATION,
                removedCode,
                tool,
                field,
                List.copyOf(new TreeSet<>(before)),
                List.copyOf(new TreeSet<>(after)),
                "Tool '" + tool + "' removed " + noun + ": " + String.join(", ", removed)
            ));
        }

        TreeSet<String> added = new TreeSet<>(after);
        added.removeAll(before);
        if (!added.isEmpty()) {
            changes.add(new Change(
                Severity.TIGHTENING,
                addedCode,
                tool,
                field,
                List.copyOf(new TreeSet<>(before)),
                List.copyOf(new TreeSet<>(after)),
                "Tool '" + tool + "' added " + noun + ": " + String.join(", ", added)
            ));
        }
    }

    private static void compareRateLimit(
        String tool,
        RateLimitPolicy before,
        RateLimitPolicy after,
        List<Change> changes
    ) {
        if (Objects.equals(before, after)) {
            return;
        }
        Map<String, Object> beforeMap = rateLimitMap(before);
        Map<String, Object> afterMap = rateLimitMap(after);
        if (before != null && after == null) {
            changes.add(new Change(
                Severity.RELAXATION,
                "RATE_LIMIT_REMOVED",
                tool,
                "rateLimit",
                beforeMap,
                null,
                "Tool '" + tool + "' removed rate limit (" + formatRateLimit(before) + " -> null)"
            ));
            return;
        }
        if (before == null) {
            changes.add(new Change(
                Severity.TIGHTENING,
                "RATE_LIMIT_ADDED",
                tool,
                "rateLimit",
                null,
                afterMap,
                "Tool '" + tool + "' added rate limit (null -> " + formatRateLimit(after) + ")"
            ));
            return;
        }
        BigInteger afterRateLhs = BigInteger.valueOf(after.maxCalls())
            .multiply(BigInteger.valueOf(before.window().toMillis()));
        BigInteger beforeRateRhs = BigInteger.valueOf(before.maxCalls())
            .multiply(BigInteger.valueOf(after.window().toMillis()));
        boolean relaxed = afterRateLhs.compareTo(beforeRateRhs) > 0 || after.maxCalls() > before.maxCalls();
        changes.add(new Change(
            relaxed ? Severity.RELAXATION : Severity.TIGHTENING,
            relaxed ? "RATE_LIMIT_RELAXED" : "RATE_LIMIT_TIGHTENED",
            tool,
            "rateLimit",
            beforeMap,
            afterMap,
            "Tool '" + tool + "' rate limit changed (" + formatRateLimit(before) + " -> " + formatRateLimit(after) + ")"
        ));
    }

    private static void compareCircuitBreaker(
        String tool,
        CircuitBreakerPolicy before,
        CircuitBreakerPolicy after,
        List<Change> changes
    ) {
        if (Objects.equals(before, after)) {
            return;
        }
        Map<String, Object> beforeMap = circuitBreakerMap(before);
        Map<String, Object> afterMap = circuitBreakerMap(after);
        if (before != null && after == null) {
            changes.add(new Change(
                Severity.RELAXATION,
                "CIRCUIT_BREAKER_REMOVED",
                tool,
                "circuitBreaker",
                beforeMap,
                null,
                "Tool '" + tool + "' removed circuit breaker (" + formatCircuitBreaker(before) + " -> null)"
            ));
            return;
        }
        if (before == null) {
            changes.add(new Change(
                Severity.TIGHTENING,
                "CIRCUIT_BREAKER_ADDED",
                tool,
                "circuitBreaker",
                null,
                afterMap,
                "Tool '" + tool + "' added circuit breaker (null -> " + formatCircuitBreaker(after) + ")"
            ));
            return;
        }
        boolean relaxed = after.failureThreshold() > before.failureThreshold()
            || after.openDuration().toMillis() < before.openDuration().toMillis();
        changes.add(new Change(
            relaxed ? Severity.RELAXATION : Severity.TIGHTENING,
            relaxed ? "CIRCUIT_BREAKER_RELAXED" : "CIRCUIT_BREAKER_TIGHTENED",
            tool,
            "circuitBreaker",
            beforeMap,
            afterMap,
            "Tool '" + tool + "' circuit breaker changed ("
                + formatCircuitBreaker(before) + " -> " + formatCircuitBreaker(after) + ")"
        ));
    }

    private static void compareDenyRules(
        String tool,
        List<DenyRule> beforeRules,
        List<DenyRule> afterRules,
        List<Change> changes
    ) {
        RuleSummary before = summarizeRules(beforeRules);
        RuleSummary after = summarizeRules(afterRules);

        compareStringSet(
            tool,
            "denyRules.FORBID_KEYS",
            before.forbidKeys,
            after.forbidKeys,
            "FORBID_KEYS_REMOVED",
            "FORBID_KEYS_ADDED",
            "forbidden argument key(s)",
            changes
        );

        if (before.allowedKeys != null && after.allowedKeys == null) {
            changes.add(new Change(
                Severity.RELAXATION,
                "ALLOWED_KEYS_REMOVED",
                tool,
                "denyRules.ALLOWED_KEYS",
                List.copyOf(before.allowedKeys),
                null,
                "Tool '" + tool + "' removed ALLOWED_KEYS allowlist"
            ));
        } else if (before.allowedKeys == null && after.allowedKeys != null) {
            changes.add(new Change(
                Severity.TIGHTENING,
                "ALLOWED_KEYS_ADDED",
                tool,
                "denyRules.ALLOWED_KEYS",
                null,
                List.copyOf(after.allowedKeys),
                "Tool '" + tool + "' added ALLOWED_KEYS allowlist: " + String.join(", ", after.allowedKeys)
            ));
        } else if (before.allowedKeys != null && !before.allowedKeys.equals(after.allowedKeys)) {
            TreeSet<String> expanded = new TreeSet<>(after.allowedKeys);
            expanded.removeAll(before.allowedKeys);
            if (!expanded.isEmpty()) {
                changes.add(new Change(
                    Severity.RELAXATION,
                    "ALLOWED_KEYS_EXPANDED",
                    tool,
                    "denyRules.ALLOWED_KEYS",
                    List.copyOf(before.allowedKeys),
                    List.copyOf(after.allowedKeys),
                    "Tool '" + tool + "' expanded ALLOWED_KEYS allowlist: " + String.join(", ", expanded)
                ));
            }
            TreeSet<String> restricted = new TreeSet<>(before.allowedKeys);
            restricted.removeAll(after.allowedKeys);
            if (!restricted.isEmpty()) {
                changes.add(new Change(
                    Severity.TIGHTENING,
                    "ALLOWED_KEYS_RESTRICTED",
                    tool,
                    "denyRules.ALLOWED_KEYS",
                    List.copyOf(before.allowedKeys),
                    List.copyOf(after.allowedKeys),
                    "Tool '" + tool + "' restricted ALLOWED_KEYS allowlist: " + String.join(", ", restricted)
                ));
            }
        }

        TreeSet<String> rangeKeys = new TreeSet<>(before.integerRanges.keySet());
        rangeKeys.addAll(after.integerRanges.keySet());
        for (String key : rangeKeys) {
            long[] prev = before.integerRanges.get(key);
            long[] next = after.integerRanges.get(key);
            String field = "denyRules.INTEGER_RANGE." + key;
            if (prev != null && next == null) {
                changes.add(new Change(
                    Severity.RELAXATION,
                    "INTEGER_RANGE_REMOVED",
                    tool,
                    field,
                    rangeMap(prev),
                    null,
                    "Tool '" + tool + "' removed integer range on '" + key + "' ([" + prev[0] + ", " + prev[1] + "] -> null)"
                ));
            } else if (prev == null) {
                changes.add(new Change(
                    Severity.TIGHTENING,
                    "INTEGER_RANGE_ADDED",
                    tool,
                    field,
                    null,
                    rangeMap(next),
                    "Tool '" + tool + "' added integer range on '" + key + "' (null -> [" + next[0] + ", " + next[1] + "])"
                ));
            } else if (prev[0] != next[0] || prev[1] != next[1]) {
                boolean prevEmpty = prev[0] > prev[1];
                boolean nextEmpty = next[0] > next[1];
                if (prevEmpty && nextEmpty) {
                    continue;
                }
                boolean widened = prevEmpty || (!nextEmpty && (next[0] < prev[0] || next[1] > prev[1]));
                changes.add(new Change(
                    widened ? Severity.RELAXATION : Severity.TIGHTENING,
                    widened ? "INTEGER_RANGE_WIDENED" : "INTEGER_RANGE_NARROWED",
                    tool,
                    field,
                    rangeMap(prev),
                    rangeMap(next),
                    "Tool '" + tool + "' integer range on '" + key + "' changed ([" + prev[0] + ", " + prev[1]
                        + "] -> [" + next[0] + ", " + next[1] + "])"
                ));
            }
        }

        TreeSet<PatternKey> allPatterns = new TreeSet<>(before.patterns.keySet());
        allPatterns.addAll(after.patterns.keySet());
        for (PatternKey pk : allPatterns) {
            String prevReason = before.patterns.get(pk);
            String nextReason = after.patterns.get(pk);
            String field = "denyRules.FORBID_VALUE_PATTERN." + pk.key;
            if (prevReason != null && nextReason == null) {
                changes.add(new Change(
                    Severity.RELAXATION,
                    "FORBID_PATTERN_REMOVED",
                    tool,
                    field,
                    pk.pattern,
                    null,
                    "Tool '" + tool + "' removed forbidden value pattern on '" + pk.key + "': " + pk.pattern
                ));
            } else if (prevReason == null) {
                changes.add(new Change(
                    Severity.TIGHTENING,
                    "FORBID_PATTERN_ADDED",
                    tool,
                    field,
                    null,
                    pk.pattern,
                    "Tool '" + tool + "' added forbidden value pattern on '" + pk.key + "': " + pk.pattern
                ));
            } else if (!prevReason.equals(nextReason)) {
                changes.add(new Change(
                    Severity.INFO,
                    "FORBID_PATTERN_REASON_CHANGED",
                    tool,
                    field,
                    prevReason,
                    nextReason,
                    "Tool '" + tool + "' updated denial reason for pattern '" + pk.pattern + "' on '" + pk.key + "'"
                ));
            }
        }

        if ((!before.customRules.isEmpty() || !after.customRules.isEmpty())
            && !before.customRules.equals(after.customRules)) {
            changes.add(new Change(
                Severity.RELAXATION,
                "CUSTOM_DENY_RULE_CHANGED",
                tool,
                "denyRules.custom",
                before.customRules.size(),
                after.customRules.size(),
                "Tool '" + tool + "' changed non-declarative custom DenyRule(s) ("
                    + before.customRules.size() + " -> " + after.customRules.size()
                    + "); safety preservation cannot be proven statically"
            ));
        }
    }

    private record PatternKey(String key, String pattern) implements Comparable<PatternKey> {
        @Override
        public int compareTo(PatternKey other) {
            int byKey = key.compareTo(other.key);
            return byKey != 0 ? byKey : pattern.compareTo(other.pattern);
        }
    }

    private static final class RuleSummary {
        final TreeSet<String> forbidKeys = new TreeSet<>();
        TreeSet<String> allowedKeys;
        final TreeMap<String, long[]> integerRanges = new TreeMap<>();
        final TreeMap<PatternKey, String> patterns = new TreeMap<>();
        final List<DenyRule> customRules = new ArrayList<>();
    }

    private static RuleSummary summarizeRules(List<DenyRule> rules) {
        RuleSummary summary = new RuleSummary();
        for (DenyRule rule : rules) {
            if (rule instanceof DeclarativeDenyRule.ForbidKeys fk) {
                summary.forbidKeys.addAll(fk.keys());
            } else if (rule instanceof DeclarativeDenyRule.AllowedKeys ak) {
                if (summary.allowedKeys == null) {
                    summary.allowedKeys = new TreeSet<>(ak.keys());
                } else {
                    summary.allowedKeys.retainAll(ak.keys());
                }
            } else if (rule instanceof DeclarativeDenyRule.IntegerRange ir) {
                long[] existing = summary.integerRanges.get(ir.key());
                if (existing == null) {
                    summary.integerRanges.put(ir.key(), new long[] {ir.min(), ir.max()});
                } else {
                    existing[0] = Math.max(existing[0], ir.min());
                    existing[1] = Math.min(existing[1], ir.max());
                }
            } else if (rule instanceof DeclarativeDenyRule.ForbidValuePattern fvp) {
                summary.patterns.put(new PatternKey(fvp.key(), fvp.pattern()), fvp.reason());
            } else {
                summary.customRules.add(rule);
            }
        }
        return summary;
    }

    private static int accessStrictness(AccessLevel level) {
        if (level == AccessLevel.READ_ONLY) {
            return 2;
        }
        if (level == null) {
            return 1;
        }
        return 0;
    }

    private static int enforcementStrictness(EnforcementMode mode) {
        if (mode == EnforcementMode.ENFORCE) {
            return 2;
        }
        if (mode == null) {
            return 1;
        }
        return 0;
    }

    private static boolean isOptionalUpperBoundRelaxed(Long before, Long after) {
        if (before != null && after == null) {
            return true;
        }
        if (before == null) {
            return false;
        }
        return after > before;
    }

    private static Map<String, Object> toolSummaryMap(ToolPolicy policy) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("accessLevel", policy.accessLevel().name());
        map.put("requireApproval", policy.requireApproval());
        map.put("enforcementMode", policy.enforcementMode() == null ? null : policy.enforcementMode().name());
        return Collections.unmodifiableMap(map);
    }

    private static Map<String, Object> rateLimitMap(RateLimitPolicy policy) {
        if (policy == null) {
            return null;
        }
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("maxCalls", policy.maxCalls());
        map.put("windowMs", policy.window().toMillis());
        return Collections.unmodifiableMap(map);
    }

    private static Map<String, Object> circuitBreakerMap(CircuitBreakerPolicy policy) {
        if (policy == null) {
            return null;
        }
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("failureThreshold", policy.failureThreshold());
        map.put("openDurationMs", policy.openDuration().toMillis());
        return Collections.unmodifiableMap(map);
    }

    private static Map<String, Object> rangeMap(long[] range) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("min", range[0]);
        map.put("max", range[1]);
        return Collections.unmodifiableMap(map);
    }

    private static String formatRateLimit(RateLimitPolicy policy) {
        return policy.maxCalls() + "/" + policy.window().toMillis() + "ms";
    }

    private static String formatCircuitBreaker(CircuitBreakerPolicy policy) {
        return "threshold=" + policy.failureThreshold() + ", open=" + policy.openDuration().toMillis() + "ms";
    }

    private static String safeDigest(ToolPolicyBundle bundle) {
        try {
            return bundle.toCanonicalDigest();
        } catch (IllegalStateException nonSerializable) {
            return null;
        }
    }

    private static String shortDigest(String digest) {
        if (digest == null) {
            return "<non-serializable>";
        }
        return digest.length() > 12 ? digest.substring(0, 12) : digest;
    }

    private static String labelName(String name) {
        return name == null ? "<unnamed>" : name;
    }

    private static String valueLabel(Object value) {
        return value == null ? "null" : String.valueOf(value);
    }

    private static String escapeCell(String value) {
        return value.replace("|", "\\|").replace("\n", " ").replace("\r", " ");
    }

    private static String escapeInline(String value) {
        return value.replace("`", "'").replace("\n", " ");
    }
}
