package io.github.msbtff.toolguard.spring;

import io.github.msbtff.toolguard.core.ApprovalGate;
import io.github.msbtff.toolguard.core.ApprovalTicket;
import io.github.msbtff.toolguard.core.ManageableApprovalGate;
import io.github.msbtff.toolguard.core.ToolCircuitBreaker;
import io.github.msbtff.toolguard.core.ToolExecutionStore;
import io.github.msbtff.toolguard.core.ToolPolicyBundle;
import io.github.msbtff.toolguard.core.ToolRateLimiter;
import io.github.msbtff.toolguard.core.ToolResultSanitizer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;
import org.springframework.boot.actuate.endpoint.annotation.Selector;
import org.springframework.boot.actuate.endpoint.annotation.WriteOperation;

/**
 * Optional Spring Boot Actuator endpoint ({@code /actuator/toolguard}) exposing live guardrail
 * runtime configuration, loaded {@link ToolPolicyBundle} digest, HITL pending approval ticket
 * management ({@code approve} / {@code reject} / {@code revoke}), and on-demand retention purging.
 */
@Endpoint(id = "toolguard")
public class ToolGuardActuatorEndpoint {
    private static final long DEFAULT_GRANT_TTL_SECONDS = 300L;

    private final ToolGuardProperties properties;
    private final ToolExecutionStore executionStore;
    private final ApprovalGate approvalGate;
    private final ToolRateLimiter rateLimiter;
    private final ToolCircuitBreaker circuitBreaker;
    private final ToolGuardRetentionCleaner retentionCleaner;
    private final @Nullable ToolPolicyBundle policyBundle;
    private final ToolResultSanitizer resultSanitizer;

    public ToolGuardActuatorEndpoint(
        ToolGuardProperties properties,
        ToolExecutionStore executionStore,
        ApprovalGate approvalGate,
        ToolRateLimiter rateLimiter,
        ToolCircuitBreaker circuitBreaker,
        ToolGuardRetentionCleaner retentionCleaner,
        @Nullable ToolPolicyBundle policyBundle
    ) {
        this(
            properties,
            executionStore,
            approvalGate,
            rateLimiter,
            circuitBreaker,
            retentionCleaner,
            policyBundle,
            ToolResultSanitizer.NOOP
        );
    }

    public ToolGuardActuatorEndpoint(
        ToolGuardProperties properties,
        ToolExecutionStore executionStore,
        ApprovalGate approvalGate,
        ToolRateLimiter rateLimiter,
        ToolCircuitBreaker circuitBreaker,
        ToolGuardRetentionCleaner retentionCleaner,
        @Nullable ToolPolicyBundle policyBundle,
        ToolResultSanitizer resultSanitizer
    ) {
        this.properties = Objects.requireNonNull(properties, "properties");
        this.executionStore = Objects.requireNonNull(executionStore, "executionStore");
        this.approvalGate = Objects.requireNonNull(approvalGate, "approvalGate");
        this.rateLimiter = Objects.requireNonNull(rateLimiter, "rateLimiter");
        this.circuitBreaker = Objects.requireNonNull(circuitBreaker, "circuitBreaker");
        this.retentionCleaner = Objects.requireNonNull(retentionCleaner, "retentionCleaner");
        this.policyBundle = policyBundle;
        this.resultSanitizer = Objects.requireNonNull(resultSanitizer, "resultSanitizer");
    }

    @ReadOperation
    public Map<String, Object> summary() {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("enabled", properties.isEnabled());
        root.put("defaultAccessLevel", properties.getDefaultAccessLevel().name());
        root.put("defaultEnforcementMode", properties.getDefaultEnforcementMode().name());
        root.put("defaultMaxTotalCalls", properties.getDefaultMaxTotalCalls());

        Map<String, Object> store = new LinkedHashMap<>();
        store.put("type", properties.getStore().getType().name());
        store.put("implementation", executionStore.getClass().getSimpleName());
        root.put("store", Collections.unmodifiableMap(store));

        boolean manageable = approvalGate instanceof ManageableApprovalGate;
        int pendingCount = manageable ? ((ManageableApprovalGate) approvalGate).listPending(null).size() : 0;
        Map<String, Object> approval = new LinkedHashMap<>();
        approval.put("type", properties.getApproval().getType().name());
        approval.put("implementation", approvalGate.getClass().getSimpleName());
        approval.put("manageable", manageable);
        approval.put("pendingTicketCount", pendingCount);
        root.put("approval", Collections.unmodifiableMap(approval));

        Map<String, Object> resilience = new LinkedHashMap<>();
        resilience.put("type", properties.getResilience().getType().name());
        resilience.put("rateLimiter", rateLimiter.getClass().getSimpleName());
        resilience.put("circuitBreaker", circuitBreaker.getClass().getSimpleName());
        root.put("resilience", Collections.unmodifiableMap(resilience));

        Map<String, Object> retention = new LinkedHashMap<>();
        retention.put("enabled", properties.getRetention().isEnabled());
        retention.put("running", retentionCleaner.isRunning());
        root.put("retention", Collections.unmodifiableMap(retention));

        Map<String, Object> sanitizer = new LinkedHashMap<>();
        sanitizer.put("active", !resultSanitizer.isNoop());
        sanitizer.put("maxStringLength", resultSanitizer.maxStringLength());
        sanitizer.put("maxCollectionItems", resultSanitizer.maxCollectionItems());
        root.put("resultSanitizer", Collections.unmodifiableMap(sanitizer));

        if (policyBundle != null) {
            Map<String, Object> bundle = new LinkedHashMap<>();
            bundle.put("bundleVersion", policyBundle.bundleVersion());
            bundle.put("name", policyBundle.name());
            bundle.put("policyCount", policyBundle.policies().size());
            bundle.put("policyNames", List.copyOf(policyBundle.policyNames()));
            bundle.put("canonicalDigest", policyBundle.toCanonicalDigest());
            root.put("policyBundle", Collections.unmodifiableMap(bundle));
        } else {
            root.put("policyBundle", null);
        }
        return Collections.unmodifiableMap(root);
    }

    @ReadOperation
    public Map<String, Object> section(@Selector String section) {
        Objects.requireNonNull(section, "section");
        return switch (section) {
            case "approvals" -> readApprovals();
            case "bundle" -> readBundle();
            default -> throw new IllegalArgumentException(
                "Unsupported toolguard actuator section '" + section + "'; supported: approvals, bundle"
            );
        };
    }

    @WriteOperation
    public Map<String, Object> manage(
        @Selector String action,
        @Nullable String approvalId,
        @Nullable String approver,
        @Nullable String reason,
        @Nullable Long grantTtlSeconds
    ) {
        Objects.requireNonNull(action, "action");
        return switch (action) {
            case "approve" -> approve(approvalId, approver, grantTtlSeconds);
            case "reject" -> reject(approvalId, approver, reason);
            case "revoke" -> revoke(approvalId);
            case "purge" -> purge();
            default -> throw new IllegalArgumentException(
                "Unsupported toolguard actuator action '" + action + "'; supported: approve, reject, revoke, purge"
            );
        };
    }

    private Map<String, Object> readApprovals() {
        Map<String, Object> result = new LinkedHashMap<>();
        if (!(approvalGate instanceof ManageableApprovalGate manageable)) {
            result.put("manageable", false);
            result.put("pendingTickets", List.of());
            return Collections.unmodifiableMap(result);
        }
        List<ApprovalTicket> pending = manageable.listPending(null);
        List<Map<String, Object>> serialized = new ArrayList<>(pending.size());
        for (ApprovalTicket ticket : pending) {
            serialized.add(serializeTicket(ticket));
        }
        result.put("manageable", true);
        result.put("pendingTickets", Collections.unmodifiableList(serialized));
        return Collections.unmodifiableMap(result);
    }

    private Map<String, Object> readBundle() {
        Map<String, Object> result = new LinkedHashMap<>();
        if (policyBundle == null) {
            result.put("loaded", false);
            return Collections.unmodifiableMap(result);
        }
        result.put("loaded", true);
        result.put("bundleVersion", policyBundle.bundleVersion());
        result.put("name", policyBundle.name());
        result.put("canonicalDigest", policyBundle.toCanonicalDigest());
        result.put("policies", policyBundle.toContractMap().get("policies"));
        return Collections.unmodifiableMap(result);
    }

    private Map<String, Object> approve(
        @Nullable String approvalId,
        @Nullable String approver,
        @Nullable Long grantTtlSeconds
    ) {
        ManageableApprovalGate manageable = requireManageableGate();
        String id = requireNonBlank(approvalId, "approvalId");
        String operator = requireNonBlank(approver, "approver");
        long ttl = grantTtlSeconds == null ? DEFAULT_GRANT_TTL_SECONDS : grantTtlSeconds;
        if (ttl < 1L) {
            throw new IllegalArgumentException("grantTtlSeconds must be >= 1");
        }
        return serializeTicket(manageable.approveTicket(id, operator, Duration.ofSeconds(ttl)));
    }

    private Map<String, Object> reject(
        @Nullable String approvalId,
        @Nullable String approver,
        @Nullable String reason
    ) {
        ManageableApprovalGate manageable = requireManageableGate();
        String id = requireNonBlank(approvalId, "approvalId");
        String operator = requireNonBlank(approver, "approver");
        return serializeTicket(manageable.rejectTicket(id, operator, reason == null ? "" : reason));
    }

    private Map<String, Object> revoke(@Nullable String approvalId) {
        ManageableApprovalGate manageable = requireManageableGate();
        String id = requireNonBlank(approvalId, "approvalId");
        boolean revoked = manageable.revoke(id);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("approvalId", id);
        result.put("revoked", revoked);
        return Collections.unmodifiableMap(result);
    }

    private Map<String, Object> purge() {
        ToolGuardRetentionCleaner.PurgeResult purged = retentionCleaner.purgeExpired();
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("purgedExecutions", purged.purgedExecutions());
        result.put("purgedApprovals", purged.purgedApprovals());
        result.put("executionCutoff", purged.executionCutoff() == null ? null : purged.executionCutoff().toString());
        result.put("approvalCutoff", purged.approvalCutoff() == null ? null : purged.approvalCutoff().toString());
        return Collections.unmodifiableMap(result);
    }

    private ManageableApprovalGate requireManageableGate() {
        if (approvalGate instanceof ManageableApprovalGate manageable) {
            return manageable;
        }
        throw new IllegalStateException(
            "Configured ApprovalGate (" + approvalGate.getClass().getSimpleName() + ") does not support ticket management"
        );
    }

    private static String requireNonBlank(@Nullable String value, String name) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("Parameter '" + name + "' must not be blank");
        }
        return value;
    }

    private static Map<String, Object> serializeTicket(ApprovalTicket ticket) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("approvalId", ticket.approvalId());
        map.put("scopeKey", ticket.scopeKey());
        map.put("toolName", ticket.toolName());
        map.put("payloadDigest", ticket.payloadDigest());
        map.put("status", ticket.status().name());
        map.put("approver", ticket.approver());
        map.put("reason", ticket.reason());
        map.put("createdAt", ticket.createdAt().toString());
        map.put("expiresAt", ticket.expiresAt().toString());
        map.put("consumedRequestId", ticket.consumedRequestId());
        map.put("arguments", ticket.arguments());
        return Collections.unmodifiableMap(map);
    }
}
