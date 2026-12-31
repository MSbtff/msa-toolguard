package io.github.msbtff.toolguard.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.msbtff.toolguard.core.AccessLevel;
import io.github.msbtff.toolguard.core.ApprovalGate;
import io.github.msbtff.toolguard.core.ApprovalRequest;
import io.github.msbtff.toolguard.core.ApprovalTicket;
import io.github.msbtff.toolguard.core.CanonicalDigest;
import io.github.msbtff.toolguard.core.EnforcementMode;
import io.github.msbtff.toolguard.core.InMemoryApprovalGate;
import io.github.msbtff.toolguard.core.InMemoryToolCircuitBreaker;
import io.github.msbtff.toolguard.core.InMemoryToolExecutionStore;
import io.github.msbtff.toolguard.core.InMemoryToolRateLimiter;
import io.github.msbtff.toolguard.core.ToolPolicy;
import io.github.msbtff.toolguard.core.ToolPolicyBundle;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

@Tag("unit")
class ToolGuardActuatorEndpointUnitTest {

    @Test
    @SuppressWarnings("unchecked")
    void exposesSummaryBundleAndFullHitlApprovalAndPurgeOperations() {
        Clock clock = Clock.fixed(Instant.parse("2026-12-15T10:00:00Z"), ZoneOffset.UTC);
        ToolGuardProperties props = new ToolGuardProperties();
        props.getApproval().setType(ToolGuardProperties.ApprovalType.IN_MEMORY);
        InMemoryToolExecutionStore store = new InMemoryToolExecutionStore();
        InMemoryApprovalGate gate = new InMemoryApprovalGate(100, Duration.ofMinutes(10), clock);
        InMemoryToolRateLimiter rateLimiter = new InMemoryToolRateLimiter(clock);
        InMemoryToolCircuitBreaker circuitBreaker = new InMemoryToolCircuitBreaker(clock);
        ToolGuardRetentionCleaner cleaner = new ToolGuardRetentionCleaner(
            store,
            gate,
            Duration.ofDays(7),
            Duration.ofSeconds(1),
            clock,
            err -> {}
        );
        ToolPolicyBundle bundle = ToolPolicyBundle.of(
            "ops-bundle",
            null,
            List.of(
                ToolPolicy.builder("refund_order")
                    .accessLevel(AccessLevel.MUTATING)
                    .requireApproval(true)
                    .enforcementMode(EnforcementMode.SHADOW)
                    .build()
            )
        );

        ApprovalTicket ticket1 = gate.requestApproval(
            new ApprovalRequest(
                "s-1",
                "acct-1",
                "refund_order",
                "req-1",
                CanonicalDigest.sha256(Map.of("amount", 100L, "token", "secret-val")),
                Map.of("amount", 100L, "token", "secret-val")
            ),
            Duration.ofMinutes(10)
        );
        ApprovalTicket ticket2 = gate.requestApproval(
            new ApprovalRequest(
                "s-2",
                "acct-1",
                "refund_order",
                "req-2",
                CanonicalDigest.sha256(Map.of("amount", 200L)),
                Map.of("amount", 200L)
            ),
            Duration.ofMinutes(10)
        );
        ApprovalTicket ticket3 = gate.requestApproval(
            new ApprovalRequest(
                "s-3",
                "acct-1",
                "refund_order",
                "req-3",
                CanonicalDigest.sha256(Map.of("amount", 300L)),
                Map.of("amount", 300L)
            ),
            Duration.ofMinutes(10)
        );

        ToolGuardActuatorEndpoint endpoint = new ToolGuardActuatorEndpoint(
            props,
            store,
            gate,
            rateLimiter,
            circuitBreaker,
            cleaner,
            bundle
        );

        Map<String, Object> summary = endpoint.summary();
        assertEquals(true, summary.get("enabled"));
        assertEquals("READ_ONLY", summary.get("defaultAccessLevel"));
        Map<String, Object> approvalSummary = (Map<String, Object>) summary.get("approval");
        assertEquals(true, approvalSummary.get("manageable"));
        assertEquals(3, approvalSummary.get("pendingTicketCount"));
        Map<String, Object> bundleSummary = (Map<String, Object>) summary.get("policyBundle");
        assertEquals("ops-bundle", bundleSummary.get("name"));
        assertEquals(bundle.toCanonicalDigest(), bundleSummary.get("canonicalDigest"));
        Map<String, Object> sanitizerSummary = (Map<String, Object>) summary.get("resultSanitizer");
        assertEquals(false, sanitizerSummary.get("active"));

        Map<String, Object> approvalsSection = endpoint.section("approvals");
        assertEquals(true, approvalsSection.get("manageable"));
        List<Map<String, Object>> pending = (List<Map<String, Object>>) approvalsSection.get("pendingTickets");
        assertEquals(3, pending.size());
        Map<String, Object> firstArgs = (Map<String, Object>) pending.get(0).get("arguments");
        assertEquals("[REDACTED]", firstArgs.get("token"));

        Map<String, Object> bundleSection = endpoint.section("bundle");
        assertEquals(true, bundleSection.get("loaded"));
        assertEquals(bundle.toCanonicalDigest(), bundleSection.get("canonicalDigest"));
        List<Map<String, Object>> policiesSection = (List<Map<String, Object>>) bundleSection.get("policies");
        assertEquals("SHADOW", policiesSection.get(0).get("enforcementMode"));
        assertThrows(IllegalArgumentException.class, () -> endpoint.section("invalid"));

        Map<String, Object> approved = endpoint.manage("approve", ticket1.approvalId(), "ops-lead", null, null);
        assertEquals("APPROVED", approved.get("status"));
        assertEquals("ops-lead", approved.get("approver"));

        Map<String, Object> rejected = endpoint.manage("reject", ticket2.approvalId(), "sec-lead", "policy", null);
        assertEquals("REJECTED", rejected.get("status"));
        assertEquals("policy", rejected.get("reason"));

        Map<String, Object> revoked = endpoint.manage("revoke", ticket3.approvalId(), null, null, null);
        assertEquals(true, revoked.get("revoked"));
        Map<String, Object> revokedAgain = endpoint.manage("revoke", ticket3.approvalId(), null, null, null);
        assertEquals(false, revokedAgain.get("revoked"));

        Map<String, Object> purged = endpoint.manage("purge", null, null, null, null);
        assertEquals(0, purged.get("purgedExecutions"));
        assertNotNull(purged.get("executionCutoff"));
        assertNotNull(purged.get("approvalCutoff"));

        assertThrows(IllegalArgumentException.class, () -> endpoint.manage("approve", "", "ops", null, 60L));
        assertThrows(IllegalArgumentException.class, () -> endpoint.manage("approve", "apr-1", " ", null, 60L));
        assertThrows(IllegalArgumentException.class, () -> endpoint.manage("approve", "apr-1", "ops", null, 0L));
        assertThrows(IllegalArgumentException.class, () -> endpoint.manage("unknown", null, null, null, null));
    }

    @Test
    @SuppressWarnings("unchecked")
    void handlesNonManageableApprovalGateAndAbsentPolicyBundle() {
        ToolGuardProperties props = new ToolGuardProperties();
        InMemoryToolExecutionStore store = new InMemoryToolExecutionStore();
        ToolGuardRetentionCleaner cleaner = new ToolGuardRetentionCleaner(store, null, null, null);
        ToolGuardActuatorEndpoint endpoint = new ToolGuardActuatorEndpoint(
            props,
            store,
            ApprovalGate.DENY_ALL,
            new InMemoryToolRateLimiter(),
            new InMemoryToolCircuitBreaker(),
            cleaner,
            null
        );

        Map<String, Object> summary = endpoint.summary();
        assertNull(summary.get("policyBundle"));
        Map<String, Object> approvalSummary = (Map<String, Object>) summary.get("approval");
        assertEquals(false, approvalSummary.get("manageable"));
        assertEquals(0, approvalSummary.get("pendingTicketCount"));

        Map<String, Object> approvalsSection = endpoint.section("approvals");
        assertEquals(false, approvalsSection.get("manageable"));
        assertTrue(((List<?>) approvalsSection.get("pendingTickets")).isEmpty());

        Map<String, Object> bundleSection = endpoint.section("bundle");
        assertEquals(false, bundleSection.get("loaded"));

        assertThrows(IllegalStateException.class, () -> endpoint.manage("approve", "apr-1", "ops", null, 60L));
        assertThrows(IllegalStateException.class, () -> endpoint.manage("reject", "apr-1", "ops", "no", null));
        assertThrows(IllegalStateException.class, () -> endpoint.manage("revoke", "apr-1", null, null, null));

        Map<String, Object> purged = endpoint.manage("purge", null, null, null, null);
        assertEquals(0, purged.get("purgedExecutions"));
        assertEquals(0, purged.get("purgedApprovals"));
        assertNull(purged.get("executionCutoff"));
        assertFalse((Boolean) ((Map<String, Object>) summary.get("retention")).get("running"));
    }
}
