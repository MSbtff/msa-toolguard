package io.github.msbtff.toolguard.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

@Tag("unit")
class ShadowEnforcementModeTest {

    private static final class MutableClock extends Clock {
        private final AtomicReference<Instant> now;

        MutableClock(Instant start) {
            this.now = new AtomicReference<>(start);
        }

        void advance(Duration delta) {
            now.updateAndGet(t -> t.plus(delta));
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now.get();
        }
    }

    private static Path locateContractsDir() {
        Path current = Path.of("").toAbsolutePath();
        while (current != null) {
            Path candidate = current.resolve("contracts");
            if (Files.isDirectory(candidate)) {
                return candidate;
            }
            current = current.getParent();
        }
        throw new IllegalStateException("Could not locate contracts/ directory");
    }

    @Test
    void violationCodeClassifiesCriticalIsolationBoundariesAsNonShadowable() {
        assertFalse(ViolationCode.UNREGISTERED_TOOL.isShadowable());
        assertFalse(ViolationCode.ACCESS_DENIED.isShadowable());
        assertFalse(ViolationCode.SCOPE_VIOLATION.isShadowable());
        assertFalse(ViolationCode.IDEMPOTENCY_CONFLICT.isShadowable());
        assertFalse(ViolationCode.SESSION_TIMEOUT.isShadowable());

        assertTrue(ViolationCode.PREREQUISITE_NOT_MET.isShadowable());
        assertTrue(ViolationCode.POLICY_DENIED.isShadowable());
        assertTrue(ViolationCode.MISSING_IDEMPOTENCY_KEY.isShadowable());
        assertTrue(ViolationCode.CALL_BUDGET_EXCEEDED.isShadowable());
        assertTrue(ViolationCode.CIRCUIT_OPEN.isShadowable());
        assertTrue(ViolationCode.RATE_LIMITED.isShadowable());
        assertTrue(ViolationCode.APPROVAL_REQUIRED.isShadowable());
    }

    @Test
    @SuppressWarnings("unchecked")
    void shadowModeAuditsShadowablePolicyViolationsWhileAllowingExecutionAndNeverBreaksOnFlakyListener()
        throws IOException {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-21T10:00:00Z"));
        AuditTrailListener audit = new AuditTrailListener(AuditLogFormatter.defaults(), clock, null);
        InMemoryToolCircuitBreaker breaker = new InMemoryToolCircuitBreaker(clock);
        InMemoryToolRateLimiter rateLimiter = new InMemoryToolRateLimiter(clock);
        InMemoryApprovalGate approvalGate = InMemoryApprovalGate.withAutoPendingTickets(Duration.ofMinutes(5));
        AtomicInteger calls = new AtomicInteger(0);

        CircuitBreakerPolicy cbPolicy = new CircuitBreakerPolicy(1, Duration.ofMinutes(1));
        breaker.recordFailure("acct-shadow", "mutate_order", cbPolicy);
        assertEquals(CircuitBreakerState.OPEN, breaker.stateOf("acct-shadow", "mutate_order"));

        RateLimitPolicy rlPolicy = new RateLimitPolicy(1, Duration.ofMinutes(1));
        assertTrue(rateLimiter.tryAcquire("acct-shadow", "mutate_order", rlPolicy).allowed());

        ToolPolicy prereqPolicy = ToolPolicy.builder("read_order").maxCalls(1).build();
        ToolPolicy mutatePolicy = ToolPolicy.builder("mutate_order")
            .accessLevel(AccessLevel.MUTATING)
            .maxCalls(1)
            .requires("read_order")
            .boundParameters("tenantId")
            .requireIdempotencyKey(true)
            .requireApproval(true)
            .rateLimit(rlPolicy)
            .circuitBreaker(cbPolicy)
            .denyRule(DenyRules.integerRange("amount", 1, 100))
            .build();

        ToolSession session = ToolSession.builder()
            .sessionId("sess-shadow-1")
            .scopeKey("acct-shadow")
            .maxAccessLevel(AccessLevel.MUTATING)
            .enforcementMode(EnforcementMode.SHADOW)
            .maxTotalCalls(1)
            .clock(clock)
            .bindParameter("tenantId", "t-1")
            .circuitBreaker(breaker)
            .rateLimiter(rateLimiter)
            .approvalGate(approvalGate)
            .addListener(audit)
            .addListener(event -> {
                if (event.shadowed()) {
                    throw new IllegalStateException("shadow listener failure must not break execution");
                }
            })
            .registerTool(prereqPolicy, args -> ToolExecutionOutcome.completed(Map.of("ok", true)))
            .registerTool(mutatePolicy, args -> {
                calls.incrementAndGet();
                return ToolExecutionOutcome.completed(Map.of("amount", args.get("amount"), "tenantId", args.get("tenantId")));
            })
            .build();

        assertEquals(EnforcementMode.SHADOW, session.enforcementMode());

        ToolExecutionOutcome first = session.execute("mutate_order", Map.of("amount", 500));
        assertEquals(ToolExecutionStatus.COMPLETED, first.status());
        assertEquals(1, calls.get());
        assertEquals(1, session.totalCallCount());
        assertEquals(CircuitBreakerState.OPEN, breaker.stateOf("acct-shadow", "mutate_order"));
        assertEquals(1, approvalGate.listPending("acct-shadow").size());

        List<ViolationCode> firstShadowCodes = audit.entries().stream()
            .filter(e -> e.event().shadowed())
            .map(e -> e.event().violationCode())
            .toList();
        assertEquals(
            List.of(
                ViolationCode.PREREQUISITE_NOT_MET,
                ViolationCode.POLICY_DENIED,
                ViolationCode.MISSING_IDEMPOTENCY_KEY,
                ViolationCode.CIRCUIT_OPEN,
                ViolationCode.RATE_LIMITED,
                ViolationCode.APPROVAL_REQUIRED
            ),
            firstShadowCodes
        );

        ToolExecutionOutcome second = session.execute("mutate_order", Map.of("amount", 50), "req-shadow-2");
        assertEquals(ToolExecutionStatus.COMPLETED, second.status());
        assertEquals(2, calls.get());
        assertEquals(2, session.totalCallCount());
        assertTrue(
            audit.entries().stream().anyMatch(
                e -> e.event().shadowed() && e.event().violationCode() == ViolationCode.CALL_BUDGET_EXCEEDED
            )
        );

        Map<String, Object> auditSchema = CanonicalJson.parseObject(
            Files.readString(locateContractsDir().resolve("audit-event-v1.schema.json"))
        );
        Map<String, Object> auditProps = (Map<String, Object>) auditSchema.get("properties");
        for (String line : audit.toJsonLines()) {
            Map<String, Object> parsed = CanonicalJson.parseObject(line);
            assertTrue(auditProps.keySet().containsAll(parsed.keySet()));
            assertTrue(parsed.get("shadowed") instanceof Boolean);
        }

        String markdown = AuditLogFormatter.defaults().formatSessionMarkdown(
            session.sessionId(),
            audit.entries(),
            session.evidenceLedger(),
            null
        );
        assertTrue(markdown.contains("Shadowed:"));
        assertTrue(markdown.contains("SHADOW:POLICY_DENIED"));
        assertTrue(markdown.contains("SHADOW:CALL_BUDGET_EXCEEDED"));
    }

    @Test
    void shadowModeAlwaysFailsClosedOnCriticalIsolationConflictAndTimeoutBoundaries() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-21T11:00:00Z"));
        ToolPolicy readPolicy = ToolPolicy.builder("read_item")
            .accessLevel(AccessLevel.READ_ONLY)
            .boundParameters("tenantId")
            .maxCalls(5)
            .build();
        ToolPolicy mutatePolicy = ToolPolicy.builder("mutate_item")
            .accessLevel(AccessLevel.MUTATING)
            .boundParameters("tenantId")
            .maxCalls(5)
            .build();

        ToolSession readOnlyShadow = ToolSession.builder()
            .scopeKey("acct-crit")
            .maxAccessLevel(AccessLevel.READ_ONLY)
            .enforcementMode(EnforcementMode.SHADOW)
            .clock(clock)
            .bindParameter("tenantId", "t-1")
            .registerTool(readPolicy, args -> ToolExecutionOutcome.completed(Map.of("ok", true)))
            .registerTool(mutatePolicy, args -> ToolExecutionOutcome.completed(Map.of("ok", true)))
            .build();

        GuardrailException unreg = assertThrows(
            GuardrailException.class,
            () -> readOnlyShadow.execute("unknown_tool", Map.of())
        );
        assertEquals(ViolationCode.UNREGISTERED_TOOL, unreg.violation().code());

        GuardrailException access = assertThrows(
            GuardrailException.class,
            () -> readOnlyShadow.execute("mutate_item", Map.of(), "req-1")
        );
        assertEquals(ViolationCode.ACCESS_DENIED, access.violation().code());

        GuardrailException scope = assertThrows(
            GuardrailException.class,
            () -> readOnlyShadow.execute("read_item", Map.of("tenantId", "t-other"))
        );
        assertEquals(ViolationCode.SCOPE_VIOLATION, scope.violation().code());

        ToolSession mutatingShadow = ToolSession.builder()
            .scopeKey("acct-crit-mut")
            .maxAccessLevel(AccessLevel.MUTATING)
            .enforcementMode(EnforcementMode.SHADOW)
            .sessionTimeout(Duration.ofSeconds(10))
            .clock(clock)
            .bindParameter("tenantId", "t-1")
            .registerTool(mutatePolicy, args -> ToolExecutionOutcome.completed(Map.of("amount", args.get("amount"))))
            .build();

        assertEquals(
            ToolExecutionStatus.COMPLETED,
            mutatingShadow.execute("mutate_item", Map.of("amount", 10), "req-idem").status()
        );
        GuardrailException conflict = assertThrows(
            GuardrailException.class,
            () -> mutatingShadow.execute("mutate_item", Map.of("amount", 20), "req-idem")
        );
        assertEquals(ViolationCode.IDEMPOTENCY_CONFLICT, conflict.violation().code());

        clock.advance(Duration.ofSeconds(15));
        GuardrailException timeout = assertThrows(
            GuardrailException.class,
            () -> mutatingShadow.execute("mutate_item", Map.of("amount", 10), "req-after")
        );
        assertEquals(ViolationCode.SESSION_TIMEOUT, timeout.violation().code());
    }

    @Test
    @SuppressWarnings("unchecked")
    void policyBundleDefaultsSupportEnforcementModeAndAlignWithSchema() throws IOException {
        Map<String, Object> bundleSchema = CanonicalJson.parseObject(
            Files.readString(locateContractsDir().resolve("tool-policy-bundle-v1.schema.json"))
        );
        Map<String, Object> defaultsProps = (Map<String, Object>)
            ((Map<String, Object>) ((Map<String, Object>) bundleSchema.get("properties")).get("defaults"))
                .get("properties");
        assertTrue(defaultsProps.containsKey("enforcementMode"));

        ToolPolicy refund = ToolPolicy.builder("refund_order")
            .accessLevel(AccessLevel.MUTATING)
            .maxCalls(2)
            .requireApproval(true)
            .build();
        ToolPolicyBundle bundle = ToolPolicyBundle.of(
            "shadow-rollout",
            new ToolPolicyBundle.SessionDefaults(AccessLevel.MUTATING, 10, Duration.ofSeconds(30), EnforcementMode.SHADOW),
            List.of(refund)
        );

        ToolPolicyBundle roundTripped = ToolPolicyBundle.fromContractJson(bundle.toContractJson());
        assertEquals(bundle, roundTripped);
        assertEquals(EnforcementMode.SHADOW, roundTripped.defaults().enforcementMode());
        assertEquals(bundle.toCanonicalDigest(), roundTripped.toCanonicalDigest());

        ToolSession.Builder builder = ToolSession.builder().scopeKey("acct-b-shadow");
        roundTripped.registerAll(builder, Map.of("refund_order", args -> ToolExecutionOutcome.completed(Map.of("ok", true))));
        ToolSession session = builder.build();
        assertEquals(EnforcementMode.SHADOW, session.enforcementMode());

        List<ToolExecutionEvent> events = new ArrayList<>();
        ToolSession.Builder auditedBuilder = ToolSession.builder().scopeKey("acct-b-shadow").listener(events::add);
        roundTripped.registerAll(auditedBuilder, Map.of("refund_order", args -> ToolExecutionOutcome.completed(Map.of("ok", true))));
        ToolExecutionOutcome out = auditedBuilder.build().execute("refund_order", Map.of("id", 1), "req-s-1");
        assertEquals(ToolExecutionStatus.COMPLETED, out.status());
        assertTrue(events.stream().anyMatch(e -> e.shadowed() && e.violationCode() == ViolationCode.APPROVAL_REQUIRED));

        assertThrows(IllegalArgumentException.class, () -> ToolPolicyBundle.fromContractMap(Map.of(
            "bundleVersion", 1,
            "defaults", Map.of("enforcementMode", 123),
            "policies", List.of(refund.toContractMap())
        )));
        assertThrows(IllegalArgumentException.class, () -> ToolPolicyBundle.fromContractMap(Map.of(
            "bundleVersion", 1,
            "defaults", Map.of("enforcementMode", "INVALID"),
            "policies", List.of(refund.toContractMap())
        )));
    }
}
