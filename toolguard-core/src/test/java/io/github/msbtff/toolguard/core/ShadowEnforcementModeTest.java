package io.github.msbtff.toolguard.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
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

    @Test
    @SuppressWarnings("unchecked")
    void perToolEnforcementModeOverridesSessionDefaultInBothDirectionsAndPreservesCriticalBoundaries()
        throws IOException {
        Map<String, Object> policySchema = CanonicalJson.parseObject(
            Files.readString(locateContractsDir().resolve("tool-policy-v1.schema.json"))
        );
        Map<String, Object> policyProps = (Map<String, Object>) policySchema.get("properties");
        assertTrue(policyProps.containsKey("enforcementMode"));

        ToolPolicy legacyThirteenArg = new ToolPolicy(
            "legacy_tool",
            AccessLevel.READ_ONLY,
            2,
            Set.of(),
            Set.of(),
            false,
            "E",
            List.of(),
            false,
            null,
            null,
            null,
            null
        );
        assertNull(legacyThirteenArg.enforcementMode());
        assertFalse(legacyThirteenArg.toContractMap().containsKey("enforcementMode"));
        assertEquals(EnforcementMode.SHADOW, legacyThirteenArg.effectiveEnforcementMode(EnforcementMode.SHADOW));
        assertEquals(EnforcementMode.ENFORCE, legacyThirteenArg.effectiveEnforcementMode(EnforcementMode.ENFORCE));

        MutableClock clock = new MutableClock(Instant.parse("2026-12-28T09:00:00Z"));
        InMemoryToolCircuitBreaker breaker = new InMemoryToolCircuitBreaker(clock);
        InMemoryToolRateLimiter rateLimiter = new InMemoryToolRateLimiter(clock);
        InMemoryApprovalGate approvalGate = InMemoryApprovalGate.withAutoPendingTickets(Duration.ofMinutes(5));
        CircuitBreakerPolicy cbPolicy = new CircuitBreakerPolicy(1, Duration.ofMinutes(1));
        RateLimitPolicy rlPolicy = new RateLimitPolicy(1, Duration.ofMinutes(1));

        breaker.recordFailure("acct-canary", "canary_write", cbPolicy);
        assertTrue(rateLimiter.tryAcquire("acct-canary", "canary_write", rlPolicy).allowed());

        ToolPolicy enforcedRead = ToolPolicy.builder("stable_read")
            .accessLevel(AccessLevel.READ_ONLY)
            .maxCalls(1)
            .boundParameters("tenantId")
            .denyRule(DenyRules.integerRange("limit", 1, 10))
            .build();
        ToolPolicy canaryWrite = ToolPolicy.builder("canary_write")
            .accessLevel(AccessLevel.MUTATING)
            .maxCalls(1)
            .requires("stable_read")
            .boundParameters("tenantId")
            .requireIdempotencyKey(true)
            .requireApproval(true)
            .rateLimit(rlPolicy)
            .circuitBreaker(cbPolicy)
            .denyRule(DenyRules.integerRange("amount", 1, 100))
            .enforcementMode(EnforcementMode.SHADOW)
            .build();

        List<ToolExecutionEvent> enforceSessionEvents = new ArrayList<>();
        ToolSession enforceSession = ToolSession.builder()
            .sessionId("sess-enforce-with-canary")
            .scopeKey("acct-canary")
            .maxAccessLevel(AccessLevel.MUTATING)
            .enforcementMode(EnforcementMode.ENFORCE)
            .maxTotalCalls(1)
            .sessionTimeout(Duration.ofSeconds(30))
            .clock(clock)
            .bindParameter("tenantId", "t-1")
            .circuitBreaker(breaker)
            .rateLimiter(rateLimiter)
            .approvalGate(approvalGate)
            .listener(enforceSessionEvents::add)
            .registerTool(enforcedRead, args -> ToolExecutionOutcome.completed(Map.of("ok", true)))
            .registerTool(canaryWrite, args -> ToolExecutionOutcome.completed(Map.of("amount", args.get("amount"))))
            .build();

        assertEquals(EnforcementMode.ENFORCE, enforceSession.effectiveEnforcementMode("stable_read"));
        assertEquals(EnforcementMode.SHADOW, enforceSession.effectiveEnforcementMode("canary_write"));
        assertThrows(IllegalArgumentException.class, () -> enforceSession.effectiveEnforcementMode("unknown"));

        GuardrailException enforcedDenied = assertThrows(
            GuardrailException.class,
            () -> enforceSession.execute("stable_read", Map.of("limit", 99))
        );
        assertEquals(ViolationCode.POLICY_DENIED, enforcedDenied.violation().code());
        assertEquals(0, enforceSession.totalCallCount());

        ToolExecutionOutcome canaryFirst = enforceSession.execute("canary_write", Map.of("amount", 500));
        assertEquals(ToolExecutionStatus.COMPLETED, canaryFirst.status());
        assertEquals(1, enforceSession.totalCallCount());
        List<ViolationCode> canaryShadowCodes = enforceSessionEvents.stream()
            .filter(ToolExecutionEvent::shadowed)
            .map(ToolExecutionEvent::violationCode)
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
            canaryShadowCodes
        );

        ToolExecutionOutcome canarySecond = enforceSession.execute("canary_write", Map.of("amount", 50), "req-c-1");
        assertEquals(ToolExecutionStatus.COMPLETED, canarySecond.status());
        assertTrue(
            enforceSessionEvents.stream().anyMatch(
                e -> e.shadowed() && e.violationCode() == ViolationCode.CALL_BUDGET_EXCEEDED
            )
        );

        GuardrailException enforcedBudget = assertThrows(
            GuardrailException.class,
            () -> enforceSession.execute("stable_read", Map.of("limit", 1))
        );
        assertEquals(ViolationCode.CALL_BUDGET_EXCEEDED, enforcedBudget.violation().code());

        GuardrailException canaryScope = assertThrows(
            GuardrailException.class,
            () -> enforceSession.execute("canary_write", Map.of("tenantId", "t-other", "amount", 10), "req-c-2")
        );
        assertEquals(ViolationCode.SCOPE_VIOLATION, canaryScope.violation().code());

        GuardrailException canaryConflict = assertThrows(
            GuardrailException.class,
            () -> enforceSession.execute("canary_write", Map.of("amount", 99), "req-c-1")
        );
        assertEquals(ViolationCode.IDEMPOTENCY_CONFLICT, canaryConflict.violation().code());

        ToolSession readOnlyWithCanary = ToolSession.builder()
            .scopeKey("acct-ro-canary")
            .maxAccessLevel(AccessLevel.READ_ONLY)
            .enforcementMode(EnforcementMode.ENFORCE)
            .bindParameter("tenantId", "t-1")
            .registerTool(canaryWrite, args -> ToolExecutionOutcome.completed(Map.of("ok", true)))
            .build();
        GuardrailException accessDenied = assertThrows(
            GuardrailException.class,
            () -> readOnlyWithCanary.execute("canary_write", Map.of("amount", 10), "req-ro-1")
        );
        assertEquals(ViolationCode.ACCESS_DENIED, accessDenied.violation().code());

        clock.advance(Duration.ofSeconds(40));
        GuardrailException sessionTimeout = assertThrows(
            GuardrailException.class,
            () -> enforceSession.execute("canary_write", Map.of("amount", 10), "req-c-after")
        );
        assertEquals(ViolationCode.SESSION_TIMEOUT, sessionTimeout.violation().code());

        MutableClock shadowClock = new MutableClock(Instant.parse("2026-12-28T10:00:00Z"));
        InMemoryToolCircuitBreaker shadowBreaker = new InMemoryToolCircuitBreaker(shadowClock);
        InMemoryToolRateLimiter shadowLimiter = new InMemoryToolRateLimiter(shadowClock);
        ToolPolicy inheritedAudit = ToolPolicy.builder("audit_read")
            .accessLevel(AccessLevel.READ_ONLY)
            .maxCalls(1)
            .denyRule(DenyRules.integerRange("limit", 1, 5))
            .build();
        ToolPolicy strictDelete = ToolPolicy.builder("strict_delete")
            .accessLevel(AccessLevel.MUTATING)
            .maxCalls(1)
            .requires("audit_read")
            .requireIdempotencyKey(true)
            .requireApproval(true)
            .rateLimit(rlPolicy)
            .circuitBreaker(cbPolicy)
            .denyRule(DenyRules.integerRange("count", 1, 5))
            .enforcementMode(EnforcementMode.ENFORCE)
            .build();

        List<ToolExecutionEvent> shadowSessionEvents = new ArrayList<>();
        ToolSession shadowSession = ToolSession.builder()
            .sessionId("sess-shadow-with-strict")
            .scopeKey("acct-strict")
            .maxAccessLevel(AccessLevel.MUTATING)
            .enforcementMode(EnforcementMode.SHADOW)
            .maxTotalCalls(1)
            .clock(shadowClock)
            .circuitBreaker(shadowBreaker)
            .rateLimiter(shadowLimiter)
            .listener(shadowSessionEvents::add)
            .registerTool(inheritedAudit, args -> ToolExecutionOutcome.completed(Map.of("ok", true)))
            .registerTool(strictDelete, args -> ToolExecutionOutcome.completed(Map.of("deleted", true)))
            .build();

        assertEquals(EnforcementMode.SHADOW, shadowSession.effectiveEnforcementMode("audit_read"));
        assertEquals(EnforcementMode.ENFORCE, shadowSession.effectiveEnforcementMode("strict_delete"));

        GuardrailException strictPrereq = assertThrows(
            GuardrailException.class,
            () -> shadowSession.execute("strict_delete", Map.of("count", 1), "req-s-1")
        );
        assertEquals(ViolationCode.PREREQUISITE_NOT_MET, strictPrereq.violation().code());

        assertEquals(
            ToolExecutionStatus.COMPLETED,
            shadowSession.execute("audit_read", Map.of("limit", 99)).status()
        );
        assertTrue(
            shadowSessionEvents.stream().anyMatch(
                e -> e.toolName().equals("audit_read") && e.shadowed() && e.violationCode() == ViolationCode.POLICY_DENIED
            )
        );

        GuardrailException strictPolicy = assertThrows(
            GuardrailException.class,
            () -> shadowSession.execute("strict_delete", Map.of("count", 99), "req-s-1")
        );
        assertEquals(ViolationCode.POLICY_DENIED, strictPolicy.violation().code());

        GuardrailException strictMissingKey = assertThrows(
            GuardrailException.class,
            () -> shadowSession.execute("strict_delete", Map.of("count", 1))
        );
        assertEquals(ViolationCode.MISSING_IDEMPOTENCY_KEY, strictMissingKey.violation().code());

        GuardrailException strictBudget = assertThrows(
            GuardrailException.class,
            () -> shadowSession.execute("strict_delete", Map.of("count", 1), "req-s-1")
        );
        assertEquals(ViolationCode.CALL_BUDGET_EXCEEDED, strictBudget.violation().code());

        ToolSession strictResilienceSession = ToolSession.builder()
            .scopeKey("acct-strict-res")
            .maxAccessLevel(AccessLevel.MUTATING)
            .enforcementMode(EnforcementMode.SHADOW)
            .maxTotalCalls(10)
            .clock(shadowClock)
            .circuitBreaker(shadowBreaker)
            .rateLimiter(shadowLimiter)
            .registerTool(inheritedAudit, args -> ToolExecutionOutcome.completed(Map.of("ok", true)))
            .registerTool(strictDelete, args -> ToolExecutionOutcome.completed(Map.of("deleted", true)))
            .build();
        strictResilienceSession.execute("audit_read", Map.of("limit", 1));

        shadowBreaker.recordFailure("acct-strict-res", "strict_delete", cbPolicy);
        GuardrailException strictCircuit = assertThrows(
            GuardrailException.class,
            () -> strictResilienceSession.execute("strict_delete", Map.of("count", 1), "req-r-1")
        );
        assertEquals(ViolationCode.CIRCUIT_OPEN, strictCircuit.violation().code());
        assertEquals(1, strictResilienceSession.totalCallCount());

        shadowClock.advance(Duration.ofMinutes(2));
        assertTrue(shadowLimiter.tryAcquire("acct-strict-res", "strict_delete", rlPolicy).allowed());
        GuardrailException strictRate = assertThrows(
            GuardrailException.class,
            () -> strictResilienceSession.execute("strict_delete", Map.of("count", 1), "req-r-1")
        );
        assertEquals(ViolationCode.RATE_LIMITED, strictRate.violation().code());
        assertEquals(CircuitBreakerState.HALF_OPEN, shadowBreaker.stateOf("acct-strict-res", "strict_delete"));
        assertEquals(1, strictResilienceSession.totalCallCount());

        shadowClock.advance(Duration.ofMinutes(2));
        GuardrailException strictApproval = assertThrows(
            GuardrailException.class,
            () -> strictResilienceSession.execute("strict_delete", Map.of("count", 1), "req-r-1")
        );
        assertEquals(ViolationCode.APPROVAL_REQUIRED, strictApproval.violation().code());
        assertEquals(1, strictResilienceSession.totalCallCount());

        ToolPolicy bundleStable = ToolPolicy.builder("stable_read")
            .accessLevel(AccessLevel.READ_ONLY)
            .maxCalls(5)
            .build();
        ToolPolicy bundleCanary = ToolPolicy.builder("canary_write")
            .accessLevel(AccessLevel.MUTATING)
            .maxCalls(2)
            .requires("stable_read")
            .requireApproval(true)
            .enforcementMode(EnforcementMode.SHADOW)
            .build();
        ToolPolicy bundleStrict = ToolPolicy.builder("strict_delete")
            .accessLevel(AccessLevel.MUTATING)
            .maxCalls(1)
            .requireApproval(true)
            .enforcementMode(EnforcementMode.ENFORCE)
            .build();
        ToolPolicyBundle rolloutBundle = ToolPolicyBundle.of(
            "per-tool-rollout",
            new ToolPolicyBundle.SessionDefaults(AccessLevel.MUTATING, 10, Duration.ofSeconds(30), EnforcementMode.ENFORCE),
            List.of(bundleStable, bundleCanary, bundleStrict)
        );

        ToolPolicyBundle roundTripped = ToolPolicyBundle.fromContractJson(rolloutBundle.toContractJson());
        assertEquals(rolloutBundle, roundTripped);
        assertNull(roundTripped.requirePolicy("stable_read").enforcementMode());
        assertEquals(EnforcementMode.SHADOW, roundTripped.requirePolicy("canary_write").enforcementMode());
        assertEquals(EnforcementMode.ENFORCE, roundTripped.requirePolicy("strict_delete").enforcementMode());
        assertEquals(rolloutBundle.toCanonicalDigest(), roundTripped.toCanonicalDigest());
        assertEquals(
            "2f202067bdd6ca8409bb243dc9b3af3e4d6af679de124263c8823d004f4809f3",
            roundTripped.toCanonicalDigest()
        );
        ToolSession.Builder bundleSessionBuilder = ToolSession.builder().scopeKey("acct-bundle-rollout");
        roundTripped.registerAll(
            bundleSessionBuilder,
            Map.of(
                "stable_read", args -> ToolExecutionOutcome.completed(Map.of("ok", true)),
                "canary_write", args -> ToolExecutionOutcome.completed(Map.of("ok", true)),
                "strict_delete", args -> ToolExecutionOutcome.completed(Map.of("ok", true))
            )
        );
        ToolSession bundleSession = bundleSessionBuilder.build();
        assertEquals(EnforcementMode.ENFORCE, bundleSession.effectiveEnforcementMode("stable_read"));
        assertEquals(EnforcementMode.SHADOW, bundleSession.effectiveEnforcementMode("canary_write"));
        assertEquals(EnforcementMode.ENFORCE, bundleSession.effectiveEnforcementMode("strict_delete"));

        assertThrows(IllegalArgumentException.class, () -> ToolPolicy.fromContractMap(Map.of(
            "name", "bad_mode_type",
            "accessLevel", "READ_ONLY",
            "maxCalls", 1,
            "enforcementMode", 123
        )));
        assertThrows(IllegalArgumentException.class, () -> ToolPolicy.fromContractMap(Map.of(
            "name", "bad_mode_blank",
            "accessLevel", "READ_ONLY",
            "maxCalls", 1,
            "enforcementMode", " "
        )));
        assertThrows(IllegalArgumentException.class, () -> ToolPolicy.fromContractMap(Map.of(
            "name", "bad_mode_enum",
            "accessLevel", "READ_ONLY",
            "maxCalls", 1,
            "enforcementMode", "DRY_RUN"
        )));
    }
}
