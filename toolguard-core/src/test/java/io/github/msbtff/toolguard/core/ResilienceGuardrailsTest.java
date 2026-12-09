package io.github.msbtff.toolguard.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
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
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

@Tag("unit")
class ResilienceGuardrailsTest {

    private static final class MutableClock extends Clock {
        private final AtomicReference<Instant> current;

        MutableClock(Instant start) {
            this.current = new AtomicReference<>(start);
        }

        void advance(Duration delta) {
            current.updateAndGet(t -> t.plus(delta));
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
            return current.get();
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
    void validatesPolicyAndDecisionInvariants() {
        assertThrows(IllegalArgumentException.class, () -> new RateLimitPolicy(0, Duration.ofSeconds(1)));
        assertThrows(NullPointerException.class, () -> new RateLimitPolicy(1, null));
        assertThrows(IllegalArgumentException.class, () -> new RateLimitPolicy(1, Duration.ZERO));
        assertThrows(IllegalArgumentException.class, () -> new RateLimitPolicy(1, Duration.ofNanos(500)));

        assertThrows(IllegalArgumentException.class, () -> new CircuitBreakerPolicy(0, Duration.ofSeconds(1)));
        assertThrows(NullPointerException.class, () -> new CircuitBreakerPolicy(1, null));
        assertThrows(IllegalArgumentException.class, () -> new CircuitBreakerPolicy(1, Duration.ZERO));
        assertThrows(IllegalArgumentException.class, () -> new CircuitBreakerPolicy(1, Duration.ofNanos(500)));

        assertThrows(IllegalArgumentException.class, () -> new ToolRateLimiter.Decision(true, -1, Duration.ZERO));
        assertThrows(NullPointerException.class, () -> new ToolRateLimiter.Decision(true, 0, null));
        assertEquals(Duration.ZERO, ToolRateLimiter.Decision.reject(null).retryAfter());
        assertEquals(Duration.ZERO, ToolRateLimiter.Decision.reject(Duration.ofMillis(-5)).retryAfter());

        assertThrows(NullPointerException.class, () -> new ToolCircuitBreaker.Decision(true, null, Duration.ZERO));
        assertThrows(NullPointerException.class, () -> new ToolCircuitBreaker.Decision(true, CircuitBreakerState.CLOSED, null));
        assertEquals(Duration.ZERO, ToolCircuitBreaker.Decision.reject(CircuitBreakerState.OPEN, null).retryAfter());
        assertEquals(Duration.ZERO, ToolCircuitBreaker.Decision.reject(CircuitBreakerState.OPEN, Duration.ofMillis(-5)).retryAfter());

        assertThrows(IllegalArgumentException.class, () -> new InMemoryToolRateLimiter(0, Clock.systemUTC()));
        assertThrows(IllegalArgumentException.class, () -> new InMemoryToolCircuitBreaker(0, Clock.systemUTC()));

        InMemoryToolRateLimiter defaultRl = new InMemoryToolRateLimiter();
        assertTrue(defaultRl.tryAcquire("s", "t", new RateLimitPolicy(1, Duration.ofSeconds(1))).allowed());
        InMemoryToolCircuitBreaker defaultCb = new InMemoryToolCircuitBreaker();
        assertEquals(CircuitBreakerState.CLOSED, defaultCb.stateOf("s", "t"));

        ToolCircuitBreaker minimalSpi = new ToolCircuitBreaker() {
            @Override
            public Decision tryAcquirePermission(String scopeKey, String toolName, CircuitBreakerPolicy policy) {
                return Decision.allow(CircuitBreakerState.CLOSED);
            }

            @Override
            public void recordSuccess(String scopeKey, String toolName) {
            }

            @Override
            public void recordFailure(String scopeKey, String toolName, CircuitBreakerPolicy policy) {
            }

            @Override
            public CircuitBreakerState stateOf(String scopeKey, String toolName) {
                return CircuitBreakerState.CLOSED;
            }
        };
        minimalSpi.releasePermission("s", "t");
    }

    @Test
    void slidingWindowRateLimiterEnforcesWindowScopeIsolationAndEviction() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-08T10:00:00Z"));
        InMemoryToolRateLimiter limiter = new InMemoryToolRateLimiter(2, clock);
        RateLimitPolicy policy = new RateLimitPolicy(2, Duration.ofSeconds(10));

        ToolRateLimiter.Decision d1 = limiter.tryAcquire("acct-1", "query_orders", policy);
        assertTrue(d1.allowed());
        assertEquals(1, d1.remaining());

        clock.advance(Duration.ofSeconds(4));
        ToolRateLimiter.Decision d2 = limiter.tryAcquire("acct-1", "query_orders", policy);
        assertTrue(d2.allowed());
        assertEquals(0, d2.remaining());

        clock.advance(Duration.ofSeconds(2));
        ToolRateLimiter.Decision d3 = limiter.tryAcquire("acct-1", "query_orders", policy);
        assertFalse(d3.allowed());
        assertEquals(Duration.ofSeconds(4), d3.retryAfter());

        assertTrue(limiter.tryAcquire("acct-2", "query_orders", policy).allowed());
        assertEquals(2, limiter.bucketCount());

        clock.advance(Duration.ofSeconds(4));
        ToolRateLimiter.Decision d4 = limiter.tryAcquire("acct-1", "query_orders", policy);
        assertTrue(d4.allowed());
        assertEquals(0, d4.remaining());

        assertTrue(limiter.tryAcquire("acct-3", "query_orders", policy).allowed());
        assertEquals(2, limiter.bucketCount());
    }

    @Test
    void sessionRateLimiterRollsBackBudgetAndPreservesApprovalGrant() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-08T10:00:00Z"));
        InMemoryApprovalGate gate = new InMemoryApprovalGate(100, null, clock);
        AtomicInteger calls = new AtomicInteger();

        ToolSession session = ToolSession.builder()
            .scopeKey("acct-rl")
            .clock(clock)
            .maxAccessLevel(AccessLevel.MUTATING)
            .maxTotalCalls(5)
            .approvalGate(gate)
            .registerTool(
                ToolPolicy.builder("charge_card")
                    .accessLevel(AccessLevel.MUTATING)
                    .maxCalls(2)
                    .requireApproval(true)
                    .rateLimit(1, Duration.ofSeconds(5))
                    .build(),
                args -> {
                    calls.incrementAndGet();
                    return ToolExecutionOutcome.completed(Map.of("charged", args.get("amount")));
                }
            )
            .build();

        gate.grant("acct-rl", "charge_card", Map.of("amount", 10), "ops", Duration.ofMinutes(5));
        ToolExecutionOutcome first = session.execute("charge_card", Map.of("amount", 10), "req-1");
        assertEquals(ToolExecutionStatus.COMPLETED, first.status());

        gate.grant("acct-rl", "charge_card", Map.of("amount", 20), "ops", Duration.ofMinutes(5));
        GuardrailException limited = assertThrows(
            GuardrailException.class,
            () -> session.execute("charge_card", Map.of("amount", 20), "req-2")
        );
        assertEquals(ViolationCode.RATE_LIMITED, limited.violation().code());
        assertTrue(limited.violation().repairHint().contains("5000ms"));
        assertEquals(1, session.totalCallCount());

        clock.advance(Duration.ofSeconds(5));
        ToolExecutionOutcome second = session.execute("charge_card", Map.of("amount", 20), "req-2");
        assertEquals(ToolExecutionStatus.COMPLETED, second.status());
        assertEquals(2, calls.get());
        assertEquals(2, session.totalCallCount());
    }

    @Test
    void circuitBreakerUnitTransitionsEvictionAndHalfOpenProbes() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-08T10:00:00Z"));
        InMemoryToolCircuitBreaker breaker = new InMemoryToolCircuitBreaker(2, clock);
        CircuitBreakerPolicy policy = new CircuitBreakerPolicy(2, Duration.ofSeconds(10));

        assertEquals(CircuitBreakerState.CLOSED, breaker.stateOf("s1", "t1"));
        breaker.recordSuccess("s1", "unknown");
        breaker.releasePermission("s1", "unknown");

        assertTrue(breaker.tryAcquirePermission("s1", "t1", policy).allowed());
        breaker.recordFailure("s1", "t1", policy);
        assertEquals(CircuitBreakerState.CLOSED, breaker.stateOf("s1", "t1"));

        breaker.recordSuccess("s1", "t1");
        breaker.recordFailure("s1", "t1", policy);
        assertEquals(CircuitBreakerState.CLOSED, breaker.stateOf("s1", "t1"));

        breaker.recordFailure("s1", "t1", policy);
        assertEquals(CircuitBreakerState.OPEN, breaker.stateOf("s1", "t1"));

        ToolCircuitBreaker.Decision blocked = breaker.tryAcquirePermission("s1", "t1", policy);
        assertFalse(blocked.allowed());
        assertEquals(CircuitBreakerState.OPEN, blocked.state());
        assertEquals(Duration.ofSeconds(10), blocked.retryAfter());

        clock.advance(Duration.ofSeconds(10));
        assertEquals(CircuitBreakerState.HALF_OPEN, breaker.stateOf("s1", "t1"));

        ToolCircuitBreaker.Decision probe = breaker.tryAcquirePermission("s1", "t1", policy);
        assertTrue(probe.allowed());
        assertEquals(CircuitBreakerState.HALF_OPEN, probe.state());

        ToolCircuitBreaker.Decision secondWhileProbe = breaker.tryAcquirePermission("s1", "t1", policy);
        assertFalse(secondWhileProbe.allowed());
        assertEquals(CircuitBreakerState.HALF_OPEN, secondWhileProbe.state());
        assertEquals(Duration.ofMillis(100), secondWhileProbe.retryAfter());

        breaker.releasePermission("s1", "t1");
        ToolCircuitBreaker.Decision probeAgain = breaker.tryAcquirePermission("s1", "t1", policy);
        assertTrue(probeAgain.allowed());
        assertEquals(CircuitBreakerState.HALF_OPEN, probeAgain.state());

        breaker.recordFailure("s1", "t1", policy);
        assertEquals(CircuitBreakerState.OPEN, breaker.stateOf("s1", "t1"));

        clock.advance(Duration.ofSeconds(10));
        assertTrue(breaker.tryAcquirePermission("s1", "t1", policy).allowed());
        breaker.recordSuccess("s1", "t1");
        assertEquals(CircuitBreakerState.CLOSED, breaker.stateOf("s1", "t1"));

        breaker.recordFailure("s1", "t1", policy);
        breaker.recordFailure("s1", "t1", policy);
        assertTrue(breaker.tryAcquirePermission("s2", "t2", policy).allowed());
        assertEquals(2, breaker.circuitCount());

        assertTrue(breaker.tryAcquirePermission("s3", "t3", policy).allowed());
        assertEquals(2, breaker.circuitCount());
        assertEquals(CircuitBreakerState.OPEN, breaker.stateOf("s1", "t1"));

        breaker.recordFailure("s3", "t3", policy);
        breaker.recordFailure("s3", "t3", policy);
        assertEquals(CircuitBreakerState.OPEN, breaker.stateOf("s3", "t3"));

        assertTrue(breaker.tryAcquirePermission("s4", "t4", policy).allowed());
        assertEquals(2, breaker.circuitCount());
    }

    @Test
    void sessionCircuitBreakerHandlesPendingExceptionsDomainRejectedAndCompletedReplay() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-08T10:00:00Z"));
        InMemoryToolCircuitBreaker breaker = new InMemoryToolCircuitBreaker(clock);
        InMemoryToolRateLimiter limiter = new InMemoryToolRateLimiter(clock);
        InMemoryApprovalGate gate = new InMemoryApprovalGate(100, null, clock);
        AtomicInteger mode = new AtomicInteger(0);

        ToolSession session = ToolSession.builder()
            .scopeKey("acct-cb")
            .clock(clock)
            .maxAccessLevel(AccessLevel.MUTATING)
            .maxTotalCalls(20)
            .approvalGate(gate)
            .rateLimiter(limiter)
            .circuitBreaker(breaker)
            .registerTool(
                ToolPolicy.builder("sync_inventory")
                    .accessLevel(AccessLevel.MUTATING)
                    .maxCalls(15)
                    .requireApproval(true)
                    .rateLimit(10, Duration.ofSeconds(60))
                    .circuitBreaker(2, Duration.ofSeconds(15))
                    .build(),
                args -> {
                    int m = mode.get();
                    if (m == 0) {
                        return ToolExecutionOutcome.completed(Map.of("synced", true));
                    }
                    if (m == 1) {
                        return ToolExecutionOutcome.rejected("INSUFFICIENT_STOCK", "out of stock", Map.of());
                    }
                    if (m == 2) {
                        throw new UncertainExecutionException("upstream socket closed");
                    }
                    throw new IllegalStateException("downstream 503");
                }
            )
            .build();

        gate.grant("acct-cb", "sync_inventory", Map.of("sku", "A"), "ops", Duration.ofMinutes(5));
        ToolExecutionOutcome ok = session.execute("sync_inventory", Map.of("sku", "A"), "req-ok");
        assertEquals(ToolExecutionStatus.COMPLETED, ok.status());

        mode.set(2);
        gate.grant("acct-cb", "sync_inventory", Map.of("sku", "B"), "ops", Duration.ofMinutes(5));
        ToolExecutionOutcome pending = session.execute("sync_inventory", Map.of("sku", "B"), "req-p1");
        assertEquals(ToolExecutionStatus.PENDING, pending.status());
        assertEquals(CircuitBreakerState.CLOSED, breaker.stateOf("acct-cb", "sync_inventory"));

        mode.set(1);
        gate.grant("acct-cb", "sync_inventory", Map.of("sku", "C"), "ops", Duration.ofMinutes(5));
        ToolExecutionOutcome rejected = session.execute("sync_inventory", Map.of("sku", "C"), "req-r1");
        assertEquals(ToolExecutionStatus.REJECTED, rejected.status());
        assertEquals(CircuitBreakerState.CLOSED, breaker.stateOf("acct-cb", "sync_inventory"));

        mode.set(2);
        gate.grant("acct-cb", "sync_inventory", Map.of("sku", "D"), "ops", Duration.ofMinutes(5));
        assertEquals(ToolExecutionStatus.PENDING, session.execute("sync_inventory", Map.of("sku", "D"), "req-p2").status());
        assertEquals(CircuitBreakerState.CLOSED, breaker.stateOf("acct-cb", "sync_inventory"));

        mode.set(3);
        gate.grant("acct-cb", "sync_inventory", Map.of("sku", "E"), "ops", Duration.ofMinutes(5));
        assertThrows(
            IllegalStateException.class,
            () -> session.execute("sync_inventory", Map.of("sku", "E"), "req-e1")
        );
        assertEquals(CircuitBreakerState.OPEN, breaker.stateOf("acct-cb", "sync_inventory"));

        gate.grant("acct-cb", "sync_inventory", Map.of("sku", "F"), "ops", Duration.ofMinutes(5));
        int callsBeforeOpen = session.totalCallCount();
        GuardrailException openBlocked = assertThrows(
            GuardrailException.class,
            () -> session.execute("sync_inventory", Map.of("sku", "F"), "req-open")
        );
        assertEquals(ViolationCode.CIRCUIT_OPEN, openBlocked.violation().code());
        assertTrue(openBlocked.violation().message().contains("OPEN"));
        assertEquals(callsBeforeOpen, session.totalCallCount());

        ToolExecutionOutcome replayedWhileOpen = session.execute("sync_inventory", Map.of("sku", "A"), "req-ok");
        assertTrue(replayedWhileOpen.replayed());
        assertEquals(ToolExecutionStatus.COMPLETED, replayedWhileOpen.status());

        clock.advance(Duration.ofSeconds(15));
        GuardrailException unapprovedProbe = assertThrows(
            GuardrailException.class,
            () -> session.execute("sync_inventory", Map.of("sku", "G"), "req-unapproved")
        );
        assertEquals(ViolationCode.APPROVAL_REQUIRED, unapprovedProbe.violation().code());
        assertEquals(CircuitBreakerState.HALF_OPEN, breaker.stateOf("acct-cb", "sync_inventory"));

        mode.set(0);
        ToolExecutionOutcome recovered = session.execute("sync_inventory", Map.of("sku", "F"), "req-open");
        assertEquals(ToolExecutionStatus.COMPLETED, recovered.status());
        assertEquals(CircuitBreakerState.CLOSED, breaker.stateOf("acct-cb", "sync_inventory"));
    }

    @Test
    void halfOpenAllowsSingleConcurrentProbeAndReleasesSlotOnRateLimitOrConcurrentReplay() throws Exception {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-08T10:00:00Z"));
        InMemoryToolCircuitBreaker breaker = new InMemoryToolCircuitBreaker(clock);
        CountDownLatch insideProbe = new CountDownLatch(1);
        CountDownLatch releaseProbe = new CountDownLatch(1);
        AtomicBoolean failCall = new AtomicBoolean(true);

        ToolSession session = ToolSession.builder()
            .scopeKey("acct-conc")
            .clock(clock)
            .maxTotalCalls(10)
            .circuitBreaker(breaker)
            .registerTool(
                ToolPolicy.builder("fetch_price")
                    .maxCalls(10)
                    .circuitBreaker(1, Duration.ofSeconds(5))
                    .build(),
                args -> {
                    if (failCall.get()) {
                        throw new UncertainExecutionException("timeout");
                    }
                    insideProbe.countDown();
                    try {
                        releaseProbe.await(5, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    return ToolExecutionOutcome.completed(Map.of("price", 42));
                }
            )
            .build();

        assertEquals(ToolExecutionStatus.PENDING, session.execute("fetch_price", Map.of()).status());
        assertEquals(CircuitBreakerState.OPEN, breaker.stateOf("acct-conc", "fetch_price"));

        clock.advance(Duration.ofSeconds(5));
        failCall.set(false);

        ExecutorService pool = Executors.newSingleThreadExecutor();
        try {
            Future<ToolExecutionOutcome> probeFuture = pool.submit(() -> session.execute("fetch_price", Map.of()));
            assertTrue(insideProbe.await(5, TimeUnit.SECONDS));

            GuardrailException concurrentBlocked = assertThrows(
                GuardrailException.class,
                () -> session.execute("fetch_price", Map.of())
            );
            assertEquals(ViolationCode.CIRCUIT_OPEN, concurrentBlocked.violation().code());
            assertTrue(concurrentBlocked.violation().message().contains("HALF_OPEN"));

            releaseProbe.countDown();
            ToolExecutionOutcome probeOutcome = probeFuture.get(5, TimeUnit.SECONDS);
            assertEquals(ToolExecutionStatus.COMPLETED, probeOutcome.status());
            assertEquals(CircuitBreakerState.CLOSED, breaker.stateOf("acct-conc", "fetch_price"));
        } finally {
            pool.shutdownNow();
        }

        InMemoryToolCircuitBreaker rlBreaker = new InMemoryToolCircuitBreaker(clock);
        InMemoryToolRateLimiter rlLimiter = new InMemoryToolRateLimiter(clock);
        AtomicBoolean rlFail = new AtomicBoolean(true);
        ToolSession rlSession = ToolSession.builder()
            .scopeKey("acct-half-rl")
            .clock(clock)
            .maxTotalCalls(10)
            .rateLimiter(rlLimiter)
            .circuitBreaker(rlBreaker)
            .registerTool(
                ToolPolicy.builder("ping")
                    .maxCalls(10)
                    .rateLimit(1, Duration.ofSeconds(10))
                    .circuitBreaker(1, Duration.ofSeconds(5))
                    .build(),
                args -> {
                    if (rlFail.get()) {
                        throw new UncertainExecutionException("down");
                    }
                    return ToolExecutionOutcome.completed(Map.of("ok", true));
                }
            )
            .build();

        assertEquals(ToolExecutionStatus.PENDING, rlSession.execute("ping", Map.of()).status());
        clock.advance(Duration.ofSeconds(5));
        GuardrailException rateLimitedHalfOpen = assertThrows(
            GuardrailException.class,
            () -> rlSession.execute("ping", Map.of())
        );
        assertEquals(ViolationCode.RATE_LIMITED, rateLimitedHalfOpen.violation().code());

        clock.advance(Duration.ofSeconds(5));
        rlFail.set(false);
        assertEquals(ToolExecutionStatus.COMPLETED, rlSession.execute("ping", Map.of()).status());
        assertEquals(CircuitBreakerState.CLOSED, rlBreaker.stateOf("acct-half-rl", "ping"));

        InMemoryToolCircuitBreaker replayBreaker = new InMemoryToolCircuitBreaker(clock);
        ToolExecutionStore racingReplayStore = new ToolExecutionStore() {
            @Override
            public Optional<ToolExecutionOutcome> findReplayedOutcome(
                String scopeKey,
                String toolName,
                String requestId,
                String payloadDigest
            ) {
                return Optional.empty();
            }

            @Override
            public ToolExecutionOutcome executeIdempotent(
                String scopeKey,
                String toolName,
                String requestId,
                String payloadDigest,
                java.util.function.Supplier<ToolExecutionOutcome> execution
            ) {
                return ToolExecutionOutcome.completed(Map.of("fromRace", true)).asReplayed();
            }
        };
        CircuitBreakerPolicy cbOne = new CircuitBreakerPolicy(1, Duration.ofSeconds(5));
        replayBreaker.recordFailure("acct-race", "mutate_item", cbOne);
        clock.advance(Duration.ofSeconds(5));

        ToolSession raceSession = ToolSession.builder()
            .scopeKey("acct-race")
            .clock(clock)
            .maxAccessLevel(AccessLevel.MUTATING)
            .executionStore(racingReplayStore)
            .circuitBreaker(replayBreaker)
            .registerTool(
                ToolPolicy.builder("mutate_item")
                    .accessLevel(AccessLevel.MUTATING)
                    .circuitBreaker(cbOne)
                    .build(),
                args -> ToolExecutionOutcome.completed(Map.of("ok", true))
            )
            .build();

        ToolExecutionOutcome raced = raceSession.execute("mutate_item", Map.of(), "req-race");
        assertTrue(raced.replayed());
        assertEquals(CircuitBreakerState.HALF_OPEN, replayBreaker.stateOf("acct-race", "mutate_item"));
        assertTrue(replayBreaker.tryAcquirePermission("acct-race", "mutate_item", cbOne).allowed());
    }

    @Test
    @SuppressWarnings("unchecked")
    void policyAndAuditContractsAlignWithResilienceFieldsAndViolationCodes() throws IOException {
        Map<String, Object> policySchema = CanonicalJson.parseObject(
            Files.readString(locateContractsDir().resolve("tool-policy-v1.schema.json"))
        );
        Map<String, Object> policyProps = (Map<String, Object>) policySchema.get("properties");

        ToolPolicy policy = ToolPolicy.builder("query_ledger")
            .accessLevel(AccessLevel.READ_ONLY)
            .maxCalls(5)
            .rateLimit(new RateLimitPolicy(3, Duration.ofSeconds(30)))
            .circuitBreaker(new CircuitBreakerPolicy(4, Duration.ofSeconds(60)))
            .build();

        Map<String, Object> serialized = CanonicalJson.parseObject(policy.toContractJson());
        assertTrue(policyProps.keySet().containsAll(serialized.keySet()));
        assertEquals(3L, serialized.get("rateLimitMaxCalls"));
        assertEquals(30000L, serialized.get("rateLimitWindowMs"));
        assertEquals(4L, serialized.get("circuitBreakerFailureThreshold"));
        assertEquals(60000L, serialized.get("circuitBreakerOpenDurationMs"));
        assertEquals(policy, ToolPolicy.fromContractJson(policy.toContractJson()));

        ToolPolicy legacy11 = new ToolPolicy(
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
            null
        );
        assertEquals(legacy11, ToolPolicy.fromContractJson(legacy11.toContractJson()));

        assertThrows(IllegalArgumentException.class, () -> ToolPolicy.fromContractMap(Map.of(
            "name", "bad_rl_1",
            "accessLevel", "READ_ONLY",
            "maxCalls", 1,
            "rateLimitMaxCalls", 5
        )));
        assertThrows(IllegalArgumentException.class, () -> ToolPolicy.fromContractMap(Map.of(
            "name", "bad_rl_2",
            "accessLevel", "READ_ONLY",
            "maxCalls", 1,
            "rateLimitWindowMs", 5000
        )));
        assertThrows(IllegalArgumentException.class, () -> ToolPolicy.fromContractMap(Map.of(
            "name", "bad_cb_1",
            "accessLevel", "READ_ONLY",
            "maxCalls", 1,
            "circuitBreakerFailureThreshold", 2
        )));
        assertThrows(IllegalArgumentException.class, () -> ToolPolicy.fromContractMap(Map.of(
            "name", "bad_cb_2",
            "accessLevel", "READ_ONLY",
            "maxCalls", 1,
            "circuitBreakerOpenDurationMs", 5000
        )));
        assertThrows(IllegalArgumentException.class, () -> ToolPolicy.fromContractMap(Map.of(
            "name", "bad_cb_3",
            "accessLevel", "READ_ONLY",
            "maxCalls", 1,
            "circuitBreakerFailureThreshold", 0,
            "circuitBreakerOpenDurationMs", 5000
        )));

        Map<String, Object> auditSchema = CanonicalJson.parseObject(
            Files.readString(locateContractsDir().resolve("audit-event-v1.schema.json"))
        );
        Map<String, Object> auditProps = (Map<String, Object>) auditSchema.get("properties");
        List<Object> violationEnum = (List<Object>) ((Map<String, Object>) auditProps.get("violationCode")).get("enum");

        MutableClock clock = new MutableClock(Instant.parse("2026-12-08T10:00:00Z"));
        AuditTrailListener audit = new AuditTrailListener(AuditLogFormatter.defaults(), clock, null);
        ToolSession session = ToolSession.builder()
            .clock(clock)
            .addListener(audit)
            .registerTool(
                ToolPolicy.builder("rl_tool").maxCalls(5).rateLimit(1, Duration.ofSeconds(10)).build(),
                args -> ToolExecutionOutcome.completed(Map.of("ok", true))
            )
            .registerTool(
                ToolPolicy.builder("cb_tool").maxCalls(5).circuitBreaker(1, Duration.ofSeconds(10)).build(),
                args -> {
                    throw new UncertainExecutionException("timeout");
                }
            )
            .build();

        session.execute("rl_tool", Map.of());
        assertThrows(GuardrailException.class, () -> session.execute("rl_tool", Map.of()));
        session.execute("cb_tool", Map.of());
        assertThrows(GuardrailException.class, () -> session.execute("cb_tool", Map.of()));

        List<String> lines = audit.toJsonLines();
        assertEquals(4, lines.size());
        Map<String, Object> rlEvent = CanonicalJson.parseObject(lines.get(1));
        Map<String, Object> cbEvent = CanonicalJson.parseObject(lines.get(3));
        assertEquals("RATE_LIMITED", rlEvent.get("violationCode"));
        assertEquals("CIRCUIT_OPEN", cbEvent.get("violationCode"));
        assertTrue(violationEnum.contains(rlEvent.get("violationCode")));
        assertTrue(violationEnum.contains(cbEvent.get("violationCode")));
        assertNotNull(rlEvent.get("timestamp"));
        assertNotNull(cbEvent.get("timestamp"));
    }
}
