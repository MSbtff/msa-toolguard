package io.github.msbtff.toolguard.spring.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.msbtff.toolguard.core.AccessLevel;
import io.github.msbtff.toolguard.core.AgentOutput;
import io.github.msbtff.toolguard.core.CircuitBreakerPolicy;
import io.github.msbtff.toolguard.core.CircuitBreakerState;
import io.github.msbtff.toolguard.core.GuardrailException;
import io.github.msbtff.toolguard.core.OutputVerifier;
import io.github.msbtff.toolguard.core.RateLimitPolicy;
import io.github.msbtff.toolguard.core.ToolCircuitBreaker;
import io.github.msbtff.toolguard.core.ToolExecutionOutcome;
import io.github.msbtff.toolguard.core.ToolExecutionStatus;
import io.github.msbtff.toolguard.core.ToolExecutionStore;
import io.github.msbtff.toolguard.core.ToolPolicy;
import io.github.msbtff.toolguard.core.ToolRateLimiter;
import io.github.msbtff.toolguard.core.ToolSession;
import io.github.msbtff.toolguard.core.UncertainExecutionException;
import io.github.msbtff.toolguard.core.VerificationResult;
import io.github.msbtff.toolguard.core.ViolationCode;
import io.github.msbtff.toolguard.spring.ToolGuardAutoConfiguration;
import io.github.msbtff.toolguard.spring.ToolSessionFactory;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

@Tag("integration")
@Testcontainers
class RedisToolExecutionStoreIntegrationTest {

    @Container
    static final GenericContainer<?> REDIS = new GenericContainer<>("redis:7.4-alpine")
        .withExposedPorts(6379);

    static LettuceConnectionFactory connectionFactory;
    static StringRedisTemplate redisTemplate;

    @BeforeAll
    static void setUpRedis() {
        RedisStandaloneConfiguration config = new RedisStandaloneConfiguration(
            REDIS.getHost(),
            REDIS.getMappedPort(6379)
        );
        connectionFactory = new LettuceConnectionFactory(config);
        connectionFactory.afterPropertiesSet();
        redisTemplate = new StringRedisTemplate(connectionFactory);
        redisTemplate.afterPropertiesSet();
    }

    @AfterAll
    static void tearDownRedis() {
        if (connectionFactory != null) {
            connectionFactory.destroy();
        }
    }

    @Test
    void recoversPendingAfterRestartAndEnforcesIdempotencyConflictAcrossStoreInstances() {
        AtomicInteger calls = new AtomicInteger(0);
        ToolPolicy policy = ToolPolicy.builder("retry_disposal")
            .accessLevel(AccessLevel.MUTATING)
            .maxCalls(5)
            .build();

        RedisToolExecutionStore store1 = new RedisToolExecutionStore(redisTemplate);
        ToolSession session1 = ToolSession.builder()
            .scopeKey("account-redis-1")
            .maxAccessLevel(AccessLevel.MUTATING)
            .executionStore(store1)
            .registerTool(policy, args -> {
                calls.incrementAndGet();
                throw new UncertainExecutionException("Downstream socket timeout");
            })
            .build();

        ToolExecutionOutcome pending = session1.execute("retry_disposal", Map.of("disposalId", "disp-r1"), "req-r1");
        assertEquals(ToolExecutionStatus.PENDING, pending.status());
        assertFalse(pending.replayed());
        assertEquals(ToolExecutionStatus.PENDING,
            store1.find("account-redis-1", "retry_disposal", "req-r1").orElseThrow().status());

        RedisToolExecutionStore store2 = new RedisToolExecutionStore(redisTemplate);
        ToolSession session2 = ToolSession.builder()
            .scopeKey("account-redis-1")
            .maxAccessLevel(AccessLevel.MUTATING)
            .executionStore(store2)
            .registerTool(policy, args -> {
                calls.incrementAndGet();
                return ToolExecutionOutcome.completed(Map.of("movementId", 4401L, "quantityAfter", 12L));
            })
            .build();

        GuardrailException conflict = assertThrows(
            GuardrailException.class,
            () -> session2.execute("retry_disposal", Map.of("disposalId", "disp-different"), "req-r1")
        );
        assertEquals(ViolationCode.IDEMPOTENCY_CONFLICT, conflict.violation().code());

        ToolExecutionOutcome completed = session2.execute("retry_disposal", Map.of("disposalId", "disp-r1"), "req-r1");
        assertEquals(ToolExecutionStatus.COMPLETED, completed.status());
        assertFalse(completed.replayed());
        assertEquals(4401L, completed.facts().get("movementId"));

        RedisToolExecutionStore store3 = new RedisToolExecutionStore(redisTemplate);
        ToolSession session3 = ToolSession.builder()
            .scopeKey("account-redis-1")
            .maxAccessLevel(AccessLevel.MUTATING)
            .executionStore(store3)
            .registerTool(policy, args -> {
                throw new AssertionError("Downstream must not be invoked on Redis replay");
            })
            .registerTool(
                ToolPolicy.builder("confirm_redis_settlement").requires("retry_disposal").maxCalls(1).build(),
                args -> ToolExecutionOutcome.completed(Map.of("ok", true))
            )
            .build();

        ToolExecutionOutcome replayed = session3.execute("retry_disposal", Map.of("disposalId", "disp-r1"), "req-r1");
        assertEquals(ToolExecutionStatus.COMPLETED, replayed.status());
        assertTrue(replayed.replayed());
        assertEquals(completed.evidenceId(), replayed.evidenceId());
        assertEquals(4401L, replayed.facts().get("movementId"));
        assertEquals(2, calls.get());
        assertTrue(session3.evidenceLedger().hasCompletedTool("retry_disposal"));

        ToolExecutionOutcome confirmed = session3.execute("confirm_redis_settlement", Map.of());
        VerificationResult verified = OutputVerifier.builder()
            .requireToolExecuted("retry_disposal")
            .requireToolExecuted("confirm_redis_settlement")
            .build()
            .verify(new AgentOutput("confirmed", List.of(replayed.evidenceId(), confirmed.evidenceId()), Map.of()), session3.evidenceLedger());
        assertTrue(verified.verified());
    }

    @Test
    void fencedLuaWritePreventsExpiredLockHolderFromOverwritingNewerCommittedState() throws Exception {
        RedisToolExecutionStore store = new RedisToolExecutionStore(
            redisTemplate,
            "toolguard:fence:",
            Duration.ofMillis(200),
            Duration.ofSeconds(3),
            Duration.ofMinutes(5)
        );
        CountDownLatch worker1Started = new CountDownLatch(1);
        CountDownLatch worker2Committed = new CountDownLatch(1);

        try (ExecutorService pool = Executors.newFixedThreadPool(2)) {
            Future<ToolExecutionOutcome> staleWorker = pool.submit(() -> store.executeIdempotent(
                "acct-fence",
                "retry_disposal",
                "req-fence-1",
                "digest-same",
                () -> {
                    worker1Started.countDown();
                    try {
                        assertTrue(worker2Committed.await(5, TimeUnit.SECONDS));
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    return ToolExecutionOutcome.completed(Map.of("winner", "stale-worker-1"));
                }
            ));

            assertTrue(worker1Started.await(5, TimeUnit.SECONDS));
            Thread.sleep(280);

            ToolExecutionOutcome freshOutcome = store.executeIdempotent(
                "acct-fence",
                "retry_disposal",
                "req-fence-1",
                "digest-same",
                () -> ToolExecutionOutcome.completed(Map.of("winner", "fresh-worker-2"))
            );
            worker2Committed.countDown();

            assertEquals(ToolExecutionStatus.COMPLETED, freshOutcome.status());
            assertEquals("fresh-worker-2", freshOutcome.facts().get("winner"));

            ToolExecutionOutcome staleOutcome = staleWorker.get(5, TimeUnit.SECONDS);
            assertEquals(ToolExecutionStatus.PENDING, staleOutcome.status());
            assertTrue(staleOutcome.message().contains("lock expired"));

            ToolExecutionOutcome persisted = store.find("acct-fence", "retry_disposal", "req-fence-1").orElseThrow();
            assertEquals(ToolExecutionStatus.COMPLETED, persisted.status());
            assertEquals("fresh-worker-2", persisted.facts().get("winner"));
        }
    }

    @Test
    void serializesConcurrentRetriesWithDistributedRedisLock() throws Exception {
        RedisToolExecutionStore store = new RedisToolExecutionStore(redisTemplate);
        AtomicInteger executions = new AtomicInteger(0);
        ToolPolicy policy = ToolPolicy.builder("retry_disposal")
            .accessLevel(AccessLevel.MUTATING)
            .maxCalls(16)
            .build();

        int concurrency = 16;
        CyclicBarrier barrier = new CyclicBarrier(concurrency);
        try (ExecutorService pool = Executors.newFixedThreadPool(concurrency)) {
            List<Future<ToolExecutionOutcome>> futures = new ArrayList<>();
            for (int i = 0; i < concurrency; i++) {
                futures.add(pool.submit(() -> {
                    ToolSession session = ToolSession.builder()
                        .scopeKey("account-redis-concurrent")
                        .maxAccessLevel(AccessLevel.MUTATING)
                        .executionStore(store)
                        .registerTool(policy, args -> {
                            executions.incrementAndGet();
                            try {
                                Thread.sleep(80);
                            } catch (InterruptedException e) {
                                Thread.currentThread().interrupt();
                            }
                            return ToolExecutionOutcome.completed(Map.of("movementId", 999L));
                        })
                        .build();
                    barrier.await(10, TimeUnit.SECONDS);
                    return session.execute("retry_disposal", Map.of("disposalId", "disp-rlock"), "req-rlock-1");
                }));
            }

            int freshCount = 0;
            int replayedCount = 0;
            for (Future<ToolExecutionOutcome> future : futures) {
                ToolExecutionOutcome outcome = future.get(20, TimeUnit.SECONDS);
                assertEquals(ToolExecutionStatus.COMPLETED, outcome.status());
                assertEquals(999L, outcome.facts().get("movementId"));
                if (outcome.replayed()) {
                    replayedCount++;
                } else {
                    freshCount++;
                }
            }
            assertEquals(1, executions.get());
            assertEquals(1, freshCount);
            assertEquals(concurrency - 1, replayedCount);
        }
    }

    @Test
    void autoConfiguresRedisToolExecutionStoreWhenPropertyIsSet() {
        new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ToolGuardAutoConfiguration.class))
            .withBean(StringRedisTemplate.class, () -> redisTemplate)
            .withPropertyValues(
                "toolguard.store.type=redis",
                "toolguard.store.redis.key-prefix=toolguard:auto:"
            )
            .run(context -> {
                ToolExecutionStore store = context.getBean(ToolExecutionStore.class);
                assertInstanceOf(RedisToolExecutionStore.class, store);
                ToolSessionFactory factory = context.getBean(ToolSessionFactory.class);
                ToolSession session = factory.newSession("auto-redis-scope")
                    .maxAccessLevel(AccessLevel.MUTATING)
                    .registerTool(
                        ToolPolicy.builder("mutate_stock").accessLevel(AccessLevel.MUTATING).build(),
                        args -> ToolExecutionOutcome.completed(Map.of("ok", true))
                    )
                    .build();
                ToolExecutionOutcome first = session.execute("mutate_stock", Map.of("id", 7L), "req-rauto-1");
                ToolExecutionOutcome second = session.execute("mutate_stock", Map.of("id", 7L), "req-rauto-1");
                assertFalse(first.replayed());
                assertTrue(second.replayed());
            });
    }

    @Test
    void redisApprovalGateSupportsHitlTicketsAndAtomicSingleUseUnder16Threads() throws Exception {
        RedisApprovalGate gate = new RedisApprovalGate(
            redisTemplate,
            "toolguard:test:apr:",
            java.time.Clock.systemUTC(),
            Duration.ofMinutes(10)
        );
        ToolPolicy policy = ToolPolicy.builder("refund_redis")
            .accessLevel(AccessLevel.MUTATING)
            .maxCalls(5)
            .requireApproval(true)
            .build();
        ToolSession session = ToolSession.builder()
            .scopeKey("acct-r-apr")
            .maxAccessLevel(AccessLevel.MUTATING)
            .approvalGate(gate)
            .registerTool(policy, args -> ToolExecutionOutcome.completed(Map.of("ok", true)))
            .build();

        Map<String, Object> args = Map.of("amount", 300L, "api_key", "redis-secret");
        GuardrailException blocked = assertThrows(
            GuardrailException.class,
            () -> session.execute("refund_redis", args, "req-r-apr-1")
        );
        assertEquals(ViolationCode.APPROVAL_REQUIRED, blocked.violation().code());

        var pending = gate.listPending("acct-r-apr");
        assertEquals(1, pending.size());
        assertEquals("[REDACTED]", pending.get(0).arguments().get("api_key"));
        assertTrue(blocked.violation().repairHint().contains(pending.get(0).approvalId()));

        var approved = gate.approveTicket(pending.get(0).approvalId(), "ops-redis", Duration.ofMinutes(5));
        assertEquals(io.github.msbtff.toolguard.core.ApprovalTicketStatus.APPROVED, approved.status());
        assertEquals(0, gate.listPending("acct-r-apr").size());

        ToolExecutionOutcome done = session.execute("refund_redis", args, "req-r-apr-1");
        assertEquals(ToolExecutionStatus.COMPLETED, done.status());

        var toReject = gate.requestApproval(
            new io.github.msbtff.toolguard.core.ApprovalRequest(
                "s-rej", "acct-r-apr", "refund_redis", "req-r-rej",
                io.github.msbtff.toolguard.core.CanonicalDigest.sha256(Map.of("amount", 999L)),
                Map.of("amount", 999L)
            ),
            Duration.ofMinutes(5)
        );
        var rejected = gate.rejectTicket(toReject.approvalId(), "sec-redis", "too large");
        assertEquals(io.github.msbtff.toolguard.core.ApprovalTicketStatus.REJECTED, rejected.status());
        assertFalse(gate.revoke(toReject.approvalId()));

        int concurrency = 16;
        Map<String, Object> raceArgs = Map.of("amount", 555L);
        String digest = io.github.msbtff.toolguard.core.CanonicalDigest.sha256(raceArgs);
        gate.grantByDigest("acct-r-race", "refund_redis", digest, "ops-redis", Duration.ofMinutes(5));
        CyclicBarrier barrier = new CyclicBarrier(concurrency);
        try (ExecutorService pool = Executors.newFixedThreadPool(concurrency)) {
            List<Future<Boolean>> futures = new ArrayList<>();
            for (int i = 0; i < concurrency; i++) {
                final String reqId = "req-r-race-" + i;
                futures.add(pool.submit(() -> {
                    barrier.await(10, TimeUnit.SECONDS);
                    return gate.check(new io.github.msbtff.toolguard.core.ApprovalRequest(
                        "s-" + reqId, "acct-r-race", "refund_redis", reqId, digest, raceArgs
                    )).approved();
                }));
            }
            long winners = 0;
            for (Future<Boolean> f : futures) {
                if (f.get(15, TimeUnit.SECONDS)) {
                    winners++;
                }
            }
            assertEquals(1L, winners);
        }

        Map<String, Object> pendingArgs = Map.of("amount", 777L);
        String pendingDigest = io.github.msbtff.toolguard.core.CanonicalDigest.sha256(pendingArgs);
        CyclicBarrier pendingBarrier = new CyclicBarrier(concurrency);
        try (ExecutorService pool = Executors.newFixedThreadPool(concurrency)) {
            List<Future<String>> ticketIds = new ArrayList<>();
            for (int i = 0; i < concurrency; i++) {
                final String reqId = "req-r-pend-" + i;
                ticketIds.add(pool.submit(() -> {
                    pendingBarrier.await(10, TimeUnit.SECONDS);
                    return gate.requestApproval(
                        new io.github.msbtff.toolguard.core.ApprovalRequest(
                            "s-" + reqId, "acct-r-pend-race", "refund_redis", reqId, pendingDigest, pendingArgs
                        ),
                        Duration.ofMinutes(5)
                    ).approvalId();
                }));
            }
            java.util.Set<String> uniqueIds = new java.util.HashSet<>();
            for (Future<String> f : ticketIds) {
                uniqueIds.add(f.get(15, TimeUnit.SECONDS));
            }
            assertEquals(1, uniqueIds.size());
            assertEquals(1, gate.listPending("acct-r-pend-race").size());
        }

        String ttlDigest = io.github.msbtff.toolguard.core.CanonicalDigest.sha256(Map.of("amount", 888L));
        gate.grantByDigest("acct-r-ttl", "refund_redis", ttlDigest, "ops-long", Duration.ofHours(2));
        String targetKey = "toolguard:test:apr:target:"
            + RedisApprovalGate.compositeTargetHash("acct-r-ttl", "refund_redis", ttlDigest);
        Long ttlBefore = redisTemplate.getExpire(targetKey, TimeUnit.SECONDS);
        gate.grantByDigest("acct-r-ttl", "refund_redis", ttlDigest, "ops-short", Duration.ofSeconds(30));
        Long ttlAfter = redisTemplate.getExpire(targetKey, TimeUnit.SECONDS);
        assertTrue(ttlBefore != null && ttlAfter != null && ttlAfter >= ttlBefore - 5);
    }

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

    @Test
    void redisRateLimiterSharesSlidingWindowAcrossInstancesAndEnforcesExactLimitUnder16Threads() throws Exception {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-10T10:00:00Z"));
        RedisToolRateLimiter rl1 = new RedisToolRateLimiter(redisTemplate, "toolguard:test:rl:", clock);
        RedisToolRateLimiter rl2 = new RedisToolRateLimiter(redisTemplate, "toolguard:test:rl:", clock);
        RateLimitPolicy policy = new RateLimitPolicy(2, Duration.ofSeconds(10));

        ToolRateLimiter.Decision d1 = rl1.tryAcquire("tenant-rl-1", "search", policy);
        assertTrue(d1.allowed());
        assertEquals(1, d1.remaining());

        clock.advance(Duration.ofSeconds(3));
        ToolRateLimiter.Decision d2 = rl2.tryAcquire("tenant-rl-1", "search", policy);
        assertTrue(d2.allowed());
        assertEquals(0, d2.remaining());

        clock.advance(Duration.ofSeconds(2));
        ToolRateLimiter.Decision d3 = rl1.tryAcquire("tenant-rl-1", "search", policy);
        assertFalse(d3.allowed());
        assertEquals(Duration.ofSeconds(5), d3.retryAfter());

        assertTrue(rl2.tryAcquire("tenant-rl-2", "search", policy).allowed());
        assertTrue(rl2.tryAcquire("tenant-rl-1", "other_tool", policy).allowed());

        clock.advance(Duration.ofSeconds(5));
        ToolRateLimiter.Decision d4 = rl2.tryAcquire("tenant-rl-1", "search", policy);
        assertTrue(d4.allowed());
        assertEquals(0, d4.remaining());

        int concurrency = 16;
        int limit = 5;
        RateLimitPolicy burstPolicy = new RateLimitPolicy(limit, Duration.ofSeconds(30));
        CyclicBarrier barrier = new CyclicBarrier(concurrency);
        try (ExecutorService pool = Executors.newFixedThreadPool(concurrency)) {
            List<Future<Boolean>> futures = new ArrayList<>();
            for (int i = 0; i < concurrency; i++) {
                final RedisToolRateLimiter instance = (i % 2 == 0) ? rl1 : rl2;
                futures.add(pool.submit(() -> {
                    barrier.await(10, TimeUnit.SECONDS);
                    return instance.tryAcquire("tenant-rl-burst", "burst_tool", burstPolicy).allowed();
                }));
            }
            long allowed = 0;
            for (Future<Boolean> f : futures) {
                if (f.get(15, TimeUnit.SECONDS)) {
                    allowed++;
                }
            }
            assertEquals(limit, allowed);
        }
    }

    @Test
    void redisCircuitBreakerCoordinatesStatesSingleHalfOpenProbeAndLeaseRecoveryAcrossInstances() throws Exception {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-10T10:00:00Z"));
        RedisToolCircuitBreaker cb1 = new RedisToolCircuitBreaker(
            redisTemplate,
            "toolguard:test:cb:",
            Duration.ofSeconds(2),
            Duration.ofMinutes(10),
            clock
        );
        RedisToolCircuitBreaker cb2 = new RedisToolCircuitBreaker(
            redisTemplate,
            "toolguard:test:cb:",
            Duration.ofSeconds(2),
            Duration.ofMinutes(10),
            clock
        );
        CircuitBreakerPolicy cbPolicy = new CircuitBreakerPolicy(2, Duration.ofSeconds(10));
        ToolPolicy toolPolicy = ToolPolicy.builder("downstream_call")
            .maxCalls(20)
            .circuitBreaker(cbPolicy)
            .build();

        assertEquals(CircuitBreakerState.CLOSED, cb1.stateOf("tenant-cb", "downstream_call"));

        AtomicInteger mode = new AtomicInteger(0);
        ToolSession pod1 = ToolSession.builder()
            .scopeKey("tenant-cb")
            .clock(clock)
            .circuitBreaker(cb1)
            .registerTool(toolPolicy, args -> {
                if (mode.get() == 1) {
                    return ToolExecutionOutcome.rejected("BAD_REQUEST", "domain rejected", Map.of());
                }
                if (mode.get() == 2) {
                    throw new UncertainExecutionException("socket timeout");
                }
                if (mode.get() == 3) {
                    throw new IllegalStateException("upstream 503");
                }
                return ToolExecutionOutcome.completed(Map.of("ok", true));
            })
            .build();

        ToolSession pod2 = ToolSession.builder()
            .scopeKey("tenant-cb")
            .clock(clock)
            .circuitBreaker(cb2)
            .registerTool(toolPolicy, args -> ToolExecutionOutcome.completed(Map.of("fromPod2", true)))
            .build();

        mode.set(2);
        assertEquals(ToolExecutionStatus.PENDING, pod1.execute("downstream_call", Map.of()).status());
        assertEquals(CircuitBreakerState.CLOSED, cb2.stateOf("tenant-cb", "downstream_call"));

        mode.set(1);
        assertEquals(ToolExecutionStatus.REJECTED, pod1.execute("downstream_call", Map.of()).status());
        assertEquals(CircuitBreakerState.CLOSED, cb2.stateOf("tenant-cb", "downstream_call"));

        mode.set(2);
        assertEquals(ToolExecutionStatus.PENDING, pod1.execute("downstream_call", Map.of()).status());
        mode.set(3);
        assertThrows(IllegalStateException.class, () -> pod1.execute("downstream_call", Map.of()));
        assertEquals(CircuitBreakerState.OPEN, cb2.stateOf("tenant-cb", "downstream_call"));

        GuardrailException pod2Blocked = assertThrows(
            GuardrailException.class,
            () -> pod2.execute("downstream_call", Map.of())
        );
        assertEquals(ViolationCode.CIRCUIT_OPEN, pod2Blocked.violation().code());

        clock.advance(Duration.ofSeconds(10));
        assertEquals(CircuitBreakerState.HALF_OPEN, cb2.stateOf("tenant-cb", "downstream_call"));

        int concurrency = 16;
        CyclicBarrier barrier = new CyclicBarrier(concurrency);
        try (ExecutorService pool = Executors.newFixedThreadPool(concurrency)) {
            List<Future<ToolCircuitBreaker.Decision>> futures = new ArrayList<>();
            for (int i = 0; i < concurrency; i++) {
                final RedisToolCircuitBreaker instance = (i % 2 == 0) ? cb1 : cb2;
                futures.add(pool.submit(() -> {
                    barrier.await(10, TimeUnit.SECONDS);
                    return instance.tryAcquirePermission("tenant-cb", "downstream_call", cbPolicy);
                }));
            }
            long winners = 0;
            for (Future<ToolCircuitBreaker.Decision> f : futures) {
                ToolCircuitBreaker.Decision d = f.get(15, TimeUnit.SECONDS);
                assertEquals(CircuitBreakerState.HALF_OPEN, d.state());
                if (d.allowed()) {
                    winners++;
                }
            }
            assertEquals(1L, winners);
        }

        cb1.releasePermission("tenant-cb", "downstream_call");
        assertTrue(cb2.tryAcquirePermission("tenant-cb", "downstream_call", cbPolicy).allowed());

        cb2.recordFailure("tenant-cb", "downstream_call", cbPolicy);
        assertEquals(CircuitBreakerState.OPEN, cb1.stateOf("tenant-cb", "downstream_call"));

        clock.advance(Duration.ofSeconds(10));
        assertTrue(cb1.tryAcquirePermission("tenant-cb", "downstream_call", cbPolicy).allowed());
        assertFalse(cb2.tryAcquirePermission("tenant-cb", "downstream_call", cbPolicy).allowed());

        clock.advance(Duration.ofSeconds(2));
        ToolExecutionOutcome recovered = pod2.execute("downstream_call", Map.of());
        assertEquals(ToolExecutionStatus.COMPLETED, recovered.status());
        assertEquals(CircuitBreakerState.CLOSED, cb1.stateOf("tenant-cb", "downstream_call"));
        assertEquals(CircuitBreakerState.CLOSED, cb2.stateOf("tenant-cb", "downstream_call"));
    }

    @Test
    void autoConfiguresRedisResilienceBeansAndSharesLimitsAndCircuitsAcrossSessions() {
        new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ToolGuardAutoConfiguration.class))
            .withBean(StringRedisTemplate.class, () -> redisTemplate)
            .withPropertyValues(
                "toolguard.resilience.type=redis",
                "toolguard.resilience.redis.rate-limiter-key-prefix=toolguard:auto:rl:",
                "toolguard.resilience.redis.circuit-breaker-key-prefix=toolguard:auto:cb:",
                "toolguard.resilience.redis.probe-lease-timeout=10s"
            )
            .run(context -> {
                assertInstanceOf(RedisToolRateLimiter.class, context.getBean(ToolRateLimiter.class));
                assertInstanceOf(RedisToolCircuitBreaker.class, context.getBean(ToolCircuitBreaker.class));

                ToolSessionFactory factory = context.getBean(ToolSessionFactory.class);
                ToolPolicy rlPolicy = ToolPolicy.builder("redis_rl_tool")
                    .maxCalls(5)
                    .rateLimit(2, Duration.ofMinutes(1))
                    .build();
                ToolPolicy cbPolicy = ToolPolicy.builder("redis_cb_tool")
                    .maxCalls(5)
                    .circuitBreaker(2, Duration.ofMinutes(1))
                    .build();

                ToolSession s1 = factory.newSession("auto-res-tenant")
                    .registerTool(rlPolicy, args -> ToolExecutionOutcome.completed(Map.of("ok", true)))
                    .registerTool(cbPolicy, args -> {
                        throw new UncertainExecutionException("upstream down");
                    })
                    .build();
                ToolSession s2 = factory.newSession("auto-res-tenant")
                    .registerTool(rlPolicy, args -> ToolExecutionOutcome.completed(Map.of("ok", true)))
                    .registerTool(cbPolicy, args -> ToolExecutionOutcome.completed(Map.of("ok", true)))
                    .build();

                assertEquals(ToolExecutionStatus.COMPLETED, s1.execute("redis_rl_tool", Map.of()).status());
                assertEquals(ToolExecutionStatus.COMPLETED, s2.execute("redis_rl_tool", Map.of()).status());
                GuardrailException rlBlocked = assertThrows(
                    GuardrailException.class,
                    () -> s2.execute("redis_rl_tool", Map.of())
                );
                assertEquals(ViolationCode.RATE_LIMITED, rlBlocked.violation().code());

                assertEquals(ToolExecutionStatus.PENDING, s1.execute("redis_cb_tool", Map.of()).status());
                assertEquals(ToolExecutionStatus.PENDING, s1.execute("redis_cb_tool", Map.of()).status());
                GuardrailException cbBlocked = assertThrows(
                    GuardrailException.class,
                    () -> s2.execute("redis_cb_tool", Map.of())
                );
                assertEquals(ViolationCode.CIRCUIT_OPEN, cbBlocked.violation().code());
            });
    }
}
