package io.github.msbtff.toolguard.spring.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.github.msbtff.toolguard.core.ApprovalRequest;
import io.github.msbtff.toolguard.core.ApprovalTicket;
import io.github.msbtff.toolguard.core.ApprovalTicketStatus;
import io.github.msbtff.toolguard.core.CanonicalJson;
import io.github.msbtff.toolguard.core.CircuitBreakerPolicy;
import io.github.msbtff.toolguard.core.CircuitBreakerState;
import io.github.msbtff.toolguard.core.GuardrailException;
import io.github.msbtff.toolguard.core.RateLimitPolicy;
import io.github.msbtff.toolguard.core.ToolCircuitBreaker;
import io.github.msbtff.toolguard.core.ToolExecutionOutcome;
import io.github.msbtff.toolguard.core.ToolExecutionStatus;
import io.github.msbtff.toolguard.core.ToolRateLimiter;
import io.github.msbtff.toolguard.core.ViolationCode;
import io.github.msbtff.toolguard.spring.ToolGuardProperties;
import java.sql.SQLException;
import java.sql.SQLTimeoutException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.data.redis.core.script.RedisScript;

@Tag("unit")
class StoreSafetyUnitTest {

    @Test
    void redisCompositeKeyHashAvoidsDelimiterCollisions() {
        String key1 = RedisToolExecutionStore.compositeKeyHash("a::b", "c", "req-1");
        String key2 = RedisToolExecutionStore.compositeKeyHash("a", "b::c", "req-1");
        assertNotEquals(key1, key2);
        assertEquals(64, key1.length());
        assertEquals(key1, RedisToolExecutionStore.compositeKeyHash("a::b", "c", "req-1"));
    }

    @Test
    void jdbcLockTimeoutDetectionRecognizesStandardPostgresMariaDbAndH2Timeouts() {
        assertTrue(JdbcToolExecutionStore.isLockTimeout(new SQLTimeoutException("timeout")));
        assertTrue(JdbcToolExecutionStore.isLockTimeout(new SQLException("canceling statement", "57014")));
        assertTrue(JdbcToolExecutionStore.isLockTimeout(new SQLException("lock not available", "55P03")));
        assertTrue(JdbcToolExecutionStore.isLockTimeout(new SQLException("h2 timeout", "HYT00")));
        assertTrue(JdbcToolExecutionStore.isLockTimeout(new SQLException("lock wait timeout", "41000", 1205)));
        assertTrue(JdbcToolExecutionStore.isLockTimeout(new SQLException("statement timeout", "70100", 1969)));
        assertTrue(JdbcToolExecutionStore.isLockTimeout(new SQLException("query timeout", "HY000", 3024)));
        assertTrue(JdbcToolExecutionStore.isLockTimeout(new SQLException("lock nowait", "HY000", 3572)));
        assertFalse(JdbcToolExecutionStore.isLockTimeout(new SQLException("syntax error", "42601")));
    }

    @Test
    void jdbcPurgeIndexNameRespectsMaxIdentifierLengthAndDetectsDuplicateIndexErrors() {
        assertEquals(
            "idx_toolguard_executions_status_updated",
            JdbcToolExecutionStore.purgeIndexName("toolguard_executions")
        );
        String longTable = "a".repeat(60);
        String longIndex = JdbcToolExecutionStore.purgeIndexName(longTable);
        assertEquals(63, longIndex.length());
        assertTrue(longIndex.endsWith("_status_updated"));

        assertTrue(JdbcToolExecutionStore.isDuplicateIndex(new SQLException("already exists", "42P07")));
        assertTrue(JdbcToolExecutionStore.isDuplicateIndex(new SQLException("already exists", "42S11")));
        assertTrue(JdbcToolExecutionStore.isDuplicateIndex(new SQLException("dup key name", "42000", 1061)));
        assertFalse(JdbcToolExecutionStore.isDuplicateIndex(new SQLException("syntax error", "42601")));
    }

    @Test
    void storePropertiesExposeBoundedInMemoryAndJdbcLockTimeoutDefaults() {
        ToolGuardProperties props = new ToolGuardProperties();
        assertEquals(10_000, props.getStore().getInMemory().getMaxEntries());
        assertEquals(Duration.ofHours(24), props.getStore().getInMemory().getEntryTtl());
        assertEquals(Duration.ofSeconds(10), props.getStore().getJdbc().getLockTimeout());

        props.getStore().getInMemory().setMaxEntries(500);
        props.getStore().getInMemory().setEntryTtl(Duration.ofMinutes(30));
        props.getStore().getJdbc().setLockTimeout(Duration.ofSeconds(3));

        assertEquals(500, props.getStore().getInMemory().getMaxEntries());
        assertEquals(Duration.ofMinutes(30), props.getStore().getInMemory().getEntryTtl());
        assertEquals(Duration.ofSeconds(3), props.getStore().getJdbc().getLockTimeout());
    }

    @Test
    @SuppressWarnings("unchecked")
    void redisFindReplayedOutcomeHandlesReplayConflictPendingAndMissing() {
        StringRedisTemplate template = mock(StringRedisTemplate.class);
        ValueOperations<String, String> valueOps = mock(ValueOperations.class);
        when(template.opsForValue()).thenReturn(valueOps);

        RedisToolExecutionStore store = new RedisToolExecutionStore(template);
        String keyHash = RedisToolExecutionStore.compositeKeyHash("acct-r", "retry_disposal", "req-r-1");
        String stateKey = RedisToolExecutionStore.DEFAULT_KEY_PREFIX + "state:" + keyHash;

        when(valueOps.get(stateKey)).thenReturn(null);
        assertTrue(store.findReplayedOutcome("acct-r", "retry_disposal", "req-r-1", "digest-1").isEmpty());

        String pendingJson = CanonicalJson.stringify(Map.of(
            "payloadDigest", "digest-1",
            "status", "PENDING",
            "facts", Map.of()
        ));
        when(valueOps.get(stateKey)).thenReturn(pendingJson);
        assertTrue(store.findReplayedOutcome("acct-r", "retry_disposal", "req-r-1", "digest-1").isEmpty());

        String completedJson = CanonicalJson.stringify(Map.of(
            "payloadDigest", "digest-1",
            "status", "COMPLETED",
            "evidenceId", "E1",
            "facts", Map.of("movementId", 42L)
        ));
        when(valueOps.get(stateKey)).thenReturn(completedJson);
        Optional<ToolExecutionOutcome> replayed = store.findReplayedOutcome("acct-r", "retry_disposal", "req-r-1", "digest-1");
        assertTrue(replayed.isPresent());
        assertTrue(replayed.get().replayed());
        assertEquals(ToolExecutionStatus.COMPLETED, replayed.get().status());
        assertEquals(42L, replayed.get().facts().get("movementId"));

        GuardrailException conflict = assertThrows(
            GuardrailException.class,
            () -> store.findReplayedOutcome("acct-r", "retry_disposal", "req-r-1", "digest-other")
        );
        assertEquals(ViolationCode.IDEMPOTENCY_CONFLICT, conflict.violation().code());
    }

    @Test
    void approvalPropertiesAndApprovalGateKeyHashingAndIdentifiersAreValidated() {
        ToolGuardProperties props = new ToolGuardProperties();
        assertEquals(ToolGuardProperties.ApprovalType.DENY_ALL, props.getApproval().getType());
        assertEquals(10_000, props.getApproval().getInMemory().getMaxGrants());
        assertEquals("toolguard_approvals", props.getApproval().getJdbc().getTableName());
        assertTrue(props.getApproval().getJdbc().isInitializeSchema());
        assertEquals(Duration.ofSeconds(10), props.getApproval().getJdbc().getLockTimeout());
        assertEquals("toolguard:approval:", props.getApproval().getRedis().getKeyPrefix());

        props.getApproval().setType(ToolGuardProperties.ApprovalType.JDBC);
        props.getApproval().setAutoPendingTicketTtl(Duration.ofMinutes(15));
        props.getApproval().getInMemory().setMaxGrants(500);
        props.getApproval().getJdbc().setTableName("custom_approvals");
        props.getApproval().getJdbc().setInitializeSchema(false);
        props.getApproval().getJdbc().setLockTimeout(Duration.ofSeconds(4));
        props.getApproval().getRedis().setKeyPrefix("tg:apr:");

        assertEquals(ToolGuardProperties.ApprovalType.JDBC, props.getApproval().getType());
        assertEquals(Duration.ofMinutes(15), props.getApproval().getAutoPendingTicketTtl());
        assertEquals(500, props.getApproval().getInMemory().getMaxGrants());
        assertEquals("custom_approvals", props.getApproval().getJdbc().getTableName());
        assertFalse(props.getApproval().getJdbc().isInitializeSchema());
        assertEquals(Duration.ofSeconds(4), props.getApproval().getJdbc().getLockTimeout());
        assertEquals("tg:apr:", props.getApproval().getRedis().getKeyPrefix());

        String h1 = RedisApprovalGate.compositeTargetHash("a::b", "c", "d1");
        String h2 = RedisApprovalGate.compositeTargetHash("a", "b::c", "d1");
        assertNotEquals(h1, h2);
        assertEquals(64, h1.length());

        String longIdx = JdbcApprovalGate.indexName("a".repeat(60), "_status_updated");
        assertEquals(63, longIdx.length());
        assertTrue(longIdx.endsWith("_status_updated"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void resiliencePropertiesAndRedisResilienceKeyHashingAndScriptParsingAreValidated() {
        ToolGuardProperties props = new ToolGuardProperties();
        assertEquals(ToolGuardProperties.ResilienceType.IN_MEMORY, props.getResilience().getType());
        assertEquals(10_000, props.getResilience().getInMemory().getMaxBuckets());
        assertEquals(10_000, props.getResilience().getInMemory().getMaxCircuits());
        assertEquals("toolguard:rl:", props.getResilience().getRedis().getRateLimiterKeyPrefix());
        assertEquals("toolguard:cb:", props.getResilience().getRedis().getCircuitBreakerKeyPrefix());
        assertEquals(Duration.ofSeconds(30), props.getResilience().getRedis().getProbeLeaseTimeout());
        assertEquals(Duration.ofHours(24), props.getResilience().getRedis().getCircuitStateTtl());

        ToolGuardProperties.ResilienceProperties custom = new ToolGuardProperties.ResilienceProperties();
        custom.setType(ToolGuardProperties.ResilienceType.REDIS);
        ToolGuardProperties.ResilienceInMemoryProperties customInMem = new ToolGuardProperties.ResilienceInMemoryProperties();
        customInMem.setMaxBuckets(250);
        customInMem.setMaxCircuits(300);
        custom.setInMemory(customInMem);
        ToolGuardProperties.ResilienceRedisProperties customRedis = new ToolGuardProperties.ResilienceRedisProperties();
        customRedis.setRateLimiterKeyPrefix("tg:rl:");
        customRedis.setCircuitBreakerKeyPrefix("tg:cb:");
        customRedis.setProbeLeaseTimeout(Duration.ofSeconds(15));
        customRedis.setCircuitStateTtl(Duration.ofHours(6));
        custom.setRedis(customRedis);
        props.setResilience(custom);

        assertEquals(ToolGuardProperties.ResilienceType.REDIS, props.getResilience().getType());
        assertEquals(250, props.getResilience().getInMemory().getMaxBuckets());
        assertEquals(300, props.getResilience().getInMemory().getMaxCircuits());
        assertEquals("tg:rl:", props.getResilience().getRedis().getRateLimiterKeyPrefix());
        assertEquals("tg:cb:", props.getResilience().getRedis().getCircuitBreakerKeyPrefix());
        assertEquals(Duration.ofSeconds(15), props.getResilience().getRedis().getProbeLeaseTimeout());
        assertEquals(Duration.ofHours(6), props.getResilience().getRedis().getCircuitStateTtl());

        props.setPolicyBundleLocation("classpath:toolguard-policies.json");
        assertEquals("classpath:toolguard-policies.json", props.getPolicyBundleLocation());

        String rlHash1 = RedisToolRateLimiter.compositeKeyHash("a::b", "c");
        String rlHash2 = RedisToolRateLimiter.compositeKeyHash("a", "b::c");
        assertNotEquals(rlHash1, rlHash2);
        assertEquals(64, rlHash1.length());
        assertEquals(rlHash1, RedisToolCircuitBreaker.compositeKeyHash("a::b", "c"));

        StringRedisTemplate template = mock(StringRedisTemplate.class);
        Clock fixedClock = Clock.fixed(Instant.parse("2026-12-10T10:00:00Z"), ZoneOffset.UTC);

        assertThrows(
            IllegalArgumentException.class,
            () -> new RedisToolCircuitBreaker(template, "tg:cb:", Duration.ZERO, Duration.ofHours(1), fixedClock)
        );
        assertThrows(
            IllegalArgumentException.class,
            () -> new RedisToolCircuitBreaker(template, "tg:cb:", Duration.ofSeconds(5), Duration.ZERO, fixedClock)
        );

        RedisToolRateLimiter rl = new RedisToolRateLimiter(template, " ", fixedClock);
        RateLimitPolicy rlPolicy = new RateLimitPolicy(3, Duration.ofSeconds(10));
        when(template.execute(any(RedisScript.class), anyList(), any(), any(), any(), any(), any()))
            .thenReturn(List.of("1", "2", "0"))
            .thenReturn(List.of("0", "0", "4500"))
            .thenReturn(null);

        ToolRateLimiter.Decision rlAllowed = rl.tryAcquire("s1", "t1", rlPolicy);
        assertTrue(rlAllowed.allowed());
        assertEquals(2, rlAllowed.remaining());

        ToolRateLimiter.Decision rlBlocked = rl.tryAcquire("s1", "t1", rlPolicy);
        assertFalse(rlBlocked.allowed());
        assertEquals(Duration.ofMillis(4500), rlBlocked.retryAfter());

        assertThrows(IllegalStateException.class, () -> rl.tryAcquire("s1", "t1", rlPolicy));

        RedisToolCircuitBreaker cb = new RedisToolCircuitBreaker(
            template,
            "",
            Duration.ofSeconds(10),
            Duration.ofHours(1),
            fixedClock
        );
        CircuitBreakerPolicy cbPolicy = new CircuitBreakerPolicy(2, Duration.ofSeconds(15));
        when(template.execute(any(RedisScript.class), anyList(), any(), any(), any(), any()))
            .thenReturn(List.of("1", "HALF_OPEN", "0"))
            .thenReturn(List.of("0", "OPEN", "9000"))
            .thenReturn(null);

        ToolCircuitBreaker.Decision cbAllowed = cb.tryAcquirePermission("s1", "t1", cbPolicy);
        assertTrue(cbAllowed.allowed());
        assertEquals(CircuitBreakerState.HALF_OPEN, cbAllowed.state());

        ToolCircuitBreaker.Decision cbBlocked = cb.tryAcquirePermission("s1", "t1", cbPolicy);
        assertFalse(cbBlocked.allowed());
        assertEquals(CircuitBreakerState.OPEN, cbBlocked.state());
        assertEquals(Duration.ofMillis(9000), cbBlocked.retryAfter());

        assertThrows(IllegalStateException.class, () -> cb.tryAcquirePermission("s1", "t1", cbPolicy));

        when(template.execute(any(RedisScript.class), anyList(), any()))
            .thenReturn("HALF_OPEN")
            .thenReturn(null);
        assertEquals(CircuitBreakerState.HALF_OPEN, cb.stateOf("s1", "t1"));
        assertThrows(IllegalStateException.class, () -> cb.stateOf("s1", "t1"));

        cb.recordSuccess("s1", "t1");
        verify(template).delete(eq(RedisToolCircuitBreaker.DEFAULT_KEY_PREFIX + RedisToolCircuitBreaker.compositeKeyHash("s1", "t1")));
    }

    @Test
    @SuppressWarnings("unchecked")
    void redisApprovalGateValidatesApproverHandlesAtomicRequestScriptAndFailsOnInvalidCheckOutput() {
        StringRedisTemplate template = mock(StringRedisTemplate.class);
        Clock fixedClock = Clock.fixed(Instant.parse("2026-12-10T10:00:00Z"), ZoneOffset.UTC);
        RedisApprovalGate gate = new RedisApprovalGate(template, "tg:apr:", fixedClock, Duration.ofMinutes(5));

        assertThrows(
            IllegalArgumentException.class,
            () -> gate.grantByDigest("s1", "refund", "d1", "   ", Duration.ofMinutes(1))
        );
        assertThrows(
            IllegalArgumentException.class,
            () -> gate.approveTicket("apr-1", "", Duration.ofMinutes(1))
        );
        assertThrows(
            IllegalArgumentException.class,
            () -> gate.rejectTicket("apr-1", " ", "no")
        );

        long nowMs = fixedClock.millis();
        String existingDoc = CanonicalJson.stringify(Map.ofEntries(
            Map.entry("approvalId", "apr-existing"),
            Map.entry("scopeKey", "s1"),
            Map.entry("toolName", "refund"),
            Map.entry("payloadDigest", "d1"),
            Map.entry("status", "PENDING"),
            Map.entry("argumentsJson", "{}"),
            Map.entry("createdAtMs", nowMs),
            Map.entry("updatedAtMs", nowMs),
            Map.entry("expiresAtMs", nowMs + 60_000L)
        ));
        when(template.execute(any(RedisScript.class), anyList(), any(), any(), any(), any(), any(), any()))
            .thenReturn("EXISTING:" + existingDoc)
            .thenReturn("CREATED:" + existingDoc)
            .thenReturn(null)
            .thenReturn("BAD");

        ApprovalRequest req = new ApprovalRequest("sess", "s1", "refund", "req-1", "d1", Map.of("amount", 10L));
        ApprovalTicket existing = gate.requestApproval(req, Duration.ofMinutes(1));
        assertEquals("apr-existing", existing.approvalId());
        assertEquals(ApprovalTicketStatus.PENDING, existing.status());

        ApprovalTicket created = gate.requestApproval(req, Duration.ofMinutes(1));
        assertEquals("apr-existing", created.approvalId());

        assertThrows(IllegalStateException.class, () -> gate.requestApproval(req, Duration.ofMinutes(1)));
        assertThrows(IllegalStateException.class, () -> gate.requestApproval(req, Duration.ofMinutes(1)));

        when(template.execute(any(RedisScript.class), anyList(), any(), any(), any())).thenReturn(null);
        assertThrows(IllegalStateException.class, () -> gate.check(req));
    }
}
