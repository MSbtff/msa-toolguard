package io.github.msbtff.toolguard.spring.store;

import io.github.msbtff.toolguard.core.CanonicalDigest;
import io.github.msbtff.toolguard.core.CircuitBreakerPolicy;
import io.github.msbtff.toolguard.core.CircuitBreakerState;
import io.github.msbtff.toolguard.core.ToolCircuitBreaker;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;

/**
 * Redis-backed distributed 3-state ({@code CLOSED} / {@code OPEN} / {@code HALF_OPEN})
 * {@link ToolCircuitBreaker} using single-key atomic Lua scripts over a Redis Hash.
 * Grants a lease-bounded single {@code HALF_OPEN} probe slot across all service instances so
 * crashed probe holders automatically recover after {@code probeLeaseTimeout}.
 */
public final class RedisToolCircuitBreaker implements ToolCircuitBreaker {
    public static final String DEFAULT_KEY_PREFIX = "toolguard:cb:";
    public static final Duration DEFAULT_PROBE_LEASE_TIMEOUT = Duration.ofSeconds(30);
    public static final Duration DEFAULT_STATE_TTL = Duration.ofHours(24);
    private static final long HALF_OPEN_RETRY_AFTER_MS = 100L;
    private static final long EXTRA_TTL_BUFFER_MS = 60_000L;

    @SuppressWarnings("rawtypes")
    private static final DefaultRedisScript<List> TRY_ACQUIRE_SCRIPT = new DefaultRedisScript<>(
        "local key = KEYS[1] "
            + "local nowMs = tonumber(ARGV[1]) "
            + "local probeLeaseMs = tonumber(ARGV[2]) "
            + "local halfOpenRetryMs = tonumber(ARGV[4]) "
            + "local state = redis.call('HGET', key, 'state') "
            + "if not state or state == 'CLOSED' then "
            + "  return {'1', 'CLOSED', '0'} "
            + "end "
            + "if state == 'OPEN' then "
            + "  local openUntilMs = tonumber(redis.call('HGET', key, 'openUntilMs') or '0') "
            + "  if nowMs < openUntilMs then "
            + "    return {'0', 'OPEN', string.format('%.0f', math.max(0, openUntilMs - nowMs))} "
            + "  end "
            + "  redis.call('HSET', key, 'state', 'HALF_OPEN', 'probeUntilMs', string.format('%.0f', nowMs + probeLeaseMs)) "
            + "  redis.call('PEXPIRE', key, ARGV[3]) "
            + "  return {'1', 'HALF_OPEN', '0'} "
            + "end "
            + "if state == 'HALF_OPEN' then "
            + "  local probeUntilMs = tonumber(redis.call('HGET', key, 'probeUntilMs') or '0') "
            + "  if nowMs < probeUntilMs then "
            + "    return {'0', 'HALF_OPEN', string.format('%.0f', halfOpenRetryMs)} "
            + "  end "
            + "  redis.call('HSET', key, 'probeUntilMs', string.format('%.0f', nowMs + probeLeaseMs)) "
            + "  redis.call('PEXPIRE', key, ARGV[3]) "
            + "  return {'1', 'HALF_OPEN', '0'} "
            + "end "
            + "return {'1', 'CLOSED', '0'}",
        List.class
    );

    private static final DefaultRedisScript<String> RECORD_FAILURE_SCRIPT = new DefaultRedisScript<>(
        "local key = KEYS[1] "
            + "local nowMs = tonumber(ARGV[1]) "
            + "local threshold = tonumber(ARGV[2]) "
            + "local openDurationMs = tonumber(ARGV[3]) "
            + "local state = redis.call('HGET', key, 'state') "
            + "if state == 'HALF_OPEN' then "
            + "  redis.call('HSET', key, 'state', 'OPEN', 'openUntilMs', string.format('%.0f', nowMs + openDurationMs), 'probeUntilMs', '0') "
            + "  redis.call('PEXPIRE', key, ARGV[4]) "
            + "  return 'OPEN' "
            + "end "
            + "local failures = tonumber(redis.call('HINCRBY', key, 'failures', 1)) "
            + "if failures >= threshold then "
            + "  redis.call('HSET', key, 'state', 'OPEN', 'openUntilMs', string.format('%.0f', nowMs + openDurationMs), 'probeUntilMs', '0') "
            + "  redis.call('PEXPIRE', key, ARGV[4]) "
            + "  return 'OPEN' "
            + "end "
            + "redis.call('HSET', key, 'state', 'CLOSED', 'openUntilMs', '0', 'probeUntilMs', '0') "
            + "redis.call('PEXPIRE', key, ARGV[4]) "
            + "return 'CLOSED'",
        String.class
    );

    private static final DefaultRedisScript<Long> RELEASE_PERMISSION_SCRIPT = new DefaultRedisScript<>(
        "local key = KEYS[1] "
            + "if redis.call('HGET', key, 'state') == 'HALF_OPEN' then "
            + "  redis.call('HSET', key, 'probeUntilMs', '0') "
            + "  return 1 "
            + "end "
            + "return 0",
        Long.class
    );

    private static final DefaultRedisScript<String> STATE_OF_SCRIPT = new DefaultRedisScript<>(
        "local key = KEYS[1] "
            + "local nowMs = tonumber(ARGV[1]) "
            + "local state = redis.call('HGET', key, 'state') "
            + "if not state then "
            + "  return 'CLOSED' "
            + "end "
            + "if state == 'OPEN' then "
            + "  local openUntilMs = tonumber(redis.call('HGET', key, 'openUntilMs') or '0') "
            + "  if nowMs >= openUntilMs then "
            + "    return 'HALF_OPEN' "
            + "  end "
            + "end "
            + "return state",
        String.class
    );

    private final StringRedisTemplate redisTemplate;
    private final String keyPrefix;
    private final Duration probeLeaseTimeout;
    private final Duration stateTtl;
    private final Clock clock;

    public RedisToolCircuitBreaker(StringRedisTemplate redisTemplate) {
        this(redisTemplate, DEFAULT_KEY_PREFIX, DEFAULT_PROBE_LEASE_TIMEOUT, DEFAULT_STATE_TTL, Clock.systemUTC());
    }

    public RedisToolCircuitBreaker(
        StringRedisTemplate redisTemplate,
        String keyPrefix,
        Duration probeLeaseTimeout,
        Duration stateTtl,
        Clock clock
    ) {
        this.redisTemplate = Objects.requireNonNull(redisTemplate, "redisTemplate");
        this.keyPrefix = (keyPrefix == null || keyPrefix.isBlank()) ? DEFAULT_KEY_PREFIX : keyPrefix;
        this.probeLeaseTimeout = requirePositiveMs(probeLeaseTimeout, "probeLeaseTimeout");
        this.stateTtl = requirePositiveMs(stateTtl, "stateTtl");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    static String compositeKeyHash(String scopeKey, String toolName) {
        return CanonicalDigest.sha256(List.of(scopeKey, toolName));
    }

    @Override
    @SuppressWarnings("unchecked")
    public Decision tryAcquirePermission(String scopeKey, String toolName, CircuitBreakerPolicy policy) {
        Objects.requireNonNull(scopeKey, "scopeKey");
        Objects.requireNonNull(toolName, "toolName");
        Objects.requireNonNull(policy, "policy");

        long nowMs = clock.millis();
        long probeLeaseMs = probeLeaseTimeout.toMillis();
        long expireMs = computeExpireMs(policy.openDuration().toMillis());
        List<Object> result = redisTemplate.execute(
            TRY_ACQUIRE_SCRIPT,
            List.of(circuitKey(scopeKey, toolName)),
            String.valueOf(nowMs),
            String.valueOf(probeLeaseMs),
            String.valueOf(expireMs),
            String.valueOf(HALF_OPEN_RETRY_AFTER_MS)
        );
        if (result == null || result.size() < 3) {
            throw new IllegalStateException("Redis circuit breaker script returned invalid result");
        }

        boolean allowed = "1".equals(String.valueOf(result.get(0)));
        CircuitBreakerState state = CircuitBreakerState.valueOf(String.valueOf(result.get(1)));
        if (allowed) {
            return Decision.allow(state);
        }
        long retryAfterMs = Math.max(0L, Long.parseLong(String.valueOf(result.get(2))));
        return Decision.reject(state, Duration.ofMillis(retryAfterMs));
    }

    @Override
    public void recordSuccess(String scopeKey, String toolName) {
        Objects.requireNonNull(scopeKey, "scopeKey");
        Objects.requireNonNull(toolName, "toolName");
        redisTemplate.delete(circuitKey(scopeKey, toolName));
    }

    @Override
    public void recordFailure(String scopeKey, String toolName, CircuitBreakerPolicy policy) {
        Objects.requireNonNull(scopeKey, "scopeKey");
        Objects.requireNonNull(toolName, "toolName");
        Objects.requireNonNull(policy, "policy");

        long nowMs = clock.millis();
        long openDurationMs = policy.openDuration().toMillis();
        long expireMs = computeExpireMs(openDurationMs);
        redisTemplate.execute(
            RECORD_FAILURE_SCRIPT,
            List.of(circuitKey(scopeKey, toolName)),
            String.valueOf(nowMs),
            String.valueOf(policy.failureThreshold()),
            String.valueOf(openDurationMs),
            String.valueOf(expireMs)
        );
    }

    @Override
    public void releasePermission(String scopeKey, String toolName) {
        Objects.requireNonNull(scopeKey, "scopeKey");
        Objects.requireNonNull(toolName, "toolName");
        redisTemplate.execute(RELEASE_PERMISSION_SCRIPT, List.of(circuitKey(scopeKey, toolName)));
    }

    @Override
    public CircuitBreakerState stateOf(String scopeKey, String toolName) {
        Objects.requireNonNull(scopeKey, "scopeKey");
        Objects.requireNonNull(toolName, "toolName");
        String state = redisTemplate.execute(
            STATE_OF_SCRIPT,
            List.of(circuitKey(scopeKey, toolName)),
            String.valueOf(clock.millis())
        );
        if (state == null || state.isBlank()) {
            throw new IllegalStateException("Redis circuit breaker state script returned null");
        }
        return CircuitBreakerState.valueOf(state);
    }

    private String circuitKey(String scopeKey, String toolName) {
        return keyPrefix + compositeKeyHash(scopeKey, toolName);
    }

    private long computeExpireMs(long openDurationMs) {
        long needed = safeAdd(safeAdd(openDurationMs, probeLeaseTimeout.toMillis()), EXTRA_TTL_BUFFER_MS);
        return Math.max(stateTtl.toMillis(), needed);
    }

    private static Duration requirePositiveMs(Duration duration, String name) {
        Objects.requireNonNull(duration, name);
        if (duration.toMillis() < 1) {
            throw new IllegalArgumentException(name + " must be >= 1ms");
        }
        return duration;
    }

    private static long safeAdd(long a, long b) {
        if (Long.MAX_VALUE - a < b) {
            return Long.MAX_VALUE;
        }
        return a + b;
    }
}
