package io.github.msbtff.toolguard.spring.store;

import io.github.msbtff.toolguard.core.CanonicalDigest;
import io.github.msbtff.toolguard.core.RateLimitPolicy;
import io.github.msbtff.toolguard.core.ToolRateLimiter;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;

/**
 * Redis-backed distributed sliding-window log {@link ToolRateLimiter} using a single-key
 * atomic Lua script over a Sorted Set ({@code ZREMRANGEBYSCORE} + {@code ZCARD} + {@code ZADD}
 * + {@code PEXPIRE}) and collision-free SHA-256 keys for multi-instance MSA deployments.
 */
public final class RedisToolRateLimiter implements ToolRateLimiter {
    public static final String DEFAULT_KEY_PREFIX = "toolguard:rl:";
    private static final long MIN_TTL_MS = 1000L;

    @SuppressWarnings("rawtypes")
    private static final DefaultRedisScript<List> TRY_ACQUIRE_SCRIPT = new DefaultRedisScript<>(
        "local key = KEYS[1] "
            + "local nowMs = tonumber(ARGV[1]) "
            + "local windowMs = tonumber(ARGV[2]) "
            + "local maxCalls = tonumber(ARGV[3]) "
            + "local member = ARGV[4] "
            + "local cutoff = nowMs - windowMs "
            + "redis.call('ZREMRANGEBYSCORE', key, '-inf', string.format('%.0f', cutoff)) "
            + "local current = tonumber(redis.call('ZCARD', key)) "
            + "if current >= maxCalls then "
            + "  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES') "
            + "  local retryMs = 0 "
            + "  if oldest and oldest[2] then "
            + "    retryMs = math.max(0, math.floor(tonumber(oldest[2]) + windowMs - nowMs)) "
            + "  end "
            + "  return {'0', '0', string.format('%.0f', retryMs)} "
            + "end "
            + "redis.call('ZADD', key, ARGV[1], member) "
            + "redis.call('PEXPIRE', key, ARGV[5]) "
            + "return {'1', string.format('%.0f', maxCalls - current - 1), '0'}",
        List.class
    );

    private final StringRedisTemplate redisTemplate;
    private final String keyPrefix;
    private final Clock clock;

    public RedisToolRateLimiter(StringRedisTemplate redisTemplate) {
        this(redisTemplate, DEFAULT_KEY_PREFIX, Clock.systemUTC());
    }

    public RedisToolRateLimiter(StringRedisTemplate redisTemplate, String keyPrefix, Clock clock) {
        this.redisTemplate = Objects.requireNonNull(redisTemplate, "redisTemplate");
        this.keyPrefix = (keyPrefix == null || keyPrefix.isBlank()) ? DEFAULT_KEY_PREFIX : keyPrefix;
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    static String compositeKeyHash(String scopeKey, String toolName) {
        return CanonicalDigest.sha256(List.of(scopeKey, toolName));
    }

    @Override
    @SuppressWarnings("unchecked")
    public Decision tryAcquire(String scopeKey, String toolName, RateLimitPolicy policy) {
        Objects.requireNonNull(scopeKey, "scopeKey");
        Objects.requireNonNull(toolName, "toolName");
        Objects.requireNonNull(policy, "policy");

        long nowMs = clock.millis();
        long windowMs = policy.window().toMillis();
        long expireMs = Math.max(MIN_TTL_MS, windowMs);
        String key = keyPrefix + compositeKeyHash(scopeKey, toolName);
        String member = nowMs + ":" + UUID.randomUUID();

        List<Object> result = redisTemplate.execute(
            TRY_ACQUIRE_SCRIPT,
            List.of(key),
            String.valueOf(nowMs),
            String.valueOf(windowMs),
            String.valueOf(policy.maxCalls()),
            member,
            String.valueOf(expireMs)
        );
        if (result == null || result.size() < 3) {
            throw new IllegalStateException("Redis rate limiter script returned invalid result");
        }

        boolean allowed = "1".equals(String.valueOf(result.get(0)));
        if (allowed) {
            int remaining = (int) Math.max(0L, Long.parseLong(String.valueOf(result.get(1))));
            return Decision.allow(remaining);
        }
        long retryAfterMs = Math.max(0L, Long.parseLong(String.valueOf(result.get(2))));
        return Decision.reject(Duration.ofMillis(retryAfterMs));
    }
}
