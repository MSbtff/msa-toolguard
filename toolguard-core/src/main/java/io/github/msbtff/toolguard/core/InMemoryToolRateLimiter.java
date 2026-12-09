package io.github.msbtff.toolguard.core;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Thread-safe, bounded sliding-window log {@link ToolRateLimiter} keyed by {@code (scopeKey, toolName)}.
 */
public final class InMemoryToolRateLimiter implements ToolRateLimiter {
    public static final int DEFAULT_MAX_BUCKETS = 10_000;

    private record BucketKey(String scopeKey, String toolName) {}

    private final int maxBuckets;
    private final Clock clock;
    private final Map<BucketKey, Deque<Instant>> buckets = new LinkedHashMap<>(64, 0.75f, true);

    public InMemoryToolRateLimiter() {
        this(DEFAULT_MAX_BUCKETS, Clock.systemUTC());
    }

    public InMemoryToolRateLimiter(Clock clock) {
        this(DEFAULT_MAX_BUCKETS, clock);
    }

    public InMemoryToolRateLimiter(int maxBuckets, Clock clock) {
        if (maxBuckets < 1) {
            throw new IllegalArgumentException("maxBuckets must be >= 1");
        }
        this.maxBuckets = maxBuckets;
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public synchronized Decision tryAcquire(String scopeKey, String toolName, RateLimitPolicy policy) {
        Objects.requireNonNull(scopeKey, "scopeKey");
        Objects.requireNonNull(toolName, "toolName");
        Objects.requireNonNull(policy, "policy");

        Instant now = clock.instant();
        Instant cutoff = now.minus(policy.window());
        BucketKey key = new BucketKey(scopeKey, toolName);
        Deque<Instant> timestamps = buckets.get(key);
        if (timestamps == null) {
            timestamps = new ArrayDeque<>();
            buckets.put(key, timestamps);
            evictIfNeededLocked(key);
        }

        while (!timestamps.isEmpty() && !timestamps.peekFirst().isAfter(cutoff)) {
            timestamps.pollFirst();
        }

        if (timestamps.size() >= policy.maxCalls()) {
            Instant oldest = timestamps.peekFirst();
            Duration retryAfter = Duration.between(now, oldest.plus(policy.window()));
            if (retryAfter.isNegative()) {
                retryAfter = Duration.ZERO;
            }
            return Decision.reject(retryAfter);
        }

        timestamps.addLast(now);
        return Decision.allow(policy.maxCalls() - timestamps.size());
    }

    public synchronized int bucketCount() {
        return buckets.size();
    }

    private void evictIfNeededLocked(BucketKey protectedKey) {
        if (buckets.size() <= maxBuckets) {
            return;
        }
        Iterator<Map.Entry<BucketKey, Deque<Instant>>> it = buckets.entrySet().iterator();
        while (buckets.size() > maxBuckets && it.hasNext()) {
            Map.Entry<BucketKey, Deque<Instant>> entry = it.next();
            if (!entry.getKey().equals(protectedKey)) {
                it.remove();
            }
        }
    }
}
