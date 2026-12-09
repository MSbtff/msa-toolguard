package io.github.msbtff.toolguard.core;

import java.time.Duration;
import java.util.Objects;

/**
 * Sliding-window rate-limit configuration for a guarded tool ({@code maxCalls} within {@code window}).
 */
public record RateLimitPolicy(int maxCalls, Duration window) {
    public RateLimitPolicy {
        if (maxCalls < 1) {
            throw new IllegalArgumentException("rateLimit maxCalls must be >= 1");
        }
        Objects.requireNonNull(window, "window");
        if (window.toMillis() < 1) {
            throw new IllegalArgumentException("rateLimit window must be >= 1ms");
        }
    }
}
