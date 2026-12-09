package io.github.msbtff.toolguard.core;

import java.time.Duration;
import java.util.Objects;

/**
 * Consecutive-failure circuit-breaker policy for a guarded tool.
 */
public record CircuitBreakerPolicy(int failureThreshold, Duration openDuration) {
    public CircuitBreakerPolicy {
        if (failureThreshold < 1) {
            throw new IllegalArgumentException("circuitBreaker failureThreshold must be >= 1");
        }
        Objects.requireNonNull(openDuration, "openDuration");
        if (openDuration.toMillis() < 1) {
            throw new IllegalArgumentException("circuitBreaker openDuration must be >= 1ms");
        }
    }
}
