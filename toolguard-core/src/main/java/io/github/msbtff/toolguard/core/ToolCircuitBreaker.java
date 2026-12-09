package io.github.msbtff.toolguard.core;

import java.time.Duration;
import java.util.Objects;

/**
 * SPI for 3-state ({@code CLOSED}, {@code OPEN}, {@code HALF_OPEN}) circuit breaking per {@code (scopeKey, toolName)}.
 */
public interface ToolCircuitBreaker {

    record Decision(boolean allowed, CircuitBreakerState state, Duration retryAfter) {
        public Decision {
            Objects.requireNonNull(state, "state");
            Objects.requireNonNull(retryAfter, "retryAfter");
        }

        public static Decision allow(CircuitBreakerState state) {
            return new Decision(true, state, Duration.ZERO);
        }

        public static Decision reject(CircuitBreakerState state, Duration retryAfter) {
            Duration safe = retryAfter == null || retryAfter.isNegative() ? Duration.ZERO : retryAfter;
            return new Decision(false, state, safe);
        }
    }

    Decision tryAcquirePermission(String scopeKey, String toolName, CircuitBreakerPolicy policy);

    void recordSuccess(String scopeKey, String toolName);

    void recordFailure(String scopeKey, String toolName, CircuitBreakerPolicy policy);

    /**
     * Releases an acquired {@code HALF_OPEN} probe slot when execution was short-circuited
     * before reaching the downstream tool (for example, approval required or idempotent replay).
     */
    default void releasePermission(String scopeKey, String toolName) {
    }

    CircuitBreakerState stateOf(String scopeKey, String toolName);
}
