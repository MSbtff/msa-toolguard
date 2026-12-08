package io.github.msbtff.toolguard.core;

import java.time.Duration;
import java.util.Objects;

/**
 * SPI for enforcing per-scope, per-tool sliding-window rate limits across agent sessions.
 */
public interface ToolRateLimiter {

    record Decision(boolean allowed, int remaining, Duration retryAfter) {
        public Decision {
            Objects.requireNonNull(retryAfter, "retryAfter");
            if (remaining < 0) {
                throw new IllegalArgumentException("remaining must be >= 0");
            }
        }

        public static Decision allow(int remaining) {
            return new Decision(true, remaining, Duration.ZERO);
        }

        public static Decision reject(Duration retryAfter) {
            Duration safe = retryAfter == null || retryAfter.isNegative() ? Duration.ZERO : retryAfter;
            return new Decision(false, 0, safe);
        }
    }

    Decision tryAcquire(String scopeKey, String toolName, RateLimitPolicy policy);
}
