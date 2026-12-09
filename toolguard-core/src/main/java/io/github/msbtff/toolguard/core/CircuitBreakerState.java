package io.github.msbtff.toolguard.core;

/**
 * State of a tool circuit breaker.
 */
public enum CircuitBreakerState {
    CLOSED,
    OPEN,
    HALF_OPEN
}
