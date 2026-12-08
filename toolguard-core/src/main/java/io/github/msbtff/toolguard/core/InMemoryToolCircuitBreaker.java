package io.github.msbtff.toolguard.core;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Thread-safe, bounded 3-state ({@code CLOSED} / {@code OPEN} / {@code HALF_OPEN}) {@link ToolCircuitBreaker}
 * keyed by {@code (scopeKey, toolName)}. Allows a single probe request when transitioning from
 * {@code OPEN} to {@code HALF_OPEN} to avoid thundering herds against a recovering downstream service.
 */
public final class InMemoryToolCircuitBreaker implements ToolCircuitBreaker {
    public static final int DEFAULT_MAX_CIRCUITS = 10_000;
    private static final Duration HALF_OPEN_RETRY_AFTER = Duration.ofMillis(100);

    private record CircuitKey(String scopeKey, String toolName) {}

    private static final class Circuit {
        CircuitBreakerState state = CircuitBreakerState.CLOSED;
        int consecutiveFailures;
        Instant openUntil;
        boolean probeInFlight;
    }

    private final int maxCircuits;
    private final Clock clock;
    private final Map<CircuitKey, Circuit> circuits = new LinkedHashMap<>(64, 0.75f, true);

    public InMemoryToolCircuitBreaker() {
        this(DEFAULT_MAX_CIRCUITS, Clock.systemUTC());
    }

    public InMemoryToolCircuitBreaker(Clock clock) {
        this(DEFAULT_MAX_CIRCUITS, clock);
    }

    public InMemoryToolCircuitBreaker(int maxCircuits, Clock clock) {
        if (maxCircuits < 1) {
            throw new IllegalArgumentException("maxCircuits must be >= 1");
        }
        this.maxCircuits = maxCircuits;
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public synchronized Decision tryAcquirePermission(String scopeKey, String toolName, CircuitBreakerPolicy policy) {
        Objects.requireNonNull(scopeKey, "scopeKey");
        Objects.requireNonNull(toolName, "toolName");
        Objects.requireNonNull(policy, "policy");

        CircuitKey key = new CircuitKey(scopeKey, toolName);
        Circuit circuit = getOrCreateLocked(key);
        Instant now = clock.instant();

        if (circuit.state == CircuitBreakerState.CLOSED) {
            return Decision.allow(CircuitBreakerState.CLOSED);
        }
        if (circuit.state == CircuitBreakerState.OPEN) {
            if (circuit.openUntil != null && now.isBefore(circuit.openUntil)) {
                return Decision.reject(CircuitBreakerState.OPEN, Duration.between(now, circuit.openUntil));
            }
            circuit.state = CircuitBreakerState.HALF_OPEN;
            circuit.probeInFlight = true;
            return Decision.allow(CircuitBreakerState.HALF_OPEN);
        }
        if (circuit.probeInFlight) {
            return Decision.reject(CircuitBreakerState.HALF_OPEN, HALF_OPEN_RETRY_AFTER);
        }
        circuit.probeInFlight = true;
        return Decision.allow(CircuitBreakerState.HALF_OPEN);
    }

    @Override
    public synchronized void recordSuccess(String scopeKey, String toolName) {
        Objects.requireNonNull(scopeKey, "scopeKey");
        Objects.requireNonNull(toolName, "toolName");
        Circuit circuit = circuits.get(new CircuitKey(scopeKey, toolName));
        if (circuit == null) {
            return;
        }
        circuit.state = CircuitBreakerState.CLOSED;
        circuit.consecutiveFailures = 0;
        circuit.openUntil = null;
        circuit.probeInFlight = false;
    }

    @Override
    public synchronized void recordFailure(String scopeKey, String toolName, CircuitBreakerPolicy policy) {
        Objects.requireNonNull(scopeKey, "scopeKey");
        Objects.requireNonNull(toolName, "toolName");
        Objects.requireNonNull(policy, "policy");

        CircuitKey key = new CircuitKey(scopeKey, toolName);
        Circuit circuit = getOrCreateLocked(key);
        Instant now = clock.instant();

        if (circuit.state == CircuitBreakerState.HALF_OPEN) {
            circuit.state = CircuitBreakerState.OPEN;
            circuit.openUntil = now.plus(policy.openDuration());
            circuit.probeInFlight = false;
            return;
        }
        circuit.consecutiveFailures++;
        if (circuit.consecutiveFailures >= policy.failureThreshold()) {
            circuit.state = CircuitBreakerState.OPEN;
            circuit.openUntil = now.plus(policy.openDuration());
            circuit.probeInFlight = false;
        }
    }

    @Override
    public synchronized void releasePermission(String scopeKey, String toolName) {
        Objects.requireNonNull(scopeKey, "scopeKey");
        Objects.requireNonNull(toolName, "toolName");
        Circuit circuit = circuits.get(new CircuitKey(scopeKey, toolName));
        if (circuit != null && circuit.state == CircuitBreakerState.HALF_OPEN) {
            circuit.probeInFlight = false;
        }
    }

    @Override
    public synchronized CircuitBreakerState stateOf(String scopeKey, String toolName) {
        Objects.requireNonNull(scopeKey, "scopeKey");
        Objects.requireNonNull(toolName, "toolName");
        Circuit circuit = circuits.get(new CircuitKey(scopeKey, toolName));
        if (circuit == null) {
            return CircuitBreakerState.CLOSED;
        }
        if (circuit.state == CircuitBreakerState.OPEN
            && circuit.openUntil != null
            && !clock.instant().isBefore(circuit.openUntil)) {
            return CircuitBreakerState.HALF_OPEN;
        }
        return circuit.state;
    }

    public synchronized int circuitCount() {
        return circuits.size();
    }

    private Circuit getOrCreateLocked(CircuitKey key) {
        Circuit existing = circuits.get(key);
        if (existing != null) {
            return existing;
        }
        Circuit created = new Circuit();
        circuits.put(key, created);
        if (circuits.size() > maxCircuits) {
            Iterator<Map.Entry<CircuitKey, Circuit>> it = circuits.entrySet().iterator();
            while (circuits.size() > maxCircuits && it.hasNext()) {
                Map.Entry<CircuitKey, Circuit> entry = it.next();
                if (!entry.getKey().equals(key) && entry.getValue().state == CircuitBreakerState.CLOSED) {
                    it.remove();
                }
            }
        }
        if (circuits.size() > maxCircuits) {
            Iterator<Map.Entry<CircuitKey, Circuit>> it = circuits.entrySet().iterator();
            while (circuits.size() > maxCircuits && it.hasNext()) {
                Map.Entry<CircuitKey, Circuit> entry = it.next();
                if (!entry.getKey().equals(key)) {
                    it.remove();
                }
            }
        }
        return created;
    }
}
