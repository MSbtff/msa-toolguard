package io.github.msbtff.toolguard.spring;

import io.github.msbtff.toolguard.core.ApprovalGate;
import io.github.msbtff.toolguard.core.InMemoryToolCircuitBreaker;
import io.github.msbtff.toolguard.core.InMemoryToolRateLimiter;
import io.github.msbtff.toolguard.core.ToolCircuitBreaker;
import io.github.msbtff.toolguard.core.ToolExecutionListener;
import io.github.msbtff.toolguard.core.ToolExecutionStore;
import io.github.msbtff.toolguard.core.ToolRateLimiter;
import io.github.msbtff.toolguard.core.ToolResultSanitizer;
import io.github.msbtff.toolguard.core.ToolSession;
import java.util.List;
import java.util.Objects;

public final class ToolSessionFactory {
    private final ToolGuardProperties properties;
    private final ToolExecutionStore executionStore;
    private final List<ToolExecutionListener> listeners;
    private final ApprovalGate approvalGate;
    private final ToolRateLimiter rateLimiter;
    private final ToolCircuitBreaker circuitBreaker;
    private final ToolResultSanitizer resultSanitizer;

    public ToolSessionFactory(
        ToolGuardProperties properties,
        ToolExecutionStore executionStore,
        List<ToolExecutionListener> listeners
    ) {
        this(
            properties,
            executionStore,
            listeners,
            ApprovalGate.DENY_ALL,
            new InMemoryToolRateLimiter(),
            new InMemoryToolCircuitBreaker()
        );
    }

    public ToolSessionFactory(
        ToolGuardProperties properties,
        ToolExecutionStore executionStore,
        List<ToolExecutionListener> listeners,
        ApprovalGate approvalGate
    ) {
        this(
            properties,
            executionStore,
            listeners,
            approvalGate,
            new InMemoryToolRateLimiter(),
            new InMemoryToolCircuitBreaker()
        );
    }

    public ToolSessionFactory(
        ToolGuardProperties properties,
        ToolExecutionStore executionStore,
        List<ToolExecutionListener> listeners,
        ApprovalGate approvalGate,
        ToolRateLimiter rateLimiter,
        ToolCircuitBreaker circuitBreaker
    ) {
        this(
            properties,
            executionStore,
            listeners,
            approvalGate,
            rateLimiter,
            circuitBreaker,
            ToolResultSanitizer.NOOP
        );
    }

    public ToolSessionFactory(
        ToolGuardProperties properties,
        ToolExecutionStore executionStore,
        List<ToolExecutionListener> listeners,
        ApprovalGate approvalGate,
        ToolRateLimiter rateLimiter,
        ToolCircuitBreaker circuitBreaker,
        ToolResultSanitizer resultSanitizer
    ) {
        this.properties = Objects.requireNonNull(properties, "properties");
        this.executionStore = Objects.requireNonNull(executionStore, "executionStore");
        this.listeners = List.copyOf(Objects.requireNonNull(listeners, "listeners"));
        this.approvalGate = Objects.requireNonNull(approvalGate, "approvalGate");
        this.rateLimiter = Objects.requireNonNull(rateLimiter, "rateLimiter");
        this.circuitBreaker = Objects.requireNonNull(circuitBreaker, "circuitBreaker");
        this.resultSanitizer = Objects.requireNonNull(resultSanitizer, "resultSanitizer");
    }

    public ToolSession.Builder newSession(String scopeKey) {
        ToolExecutionListener composite = event -> {
            for (ToolExecutionListener listener : listeners) {
                listener.onEvent(event);
            }
        };
        ToolSession.Builder builder = ToolSession.builder()
            .scopeKey(scopeKey)
            .maxAccessLevel(properties.getDefaultAccessLevel())
            .enforcementMode(properties.getDefaultEnforcementMode())
            .maxTotalCalls(properties.getDefaultMaxTotalCalls())
            .executionStore(executionStore)
            .approvalGate(approvalGate)
            .rateLimiter(rateLimiter)
            .circuitBreaker(circuitBreaker)
            .resultSanitizer(resultSanitizer)
            .listener(composite);
        if (properties.getDefaultSessionTimeout() != null) {
            builder.sessionTimeout(properties.getDefaultSessionTimeout());
        }
        return builder;
    }
}
