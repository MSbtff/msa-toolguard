package io.github.msbtff.toolguard.core;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Deterministic policy, scope, budget, approval, timeout, idempotency, and evidence boundary for one agent session.
 */
public final class ToolSession {
    private record RegisteredTool(ToolPolicy policy, ToolHandler handler) {}

    private final String sessionId;
    private final String scopeKey;
    private final AccessLevel maxAccessLevel;
    private final EnforcementMode enforcementMode;
    private final int maxTotalCalls;
    private final Map<String, Object> boundParameters;
    private final Map<String, RegisteredTool> tools;
    private final ToolExecutionStore executionStore;
    private final ToolExecutionListener listener;
    private final ApprovalGate approvalGate;
    private final ToolRateLimiter rateLimiter;
    private final ToolCircuitBreaker circuitBreaker;
    private final ToolResultSanitizer resultSanitizer;
    private final Clock clock;
    private final Instant sessionDeadline;
    private final EvidenceLedger evidenceLedger;
    private final AtomicInteger totalCalls = new AtomicInteger(0);
    private final ConcurrentHashMap<String, AtomicInteger> toolCalls = new ConcurrentHashMap<>();

    private ToolSession(Builder builder) {
        this.sessionId = builder.sessionId;
        this.scopeKey = builder.scopeKey;
        this.maxAccessLevel = builder.maxAccessLevel;
        this.enforcementMode = builder.enforcementMode;
        this.maxTotalCalls = builder.maxTotalCalls;
        this.boundParameters = Collections.unmodifiableMap(new LinkedHashMap<>(builder.boundParameters));
        this.tools = Collections.unmodifiableMap(new LinkedHashMap<>(builder.tools));
        this.executionStore = builder.executionStore;
        this.listener = builder.listener;
        this.approvalGate = builder.approvalGate;
        this.rateLimiter = builder.rateLimiter != null ? builder.rateLimiter : new InMemoryToolRateLimiter(builder.clock);
        this.circuitBreaker = builder.circuitBreaker != null ? builder.circuitBreaker : new InMemoryToolCircuitBreaker(builder.clock);
        this.resultSanitizer = builder.resultSanitizer;
        this.clock = builder.clock;
        this.sessionDeadline = builder.sessionTimeout == null ? null : builder.clock.instant().plus(builder.sessionTimeout);
        this.evidenceLedger = new EvidenceLedger(builder.clock);
    }

    public static Builder builder() {
        return new Builder();
    }

    public String sessionId() {
        return sessionId;
    }

    public EvidenceLedger evidenceLedger() {
        return evidenceLedger;
    }

    public int totalCallCount() {
        return totalCalls.get();
    }

    public AccessLevel maxAccessLevel() {
        return maxAccessLevel;
    }

    public EnforcementMode enforcementMode() {
        return enforcementMode;
    }

    public ToolResultSanitizer resultSanitizer() {
        return resultSanitizer;
    }

    /**
     * Resolves the effective enforcement mode for a registered tool, applying any per-tool override
     * on top of this session's default {@link #enforcementMode()}.
     */
    public EnforcementMode effectiveEnforcementMode(String toolName) {
        Objects.requireNonNull(toolName, "toolName");
        RegisteredTool registered = tools.get(toolName);
        if (registered == null) {
            throw new IllegalArgumentException("Tool '" + toolName + "' is not registered in this session");
        }
        return registered.policy().effectiveEnforcementMode(enforcementMode);
    }

    public List<ToolPolicy> registeredPolicies() {
        List<ToolPolicy> result = new ArrayList<>(tools.size());
        for (RegisteredTool registered : tools.values()) {
            result.add(registered.policy());
        }
        return Collections.unmodifiableList(result);
    }

    public List<ToolPolicy> accessiblePolicies() {
        List<ToolPolicy> result = new ArrayList<>(tools.size());
        for (RegisteredTool registered : tools.values()) {
            ToolPolicy policy = registered.policy();
            if (maxAccessLevel == AccessLevel.READ_ONLY && policy.accessLevel() == AccessLevel.MUTATING) {
                continue;
            }
            result.add(policy);
        }
        return Collections.unmodifiableList(result);
    }

    public ToolExecutionOutcome execute(String toolName, Map<String, Object> rawArguments) {
        return execute(toolName, rawArguments, null);
    }

    public ToolExecutionOutcome execute(String toolName, Map<String, Object> rawArguments, String requestId) {
        long startNanos = System.nanoTime();
        String safeToolName = toolName == null ? "" : toolName;
        ToolPolicy policy = null;
        boolean budgetReserved = false;
        boolean circuitAcquired = false;
        try {
            if (sessionDeadline != null && !clock.instant().isBefore(sessionDeadline)) {
                throw deny(ViolationCode.SESSION_TIMEOUT, safeToolName,
                    "Session '" + sessionId + "' has exceeded its execution deadline",
                    "Stop calling additional tools and produce a final report with the collected evidence.");
            }

            RegisteredTool registered = tools.get(safeToolName);
            if (registered == null) {
                throw deny(ViolationCode.UNREGISTERED_TOOL, safeToolName,
                    "Tool '" + safeToolName + "' is not registered in this session",
                    "Call only registered tools: " + tools.keySet());
            }
            policy = registered.policy();

            if (policy.accessLevel() == AccessLevel.MUTATING && maxAccessLevel == AccessLevel.READ_ONLY) {
                throw deny(ViolationCode.ACCESS_DENIED, safeToolName,
                    "Session is READ_ONLY and cannot invoke MUTATING tool '" + safeToolName + "'",
                    "Use read-only tools or escalate to an approved mutating session.");
            }

            for (String requiredTool : policy.requires()) {
                if (!evidenceLedger.hasCompletedTool(requiredTool)) {
                    if (isShadowMode(policy)) {
                        emitShadowViolation(safeToolName, ViolationCode.PREREQUISITE_NOT_MET, startNanos);
                    } else {
                        throw deny(ViolationCode.PREREQUISITE_NOT_MET, safeToolName,
                            "Tool '" + safeToolName + "' requires completed prerequisite tool '" + requiredTool + "'",
                            "Invoke '" + requiredTool + "' and verify its completion before calling '" + safeToolName + "'.");
                    }
                }
            }

            Map<String, Object> resolvedArgs = resolveAndValidateArguments(policy, rawArguments);

            for (DenyRule denyRule : policy.denyRules()) {
                Optional<String> reason = denyRule.denyReason(safeToolName, resolvedArgs);
                if (reason.isPresent()) {
                    if (isShadowMode(policy)) {
                        emitShadowViolation(safeToolName, ViolationCode.POLICY_DENIED, startNanos);
                    } else {
                        throw deny(ViolationCode.POLICY_DENIED, safeToolName, reason.get(),
                            "Adjust tool arguments to comply with deterministic policy constraints.");
                    }
                }
            }

            String normalizedRequestId = normalizeRequestId(policy, requestId, startNanos);

            boolean needsApproval = policy.requiresApprovalFor(resolvedArgs);
            String payloadDigest = (needsApproval || normalizedRequestId != null)
                ? CanonicalDigest.sha256(resolvedArgs)
                : null;

            boolean budgetShadowed = checkAndIncrementBudgets(policy);
            budgetReserved = true;
            if (budgetShadowed) {
                emitShadowViolation(safeToolName, ViolationCode.CALL_BUDGET_EXCEEDED, startNanos);
            }

            ToolPolicy activePolicy = policy;
            ToolExecutionOutcome outcome;
            if (normalizedRequestId != null) {
                Optional<ToolExecutionOutcome> replayed = executionStore.findReplayedOutcome(
                    scopeKey,
                    safeToolName,
                    normalizedRequestId,
                    payloadDigest
                );
                if (replayed.isPresent()) {
                    outcome = syncReplayedEvidence(activePolicy, normalizedRequestId, replayed.get());
                } else {
                    circuitAcquired = acquireCircuitPermission(activePolicy, startNanos);
                    enforceRateLimit(activePolicy, startNanos);
                    if (needsApproval) {
                        enforceApproval(activePolicy, normalizedRequestId, payloadDigest, resolvedArgs, startNanos);
                    }
                    outcome = executionStore.executeIdempotent(
                        scopeKey,
                        safeToolName,
                        normalizedRequestId,
                        payloadDigest,
                        () -> invokeAndRecord(activePolicy, registered.handler(), resolvedArgs, normalizedRequestId)
                    );
                    boolean wasCircuitAcquired = circuitAcquired;
                    circuitAcquired = false;
                    if (outcome.replayed()) {
                        releaseCircuitIfAcquired(activePolicy, wasCircuitAcquired);
                    } else {
                        recordCircuitOutcome(activePolicy, wasCircuitAcquired, outcome);
                    }
                    if (outcome.replayed() || outcome.evidenceId() == null) {
                        outcome = syncReplayedEvidence(activePolicy, normalizedRequestId, outcome);
                    }
                }
            } else {
                circuitAcquired = acquireCircuitPermission(activePolicy, startNanos);
                enforceRateLimit(activePolicy, startNanos);
                if (needsApproval) {
                    enforceApproval(activePolicy, null, payloadDigest, resolvedArgs, startNanos);
                }
                outcome = invokeAndRecord(activePolicy, registered.handler(), resolvedArgs, null);
                boolean wasCircuitAcquired = circuitAcquired;
                circuitAcquired = false;
                recordCircuitOutcome(activePolicy, wasCircuitAcquired, outcome);
            }

            listener.onEvent(new ToolExecutionEvent(
                sessionId,
                safeToolName,
                true,
                null,
                outcome.status(),
                outcome.replayed(),
                Duration.ofNanos(System.nanoTime() - startNanos)
            ));
            return outcome;
        } catch (GuardrailException blocked) {
            if (budgetReserved && policy != null) {
                releaseBudget(policy);
            }
            if (circuitAcquired && policy != null) {
                try {
                    circuitBreaker.releasePermission(scopeKey, safeToolName);
                } catch (RuntimeException releaseError) {
                    blocked.addSuppressed(releaseError);
                }
            }
            try {
                listener.onEvent(new ToolExecutionEvent(
                    sessionId,
                    safeToolName,
                    false,
                    blocked.violation().code(),
                    null,
                    false,
                    Duration.ofNanos(System.nanoTime() - startNanos)
                ));
            } catch (RuntimeException listenerError) {
                blocked.addSuppressed(listenerError);
            }
            throw blocked;
        } catch (RuntimeException | Error unexpected) {
            if (circuitAcquired && policy != null && policy.circuitBreaker() != null) {
                try {
                    circuitBreaker.recordFailure(scopeKey, safeToolName, policy.circuitBreaker());
                } catch (RuntimeException breakerError) {
                    unexpected.addSuppressed(breakerError);
                }
            }
            try {
                listener.onEvent(new ToolExecutionEvent(
                    sessionId,
                    safeToolName,
                    true,
                    null,
                    null,
                    false,
                    Duration.ofNanos(System.nanoTime() - startNanos)
                ));
            } catch (RuntimeException listenerError) {
                unexpected.addSuppressed(listenerError);
            }
            throw unexpected;
        }
    }

    private void enforceRateLimit(ToolPolicy policy, long startNanos) {
        RateLimitPolicy rateLimit = policy.rateLimit();
        if (rateLimit == null) {
            return;
        }
        ToolRateLimiter.Decision decision = Objects.requireNonNull(
            rateLimiter.tryAcquire(scopeKey, policy.name(), rateLimit),
            "rateLimiter returned null Decision"
        );
        if (!decision.allowed()) {
            if (isShadowMode(policy)) {
                emitShadowViolation(policy.name(), ViolationCode.RATE_LIMITED, startNanos);
                return;
            }
            long retryMs = decision.retryAfter().toMillis();
            throw deny(
                ViolationCode.RATE_LIMITED,
                policy.name(),
                "Tool '" + policy.name() + "' exceeded rate limit (" + rateLimit.maxCalls()
                    + " calls per " + rateLimit.window().toMillis() + "ms)",
                "Wait at least " + retryMs + "ms before retrying '" + policy.name() + "'."
            );
        }
    }

    private boolean acquireCircuitPermission(ToolPolicy policy, long startNanos) {
        CircuitBreakerPolicy cbPolicy = policy.circuitBreaker();
        if (cbPolicy == null) {
            return false;
        }
        ToolCircuitBreaker.Decision decision = Objects.requireNonNull(
            circuitBreaker.tryAcquirePermission(scopeKey, policy.name(), cbPolicy),
            "circuitBreaker returned null Decision"
        );
        if (!decision.allowed()) {
            if (isShadowMode(policy)) {
                emitShadowViolation(policy.name(), ViolationCode.CIRCUIT_OPEN, startNanos);
                return false;
            }
            long retryMs = decision.retryAfter().toMillis();
            throw deny(
                ViolationCode.CIRCUIT_OPEN,
                policy.name(),
                "Circuit breaker for tool '" + policy.name() + "' is " + decision.state(),
                "Wait at least " + retryMs + "ms before retrying '" + policy.name() + "'."
            );
        }
        return true;
    }

    private void recordCircuitOutcome(ToolPolicy policy, boolean acquired, ToolExecutionOutcome outcome) {
        if (!acquired || policy.circuitBreaker() == null) {
            return;
        }
        if (outcome.status() == ToolExecutionStatus.PENDING) {
            circuitBreaker.recordFailure(scopeKey, policy.name(), policy.circuitBreaker());
        } else {
            circuitBreaker.recordSuccess(scopeKey, policy.name());
        }
    }

    private void releaseCircuitIfAcquired(ToolPolicy policy, boolean acquired) {
        if (acquired) {
            circuitBreaker.releasePermission(scopeKey, policy.name());
        }
    }

    private void enforceApproval(
        ToolPolicy policy,
        String normalizedRequestId,
        String payloadDigest,
        Map<String, Object> resolvedArgs,
        long startNanos
    ) {
        String safeToolName = policy.name();
        ApprovalDecision decision = Objects.requireNonNull(
            approvalGate.check(new ApprovalRequest(
                sessionId,
                scopeKey,
                safeToolName,
                normalizedRequestId,
                payloadDigest,
                resolvedArgs
            )),
            "approvalGate returned null ApprovalDecision"
        );
        if (!decision.approved()) {
            if (isShadowMode(policy)) {
                emitShadowViolation(safeToolName, ViolationCode.APPROVAL_REQUIRED, startNanos);
                return;
            }
            String message = decision.reason().isBlank()
                ? "Tool '" + safeToolName + "' requires explicit approval"
                : decision.reason();
            String hint = decision.approvalId() != null && !decision.approvalId().isBlank()
                ? "Await approval '" + decision.approvalId() + "' for payloadDigest=" + payloadDigest
                : "Obtain explicit approval for payloadDigest=" + payloadDigest + " before retrying '" + safeToolName + "'.";
            throw deny(ViolationCode.APPROVAL_REQUIRED, safeToolName, message, hint);
        }
    }

    private ToolExecutionOutcome syncReplayedEvidence(
        ToolPolicy policy,
        String requestId,
        ToolExecutionOutcome outcome
    ) {
        ToolExecutionOutcome sanitized = resultSanitizer.sanitize(outcome);
        EvidenceRecord synced = evidenceLedger.recordReplayed(
            sanitized.evidenceId(),
            policy.evidencePrefix(),
            policy.name(),
            sanitized.status(),
            requestId,
            sanitized.facts()
        );
        return sanitized.withEvidence(synced.evidenceId(), requestId);
    }

    private ToolExecutionOutcome invokeAndRecord(
        ToolPolicy policy,
        ToolHandler handler,
        Map<String, Object> resolvedArgs,
        String requestId
    ) {
        try {
            ToolExecutionOutcome raw = Objects.requireNonNull(
                invokeWithTimeout(policy, handler, resolvedArgs),
                "tool handler returned null"
            );
            ToolExecutionOutcome sanitized = resultSanitizer.sanitize(raw);
            EvidenceRecord record = evidenceLedger.record(
                policy.evidencePrefix(),
                policy.name(),
                sanitized.status(),
                requestId,
                sanitized.facts()
            );
            return sanitized.withEvidence(record.evidenceId(), requestId);
        } catch (UncertainExecutionException uncertain) {
            String message = uncertain.getMessage() == null ? "uncertain_execution" : uncertain.getMessage();
            ToolExecutionOutcome pending = resultSanitizer.sanitize(ToolExecutionOutcome.pending(requestId, message));
            String safeReason = pending.message() == null ? "uncertain_execution" : pending.message();
            EvidenceRecord record = evidenceLedger.record(
                policy.evidencePrefix(),
                policy.name(),
                ToolExecutionStatus.PENDING,
                requestId,
                Map.of("reason", safeReason)
            );
            return pending.withEvidence(record.evidenceId(), requestId);
        }
    }

    private ToolExecutionOutcome invokeWithTimeout(
        ToolPolicy policy,
        ToolHandler handler,
        Map<String, Object> resolvedArgs
    ) {
        Duration effectiveTimeout = computeEffectiveTimeout(policy.executionTimeout());
        if (effectiveTimeout == null) {
            return handler.invoke(resolvedArgs);
        }
        if (effectiveTimeout.isZero() || effectiveTimeout.isNegative()) {
            throw new UncertainExecutionException("Session deadline exceeded before tool invocation");
        }
        CompletableFuture<ToolExecutionOutcome> future = new CompletableFuture<>();
        Thread worker = Thread.ofVirtual()
            .name("toolguard-exec-" + policy.name())
            .start(() -> {
                try {
                    future.complete(handler.invoke(resolvedArgs));
                } catch (Throwable failure) {
                    future.completeExceptionally(failure);
                }
            });
        try {
            return future.get(effectiveTimeout.toNanos(), TimeUnit.NANOSECONDS);
        } catch (TimeoutException timeout) {
            worker.interrupt();
            throw new UncertainExecutionException(
                "Tool '" + policy.name() + "' exceeded execution timeout (" + effectiveTimeout.toMillis() + "ms)",
                timeout
            );
        } catch (InterruptedException interrupted) {
            worker.interrupt();
            Thread.currentThread().interrupt();
            throw new UncertainExecutionException(
                "Interrupted while awaiting tool '" + policy.name() + "' execution",
                interrupted
            );
        } catch (ExecutionException execFailure) {
            Throwable cause = execFailure.getCause();
            if (cause instanceof RuntimeException runtime) {
                throw runtime;
            }
            if (cause instanceof Error error) {
                throw error;
            }
            throw new IllegalStateException("Tool execution failed: " + policy.name(), cause);
        }
    }

    private Duration computeEffectiveTimeout(Duration toolTimeout) {
        Duration remainingSession = sessionDeadline == null
            ? null
            : Duration.between(clock.instant(), sessionDeadline);
        if (toolTimeout == null) {
            return remainingSession;
        }
        if (remainingSession == null) {
            return toolTimeout;
        }
        return remainingSession.compareTo(toolTimeout) < 0 ? remainingSession : toolTimeout;
    }

    private Map<String, Object> resolveAndValidateArguments(ToolPolicy policy, Map<String, Object> rawArguments) {
        Map<String, Object> resolved = new LinkedHashMap<>();
        if (rawArguments != null) {
            resolved.putAll(rawArguments);
        }
        for (String boundKey : policy.boundParameters()) {
            if (!boundParameters.containsKey(boundKey)) {
                throw deny(ViolationCode.SCOPE_VIOLATION, policy.name(),
                    "Required host-bound parameter '" + boundKey + "' is not configured in session scope",
                    "Ensure the host session binds '" + boundKey + "' before invoking this tool.");
            }
            Object expected = boundParameters.get(boundKey);
            if (resolved.containsKey(boundKey) && !boundValuesEqual(resolved.get(boundKey), expected)) {
                throw deny(ViolationCode.SCOPE_VIOLATION, policy.name(),
                    "Parameter '" + boundKey + "' is host-bound and cannot be overridden by the agent",
                    "Omit '" + boundKey + "' or pass only the host-bound scope value.");
            }
            resolved.put(boundKey, expected);
        }
        return Collections.unmodifiableMap(resolved);
    }

    private static boolean boundValuesEqual(Object actual, Object expected) {
        if (Objects.equals(actual, expected)) {
            return true;
        }
        BigInteger actualInt = toExactBigInteger(actual);
        BigInteger expectedInt = toExactBigInteger(expected);
        return actualInt != null && expectedInt != null && actualInt.equals(expectedInt);
    }

    private static BigInteger toExactBigInteger(Object value) {
        if (value instanceof Byte || value instanceof Short || value instanceof Integer || value instanceof Long) {
            return BigInteger.valueOf(((Number) value).longValue());
        }
        if (value instanceof BigInteger bigInteger) {
            return bigInteger;
        }
        if (value instanceof BigDecimal bigDecimal) {
            BigDecimal stripped = bigDecimal.stripTrailingZeros();
            if (stripped.scale() <= 0) {
                return stripped.toBigIntegerExact();
            }
        }
        return null;
    }

    private String normalizeRequestId(ToolPolicy policy, String requestId, long startNanos) {
        String trimmed = requestId == null ? null : requestId.trim();
        if (trimmed != null && trimmed.isEmpty()) {
            trimmed = null;
        }
        if (policy.requireIdempotencyKey() && trimmed == null) {
            if (isShadowMode(policy)) {
                emitShadowViolation(policy.name(), ViolationCode.MISSING_IDEMPOTENCY_KEY, startNanos);
                return null;
            }
            throw deny(ViolationCode.MISSING_IDEMPOTENCY_KEY, policy.name(),
                "Tool '" + policy.name() + "' requires a non-blank requestId for idempotent execution",
                "Provide a stable requestId that stays identical across retries of the same operation.");
        }
        return trimmed;
    }

    private synchronized boolean checkAndIncrementBudgets(ToolPolicy policy) {
        boolean shadowExceeded = false;
        boolean shadow = isShadowMode(policy);
        if (totalCalls.get() >= maxTotalCalls) {
            if (!shadow) {
                throw deny(ViolationCode.CALL_BUDGET_EXCEEDED, policy.name(),
                    "Session total tool call budget (" + maxTotalCalls + ") exceeded",
                    "Stop calling additional tools and produce a final report with the collected evidence.");
            }
            shadowExceeded = true;
        }
        AtomicInteger perTool = toolCalls.computeIfAbsent(policy.name(), k -> new AtomicInteger(0));
        if (perTool.get() >= policy.maxCalls()) {
            if (!shadow) {
                throw deny(ViolationCode.CALL_BUDGET_EXCEEDED, policy.name(),
                    "Tool '" + policy.name() + "' call budget (" + policy.maxCalls() + ") exceeded",
                    "Do not invoke '" + policy.name() + "' again in this session.");
            }
            shadowExceeded = true;
        }
        totalCalls.incrementAndGet();
        perTool.incrementAndGet();
        return shadowExceeded;
    }

    private boolean isShadowMode(ToolPolicy policy) {
        return policy.effectiveEnforcementMode(enforcementMode) == EnforcementMode.SHADOW;
    }

    private void emitShadowViolation(String toolName, ViolationCode code, long startNanos) {
        try {
            listener.onEvent(new ToolExecutionEvent(
                sessionId,
                toolName,
                true,
                code,
                null,
                false,
                Duration.ofNanos(System.nanoTime() - startNanos),
                true
            ));
        } catch (RuntimeException ignored) {
        }
    }

    private synchronized void releaseBudget(ToolPolicy policy) {
        if (totalCalls.get() > 0) {
            totalCalls.decrementAndGet();
        }
        AtomicInteger perTool = toolCalls.get(policy.name());
        if (perTool != null && perTool.get() > 0) {
            perTool.decrementAndGet();
        }
    }

    private GuardrailException deny(ViolationCode code, String toolName, String message, String repairHint) {
        return new GuardrailException(new GuardrailViolation(code, toolName, message, repairHint));
    }

    public static final class Builder {
        private String sessionId = UUID.randomUUID().toString();
        private String scopeKey = "default";
        private AccessLevel maxAccessLevel = AccessLevel.READ_ONLY;
        private EnforcementMode enforcementMode = EnforcementMode.ENFORCE;
        private int maxTotalCalls = 50;
        private final Map<String, Object> boundParameters = new LinkedHashMap<>();
        private final Map<String, RegisteredTool> tools = new LinkedHashMap<>();
        private ToolExecutionStore executionStore = new InMemoryToolExecutionStore();
        private ToolExecutionListener listener = ToolExecutionListener.NOOP;
        private ApprovalGate approvalGate = ApprovalGate.DENY_ALL;
        private ToolRateLimiter rateLimiter;
        private ToolCircuitBreaker circuitBreaker;
        private ToolResultSanitizer resultSanitizer = ToolResultSanitizer.NOOP;
        private Duration sessionTimeout;
        private Clock clock = Clock.systemUTC();

        private Builder() {}

        public Builder sessionId(String sessionId) {
            this.sessionId = Objects.requireNonNull(sessionId, "sessionId");
            return this;
        }

        public Builder scopeKey(String scopeKey) {
            this.scopeKey = Objects.requireNonNull(scopeKey, "scopeKey");
            return this;
        }

        public Builder maxAccessLevel(AccessLevel maxAccessLevel) {
            this.maxAccessLevel = Objects.requireNonNull(maxAccessLevel, "maxAccessLevel");
            return this;
        }

        public Builder enforcementMode(EnforcementMode enforcementMode) {
            this.enforcementMode = Objects.requireNonNull(enforcementMode, "enforcementMode");
            return this;
        }

        public Builder maxTotalCalls(int maxTotalCalls) {
            if (maxTotalCalls < 1) {
                throw new IllegalArgumentException("maxTotalCalls must be >= 1");
            }
            this.maxTotalCalls = maxTotalCalls;
            return this;
        }

        public Builder bindParameter(String name, Object value) {
            Objects.requireNonNull(name, "name");
            this.boundParameters.put(name, value);
            return this;
        }

        public Builder registerTool(ToolPolicy policy, ToolHandler handler) {
            Objects.requireNonNull(policy, "policy");
            Objects.requireNonNull(handler, "handler");
            this.tools.put(policy.name(), new RegisteredTool(policy, handler));
            return this;
        }

        public Builder executionStore(ToolExecutionStore executionStore) {
            this.executionStore = Objects.requireNonNull(executionStore, "executionStore");
            return this;
        }

        public Builder listener(ToolExecutionListener listener) {
            this.listener = Objects.requireNonNull(listener, "listener");
            return this;
        }

        public Builder addListener(ToolExecutionListener additionalListener) {
            Objects.requireNonNull(additionalListener, "additionalListener");
            ToolExecutionListener existing = this.listener;
            if (existing == ToolExecutionListener.NOOP) {
                this.listener = additionalListener;
            } else {
                this.listener = event -> {
                    existing.onEvent(event);
                    additionalListener.onEvent(event);
                };
            }
            return this;
        }

        public Builder approvalGate(ApprovalGate approvalGate) {
            this.approvalGate = Objects.requireNonNull(approvalGate, "approvalGate");
            return this;
        }

        public Builder rateLimiter(ToolRateLimiter rateLimiter) {
            this.rateLimiter = Objects.requireNonNull(rateLimiter, "rateLimiter");
            return this;
        }

        public Builder circuitBreaker(ToolCircuitBreaker circuitBreaker) {
            this.circuitBreaker = Objects.requireNonNull(circuitBreaker, "circuitBreaker");
            return this;
        }

        public Builder resultSanitizer(ToolResultSanitizer resultSanitizer) {
            this.resultSanitizer = Objects.requireNonNull(resultSanitizer, "resultSanitizer");
            return this;
        }

        public Builder sessionTimeout(Duration sessionTimeout) {
            if (sessionTimeout != null && sessionTimeout.toMillis() < 1) {
                throw new IllegalArgumentException("sessionTimeout must be >= 1ms");
            }
            this.sessionTimeout = sessionTimeout;
            return this;
        }

        public Builder clock(Clock clock) {
            this.clock = Objects.requireNonNull(clock, "clock");
            return this;
        }

        public ToolSession build() {
            return new ToolSession(this);
        }
    }
}
