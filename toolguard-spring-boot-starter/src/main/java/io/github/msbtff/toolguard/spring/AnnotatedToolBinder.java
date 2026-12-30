package io.github.msbtff.toolguard.spring;

import io.github.msbtff.toolguard.core.DenyRules;
import io.github.msbtff.toolguard.core.EnforcementMode;
import io.github.msbtff.toolguard.core.ToolExecutionOutcome;
import io.github.msbtff.toolguard.core.ToolHandler;
import io.github.msbtff.toolguard.core.ToolPolicy;
import io.github.msbtff.toolguard.core.ToolSession;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.springframework.core.annotation.AnnotationUtils;

/**
 * Registers @GuardedTool-annotated methods on a target Spring bean into a ToolSession.Builder.
 * Annotated methods must accept a single Map&lt;String, Object&gt; parameter and return ToolExecutionOutcome.
 */
public final class AnnotatedToolBinder {
    private AnnotatedToolBinder() {}

    public static void registerAll(ToolSession.Builder builder, Object targetBean) {
        Objects.requireNonNull(builder, "builder");
        Objects.requireNonNull(targetBean, "targetBean");
        for (Method method : targetBean.getClass().getMethods()) {
            GuardedTool annotation = AnnotationUtils.findAnnotation(method, GuardedTool.class);
            if (annotation == null) {
                continue;
            }
            if (method.getParameterCount() != 1
                || !Map.class.isAssignableFrom(method.getParameterTypes()[0])
                || !ToolExecutionOutcome.class.isAssignableFrom(method.getReturnType())) {
                throw new IllegalArgumentException(
                    "@GuardedTool method must have signature ToolExecutionOutcome(Map<String, Object>): " + method
                );
            }
            if (annotation.idempotency() == IdempotencyMode.DISABLED && annotation.requireIdempotencyKey()) {
                throw new IllegalArgumentException(
                    "Conflicting @GuardedTool idempotency settings (DISABLED and requireIdempotencyKey=true): " + method
                );
            }
            if (annotation.timeoutMs() < 0) {
                throw new IllegalArgumentException(
                    "@GuardedTool timeoutMs must be >= 0: " + method
                );
            }
            if (annotation.rateLimitMaxCalls() < 0 || annotation.rateLimitWindowMs() < 0) {
                throw new IllegalArgumentException(
                    "@GuardedTool rate limit values must be >= 0: " + method
                );
            }
            if ((annotation.rateLimitMaxCalls() > 0) != (annotation.rateLimitWindowMs() > 0)) {
                throw new IllegalArgumentException(
                    "@GuardedTool rateLimitMaxCalls and rateLimitWindowMs must both be > 0 when rate limiting is enabled: " + method
                );
            }
            if (annotation.circuitBreakerFailureThreshold() < 0 || annotation.circuitBreakerOpenDurationMs() < 0) {
                throw new IllegalArgumentException(
                    "@GuardedTool circuit breaker values must be >= 0: " + method
                );
            }
            if ((annotation.circuitBreakerFailureThreshold() > 0) != (annotation.circuitBreakerOpenDurationMs() > 0)) {
                throw new IllegalArgumentException(
                    "@GuardedTool circuitBreakerFailureThreshold and circuitBreakerOpenDurationMs must both be > 0 when circuit breaking is enabled: " + method
                );
            }
            ToolPolicy.Builder policyBuilder = ToolPolicy.builder(annotation.name())
                .accessLevel(annotation.accessLevel())
                .maxCalls(annotation.maxCalls())
                .requires(annotation.requires())
                .boundParameters(annotation.boundParameters())
                .evidencePrefix(annotation.evidencePrefix())
                .requireApproval(annotation.requireApproval());

            if (annotation.timeoutMs() > 0) {
                policyBuilder.executionTimeout(Duration.ofMillis(annotation.timeoutMs()));
            }
            if (annotation.rateLimitMaxCalls() > 0) {
                policyBuilder.rateLimit(
                    annotation.rateLimitMaxCalls(),
                    Duration.ofMillis(annotation.rateLimitWindowMs())
                );
            }
            if (annotation.circuitBreakerFailureThreshold() > 0) {
                policyBuilder.circuitBreaker(
                    annotation.circuitBreakerFailureThreshold(),
                    Duration.ofMillis(annotation.circuitBreakerOpenDurationMs())
                );
            }
            if (annotation.enforcementMode() == ToolEnforcementMode.ENFORCE) {
                policyBuilder.enforcementMode(EnforcementMode.ENFORCE);
            } else if (annotation.enforcementMode() == ToolEnforcementMode.SHADOW) {
                policyBuilder.enforcementMode(EnforcementMode.SHADOW);
            }

            if (annotation.idempotency() == IdempotencyMode.REQUIRED || annotation.requireIdempotencyKey()) {
                policyBuilder.requireIdempotencyKey(true);
            } else if (annotation.idempotency() == IdempotencyMode.DISABLED) {
                policyBuilder.requireIdempotencyKey(false);
            }

            if (annotation.forbidKeys().length > 0) {
                Set<String> forbidden = new LinkedHashSet<>();
                Collections.addAll(forbidden, annotation.forbidKeys());
                policyBuilder.denyRule(DenyRules.forbidKeys(forbidden));
            }
            if (annotation.allowedKeys().length > 0) {
                Set<String> allowed = new LinkedHashSet<>();
                Collections.addAll(allowed, annotation.allowedKeys());
                Collections.addAll(allowed, annotation.boundParameters());
                policyBuilder.denyRule(DenyRules.allowedKeys(allowed));
            }

            ToolHandler handler = resolvedArgs -> invoke(method, targetBean, resolvedArgs);
            builder.registerTool(policyBuilder.build(), handler);
        }
    }

    private static ToolExecutionOutcome invoke(Method method, Object target, Map<String, Object> resolvedArgs) {
        try {
            return (ToolExecutionOutcome) method.invoke(target, resolvedArgs);
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException runtime) {
                throw runtime;
            }
            throw new IllegalStateException("Guarded tool invocation failed: " + method.getName(), cause);
        } catch (IllegalAccessException e) {
            throw new IllegalStateException("Cannot access @GuardedTool method: " + method.getName(), e);
        }
    }
}
