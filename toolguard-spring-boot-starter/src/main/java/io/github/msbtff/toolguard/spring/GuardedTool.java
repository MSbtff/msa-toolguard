package io.github.msbtff.toolguard.spring;

import io.github.msbtff.toolguard.core.AccessLevel;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

@Target(ElementType.METHOD)
@Retention(RetentionPolicy.RUNTIME)
public @interface GuardedTool {
    String name();

    AccessLevel accessLevel() default AccessLevel.READ_ONLY;

    int maxCalls() default 10;

    String[] requires() default {};

    String[] boundParameters() default {};

    /**
     * Convenience flag to force idempotency key enforcement. For explicit override (including disabling on MUTATING),
     * prefer {@link #idempotency()}.
     */
    boolean requireIdempotencyKey() default false;

    IdempotencyMode idempotency() default IdempotencyMode.AUTO;

    String evidencePrefix() default "E";

    /** Case-insensitive parameter names forbidden by policy. */
    String[] forbidKeys() default {};

    /**
     * Allowlist of parameter names permitted by policy. Host-bound parameters listed in {@link #boundParameters()}
     * are automatically included when this allowlist is non-empty.
     */
    String[] allowedKeys() default {};

    /** Requires explicit Human-in-the-Loop approval via the session's {@code ApprovalGate} before execution. */
    boolean requireApproval() default false;

    /**
     * Maximum per-invocation execution timeout in milliseconds ({@code 0} disables per-tool timeout).
     * Exceeding this timeout cancels execution and persists/records a {@code PENDING} outcome.
     */
    long timeoutMs() default 0;

    /** Maximum calls allowed within {@link #rateLimitWindowMs()} ({@code 0} disables rate limiting). */
    int rateLimitMaxCalls() default 0;

    /** Sliding-window duration in milliseconds for {@link #rateLimitMaxCalls()} ({@code 0} disables rate limiting). */
    long rateLimitWindowMs() default 0;

    /** Consecutive failures/PENDING outcomes required to open the circuit breaker ({@code 0} disables circuit breaking). */
    int circuitBreakerFailureThreshold() default 0;

    /** Cooldown duration in milliseconds before transitioning from OPEN to HALF_OPEN ({@code 0} disables circuit breaking). */
    long circuitBreakerOpenDurationMs() default 0;

    /**
     * Controls whether this tool inherits the session enforcement mode ({@link ToolEnforcementMode#INHERIT})
     * or explicitly overrides it to {@link ToolEnforcementMode#ENFORCE} or {@link ToolEnforcementMode#SHADOW}.
     */
    ToolEnforcementMode enforcementMode() default ToolEnforcementMode.INHERIT;
}
