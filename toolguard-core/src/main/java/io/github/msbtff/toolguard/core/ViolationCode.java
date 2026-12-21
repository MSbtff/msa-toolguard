package io.github.msbtff.toolguard.core;

public enum ViolationCode {
    UNREGISTERED_TOOL,
    ACCESS_DENIED,
    CALL_BUDGET_EXCEEDED,
    PREREQUISITE_NOT_MET,
    SCOPE_VIOLATION,
    POLICY_DENIED,
    MISSING_IDEMPOTENCY_KEY,
    IDEMPOTENCY_CONFLICT,
    APPROVAL_REQUIRED,
    SESSION_TIMEOUT,
    RATE_LIMITED,
    CIRCUIT_OPEN;

    /**
     * Returns whether this violation may be shadow-audited in {@link EnforcementMode#SHADOW}.
     * Critical isolation, scope, conflict, and session deadline boundaries are always fail-closed.
     */
    public boolean isShadowable() {
        return switch (this) {
            case UNREGISTERED_TOOL, ACCESS_DENIED, SCOPE_VIOLATION, IDEMPOTENCY_CONFLICT, SESSION_TIMEOUT -> false;
            case CALL_BUDGET_EXCEEDED, PREREQUISITE_NOT_MET, POLICY_DENIED, MISSING_IDEMPOTENCY_KEY,
                APPROVAL_REQUIRED, RATE_LIMITED, CIRCUIT_OPEN -> true;
        };
    }
}
