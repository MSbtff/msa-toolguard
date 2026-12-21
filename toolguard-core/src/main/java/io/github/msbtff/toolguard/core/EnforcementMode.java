package io.github.msbtff.toolguard.core;

/**
 * Controls whether shadowable policy guardrails block execution ({@link #ENFORCE}) or emit
 * shadow audit events while allowing execution to proceed ({@link #SHADOW}).
 * Critical isolation and integrity boundaries remain fail-closed in all modes.
 */
public enum EnforcementMode {
    ENFORCE,
    SHADOW
}
