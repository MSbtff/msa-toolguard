package io.github.msbtff.toolguard.spring;

/**
 * Controls whether a {@link GuardedTool} method inherits the session's enforcement mode
 * or explicitly overrides it per tool.
 */
public enum ToolEnforcementMode {
    /** Inherits the session's configured {@link io.github.msbtff.toolguard.core.EnforcementMode}. */
    INHERIT,
    /** Always enforces shadowable guardrails for this tool, even inside a SHADOW session. */
    ENFORCE,
    /** Audits shadowable guardrail violations without blocking this tool, even inside an ENFORCE session. */
    SHADOW
}
