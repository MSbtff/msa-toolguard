package io.github.msbtff.toolguard.core;

import java.time.Duration;

public record ToolExecutionEvent(
    String sessionId,
    String toolName,
    boolean allowed,
    ViolationCode violationCode,
    ToolExecutionStatus status,
    boolean replayed,
    Duration elapsed,
    boolean shadowed
) {
    public ToolExecutionEvent(
        String sessionId,
        String toolName,
        boolean allowed,
        ViolationCode violationCode,
        ToolExecutionStatus status,
        boolean replayed,
        Duration elapsed
    ) {
        this(sessionId, toolName, allowed, violationCode, status, replayed, elapsed, false);
    }
}
