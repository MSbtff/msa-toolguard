package io.github.msbtff.toolguard.core;

import java.util.Optional;
import java.util.function.Supplier;

/**
 * SPI for idempotent and durable tool execution state (in-memory, JDBC, or Redis).
 */
public interface ToolExecutionStore {
    ToolExecutionOutcome executeIdempotent(
        String scopeKey,
        String toolName,
        String requestId,
        String payloadDigest,
        Supplier<ToolExecutionOutcome> action
    );

    /**
     * Looks up a terminal ({@code COMPLETED} or {@code REJECTED}) execution outcome for replay
     * without invoking the downstream action. Throws {@link GuardrailException} with
     * {@link ViolationCode#IDEMPOTENCY_CONFLICT} if the stored record has a different payload digest.
     */
    default Optional<ToolExecutionOutcome> findReplayedOutcome(
        String scopeKey,
        String toolName,
        String requestId,
        String payloadDigest
    ) {
        return Optional.empty();
    }
}
