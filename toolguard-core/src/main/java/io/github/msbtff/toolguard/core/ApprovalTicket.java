package io.github.msbtff.toolguard.core;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Immutable snapshot of an approval ticket bound strictly to {@code (scopeKey, toolName, payloadDigest)}.
 */
public record ApprovalTicket(
    String approvalId,
    String scopeKey,
    String toolName,
    String payloadDigest,
    ApprovalTicketStatus status,
    String approver,
    String reason,
    Instant createdAt,
    Instant expiresAt,
    String consumedRequestId,
    Map<String, Object> arguments
) {
    public ApprovalTicket {
        Objects.requireNonNull(approvalId, "approvalId");
        Objects.requireNonNull(scopeKey, "scopeKey");
        Objects.requireNonNull(toolName, "toolName");
        Objects.requireNonNull(payloadDigest, "payloadDigest");
        Objects.requireNonNull(status, "status");
        Objects.requireNonNull(createdAt, "createdAt");
        Objects.requireNonNull(expiresAt, "expiresAt");
        arguments = arguments == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(arguments));
    }

    public boolean isExpiredAt(Instant now) {
        Objects.requireNonNull(now, "now");
        return now.isAfter(expiresAt);
    }
}
