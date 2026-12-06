package io.github.msbtff.toolguard.core;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Extended {@link ApprovalGate} SPI supporting full Human-in-the-Loop (HITL) ticket workflows
 * (pending ticket creation, listing, approval, rejection, revocation, and retention cleanup).
 */
public interface ManageableApprovalGate extends ApprovalGate {

    /**
     * Grants one-time execution approval bound strictly to the canonical SHA-256 digest of {@code expectedArguments}.
     */
    default String grant(
        String scopeKey,
        String toolName,
        Map<String, Object> expectedArguments,
        String approver,
        Duration ttl
    ) {
        Objects.requireNonNull(expectedArguments, "expectedArguments");
        return grantByDigest(scopeKey, toolName, CanonicalDigest.sha256(expectedArguments), approver, ttl);
    }

    /**
     * Grants one-time execution approval bound strictly to a precomputed canonical SHA-256 {@code payloadDigest}.
     */
    String grantByDigest(
        String scopeKey,
        String toolName,
        String payloadDigest,
        String approver,
        Duration ttl
    );

    /**
     * Creates or reuses an active {@code PENDING} ticket for the requested execution payload.
     */
    ApprovalTicket requestApproval(ApprovalRequest request, Duration ticketTtl);

    /**
     * Transitions an active {@code PENDING} ticket into {@code APPROVED} with a single-use grant TTL.
     */
    ApprovalTicket approveTicket(String approvalId, String approver, Duration grantTtl);

    /**
     * Transitions an active {@code PENDING} ticket into {@code REJECTED}.
     */
    ApprovalTicket rejectTicket(String approvalId, String approver, String reason);

    /**
     * Revokes an existing ticket or grant so it can no longer authorize tool execution.
     */
    boolean revoke(String approvalId);

    /**
     * Looks up a ticket by its identifier.
     */
    Optional<ApprovalTicket> findTicket(String approvalId);

    /**
     * Lists active (non-expired) {@code PENDING} tickets, optionally filtered by {@code scopeKey} when non-null.
     */
    List<ApprovalTicket> listPending(String scopeKey);

    /**
     * Removes inactive or expired tickets older than {@code cutoff}.
     */
    default int purgeInactiveBefore(Instant cutoff) {
        return 0;
    }
}
