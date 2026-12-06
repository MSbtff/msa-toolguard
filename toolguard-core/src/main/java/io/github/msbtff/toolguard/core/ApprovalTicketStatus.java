package io.github.msbtff.toolguard.core;

/**
 * Lifecycle state of a Human-in-the-Loop (HITL) approval ticket.
 */
public enum ApprovalTicketStatus {
    PENDING,
    APPROVED,
    CONSUMED,
    REJECTED,
    REVOKED,
    EXPIRED
}
