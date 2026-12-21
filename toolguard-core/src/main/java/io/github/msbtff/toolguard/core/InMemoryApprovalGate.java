package io.github.msbtff.toolguard.core;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Thread-safe, bounded in-memory {@link ManageableApprovalGate} that binds every approval strictly to
 * {@code (scopeKey, toolName, payloadDigest)}, supports HITL pending tickets, enforces TTL expiration
 * and capacity bounds, and consumes each grant once while allowing idempotent retries of the same {@code requestId}.
 */
public final class InMemoryApprovalGate implements ManageableApprovalGate {
    public static final int DEFAULT_MAX_GRANTS = 10_000;

    private static final class Grant {
        final String approvalId;
        final String scopeKey;
        final String toolName;
        final String payloadDigest;
        final Instant createdAt;
        final Map<String, Object> arguments;
        ApprovalTicketStatus status;
        String approver;
        String reason;
        Instant expiresAt;
        Instant updatedAt;
        String consumedRequestId;

        Grant(
            String approvalId,
            String scopeKey,
            String toolName,
            String payloadDigest,
            ApprovalTicketStatus status,
            String approver,
            String reason,
            Instant createdAt,
            Instant expiresAt,
            Map<String, Object> arguments
        ) {
            this.approvalId = approvalId;
            this.scopeKey = scopeKey;
            this.toolName = toolName;
            this.payloadDigest = payloadDigest;
            this.status = status;
            this.approver = approver;
            this.reason = reason;
            this.createdAt = createdAt;
            this.updatedAt = createdAt;
            this.expiresAt = expiresAt;
            this.arguments = arguments;
        }

        ApprovalTicket toTicket(Instant now) {
            ApprovalTicketStatus effective =
                (status == ApprovalTicketStatus.PENDING || status == ApprovalTicketStatus.APPROVED)
                    && now.isAfter(expiresAt)
                    ? ApprovalTicketStatus.EXPIRED
                    : status;
            return new ApprovalTicket(
                approvalId,
                scopeKey,
                toolName,
                payloadDigest,
                effective,
                approver,
                reason,
                createdAt,
                expiresAt,
                consumedRequestId,
                arguments
            );
        }
    }

    private final int maxGrants;
    private final Duration autoPendingTicketTtl;
    private final Clock clock;
    private final Map<String, Grant> grantsById = new LinkedHashMap<>();

    public InMemoryApprovalGate() {
        this(DEFAULT_MAX_GRANTS, null, Clock.systemUTC());
    }

    public InMemoryApprovalGate(Clock clock) {
        this(DEFAULT_MAX_GRANTS, null, clock);
    }

    public InMemoryApprovalGate(int maxGrants, Clock clock) {
        this(maxGrants, null, clock);
    }

    public InMemoryApprovalGate(int maxGrants, Duration autoPendingTicketTtl, Clock clock) {
        if (maxGrants < 1) {
            throw new IllegalArgumentException("maxGrants must be >= 1");
        }
        if (autoPendingTicketTtl != null && (autoPendingTicketTtl.isZero() || autoPendingTicketTtl.isNegative())) {
            throw new IllegalArgumentException("autoPendingTicketTtl must be positive");
        }
        this.maxGrants = maxGrants;
        this.autoPendingTicketTtl = autoPendingTicketTtl;
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public static InMemoryApprovalGate withAutoPendingTickets(Duration ticketTtl) {
        Objects.requireNonNull(ticketTtl, "ticketTtl");
        return new InMemoryApprovalGate(DEFAULT_MAX_GRANTS, ticketTtl, Clock.systemUTC());
    }

    @Override
    public synchronized String grantByDigest(
        String scopeKey,
        String toolName,
        String payloadDigest,
        String approver,
        Duration ttl
    ) {
        Objects.requireNonNull(scopeKey, "scopeKey");
        Objects.requireNonNull(toolName, "toolName");
        Objects.requireNonNull(payloadDigest, "payloadDigest");
        requireNonBlank(approver, "approver");
        requirePositive(ttl, "ttl");
        Instant now = clock.instant();
        String approvalId = "apr-" + UUID.randomUUID();
        grantsById.put(
            approvalId,
            new Grant(
                approvalId,
                scopeKey,
                toolName,
                payloadDigest,
                ApprovalTicketStatus.APPROVED,
                approver,
                null,
                now,
                now.plus(ttl),
                Map.of()
            )
        );
        enforceCapacityLocked(approvalId, now);
        return approvalId;
    }

    @Override
    public synchronized ApprovalTicket requestApproval(ApprovalRequest request, Duration ticketTtl) {
        Objects.requireNonNull(request, "request");
        requirePositive(ticketTtl, "ticketTtl");
        Instant now = clock.instant();
        for (Grant existing : grantsById.values()) {
            if (matchesTarget(existing, request)
                && existing.status == ApprovalTicketStatus.PENDING
                && !now.isAfter(existing.expiresAt)) {
                return existing.toTicket(now);
            }
        }
        String approvalId = "apr-" + UUID.randomUUID();
        Map<String, Object> redactedArgs = redactArguments(request.arguments());
        Grant pending = new Grant(
            approvalId,
            request.scopeKey(),
            request.toolName(),
            request.payloadDigest(),
            ApprovalTicketStatus.PENDING,
            null,
            null,
            now,
            now.plus(ticketTtl),
            redactedArgs
        );
        grantsById.put(approvalId, pending);
        enforceCapacityLocked(approvalId, now);
        return pending.toTicket(now);
    }

    @Override
    public synchronized ApprovalTicket approveTicket(String approvalId, String approver, Duration grantTtl) {
        Objects.requireNonNull(approvalId, "approvalId");
        requireNonBlank(approver, "approver");
        requirePositive(grantTtl, "grantTtl");
        Instant now = clock.instant();
        Grant grant = grantsById.get(approvalId);
        if (grant == null) {
            throw new IllegalArgumentException("Approval ticket not found: " + approvalId);
        }
        if (grant.status != ApprovalTicketStatus.PENDING || now.isAfter(grant.expiresAt)) {
            throw new IllegalStateException(
                "Approval ticket '" + approvalId + "' is not pending (status=" + grant.toTicket(now).status() + ")"
            );
        }
        grant.status = ApprovalTicketStatus.APPROVED;
        grant.approver = approver;
        grant.reason = null;
        grant.expiresAt = now.plus(grantTtl);
        grant.updatedAt = now;
        return grant.toTicket(now);
    }

    @Override
    public synchronized ApprovalTicket rejectTicket(String approvalId, String approver, String reason) {
        Objects.requireNonNull(approvalId, "approvalId");
        requireNonBlank(approver, "approver");
        Instant now = clock.instant();
        Grant grant = grantsById.get(approvalId);
        if (grant == null) {
            throw new IllegalArgumentException("Approval ticket not found: " + approvalId);
        }
        if (grant.status != ApprovalTicketStatus.PENDING || now.isAfter(grant.expiresAt)) {
            throw new IllegalStateException(
                "Approval ticket '" + approvalId + "' is not pending (status=" + grant.toTicket(now).status() + ")"
            );
        }
        grant.status = ApprovalTicketStatus.REJECTED;
        grant.approver = approver;
        grant.reason = reason == null ? "" : reason;
        grant.updatedAt = now;
        return grant.toTicket(now);
    }

    @Override
    public synchronized boolean revoke(String approvalId) {
        Grant grant = grantsById.get(approvalId);
        if (grant == null
            || grant.status == ApprovalTicketStatus.REVOKED
            || grant.status == ApprovalTicketStatus.REJECTED) {
            return false;
        }
        grant.status = ApprovalTicketStatus.REVOKED;
        grant.updatedAt = clock.instant();
        return true;
    }

    @Override
    public synchronized Optional<ApprovalTicket> findTicket(String approvalId) {
        Objects.requireNonNull(approvalId, "approvalId");
        Grant grant = grantsById.get(approvalId);
        return grant == null ? Optional.empty() : Optional.of(grant.toTicket(clock.instant()));
    }

    @Override
    public synchronized List<ApprovalTicket> listPending(String scopeKey) {
        Instant now = clock.instant();
        List<ApprovalTicket> result = new ArrayList<>();
        for (Grant grant : grantsById.values()) {
            if (grant.status == ApprovalTicketStatus.PENDING
                && !now.isAfter(grant.expiresAt)
                && (scopeKey == null || scopeKey.equals(grant.scopeKey))) {
                result.add(grant.toTicket(now));
            }
        }
        return List.copyOf(result);
    }

    @Override
    public synchronized int purgeInactiveBefore(Instant cutoff) {
        Objects.requireNonNull(cutoff, "cutoff");
        int removed = 0;
        Iterator<Map.Entry<String, Grant>> it = grantsById.entrySet().iterator();
        while (it.hasNext()) {
            Grant grant = it.next().getValue();
            boolean terminalBefore = (grant.status == ApprovalTicketStatus.CONSUMED
                || grant.status == ApprovalTicketStatus.REJECTED
                || grant.status == ApprovalTicketStatus.REVOKED)
                && grant.updatedAt.isBefore(cutoff);
            boolean expiredBefore = (grant.status == ApprovalTicketStatus.PENDING
                || grant.status == ApprovalTicketStatus.APPROVED)
                && grant.expiresAt.isBefore(cutoff);
            if (terminalBefore || expiredBefore) {
                it.remove();
                removed++;
            }
        }
        return removed;
    }

    public synchronized int pruneExpired() {
        return pruneInactiveLocked(clock.instant());
    }

    public synchronized int size() {
        pruneInactiveLocked(clock.instant());
        return grantsById.size();
    }

    @Override
    public synchronized ApprovalDecision check(ApprovalRequest request) {
        Objects.requireNonNull(request, "request");
        Instant now = clock.instant();
        if (request.requestId() != null) {
            for (Grant grant : grantsById.values()) {
                if (matchesTarget(grant, request)
                    && grant.status == ApprovalTicketStatus.CONSUMED
                    && !now.isAfter(grant.expiresAt)
                    && Objects.equals(grant.consumedRequestId, request.requestId())) {
                    return ApprovalDecision.approve(grant.approvalId, grant.approver);
                }
            }
        }
        for (Grant grant : grantsById.values()) {
            if (matchesTarget(grant, request)
                && grant.status == ApprovalTicketStatus.APPROVED
                && !now.isAfter(grant.expiresAt)) {
                grant.status = ApprovalTicketStatus.CONSUMED;
                grant.consumedRequestId = request.requestId();
                grant.updatedAt = now;
                return ApprovalDecision.approve(grant.approvalId, grant.approver);
            }
        }
        for (Grant grant : grantsById.values()) {
            if (matchesTarget(grant, request)
                && grant.status == ApprovalTicketStatus.PENDING
                && !now.isAfter(grant.expiresAt)) {
                return ApprovalDecision.pendingApproval(
                    grant.approvalId,
                    "Approval pending for tool '" + request.toolName() + "' (ticket " + grant.approvalId + ")"
                );
            }
        }
        if (autoPendingTicketTtl != null) {
            ApprovalTicket created = requestApproval(request, autoPendingTicketTtl);
            return ApprovalDecision.pendingApproval(
                created.approvalId(),
                "Approval pending for tool '" + request.toolName() + "' (ticket " + created.approvalId() + ")"
            );
        }
        return ApprovalDecision.deny(
            "No valid approval grant for tool '" + request.toolName()
                + "' in scope '" + request.scopeKey()
                + "' with payload digest " + request.payloadDigest()
        );
    }

    private void enforceCapacityLocked(String protectedApprovalId, Instant now) {
        if (grantsById.size() <= maxGrants) {
            return;
        }
        pruneInactiveLocked(now);
        if (grantsById.size() > maxGrants) {
            Iterator<Map.Entry<String, Grant>> it = grantsById.entrySet().iterator();
            while (grantsById.size() > maxGrants && it.hasNext()) {
                Map.Entry<String, Grant> entry = it.next();
                if (!entry.getKey().equals(protectedApprovalId)
                    && entry.getValue().status == ApprovalTicketStatus.CONSUMED) {
                    it.remove();
                }
            }
        }
        if (grantsById.size() > maxGrants) {
            Iterator<Map.Entry<String, Grant>> it = grantsById.entrySet().iterator();
            while (grantsById.size() > maxGrants && it.hasNext()) {
                Map.Entry<String, Grant> entry = it.next();
                if (!entry.getKey().equals(protectedApprovalId)) {
                    it.remove();
                }
            }
        }
    }

    private int pruneInactiveLocked(Instant now) {
        int removed = 0;
        Iterator<Map.Entry<String, Grant>> it = grantsById.entrySet().iterator();
        while (it.hasNext()) {
            Grant grant = it.next().getValue();
            if (grant.status == ApprovalTicketStatus.REVOKED
                || grant.status == ApprovalTicketStatus.REJECTED
                || now.isAfter(grant.expiresAt)) {
                it.remove();
                removed++;
            }
        }
        return removed;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> redactArguments(Map<String, Object> arguments) {
        if (arguments == null || arguments.isEmpty()) {
            return Map.of();
        }
        Object redacted = AuditLogFormatter.defaults().redactValue(arguments);
        return redacted instanceof Map<?, ?> map ? (Map<String, Object>) map : Map.of();
    }

    private static String requireNonBlank(String value, String name) {
        Objects.requireNonNull(value, name);
        if (value.isBlank()) {
            throw new IllegalArgumentException(name + " must not be blank");
        }
        return value;
    }

    private static void requirePositive(Duration duration, String name) {
        Objects.requireNonNull(duration, name);
        if (duration.isZero() || duration.isNegative()) {
            throw new IllegalArgumentException(name + " must be positive");
        }
    }

    private static boolean matchesTarget(Grant grant, ApprovalRequest request) {
        return grant.scopeKey.equals(request.scopeKey())
            && grant.toolName.equals(request.toolName())
            && grant.payloadDigest.equals(request.payloadDigest());
    }
}
