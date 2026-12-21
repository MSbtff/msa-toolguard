package io.github.msbtff.toolguard.spring.store;

import io.github.msbtff.toolguard.core.ApprovalDecision;
import io.github.msbtff.toolguard.core.ApprovalRequest;
import io.github.msbtff.toolguard.core.ApprovalTicket;
import io.github.msbtff.toolguard.core.ApprovalTicketStatus;
import io.github.msbtff.toolguard.core.AuditLogFormatter;
import io.github.msbtff.toolguard.core.CanonicalJson;
import io.github.msbtff.toolguard.core.ManageableApprovalGate;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;
import javax.sql.DataSource;

/**
 * JDBC-backed durable {@link ManageableApprovalGate} with transactional row-locked single-use
 * grant consumption ({@code SELECT ... FOR UPDATE} + CAS update), pending ticket workflows,
 * redacted argument snapshots, and retention cleanup. Compatible with PostgreSQL, MariaDB/MySQL, and H2.
 */
public final class JdbcApprovalGate implements ManageableApprovalGate {
    public static final String DEFAULT_TABLE_NAME = "toolguard_approvals";
    public static final Duration DEFAULT_LOCK_TIMEOUT = Duration.ofSeconds(10);
    private static final Pattern SAFE_IDENTIFIER = Pattern.compile("^[A-Za-z_][A-Za-z0-9_]*$");

    private final DataSource dataSource;
    private final String tableName;
    private final Clock clock;
    private final int queryTimeoutSeconds;
    private final Duration autoPendingTicketTtl;

    public JdbcApprovalGate(DataSource dataSource) {
        this(dataSource, DEFAULT_TABLE_NAME, Clock.systemUTC(), true, DEFAULT_LOCK_TIMEOUT, null);
    }

    public JdbcApprovalGate(
        DataSource dataSource,
        String tableName,
        Clock clock,
        boolean initializeSchema,
        Duration lockTimeout,
        Duration autoPendingTicketTtl
    ) {
        this.dataSource = Objects.requireNonNull(dataSource, "dataSource");
        this.tableName = validateTableName(tableName);
        this.clock = Objects.requireNonNull(clock, "clock");
        this.queryTimeoutSeconds = toQueryTimeoutSeconds(lockTimeout);
        if (autoPendingTicketTtl != null && (autoPendingTicketTtl.isZero() || autoPendingTicketTtl.isNegative())) {
            throw new IllegalArgumentException("autoPendingTicketTtl must be positive");
        }
        this.autoPendingTicketTtl = autoPendingTicketTtl;
        if (initializeSchema) {
            initializeSchema();
        }
    }

    public void initializeSchema() {
        String ddl = """
            CREATE TABLE IF NOT EXISTS %s (
                approval_id         VARCHAR(64)  NOT NULL,
                scope_key           VARCHAR(191) NOT NULL,
                tool_name           VARCHAR(191) NOT NULL,
                payload_digest      VARCHAR(64)  NOT NULL,
                status              VARCHAR(32)  NOT NULL,
                approver            VARCHAR(191),
                reason              TEXT,
                arguments_json      TEXT         NOT NULL,
                consumed_request_id VARCHAR(191),
                created_at_ms       BIGINT       NOT NULL,
                updated_at_ms       BIGINT       NOT NULL,
                expires_at_ms       BIGINT       NOT NULL,
                PRIMARY KEY (approval_id)
            )
            """.formatted(tableName);
        try (Connection conn = dataSource.getConnection(); Statement stmt = conn.createStatement()) {
            stmt.execute(ddl);
            ensureIndex(stmt, indexName(tableName, "_lookup"), "(scope_key, tool_name, payload_digest, status)");
            ensureIndex(stmt, indexName(tableName, "_status_updated"), "(status, updated_at_ms)");
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to initialize toolguard JDBC approval table '" + tableName + "'", e);
        }
    }

    private void ensureIndex(Statement stmt, String idxName, String columnsClause) throws SQLException {
        String ifNotExistsSql = "CREATE INDEX IF NOT EXISTS " + idxName + " ON " + tableName + " " + columnsClause;
        try {
            stmt.execute(ifNotExistsSql);
        } catch (SQLException ex) {
            if (JdbcToolExecutionStore.isDuplicateIndex(ex)) {
                return;
            }
            String plainSql = "CREATE INDEX " + idxName + " ON " + tableName + " " + columnsClause;
            try {
                stmt.execute(plainSql);
            } catch (SQLException fallbackEx) {
                if (!JdbcToolExecutionStore.isDuplicateIndex(fallbackEx)) {
                    throw fallbackEx;
                }
            }
        }
    }

    static String indexName(String tableName, String suffix) {
        String candidate = "idx_" + tableName + suffix;
        if (candidate.length() <= 63) {
            return candidate;
        }
        int maxPrefix = 63 - suffix.length();
        return ("idx_" + tableName).substring(0, maxPrefix) + suffix;
    }

    @Override
    public String grantByDigest(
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

        String approvalId = "apr-" + UUID.randomUUID();
        long nowMs = clock.millis();
        long expiresAtMs = nowMs + ttl.toMillis();
        insertTicket(
            approvalId,
            scopeKey,
            toolName,
            payloadDigest,
            ApprovalTicketStatus.APPROVED,
            approver,
            null,
            "{}",
            nowMs,
            expiresAtMs
        );
        return approvalId;
    }

    @Override
    public ApprovalTicket requestApproval(ApprovalRequest request, Duration ticketTtl) {
        Objects.requireNonNull(request, "request");
        requirePositive(ticketTtl, "ticketTtl");

        long nowMs = clock.millis();
        Optional<ApprovalTicket> existing = findActivePending(
            request.scopeKey(),
            request.toolName(),
            request.payloadDigest(),
            nowMs
        );
        if (existing.isPresent()) {
            return existing.get();
        }
        String approvalId = "apr-" + UUID.randomUUID();
        long expiresAtMs = nowMs + ticketTtl.toMillis();
        Map<String, Object> redactedArgs = redactArguments(request.arguments());
        insertTicket(
            approvalId,
            request.scopeKey(),
            request.toolName(),
            request.payloadDigest(),
            ApprovalTicketStatus.PENDING,
            null,
            null,
            CanonicalJson.stringify(redactedArgs),
            nowMs,
            expiresAtMs
        );
        return new ApprovalTicket(
            approvalId,
            request.scopeKey(),
            request.toolName(),
            request.payloadDigest(),
            ApprovalTicketStatus.PENDING,
            null,
            null,
            Instant.ofEpochMilli(nowMs),
            Instant.ofEpochMilli(expiresAtMs),
            null,
            redactedArgs
        );
    }

    @Override
    public ApprovalTicket approveTicket(String approvalId, String approver, Duration grantTtl) {
        Objects.requireNonNull(approvalId, "approvalId");
        requireNonBlank(approver, "approver");
        requirePositive(grantTtl, "grantTtl");

        long nowMs = clock.millis();
        long newExpiresAtMs = nowMs + grantTtl.toMillis();
        String sql = "UPDATE " + tableName
            + " SET status = ?, approver = ?, reason = NULL, expires_at_ms = ?, updated_at_ms = ?"
            + " WHERE approval_id = ? AND status = ? AND expires_at_ms >= ?";
        try (Connection conn = dataSource.getConnection()) {
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setQueryTimeout(queryTimeoutSeconds);
                ps.setString(1, ApprovalTicketStatus.APPROVED.name());
                ps.setString(2, approver);
                ps.setLong(3, newExpiresAtMs);
                ps.setLong(4, nowMs);
                ps.setString(5, approvalId);
                ps.setString(6, ApprovalTicketStatus.PENDING.name());
                ps.setLong(7, nowMs);
                int updated = ps.executeUpdate();
                if (updated == 0) {
                    throwTransitionFailure(conn, approvalId, Instant.ofEpochMilli(nowMs));
                }
            }
            return findTicketOn(conn, approvalId, Instant.ofEpochMilli(nowMs))
                .orElseThrow(() -> new IllegalStateException("Approval ticket vanished after update: " + approvalId));
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to approve JDBC approval ticket '" + approvalId + "'", e);
        }
    }

    @Override
    public ApprovalTicket rejectTicket(String approvalId, String approver, String reason) {
        Objects.requireNonNull(approvalId, "approvalId");
        requireNonBlank(approver, "approver");

        long nowMs = clock.millis();
        String safeReason = reason == null ? "" : reason;
        String sql = "UPDATE " + tableName
            + " SET status = ?, approver = ?, reason = ?, updated_at_ms = ?"
            + " WHERE approval_id = ? AND status = ? AND expires_at_ms >= ?";
        try (Connection conn = dataSource.getConnection()) {
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setQueryTimeout(queryTimeoutSeconds);
                ps.setString(1, ApprovalTicketStatus.REJECTED.name());
                ps.setString(2, approver);
                ps.setString(3, safeReason);
                ps.setLong(4, nowMs);
                ps.setString(5, approvalId);
                ps.setString(6, ApprovalTicketStatus.PENDING.name());
                ps.setLong(7, nowMs);
                int updated = ps.executeUpdate();
                if (updated == 0) {
                    throwTransitionFailure(conn, approvalId, Instant.ofEpochMilli(nowMs));
                }
            }
            return findTicketOn(conn, approvalId, Instant.ofEpochMilli(nowMs))
                .orElseThrow(() -> new IllegalStateException("Approval ticket vanished after update: " + approvalId));
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to reject JDBC approval ticket '" + approvalId + "'", e);
        }
    }

    @Override
    public boolean revoke(String approvalId) {
        Objects.requireNonNull(approvalId, "approvalId");
        long nowMs = clock.millis();
        String sql = "UPDATE " + tableName
            + " SET status = ?, updated_at_ms = ?"
            + " WHERE approval_id = ? AND status IN (?, ?, ?)";
        try (Connection conn = dataSource.getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setQueryTimeout(queryTimeoutSeconds);
            ps.setString(1, ApprovalTicketStatus.REVOKED.name());
            ps.setLong(2, nowMs);
            ps.setString(3, approvalId);
            ps.setString(4, ApprovalTicketStatus.PENDING.name());
            ps.setString(5, ApprovalTicketStatus.APPROVED.name());
            ps.setString(6, ApprovalTicketStatus.CONSUMED.name());
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to revoke JDBC approval ticket '" + approvalId + "'", e);
        }
    }

    @Override
    public Optional<ApprovalTicket> findTicket(String approvalId) {
        Objects.requireNonNull(approvalId, "approvalId");
        try (Connection conn = dataSource.getConnection()) {
            return findTicketOn(conn, approvalId, clock.instant());
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to find JDBC approval ticket '" + approvalId + "'", e);
        }
    }

    private Optional<ApprovalTicket> findTicketOn(Connection conn, String approvalId, Instant now) throws SQLException {
        String sql = "SELECT approval_id, scope_key, tool_name, payload_digest, status, approver, reason,"
            + " arguments_json, consumed_request_id, created_at_ms, expires_at_ms FROM " + tableName
            + " WHERE approval_id = ?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setQueryTimeout(queryTimeoutSeconds);
            ps.setString(1, approvalId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                return Optional.of(readTicket(rs, now));
            }
        }
    }

    @Override
    public List<ApprovalTicket> listPending(String scopeKey) {
        long nowMs = clock.millis();
        Instant now = Instant.ofEpochMilli(nowMs);
        String base = "SELECT approval_id, scope_key, tool_name, payload_digest, status, approver, reason,"
            + " arguments_json, consumed_request_id, created_at_ms, expires_at_ms FROM " + tableName
            + " WHERE status = ? AND expires_at_ms >= ?";
        String sql = scopeKey == null
            ? base + " ORDER BY created_at_ms ASC"
            : base + " AND scope_key = ? ORDER BY created_at_ms ASC";
        try (Connection conn = dataSource.getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setQueryTimeout(queryTimeoutSeconds);
            ps.setString(1, ApprovalTicketStatus.PENDING.name());
            ps.setLong(2, nowMs);
            if (scopeKey != null) {
                ps.setString(3, scopeKey);
            }
            List<ApprovalTicket> tickets = new ArrayList<>();
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    tickets.add(readTicket(rs, now));
                }
            }
            return List.copyOf(tickets);
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to list pending JDBC approval tickets", e);
        }
    }

    @Override
    public int purgeInactiveBefore(Instant cutoff) {
        Objects.requireNonNull(cutoff, "cutoff");
        long cutoffMs = cutoff.toEpochMilli();
        String sql = "DELETE FROM " + tableName
            + " WHERE (status IN (?, ?, ?) AND updated_at_ms < ?)"
            + " OR (status IN (?, ?) AND expires_at_ms < ?)";
        try (Connection conn = dataSource.getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setQueryTimeout(queryTimeoutSeconds);
            ps.setString(1, ApprovalTicketStatus.CONSUMED.name());
            ps.setString(2, ApprovalTicketStatus.REJECTED.name());
            ps.setString(3, ApprovalTicketStatus.REVOKED.name());
            ps.setLong(4, cutoffMs);
            ps.setString(5, ApprovalTicketStatus.PENDING.name());
            ps.setString(6, ApprovalTicketStatus.APPROVED.name());
            ps.setLong(7, cutoffMs);
            return ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to purge expired JDBC approval tickets", e);
        }
    }

    @Override
    public ApprovalDecision check(ApprovalRequest request) {
        Objects.requireNonNull(request, "request");
        long nowMs = clock.millis();
        try (Connection conn = dataSource.getConnection()) {
            boolean previousAutoCommit = conn.getAutoCommit();
            conn.setAutoCommit(false);
            try {
                if (request.requestId() != null) {
                    Optional<ApprovalDecision> retryApproved = findConsumedForRetry(conn, request, nowMs);
                    if (retryApproved.isPresent()) {
                        conn.rollback();
                        return retryApproved.get();
                    }
                }
                Optional<ApprovalDecision> consumed = lockAndConsumeApproved(conn, request, nowMs);
                if (consumed.isPresent()) {
                    conn.commit();
                    return consumed.get();
                }
                conn.rollback();
            } catch (SQLException ex) {
                rollbackQuietly(conn);
                if (JdbcToolExecutionStore.isLockTimeout(ex)) {
                    return ApprovalDecision.deny(
                        "Timed out waiting for JDBC approval lock for tool '" + request.toolName() + "'"
                    );
                }
                throw ex;
            } catch (RuntimeException | Error ex) {
                rollbackQuietly(conn);
                throw ex;
            } finally {
                restoreAutoCommitQuietly(conn, previousAutoCommit);
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to check JDBC approval for tool '" + request.toolName() + "'", e);
        }

        Optional<ApprovalTicket> pending = findActivePending(
            request.scopeKey(),
            request.toolName(),
            request.payloadDigest(),
            nowMs
        );
        if (pending.isPresent()) {
            return ApprovalDecision.pendingApproval(
                pending.get().approvalId(),
                "Approval pending for tool '" + request.toolName() + "' (ticket " + pending.get().approvalId() + ")"
            );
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

    private Optional<ApprovalDecision> findConsumedForRetry(
        Connection conn,
        ApprovalRequest request,
        long nowMs
    ) throws SQLException {
        String sql = "SELECT approval_id, approver FROM " + tableName
            + " WHERE scope_key = ? AND tool_name = ? AND payload_digest = ?"
            + " AND status = ? AND consumed_request_id = ? AND expires_at_ms >= ?"
            + " ORDER BY created_at_ms ASC";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setQueryTimeout(queryTimeoutSeconds);
            ps.setString(1, request.scopeKey());
            ps.setString(2, request.toolName());
            ps.setString(3, request.payloadDigest());
            ps.setString(4, ApprovalTicketStatus.CONSUMED.name());
            ps.setString(5, request.requestId());
            ps.setLong(6, nowMs);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(ApprovalDecision.approve(rs.getString("approval_id"), rs.getString("approver")));
                }
                return Optional.empty();
            }
        }
    }

    private Optional<ApprovalDecision> lockAndConsumeApproved(
        Connection conn,
        ApprovalRequest request,
        long nowMs
    ) throws SQLException {
        String selectSql = "SELECT approval_id, approver FROM " + tableName
            + " WHERE scope_key = ? AND tool_name = ? AND payload_digest = ?"
            + " AND status = ? AND expires_at_ms >= ?"
            + " ORDER BY created_at_ms ASC FOR UPDATE";
        String approvalId = null;
        String approver = null;
        try (PreparedStatement ps = conn.prepareStatement(selectSql)) {
            ps.setQueryTimeout(queryTimeoutSeconds);
            ps.setString(1, request.scopeKey());
            ps.setString(2, request.toolName());
            ps.setString(3, request.payloadDigest());
            ps.setString(4, ApprovalTicketStatus.APPROVED.name());
            ps.setLong(5, nowMs);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    approvalId = rs.getString("approval_id");
                    approver = rs.getString("approver");
                }
            }
        }
        if (approvalId == null) {
            return Optional.empty();
        }
        String updateSql = "UPDATE " + tableName
            + " SET status = ?, consumed_request_id = ?, updated_at_ms = ?"
            + " WHERE approval_id = ? AND status = ?";
        try (PreparedStatement ps = conn.prepareStatement(updateSql)) {
            ps.setQueryTimeout(queryTimeoutSeconds);
            ps.setString(1, ApprovalTicketStatus.CONSUMED.name());
            ps.setString(2, request.requestId());
            ps.setLong(3, nowMs);
            ps.setString(4, approvalId);
            ps.setString(5, ApprovalTicketStatus.APPROVED.name());
            if (ps.executeUpdate() == 1) {
                return Optional.of(ApprovalDecision.approve(approvalId, approver));
            }
            return Optional.empty();
        }
    }

    private Optional<ApprovalTicket> findActivePending(
        String scopeKey,
        String toolName,
        String payloadDigest,
        long nowMs
    ) {
        String sql = "SELECT approval_id, scope_key, tool_name, payload_digest, status, approver, reason,"
            + " arguments_json, consumed_request_id, created_at_ms, expires_at_ms FROM " + tableName
            + " WHERE scope_key = ? AND tool_name = ? AND payload_digest = ?"
            + " AND status = ? AND expires_at_ms >= ?"
            + " ORDER BY created_at_ms ASC";
        try (Connection conn = dataSource.getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setQueryTimeout(queryTimeoutSeconds);
            ps.setString(1, scopeKey);
            ps.setString(2, toolName);
            ps.setString(3, payloadDigest);
            ps.setString(4, ApprovalTicketStatus.PENDING.name());
            ps.setLong(5, nowMs);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                return Optional.of(readTicket(rs, Instant.ofEpochMilli(nowMs)));
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to look up pending JDBC approval ticket", e);
        }
    }

    private void insertTicket(
        String approvalId,
        String scopeKey,
        String toolName,
        String payloadDigest,
        ApprovalTicketStatus status,
        String approver,
        String reason,
        String argumentsJson,
        long nowMs,
        long expiresAtMs
    ) {
        String sql = "INSERT INTO " + tableName
            + " (approval_id, scope_key, tool_name, payload_digest, status, approver, reason,"
            + " arguments_json, consumed_request_id, created_at_ms, updated_at_ms, expires_at_ms)"
            + " VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)";
        try (Connection conn = dataSource.getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setQueryTimeout(queryTimeoutSeconds);
            ps.setString(1, approvalId);
            ps.setString(2, scopeKey);
            ps.setString(3, toolName);
            ps.setString(4, payloadDigest);
            ps.setString(5, status.name());
            ps.setString(6, approver);
            ps.setString(7, reason);
            ps.setString(8, argumentsJson);
            ps.setLong(9, nowMs);
            ps.setLong(10, nowMs);
            ps.setLong(11, expiresAtMs);
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to insert JDBC approval ticket '" + approvalId + "'", e);
        }
    }

    private void throwTransitionFailure(Connection conn, String approvalId, Instant now) throws SQLException {
        Optional<ApprovalTicket> existing = findTicketOn(conn, approvalId, now);
        if (existing.isEmpty()) {
            throw new IllegalArgumentException("Approval ticket not found: " + approvalId);
        }
        throw new IllegalStateException(
            "Approval ticket '" + approvalId + "' is not pending (status=" + existing.get().status() + ")"
        );
    }

    private static ApprovalTicket readTicket(ResultSet rs, Instant now) throws SQLException {
        ApprovalTicketStatus rawStatus = ApprovalTicketStatus.valueOf(rs.getString("status"));
        Instant expiresAt = Instant.ofEpochMilli(rs.getLong("expires_at_ms"));
        ApprovalTicketStatus effective =
            (rawStatus == ApprovalTicketStatus.PENDING || rawStatus == ApprovalTicketStatus.APPROVED)
                && now.isAfter(expiresAt)
                ? ApprovalTicketStatus.EXPIRED
                : rawStatus;
        String argsJson = rs.getString("arguments_json");
        Map<String, Object> arguments = (argsJson == null || argsJson.isBlank())
            ? Map.of()
            : CanonicalJson.parseObject(argsJson);
        return new ApprovalTicket(
            rs.getString("approval_id"),
            rs.getString("scope_key"),
            rs.getString("tool_name"),
            rs.getString("payload_digest"),
            effective,
            rs.getString("approver"),
            rs.getString("reason"),
            Instant.ofEpochMilli(rs.getLong("created_at_ms")),
            expiresAt,
            rs.getString("consumed_request_id"),
            arguments
        );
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

    private static int toQueryTimeoutSeconds(Duration lockTimeout) {
        requirePositive(lockTimeout, "lockTimeout");
        long seconds = (lockTimeout.toMillis() + 999L) / 1000L;
        return (int) Math.min(Math.max(seconds, 1L), Integer.MAX_VALUE);
    }

    private static String validateTableName(String tableName) {
        if (tableName == null || !SAFE_IDENTIFIER.matcher(tableName).matches()) {
            throw new IllegalArgumentException("Invalid SQL table identifier: " + tableName);
        }
        return tableName;
    }

    private static void rollbackQuietly(Connection conn) {
        try {
            conn.rollback();
        } catch (SQLException ignored) {
        }
    }

    private static void restoreAutoCommitQuietly(Connection conn, boolean autoCommit) {
        try {
            conn.setAutoCommit(autoCommit);
        } catch (SQLException ignored) {
        }
    }
}
