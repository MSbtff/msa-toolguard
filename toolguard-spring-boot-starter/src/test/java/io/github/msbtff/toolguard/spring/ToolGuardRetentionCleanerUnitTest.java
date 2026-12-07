package io.github.msbtff.toolguard.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import io.github.msbtff.toolguard.core.ApprovalGate;
import io.github.msbtff.toolguard.core.ApprovalRequest;
import io.github.msbtff.toolguard.core.ApprovalTicket;
import io.github.msbtff.toolguard.core.CanonicalDigest;
import io.github.msbtff.toolguard.core.InMemoryApprovalGate;
import io.github.msbtff.toolguard.core.InMemoryToolExecutionStore;
import io.github.msbtff.toolguard.core.ToolExecutionOutcome;
import io.github.msbtff.toolguard.core.ToolExecutionStatus;
import io.github.msbtff.toolguard.spring.store.JdbcApprovalGate;
import io.github.msbtff.toolguard.spring.store.JdbcToolExecutionStore;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

@Tag("unit")
class ToolGuardRetentionCleanerUnitTest {

    private static final class MutableClock extends Clock {
        private final AtomicReference<Instant> current;

        private MutableClock(Instant initial) {
            this.current = new AtomicReference<>(initial);
        }

        void advance(Duration delta) {
            current.updateAndGet(t -> t.plus(delta));
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return current.get();
        }
    }

    private static HikariDataSource newH2DataSource() {
        HikariConfig config = new HikariConfig();
        String dbName = "tg_ret_" + UUID.randomUUID().toString().replace("-", "");
        config.setJdbcUrl("jdbc:h2:mem:" + dbName + ";MODE=PostgreSQL;DB_CLOSE_DELAY=-1");
        config.setUsername("sa");
        config.setPassword("");
        config.setMaximumPoolSize(4);
        return new HikariDataSource(config);
    }

    @Test
    void purgesExpiredJdbcExecutionsAndApprovalsWhilePreservingActivePendingRecords() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-06T00:00:00Z"));
        try (HikariDataSource ds = newH2DataSource()) {
            JdbcToolExecutionStore execStore = new JdbcToolExecutionStore(
                ds,
                "toolguard_ret_exec",
                clock,
                true,
                Duration.ofSeconds(5)
            );
            JdbcApprovalGate approvalGate = new JdbcApprovalGate(
                ds,
                "toolguard_ret_apr",
                clock,
                true,
                Duration.ofSeconds(5),
                null
            );

            execStore.executeIdempotent(
                "acct-1",
                "retry_disposal",
                "req-done",
                "d1",
                () -> ToolExecutionOutcome.completed(Map.of("ok", true))
            );
            execStore.executeIdempotent(
                "acct-1",
                "retry_disposal",
                "req-pending",
                "d2",
                () -> ToolExecutionOutcome.pending("req-pending", "in flight")
            );

            ApprovalTicket expiredTicket = approvalGate.requestApproval(
                new ApprovalRequest("s1", "acct-1", "refund", "r1", CanonicalDigest.sha256(Map.of("a", 1)), Map.of("a", 1)),
                Duration.ofMinutes(5)
            );
            ApprovalTicket activeTicket = approvalGate.requestApproval(
                new ApprovalRequest("s2", "acct-1", "refund", "r2", CanonicalDigest.sha256(Map.of("a", 2)), Map.of("a", 2)),
                Duration.ofHours(48)
            );

            clock.advance(Duration.ofHours(2));

            ToolGuardRetentionCleaner cleaner = new ToolGuardRetentionCleaner(
                execStore,
                approvalGate,
                Duration.ofHours(1),
                Duration.ofHours(1),
                clock,
                err -> {
                    throw new AssertionError("unexpected cleaner error", err);
                }
            );

            ToolGuardRetentionCleaner.PurgeResult result = cleaner.purgeExpired();
            assertEquals(1, result.purgedExecutions());
            assertEquals(1, result.purgedApprovals());
            assertNotNull(result.executionCutoff());
            assertNotNull(result.approvalCutoff());

            assertTrue(execStore.find("acct-1", "retry_disposal", "req-done").isEmpty());
            assertEquals(
                ToolExecutionStatus.PENDING,
                execStore.find("acct-1", "retry_disposal", "req-pending").orElseThrow().status()
            );
            assertTrue(approvalGate.findTicket(expiredTicket.approvalId()).isEmpty());
            assertTrue(approvalGate.findTicket(activeTicket.approvalId()).isPresent());
        }
    }

    @Test
    void supportsScheduledBackgroundExecutionGracefulCloseNonJdbcStoresAndValidation() throws Exception {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-06T00:00:00Z"));
        InMemoryToolExecutionStore memStore = new InMemoryToolExecutionStore();
        InMemoryApprovalGate memGate = new InMemoryApprovalGate(clock);
        String grantId = memGate.grant("s", "t", Map.of("x", 1), "ops", Duration.ofMinutes(5));
        clock.advance(Duration.ofHours(2));

        assertThrows(
            IllegalArgumentException.class,
            () -> new ToolGuardRetentionCleaner(memStore, memGate, Duration.ZERO, Duration.ofHours(1))
        );
        assertThrows(
            IllegalArgumentException.class,
            () -> new ToolGuardRetentionCleaner(memStore, memGate, Duration.ofHours(1), Duration.ofSeconds(-1))
        );

        ToolGuardRetentionCleaner nullRetentionCleaner = new ToolGuardRetentionCleaner(
            memStore,
            ApprovalGate.DENY_ALL,
            null,
            null,
            clock,
            err -> {}
        );
        ToolGuardRetentionCleaner.PurgeResult noop = nullRetentionCleaner.purgeExpired();
        assertEquals(0, noop.purgedExecutions());
        assertEquals(0, noop.purgedApprovals());
        assertNull(noop.executionCutoff());
        assertNull(noop.approvalCutoff());
        nullRetentionCleaner.close();

        try (ToolGuardRetentionCleaner scheduled = new ToolGuardRetentionCleaner(
            memStore,
            memGate,
            Duration.ofHours(1),
            Duration.ofHours(1),
            clock,
            err -> {}
        )) {
            assertFalse(scheduled.isRunning());
            assertThrows(IllegalArgumentException.class, () -> scheduled.start(Duration.ZERO));
            scheduled.start(Duration.ofMillis(20));
            scheduled.start(Duration.ofMillis(20));
            assertTrue(scheduled.isRunning());
            long deadline = System.currentTimeMillis() + 2_000;
            while (memGate.findTicket(grantId).isPresent() && System.currentTimeMillis() < deadline) {
                Thread.sleep(15);
            }
            assertTrue(memGate.findTicket(grantId).isEmpty());
        }

        CountDownLatch errorCaptured = new CountDownLatch(1);
        AtomicReference<Throwable> captured = new AtomicReference<>();
        try (HikariDataSource ds = newH2DataSource()) {
            JdbcToolExecutionStore brokenStore = new JdbcToolExecutionStore(
                ds,
                "toolguard_missing_table",
                clock,
                false,
                Duration.ofSeconds(1)
            );
            try (ToolGuardRetentionCleaner failing = new ToolGuardRetentionCleaner(
                brokenStore,
                ApprovalGate.DENY_ALL,
                Duration.ofMinutes(1),
                null,
                clock,
                err -> {
                    captured.set(err);
                    errorCaptured.countDown();
                }
            )) {
                failing.start(Duration.ofMillis(15));
                assertTrue(errorCaptured.await(3, TimeUnit.SECONDS));
                assertNotNull(captured.get());
            }
        }

        ToolGuardProperties props = new ToolGuardProperties();
        assertFalse(props.getRetention().isEnabled());
        assertEquals(Duration.ofDays(7), props.getRetention().getExecutionRetention());
        assertEquals(Duration.ofDays(7), props.getRetention().getApprovalRetention());
        assertNull(props.getRetention().getPurgeInterval());

        props.getRetention().setEnabled(true);
        props.getRetention().setExecutionRetention(Duration.ofDays(14));
        props.getRetention().setApprovalRetention(Duration.ofDays(3));
        props.getRetention().setPurgeInterval(Duration.ofMinutes(30));
        assertTrue(props.getRetention().isEnabled());
        assertEquals(Duration.ofDays(14), props.getRetention().getExecutionRetention());
        assertEquals(Duration.ofDays(3), props.getRetention().getApprovalRetention());
        assertEquals(Duration.ofMinutes(30), props.getRetention().getPurgeInterval());
    }
}
