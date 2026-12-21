package io.github.msbtff.toolguard.spring.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import io.github.msbtff.toolguard.core.AccessLevel;
import io.github.msbtff.toolguard.core.ApprovalDecision;
import io.github.msbtff.toolguard.core.ApprovalRequest;
import io.github.msbtff.toolguard.core.ApprovalTicket;
import io.github.msbtff.toolguard.core.ApprovalTicketStatus;
import io.github.msbtff.toolguard.core.CanonicalDigest;
import io.github.msbtff.toolguard.core.GuardrailException;
import io.github.msbtff.toolguard.core.ToolExecutionOutcome;
import io.github.msbtff.toolguard.core.ToolExecutionStatus;
import io.github.msbtff.toolguard.core.ToolPolicy;
import io.github.msbtff.toolguard.core.ToolSession;
import io.github.msbtff.toolguard.core.UncertainExecutionException;
import io.github.msbtff.toolguard.core.ViolationCode;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

@Tag("unit")
class H2JdbcApprovalGateUnitTest {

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

    private static HikariDataSource newH2DataSource(int maxPoolSize) {
        HikariConfig config = new HikariConfig();
        String dbName = "tg_apr_" + UUID.randomUUID().toString().replace("-", "");
        config.setJdbcUrl("jdbc:h2:mem:" + dbName + ";MODE=PostgreSQL;DB_CLOSE_DELAY=-1;LOCK_TIMEOUT=5000");
        config.setUsername("sa");
        config.setPassword("");
        config.setMaximumPoolSize(maxPoolSize);
        return new HikariDataSource(config);
    }

    @Test
    void persistsTicketsAcrossRestartsRedactsSecretsAndSupportsApproveRejectRevokePurge() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-06T00:00:00Z"));
        try (HikariDataSource ds = newH2DataSource(4)) {
            JdbcApprovalGate gate1 = new JdbcApprovalGate(
                ds,
                JdbcApprovalGate.DEFAULT_TABLE_NAME,
                clock,
                true,
                Duration.ofSeconds(5),
                Duration.ofMinutes(10)
            );
            gate1.initializeSchema();

            ToolPolicy policy = ToolPolicy.builder("refund_payment")
                .accessLevel(AccessLevel.MUTATING)
                .maxCalls(5)
                .requireApproval(true)
                .build();
            AtomicInteger calls = new AtomicInteger(0);
            ToolSession session1 = ToolSession.builder()
                .scopeKey("acct-h2-apr")
                .maxAccessLevel(AccessLevel.MUTATING)
                .approvalGate(gate1)
                .clock(clock)
                .registerTool(policy, args -> {
                    if (calls.incrementAndGet() == 1) {
                        throw new UncertainExecutionException("gateway timeout");
                    }
                    return ToolExecutionOutcome.completed(Map.of("amount", args.get("amount")));
                })
                .build();

            Map<String, Object> args = Map.of("amount", 500L, "authorization", "Bearer jdbc-secret");
            GuardrailException blocked1 = assertThrows(
                GuardrailException.class,
                () -> session1.execute("refund_payment", args, "req-j-1")
            );
            assertEquals(ViolationCode.APPROVAL_REQUIRED, blocked1.violation().code());

            JdbcApprovalGate gate2 = new JdbcApprovalGate(
                ds,
                JdbcApprovalGate.DEFAULT_TABLE_NAME,
                clock,
                false,
                Duration.ofSeconds(5),
                Duration.ofMinutes(10)
            );
            List<ApprovalTicket> pending = gate2.listPending("acct-h2-apr");
            assertEquals(1, pending.size());
            ApprovalTicket ticket = pending.get(0);
            assertEquals(ApprovalTicketStatus.PENDING, ticket.status());
            assertEquals("[REDACTED]", ticket.arguments().get("authorization"));
            assertTrue(blocked1.violation().repairHint().contains(ticket.approvalId()));

            GuardrailException blocked2 = assertThrows(
                GuardrailException.class,
                () -> session1.execute("refund_payment", args, "req-j-1")
            );
            assertTrue(blocked2.violation().repairHint().contains(ticket.approvalId()));
            assertEquals(1, gate2.listPending(null).size());

            ApprovalTicket approved = gate2.approveTicket(ticket.approvalId(), "ops-jdbc", Duration.ofMinutes(5));
            assertEquals(ApprovalTicketStatus.APPROVED, approved.status());
            assertEquals("ops-jdbc", approved.approver());
            assertEquals(0, gate2.listPending("acct-h2-apr").size());

            ToolExecutionOutcome firstAttempt = session1.execute("refund_payment", args, "req-j-1");
            assertEquals(ToolExecutionStatus.PENDING, firstAttempt.status());
            assertEquals(ApprovalTicketStatus.CONSUMED, gate2.findTicket(ticket.approvalId()).orElseThrow().status());

            ToolExecutionOutcome retryAttempt = session1.execute("refund_payment", args, "req-j-1");
            assertEquals(ToolExecutionStatus.COMPLETED, retryAttempt.status());
            assertEquals(2, calls.get());

            GuardrailException reused = assertThrows(
                GuardrailException.class,
                () -> session1.execute("refund_payment", args, "req-j-2")
            );
            assertEquals(ViolationCode.APPROVAL_REQUIRED, reused.violation().code());
            List<ApprovalTicket> secondPending = gate2.listPending("acct-h2-apr");
            assertEquals(1, secondPending.size());
            ApprovalTicket rejected = gate2.rejectTicket(secondPending.get(0).approvalId(), "sec-ops", "denied");
            assertEquals(ApprovalTicketStatus.REJECTED, rejected.status());
            assertEquals("denied", rejected.reason());
            assertFalse(gate2.revoke(rejected.approvalId()));

            String directGrant = gate2.grant("acct-h2-apr", "refund_payment", Map.of("amount", 10L), "ops", Duration.ofMinutes(5));
            assertTrue(gate2.revoke(directGrant));
            assertFalse(gate2.revoke(directGrant));

            clock.advance(Duration.ofHours(1));
            int purged = gate2.purgeInactiveBefore(clock.instant());
            assertEquals(3, purged);
            assertTrue(gate2.findTicket(ticket.approvalId()).isEmpty());
        }
    }

    @Test
    void consumesSingleUseJdbcGrantAtomicallyUnder16ConcurrentThreads() throws Exception {
        int concurrency = 16;
        try (HikariDataSource ds = newH2DataSource(concurrency + 4)) {
            JdbcApprovalGate gate = new JdbcApprovalGate(ds);
            Map<String, Object> args = Map.of("amount", 1000L);
            String digest = CanonicalDigest.sha256(args);
            gate.grantByDigest("acct-conc", "refund_payment", digest, "ops", Duration.ofMinutes(5));

            CyclicBarrier barrier = new CyclicBarrier(concurrency);
            try (ExecutorService pool = Executors.newFixedThreadPool(concurrency)) {
                List<Future<ApprovalDecision>> futures = new ArrayList<>();
                for (int i = 0; i < concurrency; i++) {
                    final String reqId = "req-conc-" + i;
                    futures.add(pool.submit(() -> {
                        barrier.await(10, TimeUnit.SECONDS);
                        return gate.check(new ApprovalRequest("s-" + reqId, "acct-conc", "refund_payment", reqId, digest, args));
                    }));
                }
                int approved = 0;
                int denied = 0;
                for (Future<ApprovalDecision> future : futures) {
                    if (future.get(15, TimeUnit.SECONDS).approved()) {
                        approved++;
                    } else {
                        denied++;
                    }
                }
                assertEquals(1, approved);
                assertEquals(concurrency - 1, denied);
            }
        }
    }

    @Test
    void rejectsBlankApproverInJdbcGrantApproveAndReject() {
        try (HikariDataSource ds = newH2DataSource(4)) {
            JdbcApprovalGate gate = new JdbcApprovalGate(ds);
            assertThrows(
                IllegalArgumentException.class,
                () -> gate.grantByDigest("acct-blank", "refund_payment", "d1", "  ", Duration.ofMinutes(1))
            );
            ApprovalTicket ticket = gate.requestApproval(
                new ApprovalRequest("s-1", "acct-blank", "refund_payment", "req-b1", "d1", Map.of()),
                Duration.ofMinutes(1)
            );
            assertThrows(
                IllegalArgumentException.class,
                () -> gate.approveTicket(ticket.approvalId(), "", Duration.ofMinutes(1))
            );
            assertThrows(
                IllegalArgumentException.class,
                () -> gate.rejectTicket(ticket.approvalId(), "   ", "denied")
            );
        }
    }
}
