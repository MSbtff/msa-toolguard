package io.github.msbtff.toolguard.spring;

import io.github.msbtff.toolguard.core.ApprovalGate;
import io.github.msbtff.toolguard.core.ManageableApprovalGate;
import io.github.msbtff.toolguard.core.ToolExecutionStore;
import io.github.msbtff.toolguard.spring.store.JdbcToolExecutionStore;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Coordinates retention cleanup of terminal execution records ({@link JdbcToolExecutionStore})
 * and inactive or expired approval tickets ({@link ManageableApprovalGate}), supporting both
 * explicit on-demand invocation and optional daemon-scheduled background cleanup.
 */
public final class ToolGuardRetentionCleaner implements AutoCloseable {

    public record PurgeResult(
        int purgedExecutions,
        int purgedApprovals,
        Instant executionCutoff,
        Instant approvalCutoff
    ) {}

    private final ToolExecutionStore executionStore;
    private final ApprovalGate approvalGate;
    private final Duration executionRetention;
    private final Duration approvalRetention;
    private final Clock clock;
    private final Consumer<Throwable> errorHandler;
    private ScheduledExecutorService scheduler;

    public ToolGuardRetentionCleaner(
        ToolExecutionStore executionStore,
        ApprovalGate approvalGate,
        Duration executionRetention,
        Duration approvalRetention
    ) {
        this(executionStore, approvalGate, executionRetention, approvalRetention, Clock.systemUTC(), error -> {});
    }

    public ToolGuardRetentionCleaner(
        ToolExecutionStore executionStore,
        ApprovalGate approvalGate,
        Duration executionRetention,
        Duration approvalRetention,
        Clock clock,
        Consumer<Throwable> errorHandler
    ) {
        this.executionStore = executionStore;
        this.approvalGate = approvalGate;
        this.executionRetention = requirePositiveOrNull(executionRetention, "executionRetention");
        this.approvalRetention = requirePositiveOrNull(approvalRetention, "approvalRetention");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.errorHandler = Objects.requireNonNull(errorHandler, "errorHandler");
    }

    /**
     * Purges terminal execution records and inactive or expired approval tickets older than the configured retention windows.
     */
    public PurgeResult purgeExpired() {
        Instant now = clock.instant();
        Instant executionCutoff = executionRetention == null ? null : now.minus(executionRetention);
        Instant approvalCutoff = approvalRetention == null ? null : now.minus(approvalRetention);

        int purgedExecutions = 0;
        if (executionStore instanceof JdbcToolExecutionStore jdbcStore && executionCutoff != null) {
            purgedExecutions = jdbcStore.purgeTerminalBefore(executionCutoff);
        }

        int purgedApprovals = 0;
        if (approvalGate instanceof ManageableApprovalGate manageableGate && approvalCutoff != null) {
            purgedApprovals = manageableGate.purgeInactiveBefore(approvalCutoff);
        }

        return new PurgeResult(purgedExecutions, purgedApprovals, executionCutoff, approvalCutoff);
    }

    /**
     * Starts a daemon background scheduler that invokes {@link #purgeExpired()} at the fixed delay {@code interval}.
     */
    public synchronized void start(Duration interval) {
        Objects.requireNonNull(interval, "interval");
        if (interval.isZero() || interval.isNegative()) {
            throw new IllegalArgumentException("interval must be positive");
        }
        if (scheduler != null) {
            return;
        }
        long delayMs = Math.max(1L, interval.toMillis());
        scheduler = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "toolguard-retention-cleaner");
            thread.setDaemon(true);
            return thread;
        });
        scheduler.scheduleWithFixedDelay(this::runSafely, delayMs, delayMs, TimeUnit.MILLISECONDS);
    }

    public synchronized boolean isRunning() {
        return scheduler != null && !scheduler.isShutdown();
    }

    @Override
    public synchronized void close() {
        if (scheduler != null) {
            scheduler.shutdownNow();
            scheduler = null;
        }
    }

    private void runSafely() {
        try {
            purgeExpired();
        } catch (Throwable failure) {
            errorHandler.accept(failure);
        }
    }

    private static Duration requirePositiveOrNull(Duration duration, String name) {
        if (duration != null && (duration.isZero() || duration.isNegative())) {
            throw new IllegalArgumentException(name + " must be positive");
        }
        return duration;
    }
}
