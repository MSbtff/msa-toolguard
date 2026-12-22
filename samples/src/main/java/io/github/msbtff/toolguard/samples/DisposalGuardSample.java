package io.github.msbtff.toolguard.samples;

import io.github.msbtff.toolguard.core.AccessLevel;
import io.github.msbtff.toolguard.core.AgentOutput;
import io.github.msbtff.toolguard.core.ApprovalTicket;
import io.github.msbtff.toolguard.core.AuditTrailListener;
import io.github.msbtff.toolguard.core.DenyRules;
import io.github.msbtff.toolguard.core.EnforcementMode;
import io.github.msbtff.toolguard.core.GuardrailException;
import io.github.msbtff.toolguard.core.GuardrailViolation;
import io.github.msbtff.toolguard.core.InMemoryApprovalGate;
import io.github.msbtff.toolguard.core.InMemoryToolExecutionStore;
import io.github.msbtff.toolguard.core.JsonlFileAuditSink;
import io.github.msbtff.toolguard.core.OutputVerifier;
import io.github.msbtff.toolguard.core.ToolExecutionOutcome;
import io.github.msbtff.toolguard.core.ToolPolicy;
import io.github.msbtff.toolguard.core.ToolPolicyBundle;
import io.github.msbtff.toolguard.core.ToolSchemaExporter;
import io.github.msbtff.toolguard.core.ToolSession;
import io.github.msbtff.toolguard.core.VerifiedAgentRunner;
import io.github.msbtff.toolguard.core.VerifiedRunResult;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Standalone runnable sample demonstrating validated ToolPolicyBundle round-tripping,
 * declarative DenyRules, Shadow / Dry-Run gradual rollout auditing, MCP tool schema auto-export,
 * sliding-window rate limiting and 3-state circuit breaking, EvidenceLedger + OutputVerifier
 * secret-leak auto-repair, HITL ApprovalTicket workflow, Java 21 virtual-thread execution
 * timeout -> PENDING recovery, idempotent replay, optional JsonlFileAuditSink streaming,
 * and redacted Markdown audit reporting without external infrastructure.
 */
public final class DisposalGuardSample {

    public record SampleReport(
        String bundleDigest,
        String mcpToolsJson,
        VerifiedRunResult investigation,
        GuardrailViolation approvalBlocked,
        String approvedTicketId,
        ToolExecutionOutcome retryPending,
        ToolExecutionOutcome retryCompleted,
        ToolExecutionOutcome retryReplayed,
        int shadowViolationsObserved,
        String auditMarkdown
    ) {}

    public static SampleReport runDemo() {
        return runDemo(null);
    }

    public static SampleReport runDemo(Path auditJsonlPath) {
        JsonlFileAuditSink fileSink = auditJsonlPath == null ? null : new JsonlFileAuditSink(auditJsonlPath);
        try {
            return executeDemo(fileSink);
        } finally {
            if (fileSink != null) {
                fileSink.close();
            }
        }
    }

    private static SampleReport executeDemo(JsonlFileAuditSink fileSink) {
        AuditTrailListener auditTrail = new AuditTrailListener();
        InMemoryToolExecutionStore store = new InMemoryToolExecutionStore();
        InMemoryApprovalGate approvalGate = new InMemoryApprovalGate(
            InMemoryApprovalGate.DEFAULT_MAX_GRANTS,
            Duration.ofMinutes(10),
            Clock.systemUTC()
        );
        AtomicInteger stockCalls = new AtomicInteger(0);

        ToolPolicy detailPolicy = ToolPolicy.builder("get_disposal")
            .accessLevel(AccessLevel.READ_ONLY)
            .maxCalls(2)
            .boundParameters("accountId", "disposalId")
            .rateLimit(10, Duration.ofMinutes(1))
            .build();

        ToolPolicy ledgerPolicy = ToolPolicy.builder("get_stock_movements")
            .accessLevel(AccessLevel.READ_ONLY)
            .maxCalls(3)
            .requires("get_disposal")
            .boundParameters("accountId")
            .denyRule(DenyRules.integerRange("page", 0, 10))
            .denyRule(DenyRules.forbidKeys(Set.of("authorization")))
            .rateLimit(10, Duration.ofMinutes(1))
            .build();

        ToolPolicy retryPolicy = ToolPolicy.builder("retry_disposal")
            .accessLevel(AccessLevel.MUTATING)
            .maxCalls(5)
            .requires("get_disposal")
            .boundParameters("accountId", "disposalId")
            .requireIdempotencyKey(true)
            .requireApproval(true)
            .executionTimeout(Duration.ofMillis(120))
            .rateLimit(5, Duration.ofMinutes(1))
            .circuitBreaker(3, Duration.ofSeconds(30))
            .denyRule(DenyRules.allowedKeys(Set.of("accountId", "disposalId", "mode")))
            .denyRule(DenyRules.forbidValuePattern("mode", "(?i)drop\\s+table", "Unsafe mode rejected"))
            .build();

        ToolPolicyBundle bundle = ToolPolicyBundle.fromContractJson(
            ToolPolicyBundle.of(
                "disposal-sample-bundle",
                new ToolPolicyBundle.SessionDefaults(AccessLevel.MUTATING, 10, Duration.ofSeconds(30)),
                List.of(detailPolicy, ledgerPolicy, retryPolicy)
            ).toContractJson()
        );

        ToolSession.Builder sessionBuilder = ToolSession.builder()
            .sessionId("sample-disposal-session")
            .scopeKey("sample-account-7")
            .executionStore(store)
            .approvalGate(approvalGate)
            .addListener(auditTrail)
            .bindParameter("accountId", 7L)
            .bindParameter("disposalId", "disp-sample-001");
        if (fileSink != null) {
            sessionBuilder.addListener(fileSink);
        }

        bundle.registerAll(sessionBuilder, Map.of(
            "get_disposal", args -> ToolExecutionOutcome.completed(Map.of(
                "disposalId", args.get("disposalId"),
                "status", "PENDING",
                "foodMaterialId", 100L,
                "authorization", "Bearer demo-token-must-be-redacted"
            )),
            "get_stock_movements", args -> ToolExecutionOutcome.completed(Map.of(
                "page", args.get("page"),
                "matched", true,
                "movementId", 9001L
            )),
            "retry_disposal", args -> {
                if (stockCalls.incrementAndGet() == 1) {
                    try {
                        Thread.sleep(1000);
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                    }
                }
                return ToolExecutionOutcome.completed(Map.of("movementId", 9001L, "quantityAfter", 17L));
            }
        ));
        ToolSession session = sessionBuilder.build();

        String mcpToolsJson = ToolSchemaExporter.toJson(ToolSchemaExporter.toMcpTools(session));

        OutputVerifier verifier = OutputVerifier.builder()
            .requireExactEvidenceOrder(true)
            .requireToolExecuted("get_disposal")
            .requireToolExecuted("get_stock_movements")
            .forbidDefaultSecrets()
            .addInvariant(
                "MATCHED_CONCLUSION",
                (out, ledger) -> Boolean.TRUE.equals(ledger.find("E2").orElseThrow().facts().get("matched"))
                    && "matched".equals(out.conclusion()),
                "Conclusion must match observed stock movement evidence",
                "Set conclusion to 'matched' because E2 confirmed movementId=9001."
            )
            .build();

        VerifiedAgentRunner runner = VerifiedAgentRunner.builder(verifier).maxAttempts(3).build();
        VerifiedRunResult investigation = runner.runOrThrow(session, (s, prior, attempt) -> {
            if (attempt == 1) {
                s.execute("get_disposal", Map.of());
                s.execute("get_stock_movements", Map.of("page", 0));
                return new AgentOutput(
                    "no_match with Bearer leaked-token-must-be-blocked",
                    List.of("E1", "E99"),
                    Map.of()
                );
            }
            return new AgentOutput("matched", s.evidenceLedger().allIds(), Map.of("movementId", 9001L));
        });

        GuardrailViolation approvalBlocked;
        try {
            session.execute("retry_disposal", Map.of("mode", "safe"), "req-sample-1");
            throw new IllegalStateException("Expected APPROVAL_REQUIRED before approval grant");
        } catch (GuardrailException blocked) {
            approvalBlocked = blocked.violation();
        }

        ApprovalTicket pendingTicket = approvalGate.listPending("sample-account-7").get(0);
        ApprovalTicket approvedTicket = approvalGate.approveTicket(
            pendingTicket.approvalId(),
            "ops-lead@company.com",
            Duration.ofMinutes(5)
        );

        ToolExecutionOutcome pending = session.execute("retry_disposal", Map.of("mode", "safe"), "req-sample-1");
        ToolExecutionOutcome completed = session.execute("retry_disposal", Map.of("mode", "safe"), "req-sample-1");
        ToolExecutionOutcome replayed = session.execute("retry_disposal", Map.of("mode", "safe"), "req-sample-1");

        AuditTrailListener shadowTrail = new AuditTrailListener();
        ToolSession.Builder shadowBuilder = ToolSession.builder()
            .sessionId("sample-shadow-session")
            .scopeKey("sample-account-7-shadow")
            .maxAccessLevel(AccessLevel.MUTATING)
            .enforcementMode(EnforcementMode.SHADOW)
            .addListener(shadowTrail)
            .bindParameter("accountId", 7L)
            .bindParameter("disposalId", "disp-sample-001")
            .registerTool(retryPolicy, args -> ToolExecutionOutcome.completed(Map.of("dryRun", true)));
        if (fileSink != null) {
            shadowBuilder.addListener(fileSink);
        }
        shadowBuilder.build().execute("retry_disposal", Map.of("mode", "safe"), "req-shadow-1");
        int shadowViolations = (int) shadowTrail.entries().stream().filter(e -> e.event().shadowed()).count();

        if (fileSink != null) {
            for (var record : session.evidenceLedger().all()) {
                fileSink.writeEvidence(record);
            }
        }

        String markdown = auditTrail.toMarkdown(
            session.sessionId(),
            session.evidenceLedger(),
            investigation.verification()
        );
        return new SampleReport(
            bundle.toCanonicalDigest(),
            mcpToolsJson,
            investigation,
            approvalBlocked,
            approvedTicket.approvalId(),
            pending,
            completed,
            replayed,
            shadowViolations,
            markdown
        );
    }

    public static void main(String[] args) {
        SampleReport report = runDemo();
        System.out.println(report.auditMarkdown());
    }
}
