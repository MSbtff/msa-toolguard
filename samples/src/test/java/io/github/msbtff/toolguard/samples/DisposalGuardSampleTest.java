package io.github.msbtff.toolguard.samples;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.msbtff.toolguard.core.ToolExecutionStatus;
import io.github.msbtff.toolguard.core.ViolationCode;
import io.github.msbtff.toolguard.testing.GuardrailAssertions;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

@Tag("unit")
class DisposalGuardSampleTest {

    @Test
    void standaloneSampleDemonstratesBundleSchemasSecretGuardHitlTicketsTimeoutAndRedactedAudit() {
        DisposalGuardSample.SampleReport report = DisposalGuardSample.runDemo();

        assertEquals(64, report.bundleDigest().length());
        assertTrue(report.mcpToolsJson().contains("retry_disposal"));
        assertTrue(report.mcpToolsJson().contains("requestId"));
        assertTrue(report.investigation().verified());
        assertEquals(2, report.investigation().attempts());
        assertEquals(ViolationCode.APPROVAL_REQUIRED, report.approvalBlocked().code());
        assertNotNull(report.approvedTicketId());
        assertTrue(report.approvalBlocked().repairHint().contains(report.approvedTicketId()));
        assertEquals(ToolExecutionStatus.PENDING, report.retryPending().status());
        assertTrue(report.retryPending().message().contains("exceeded execution timeout"));
        assertEquals(ToolExecutionStatus.COMPLETED, report.retryCompleted().status());
        GuardrailAssertions.assertIdempotentReplay(report.retryCompleted(), report.retryReplayed());

        assertTrue(report.auditMarkdown().contains("## ToolGuard Audit Report (`sample-disposal-session`)"));
        assertTrue(report.auditMarkdown().contains("APPROVAL_REQUIRED"));
        assertTrue(report.auditMarkdown().contains("[REDACTED]"));
        assertFalse(report.auditMarkdown().contains("demo-token-must-be-redacted"));
    }
}
