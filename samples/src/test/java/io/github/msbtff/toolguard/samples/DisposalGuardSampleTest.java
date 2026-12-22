package io.github.msbtff.toolguard.samples;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.msbtff.toolguard.core.CanonicalJson;
import io.github.msbtff.toolguard.core.ToolExecutionStatus;
import io.github.msbtff.toolguard.core.ViolationCode;
import io.github.msbtff.toolguard.testing.GuardrailAssertions;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

@Tag("unit")
class DisposalGuardSampleTest {

    @Test
    void standaloneSampleDemonstratesBundleSchemasShadowModeJsonlSinkSecretGuardHitlAndRedactedAudit(
        @TempDir Path tempDir
    ) throws Exception {
        Path auditJsonl = tempDir.resolve("sample-audit.jsonl");
        DisposalGuardSample.SampleReport report = DisposalGuardSample.runDemo(auditJsonl);
        DisposalGuardSample.SampleReport defaultReport = DisposalGuardSample.runDemo();
        assertEquals(report.bundleDigest(), defaultReport.bundleDigest());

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
        assertEquals(2, report.shadowViolationsObserved());

        assertTrue(report.auditMarkdown().contains("## ToolGuard Audit Report (`sample-disposal-session`)"));
        assertTrue(report.auditMarkdown().contains("APPROVAL_REQUIRED"));
        assertTrue(report.auditMarkdown().contains("[REDACTED]"));
        assertFalse(report.auditMarkdown().contains("demo-token-must-be-redacted"));

        List<String> jsonLines = Files.readAllLines(auditJsonl, StandardCharsets.UTF_8);
        assertTrue(jsonLines.size() >= 10);
        boolean hasShadowEvent = false;
        for (String line : jsonLines) {
            var parsed = CanonicalJson.parseObject(line);
            assertFalse(line.contains("demo-token-must-be-redacted"));
            if (Boolean.TRUE.equals(parsed.get("shadowed"))) {
                hasShadowEvent = true;
            }
        }
        assertTrue(hasShadowEvent);
    }
}
