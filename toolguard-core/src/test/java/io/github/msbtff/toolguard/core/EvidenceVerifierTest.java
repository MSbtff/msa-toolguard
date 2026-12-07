package io.github.msbtff.toolguard.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

@Tag("unit")
class EvidenceVerifierTest {

    @Test
    void verifiesEvidenceGroundedOutputAndReturnsRepairHintsOnMismatch() {
        ToolSession session = ToolSession.builder()
            .registerTool(
                ToolPolicy.builder("get_disposal").build(),
                args -> ToolExecutionOutcome.completed(Map.of("status", "PENDING"))
            )
            .registerTool(
                ToolPolicy.builder("get_stock_movements").requires("get_disposal").build(),
                args -> ToolExecutionOutcome.completed(Map.of("matched", true, "movementId", 501L))
            )
            .build();

        session.execute("get_disposal", Map.of());
        session.execute("get_stock_movements", Map.of("page", 0));

        OutputVerifier verifier = OutputVerifier.builder()
            .requireExactEvidenceOrder(true)
            .requireToolExecuted("get_disposal")
            .requireToolExecuted("get_stock_movements")
            .addInvariant(
                "CONCLUSION_MATCHES_LEDGER",
                (out, ledger) -> {
                    boolean matched = Boolean.TRUE.equals(ledger.find("E2").orElseThrow().facts().get("matched"));
                    return matched ? "matched".equals(out.conclusion()) : "no_match".equals(out.conclusion());
                },
                "Conclusion contradicts stock movement evidence",
                "Evidence E2 shows matched=true, so set conclusion to 'matched'."
            )
            .build();

        VerificationResult passed = verifier.verify(
            new AgentOutput("matched", List.of("E1", "E2"), Map.of()),
            session.evidenceLedger()
        );
        assertTrue(passed.verified());

        VerificationResult fabricated = verifier.verify(
            new AgentOutput("no_match", List.of("E1", "E99"), Map.of()),
            session.evidenceLedger()
        );
        assertFalse(fabricated.verified());
        assertEquals(3, fabricated.failures().size());
        assertTrue(fabricated.failures().stream().anyMatch(f -> f.code().equals("UNKNOWN_EVIDENCE_ID")));
        assertTrue(fabricated.failures().stream().anyMatch(f -> f.code().equals("EVIDENCE_MISMATCH")));
        assertTrue(fabricated.failures().stream().anyMatch(
            f -> f.code().equals("CONCLUSION_MATCHES_LEDGER") && f.repairHint().contains("matched")
        ));
    }

    @Test
    void blocksLeakedSecretsAndForbiddenOutputKeysAndPatternsAndSupportsAutoRepair() {
        ToolSession session = ToolSession.builder()
            .registerTool(
                ToolPolicy.builder("get_disposal").build(),
                args -> ToolExecutionOutcome.completed(Map.of("status", "PENDING"))
            )
            .build();
        session.execute("get_disposal", Map.of());

        OutputVerifier verifier = OutputVerifier.builder()
            .requireToolExecuted("get_disposal")
            .forbidDefaultSecrets()
            .forbidOutputPattern(
                java.util.regex.Pattern.compile("\\bSSN-\\d{3}-\\d{2}-\\d{4}\\b"),
                "PII pattern blocked"
            )
            .build();

        AgentOutput leaked = new AgentOutput(
            "Verified with Bearer super-secret-jwt-token-98765 and SSN-123-45-6789",
            List.of("E1"),
            Map.of(
                "nested", List.of(Map.of("Authorization", "hidden", "pem", "-----BEGIN PRIVATE KEY-----")),
                "arr", new Object[] { Map.of("key", "sk-live-abcdef1234567890") }
            )
        );
        VerificationResult failed = verifier.verify(leaked, session.evidenceLedger());
        assertFalse(failed.verified());
        assertTrue(failed.failures().stream().anyMatch(f -> f.code().equals("FORBIDDEN_OUTPUT_KEY")));
        assertTrue(failed.failures().stream().anyMatch(f -> f.code().equals("SECRET_LEAK_DETECTED")));
        assertTrue(failed.failures().stream().anyMatch(f -> f.code().equals("FORBIDDEN_OUTPUT_PATTERN")));
        for (VerificationFailure failure : failed.failures()) {
            assertFalse(failure.message().contains("super-secret-jwt-token-98765"));
            assertFalse(failure.message().contains("SSN-123-45-6789"));
        }

        VerifiedAgentRunner runner = VerifiedAgentRunner.builder(verifier).maxAttempts(2).build();
        VerifiedRunResult repaired = runner.runOrThrow(session, (s, prior, attempt) -> {
            if (attempt == 1) {
                return new AgentOutput("Leaked password=superSecretValue", List.of("E1"), Map.of());
            }
            assertTrue(prior.stream().anyMatch(f -> f.code().equals("SECRET_LEAK_DETECTED")));
            return new AgentOutput("Disposal is pending verification.", List.of("E1"), Map.of("status", "PENDING"));
        });
        assertTrue(repaired.verified());
        assertEquals(2, repaired.attempts());
    }
}
