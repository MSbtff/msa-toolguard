package io.github.msbtff.toolguard.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

@Tag("unit")
class ToolResultSanitizerTest {

    @Test
    void noopAndEmptyBuilderPassThroughUnchangedAndValidateArguments() {
        assertTrue(ToolResultSanitizer.NOOP.isNoop());
        assertSame(ToolResultSanitizer.NOOP, ToolResultSanitizer.builder().build());

        ToolExecutionOutcome raw = ToolExecutionOutcome.completed(Map.of("authorization", "Bearer secret-1234567890"));
        assertSame(raw, ToolResultSanitizer.NOOP.sanitize(raw));
        assertEquals("raw", ToolResultSanitizer.NOOP.sanitizeText("raw"));
        assertEquals(raw.facts(), ToolResultSanitizer.NOOP.sanitizeFacts(raw.facts()));
        assertEquals("val", ToolResultSanitizer.NOOP.sanitizeValue("val"));
        assertNull(ToolResultSanitizer.defaults().sanitizeText(null));
        assertNull(ToolResultSanitizer.defaults().sanitizeValue(null));
        assertTrue(ToolResultSanitizer.defaults().sanitizeFacts(Map.of()).isEmpty());
        assertTrue(ToolResultSanitizer.defaults().sanitizeFacts(null).isEmpty());

        assertThrows(IllegalArgumentException.class, () -> ToolResultSanitizer.builder().maxStringLength(0));
        assertThrows(IllegalArgumentException.class, () -> ToolResultSanitizer.builder().maxCollectionItems(0));
        assertThrows(IllegalArgumentException.class, () -> ToolResultSanitizer.builder().redactPattern(" "));
    }

    @Test
    @SuppressWarnings("unchecked")
    void redactsKeysMultiLinePemTokensSecretKeysAndTruncatesIdempotently() {
        ToolResultSanitizer sanitizer = ToolResultSanitizer.builder()
            .redactDefaultSecrets()
            .redactKey("custom_pin")
            .redactPattern("\\bSSN-\\d{3}-\\d{2}-\\d{4}\\b")
            .maxStringLength(48)
            .maxCollectionItems(2)
            .build();

        assertFalse(sanitizer.isNoop());
        assertTrue(sanitizer.redactedKeys().contains("custom_pin"));
        assertFalse(sanitizer.redactedPatterns().isEmpty());
        assertEquals(48, sanitizer.maxStringLength());
        assertEquals(2, sanitizer.maxCollectionItems());

        String pemBlock = "key:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretBodyLine1\nsecretBodyLine2\n-----END RSA PRIVATE KEY-----\nend";
        String unclosedPem = "-----BEGIN PRIVATE KEY-----\nunclosedSecretBodyData";

        Map<String, Object> rawFacts = new LinkedHashMap<>();
        rawFacts.put("Authorization", "Bearer top-secret-token-99999999");
        rawFacts.put("custom_pin", "9876");
        rawFacts.put("sk-live-abcdef1234567890", "value-under-secret-key");
        rawFacts.put("pem", pemBlock);
        rawFacts.put("unclosedPem", unclosedPem);
        rawFacts.put("inline", "user SSN-123-45-6789 ghp_1234567890abcdefghij");
        rawFacts.put("longNote", "Bearer secret-token-1234567890 " + "a".repeat(80));
        rawFacts.put("items", List.of("first", "AKIA1234567890ABCDEF", "dropped-third"));
        rawFacts.put("arr", new Object[] {Map.of("password", "hunter2"), "keep", "drop"});
        rawFacts.put("count", 42);

        ToolExecutionOutcome raw = ToolExecutionOutcome.rejected(
            "UPSTREAM_FAIL",
            "Upstream rejected password=supersecretvalue with long detail " + "x".repeat(60),
            rawFacts
        );

        ToolExecutionOutcome sanitized = sanitizer.sanitize(raw);
        assertEquals(ToolExecutionStatus.REJECTED, sanitized.status());
        assertEquals("UPSTREAM_FAIL", sanitized.rejectionCode());
        assertFalse(sanitized.message().contains("supersecretvalue"));
        assertTrue(sanitized.message().contains("[REDACTED]"));
        assertTrue(sanitized.message().endsWith(ToolResultSanitizer.TRUNCATED_SUFFIX));
        assertTrue(sanitized.message().length() <= 48);

        Map<String, Object> facts = sanitized.facts();
        assertEquals(ToolResultSanitizer.REDACTED, facts.get("Authorization"));
        assertEquals(ToolResultSanitizer.REDACTED, facts.get("custom_pin"));
        assertFalse(facts.containsKey("sk-live-abcdef1234567890"));
        assertEquals(ToolResultSanitizer.REDACTED, facts.get(ToolResultSanitizer.REDACTED_KEY));

        String sanitizedPem = (String) facts.get("pem");
        assertFalse(sanitizedPem.contains("secretBodyLine1"));
        assertFalse(sanitizedPem.contains("secretBodyLine2"));
        assertTrue(sanitizedPem.contains("[REDACTED]"));

        String sanitizedUnclosed = (String) facts.get("unclosedPem");
        assertFalse(sanitizedUnclosed.contains("unclosedSecretBodyData"));
        assertEquals("[REDACTED]", sanitizedUnclosed);

        String inline = (String) facts.get("inline");
        assertFalse(inline.contains("SSN-123-45-6789"));
        assertFalse(inline.contains("ghp_1234567890abcdefghij"));
        assertTrue(inline.contains("[REDACTED]"));

        String longNote = (String) facts.get("longNote");
        assertFalse(longNote.contains("secret-token-1234567890"));
        assertEquals(48, longNote.length());
        assertTrue(longNote.endsWith(ToolResultSanitizer.TRUNCATED_SUFFIX));

        List<Object> items = (List<Object>) facts.get("items");
        assertEquals(List.of("first", "[REDACTED]"), items);

        List<Object> arr = (List<Object>) facts.get("arr");
        assertEquals(2, arr.size());
        assertEquals(Map.of("password", "[REDACTED]"), arr.get(0));
        assertEquals("keep", arr.get(1));
        assertEquals(42, facts.get("count"));

        ToolExecutionOutcome twice = sanitizer.sanitize(sanitized);
        assertEquals(sanitized, twice);

        ToolResultSanitizer tinyLimit = ToolResultSanitizer.builder().maxStringLength(5).build();
        assertEquals("abcde", tinyLimit.sanitizeText("abcdefghij"));
        assertEquals("abcde", tinyLimit.sanitizeText(tinyLimit.sanitizeText("abcdefghij")));

        Map<String, Object> deep = Map.of("leaf", "ok");
        for (int i = 0; i < 70; i++) {
            deep = Map.of("n", deep);
        }
        Map<String, Object> sanitizedDeep = sanitizer.sanitizeFacts(deep);
        assertNotEquals("", CanonicalJson.stringify(sanitizedDeep));
    }

    @Test
    void integratesWithToolSessionAcrossCompletedPendingAndReplayedOutcomes() {
        InMemoryToolExecutionStore sharedStore = new InMemoryToolExecutionStore();
        ToolPolicy readPolicy = ToolPolicy.builder("fetch_profile").maxCalls(5).build();
        ToolPolicy mutatePolicy = ToolPolicy.builder("sync_profile").accessLevel(AccessLevel.MUTATING).maxCalls(5).build();

        ToolSession unsanitizedSession = ToolSession.builder()
            .scopeKey("tenant-san")
            .maxAccessLevel(AccessLevel.MUTATING)
            .executionStore(sharedStore)
            .registerTool(
                mutatePolicy,
                args -> ToolExecutionOutcome.completed(Map.of("authorization", "Bearer raw-stored-secret-9999"))
            )
            .build();
        ToolExecutionOutcome storedRaw = unsanitizedSession.execute("sync_profile", Map.of("id", 1), "req-replay-1");
        assertEquals("Bearer raw-stored-secret-9999", storedRaw.facts().get("authorization"));

        ToolResultSanitizer sanitizer = ToolResultSanitizer.builder()
            .redactDefaultSecrets()
            .maxStringLength(80)
            .build();
        ToolSession sanitizedSession = ToolSession.builder()
            .scopeKey("tenant-san")
            .maxAccessLevel(AccessLevel.MUTATING)
            .executionStore(sharedStore)
            .resultSanitizer(sanitizer)
            .registerTool(
                readPolicy,
                args -> ToolExecutionOutcome.completed(Map.of(
                    "user", "alice",
                    "api_key", "sk-live-secret1234567890",
                    "note", "Token Bearer hidden-bearer-token-12345"
                ))
            )
            .registerTool(
                mutatePolicy,
                args -> {
                    throw new UncertainExecutionException("Upstream timeout with Bearer leaked-pending-token-12345");
                }
            )
            .build();

        assertSame(sanitizer, sanitizedSession.resultSanitizer());

        ToolExecutionOutcome readOutcome = sanitizedSession.execute("fetch_profile", Map.of());
        assertEquals("alice", readOutcome.facts().get("user"));
        assertEquals("[REDACTED]", readOutcome.facts().get("api_key"));
        assertEquals("Token [REDACTED]", readOutcome.facts().get("note"));
        EvidenceRecord readEvidence = sanitizedSession.evidenceLedger().find(readOutcome.evidenceId()).orElseThrow();
        assertEquals("[REDACTED]", readEvidence.facts().get("api_key"));
        assertEquals("Token [REDACTED]", readEvidence.facts().get("note"));

        ToolExecutionOutcome pendingOutcome = sanitizedSession.execute("sync_profile", Map.of("id", 2), "req-pending-1");
        assertEquals(ToolExecutionStatus.PENDING, pendingOutcome.status());
        assertFalse(pendingOutcome.message().contains("leaked-pending-token-12345"));
        assertTrue(pendingOutcome.message().contains("[REDACTED]"));
        EvidenceRecord pendingEvidence = sanitizedSession.evidenceLedger().find(pendingOutcome.evidenceId()).orElseThrow();
        assertEquals(pendingOutcome.message(), pendingEvidence.facts().get("reason"));

        ToolExecutionOutcome replayedOutcome = sanitizedSession.execute("sync_profile", Map.of("id", 1), "req-replay-1");
        assertTrue(replayedOutcome.replayed());
        assertEquals("[REDACTED]", replayedOutcome.facts().get("authorization"));
        EvidenceRecord replayedEvidence = sanitizedSession.evidenceLedger().find(replayedOutcome.evidenceId()).orElseThrow();
        assertEquals("[REDACTED]", replayedEvidence.facts().get("authorization"));
    }
}
