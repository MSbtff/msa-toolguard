package io.github.msbtff.toolguard.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

@Tag("unit")
class JsonlFileAuditSinkTest {

    @Test
    void streamsSessionEventsEvidenceAndRawLinesWithRedactionAndLifecycleSafety(@TempDir Path tempDir) throws Exception {
        Path auditFile = tempDir.resolve("nested/audit/events.jsonl");
        Clock fixedClock = Clock.fixed(Instant.parse("2026-12-21T12:00:00Z"), ZoneOffset.UTC);

        try (JsonlFileAuditSink sink = new JsonlFileAuditSink(auditFile, AuditLogFormatter.defaults(), fixedClock, false)) {
            assertEquals(auditFile, sink.filePath());

            ToolSession session = ToolSession.builder()
                .sessionId("sess-jsonl-1")
                .clock(fixedClock)
                .maxAccessLevel(AccessLevel.READ_ONLY)
                .addListener(sink)
                .registerTool(
                    ToolPolicy.builder("read_item").maxCalls(2).build(),
                    args -> ToolExecutionOutcome.completed(Map.of("authorization", "Bearer raw-secret", "id", 7))
                )
                .registerTool(
                    ToolPolicy.builder("mutate_item").accessLevel(AccessLevel.MUTATING).build(),
                    args -> ToolExecutionOutcome.completed(Map.of("ok", true))
                )
                .build();

            session.execute("read_item", Map.of());
            assertThrows(GuardrailException.class, () -> session.execute("mutate_item", Map.of(), "req-1"));

            sink.writeEvidence(session.evidenceLedger().all().get(0));
            sink.accept("{\"custom\":\"line1\nline2\"}");
            sink.flush();
        }

        List<String> lines = Files.readAllLines(auditFile, StandardCharsets.UTF_8);
        assertEquals(4, lines.size());

        Map<String, Object> allowed = CanonicalJson.parseObject(lines.get(0));
        assertEquals("sess-jsonl-1", allowed.get("sessionId"));
        assertEquals("read_item", allowed.get("toolName"));
        assertEquals(true, allowed.get("allowed"));
        assertEquals(false, allowed.get("shadowed"));

        Map<String, Object> blocked = CanonicalJson.parseObject(lines.get(1));
        assertEquals(false, blocked.get("allowed"));
        assertEquals("ACCESS_DENIED", blocked.get("violationCode"));

        Map<String, Object> evidence = CanonicalJson.parseObject(lines.get(2));
        assertEquals("E1", evidence.get("evidenceId"));
        assertFalse(lines.get(2).contains("raw-secret"));
        assertTrue(lines.get(2).contains("[REDACTED]"));

        Map<String, Object> custom = CanonicalJson.parseObject(lines.get(3));
        assertEquals("line1 line2", custom.get("custom"));

        JsonlFileAuditSink closedSink = new JsonlFileAuditSink(auditFile);
        closedSink.close();
        closedSink.flush();
        closedSink.close();
        assertThrows(IllegalStateException.class, () -> closedSink.writeLine("{\"after\":\"close\"}"));
    }

    @Test
    void writes400ValidJsonLinesWithoutInterleavingUnder16ConcurrentThreads(@TempDir Path tempDir) throws Exception {
        Path auditFile = tempDir.resolve("concurrent.jsonl");
        Clock fixedClock = Clock.fixed(Instant.parse("2026-12-21T12:30:00Z"), ZoneOffset.UTC);
        int threads = 16;
        int perThread = 25;

        try (JsonlFileAuditSink sink = new JsonlFileAuditSink(auditFile, AuditLogFormatter.defaults(), fixedClock, true);
             ExecutorService pool = Executors.newFixedThreadPool(threads)) {
            CyclicBarrier barrier = new CyclicBarrier(threads);
            List<Future<?>> futures = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                final int worker = t;
                futures.add(pool.submit(() -> {
                    try {
                        barrier.await(10, TimeUnit.SECONDS);
                    } catch (Exception e) {
                        throw new RuntimeException(e);
                    }
                    for (int i = 0; i < perThread; i++) {
                        sink.onEvent(new ToolExecutionEvent(
                            "sess-" + worker,
                            "tool_" + i,
                            true,
                            null,
                            ToolExecutionStatus.COMPLETED,
                            false,
                            Duration.ofMillis(i),
                            false
                        ));
                    }
                }));
            }
            for (Future<?> f : futures) {
                f.get(15, TimeUnit.SECONDS);
            }
        }

        List<String> lines = Files.readAllLines(auditFile, StandardCharsets.UTF_8);
        assertEquals(threads * perThread, lines.size());
        for (String line : lines) {
            Map<String, Object> parsed = CanonicalJson.parseObject(line);
            assertEquals(true, parsed.get("allowed"));
            assertEquals("COMPLETED", parsed.get("status"));
        }
    }
}
