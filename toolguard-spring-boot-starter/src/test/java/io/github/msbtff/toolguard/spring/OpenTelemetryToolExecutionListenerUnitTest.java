package io.github.msbtff.toolguard.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.msbtff.toolguard.core.ToolExecutionEvent;
import io.github.msbtff.toolguard.core.ToolExecutionStatus;
import io.github.msbtff.toolguard.core.ViolationCode;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.sdk.OpenTelemetrySdk;
import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import io.opentelemetry.sdk.trace.SdkTracerProvider;
import io.opentelemetry.sdk.trace.data.SpanData;
import io.opentelemetry.sdk.trace.export.SimpleSpanProcessor;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

@Tag("unit")
class OpenTelemetryToolExecutionListenerUnitTest {

    @Test
    void emitsStructuredSpansForCompletedBlockedPendingErrorAndShadowEvents() {
        InMemorySpanExporter exporter = InMemorySpanExporter.create();
        SdkTracerProvider tracerProvider = SdkTracerProvider.builder()
            .addSpanProcessor(SimpleSpanProcessor.create(exporter))
            .build();
        OpenTelemetrySdk otel = OpenTelemetrySdk.builder()
            .setTracerProvider(tracerProvider)
            .build();

        Instant fixedNow = Instant.parse("2026-12-21T13:00:00Z");
        Clock fixedClock = Clock.fixed(fixedNow, ZoneOffset.UTC);
        OpenTelemetryToolExecutionListener listener = new OpenTelemetryToolExecutionListener(
            otel.getTracer(OpenTelemetryToolExecutionListener.DEFAULT_INSTRUMENTATION_NAME),
            fixedClock
        );

        listener.onEvent(new ToolExecutionEvent(
            "sess-1", "read_item", true, null, ToolExecutionStatus.COMPLETED, false, Duration.ofMillis(25)
        ));
        listener.onEvent(new ToolExecutionEvent(
            "sess-1", "mutate_item", false, ViolationCode.ACCESS_DENIED, null, false, Duration.ofMillis(3)
        ));
        listener.onEvent(new ToolExecutionEvent(
            "sess-1", "retry_item", true, null, ToolExecutionStatus.PENDING, false, Duration.ofMillis(100)
        ));
        listener.onEvent(new ToolExecutionEvent(
            "sess-1", "crash_item", true, null, null, false, Duration.ofMillis(10)
        ));
        listener.onEvent(new ToolExecutionEvent(
            "sess-1", "shadow_item", true, ViolationCode.APPROVAL_REQUIRED, null, false, Duration.ofMillis(2), true
        ));
        listener.onEvent(new ToolExecutionEvent(
            "sess-1", "  ", false, null, null, false, null
        ));

        OpenTelemetryToolExecutionListener defaultCtorListener = new OpenTelemetryToolExecutionListener(otel);
        defaultCtorListener.onEvent(new ToolExecutionEvent(
            "sess-2", "ping_tool", true, null, ToolExecutionStatus.COMPLETED, true, Duration.ofMillis(1)
        ));

        List<SpanData> spans = exporter.getFinishedSpanItems();
        assertEquals(7, spans.size());

        SpanData completed = spans.get(0);
        assertEquals("toolguard.tool.read_item", completed.getName());
        assertEquals(SpanKind.INTERNAL, completed.getKind());
        assertEquals(StatusCode.OK, completed.getStatus().getStatusCode());
        assertEquals("sess-1", completed.getAttributes().get(AttributeKey.stringKey("toolguard.session.id")));
        assertEquals("completed", completed.getAttributes().get(AttributeKey.stringKey("toolguard.outcome")));
        assertEquals("COMPLETED", completed.getAttributes().get(AttributeKey.stringKey("toolguard.status")));
        assertEquals(25_000_000L, completed.getEndEpochNanos() - completed.getStartEpochNanos());

        SpanData blocked = spans.get(1);
        assertEquals("toolguard.tool.mutate_item", blocked.getName());
        assertEquals(StatusCode.ERROR, blocked.getStatus().getStatusCode());
        assertEquals("blocked", blocked.getAttributes().get(AttributeKey.stringKey("toolguard.outcome")));
        assertEquals("ACCESS_DENIED", blocked.getAttributes().get(AttributeKey.stringKey("toolguard.violation.code")));
        assertEquals(Boolean.FALSE, blocked.getAttributes().get(AttributeKey.booleanKey("toolguard.allowed")));

        SpanData pending = spans.get(2);
        assertEquals(StatusCode.UNSET, pending.getStatus().getStatusCode());
        assertEquals("pending", pending.getAttributes().get(AttributeKey.stringKey("toolguard.outcome")));

        SpanData errored = spans.get(3);
        assertEquals(StatusCode.ERROR, errored.getStatus().getStatusCode());
        assertEquals("error", errored.getAttributes().get(AttributeKey.stringKey("toolguard.outcome")));

        SpanData shadowed = spans.get(4);
        assertEquals("toolguard.shadow.shadow_item", shadowed.getName());
        assertEquals(StatusCode.OK, shadowed.getStatus().getStatusCode());
        assertEquals(Boolean.TRUE, shadowed.getAttributes().get(AttributeKey.booleanKey("toolguard.shadowed")));
        assertEquals("shadowed", shadowed.getAttributes().get(AttributeKey.stringKey("toolguard.outcome")));
        assertEquals(1, shadowed.getEvents().size());
        assertEquals("toolguard.shadow_violation", shadowed.getEvents().get(0).getName());

        SpanData blankBlocked = spans.get(5);
        assertEquals("toolguard.tool.unknown", blankBlocked.getName());
        assertEquals(StatusCode.ERROR, blankBlocked.getStatus().getStatusCode());

        SpanData replayed = spans.get(6);
        assertEquals(Boolean.TRUE, replayed.getAttributes().get(AttributeKey.booleanKey("toolguard.replayed")));

        ToolGuardProperties props = new ToolGuardProperties();
        assertTrue(props.getTracing().isEnabled());
        assertEquals("io.github.msbtff.toolguard", props.getTracing().getInstrumentationName());
        props.getTracing().setEnabled(false);
        props.getTracing().setInstrumentationName("  ");
        assertFalse(props.getTracing().isEnabled());
        assertEquals("io.github.msbtff.toolguard", props.getTracing().getInstrumentationName());
        props.getTracing().setInstrumentationName("custom.tracer");
        assertEquals("custom.tracer", props.getTracing().getInstrumentationName());

        props.getAudit().setJsonlFilePath("/tmp/audit.jsonl");
        props.getAudit().setJsonlFlushOnWrite(false);
        assertEquals("/tmp/audit.jsonl", props.getAudit().getJsonlFilePath());
        assertFalse(props.getAudit().isJsonlFlushOnWrite());

        tracerProvider.close();
    }
}
