package io.github.msbtff.toolguard.spring;

import io.github.msbtff.toolguard.core.ToolExecutionEvent;
import io.github.msbtff.toolguard.core.ToolExecutionListener;
import io.github.msbtff.toolguard.core.ToolExecutionStatus;
import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.api.trace.Tracer;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Objects;

/**
 * Optional OpenTelemetry {@link ToolExecutionListener} that emits structured internal spans
 * capturing session ID, tool name, outcome, replay state, shadow-audit mode, and violation codes
 * without imposing a mandatory OpenTelemetry runtime dependency on applications that do not use it.
 */
public final class OpenTelemetryToolExecutionListener implements ToolExecutionListener {
    public static final String DEFAULT_INSTRUMENTATION_NAME = "io.github.msbtff.toolguard";

    private static final AttributeKey<String> ATTR_SESSION_ID = AttributeKey.stringKey("toolguard.session.id");
    private static final AttributeKey<String> ATTR_TOOL_NAME = AttributeKey.stringKey("toolguard.tool.name");
    private static final AttributeKey<Boolean> ATTR_ALLOWED = AttributeKey.booleanKey("toolguard.allowed");
    private static final AttributeKey<Boolean> ATTR_REPLAYED = AttributeKey.booleanKey("toolguard.replayed");
    private static final AttributeKey<Boolean> ATTR_SHADOWED = AttributeKey.booleanKey("toolguard.shadowed");
    private static final AttributeKey<String> ATTR_OUTCOME = AttributeKey.stringKey("toolguard.outcome");
    private static final AttributeKey<String> ATTR_STATUS = AttributeKey.stringKey("toolguard.status");
    private static final AttributeKey<String> ATTR_VIOLATION_CODE = AttributeKey.stringKey("toolguard.violation.code");

    private final Tracer tracer;
    private final Clock clock;

    public OpenTelemetryToolExecutionListener(OpenTelemetry openTelemetry) {
        this(
            Objects.requireNonNull(openTelemetry, "openTelemetry").getTracer(DEFAULT_INSTRUMENTATION_NAME),
            Clock.systemUTC()
        );
    }

    public OpenTelemetryToolExecutionListener(Tracer tracer) {
        this(tracer, Clock.systemUTC());
    }

    public OpenTelemetryToolExecutionListener(Tracer tracer, Clock clock) {
        this.tracer = Objects.requireNonNull(tracer, "tracer");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public void onEvent(ToolExecutionEvent event) {
        Objects.requireNonNull(event, "event");
        String tool = (event.toolName() == null || event.toolName().isBlank()) ? "unknown" : event.toolName();
        Instant end = clock.instant();
        Duration elapsed = event.elapsed();
        Instant start = (elapsed == null || elapsed.isNegative()) ? end : end.minus(elapsed);

        String spanName = event.shadowed() ? ("toolguard.shadow." + tool) : ("toolguard.tool." + tool);
        String outcome;
        if (event.shadowed()) {
            outcome = "shadowed";
        } else if (!event.allowed()) {
            outcome = "blocked";
        } else if (event.status() == null) {
            outcome = "error";
        } else {
            outcome = event.status().name().toLowerCase(Locale.ROOT);
        }

        Span span = tracer.spanBuilder(spanName)
            .setSpanKind(SpanKind.INTERNAL)
            .setStartTimestamp(start)
            .setAttribute(ATTR_SESSION_ID, event.sessionId() == null ? "" : event.sessionId())
            .setAttribute(ATTR_TOOL_NAME, tool)
            .setAttribute(ATTR_ALLOWED, event.allowed())
            .setAttribute(ATTR_REPLAYED, event.replayed())
            .setAttribute(ATTR_SHADOWED, event.shadowed())
            .setAttribute(ATTR_OUTCOME, outcome)
            .startSpan();

        try {
            if (event.status() != null) {
                span.setAttribute(ATTR_STATUS, event.status().name());
            }
            if (event.violationCode() != null) {
                span.setAttribute(ATTR_VIOLATION_CODE, event.violationCode().name());
            }

            if (event.shadowed()) {
                if (event.violationCode() != null) {
                    span.addEvent(
                        "toolguard.shadow_violation",
                        Attributes.of(ATTR_VIOLATION_CODE, event.violationCode().name())
                    );
                }
                span.setStatus(StatusCode.OK);
            } else if (!event.allowed()) {
                String code = event.violationCode() == null ? "BLOCKED" : event.violationCode().name();
                span.setStatus(StatusCode.ERROR, "Blocked by guardrail: " + code);
            } else if (event.status() == null) {
                span.setStatus(StatusCode.ERROR, "Tool invocation failed with unexpected exception");
            } else if (event.status() == ToolExecutionStatus.PENDING) {
                span.setStatus(StatusCode.UNSET);
            } else {
                span.setStatus(StatusCode.OK);
            }
        } finally {
            span.end(end);
        }
    }
}
