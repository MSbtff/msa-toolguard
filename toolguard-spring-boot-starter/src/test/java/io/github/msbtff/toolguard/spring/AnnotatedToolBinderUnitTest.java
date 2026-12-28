package io.github.msbtff.toolguard.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.msbtff.toolguard.core.AccessLevel;
import io.github.msbtff.toolguard.core.EnforcementMode;
import io.github.msbtff.toolguard.core.GuardrailException;
import io.github.msbtff.toolguard.core.InMemoryApprovalGate;
import io.github.msbtff.toolguard.core.ToolExecutionEvent;
import io.github.msbtff.toolguard.core.ToolExecutionOutcome;
import io.github.msbtff.toolguard.core.ToolExecutionStatus;
import io.github.msbtff.toolguard.core.ToolSession;
import io.github.msbtff.toolguard.core.ViolationCode;
import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

@Tag("unit")
class AnnotatedToolBinderUnitTest {

    static class DeclarativeTools {
        @GuardedTool(
            name = "search_disposals",
            accessLevel = AccessLevel.READ_ONLY,
            maxCalls = 5,
            boundParameters = {"accountId"},
            forbidKeys = {"authorization", "api_key"},
            allowedKeys = {"query"},
            evidencePrefix = "SR"
        )
        public ToolExecutionOutcome searchDisposals(Map<String, Object> args) {
            return ToolExecutionOutcome.completed(Map.of(
                "accountId", args.get("accountId"),
                "query", args.getOrDefault("query", "")
            ));
        }

        @GuardedTool(
            name = "idempotent_read",
            accessLevel = AccessLevel.READ_ONLY,
            maxCalls = 2,
            idempotency = IdempotencyMode.REQUIRED
        )
        public ToolExecutionOutcome idempotentRead(Map<String, Object> args) {
            return ToolExecutionOutcome.completed(Map.of("ok", true));
        }

        @GuardedTool(
            name = "non_idempotent_mutate",
            accessLevel = AccessLevel.MUTATING,
            maxCalls = 2,
            idempotency = IdempotencyMode.DISABLED
        )
        public ToolExecutionOutcome nonIdempotentMutate(Map<String, Object> args) {
            return ToolExecutionOutcome.completed(Map.of("mutated", true));
        }

        @GuardedTool(name = "throws_runtime", maxCalls = 1)
        public ToolExecutionOutcome throwsRuntime(Map<String, Object> args) {
            throw new IllegalStateException("boom");
        }

        @GuardedTool(name = "throws_checked", maxCalls = 1)
        public ToolExecutionOutcome throwsChecked(Map<String, Object> args) throws IOException {
            throw new IOException("io failure");
        }

        @GuardedTool(
            name = "approved_slow_write",
            accessLevel = AccessLevel.MUTATING,
            maxCalls = 3,
            requireApproval = true,
            timeoutMs = 80
        )
        public ToolExecutionOutcome approvedSlowWrite(Map<String, Object> args) {
            if (Boolean.TRUE.equals(args.get("hang"))) {
                try {
                    Thread.sleep(1000);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            return ToolExecutionOutcome.completed(Map.of("ok", true));
        }

        @GuardedTool(
            name = "resilient_lookup",
            accessLevel = AccessLevel.READ_ONLY,
            maxCalls = 10,
            rateLimitMaxCalls = 2,
            rateLimitWindowMs = 60000,
            circuitBreakerFailureThreshold = 2,
            circuitBreakerOpenDurationMs = 60000
        )
        public ToolExecutionOutcome resilientLookup(Map<String, Object> args) {
            if (Boolean.TRUE.equals(args.get("fail"))) {
                throw new IllegalStateException("downstream unavailable");
            }
            return ToolExecutionOutcome.completed(Map.of("ok", true));
        }

        @GuardedTool(
            name = "canary_shadow_tool",
            accessLevel = AccessLevel.MUTATING,
            maxCalls = 5,
            boundParameters = {"accountId"},
            requireApproval = true,
            forbidKeys = {"secret"},
            enforcementMode = ToolEnforcementMode.SHADOW
        )
        public ToolExecutionOutcome canaryShadowTool(Map<String, Object> args) {
            return ToolExecutionOutcome.completed(Map.of("canary", true, "accountId", args.get("accountId")));
        }

        @GuardedTool(
            name = "strict_enforced_tool",
            accessLevel = AccessLevel.MUTATING,
            maxCalls = 5,
            requireApproval = true,
            enforcementMode = ToolEnforcementMode.ENFORCE
        )
        public ToolExecutionOutcome strictEnforcedTool(Map<String, Object> args) {
            return ToolExecutionOutcome.completed(Map.of("strict", true));
        }
    }

    static class NegativeRateLimitTool {
        @GuardedTool(name = "neg_rl", rateLimitMaxCalls = -1, rateLimitWindowMs = 1000)
        public ToolExecutionOutcome negRl(Map<String, Object> args) {
            return ToolExecutionOutcome.completed(Map.of());
        }
    }

    static class HalfRateLimitTool {
        @GuardedTool(name = "half_rl", rateLimitMaxCalls = 2)
        public ToolExecutionOutcome halfRl(Map<String, Object> args) {
            return ToolExecutionOutcome.completed(Map.of());
        }
    }

    static class NegativeCircuitBreakerTool {
        @GuardedTool(name = "neg_cb", circuitBreakerFailureThreshold = 2, circuitBreakerOpenDurationMs = -10)
        public ToolExecutionOutcome negCb(Map<String, Object> args) {
            return ToolExecutionOutcome.completed(Map.of());
        }
    }

    static class HalfCircuitBreakerTool {
        @GuardedTool(name = "half_cb", circuitBreakerOpenDurationMs = 5000)
        public ToolExecutionOutcome halfCb(Map<String, Object> args) {
            return ToolExecutionOutcome.completed(Map.of());
        }
    }

    static class NegativeTimeoutTool {
        @GuardedTool(name = "neg_timeout", timeoutMs = -5)
        public ToolExecutionOutcome negTimeout(Map<String, Object> args) {
            return ToolExecutionOutcome.completed(Map.of());
        }
    }

    static class InvalidSignatureTool {
        @GuardedTool(name = "bad_sig")
        public String badSignature(String input) {
            return input;
        }
    }

    static class ConflictingIdempotencyTool {
        @GuardedTool(
            name = "conflict_tool",
            accessLevel = AccessLevel.MUTATING,
            requireIdempotencyKey = true,
            idempotency = IdempotencyMode.DISABLED
        )
        public ToolExecutionOutcome conflictTool(Map<String, Object> args) {
            return ToolExecutionOutcome.completed(Map.of());
        }
    }

    @Test
    void bindsDeclarativeForbidKeysAllowedKeysAndIdempotencyModes() {
        ToolSession.Builder builder = ToolSession.builder()
            .maxAccessLevel(AccessLevel.MUTATING)
            .bindParameter("accountId", 7L);
        AnnotatedToolBinder.registerAll(builder, new DeclarativeTools());
        ToolSession session = builder.build();

        GuardrailException authBlocked = assertThrows(
            GuardrailException.class,
            () -> session.execute("search_disposals", Map.of("Authorization", "Bearer leak", "query", "milk"))
        );
        assertEquals(ViolationCode.POLICY_DENIED, authBlocked.violation().code());

        GuardrailException extraBlocked = assertThrows(
            GuardrailException.class,
            () -> session.execute("search_disposals", Map.of("query", "milk", "extra", 1))
        );
        assertEquals(ViolationCode.POLICY_DENIED, extraBlocked.violation().code());

        ToolExecutionOutcome searchOk = session.execute("search_disposals", Map.of("query", "milk"));
        assertEquals(ToolExecutionStatus.COMPLETED, searchOk.status());
        assertEquals("SR1", searchOk.evidenceId());
        assertEquals(7L, searchOk.facts().get("accountId"));

        GuardrailException missingKey = assertThrows(
            GuardrailException.class,
            () -> session.execute("idempotent_read", Map.of())
        );
        assertEquals(ViolationCode.MISSING_IDEMPOTENCY_KEY, missingKey.violation().code());
        assertEquals(ToolExecutionStatus.COMPLETED, session.execute("idempotent_read", Map.of(), "req-read-1").status());

        ToolExecutionOutcome mutOk = session.execute("non_idempotent_mutate", Map.of());
        assertEquals(ToolExecutionStatus.COMPLETED, mutOk.status());
        assertEquals(true, mutOk.facts().get("mutated"));
    }

    @Test
    void propagatesRuntimeAndWrapsCheckedExceptionsAndRejectsInvalidAnnotations() {
        ToolSession.Builder builder = ToolSession.builder();
        AnnotatedToolBinder.registerAll(builder, new DeclarativeTools());
        ToolSession session = builder.build();

        IllegalStateException runtime = assertThrows(
            IllegalStateException.class,
            () -> session.execute("throws_runtime", Map.of())
        );
        assertEquals("boom", runtime.getMessage());

        IllegalStateException wrapped = assertThrows(
            IllegalStateException.class,
            () -> session.execute("throws_checked", Map.of())
        );
        assertTrue(wrapped.getCause() instanceof IOException);

        assertThrows(
            IllegalArgumentException.class,
            () -> AnnotatedToolBinder.registerAll(ToolSession.builder(), new InvalidSignatureTool())
        );
        assertThrows(
            IllegalArgumentException.class,
            () -> AnnotatedToolBinder.registerAll(ToolSession.builder(), new ConflictingIdempotencyTool())
        );
        assertThrows(
            IllegalArgumentException.class,
            () -> AnnotatedToolBinder.registerAll(ToolSession.builder(), new NegativeTimeoutTool())
        );

        InMemoryApprovalGate gate = new InMemoryApprovalGate();
        ToolSession.Builder approvalBuilder = ToolSession.builder()
            .scopeKey("acct-ann")
            .maxAccessLevel(AccessLevel.MUTATING)
            .approvalGate(gate);
        AnnotatedToolBinder.registerAll(approvalBuilder, new DeclarativeTools());
        ToolSession approvalSession = approvalBuilder.build();

        GuardrailException unapproved = assertThrows(
            GuardrailException.class,
            () -> approvalSession.execute("approved_slow_write", Map.of("hang", true), "req-ann-1")
        );
        assertEquals(ViolationCode.APPROVAL_REQUIRED, unapproved.violation().code());

        gate.grant("acct-ann", "approved_slow_write", Map.of("hang", true), "ops", Duration.ofMinutes(1));
        ToolExecutionOutcome pendingTimeout = approvalSession.execute("approved_slow_write", Map.of("hang", true), "req-ann-1");
        assertEquals(ToolExecutionStatus.PENDING, pendingTimeout.status());
    }

    @Test
    void bindsResilienceAttributesAndRejectsInvalidResilienceAnnotations() {
        assertThrows(
            IllegalArgumentException.class,
            () -> AnnotatedToolBinder.registerAll(ToolSession.builder(), new NegativeRateLimitTool())
        );
        assertThrows(
            IllegalArgumentException.class,
            () -> AnnotatedToolBinder.registerAll(ToolSession.builder(), new HalfRateLimitTool())
        );
        assertThrows(
            IllegalArgumentException.class,
            () -> AnnotatedToolBinder.registerAll(ToolSession.builder(), new NegativeCircuitBreakerTool())
        );
        assertThrows(
            IllegalArgumentException.class,
            () -> AnnotatedToolBinder.registerAll(ToolSession.builder(), new HalfCircuitBreakerTool())
        );

        ToolSession.Builder rlBuilder = ToolSession.builder().scopeKey("acct-rl-ann").maxTotalCalls(10);
        AnnotatedToolBinder.registerAll(rlBuilder, new DeclarativeTools());
        ToolSession rlSession = rlBuilder.build();

        assertEquals(ToolExecutionStatus.COMPLETED, rlSession.execute("resilient_lookup", Map.of()).status());
        assertEquals(ToolExecutionStatus.COMPLETED, rlSession.execute("resilient_lookup", Map.of()).status());
        GuardrailException rateLimited = assertThrows(
            GuardrailException.class,
            () -> rlSession.execute("resilient_lookup", Map.of())
        );
        assertEquals(ViolationCode.RATE_LIMITED, rateLimited.violation().code());

        ToolSession.Builder cbBuilder = ToolSession.builder().scopeKey("acct-cb-ann").maxTotalCalls(10);
        AnnotatedToolBinder.registerAll(cbBuilder, new DeclarativeTools());
        ToolSession cbSession = cbBuilder.build();

        assertThrows(IllegalStateException.class, () -> cbSession.execute("resilient_lookup", Map.of("fail", true)));
        assertThrows(IllegalStateException.class, () -> cbSession.execute("resilient_lookup", Map.of("fail", true)));
        GuardrailException circuitOpen = assertThrows(
            GuardrailException.class,
            () -> cbSession.execute("resilient_lookup", Map.of())
        );
        assertEquals(ViolationCode.CIRCUIT_OPEN, circuitOpen.violation().code());
    }

    @Test
    void bindsPerToolEnforcementModeOverridesForShadowAndEnforceSessions() {
        List<ToolExecutionEvent> enforceEvents = new ArrayList<>();
        ToolSession.Builder enforceBuilder = ToolSession.builder()
            .scopeKey("acct-ann-mode-1")
            .maxAccessLevel(AccessLevel.MUTATING)
            .enforcementMode(EnforcementMode.ENFORCE)
            .bindParameter("accountId", 7L)
            .listener(enforceEvents::add);
        AnnotatedToolBinder.registerAll(enforceBuilder, new DeclarativeTools());
        ToolSession enforceSession = enforceBuilder.build();

        assertEquals(EnforcementMode.ENFORCE, enforceSession.effectiveEnforcementMode("search_disposals"));
        assertEquals(EnforcementMode.SHADOW, enforceSession.effectiveEnforcementMode("canary_shadow_tool"));
        assertEquals(EnforcementMode.ENFORCE, enforceSession.effectiveEnforcementMode("strict_enforced_tool"));

        ToolExecutionOutcome canaryOk = enforceSession.execute(
            "canary_shadow_tool",
            Map.of("secret", "hidden"),
            "req-canary-1"
        );
        assertEquals(ToolExecutionStatus.COMPLETED, canaryOk.status());
        assertTrue(enforceEvents.stream().anyMatch(
            e -> e.toolName().equals("canary_shadow_tool")
                && e.shadowed()
                && e.violationCode() == ViolationCode.POLICY_DENIED
        ));
        assertTrue(enforceEvents.stream().anyMatch(
            e -> e.toolName().equals("canary_shadow_tool")
                && e.shadowed()
                && e.violationCode() == ViolationCode.APPROVAL_REQUIRED
        ));

        GuardrailException canaryScope = assertThrows(
            GuardrailException.class,
            () -> enforceSession.execute("canary_shadow_tool", Map.of("accountId", 99L), "req-canary-2")
        );
        assertEquals(ViolationCode.SCOPE_VIOLATION, canaryScope.violation().code());

        List<ToolExecutionEvent> shadowEvents = new ArrayList<>();
        ToolSession.Builder shadowBuilder = ToolSession.builder()
            .scopeKey("acct-ann-mode-2")
            .maxAccessLevel(AccessLevel.MUTATING)
            .enforcementMode(EnforcementMode.SHADOW)
            .bindParameter("accountId", 7L)
            .listener(shadowEvents::add);
        AnnotatedToolBinder.registerAll(shadowBuilder, new DeclarativeTools());
        ToolSession shadowSession = shadowBuilder.build();

        assertEquals(EnforcementMode.SHADOW, shadowSession.effectiveEnforcementMode("approved_slow_write"));
        assertEquals(EnforcementMode.ENFORCE, shadowSession.effectiveEnforcementMode("strict_enforced_tool"));

        ToolExecutionOutcome inheritedShadow = shadowSession.execute("approved_slow_write", Map.of(), "req-sh-1");
        assertEquals(ToolExecutionStatus.COMPLETED, inheritedShadow.status());
        assertTrue(shadowEvents.stream().anyMatch(
            e -> e.toolName().equals("approved_slow_write")
                && e.shadowed()
                && e.violationCode() == ViolationCode.APPROVAL_REQUIRED
        ));

        GuardrailException strictBlocked = assertThrows(
            GuardrailException.class,
            () -> shadowSession.execute("strict_enforced_tool", Map.of(), "req-sh-2")
        );
        assertEquals(ViolationCode.APPROVAL_REQUIRED, strictBlocked.violation().code());
    }
}
