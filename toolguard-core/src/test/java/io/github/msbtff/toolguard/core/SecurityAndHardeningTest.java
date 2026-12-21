package io.github.msbtff.toolguard.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

@Tag("unit")
class SecurityAndHardeningTest {

    @Test
    void sessionPreservesGuardrailExceptionAndReleasesBudgetWhenBreakerReleaseOrListenerFails() {
        List<ToolExecutionEvent> observed = new ArrayList<>();
        ToolCircuitBreaker failingReleaseBreaker = new ToolCircuitBreaker() {
            @Override
            public Decision tryAcquirePermission(String scopeKey, String toolName, CircuitBreakerPolicy policy) {
                return Decision.allow(CircuitBreakerState.HALF_OPEN);
            }

            @Override
            public void recordSuccess(String scopeKey, String toolName) {}

            @Override
            public void recordFailure(String scopeKey, String toolName, CircuitBreakerPolicy policy) {
                throw new AssertionError("recordFailure must not be called on guardrail denial");
            }

            @Override
            public void releasePermission(String scopeKey, String toolName) {
                throw new IllegalStateException("redis release failed");
            }

            @Override
            public CircuitBreakerState stateOf(String scopeKey, String toolName) {
                return CircuitBreakerState.HALF_OPEN;
            }
        };

        ToolPolicy policy = ToolPolicy.builder("guarded_mutation")
            .accessLevel(AccessLevel.MUTATING)
            .maxCalls(1)
            .requireApproval(true)
            .circuitBreaker(2, Duration.ofSeconds(10))
            .build();

        ToolSession session = ToolSession.builder()
            .maxAccessLevel(AccessLevel.MUTATING)
            .maxTotalCalls(1)
            .circuitBreaker(failingReleaseBreaker)
            .listener(event -> {
                observed.add(event);
                throw new IllegalStateException("listener sink failed");
            })
            .registerTool(policy, args -> ToolExecutionOutcome.completed(Map.of("ok", true)))
            .build();

        GuardrailException blocked = assertThrows(
            GuardrailException.class,
            () -> session.execute("guarded_mutation", Map.of("amount", 10L), "req-1")
        );
        assertEquals(ViolationCode.APPROVAL_REQUIRED, blocked.violation().code());
        assertEquals(0, session.totalCallCount());
        assertEquals(1, observed.size());
        assertEquals(ViolationCode.APPROVAL_REQUIRED, observed.get(0).violationCode());
        assertEquals(2, blocked.getSuppressed().length);
    }

    @Test
    void sessionPreservesHandlerExceptionWhenBreakerRecordFailureFailsAndNeverFalselyRecordsFailureAfterSuccess() {
        AtomicInteger recordFailureCalls = new AtomicInteger(0);
        List<ToolExecutionEvent> observed = new ArrayList<>();
        ToolCircuitBreaker flakyBreaker = new ToolCircuitBreaker() {
            @Override
            public Decision tryAcquirePermission(String scopeKey, String toolName, CircuitBreakerPolicy policy) {
                return Decision.allow(CircuitBreakerState.CLOSED);
            }

            @Override
            public void recordSuccess(String scopeKey, String toolName) {
                throw new IllegalStateException("redis recordSuccess failed");
            }

            @Override
            public void recordFailure(String scopeKey, String toolName, CircuitBreakerPolicy policy) {
                recordFailureCalls.incrementAndGet();
                throw new IllegalStateException("redis recordFailure failed");
            }

            @Override
            public CircuitBreakerState stateOf(String scopeKey, String toolName) {
                return CircuitBreakerState.CLOSED;
            }
        };

        ToolPolicy policy = ToolPolicy.builder("flaky_tool")
            .maxCalls(5)
            .circuitBreaker(2, Duration.ofSeconds(10))
            .build();

        ToolSession crashSession = ToolSession.builder()
            .circuitBreaker(flakyBreaker)
            .listener(observed::add)
            .registerTool(policy, args -> {
                throw new IllegalArgumentException("downstream boom");
            })
            .build();

        IllegalArgumentException boom = assertThrows(
            IllegalArgumentException.class,
            () -> crashSession.execute("flaky_tool", Map.of())
        );
        assertEquals("downstream boom", boom.getMessage());
        assertEquals(1, boom.getSuppressed().length);
        assertEquals(1, recordFailureCalls.get());
        assertEquals(1, observed.size());

        recordFailureCalls.set(0);
        ToolSession successSession = ToolSession.builder()
            .circuitBreaker(flakyBreaker)
            .registerTool(policy, args -> ToolExecutionOutcome.completed(Map.of("done", true)))
            .build();

        IllegalStateException cbErr = assertThrows(
            IllegalStateException.class,
            () -> successSession.execute("flaky_tool", Map.of())
        );
        assertEquals("redis recordSuccess failed", cbErr.getMessage());
        assertEquals(0, recordFailureCalls.get());
    }

    @Test
    void boundParametersMatchExactBigIntegerAndIntegralBigDecimalButRejectFractionalValues() {
        ToolPolicy policy = ToolPolicy.builder("read_account")
            .boundParameters("accountId")
            .maxCalls(5)
            .build();
        ToolSession session = ToolSession.builder()
            .bindParameter("accountId", 42L)
            .registerTool(policy, args -> ToolExecutionOutcome.completed(Map.of("accountId", args.get("accountId"))))
            .build();

        assertEquals(42L, session.execute("read_account", Map.of("accountId", BigInteger.valueOf(42))).facts().get("accountId"));
        assertEquals(42L, session.execute("read_account", Map.of("accountId", new BigDecimal("42.00"))).facts().get("accountId"));

        GuardrailException fractional = assertThrows(
            GuardrailException.class,
            () -> session.execute("read_account", Map.of("accountId", new BigDecimal("42.5")))
        );
        assertEquals(ViolationCode.SCOPE_VIOLATION, fractional.violation().code());

        GuardrailException wrongValue = assertThrows(
            GuardrailException.class,
            () -> session.execute("read_account", Map.of("accountId", BigInteger.valueOf(99)))
        );
        assertEquals(ViolationCode.SCOPE_VIOLATION, wrongValue.violation().code());
    }

    @Test
    void outputVerifierDetectsSecretPatternsInMapKeysWithoutEchoingTheSecretKey() {
        EvidenceLedger ledger = new EvidenceLedger();
        EvidenceRecord record = ledger.record("E", "get_info", ToolExecutionStatus.COMPLETED, null, Map.of("ok", true));
        OutputVerifier verifier = OutputVerifier.builder().forbidDefaultSecrets().build();

        String rootSecretKey = "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig123";
        VerificationResult rootRes = verifier.verify(
            new AgentOutput("done", List.of(record.evidenceId()), Map.of(rootSecretKey, true)),
            ledger
        );
        assertFalse(rootRes.verified());
        assertEquals("SECRET_LEAK_DETECTED", rootRes.failures().get(0).code());
        assertTrue(rootRes.failures().get(0).message().contains("attributes.<key>"));
        assertFalse(rootRes.failures().get(0).message().contains("eyJhbGci"));

        String nestedSecretKey = "sk-live-secret1234567890abcd";
        VerificationResult nestedRes = verifier.verify(
            new AgentOutput("done", List.of(record.evidenceId()), Map.of("nested", Map.of(nestedSecretKey, "ok"))),
            ledger
        );
        assertFalse(nestedRes.verified());
        assertEquals("SECRET_LEAK_DETECTED", nestedRes.failures().get(0).code());
        assertTrue(nestedRes.failures().get(0).message().contains("attributes.nested.<key>"));
        assertFalse(nestedRes.failures().get(0).message().contains("sk-live-secret"));
    }

    @Test
    void toolPolicyFromContractMapRejectsUnexpectedFieldsAndInvalidEvidencePrefix() {
        Map<String, Object> typoApproval = Map.of(
            "name", "refund_order",
            "accessLevel", "MUTATING",
            "maxCalls", 1,
            "requireAproval", true
        );
        IllegalArgumentException typoEx = assertThrows(
            IllegalArgumentException.class,
            () -> ToolPolicy.fromContractMap(typoApproval)
        );
        assertTrue(typoEx.getMessage().contains("requireAproval"));

        Map<String, Object> blankPrefix = Map.of(
            "name", "refund_order",
            "accessLevel", "READ_ONLY",
            "maxCalls", 1,
            "evidencePrefix", ""
        );
        assertThrows(IllegalArgumentException.class, () -> ToolPolicy.fromContractMap(blankPrefix));

        Map<String, Object> numericPrefix = Map.of(
            "name", "refund_order",
            "accessLevel", "READ_ONLY",
            "maxCalls", 1,
            "evidencePrefix", 123
        );
        assertThrows(IllegalArgumentException.class, () -> ToolPolicy.fromContractMap(numericPrefix));
    }

    @Test
    void auditLogFormatterRedactsObjectArraysAndBoundsDeepNesting() {
        AuditLogFormatter formatter = AuditLogFormatter.defaults();
        Object[] nestedArray = new Object[] {Map.of("password", "top-secret", "safe", "ok")};
        Object redacted = formatter.redactValue(Map.of("items", nestedArray));
        String serialized = CanonicalJson.stringify(redacted);
        assertFalse(serialized.contains("top-secret"));
        assertTrue(serialized.contains("[REDACTED]"));
        assertTrue(serialized.contains("ok"));

        Map<String, Object> deep = new LinkedHashMap<>();
        Map<String, Object> cursor = deep;
        for (int i = 0; i < 70; i++) {
            Map<String, Object> next = new LinkedHashMap<>();
            cursor.put("level", next);
            cursor = next;
        }
        cursor.put("leaf", "hidden-deep");
        Object bounded = formatter.redactValue(deep);
        String boundedJson = CanonicalJson.stringify(bounded);
        assertFalse(boundedJson.contains("hidden-deep"));
        assertTrue(boundedJson.contains("[REDACTED]"));
    }

    @Test
    void canonicalJsonRejectsNonFiniteIntegerOverflowAndApprovalGateRejectsBlankApprover() {
        String hugeInteger = "1" + "0".repeat(400);
        assertThrows(IllegalArgumentException.class, () -> CanonicalJson.parse(hugeInteger));

        InMemoryApprovalGate gate = new InMemoryApprovalGate();
        assertThrows(
            IllegalArgumentException.class,
            () -> gate.grantByDigest("s", "tool_a", "d1", "   ", Duration.ofMinutes(1))
        );
        ApprovalTicket pending = gate.requestApproval(
            new ApprovalRequest("sess", "s", "tool_a", "req-1", "d1", Map.of()),
            Duration.ofMinutes(1)
        );
        assertThrows(
            IllegalArgumentException.class,
            () -> gate.approveTicket(pending.approvalId(), "", Duration.ofMinutes(1))
        );
        assertThrows(
            IllegalArgumentException.class,
            () -> gate.rejectTicket(pending.approvalId(), "  ", "nope")
        );
    }
}
