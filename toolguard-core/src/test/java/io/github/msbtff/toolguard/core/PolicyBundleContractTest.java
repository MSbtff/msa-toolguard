package io.github.msbtff.toolguard.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

@Tag("unit")
class PolicyBundleContractTest {

    private static Path locateContractsDir() {
        Path current = Path.of("").toAbsolutePath();
        while (current != null) {
            Path candidate = current.resolve("contracts");
            if (Files.isDirectory(candidate)) {
                return candidate;
            }
            current = current.getParent();
        }
        throw new IllegalStateException("Could not locate contracts/ directory");
    }

    private static ToolPolicyBundle sampleBundle() {
        ToolPolicy readPolicy = ToolPolicy.builder("get_disposal")
            .accessLevel(AccessLevel.READ_ONLY)
            .maxCalls(2)
            .boundParameters("accountId", "disposalId")
            .denyRule(DenyRules.forbidKeys(Set.of("Authorization", " api_key ")))
            .denyRule(DenyRules.integerRange("page", 0, 10))
            .build();

        ToolPolicy mutatePolicy = ToolPolicy.builder("retry_disposal")
            .accessLevel(AccessLevel.MUTATING)
            .maxCalls(3)
            .requires("get_disposal")
            .boundParameters("accountId", "disposalId")
            .requireIdempotencyKey(true)
            .evidencePrefix("RT")
            .requireApproval(true)
            .executionTimeout(Duration.ofSeconds(5))
            .rateLimit(5, Duration.ofSeconds(60))
            .circuitBreaker(3, Duration.ofSeconds(30))
            .denyRule(DenyRules.allowedKeys(Set.of("reason", "disposalId", "accountId")))
            .denyRule(DenyRules.forbidValuePattern("reason", "(?i)drop\\s+table", "SQL injection blocked"))
            .build();

        return ToolPolicyBundle.of(
            "disposal-agent",
            new ToolPolicyBundle.SessionDefaults(AccessLevel.READ_ONLY, 20, Duration.ofSeconds(60)),
            List.of(readPolicy, mutatePolicy)
        );
    }

    @Test
    @SuppressWarnings("unchecked")
    void bundleAndDeclarativeDenyRulesRoundTripAlignWithSchemasAndExecute(@TempDir Path tempDir) throws IOException {
        Map<String, Object> bundleSchema = CanonicalJson.parseObject(
            Files.readString(locateContractsDir().resolve("tool-policy-bundle-v1.schema.json"))
        );
        Map<String, Object> bundleProps = (Map<String, Object>) bundleSchema.get("properties");
        Map<String, Object> policySchema = CanonicalJson.parseObject(
            Files.readString(locateContractsDir().resolve("tool-policy-v1.schema.json"))
        );
        Map<String, Object> policyProps = (Map<String, Object>) policySchema.get("properties");

        ToolPolicyBundle bundle = sampleBundle();
        Map<String, Object> serialized = CanonicalJson.parseObject(bundle.toContractJson());
        assertTrue(bundleProps.keySet().containsAll(serialized.keySet()));
        assertEquals(1L, serialized.get("bundleVersion"));
        assertEquals("disposal-agent", serialized.get("name"));

        List<Map<String, Object>> serializedPolicies = (List<Map<String, Object>>) serialized.get("policies");
        assertEquals(2, serializedPolicies.size());
        for (Map<String, Object> p : serializedPolicies) {
            assertTrue(policyProps.keySet().containsAll(p.keySet()));
            assertTrue(p.get("denyRules") instanceof List<?>);
        }

        Path file = tempDir.resolve("nested/policies.json");
        bundle.save(file);
        ToolPolicyBundle loaded = ToolPolicyBundle.load(file);

        assertEquals(bundle, loaded);
        assertEquals(bundle.hashCode(), loaded.hashCode());
        assertEquals(bundle.toCanonicalDigest(), loaded.toCanonicalDigest());
        assertEquals("863763e0b453cffc90f15448d6184de23885d673dcd0d8e45083976ba1d0658c", loaded.toCanonicalDigest());
        assertEquals(ToolPolicyBundle.BUNDLE_VERSION, loaded.bundleVersion());
        assertEquals("disposal-agent", loaded.name());
        assertEquals(Set.of("get_disposal", "retry_disposal"), loaded.policyNames());
        assertTrue(loaded.findPolicy("get_disposal").isPresent());
        assertTrue(loaded.findPolicy("missing").isEmpty());
        assertEquals("retry_disposal", loaded.requirePolicy("retry_disposal").name());
        assertThrows(IllegalArgumentException.class, () -> loaded.requirePolicy("missing"));
        assertTrue(loaded.toString().contains("disposal-agent"));

        InMemoryApprovalGate gate = new InMemoryApprovalGate();
        ToolSession.Builder sessionBuilder = ToolSession.builder()
            .scopeKey("acct-bundle")
            .approvalGate(gate)
            .bindParameter("accountId", 7L)
            .bindParameter("disposalId", "disp-1");

        loaded.registerAll(sessionBuilder, Map.of(
            "get_disposal", args -> ToolExecutionOutcome.completed(Map.of("status", "PENDING")),
            "retry_disposal", args -> ToolExecutionOutcome.completed(Map.of("retried", true))
        ));
        ToolSession readOnlySession = sessionBuilder.build();

        GuardrailException forbiddenKey = assertThrows(
            GuardrailException.class,
            () -> readOnlySession.execute("get_disposal", Map.of("headers", Map.of("API_KEY", "sk-1")))
        );
        assertEquals(ViolationCode.POLICY_DENIED, forbiddenKey.violation().code());

        GuardrailException outOfRange = assertThrows(
            GuardrailException.class,
            () -> readOnlySession.execute("get_disposal", Map.of("page", 99))
        );
        assertEquals(ViolationCode.POLICY_DENIED, outOfRange.violation().code());

        ToolExecutionOutcome detail = readOnlySession.execute("get_disposal", Map.of("page", 1));
        assertEquals(ToolExecutionStatus.COMPLETED, detail.status());

        GuardrailException readOnlyBlocked = assertThrows(
            GuardrailException.class,
            () -> readOnlySession.execute("retry_disposal", Map.of("reason", "retry"), "req-1")
        );
        assertEquals(ViolationCode.ACCESS_DENIED, readOnlyBlocked.violation().code());

        ToolSession.Builder mutatingBuilder = ToolSession.builder()
            .scopeKey("acct-bundle")
            .approvalGate(gate)
            .bindParameter("accountId", 7L)
            .bindParameter("disposalId", "disp-1");
        loaded.registerAll(mutatingBuilder, Map.of(
            "get_disposal", args -> ToolExecutionOutcome.completed(Map.of("status", "PENDING")),
            "retry_disposal", args -> ToolExecutionOutcome.completed(Map.of("retried", true))
        ));
        mutatingBuilder.maxAccessLevel(AccessLevel.MUTATING);
        ToolSession mutatingSession = mutatingBuilder.build();
        mutatingSession.execute("get_disposal", Map.of());

        GuardrailException unexpectedKey = assertThrows(
            GuardrailException.class,
            () -> mutatingSession.execute("retry_disposal", Map.of("reason", "ok", "extra", 1), "req-2")
        );
        assertEquals(ViolationCode.POLICY_DENIED, unexpectedKey.violation().code());

        GuardrailException patternBlocked = assertThrows(
            GuardrailException.class,
            () -> mutatingSession.execute("retry_disposal", Map.of("reason", "DROP TABLE orders"), "req-2")
        );
        assertEquals(ViolationCode.POLICY_DENIED, patternBlocked.violation().code());
        assertEquals("SQL injection blocked", patternBlocked.violation().message());

        gate.grant(
            "acct-bundle",
            "retry_disposal",
            Map.of("accountId", 7L, "disposalId", "disp-1", "reason", "expired"),
            "ops",
            Duration.ofMinutes(5)
        );
        ToolExecutionOutcome retried = mutatingSession.execute(
            "retry_disposal",
            Map.of("reason", "expired"),
            "req-2"
        );
        assertEquals(ToolExecutionStatus.COMPLETED, retried.status());
        assertEquals("RT1", retried.evidenceId());
    }

    @Test
    void declarativeDenyRulesFailClosedOnNonPortableOrInvalidConfigurations() {
        ToolPolicy customRulePolicy = ToolPolicy.builder("custom_tool")
            .denyRule((tool, args) -> Optional.empty())
            .build();
        assertThrows(IllegalStateException.class, customRulePolicy::toContractMap);

        DeclarativeDenyRule.ForbidValuePattern withFlags = new DeclarativeDenyRule.ForbidValuePattern(
            "query",
            Pattern.compile("drop", Pattern.CASE_INSENSITIVE),
            "blocked"
        );
        assertTrue(withFlags.denyReason("t", Map.of("query", "DROP")).isPresent());
        assertEquals("query", withFlags.key());
        assertEquals("drop", withFlags.pattern());
        assertEquals("blocked", withFlags.reason());
        assertEquals(Pattern.CASE_INSENSITIVE, withFlags.compiledPattern().flags());
        assertTrue(withFlags.toString().contains("ForbidValuePattern"));
        assertNotEquals(withFlags, new DeclarativeDenyRule.ForbidValuePattern("query", "drop", "blocked"));
        assertThrows(IllegalStateException.class, withFlags::toContractMap);

        assertThrows(IllegalArgumentException.class, () -> DenyRules.forbidKeys(Set.of(" ")));
        assertThrows(IllegalArgumentException.class, () -> DenyRules.allowedKeys(Set.of("")));
        assertThrows(IllegalArgumentException.class, () -> DenyRules.integerRange(" ", 0, 10));
        assertThrows(IllegalArgumentException.class, () -> DenyRules.integerRange("page", 10, 5));
        assertThrows(IllegalArgumentException.class, () -> DenyRules.forbidValuePattern(" ", "abc", "bad"));
        assertThrows(IllegalArgumentException.class, () -> DenyRules.forbidValuePattern("q", " ", "bad"));
        assertThrows(IllegalArgumentException.class, () -> DenyRules.forbidValuePattern("q", "[unclosed", "bad"));
        assertThrows(IllegalArgumentException.class, () -> DenyRules.forbidValuePattern("q", "abc", " "));

        assertThrows(IllegalArgumentException.class, () -> DeclarativeDenyRule.fromContractMap(Map.of("type", "UNKNOWN")));
        assertThrows(IllegalArgumentException.class, () -> DeclarativeDenyRule.fromContractMap(Map.of(
            "type", "FORBID_KEYS",
            "keys", List.of("a"),
            "extra", 1
        )));
        assertThrows(IllegalArgumentException.class, () -> DeclarativeDenyRule.fromContractMap(Map.of(
            "type", "FORBID_KEYS",
            "keys", "not_a_list"
        )));
        assertThrows(IllegalArgumentException.class, () -> DeclarativeDenyRule.fromContractMap(Map.of(
            "type", "ALLOWED_KEYS",
            "keys", List.of(" ")
        )));
        assertThrows(IllegalArgumentException.class, () -> DeclarativeDenyRule.fromContractMap(Map.of(
            "type", "INTEGER_RANGE",
            "key", "page",
            "min", 1.5,
            "max", 10
        )));
        assertThrows(IllegalArgumentException.class, () -> ToolPolicy.fromContractMap(Map.of(
            "name", "bad_rules",
            "accessLevel", "READ_ONLY",
            "maxCalls", 1,
            "denyRules", "not_a_list"
        )));
        assertThrows(IllegalArgumentException.class, () -> ToolPolicy.fromContractMap(Map.of(
            "name", "bad_rules_item",
            "accessLevel", "READ_ONLY",
            "maxCalls", 1,
            "denyRules", List.of("not_a_map")
        )));
    }

    @Test
    void policyBundleRejectsInvalidStructureDuplicatesCyclesAndMismatchedHandlers() {
        ToolPolicy simple = ToolPolicy.builder("read_one").build();
        ToolPolicyBundle minimal = ToolPolicyBundle.of(List.of(simple));
        assertEquals(minimal, ToolPolicyBundle.fromContractJson(minimal.toContractJson()));
        minimal.applyDefaults(ToolSession.builder());

        assertThrows(IllegalArgumentException.class, () -> ToolPolicyBundle.of(List.of()));
        assertThrows(IllegalArgumentException.class, () -> ToolPolicyBundle.of(" ", null, List.of(simple)));
        assertThrows(IllegalArgumentException.class, () -> ToolPolicyBundle.of(List.of(simple, simple)));

        ToolPolicy missingPrereq = ToolPolicy.builder("step_two").requires("nonexistent").build();
        assertThrows(IllegalArgumentException.class, () -> ToolPolicyBundle.of(List.of(missingPrereq)));

        ToolPolicy selfLoop = ToolPolicy.builder("loop_self").requires("loop_self").build();
        assertThrows(IllegalArgumentException.class, () -> ToolPolicyBundle.of(List.of(selfLoop)));

        ToolPolicy cycA = ToolPolicy.builder("cyc_a").requires("cyc_b").build();
        ToolPolicy cycB = ToolPolicy.builder("cyc_b").requires("cyc_c").build();
        ToolPolicy cycC = ToolPolicy.builder("cyc_c").requires("cyc_a").build();
        assertThrows(IllegalArgumentException.class, () -> ToolPolicyBundle.of(List.of(cycA, cycB, cycC)));

        assertThrows(
            IllegalArgumentException.class,
            () -> new ToolPolicyBundle.SessionDefaults(AccessLevel.READ_ONLY, 0, null)
        );
        assertThrows(
            IllegalArgumentException.class,
            () -> new ToolPolicyBundle.SessionDefaults(AccessLevel.READ_ONLY, 1, Duration.ZERO)
        );

        assertThrows(IllegalArgumentException.class, () -> ToolPolicyBundle.fromContractMap(Map.of(
            "bundleVersion", 2,
            "policies", List.of(simple.toContractMap())
        )));
        assertThrows(IllegalArgumentException.class, () -> ToolPolicyBundle.fromContractMap(Map.of(
            "policies", List.of(simple.toContractMap())
        )));
        assertThrows(IllegalArgumentException.class, () -> ToolPolicyBundle.fromContractMap(Map.of(
            "bundleVersion", 1,
            "extra", true,
            "policies", List.of(simple.toContractMap())
        )));
        assertThrows(IllegalArgumentException.class, () -> ToolPolicyBundle.fromContractMap(Map.of(
            "bundleVersion", 1,
            "name", 123,
            "policies", List.of(simple.toContractMap())
        )));
        assertThrows(IllegalArgumentException.class, () -> ToolPolicyBundle.fromContractMap(Map.of(
            "bundleVersion", 1,
            "defaults", "bad",
            "policies", List.of(simple.toContractMap())
        )));
        assertThrows(IllegalArgumentException.class, () -> ToolPolicyBundle.fromContractMap(Map.of(
            "bundleVersion", 1,
            "defaults", Map.of("unknown", 1),
            "policies", List.of(simple.toContractMap())
        )));
        assertThrows(IllegalArgumentException.class, () -> ToolPolicyBundle.fromContractMap(Map.of(
            "bundleVersion", 1,
            "defaults", Map.of("maxAccessLevel", 123),
            "policies", List.of(simple.toContractMap())
        )));
        assertThrows(IllegalArgumentException.class, () -> ToolPolicyBundle.fromContractMap(Map.of(
            "bundleVersion", 1,
            "defaults", Map.of("sessionTimeoutMs", 0),
            "policies", List.of(simple.toContractMap())
        )));
        assertThrows(IllegalArgumentException.class, () -> ToolPolicyBundle.fromContractMap(Map.of(
            "bundleVersion", 1,
            "policies", List.of("not_an_object")
        )));

        ToolPolicyBundle bundle = sampleBundle();
        assertThrows(
            IllegalArgumentException.class,
            () -> bundle.registerAll(ToolSession.builder(), Map.of("get_disposal", args -> ToolExecutionOutcome.completed(Map.of())))
        );
        assertThrows(
            IllegalArgumentException.class,
            () -> bundle.registerAll(
                ToolSession.builder(),
                Map.of(
                    "get_disposal", args -> ToolExecutionOutcome.completed(Map.of()),
                    "retry_disposal", args -> ToolExecutionOutcome.completed(Map.of()),
                    "undeclared_tool", args -> ToolExecutionOutcome.completed(Map.of())
                )
            )
        );
        assertFalse(bundle.equals("not_a_bundle"));
    }
}
