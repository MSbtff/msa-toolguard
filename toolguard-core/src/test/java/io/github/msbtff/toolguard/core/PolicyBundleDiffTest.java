package io.github.msbtff.toolguard.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

@Tag("unit")
class PolicyBundleDiffTest {

    @Test
    void identicalBundlesReportNoChangesAcrossTextJsonAndMarkdown() {
        ToolPolicy read = ToolPolicy.builder("get_order")
            .accessLevel(AccessLevel.READ_ONLY)
            .maxCalls(3)
            .boundParameters("tenantId")
            .build();
        ToolPolicyBundle bundle = ToolPolicyBundle.of(
            "orders-v1",
            new ToolPolicyBundle.SessionDefaults(AccessLevel.READ_ONLY, 10, Duration.ofSeconds(30), EnforcementMode.ENFORCE),
            List.of(read)
        );

        PolicyBundleDiff diff = bundle.diff(bundle);
        assertFalse(diff.hasChanges());
        assertFalse(diff.hasRelaxations());
        assertTrue(diff.changes().isEmpty());
        assertTrue(diff.addedTools().isEmpty());
        assertTrue(diff.removedTools().isEmpty());
        assertTrue(diff.modifiedTools().isEmpty());
        assertEquals("orders-v1", diff.baseName());
        assertEquals("orders-v1", diff.targetName());
        assertEquals(bundle.toCanonicalDigest(), diff.baseDigest());
        assertEquals(bundle.toCanonicalDigest(), diff.targetDigest());

        assertTrue(diff.toText().contains("Status: NO CHANGES"));
        assertTrue(diff.toMarkdown().contains("**NO CHANGES**"));
        assertTrue(diff.toMarkdown().contains("_No policy differences detected._"));

        Map<String, Object> parsed = CanonicalJson.parseObject(diff.toJson());
        assertEquals(false, parsed.get("hasChanges"));
        assertEquals(false, parsed.get("hasRelaxations"));
    }

    @Test
    void detectsAllSecurityRelaxationsAcrossDefaultsToolsResilienceAndDenyRules() {
        ToolPolicy baseRead = ToolPolicy.builder("get_disposal")
            .accessLevel(AccessLevel.READ_ONLY)
            .maxCalls(2)
            .boundParameters("accountId", "disposalId")
            .executionTimeout(Duration.ofSeconds(3))
            .rateLimit(5, Duration.ofSeconds(60))
            .circuitBreaker(2, Duration.ofSeconds(60))
            .enforcementMode(EnforcementMode.ENFORCE)
            .denyRule(DenyRules.forbidKeys(Set.of("authorization", "api_key")))
            .denyRule(DenyRules.allowedKeys(Set.of("accountId", "disposalId", "page")))
            .denyRule(DenyRules.integerRange("page", 1, 10))
            .denyRule(DenyRules.forbidValuePattern("query", "(?i)drop\\s+table", "SQLi blocked"))
            .build();

        ToolPolicy baseMutate = ToolPolicy.builder("retry_disposal")
            .accessLevel(AccessLevel.MUTATING)
            .maxCalls(2)
            .requires("get_disposal")
            .boundParameters("accountId")
            .requireIdempotencyKey(true)
            .requireApproval(true)
            .executionTimeout(Duration.ofSeconds(5))
            .rateLimit(5, Duration.ofSeconds(60))
            .circuitBreaker(3, Duration.ofSeconds(30))
            .denyRule(DenyRules.allowedKeys(Set.of("accountId", "mode")))
            .denyRule(DenyRules.integerRange("retries", 1, 3))
            .build();

        ToolPolicyBundle base = ToolPolicyBundle.of(
            "disposal-v1",
            new ToolPolicyBundle.SessionDefaults(AccessLevel.READ_ONLY, 10, Duration.ofSeconds(30), EnforcementMode.ENFORCE),
            List.of(baseRead, baseMutate)
        );

        ToolPolicy relaxedRead = ToolPolicy.builder("get_disposal")
            .accessLevel(AccessLevel.MUTATING)
            .maxCalls(5)
            .boundParameters("accountId")
            .requireIdempotencyKey(false)
            .executionTimeout(Duration.ofSeconds(10))
            .rateLimit(10, Duration.ofSeconds(120))
            .circuitBreaker(4, Duration.ofSeconds(15))
            .enforcementMode(EnforcementMode.SHADOW)
            .denyRule(DenyRules.forbidKeys(Set.of("authorization")))
            .denyRule(DenyRules.allowedKeys(Set.of("accountId", "disposalId", "page", "debug")))
            .denyRule(DenyRules.integerRange("page", 0, 20))
            .build();

        ToolPolicy relaxedMutate = ToolPolicy.builder("retry_disposal")
            .accessLevel(AccessLevel.MUTATING)
            .maxCalls(2)
            .boundParameters("accountId")
            .requireIdempotencyKey(false)
            .requireApproval(false)
            .build();

        ToolPolicy addedMutating = ToolPolicy.builder("delete_disposal")
            .accessLevel(AccessLevel.MUTATING)
            .maxCalls(1)
            .build();

        ToolPolicy addedShadowRead = ToolPolicy.builder("beta_search")
            .accessLevel(AccessLevel.READ_ONLY)
            .maxCalls(5)
            .enforcementMode(EnforcementMode.SHADOW)
            .build();

        ToolPolicy addedSafeRead = ToolPolicy.builder("health_check")
            .accessLevel(AccessLevel.READ_ONLY)
            .maxCalls(5)
            .build();

        ToolPolicyBundle target = ToolPolicyBundle.of(
            "disposal-v2",
            new ToolPolicyBundle.SessionDefaults(AccessLevel.MUTATING, 25, Duration.ofSeconds(90), EnforcementMode.SHADOW),
            List.of(relaxedRead, relaxedMutate, addedMutating, addedShadowRead, addedSafeRead)
        );

        PolicyBundleDiff diff = PolicyBundleDiff.compare(base, target);
        assertTrue(diff.hasChanges());
        assertTrue(diff.hasRelaxations());
        assertEquals(List.of("beta_search", "delete_disposal", "health_check"), diff.addedTools());
        assertTrue(diff.removedTools().isEmpty());
        assertEquals(List.of("get_disposal", "retry_disposal"), diff.modifiedTools());

        Set<String> relaxationCodes = Set.copyOf(diff.relaxations().stream().map(PolicyBundleDiff.Change::code).toList());
        assertTrue(relaxationCodes.contains("DEFAULTS_ACCESS_LEVEL_RELAXED"));
        assertTrue(relaxationCodes.contains("DEFAULTS_MAX_TOTAL_CALLS_RELAXED"));
        assertTrue(relaxationCodes.contains("DEFAULTS_SESSION_TIMEOUT_RELAXED"));
        assertTrue(relaxationCodes.contains("DEFAULTS_ENFORCEMENT_MODE_RELAXED"));
        assertTrue(relaxationCodes.contains("ACCESS_LEVEL_ESCALATED"));
        assertTrue(relaxationCodes.contains("ENFORCEMENT_MODE_RELAXED"));
        assertTrue(relaxationCodes.contains("MAX_CALLS_INCREASED"));
        assertTrue(relaxationCodes.contains("APPROVAL_DISABLED"));
        assertTrue(relaxationCodes.contains("IDEMPOTENCY_DISABLED"));
        assertTrue(relaxationCodes.contains("BOUND_PARAMETERS_REMOVED"));
        assertTrue(relaxationCodes.contains("PREREQUISITES_REMOVED"));
        assertTrue(relaxationCodes.contains("EXECUTION_TIMEOUT_RELAXED"));
        assertTrue(relaxationCodes.contains("RATE_LIMIT_RELAXED"));
        assertTrue(relaxationCodes.contains("RATE_LIMIT_REMOVED"));
        assertTrue(relaxationCodes.contains("CIRCUIT_BREAKER_RELAXED"));
        assertTrue(relaxationCodes.contains("CIRCUIT_BREAKER_REMOVED"));
        assertTrue(relaxationCodes.contains("FORBID_KEYS_REMOVED"));
        assertTrue(relaxationCodes.contains("ALLOWED_KEYS_EXPANDED"));
        assertTrue(relaxationCodes.contains("ALLOWED_KEYS_REMOVED"));
        assertTrue(relaxationCodes.contains("INTEGER_RANGE_WIDENED"));
        assertTrue(relaxationCodes.contains("INTEGER_RANGE_REMOVED"));
        assertTrue(relaxationCodes.contains("FORBID_PATTERN_REMOVED"));

        assertTrue(diff.relaxations().stream().anyMatch(c -> c.code().equals("TOOL_ADDED") && c.target().equals("delete_disposal")));
        assertTrue(diff.relaxations().stream().anyMatch(c -> c.code().equals("TOOL_ADDED") && c.target().equals("beta_search")));
        assertTrue(diff.infos().stream().anyMatch(c -> c.code().equals("TOOL_ADDED") && c.target().equals("health_check")));
        assertTrue(diff.infos().stream().anyMatch(c -> c.code().equals("BUNDLE_NAME_CHANGED")));

        String text = diff.toText();
        assertTrue(text.contains("Status: RELAXATIONS DETECTED"));
        assertTrue(text.contains("[RELAXATION] retry_disposal.requireApproval (APPROVAL_DISABLED)"));

        String markdown = diff.toMarkdown();
        assertTrue(markdown.contains("**RELAXATIONS DETECTED**"));
        assertTrue(markdown.contains("| **RELAXATION** | `retry_disposal` | `requireApproval` | `APPROVAL_DISABLED` |"));
    }

    @Test
    void detectsAllTighteningsAndInfoChangesAsSafeWithoutRelaxations() {
        ToolPolicy baseRead = ToolPolicy.builder("get_item")
            .accessLevel(AccessLevel.READ_ONLY)
            .maxCalls(5)
            .build();
        ToolPolicy baseMutate = ToolPolicy.builder("update_item")
            .accessLevel(AccessLevel.MUTATING)
            .maxCalls(5)
            .requireIdempotencyKey(false)
            .requireApproval(false)
            .evidencePrefix("UP")
            .enforcementMode(EnforcementMode.SHADOW)
            .rateLimit(10, Duration.ofSeconds(60))
            .circuitBreaker(5, Duration.ofSeconds(10))
            .denyRule(DenyRules.allowedKeys(Set.of("id", "note", "extra")))
            .denyRule(DenyRules.integerRange("qty", 1, 100))
            .denyRule(DenyRules.forbidValuePattern("note", "(?i)drop", "old reason"))
            .build();
        ToolPolicy obsolete = ToolPolicy.builder("obsolete_tool")
            .accessLevel(AccessLevel.MUTATING)
            .maxCalls(1)
            .build();

        ToolPolicyBundle base = ToolPolicyBundle.of(
            "items-v1",
            new ToolPolicyBundle.SessionDefaults(AccessLevel.MUTATING, 50, Duration.ofSeconds(120), EnforcementMode.SHADOW),
            List.of(baseRead, baseMutate, obsolete)
        );

        ToolPolicy tightenedRead = ToolPolicy.builder("get_item")
            .accessLevel(AccessLevel.READ_ONLY)
            .maxCalls(3)
            .boundParameters("tenantId")
            .executionTimeout(Duration.ofSeconds(5))
            .rateLimit(10, Duration.ofSeconds(60))
            .circuitBreaker(3, Duration.ofSeconds(30))
            .denyRule(DenyRules.forbidKeys(Set.of("authorization")))
            .denyRule(DenyRules.allowedKeys(Set.of("tenantId", "id")))
            .denyRule(DenyRules.integerRange("limit", 1, 20))
            .denyRule(DenyRules.forbidValuePattern("q", "(?i)select", "blocked"))
            .build();
        ToolPolicy tightenedMutate = ToolPolicy.builder("update_item")
            .accessLevel(AccessLevel.READ_ONLY)
            .maxCalls(2)
            .requires("get_item")
            .boundParameters("tenantId")
            .requireIdempotencyKey(true)
            .requireApproval(true)
            .evidencePrefix("UI")
            .enforcementMode(EnforcementMode.ENFORCE)
            .executionTimeout(Duration.ofSeconds(4))
            .rateLimit(5, Duration.ofSeconds(30))
            .circuitBreaker(2, Duration.ofSeconds(30))
            .denyRule(DenyRules.allowedKeys(Set.of("id", "note")))
            .denyRule(DenyRules.integerRange("qty", 1, 50))
            .denyRule(DenyRules.forbidValuePattern("note", "(?i)drop", "updated clearer reason"))
            .build();

        ToolPolicyBundle target = ToolPolicyBundle.of(
            "items-v1",
            new ToolPolicyBundle.SessionDefaults(AccessLevel.READ_ONLY, 20, Duration.ofSeconds(30), EnforcementMode.ENFORCE),
            List.of(tightenedRead, tightenedMutate)
        );

        PolicyBundleDiff diff = base.diff(target);
        assertTrue(diff.hasChanges());
        assertFalse(diff.hasRelaxations());
        assertEquals(List.of("obsolete_tool"), diff.removedTools());
        assertEquals(List.of("get_item", "update_item"), diff.modifiedTools());

        Set<String> tighteningCodes = Set.copyOf(diff.tightenings().stream().map(PolicyBundleDiff.Change::code).toList());
        assertTrue(tighteningCodes.contains("DEFAULTS_ACCESS_LEVEL_TIGHTENED"));
        assertTrue(tighteningCodes.contains("DEFAULTS_MAX_TOTAL_CALLS_TIGHTENED"));
        assertTrue(tighteningCodes.contains("DEFAULTS_SESSION_TIMEOUT_TIGHTENED"));
        assertTrue(tighteningCodes.contains("DEFAULTS_ENFORCEMENT_MODE_TIGHTENED"));
        assertTrue(tighteningCodes.contains("TOOL_REMOVED"));
        assertTrue(tighteningCodes.contains("ACCESS_LEVEL_RESTRICTED"));
        assertTrue(tighteningCodes.contains("ENFORCEMENT_MODE_TIGHTENED"));
        assertTrue(tighteningCodes.contains("MAX_CALLS_DECREASED"));
        assertTrue(tighteningCodes.contains("APPROVAL_ENABLED"));
        assertTrue(tighteningCodes.contains("IDEMPOTENCY_ENABLED"));
        assertTrue(tighteningCodes.contains("BOUND_PARAMETERS_ADDED"));
        assertTrue(tighteningCodes.contains("PREREQUISITES_ADDED"));
        assertTrue(tighteningCodes.contains("EXECUTION_TIMEOUT_TIGHTENED"));
        assertTrue(tighteningCodes.contains("RATE_LIMIT_ADDED"));
        assertTrue(tighteningCodes.contains("RATE_LIMIT_TIGHTENED"));
        assertTrue(tighteningCodes.contains("CIRCUIT_BREAKER_ADDED"));
        assertTrue(tighteningCodes.contains("CIRCUIT_BREAKER_TIGHTENED"));
        assertTrue(tighteningCodes.contains("FORBID_KEYS_ADDED"));
        assertTrue(tighteningCodes.contains("ALLOWED_KEYS_ADDED"));
        assertTrue(tighteningCodes.contains("ALLOWED_KEYS_RESTRICTED"));
        assertTrue(tighteningCodes.contains("INTEGER_RANGE_ADDED"));
        assertTrue(tighteningCodes.contains("INTEGER_RANGE_NARROWED"));
        assertTrue(tighteningCodes.contains("FORBID_PATTERN_ADDED"));

        Set<String> infoCodes = Set.copyOf(diff.infos().stream().map(PolicyBundleDiff.Change::code).toList());
        assertEquals(Set.of("EVIDENCE_PREFIX_CHANGED", "FORBID_PATTERN_REASON_CHANGED"), infoCodes);

        assertTrue(diff.toText().contains("Status: SAFE (no relaxations)"));
        assertTrue(diff.toMarkdown().contains("**SAFE (no relaxations)**"));
    }

    @Test
    void handlesCustomNonDeclarativeRulesIntersectionRulesNullDefaultsAndCrossLanguageParity() {
        DenyRule customA = (tool, args) -> Optional.empty();
        DenyRule customB = (tool, args) -> Optional.of("denied");

        ToolPolicyBundle customBase = ToolPolicyBundle.of(List.of(
            ToolPolicy.builder("custom_tool")
                .denyRule(customA)
                .denyRule(DenyRules.allowedKeys(Set.of("a", "b")))
                .denyRule(DenyRules.allowedKeys(Set.of("b", "c")))
                .denyRule(DenyRules.integerRange("x", 10, 20))
                .denyRule(DenyRules.integerRange("x", 30, 40))
                .build()
        ));
        ToolPolicyBundle customTarget = ToolPolicyBundle.of(List.of(
            ToolPolicy.builder("custom_tool")
                .denyRule(customB)
                .denyRule(DenyRules.allowedKeys(Set.of("b", "d")))
                .denyRule(DenyRules.integerRange("x", 1, 5))
                .build()
        ));

        PolicyBundleDiff customDiff = customBase.diff(customTarget);
        assertNull(customDiff.baseDigest());
        assertNull(customDiff.targetDigest());
        assertTrue(customDiff.hasRelaxations());
        assertTrue(customDiff.relaxations().stream().anyMatch(c -> c.code().equals("CUSTOM_DENY_RULE_CHANGED")));
        assertTrue(customDiff.relaxations().stream().anyMatch(c -> c.code().equals("ALLOWED_KEYS_EXPANDED")));
        assertTrue(customDiff.relaxations().stream().anyMatch(c -> c.code().equals("INTEGER_RANGE_WIDENED")));
        assertTrue(customDiff.toText().contains("<unnamed> (<non-serializable>)"));
        assertTrue(customDiff.toMarkdown().contains("`<non-serializable>`"));

        ToolPolicyBundle nullDefaultsToExplicit = ToolPolicyBundle.of(
            "parity-base",
            null,
            List.of(
                ToolPolicy.builder("get_disposal")
                    .accessLevel(AccessLevel.READ_ONLY)
                    .maxCalls(2)
                    .boundParameters("accountId")
                    .denyRule(DenyRules.forbidKeys(Set.of("authorization")))
                    .build(),
                ToolPolicy.builder("retry_disposal")
                    .accessLevel(AccessLevel.MUTATING)
                    .maxCalls(2)
                    .requires("get_disposal")
                    .boundParameters("accountId")
                    .requireApproval(true)
                    .enforcementMode(EnforcementMode.ENFORCE)
                    .build()
            )
        );
        ToolPolicyBundle parityTarget = ToolPolicyBundle.of(
            "parity-target",
            new ToolPolicyBundle.SessionDefaults(AccessLevel.READ_ONLY, 10, Duration.ofSeconds(30), EnforcementMode.ENFORCE),
            List.of(
                ToolPolicy.builder("get_disposal")
                    .accessLevel(AccessLevel.READ_ONLY)
                    .maxCalls(2)
                    .boundParameters("accountId", "disposalId")
                    .denyRule(DenyRules.forbidKeys(Set.of("authorization", "api_key")))
                    .build(),
                ToolPolicy.builder("retry_disposal")
                    .accessLevel(AccessLevel.MUTATING)
                    .maxCalls(4)
                    .requires("get_disposal")
                    .boundParameters("accountId")
                    .requireApproval(false)
                    .enforcementMode(EnforcementMode.SHADOW)
                    .build()
            )
        );

        PolicyBundleDiff parityDiff = nullDefaultsToExplicit.diff(parityTarget);
        assertNotNull(parityDiff.baseDigest());
        assertNotNull(parityDiff.targetDigest());
        assertTrue(parityDiff.hasRelaxations());
        assertEquals(3, parityDiff.relaxations().size());
        assertEquals(6, parityDiff.tightenings().size());
        assertEquals(1, parityDiff.infos().size());
        assertEquals(
            "704fc3d2d3a948e49e2b43aefa90de1e04de9ab8c003c2f19c4f4f7dfa1506c3",
            CanonicalDigest.sha256(parityDiff.toMap())
        );

        PolicyBundleDiff reverseDiff = parityTarget.diff(nullDefaultsToExplicit);
        assertTrue(reverseDiff.relaxations().stream().anyMatch(c -> c.code().equals("DEFAULTS_ACCESS_LEVEL_RELAXED")));
        assertTrue(reverseDiff.relaxations().stream().anyMatch(c -> c.code().equals("DEFAULTS_MAX_TOTAL_CALLS_RELAXED")));
        assertTrue(reverseDiff.relaxations().stream().anyMatch(c -> c.code().equals("DEFAULTS_SESSION_TIMEOUT_RELAXED")));
        assertTrue(reverseDiff.relaxations().stream().anyMatch(c -> c.code().equals("DEFAULTS_ENFORCEMENT_MODE_RELAXED")));
    }
}
