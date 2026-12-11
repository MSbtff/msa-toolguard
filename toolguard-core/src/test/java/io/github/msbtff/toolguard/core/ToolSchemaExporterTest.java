package io.github.msbtff.toolguard.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

@Tag("unit")
class ToolSchemaExporterTest {

    private static ToolPolicyBundle sampleBundle() {
        ToolPolicy readPolicy = ToolPolicy.builder("list_disposals")
            .accessLevel(AccessLevel.READ_ONLY)
            .maxCalls(3)
            .boundParameters("accountId")
            .denyRule(DenyRules.forbidKeys(Set.of("authorization", "api_key")))
            .denyRule(DenyRules.integerRange("page", 0, 50))
            .denyRule(DenyRules.integerRange("page", 1, 20))
            .build();

        ToolPolicy mutatePolicy = ToolPolicy.builder("retry_disposal")
            .accessLevel(AccessLevel.MUTATING)
            .maxCalls(2)
            .requires("list_disposals")
            .boundParameters("accountId", "disposalId")
            .requireIdempotencyKey(true)
            .requireApproval(true)
            .denyRule(DenyRules.forbidKeys(Set.of("authorization")))
            .denyRule(DenyRules.allowedKeys(Set.of("accountId", "disposalId", "reason", "authorization", "priority")))
            .denyRule(DenyRules.allowedKeys(Set.of("accountId", "disposalId", "reason", "priority")))
            .denyRule(DenyRules.integerRange("priority", 1, 5))
            .build();

        return ToolPolicyBundle.of("schema-demo", null, List.of(readPolicy, mutatePolicy));
    }

    private static Map<String, ToolSchemaExporter.ToolMetadata> sampleMetadata() {
        Map<String, Map<String, Object>> readProps = new LinkedHashMap<>();
        readProps.put("accountId", Map.of("type", "integer"));
        readProps.put("Authorization", Map.of("type", "string"));
        readProps.put("query", Map.of("type", "string", "description", "Filter query"));
        readProps.put("page", Map.of("type", "integer", "minimum", 2));

        Map<String, Map<String, Object>> mutateProps = new LinkedHashMap<>();
        mutateProps.put("accountId", Map.of("type", "integer"));
        mutateProps.put("reason", Map.of("type", "string", "description", "Retry reason"));
        mutateProps.put("priority", Map.of("type", "integer", "maximum", 4));

        return Map.of(
            "list_disposals",
            new ToolSchemaExporter.ToolMetadata(
                "List disposals for current account.",
                readProps,
                Set.of("accountId", "Authorization", "query")
            ),
            "retry_disposal",
            new ToolSchemaExporter.ToolMetadata(
                "Retry a failed disposal.",
                mutateProps,
                Set.of("accountId", "reason")
            )
        );
    }

    @Test
    @SuppressWarnings("unchecked")
    void exportsMcpOpenAiAndAnthropicSchemasMatchingPolicyRules() {
        ToolPolicyBundle bundle = sampleBundle();
        Map<String, ToolSchemaExporter.ToolMetadata> meta = sampleMetadata();

        List<Map<String, Object>> mcpTools = ToolSchemaExporter.toMcpTools(bundle, meta);
        List<Map<String, Object>> openAiTools = ToolSchemaExporter.toOpenAiTools(bundle, meta);
        List<Map<String, Object>> anthropicTools = ToolSchemaExporter.toAnthropicTools(bundle, meta);

        assertEquals(2, mcpTools.size());
        assertEquals(2, openAiTools.size());
        assertEquals(2, anthropicTools.size());

        Map<String, Object> readMcp = mcpTools.get(0);
        assertEquals("list_disposals", readMcp.get("name"));
        String readDesc = (String) readMcp.get("description");
        assertTrue(readDesc.startsWith("List disposals for current account."));
        assertTrue(readDesc.contains("Host-bound parameters (injected automatically, do not pass): accountId."));
        Map<String, Object> readAnnotations = (Map<String, Object>) readMcp.get("annotations");
        assertEquals(true, readAnnotations.get("readOnlyHint"));
        assertEquals(false, readAnnotations.get("destructiveHint"));
        assertEquals(true, readAnnotations.get("idempotentHint"));

        Map<String, Object> readSchema = (Map<String, Object>) readMcp.get("inputSchema");
        assertEquals(true, readSchema.get("additionalProperties"));
        Map<String, Object> readProps = (Map<String, Object>) readSchema.get("properties");
        assertFalse(readProps.containsKey("accountId"));
        assertFalse(readProps.containsKey("Authorization"));
        assertTrue(readProps.containsKey("query"));
        Map<String, Object> pageProp = (Map<String, Object>) readProps.get("page");
        assertEquals("integer", pageProp.get("type"));
        assertEquals(2L, pageProp.get("minimum"));
        assertEquals(20L, pageProp.get("maximum"));
        assertEquals(List.of("query"), readSchema.get("required"));

        Map<String, Object> mutMcp = mcpTools.get(1);
        assertEquals("retry_disposal", mutMcp.get("name"));
        String mutDesc = (String) mutMcp.get("description");
        assertTrue(mutDesc.contains("Requires prerequisite tool(s): list_disposals."));
        assertTrue(mutDesc.contains("Requires explicit approval."));
        assertTrue(mutDesc.contains("accountId, disposalId"));
        Map<String, Object> mutAnnotations = (Map<String, Object>) mutMcp.get("annotations");
        assertEquals(false, mutAnnotations.get("readOnlyHint"));
        assertEquals(true, mutAnnotations.get("destructiveHint"));
        assertEquals(true, mutAnnotations.get("idempotentHint"));

        Map<String, Object> mutSchema = (Map<String, Object>) mutMcp.get("inputSchema");
        assertEquals(false, mutSchema.get("additionalProperties"));
        Map<String, Object> mutProps = (Map<String, Object>) mutSchema.get("properties");
        assertEquals(Set.of("priority", "reason", "requestId"), mutProps.keySet());
        Map<String, Object> priorityProp = (Map<String, Object>) mutProps.get("priority");
        assertEquals(1L, priorityProp.get("minimum"));
        assertEquals(4L, priorityProp.get("maximum"));
        assertEquals(List.of("reason", "requestId"), mutSchema.get("required"));

        Map<String, Object> mutOpenAi = openAiTools.get(1);
        assertEquals("function", mutOpenAi.get("type"));
        Map<String, Object> openAiFn = (Map<String, Object>) mutOpenAi.get("function");
        assertEquals("retry_disposal", openAiFn.get("name"));
        assertEquals(mutSchema, openAiFn.get("parameters"));

        Map<String, Object> mutAnthropic = anthropicTools.get(1);
        assertEquals("retry_disposal", mutAnthropic.get("name"));
        assertEquals(mutSchema, mutAnthropic.get("input_schema"));

        assertEquals(
            "5b8d785556ab67147373838e46458de8270565c4e5d8ade0d44a5cd34d86b4ea",
            CanonicalDigest.sha256(mcpTools)
        );
        assertEquals(
            "da9422f037ef9a7e0501f40eae4065a3e0e6c23444dd30a7c1d92b5299a22b92",
            CanonicalDigest.sha256(openAiTools)
        );
        assertEquals(
            "0fd40eee07a713b57ae7d064ddb6393f75873bd50d97c05f3e9870c107988e5b",
            CanonicalDigest.sha256(anthropicTools)
        );
        assertTrue(ToolSchemaExporter.toJson(mcpTools).contains("retry_disposal"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void filtersInaccessibleToolsFromReadOnlySessionAndHandlesStrictEmptyAndDefaults() {
        ToolPolicy readOnly = ToolPolicy.builder("ping")
            .accessLevel(AccessLevel.READ_ONLY)
            .denyRule(DenyRules.allowedKeys(Set.of()))
            .build();
        ToolPolicy mutating = ToolPolicy.builder("purge_cache")
            .accessLevel(AccessLevel.MUTATING)
            .requireIdempotencyKey(false)
            .build();

        ToolSession roSession = ToolSession.builder()
            .maxAccessLevel(AccessLevel.READ_ONLY)
            .registerTool(readOnly, args -> ToolExecutionOutcome.completed(Map.of("ok", true)))
            .registerTool(mutating, args -> ToolExecutionOutcome.completed(Map.of("ok", true)))
            .build();

        assertEquals(AccessLevel.READ_ONLY, roSession.maxAccessLevel());
        assertEquals(2, roSession.registeredPolicies().size());
        assertEquals(1, roSession.accessiblePolicies().size());

        List<Map<String, Object>> visibleMcp = ToolSchemaExporter.toMcpTools(roSession);
        assertEquals(1, visibleMcp.size());
        assertEquals("ping", visibleMcp.get(0).get("name"));
        assertEquals("Guarded tool 'ping' (READ_ONLY).", visibleMcp.get(0).get("description"));
        Map<String, Object> pingSchema = (Map<String, Object>) visibleMcp.get(0).get("inputSchema");
        assertEquals(Map.of(), pingSchema.get("properties"));
        assertNull(pingSchema.get("required"));
        assertEquals(false, pingSchema.get("additionalProperties"));

        assertEquals(2, ToolSchemaExporter.toMcpTools(roSession, Map.of(), true).size());
        assertEquals(1, ToolSchemaExporter.toOpenAiTools(roSession).size());
        assertEquals(2, ToolSchemaExporter.toOpenAiTools(roSession, Map.of(), true).size());
        assertEquals(1, ToolSchemaExporter.toAnthropicTools(roSession).size());
        assertEquals(2, ToolSchemaExporter.toAnthropicTools(roSession, Map.of(), true).size());

        Map<String, Object> nonIdemMut = ToolSchemaExporter.toMcpTool(mutating);
        Map<String, Object> mutAnn = (Map<String, Object>) nonIdemMut.get("annotations");
        assertEquals(false, mutAnn.get("idempotentHint"));
        assertEquals(ToolSchemaExporter.buildDescription(readOnly), visibleMcp.get(0).get("description"));
        assertEquals(ToolSchemaExporter.buildInputSchema(readOnly), pingSchema);
        assertEquals("function", ToolSchemaExporter.toOpenAiTool(readOnly).get("type"));
        assertEquals("ping", ToolSchemaExporter.toAnthropicTool(readOnly).get("name"));

        ToolPolicyBundle bundle = ToolPolicyBundle.of(List.of(readOnly, mutating));
        assertEquals(2, ToolSchemaExporter.toMcpTools(bundle).size());
        assertEquals(2, ToolSchemaExporter.toOpenAiTools(bundle).size());
        assertEquals(2, ToolSchemaExporter.toAnthropicTools(bundle).size());

        ToolSchemaExporter.ToolMetadata blankDesc = ToolSchemaExporter.ToolMetadata.ofDescription("   ");
        assertNull(blankDesc.description());
        assertThrows(
            IllegalArgumentException.class,
            () -> new ToolSchemaExporter.ToolMetadata("d", Map.of(" ", Map.of()), Set.of())
        );
        assertThrows(
            IllegalArgumentException.class,
            () -> new ToolSchemaExporter.ToolMetadata("d", Map.of(), Set.of(" "))
        );
    }
}
