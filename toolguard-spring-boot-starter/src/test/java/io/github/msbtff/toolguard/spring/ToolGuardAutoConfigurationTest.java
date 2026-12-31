package io.github.msbtff.toolguard.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.github.msbtff.toolguard.core.AccessLevel;
import io.github.msbtff.toolguard.core.ApprovalGate;
import io.github.msbtff.toolguard.core.AuditLogFormatter;
import io.github.msbtff.toolguard.core.GuardrailException;
import io.github.msbtff.toolguard.core.InMemoryApprovalGate;
import io.github.msbtff.toolguard.core.InMemoryToolCircuitBreaker;
import io.github.msbtff.toolguard.core.InMemoryToolExecutionStore;
import io.github.msbtff.toolguard.core.InMemoryToolRateLimiter;
import io.github.msbtff.toolguard.core.JsonlFileAuditSink;
import io.github.msbtff.toolguard.core.ToolCircuitBreaker;
import io.github.msbtff.toolguard.core.ToolExecutionOutcome;
import io.github.msbtff.toolguard.core.ToolExecutionStatus;
import io.github.msbtff.toolguard.core.ToolExecutionStore;
import io.github.msbtff.toolguard.core.ToolPolicy;
import io.github.msbtff.toolguard.core.ToolPolicyBundle;
import io.github.msbtff.toolguard.core.ToolRateLimiter;
import io.github.msbtff.toolguard.core.ToolResultSanitizer;
import io.github.msbtff.toolguard.core.ToolSession;
import io.github.msbtff.toolguard.core.UncertainExecutionException;
import io.github.msbtff.toolguard.core.ViolationCode;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

@Tag("integration")
class ToolGuardAutoConfigurationTest {

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
        .withConfiguration(AutoConfigurations.of(ToolGuardAutoConfiguration.class))
        .withBean(MeterRegistry.class, SimpleMeterRegistry::new)
        .withPropertyValues(
            "toolguard.default-max-total-calls=4",
            "toolguard.default-access-level=READ_ONLY"
        );

    static class SampleDisposalTools {
        @GuardedTool(name = "get_disposal", accessLevel = AccessLevel.READ_ONLY, maxCalls = 1, boundParameters = {"disposalId"})
        public ToolExecutionOutcome getDisposal(Map<String, Object> args) {
            return ToolExecutionOutcome.completed(Map.of("disposalId", args.get("disposalId"), "status", "PENDING"));
        }

        @GuardedTool(name = "retry_disposal", accessLevel = AccessLevel.MUTATING, maxCalls = 1, requireIdempotencyKey = true)
        public ToolExecutionOutcome retryDisposal(Map<String, Object> args) {
            return ToolExecutionOutcome.completed(Map.of("status", "COMPLETED"));
        }
    }

    @Test
    void autoConfiguresSessionFactoryAnnotatedToolsAuditAndMicrometerMetrics() {
        contextRunner.run(context -> {
            ToolSessionFactory factory = context.getBean(ToolSessionFactory.class);
            MeterRegistry meters = context.getBean(MeterRegistry.class);
            assertNotNull(factory);
            assertNotNull(context.getBean(AuditLogFormatter.class));
            assertNotNull(context.getBean(Slf4jAuditToolExecutionListener.class));
            assertEquals(InMemoryToolExecutionStore.class, context.getBean(ToolExecutionStore.class).getClass());
            assertEquals(InMemoryToolRateLimiter.class, context.getBean(ToolRateLimiter.class).getClass());
            assertEquals(InMemoryToolCircuitBreaker.class, context.getBean(ToolCircuitBreaker.class).getClass());

            ToolSession.Builder builder = factory.newSession("account-1")
                .bindParameter("disposalId", "disp-42");
            AnnotatedToolBinder.registerAll(builder, new SampleDisposalTools());
            ToolSession session = builder.build();

            ToolExecutionOutcome readOutcome = session.execute("get_disposal", Map.of());
            assertEquals("E1", readOutcome.evidenceId());

            GuardrailException blocked = assertThrows(
                GuardrailException.class,
                () -> session.execute("retry_disposal", Map.of(), "req-1")
            );
            assertEquals(ViolationCode.ACCESS_DENIED, blocked.violation().code());

            assertEquals(
                1.0,
                meters.get("toolguard.tool.calls").tag("tool", "get_disposal").tag("outcome", "completed").counter().count()
            );
            assertEquals(
                1.0,
                meters.get("toolguard.tool.violations").tag("tool", "retry_disposal").tag("code", "ACCESS_DENIED").counter().count()
            );
        });
    }

    @Test
    void loadsCleanlyWhenOptionalRedisAndMicrometerDependenciesAreAbsent() {
        new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ToolGuardAutoConfiguration.class))
            .withClassLoader(new org.springframework.boot.test.context.FilteredClassLoader(
                org.springframework.data.redis.core.StringRedisTemplate.class,
                MeterRegistry.class,
                io.opentelemetry.api.OpenTelemetry.class,
                org.springframework.boot.actuate.endpoint.annotation.Endpoint.class
            ))
            .run(context -> {
                assertNotNull(context.getBean(ToolSessionFactory.class));
                assertNotNull(context.getBean(ToolExecutionStore.class));
                assertNotNull(context.getBean(AuditLogFormatter.class));
                org.junit.jupiter.api.Assertions.assertTrue(
                    context.getBeansOfType(ToolGuardActuatorEndpoint.class).isEmpty()
                );
                org.junit.jupiter.api.Assertions.assertTrue(
                    context.getBeansOfType(OpenTelemetryToolExecutionListener.class).isEmpty()
                );
            });
    }

    @Test
    void wiresCustomApprovalGateBeanAndDefaultSessionTimeoutIntoSessionFactory() {
        InMemoryApprovalGate customGate = new InMemoryApprovalGate();
        new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ToolGuardAutoConfiguration.class))
            .withBean(ApprovalGate.class, () -> customGate)
            .withPropertyValues(
                "toolguard.default-access-level=MUTATING",
                "toolguard.default-session-timeout=30s"
            )
            .run(context -> {
                ToolSessionFactory factory = context.getBean(ToolSessionFactory.class);
                ToolSession session = factory.newSession("acct-spring-approval")
                    .registerTool(
                        ToolPolicy.builder("refund_payment")
                            .accessLevel(AccessLevel.MUTATING)
                            .requireApproval(true)
                            .build(),
                        args -> ToolExecutionOutcome.completed(Map.of("refunded", true))
                    )
                    .build();

                GuardrailException blocked = assertThrows(
                    GuardrailException.class,
                    () -> session.execute("refund_payment", Map.of("amount", 100L), "req-sp-1")
                );
                assertEquals(ViolationCode.APPROVAL_REQUIRED, blocked.violation().code());

                customGate.grant("acct-spring-approval", "refund_payment", Map.of("amount", 100L), "ops", Duration.ofMinutes(1));
                ToolExecutionOutcome ok = session.execute("refund_payment", Map.of("amount", 100L), "req-sp-1");
                assertEquals(ToolExecutionStatus.COMPLETED, ok.status());
            });
    }

    @Test
    void autoConfiguresInMemoryJdbcAndRedisApprovalGatesFromProperties() {
        new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ToolGuardAutoConfiguration.class))
            .withPropertyValues(
                "toolguard.approval.type=in-memory",
                "toolguard.approval.auto-pending-ticket-ttl=5m",
                "toolguard.approval.in-memory.max-grants=250"
            )
            .run(context -> {
                ApprovalGate gate = context.getBean(ApprovalGate.class);
                assertEquals(InMemoryApprovalGate.class, gate.getClass());
            });

        com.zaxxer.hikari.HikariConfig hikari = new com.zaxxer.hikari.HikariConfig();
        hikari.setJdbcUrl("jdbc:h2:mem:tg_auto_apr_" + java.util.UUID.randomUUID().toString().replace("-", "") + ";DB_CLOSE_DELAY=-1");
        hikari.setUsername("sa");
        hikari.setPassword("");
        try (com.zaxxer.hikari.HikariDataSource ds = new com.zaxxer.hikari.HikariDataSource(hikari)) {
            new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(ToolGuardAutoConfiguration.class))
                .withBean(javax.sql.DataSource.class, () -> ds)
                .withPropertyValues(
                    "toolguard.approval.type=jdbc",
                    "toolguard.approval.auto-pending-ticket-ttl=10m",
                    "toolguard.approval.jdbc.table-name=tg_auto_approvals"
                )
                .run(context -> {
                    ApprovalGate gate = context.getBean(ApprovalGate.class);
                    assertEquals(io.github.msbtff.toolguard.spring.store.JdbcApprovalGate.class, gate.getClass());
                });
        }

        org.springframework.data.redis.core.StringRedisTemplate mockRedis =
            org.mockito.Mockito.mock(org.springframework.data.redis.core.StringRedisTemplate.class);
        new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ToolGuardAutoConfiguration.class))
            .withBean(org.springframework.data.redis.core.StringRedisTemplate.class, () -> mockRedis)
            .withPropertyValues(
                "toolguard.approval.type=redis",
                "toolguard.approval.redis.key-prefix=tg:auto:apr:"
            )
            .run(context -> {
                ApprovalGate gate = context.getBean(ApprovalGate.class);
                assertEquals(io.github.msbtff.toolguard.spring.store.RedisApprovalGate.class, gate.getClass());
            });
    }

    @Test
    void autoConfiguresRetentionCleanerManuallyByDefaultAndStartsSchedulerWhenEnabled() {
        new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ToolGuardAutoConfiguration.class))
            .run(context -> {
                ToolGuardRetentionCleaner cleaner = context.getBean(ToolGuardRetentionCleaner.class);
                assertNotNull(cleaner);
                org.junit.jupiter.api.Assertions.assertFalse(cleaner.isRunning());
            });

        new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ToolGuardAutoConfiguration.class))
            .withPropertyValues(
                "toolguard.retention.enabled=true",
                "toolguard.retention.execution-retention=24h",
                "toolguard.retention.approval-retention=12h",
                "toolguard.retention.purge-interval=50ms"
            )
            .run(context -> {
                ToolGuardRetentionCleaner cleaner = context.getBean(ToolGuardRetentionCleaner.class);
                org.junit.jupiter.api.Assertions.assertTrue(cleaner.isRunning());
            });
    }

    @Test
    void sharesAutoConfiguredRateLimiterAndCircuitBreakerAcrossSessionsAndRecordsMetrics() {
        contextRunner.run(context -> {
            ToolSessionFactory factory = context.getBean(ToolSessionFactory.class);
            MeterRegistry meters = context.getBean(MeterRegistry.class);

            ToolPolicy rlPolicy = ToolPolicy.builder("shared_search")
                .maxCalls(5)
                .rateLimit(2, Duration.ofMinutes(1))
                .build();
            ToolPolicy cbPolicy = ToolPolicy.builder("shared_upstream")
                .maxCalls(5)
                .circuitBreaker(2, Duration.ofMinutes(1))
                .build();

            ToolSession session1 = factory.newSession("tenant-shared")
                .registerTool(rlPolicy, args -> ToolExecutionOutcome.completed(Map.of("ok", true)))
                .registerTool(cbPolicy, args -> {
                    throw new UncertainExecutionException("upstream timeout");
                })
                .build();
            ToolSession session2 = factory.newSession("tenant-shared")
                .registerTool(rlPolicy, args -> ToolExecutionOutcome.completed(Map.of("ok", true)))
                .registerTool(cbPolicy, args -> ToolExecutionOutcome.completed(Map.of("ok", true)))
                .build();

            assertEquals(ToolExecutionStatus.COMPLETED, session1.execute("shared_search", Map.of()).status());
            assertEquals(ToolExecutionStatus.COMPLETED, session2.execute("shared_search", Map.of()).status());
            GuardrailException rlBlocked = assertThrows(
                GuardrailException.class,
                () -> session2.execute("shared_search", Map.of())
            );
            assertEquals(ViolationCode.RATE_LIMITED, rlBlocked.violation().code());

            assertEquals(ToolExecutionStatus.PENDING, session1.execute("shared_upstream", Map.of()).status());
            assertEquals(ToolExecutionStatus.PENDING, session1.execute("shared_upstream", Map.of()).status());
            GuardrailException cbBlocked = assertThrows(
                GuardrailException.class,
                () -> session2.execute("shared_upstream", Map.of())
            );
            assertEquals(ViolationCode.CIRCUIT_OPEN, cbBlocked.violation().code());

            assertEquals(
                1.0,
                meters.get("toolguard.tool.violations").tag("tool", "shared_search").tag("code", "RATE_LIMITED").counter().count()
            );
            assertEquals(
                1.0,
                meters.get("toolguard.tool.violations").tag("tool", "shared_upstream").tag("code", "CIRCUIT_OPEN").counter().count()
            );
        });
    }

    @Test
    void autoConfiguresInMemoryAndRedisResilienceBeansFromPropertiesAndRespectsCustomBeans() {
        new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ToolGuardAutoConfiguration.class))
            .withPropertyValues(
                "toolguard.resilience.type=in-memory",
                "toolguard.resilience.in-memory.max-buckets=128",
                "toolguard.resilience.in-memory.max-circuits=64"
            )
            .run(context -> {
                assertEquals(InMemoryToolRateLimiter.class, context.getBean(ToolRateLimiter.class).getClass());
                assertEquals(InMemoryToolCircuitBreaker.class, context.getBean(ToolCircuitBreaker.class).getClass());
            });

        org.springframework.data.redis.core.StringRedisTemplate mockRedis =
            org.mockito.Mockito.mock(org.springframework.data.redis.core.StringRedisTemplate.class);
        new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ToolGuardAutoConfiguration.class))
            .withBean(org.springframework.data.redis.core.StringRedisTemplate.class, () -> mockRedis)
            .withPropertyValues(
                "toolguard.resilience.type=redis",
                "toolguard.resilience.redis.rate-limiter-key-prefix=tg:auto:rl:",
                "toolguard.resilience.redis.circuit-breaker-key-prefix=tg:auto:cb:",
                "toolguard.resilience.redis.probe-lease-timeout=15s",
                "toolguard.resilience.redis.circuit-state-ttl=6h"
            )
            .run(context -> {
                assertEquals(
                    io.github.msbtff.toolguard.spring.store.RedisToolRateLimiter.class,
                    context.getBean(ToolRateLimiter.class).getClass()
                );
                assertEquals(
                    io.github.msbtff.toolguard.spring.store.RedisToolCircuitBreaker.class,
                    context.getBean(ToolCircuitBreaker.class).getClass()
                );
            });

        ToolRateLimiter customLimiter = (scope, tool, policy) -> ToolRateLimiter.Decision.allow(1);
        ToolCircuitBreaker customBreaker = new InMemoryToolCircuitBreaker();
        new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ToolGuardAutoConfiguration.class))
            .withBean(org.springframework.data.redis.core.StringRedisTemplate.class, () -> mockRedis)
            .withBean(ToolRateLimiter.class, () -> customLimiter)
            .withBean(ToolCircuitBreaker.class, () -> customBreaker)
            .withPropertyValues("toolguard.resilience.type=redis")
            .run(context -> {
                assertEquals(customLimiter, context.getBean(ToolRateLimiter.class));
                assertEquals(customBreaker, context.getBean(ToolCircuitBreaker.class));
            });
    }

    @Test
    void autoConfiguresPolicyBundleFromLocationAndFailsFastWhenMissing(@TempDir Path tempDir) throws Exception {
        Path bundleFile = tempDir.resolve("policies.json");
        ToolPolicyBundle source = ToolPolicyBundle.of(
            "spring-bundle",
            new ToolPolicyBundle.SessionDefaults(AccessLevel.READ_ONLY, 5, Duration.ofSeconds(30)),
            List.of(
                ToolPolicy.builder("lookup_item")
                    .maxCalls(2)
                    .denyRule(io.github.msbtff.toolguard.core.DenyRules.forbidKeys(java.util.Set.of("authorization")))
                    .build()
            )
        );
        source.save(bundleFile);

        new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ToolGuardAutoConfiguration.class))
            .run(context -> org.junit.jupiter.api.Assertions.assertTrue(
                context.getBeansOfType(ToolPolicyBundle.class).isEmpty()
            ));

        new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ToolGuardAutoConfiguration.class))
            .withPropertyValues("toolguard.policy-bundle-location=" + bundleFile.toUri())
            .run(context -> {
                ToolPolicyBundle loaded = context.getBean(ToolPolicyBundle.class);
                assertEquals(source, loaded);
                ToolSessionFactory factory = context.getBean(ToolSessionFactory.class);
                ToolSession.Builder builder = factory.newSession("tenant-bundle");
                loaded.registerAll(builder, Map.of(
                    "lookup_item", args -> ToolExecutionOutcome.completed(Map.of("ok", true))
                ));
                ToolSession session = builder.build();
                GuardrailException denied = assertThrows(
                    GuardrailException.class,
                    () -> session.execute("lookup_item", Map.of("Authorization", "Bearer leak"))
                );
                assertEquals(ViolationCode.POLICY_DENIED, denied.violation().code());
                assertEquals(ToolExecutionStatus.COMPLETED, session.execute("lookup_item", Map.of()).status());
            });

        new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ToolGuardAutoConfiguration.class))
            .withPropertyValues("toolguard.policy-bundle-location=file:" + tempDir.resolve("does-not-exist.json"))
            .run(context -> assertNotNull(context.getStartupFailure()));
    }

    @Test
    @SuppressWarnings("unchecked")
    void autoConfiguresToolGuardActuatorEndpointAndSupportsHitlApprovalWorkflow(@TempDir Path tempDir) throws Exception {
        Path bundleFile = tempDir.resolve("actuator-policies.json");
        ToolPolicyBundle source = ToolPolicyBundle.of(
            "actuator-bundle",
            new ToolPolicyBundle.SessionDefaults(AccessLevel.MUTATING, 10, Duration.ofSeconds(30)),
            List.of(
                ToolPolicy.builder("cancel_order")
                    .accessLevel(AccessLevel.MUTATING)
                    .requireApproval(true)
                    .build()
            )
        );
        source.save(bundleFile);

        new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ToolGuardAutoConfiguration.class))
            .withPropertyValues(
                "toolguard.approval.type=in-memory",
                "toolguard.approval.auto-pending-ticket-ttl=10m",
                "toolguard.policy-bundle-location=" + bundleFile.toUri()
            )
            .run(context -> {
                ToolGuardActuatorEndpoint endpoint = context.getBean(ToolGuardActuatorEndpoint.class);
                ToolSessionFactory factory = context.getBean(ToolSessionFactory.class);
                ToolPolicyBundle bundle = context.getBean(ToolPolicyBundle.class);

                ToolSession.Builder builder = factory.newSession("tenant-act");
                bundle.registerAll(builder, Map.of(
                    "cancel_order", args -> ToolExecutionOutcome.completed(Map.of("cancelled", args.get("orderId")))
                ));
                ToolSession session = builder.build();

                GuardrailException blocked = assertThrows(
                    GuardrailException.class,
                    () -> session.execute("cancel_order", Map.of("orderId", "ord-9"), "req-act-1")
                );
                assertEquals(ViolationCode.APPROVAL_REQUIRED, blocked.violation().code());

                Map<String, Object> summary = endpoint.summary();
                Map<String, Object> approvalSummary = (Map<String, Object>) summary.get("approval");
                assertEquals(1, approvalSummary.get("pendingTicketCount"));
                Map<String, Object> bundleSummary = (Map<String, Object>) summary.get("policyBundle");
                assertEquals(source.toCanonicalDigest(), bundleSummary.get("canonicalDigest"));

                List<Map<String, Object>> pending =
                    (List<Map<String, Object>>) endpoint.section("approvals").get("pendingTickets");
                assertEquals(1, pending.size());
                String approvalId = (String) pending.get(0).get("approvalId");

                Map<String, Object> approved = endpoint.manage("approve", approvalId, "ops-actuator", null, 120L);
                assertEquals("APPROVED", approved.get("status"));

                ToolExecutionOutcome ok = session.execute("cancel_order", Map.of("orderId", "ord-9"), "req-act-1");
                assertEquals(ToolExecutionStatus.COMPLETED, ok.status());
                assertEquals("ord-9", ok.facts().get("cancelled"));

                Map<String, Object> purged = endpoint.manage("purge", null, null, null, null);
                assertEquals(0, purged.get("purgedExecutions"));
            });
    }

    @Test
    void autoConfiguresOpenTelemetryListenerAndJsonlFileAuditSink(@TempDir Path tempDir) throws Exception {
        Path auditFile = tempDir.resolve("spring-audit/events.jsonl");
        io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter exporter =
            io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter.create();
        io.opentelemetry.sdk.trace.SdkTracerProvider tracerProvider =
            io.opentelemetry.sdk.trace.SdkTracerProvider.builder()
                .addSpanProcessor(io.opentelemetry.sdk.trace.export.SimpleSpanProcessor.create(exporter))
                .build();
        io.opentelemetry.api.OpenTelemetry otel = io.opentelemetry.sdk.OpenTelemetrySdk.builder()
            .setTracerProvider(tracerProvider)
            .build();

        try {
            new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(ToolGuardAutoConfiguration.class))
                .withBean(io.opentelemetry.api.OpenTelemetry.class, () -> otel)
                .withPropertyValues(
                    "toolguard.audit.jsonl-file-path=" + auditFile,
                    "toolguard.audit.jsonl-flush-on-write=true",
                    "toolguard.tracing.instrumentation-name=custom.toolguard.test"
                )
                .run(context -> {
                    assertNotNull(context.getBean(OpenTelemetryToolExecutionListener.class));
                    assertNotNull(context.getBean(JsonlFileAuditSink.class));

                    ToolSessionFactory factory = context.getBean(ToolSessionFactory.class);
                    ToolSession session = factory.newSession("tenant-otel")
                        .registerTool(
                            ToolPolicy.builder("read_metrics").maxCalls(2).build(),
                            args -> ToolExecutionOutcome.completed(Map.of("ok", true))
                        )
                        .build();
                    assertEquals(ToolExecutionStatus.COMPLETED, session.execute("read_metrics", Map.of()).status());
                    assertEquals(1, exporter.getFinishedSpanItems().size());
                    assertEquals("toolguard.tool.read_metrics", exporter.getFinishedSpanItems().get(0).getName());
                });

            List<String> lines = java.nio.file.Files.readAllLines(auditFile);
            assertEquals(1, lines.size());
            assertEquals("read_metrics", io.github.msbtff.toolguard.core.CanonicalJson.parseObject(lines.get(0)).get("toolName"));

            new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(ToolGuardAutoConfiguration.class))
                .withBean(io.opentelemetry.api.OpenTelemetry.class, io.opentelemetry.api.OpenTelemetry::noop)
                .withPropertyValues("toolguard.tracing.enabled=false")
                .run(context -> org.junit.jupiter.api.Assertions.assertTrue(
                    context.getBeansOfType(OpenTelemetryToolExecutionListener.class).isEmpty()
                ));
        } finally {
            tracerProvider.close();
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void autoConfiguresToolResultSanitizerFromPropertiesAndRespectsCustomBean() {
        new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ToolGuardAutoConfiguration.class))
            .withPropertyValues(
                "toolguard.result-sanitizer.enabled=true",
                "toolguard.result-sanitizer.redact-default-secrets=true",
                "toolguard.result-sanitizer.extra-redact-keys[0]=internal_secret",
                "toolguard.result-sanitizer.extra-redact-patterns[0]=\\bSSN-\\d{3}-\\d{2}-\\d{4}\\b",
                "toolguard.result-sanitizer.max-string-length=32",
                "toolguard.result-sanitizer.max-collection-items=2"
            )
            .run(context -> {
                ToolResultSanitizer sanitizer = context.getBean(ToolResultSanitizer.class);
                assertNotNull(sanitizer);
                org.junit.jupiter.api.Assertions.assertFalse(sanitizer.isNoop());

                ToolGuardActuatorEndpoint endpoint = context.getBean(ToolGuardActuatorEndpoint.class);
                Map<String, Object> sanitizerSummary = (Map<String, Object>) endpoint.summary().get("resultSanitizer");
                assertEquals(true, sanitizerSummary.get("active"));
                assertEquals(32, sanitizerSummary.get("maxStringLength"));
                assertEquals(2, sanitizerSummary.get("maxCollectionItems"));

                ToolSessionFactory factory = context.getBean(ToolSessionFactory.class);
                ToolSession session = factory.newSession("tenant-san")
                    .registerTool(
                        ToolPolicy.builder("read_secret").maxCalls(2).build(),
                        args -> ToolExecutionOutcome.completed(Map.of(
                            "internal_secret", "top-secret",
                            "note", "id SSN-123-45-6789 " + "z".repeat(40),
                            "list", List.of("a", "b", "c")
                        ))
                    )
                    .build();

                ToolExecutionOutcome out = session.execute("read_secret", Map.of());
                assertEquals("[REDACTED]", out.facts().get("internal_secret"));
                String note = (String) out.facts().get("note");
                org.junit.jupiter.api.Assertions.assertFalse(note.contains("SSN-123-45-6789"));
                assertEquals(32, note.length());
                assertEquals(List.of("a", "b"), out.facts().get("list"));
            });

        ToolResultSanitizer custom = ToolResultSanitizer.builder().redactKey("only_this").build();
        new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ToolGuardAutoConfiguration.class))
            .withBean(ToolResultSanitizer.class, () -> custom)
            .run(context -> {
                assertEquals(custom, context.getBean(ToolResultSanitizer.class));
                ToolSession session = context.getBean(ToolSessionFactory.class)
                    .newSession("tenant-custom-san")
                    .registerTool(
                        ToolPolicy.builder("read_custom").maxCalls(1).build(),
                        args -> ToolExecutionOutcome.completed(Map.of("only_this", "val", "ok", "yes"))
                    )
                    .build();
                ToolExecutionOutcome out = session.execute("read_custom", Map.of());
                assertEquals("[REDACTED]", out.facts().get("only_this"));
                assertEquals("yes", out.facts().get("ok"));
            });
    }
}
