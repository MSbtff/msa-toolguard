package io.github.msbtff.toolguard.spring;

import io.github.msbtff.toolguard.core.ApprovalGate;
import io.github.msbtff.toolguard.core.AuditLogFormatter;
import io.github.msbtff.toolguard.core.InMemoryApprovalGate;
import io.github.msbtff.toolguard.core.InMemoryToolCircuitBreaker;
import io.github.msbtff.toolguard.core.InMemoryToolExecutionStore;
import io.github.msbtff.toolguard.core.InMemoryToolRateLimiter;
import io.github.msbtff.toolguard.core.JsonlFileAuditSink;
import io.github.msbtff.toolguard.core.ToolCircuitBreaker;
import io.github.msbtff.toolguard.core.ToolExecutionListener;
import io.github.msbtff.toolguard.core.ToolExecutionStore;
import io.github.msbtff.toolguard.core.ToolPolicyBundle;
import io.github.msbtff.toolguard.core.ToolRateLimiter;
import io.github.msbtff.toolguard.core.ToolResultSanitizer;
import io.github.msbtff.toolguard.spring.store.JdbcApprovalGate;
import io.github.msbtff.toolguard.spring.store.JdbcToolExecutionStore;
import io.github.msbtff.toolguard.spring.store.RedisApprovalGate;
import io.github.msbtff.toolguard.spring.store.RedisToolCircuitBreaker;
import io.github.msbtff.toolguard.spring.store.RedisToolExecutionStore;
import io.github.msbtff.toolguard.spring.store.RedisToolRateLimiter;
import io.micrometer.core.instrument.MeterRegistry;
import io.opentelemetry.api.OpenTelemetry;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import javax.sql.DataSource;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;
import org.springframework.data.redis.core.StringRedisTemplate;

@AutoConfiguration(afterName = {
    "org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration",
    "org.springframework.boot.autoconfigure.jdbc.DataSourceAutoConfiguration",
    "org.springframework.boot.data.redis.autoconfigure.DataRedisAutoConfiguration",
    "org.springframework.boot.autoconfigure.data.redis.RedisAutoConfiguration",
    "org.springframework.boot.micrometer.metrics.autoconfigure.MetricsAutoConfiguration",
    "org.springframework.boot.micrometer.metrics.autoconfigure.CompositeMeterRegistryAutoConfiguration",
    "org.springframework.boot.micrometer.metrics.autoconfigure.export.simple.SimpleMetricsExportAutoConfiguration",
    "org.springframework.boot.micrometer.metrics.autoconfigure.export.prometheus.PrometheusMetricsExportAutoConfiguration",
    "org.springframework.boot.actuate.autoconfigure.metrics.MetricsAutoConfiguration",
    "org.springframework.boot.actuate.autoconfigure.metrics.CompositeMeterRegistryAutoConfiguration",
    "org.springframework.boot.actuate.autoconfigure.tracing.OpenTelemetryTracingAutoConfiguration",
    "org.springframework.boot.opentelemetry.autoconfigure.OpenTelemetryAutoConfiguration"
})
@EnableConfigurationProperties(ToolGuardProperties.class)
@ConditionalOnProperty(prefix = "toolguard", name = "enabled", havingValue = "true", matchIfMissing = true)
public class ToolGuardAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public AuditLogFormatter auditLogFormatter(ToolGuardProperties properties) {
        return new AuditLogFormatter(properties.getAudit().getRedactKeys());
    }

    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "toolguard", name = "policy-bundle-location")
    public ToolPolicyBundle toolPolicyBundle(ToolGuardProperties properties, ResourceLoader resourceLoader)
        throws IOException {
        String location = properties.getPolicyBundleLocation();
        if (location == null || location.isBlank()) {
            throw new IllegalStateException("toolguard.policy-bundle-location must not be blank");
        }
        Resource resource = resourceLoader.getResource(location);
        if (!resource.exists()) {
            throw new IllegalStateException("ToolGuard policy bundle resource does not exist: " + location);
        }
        try (InputStream in = resource.getInputStream()) {
            return ToolPolicyBundle.fromContractJson(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        }
    }

    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "toolguard.result-sanitizer", name = "enabled", havingValue = "true")
    public ToolResultSanitizer toolResultSanitizer(ToolGuardProperties properties) {
        ToolGuardProperties.ResultSanitizerProperties cfg = properties.getResultSanitizer();
        ToolResultSanitizer.Builder builder = ToolResultSanitizer.builder();
        if (cfg.isRedactDefaultSecrets()) {
            builder.redactDefaultSecrets();
        }
        if (cfg.getExtraRedactKeys() != null && !cfg.getExtraRedactKeys().isEmpty()) {
            builder.redactKeys(cfg.getExtraRedactKeys());
        }
        if (cfg.getExtraRedactPatterns() != null) {
            for (String regex : cfg.getExtraRedactPatterns()) {
                builder.redactPattern(regex);
            }
        }
        if (cfg.getMaxStringLength() != null) {
            builder.maxStringLength(cfg.getMaxStringLength());
        }
        if (cfg.getMaxCollectionItems() != null) {
            builder.maxCollectionItems(cfg.getMaxCollectionItems());
        }
        return builder.build();
    }

    @Bean
    @ConditionalOnMissingBean
    public ToolSessionFactory toolSessionFactory(
        ToolGuardProperties properties,
        ToolExecutionStore executionStore,
        ObjectProvider<ToolExecutionListener> listeners,
        ObjectProvider<ApprovalGate> approvalGate,
        ToolRateLimiter rateLimiter,
        ToolCircuitBreaker circuitBreaker,
        ObjectProvider<ToolResultSanitizer> resultSanitizer
    ) {
        return new ToolSessionFactory(
            properties,
            executionStore,
            listeners.orderedStream().toList(),
            approvalGate.getIfAvailable(() -> ApprovalGate.DENY_ALL),
            rateLimiter,
            circuitBreaker,
            resultSanitizer.getIfAvailable(() -> ToolResultSanitizer.NOOP)
        );
    }

    @Bean(destroyMethod = "close")
    @ConditionalOnMissingBean
    public ToolGuardRetentionCleaner toolGuardRetentionCleaner(
        ToolGuardProperties properties,
        ToolExecutionStore executionStore,
        ObjectProvider<ApprovalGate> approvalGate
    ) {
        ToolGuardProperties.RetentionProperties retention = properties.getRetention();
        ToolGuardRetentionCleaner cleaner = new ToolGuardRetentionCleaner(
            executionStore,
            approvalGate.getIfAvailable(),
            retention.getExecutionRetention(),
            retention.getApprovalRetention()
        );
        if (retention.isEnabled() && retention.getPurgeInterval() != null) {
            cleaner.start(retention.getPurgeInterval());
        }
        return cleaner;
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = "toolguard.store", name = "type", havingValue = "in-memory", matchIfMissing = true)
    static class InMemoryStoreConfiguration {
        @Bean
        @ConditionalOnMissingBean(ToolExecutionStore.class)
        public ToolExecutionStore inMemoryToolExecutionStore(ToolGuardProperties properties) {
            ToolGuardProperties.InMemoryProperties inMemory = properties.getStore().getInMemory();
            return new InMemoryToolExecutionStore(
                inMemory.getMaxEntries(),
                inMemory.getEntryTtl(),
                Clock.systemUTC()
            );
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(DataSource.class)
    @ConditionalOnProperty(prefix = "toolguard.store", name = "type", havingValue = "jdbc")
    static class JdbcStoreConfiguration {
        @Bean
        @ConditionalOnBean(DataSource.class)
        @ConditionalOnMissingBean(ToolExecutionStore.class)
        public ToolExecutionStore jdbcToolExecutionStore(DataSource dataSource, ToolGuardProperties properties) {
            ToolGuardProperties.JdbcProperties jdbc = properties.getStore().getJdbc();
            return new JdbcToolExecutionStore(
                dataSource,
                jdbc.getTableName(),
                Clock.systemUTC(),
                jdbc.isInitializeSchema(),
                jdbc.getLockTimeout()
            );
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.data.redis.core.StringRedisTemplate")
    @ConditionalOnProperty(prefix = "toolguard.store", name = "type", havingValue = "redis")
    static class RedisStoreConfiguration {
        @Bean
        @ConditionalOnBean(StringRedisTemplate.class)
        @ConditionalOnMissingBean(ToolExecutionStore.class)
        public ToolExecutionStore redisToolExecutionStore(
            StringRedisTemplate redisTemplate,
            ToolGuardProperties properties
        ) {
            ToolGuardProperties.RedisProperties redis = properties.getStore().getRedis();
            return new RedisToolExecutionStore(
                redisTemplate,
                redis.getKeyPrefix(),
                redis.getLockTtl(),
                redis.getLockAcquireTimeout(),
                redis.getStateTtl()
            );
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.slf4j.Logger")
    @ConditionalOnProperty(prefix = "toolguard.audit", name = "enabled", havingValue = "true", matchIfMissing = true)
    static class AuditLoggingConfiguration {
        @Bean
        @ConditionalOnMissingBean(Slf4jAuditToolExecutionListener.class)
        public Slf4jAuditToolExecutionListener slf4jAuditToolExecutionListener(AuditLogFormatter formatter) {
            return new Slf4jAuditToolExecutionListener(formatter);
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "io.micrometer.core.instrument.MeterRegistry")
    static class MicrometerConfiguration {
        @Bean
        @ConditionalOnBean(MeterRegistry.class)
        @ConditionalOnMissingBean(MicrometerToolExecutionListener.class)
        public MicrometerToolExecutionListener micrometerToolExecutionListener(MeterRegistry meterRegistry) {
            return new MicrometerToolExecutionListener(meterRegistry);
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = "toolguard.audit", name = "jsonl-file-path")
    static class JsonlAuditFileConfiguration {
        @Bean(destroyMethod = "close")
        @ConditionalOnMissingBean(JsonlFileAuditSink.class)
        public JsonlFileAuditSink jsonlFileAuditSink(ToolGuardProperties properties, AuditLogFormatter formatter) {
            ToolGuardProperties.AuditProperties audit = properties.getAudit();
            String path = audit.getJsonlFilePath();
            if (path == null || path.isBlank()) {
                throw new IllegalStateException("toolguard.audit.jsonl-file-path must not be blank");
            }
            return new JsonlFileAuditSink(Path.of(path), formatter, Clock.systemUTC(), audit.isJsonlFlushOnWrite());
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "io.opentelemetry.api.OpenTelemetry")
    @ConditionalOnProperty(prefix = "toolguard.tracing", name = "enabled", havingValue = "true", matchIfMissing = true)
    static class OpenTelemetryConfiguration {
        @Bean
        @ConditionalOnBean(OpenTelemetry.class)
        @ConditionalOnMissingBean(OpenTelemetryToolExecutionListener.class)
        public OpenTelemetryToolExecutionListener openTelemetryToolExecutionListener(
            OpenTelemetry openTelemetry,
            ToolGuardProperties properties
        ) {
            return new OpenTelemetryToolExecutionListener(
                openTelemetry.getTracer(properties.getTracing().getInstrumentationName())
            );
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = "toolguard.approval", name = "type", havingValue = "in-memory")
    static class InMemoryApprovalConfiguration {
        @Bean
        @ConditionalOnMissingBean(ApprovalGate.class)
        public ApprovalGate inMemoryApprovalGate(ToolGuardProperties properties) {
            ToolGuardProperties.ApprovalProperties approval = properties.getApproval();
            return new InMemoryApprovalGate(
                approval.getInMemory().getMaxGrants(),
                approval.getAutoPendingTicketTtl(),
                Clock.systemUTC()
            );
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(DataSource.class)
    @ConditionalOnProperty(prefix = "toolguard.approval", name = "type", havingValue = "jdbc")
    static class JdbcApprovalConfiguration {
        @Bean
        @ConditionalOnBean(DataSource.class)
        @ConditionalOnMissingBean(ApprovalGate.class)
        public ApprovalGate jdbcApprovalGate(DataSource dataSource, ToolGuardProperties properties) {
            ToolGuardProperties.ApprovalProperties approval = properties.getApproval();
            ToolGuardProperties.ApprovalJdbcProperties jdbc = approval.getJdbc();
            return new JdbcApprovalGate(
                dataSource,
                jdbc.getTableName(),
                Clock.systemUTC(),
                jdbc.isInitializeSchema(),
                jdbc.getLockTimeout(),
                approval.getAutoPendingTicketTtl()
            );
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.data.redis.core.StringRedisTemplate")
    @ConditionalOnProperty(prefix = "toolguard.approval", name = "type", havingValue = "redis")
    static class RedisApprovalConfiguration {
        @Bean
        @ConditionalOnBean(StringRedisTemplate.class)
        @ConditionalOnMissingBean(ApprovalGate.class)
        public ApprovalGate redisApprovalGate(
            StringRedisTemplate redisTemplate,
            ToolGuardProperties properties
        ) {
            ToolGuardProperties.ApprovalProperties approval = properties.getApproval();
            return new RedisApprovalGate(
                redisTemplate,
                approval.getRedis().getKeyPrefix(),
                Clock.systemUTC(),
                approval.getAutoPendingTicketTtl()
            );
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = "toolguard.resilience", name = "type", havingValue = "in-memory", matchIfMissing = true)
    static class InMemoryResilienceConfiguration {
        @Bean
        @ConditionalOnMissingBean(ToolRateLimiter.class)
        public ToolRateLimiter inMemoryToolRateLimiter(ToolGuardProperties properties) {
            return new InMemoryToolRateLimiter(
                properties.getResilience().getInMemory().getMaxBuckets(),
                Clock.systemUTC()
            );
        }

        @Bean
        @ConditionalOnMissingBean(ToolCircuitBreaker.class)
        public ToolCircuitBreaker inMemoryToolCircuitBreaker(ToolGuardProperties properties) {
            return new InMemoryToolCircuitBreaker(
                properties.getResilience().getInMemory().getMaxCircuits(),
                Clock.systemUTC()
            );
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.data.redis.core.StringRedisTemplate")
    @ConditionalOnProperty(prefix = "toolguard.resilience", name = "type", havingValue = "redis")
    static class RedisResilienceConfiguration {
        @Bean
        @ConditionalOnBean(StringRedisTemplate.class)
        @ConditionalOnMissingBean(ToolRateLimiter.class)
        public ToolRateLimiter redisToolRateLimiter(
            StringRedisTemplate redisTemplate,
            ToolGuardProperties properties
        ) {
            return new RedisToolRateLimiter(
                redisTemplate,
                properties.getResilience().getRedis().getRateLimiterKeyPrefix(),
                Clock.systemUTC()
            );
        }

        @Bean
        @ConditionalOnBean(StringRedisTemplate.class)
        @ConditionalOnMissingBean(ToolCircuitBreaker.class)
        public ToolCircuitBreaker redisToolCircuitBreaker(
            StringRedisTemplate redisTemplate,
            ToolGuardProperties properties
        ) {
            ToolGuardProperties.ResilienceRedisProperties redis = properties.getResilience().getRedis();
            return new RedisToolCircuitBreaker(
                redisTemplate,
                redis.getCircuitBreakerKeyPrefix(),
                redis.getProbeLeaseTimeout(),
                redis.getCircuitStateTtl(),
                Clock.systemUTC()
            );
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.boot.actuate.endpoint.annotation.Endpoint")
    static class ActuatorConfiguration {
        @Bean
        @ConditionalOnMissingBean(ToolGuardActuatorEndpoint.class)
        public ToolGuardActuatorEndpoint toolGuardActuatorEndpoint(
            ToolGuardProperties properties,
            ToolExecutionStore executionStore,
            ObjectProvider<ApprovalGate> approvalGate,
            ToolRateLimiter rateLimiter,
            ToolCircuitBreaker circuitBreaker,
            ToolGuardRetentionCleaner retentionCleaner,
            ObjectProvider<ToolPolicyBundle> policyBundle,
            ObjectProvider<ToolResultSanitizer> resultSanitizer
        ) {
            return new ToolGuardActuatorEndpoint(
                properties,
                executionStore,
                approvalGate.getIfAvailable(() -> ApprovalGate.DENY_ALL),
                rateLimiter,
                circuitBreaker,
                retentionCleaner,
                policyBundle.getIfAvailable(),
                resultSanitizer.getIfAvailable(() -> ToolResultSanitizer.NOOP)
            );
        }
    }
}
