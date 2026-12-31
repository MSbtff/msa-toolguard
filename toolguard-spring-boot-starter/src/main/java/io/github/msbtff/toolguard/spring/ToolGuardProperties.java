package io.github.msbtff.toolguard.spring;

import io.github.msbtff.toolguard.core.AccessLevel;
import io.github.msbtff.toolguard.core.AuditLogFormatter;
import io.github.msbtff.toolguard.core.EnforcementMode;
import io.github.msbtff.toolguard.core.InMemoryToolCircuitBreaker;
import io.github.msbtff.toolguard.core.InMemoryToolRateLimiter;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "toolguard")
public class ToolGuardProperties {
    private boolean enabled = true;
    private int defaultMaxTotalCalls = 50;
    private AccessLevel defaultAccessLevel = AccessLevel.READ_ONLY;
    private EnforcementMode defaultEnforcementMode = EnforcementMode.ENFORCE;
    private Duration defaultSessionTimeout;
    private String policyBundleLocation;
    private StoreProperties store = new StoreProperties();
    private ApprovalProperties approval = new ApprovalProperties();
    private ResilienceProperties resilience = new ResilienceProperties();
    private RetentionProperties retention = new RetentionProperties();
    private AuditProperties audit = new AuditProperties();
    private TracingProperties tracing = new TracingProperties();
    private ResultSanitizerProperties resultSanitizer = new ResultSanitizerProperties();

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public int getDefaultMaxTotalCalls() {
        return defaultMaxTotalCalls;
    }

    public void setDefaultMaxTotalCalls(int defaultMaxTotalCalls) {
        this.defaultMaxTotalCalls = defaultMaxTotalCalls;
    }

    public AccessLevel getDefaultAccessLevel() {
        return defaultAccessLevel;
    }

    public void setDefaultAccessLevel(AccessLevel defaultAccessLevel) {
        this.defaultAccessLevel = defaultAccessLevel;
    }

    public EnforcementMode getDefaultEnforcementMode() {
        return defaultEnforcementMode;
    }

    public void setDefaultEnforcementMode(EnforcementMode defaultEnforcementMode) {
        this.defaultEnforcementMode = defaultEnforcementMode == null ? EnforcementMode.ENFORCE : defaultEnforcementMode;
    }

    public Duration getDefaultSessionTimeout() {
        return defaultSessionTimeout;
    }

    public void setDefaultSessionTimeout(Duration defaultSessionTimeout) {
        this.defaultSessionTimeout = defaultSessionTimeout;
    }

    public String getPolicyBundleLocation() {
        return policyBundleLocation;
    }

    public void setPolicyBundleLocation(String policyBundleLocation) {
        this.policyBundleLocation = policyBundleLocation;
    }

    public StoreProperties getStore() {
        return store;
    }

    public void setStore(StoreProperties store) {
        this.store = store;
    }

    public ApprovalProperties getApproval() {
        return approval;
    }

    public void setApproval(ApprovalProperties approval) {
        this.approval = approval;
    }

    public ResilienceProperties getResilience() {
        return resilience;
    }

    public void setResilience(ResilienceProperties resilience) {
        this.resilience = resilience;
    }

    public RetentionProperties getRetention() {
        return retention;
    }

    public void setRetention(RetentionProperties retention) {
        this.retention = retention;
    }

    public AuditProperties getAudit() {
        return audit;
    }

    public void setAudit(AuditProperties audit) {
        this.audit = audit;
    }

    public TracingProperties getTracing() {
        return tracing;
    }

    public void setTracing(TracingProperties tracing) {
        this.tracing = tracing;
    }

    public ResultSanitizerProperties getResultSanitizer() {
        return resultSanitizer;
    }

    public void setResultSanitizer(ResultSanitizerProperties resultSanitizer) {
        this.resultSanitizer = resultSanitizer;
    }

    public enum StoreType {
        IN_MEMORY,
        JDBC,
        REDIS
    }

    public static class StoreProperties {
        private StoreType type = StoreType.IN_MEMORY;
        private InMemoryProperties inMemory = new InMemoryProperties();
        private JdbcProperties jdbc = new JdbcProperties();
        private RedisProperties redis = new RedisProperties();

        public StoreType getType() {
            return type;
        }

        public void setType(StoreType type) {
            this.type = type;
        }

        public InMemoryProperties getInMemory() {
            return inMemory;
        }

        public void setInMemory(InMemoryProperties inMemory) {
            this.inMemory = inMemory;
        }

        public JdbcProperties getJdbc() {
            return jdbc;
        }

        public void setJdbc(JdbcProperties jdbc) {
            this.jdbc = jdbc;
        }

        public RedisProperties getRedis() {
            return redis;
        }

        public void setRedis(RedisProperties redis) {
            this.redis = redis;
        }
    }

    public static class InMemoryProperties {
        private int maxEntries = 10_000;
        private Duration entryTtl = Duration.ofHours(24);

        public int getMaxEntries() {
            return maxEntries;
        }

        public void setMaxEntries(int maxEntries) {
            this.maxEntries = maxEntries;
        }

        public Duration getEntryTtl() {
            return entryTtl;
        }

        public void setEntryTtl(Duration entryTtl) {
            this.entryTtl = entryTtl;
        }
    }

    public static class JdbcProperties {
        private String tableName = "toolguard_executions";
        private boolean initializeSchema = true;
        private Duration lockTimeout = Duration.ofSeconds(10);

        public String getTableName() {
            return tableName;
        }

        public void setTableName(String tableName) {
            this.tableName = tableName;
        }

        public boolean isInitializeSchema() {
            return initializeSchema;
        }

        public void setInitializeSchema(boolean initializeSchema) {
            this.initializeSchema = initializeSchema;
        }

        public Duration getLockTimeout() {
            return lockTimeout;
        }

        public void setLockTimeout(Duration lockTimeout) {
            this.lockTimeout = lockTimeout;
        }
    }

    public static class RedisProperties {
        private String keyPrefix = "toolguard:exec:";
        private Duration lockTtl = Duration.ofSeconds(30);
        private Duration lockAcquireTimeout = Duration.ofSeconds(10);
        private Duration stateTtl = Duration.ofHours(24);

        public String getKeyPrefix() {
            return keyPrefix;
        }

        public void setKeyPrefix(String keyPrefix) {
            this.keyPrefix = keyPrefix;
        }

        public Duration getLockTtl() {
            return lockTtl;
        }

        public void setLockTtl(Duration lockTtl) {
            this.lockTtl = lockTtl;
        }

        public Duration getLockAcquireTimeout() {
            return lockAcquireTimeout;
        }

        public void setLockAcquireTimeout(Duration lockAcquireTimeout) {
            this.lockAcquireTimeout = lockAcquireTimeout;
        }

        public Duration getStateTtl() {
            return stateTtl;
        }

        public void setStateTtl(Duration stateTtl) {
            this.stateTtl = stateTtl;
        }
    }

    public static class AuditProperties {
        private boolean enabled = true;
        private List<String> redactKeys = new ArrayList<>(AuditLogFormatter.DEFAULT_REDACTED_KEYS);
        private String jsonlFilePath;
        private boolean jsonlFlushOnWrite = true;

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public List<String> getRedactKeys() {
            return redactKeys;
        }

        public void setRedactKeys(List<String> redactKeys) {
            this.redactKeys = redactKeys;
        }

        public String getJsonlFilePath() {
            return jsonlFilePath;
        }

        public void setJsonlFilePath(String jsonlFilePath) {
            this.jsonlFilePath = jsonlFilePath;
        }

        public boolean isJsonlFlushOnWrite() {
            return jsonlFlushOnWrite;
        }

        public void setJsonlFlushOnWrite(boolean jsonlFlushOnWrite) {
            this.jsonlFlushOnWrite = jsonlFlushOnWrite;
        }
    }

    public static class TracingProperties {
        private boolean enabled = true;
        private String instrumentationName = "io.github.msbtff.toolguard";

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public String getInstrumentationName() {
            return instrumentationName;
        }

        public void setInstrumentationName(String instrumentationName) {
            this.instrumentationName = (instrumentationName == null || instrumentationName.isBlank())
                ? "io.github.msbtff.toolguard"
                : instrumentationName;
        }
    }

    public static class ResultSanitizerProperties {
        private boolean enabled = false;
        private boolean redactDefaultSecrets = true;
        private List<String> extraRedactKeys = new ArrayList<>();
        private List<String> extraRedactPatterns = new ArrayList<>();
        private Integer maxStringLength;
        private Integer maxCollectionItems;

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public boolean isRedactDefaultSecrets() {
            return redactDefaultSecrets;
        }

        public void setRedactDefaultSecrets(boolean redactDefaultSecrets) {
            this.redactDefaultSecrets = redactDefaultSecrets;
        }

        public List<String> getExtraRedactKeys() {
            return extraRedactKeys;
        }

        public void setExtraRedactKeys(List<String> extraRedactKeys) {
            this.extraRedactKeys = extraRedactKeys;
        }

        public List<String> getExtraRedactPatterns() {
            return extraRedactPatterns;
        }

        public void setExtraRedactPatterns(List<String> extraRedactPatterns) {
            this.extraRedactPatterns = extraRedactPatterns;
        }

        public Integer getMaxStringLength() {
            return maxStringLength;
        }

        public void setMaxStringLength(Integer maxStringLength) {
            this.maxStringLength = maxStringLength;
        }

        public Integer getMaxCollectionItems() {
            return maxCollectionItems;
        }

        public void setMaxCollectionItems(Integer maxCollectionItems) {
            this.maxCollectionItems = maxCollectionItems;
        }
    }

    public enum ApprovalType {
        DENY_ALL,
        IN_MEMORY,
        JDBC,
        REDIS
    }

    public static class ApprovalProperties {
        private ApprovalType type = ApprovalType.DENY_ALL;
        private Duration autoPendingTicketTtl;
        private ApprovalInMemoryProperties inMemory = new ApprovalInMemoryProperties();
        private ApprovalJdbcProperties jdbc = new ApprovalJdbcProperties();
        private ApprovalRedisProperties redis = new ApprovalRedisProperties();

        public ApprovalType getType() {
            return type;
        }

        public void setType(ApprovalType type) {
            this.type = type;
        }

        public Duration getAutoPendingTicketTtl() {
            return autoPendingTicketTtl;
        }

        public void setAutoPendingTicketTtl(Duration autoPendingTicketTtl) {
            this.autoPendingTicketTtl = autoPendingTicketTtl;
        }

        public ApprovalInMemoryProperties getInMemory() {
            return inMemory;
        }

        public void setInMemory(ApprovalInMemoryProperties inMemory) {
            this.inMemory = inMemory;
        }

        public ApprovalJdbcProperties getJdbc() {
            return jdbc;
        }

        public void setJdbc(ApprovalJdbcProperties jdbc) {
            this.jdbc = jdbc;
        }

        public ApprovalRedisProperties getRedis() {
            return redis;
        }

        public void setRedis(ApprovalRedisProperties redis) {
            this.redis = redis;
        }
    }

    public static class ApprovalInMemoryProperties {
        private int maxGrants = 10_000;

        public int getMaxGrants() {
            return maxGrants;
        }

        public void setMaxGrants(int maxGrants) {
            this.maxGrants = maxGrants;
        }
    }

    public static class ApprovalJdbcProperties {
        private String tableName = "toolguard_approvals";
        private boolean initializeSchema = true;
        private Duration lockTimeout = Duration.ofSeconds(10);

        public String getTableName() {
            return tableName;
        }

        public void setTableName(String tableName) {
            this.tableName = tableName;
        }

        public boolean isInitializeSchema() {
            return initializeSchema;
        }

        public void setInitializeSchema(boolean initializeSchema) {
            this.initializeSchema = initializeSchema;
        }

        public Duration getLockTimeout() {
            return lockTimeout;
        }

        public void setLockTimeout(Duration lockTimeout) {
            this.lockTimeout = lockTimeout;
        }
    }

    public static class ApprovalRedisProperties {
        private String keyPrefix = "toolguard:approval:";

        public String getKeyPrefix() {
            return keyPrefix;
        }

        public void setKeyPrefix(String keyPrefix) {
            this.keyPrefix = keyPrefix;
        }
    }

    public static class RetentionProperties {
        private boolean enabled = false;
        private Duration executionRetention = Duration.ofDays(7);
        private Duration approvalRetention = Duration.ofDays(7);
        private Duration purgeInterval;

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public Duration getExecutionRetention() {
            return executionRetention;
        }

        public void setExecutionRetention(Duration executionRetention) {
            this.executionRetention = executionRetention;
        }

        public Duration getApprovalRetention() {
            return approvalRetention;
        }

        public void setApprovalRetention(Duration approvalRetention) {
            this.approvalRetention = approvalRetention;
        }

        public Duration getPurgeInterval() {
            return purgeInterval;
        }

        public void setPurgeInterval(Duration purgeInterval) {
            this.purgeInterval = purgeInterval;
        }
    }

    public enum ResilienceType {
        IN_MEMORY,
        REDIS
    }

    public static class ResilienceProperties {
        private ResilienceType type = ResilienceType.IN_MEMORY;
        private ResilienceInMemoryProperties inMemory = new ResilienceInMemoryProperties();
        private ResilienceRedisProperties redis = new ResilienceRedisProperties();

        public ResilienceType getType() {
            return type;
        }

        public void setType(ResilienceType type) {
            this.type = type;
        }

        public ResilienceInMemoryProperties getInMemory() {
            return inMemory;
        }

        public void setInMemory(ResilienceInMemoryProperties inMemory) {
            this.inMemory = inMemory;
        }

        public ResilienceRedisProperties getRedis() {
            return redis;
        }

        public void setRedis(ResilienceRedisProperties redis) {
            this.redis = redis;
        }
    }

    public static class ResilienceInMemoryProperties {
        private int maxBuckets = InMemoryToolRateLimiter.DEFAULT_MAX_BUCKETS;
        private int maxCircuits = InMemoryToolCircuitBreaker.DEFAULT_MAX_CIRCUITS;

        public int getMaxBuckets() {
            return maxBuckets;
        }

        public void setMaxBuckets(int maxBuckets) {
            this.maxBuckets = maxBuckets;
        }

        public int getMaxCircuits() {
            return maxCircuits;
        }

        public void setMaxCircuits(int maxCircuits) {
            this.maxCircuits = maxCircuits;
        }
    }

    public static class ResilienceRedisProperties {
        private String rateLimiterKeyPrefix = "toolguard:rl:";
        private String circuitBreakerKeyPrefix = "toolguard:cb:";
        private Duration probeLeaseTimeout = Duration.ofSeconds(30);
        private Duration circuitStateTtl = Duration.ofHours(24);

        public String getRateLimiterKeyPrefix() {
            return rateLimiterKeyPrefix;
        }

        public void setRateLimiterKeyPrefix(String rateLimiterKeyPrefix) {
            this.rateLimiterKeyPrefix = rateLimiterKeyPrefix;
        }

        public String getCircuitBreakerKeyPrefix() {
            return circuitBreakerKeyPrefix;
        }

        public void setCircuitBreakerKeyPrefix(String circuitBreakerKeyPrefix) {
            this.circuitBreakerKeyPrefix = circuitBreakerKeyPrefix;
        }

        public Duration getProbeLeaseTimeout() {
            return probeLeaseTimeout;
        }

        public void setProbeLeaseTimeout(Duration probeLeaseTimeout) {
            this.probeLeaseTimeout = probeLeaseTimeout;
        }

        public Duration getCircuitStateTtl() {
            return circuitStateTtl;
        }

        public void setCircuitStateTtl(Duration circuitStateTtl) {
            this.circuitStateTtl = circuitStateTtl;
        }
    }
}
