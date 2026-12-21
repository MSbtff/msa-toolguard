package io.github.msbtff.toolguard.spring.store;

import io.github.msbtff.toolguard.core.ApprovalDecision;
import io.github.msbtff.toolguard.core.ApprovalRequest;
import io.github.msbtff.toolguard.core.ApprovalTicket;
import io.github.msbtff.toolguard.core.ApprovalTicketStatus;
import io.github.msbtff.toolguard.core.AuditLogFormatter;
import io.github.msbtff.toolguard.core.CanonicalJson;
import io.github.msbtff.toolguard.core.ManageableApprovalGate;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;

/**
 * Redis-backed distributed {@link ManageableApprovalGate} using atomic Lua scripts for single-use
 * grant consumption, compare-and-swap ticket transitions, collision-free SHA-256 target keys,
 * and automatic TTL expiration.
 */
public final class RedisApprovalGate implements ManageableApprovalGate {
    public static final String DEFAULT_KEY_PREFIX = "toolguard:approval:";
    private static final Duration TERMINAL_RETENTION = Duration.ofHours(24);
    private static final long MIN_TTL_MS = 1000L;

    @SuppressWarnings("rawtypes")
    private static final DefaultRedisScript<List> CHECK_AND_CONSUME_SCRIPT = new DefaultRedisScript<>(
        "local targetKey = KEYS[1] "
            + "local ticketPrefix = ARGV[1] "
            + "local reqId = ARGV[2] "
            + "local nowMs = tonumber(ARGV[3]) "
            + "local ids = redis.call('SMEMBERS', targetKey) "
            + "local bestApproved = nil "
            + "local bestApprovedKey = nil "
            + "local bestPending = nil "
            + "for _, id in ipairs(ids) do "
            + "  local tKey = ticketPrefix .. id "
            + "  local raw = redis.call('GET', tKey) "
            + "  if not raw then "
            + "    redis.call('SREM', targetKey, id) "
            + "  else "
            + "    local doc = cjson.decode(raw) "
            + "    if doc.expiresAtMs >= nowMs then "
            + "      if reqId ~= '' and doc.status == 'CONSUMED' and doc.consumedRequestId == reqId then "
            + "        local appr = type(doc.approver) == 'string' and doc.approver or '' "
            + "        return {'APPROVED', doc.approvalId, appr} "
            + "      end "
            + "      if doc.status == 'APPROVED' then "
            + "        if bestApproved == nil or doc.createdAtMs < bestApproved.createdAtMs then "
            + "          bestApproved = doc "
            + "          bestApprovedKey = tKey "
            + "        end "
            + "      elseif doc.status == 'PENDING' then "
            + "        if bestPending == nil or doc.createdAtMs < bestPending.createdAtMs then "
            + "          bestPending = doc "
            + "        end "
            + "      end "
            + "    end "
            + "  end "
            + "end "
            + "if bestApproved ~= nil then "
            + "  bestApproved.status = 'CONSUMED' "
            + "  if reqId ~= '' then bestApproved.consumedRequestId = reqId else bestApproved.consumedRequestId = cjson.null end "
            + "  bestApproved.updatedAtMs = nowMs "
            + "  local remTtl = math.max(1000, bestApproved.expiresAtMs - nowMs) "
            + "  redis.call('SET', bestApprovedKey, cjson.encode(bestApproved), 'PX', remTtl) "
            + "  local appr = type(bestApproved.approver) == 'string' and bestApproved.approver or '' "
            + "  return {'APPROVED', bestApproved.approvalId, appr} "
            + "end "
            + "if bestPending ~= nil then "
            + "  return {'PENDING', bestPending.approvalId, ''} "
            + "end "
            + "return {'DENIED', '', ''}",
        List.class
    );

    private static final DefaultRedisScript<String> REQUEST_APPROVAL_SCRIPT = new DefaultRedisScript<>(
        "local targetKey = KEYS[1] "
            + "local pendingKey = KEYS[2] "
            + "local ticketPrefix = ARGV[1] "
            + "local newId = ARGV[2] "
            + "local nowMs = tonumber(ARGV[3]) "
            + "local newDocJson = ARGV[4] "
            + "local storageTtlMs = tonumber(ARGV[5]) "
            + "local targetTtlMs = tonumber(ARGV[6]) "
            + "local ids = redis.call('SMEMBERS', targetKey) "
            + "local bestRaw = nil "
            + "local bestCreated = nil "
            + "for _, id in ipairs(ids) do "
            + "  local raw = redis.call('GET', ticketPrefix .. id) "
            + "  if not raw then "
            + "    redis.call('SREM', targetKey, id) "
            + "  else "
            + "    local doc = cjson.decode(raw) "
            + "    if doc.status == 'PENDING' and doc.expiresAtMs >= nowMs then "
            + "      if bestCreated == nil or doc.createdAtMs < bestCreated then "
            + "        bestCreated = doc.createdAtMs "
            + "        bestRaw = raw "
            + "      end "
            + "    end "
            + "  end "
            + "end "
            + "if bestRaw ~= nil then "
            + "  return 'EXISTING:' .. bestRaw "
            + "end "
            + "redis.call('SET', ticketPrefix .. newId, newDocJson, 'PX', storageTtlMs) "
            + "redis.call('SADD', targetKey, newId) "
            + "local curTtl = redis.call('PTTL', targetKey) "
            + "if curTtl < targetTtlMs then "
            + "  redis.call('PEXPIRE', targetKey, targetTtlMs) "
            + "end "
            + "redis.call('SADD', pendingKey, newId) "
            + "return 'CREATED:' .. newDocJson",
        String.class
    );

    private static final DefaultRedisScript<Long> EXTEND_TTL_IF_LONGER_SCRIPT = new DefaultRedisScript<>(
        "local cur = redis.call('PTTL', KEYS[1]) "
            + "local desired = tonumber(ARGV[1]) "
            + "if cur == -1 or (cur >= 0 and cur < desired) then "
            + "  redis.call('PEXPIRE', KEYS[1], desired) "
            + "  return 1 "
            + "end "
            + "return 0",
        Long.class
    );

    private static final DefaultRedisScript<String> APPROVE_TICKET_SCRIPT = new DefaultRedisScript<>(
        "local raw = redis.call('GET', KEYS[1]) "
            + "if not raw then return 'NOT_FOUND' end "
            + "local doc = cjson.decode(raw) "
            + "local nowMs = tonumber(ARGV[3]) "
            + "local grantTtlMs = tonumber(ARGV[4]) "
            + "if doc.status ~= 'PENDING' then return 'NOT_PENDING:' .. doc.status end "
            + "if doc.expiresAtMs < nowMs then return 'NOT_PENDING:EXPIRED' end "
            + "doc.status = 'APPROVED' "
            + "doc.approver = ARGV[2] "
            + "doc.reason = cjson.null "
            + "doc.updatedAtMs = nowMs "
            + "doc.expiresAtMs = nowMs + grantTtlMs "
            + "local encoded = cjson.encode(doc) "
            + "redis.call('SET', KEYS[1], encoded, 'PX', math.max(1000, grantTtlMs)) "
            + "redis.call('SREM', KEYS[2], ARGV[1]) "
            + "return 'OK:' .. encoded",
        String.class
    );

    private static final DefaultRedisScript<String> REJECT_TICKET_SCRIPT = new DefaultRedisScript<>(
        "local raw = redis.call('GET', KEYS[1]) "
            + "if not raw then return 'NOT_FOUND' end "
            + "local doc = cjson.decode(raw) "
            + "local nowMs = tonumber(ARGV[4]) "
            + "local retainMs = tonumber(ARGV[5]) "
            + "if doc.status ~= 'PENDING' then return 'NOT_PENDING:' .. doc.status end "
            + "if doc.expiresAtMs < nowMs then return 'NOT_PENDING:EXPIRED' end "
            + "doc.status = 'REJECTED' "
            + "doc.approver = ARGV[2] "
            + "doc.reason = ARGV[3] "
            + "doc.updatedAtMs = nowMs "
            + "local encoded = cjson.encode(doc) "
            + "redis.call('SET', KEYS[1], encoded, 'PX', retainMs) "
            + "redis.call('SREM', KEYS[2], ARGV[1]) "
            + "return 'OK:' .. encoded",
        String.class
    );

    private static final DefaultRedisScript<Long> REVOKE_TICKET_SCRIPT = new DefaultRedisScript<>(
        "local raw = redis.call('GET', KEYS[1]) "
            + "if not raw then return 0 end "
            + "local doc = cjson.decode(raw) "
            + "if doc.status == 'REVOKED' or doc.status == 'REJECTED' then return 0 end "
            + "doc.status = 'REVOKED' "
            + "doc.updatedAtMs = tonumber(ARGV[2]) "
            + "redis.call('SET', KEYS[1], cjson.encode(doc), 'PX', tonumber(ARGV[3])) "
            + "redis.call('SREM', KEYS[2], ARGV[1]) "
            + "return 1",
        Long.class
    );

    private final StringRedisTemplate redisTemplate;
    private final String keyPrefix;
    private final Clock clock;
    private final Duration autoPendingTicketTtl;

    public RedisApprovalGate(StringRedisTemplate redisTemplate) {
        this(redisTemplate, DEFAULT_KEY_PREFIX, Clock.systemUTC(), null);
    }

    public RedisApprovalGate(
        StringRedisTemplate redisTemplate,
        String keyPrefix,
        Clock clock,
        Duration autoPendingTicketTtl
    ) {
        this.redisTemplate = Objects.requireNonNull(redisTemplate, "redisTemplate");
        this.keyPrefix = (keyPrefix == null || keyPrefix.isBlank()) ? DEFAULT_KEY_PREFIX : keyPrefix;
        this.clock = Objects.requireNonNull(clock, "clock");
        if (autoPendingTicketTtl != null && (autoPendingTicketTtl.isZero() || autoPendingTicketTtl.isNegative())) {
            throw new IllegalArgumentException("autoPendingTicketTtl must be positive");
        }
        this.autoPendingTicketTtl = autoPendingTicketTtl;
    }

    static String compositeTargetHash(String scopeKey, String toolName, String payloadDigest) {
        String canonical = CanonicalJson.stringify(List.of(scopeKey, toolName, payloadDigest));
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(canonical.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    @Override
    public String grantByDigest(
        String scopeKey,
        String toolName,
        String payloadDigest,
        String approver,
        Duration ttl
    ) {
        Objects.requireNonNull(scopeKey, "scopeKey");
        Objects.requireNonNull(toolName, "toolName");
        Objects.requireNonNull(payloadDigest, "payloadDigest");
        requireNonBlank(approver, "approver");
        requirePositive(ttl, "ttl");

        String approvalId = "apr-" + UUID.randomUUID();
        long nowMs = clock.millis();
        long expiresAtMs = nowMs + ttl.toMillis();
        String json = serializeTicket(
            approvalId,
            scopeKey,
            toolName,
            payloadDigest,
            ApprovalTicketStatus.APPROVED,
            approver,
            null,
            "{}",
            null,
            nowMs,
            nowMs,
            expiresAtMs
        );
        Duration storageTtl = Duration.ofMillis(Math.max(MIN_TTL_MS, ttl.toMillis()));
        redisTemplate.opsForValue().set(ticketKey(approvalId), json, storageTtl);
        String target = targetKey(scopeKey, toolName, payloadDigest);
        redisTemplate.opsForSet().add(target, approvalId);
        extendTargetTtl(target, storageTtl.plus(Duration.ofMinutes(5)));
        return approvalId;
    }

    @Override
    public ApprovalTicket requestApproval(ApprovalRequest request, Duration ticketTtl) {
        Objects.requireNonNull(request, "request");
        requirePositive(ticketTtl, "ticketTtl");

        long nowMs = clock.millis();
        String approvalId = "apr-" + UUID.randomUUID();
        long expiresAtMs = nowMs + ticketTtl.toMillis();
        Map<String, Object> redactedArgs = redactArguments(request.arguments());
        String argsJson = CanonicalJson.stringify(redactedArgs);
        String json = serializeTicket(
            approvalId,
            request.scopeKey(),
            request.toolName(),
            request.payloadDigest(),
            ApprovalTicketStatus.PENDING,
            null,
            null,
            argsJson,
            null,
            nowMs,
            nowMs,
            expiresAtMs
        );
        long storageTtlMs = Math.max(MIN_TTL_MS, ticketTtl.toMillis());
        long targetTtlMs = storageTtlMs + Duration.ofMinutes(5).toMillis();
        String target = targetKey(request.scopeKey(), request.toolName(), request.payloadDigest());
        String response = redisTemplate.execute(
            REQUEST_APPROVAL_SCRIPT,
            List.of(target, pendingSetKey()),
            keyPrefix + "ticket:",
            approvalId,
            String.valueOf(nowMs),
            json,
            String.valueOf(storageTtlMs),
            String.valueOf(targetTtlMs)
        );
        if (response == null) {
            throw new IllegalStateException("Redis requestApproval script returned null");
        }
        Instant now = Instant.ofEpochMilli(nowMs);
        if (response.startsWith("EXISTING:")) {
            return deserializeTicket(response.substring("EXISTING:".length()), now);
        }
        if (response.startsWith("CREATED:")) {
            return deserializeTicket(response.substring("CREATED:".length()), now);
        }
        throw new IllegalStateException("Unexpected Redis requestApproval response: " + response);
    }

    @Override
    public ApprovalTicket approveTicket(String approvalId, String approver, Duration grantTtl) {
        Objects.requireNonNull(approvalId, "approvalId");
        requireNonBlank(approver, "approver");
        requirePositive(grantTtl, "grantTtl");

        long nowMs = clock.millis();
        String result = redisTemplate.execute(
            APPROVE_TICKET_SCRIPT,
            List.of(ticketKey(approvalId), pendingSetKey()),
            approvalId,
            approver,
            String.valueOf(nowMs),
            String.valueOf(grantTtl.toMillis())
        );
        ApprovalTicket ticket = parseScriptTransition(approvalId, result, Instant.ofEpochMilli(nowMs));
        String target = targetKey(ticket.scopeKey(), ticket.toolName(), ticket.payloadDigest());
        extendTargetTtl(target, Duration.ofMillis(Math.max(MIN_TTL_MS, grantTtl.toMillis())).plus(Duration.ofMinutes(5)));
        return ticket;
    }

    @Override
    public ApprovalTicket rejectTicket(String approvalId, String approver, String reason) {
        Objects.requireNonNull(approvalId, "approvalId");
        requireNonBlank(approver, "approver");

        long nowMs = clock.millis();
        String result = redisTemplate.execute(
            REJECT_TICKET_SCRIPT,
            List.of(ticketKey(approvalId), pendingSetKey()),
            approvalId,
            approver,
            reason == null ? "" : reason,
            String.valueOf(nowMs),
            String.valueOf(TERMINAL_RETENTION.toMillis())
        );
        return parseScriptTransition(approvalId, result, Instant.ofEpochMilli(nowMs));
    }

    @Override
    public boolean revoke(String approvalId) {
        Objects.requireNonNull(approvalId, "approvalId");
        Long result = redisTemplate.execute(
            REVOKE_TICKET_SCRIPT,
            List.of(ticketKey(approvalId), pendingSetKey()),
            approvalId,
            String.valueOf(clock.millis()),
            String.valueOf(TERMINAL_RETENTION.toMillis())
        );
        return Long.valueOf(1L).equals(result);
    }

    @Override
    public Optional<ApprovalTicket> findTicket(String approvalId) {
        Objects.requireNonNull(approvalId, "approvalId");
        String raw = redisTemplate.opsForValue().get(ticketKey(approvalId));
        if (raw == null) {
            return Optional.empty();
        }
        return Optional.of(deserializeTicket(raw, clock.instant()));
    }

    @Override
    public List<ApprovalTicket> listPending(String scopeKey) {
        Set<String> pendingIds = redisTemplate.opsForSet().members(pendingSetKey());
        if (pendingIds == null || pendingIds.isEmpty()) {
            return List.of();
        }
        Instant now = clock.instant();
        List<ApprovalTicket> tickets = new ArrayList<>();
        for (String id : pendingIds) {
            String raw = redisTemplate.opsForValue().get(ticketKey(id));
            if (raw == null) {
                redisTemplate.opsForSet().remove(pendingSetKey(), id);
                continue;
            }
            ApprovalTicket ticket = deserializeTicket(raw, now);
            if (ticket.status() != ApprovalTicketStatus.PENDING) {
                redisTemplate.opsForSet().remove(pendingSetKey(), id);
                continue;
            }
            if (scopeKey == null || scopeKey.equals(ticket.scopeKey())) {
                tickets.add(ticket);
            }
        }
        tickets.sort(Comparator.comparing(ApprovalTicket::createdAt));
        return List.copyOf(tickets);
    }

    @Override
    @SuppressWarnings("unchecked")
    public ApprovalDecision check(ApprovalRequest request) {
        Objects.requireNonNull(request, "request");
        long nowMs = clock.millis();
        String target = targetKey(request.scopeKey(), request.toolName(), request.payloadDigest());
        List<Object> outcome = redisTemplate.execute(
            CHECK_AND_CONSUME_SCRIPT,
            List.of(target),
            keyPrefix + "ticket:",
            request.requestId() == null ? "" : request.requestId(),
            String.valueOf(nowMs)
        );
        if (outcome == null || outcome.size() < 3) {
            throw new IllegalStateException("Redis approval check script returned invalid result");
        }
        String kind = String.valueOf(outcome.get(0));
        String approvalId = String.valueOf(outcome.get(1));
        String approver = String.valueOf(outcome.get(2));
        if ("APPROVED".equals(kind)) {
            return ApprovalDecision.approve(approvalId, approver.isBlank() ? null : approver);
        }
        if ("PENDING".equals(kind)) {
            return ApprovalDecision.pendingApproval(
                approvalId,
                "Approval pending for tool '" + request.toolName() + "' (ticket " + approvalId + ")"
            );
        }
        if (autoPendingTicketTtl != null) {
            ApprovalTicket created = requestApproval(request, autoPendingTicketTtl);
            return ApprovalDecision.pendingApproval(
                created.approvalId(),
                "Approval pending for tool '" + request.toolName() + "' (ticket " + created.approvalId() + ")"
            );
        }
        return ApprovalDecision.deny(
            "No valid approval grant for tool '" + request.toolName()
                + "' in scope '" + request.scopeKey()
                + "' with payload digest " + request.payloadDigest()
        );
    }

    private void extendTargetTtl(String targetKey, Duration desiredTtl) {
        redisTemplate.execute(
            EXTEND_TTL_IF_LONGER_SCRIPT,
            List.of(targetKey),
            String.valueOf(Math.max(MIN_TTL_MS, desiredTtl.toMillis()))
        );
    }

    private static String requireNonBlank(String value, String name) {
        Objects.requireNonNull(value, name);
        if (value.isBlank()) {
            throw new IllegalArgumentException(name + " must not be blank");
        }
        return value;
    }

    private ApprovalTicket parseScriptTransition(String approvalId, String result, Instant now) {
        if (result == null || "NOT_FOUND".equals(result)) {
            throw new IllegalArgumentException("Approval ticket not found: " + approvalId);
        }
        if (result.startsWith("NOT_PENDING:")) {
            String status = result.substring("NOT_PENDING:".length());
            throw new IllegalStateException("Approval ticket '" + approvalId + "' is not pending (status=" + status + ")");
        }
        if (!result.startsWith("OK:")) {
            throw new IllegalStateException("Unexpected Redis transition response: " + result);
        }
        return deserializeTicket(result.substring(3), now);
    }

    private String ticketKey(String approvalId) {
        return keyPrefix + "ticket:" + approvalId;
    }

    private String targetKey(String scopeKey, String toolName, String payloadDigest) {
        return keyPrefix + "target:" + compositeTargetHash(scopeKey, toolName, payloadDigest);
    }

    private String pendingSetKey() {
        return keyPrefix + "pending";
    }

    private static String serializeTicket(
        String approvalId,
        String scopeKey,
        String toolName,
        String payloadDigest,
        ApprovalTicketStatus status,
        String approver,
        String reason,
        String argumentsJson,
        String consumedRequestId,
        long createdAtMs,
        long updatedAtMs,
        long expiresAtMs
    ) {
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("approvalId", approvalId);
        doc.put("scopeKey", scopeKey);
        doc.put("toolName", toolName);
        doc.put("payloadDigest", payloadDigest);
        doc.put("status", status.name());
        doc.put("approver", approver);
        doc.put("reason", reason);
        doc.put("argumentsJson", argumentsJson);
        doc.put("consumedRequestId", consumedRequestId);
        doc.put("createdAtMs", createdAtMs);
        doc.put("updatedAtMs", updatedAtMs);
        doc.put("expiresAtMs", expiresAtMs);
        return CanonicalJson.stringify(doc);
    }

    private static ApprovalTicket deserializeTicket(String rawJson, Instant now) {
        Map<String, Object> map = CanonicalJson.parseObject(rawJson);
        ApprovalTicketStatus rawStatus = ApprovalTicketStatus.valueOf(
            Objects.requireNonNull((String) map.get("status"), "status")
        );
        Instant createdAt = Instant.ofEpochMilli(((Number) Objects.requireNonNull(map.get("createdAtMs"), "createdAtMs")).longValue());
        Instant expiresAt = Instant.ofEpochMilli(((Number) Objects.requireNonNull(map.get("expiresAtMs"), "expiresAtMs")).longValue());
        ApprovalTicketStatus effective =
            (rawStatus == ApprovalTicketStatus.PENDING || rawStatus == ApprovalTicketStatus.APPROVED)
                && now.isAfter(expiresAt)
                ? ApprovalTicketStatus.EXPIRED
                : rawStatus;
        String argsJson = (String) map.get("argumentsJson");
        Map<String, Object> arguments = (argsJson == null || argsJson.isBlank())
            ? Map.of()
            : CanonicalJson.parseObject(argsJson);
        return new ApprovalTicket(
            Objects.requireNonNull((String) map.get("approvalId"), "approvalId"),
            Objects.requireNonNull((String) map.get("scopeKey"), "scopeKey"),
            Objects.requireNonNull((String) map.get("toolName"), "toolName"),
            Objects.requireNonNull((String) map.get("payloadDigest"), "payloadDigest"),
            effective,
            (String) map.get("approver"),
            (String) map.get("reason"),
            createdAt,
            expiresAt,
            (String) map.get("consumedRequestId"),
            arguments
        );
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> redactArguments(Map<String, Object> arguments) {
        if (arguments == null || arguments.isEmpty()) {
            return Map.of();
        }
        Object redacted = AuditLogFormatter.defaults().redactValue(arguments);
        return redacted instanceof Map<?, ?> map ? (Map<String, Object>) map : Map.of();
    }

    private static void requirePositive(Duration duration, String name) {
        Objects.requireNonNull(duration, name);
        if (duration.isZero() || duration.isNegative()) {
            throw new IllegalArgumentException(name + " must be positive");
        }
    }
}
