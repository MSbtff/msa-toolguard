package io.github.msbtff.toolguard.core;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Contract-serializable {@link DenyRule} variants matching {@code contracts/tool-policy-v1.schema.json}.
 */
public sealed interface DeclarativeDenyRule extends DenyRule
    permits DeclarativeDenyRule.ForbidKeys,
        DeclarativeDenyRule.AllowedKeys,
        DeclarativeDenyRule.IntegerRange,
        DeclarativeDenyRule.ForbidValuePattern {

    int MAX_DEPTH = 64;

    Map<String, Object> toContractMap();

    static DeclarativeDenyRule fromContractMap(Map<String, Object> payload) {
        Objects.requireNonNull(payload, "payload");
        String type = requireNonBlankString(payload, "type");
        return switch (type) {
            case "FORBID_KEYS" -> {
                rejectUnexpectedKeys(payload, Set.of("type", "keys"));
                yield new ForbidKeys(requireStringSet(payload, "keys"));
            }
            case "ALLOWED_KEYS" -> {
                rejectUnexpectedKeys(payload, Set.of("type", "keys"));
                yield new AllowedKeys(requireStringSet(payload, "keys"));
            }
            case "INTEGER_RANGE" -> {
                rejectUnexpectedKeys(payload, Set.of("type", "key", "min", "max"));
                yield new IntegerRange(
                    requireNonBlankString(payload, "key"),
                    requireLong(payload, "min"),
                    requireLong(payload, "max")
                );
            }
            case "FORBID_VALUE_PATTERN" -> {
                rejectUnexpectedKeys(payload, Set.of("type", "key", "pattern", "reason"));
                yield new ForbidValuePattern(
                    requireNonBlankString(payload, "key"),
                    requireNonBlankString(payload, "pattern"),
                    requireNonBlankString(payload, "reason")
                );
            }
            default -> throw new IllegalArgumentException("Unsupported denyRule type '" + type + "'");
        };
    }

    record ForbidKeys(Set<String> keys) implements DeclarativeDenyRule {
        public ForbidKeys {
            Objects.requireNonNull(keys, "forbiddenKeys");
            TreeSet<String> sorted = new TreeSet<>();
            for (String key : keys) {
                if (key == null || key.isBlank()) {
                    throw new IllegalArgumentException("forbiddenKeys elements must not be blank");
                }
                sorted.add(key.trim().toLowerCase(Locale.ROOT));
            }
            keys = Collections.unmodifiableSet(new LinkedHashSet<>(sorted));
        }

        @Override
        public Optional<String> denyReason(String toolName, Map<String, Object> arguments) {
            return findForbiddenKey(arguments, keys, "", 0)
                .map(found -> "Forbidden parameter '" + found + "' is not allowed for tool '" + toolName + "'");
        }

        @Override
        public Map<String, Object> toContractMap() {
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("type", "FORBID_KEYS");
            map.put("keys", List.copyOf(keys));
            return Collections.unmodifiableMap(map);
        }

        private static Optional<String> findForbiddenKey(Object value, Set<String> keys, String prefix, int depth) {
            if (value == null || depth > MAX_DEPTH) {
                return Optional.empty();
            }
            if (value instanceof Map<?, ?> map) {
                for (Map.Entry<?, ?> entry : map.entrySet()) {
                    if (entry.getKey() == null) {
                        continue;
                    }
                    String rawKey = String.valueOf(entry.getKey());
                    String path = prefix.isEmpty() ? rawKey : prefix + "." + rawKey;
                    if (keys.contains(rawKey.trim().toLowerCase(Locale.ROOT))) {
                        return Optional.of(path);
                    }
                    Optional<String> nested = findForbiddenKey(entry.getValue(), keys, path, depth + 1);
                    if (nested.isPresent()) {
                        return nested;
                    }
                }
                return Optional.empty();
            }
            if (value instanceof Collection<?> collection) {
                int idx = 0;
                for (Object item : collection) {
                    Optional<String> nested = findForbiddenKey(item, keys, prefix + "[" + idx + "]", depth + 1);
                    if (nested.isPresent()) {
                        return nested;
                    }
                    idx++;
                }
                return Optional.empty();
            }
            if (value instanceof Object[] array) {
                for (int idx = 0; idx < array.length; idx++) {
                    Optional<String> nested = findForbiddenKey(array[idx], keys, prefix + "[" + idx + "]", depth + 1);
                    if (nested.isPresent()) {
                        return nested;
                    }
                }
            }
            return Optional.empty();
        }
    }

    record AllowedKeys(Set<String> keys) implements DeclarativeDenyRule {
        public AllowedKeys {
            Objects.requireNonNull(keys, "allowedKeys");
            TreeSet<String> sorted = new TreeSet<>();
            for (String key : keys) {
                if (key == null || key.isBlank()) {
                    throw new IllegalArgumentException("allowedKeys elements must not be blank");
                }
                sorted.add(key);
            }
            keys = Collections.unmodifiableSet(new LinkedHashSet<>(sorted));
        }

        @Override
        public Optional<String> denyReason(String toolName, Map<String, Object> arguments) {
            List<String> unexpected = new ArrayList<>();
            for (String key : arguments.keySet()) {
                if (key == null || !keys.contains(key)) {
                    unexpected.add(String.valueOf(key));
                }
            }
            if (unexpected.isEmpty()) {
                return Optional.empty();
            }
            Collections.sort(unexpected);
            return Optional.of(
                "Unexpected parameter(s) " + String.join(", ", unexpected) + " for tool '" + toolName + "'"
            );
        }

        @Override
        public Map<String, Object> toContractMap() {
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("type", "ALLOWED_KEYS");
            map.put("keys", List.copyOf(keys));
            return Collections.unmodifiableMap(map);
        }
    }

    record IntegerRange(String key, long min, long max) implements DeclarativeDenyRule {
        public IntegerRange {
            if (key == null || key.isBlank()) {
                throw new IllegalArgumentException("integerRange key must not be blank");
            }
            if (min > max) {
                throw new IllegalArgumentException("integerRange min must be <= max");
            }
        }

        @Override
        public Optional<String> denyReason(String toolName, Map<String, Object> arguments) {
            Object value = arguments.get(key);
            if (value == null) {
                return Optional.empty();
            }
            BigInteger actual = toExactInteger(value);
            if (actual == null) {
                return Optional.of("Parameter '" + key + "' must be an integer");
            }
            if (actual.compareTo(BigInteger.valueOf(min)) < 0 || actual.compareTo(BigInteger.valueOf(max)) > 0) {
                return Optional.of("Parameter '" + key + "' must be within [" + min + ", " + max + "]");
            }
            return Optional.empty();
        }

        @Override
        public Map<String, Object> toContractMap() {
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("type", "INTEGER_RANGE");
            map.put("key", key);
            map.put("min", min);
            map.put("max", max);
            return Collections.unmodifiableMap(map);
        }

        private static BigInteger toExactInteger(Object value) {
            if (value instanceof Byte || value instanceof Short || value instanceof Integer || value instanceof Long) {
                return BigInteger.valueOf(((Number) value).longValue());
            }
            if (value instanceof BigInteger bigInteger) {
                return bigInteger;
            }
            if (value instanceof BigDecimal bigDecimal) {
                BigDecimal stripped = bigDecimal.stripTrailingZeros();
                if (stripped.scale() <= 0) {
                    return stripped.toBigIntegerExact();
                }
            }
            return null;
        }
    }

    final class ForbidValuePattern implements DeclarativeDenyRule {
        private final String key;
        private final Pattern compiledPattern;
        private final String reason;

        public ForbidValuePattern(String key, String pattern, String reason) {
            this(key, compileOrThrow(pattern), reason);
        }

        public ForbidValuePattern(String key, Pattern compiledPattern, String reason) {
            if (key == null || key.isBlank()) {
                throw new IllegalArgumentException("forbidValuePattern key must not be blank");
            }
            Objects.requireNonNull(compiledPattern, "forbiddenPattern");
            if (compiledPattern.pattern().isBlank()) {
                throw new IllegalArgumentException("forbidValuePattern pattern must not be blank");
            }
            if (reason == null || reason.isBlank()) {
                throw new IllegalArgumentException("forbidValuePattern reason must not be blank");
            }
            this.key = key;
            this.compiledPattern = compiledPattern;
            this.reason = reason;
        }

        public String key() {
            return key;
        }

        public String pattern() {
            return compiledPattern.pattern();
        }

        public Pattern compiledPattern() {
            return compiledPattern;
        }

        public String reason() {
            return reason;
        }

        @Override
        public Optional<String> denyReason(String toolName, Map<String, Object> arguments) {
            Object value = arguments.get(key);
            if (value != null && compiledPattern.matcher(String.valueOf(value)).find()) {
                return Optional.of(reason);
            }
            return Optional.empty();
        }

        @Override
        public Map<String, Object> toContractMap() {
            int baselineFlags = Pattern.compile(compiledPattern.pattern()).flags();
            if (compiledPattern.flags() != baselineFlags) {
                throw new IllegalStateException(
                    "Cannot serialize Pattern with external regex flags; embed portable inline flags such as '(?i)'"
                );
            }
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("type", "FORBID_VALUE_PATTERN");
            map.put("key", key);
            map.put("pattern", compiledPattern.pattern());
            map.put("reason", reason);
            return Collections.unmodifiableMap(map);
        }

        @Override
        public boolean equals(Object other) {
            if (this == other) {
                return true;
            }
            if (!(other instanceof ForbidValuePattern that)) {
                return false;
            }
            return key.equals(that.key)
                && compiledPattern.pattern().equals(that.compiledPattern.pattern())
                && compiledPattern.flags() == that.compiledPattern.flags()
                && reason.equals(that.reason);
        }

        @Override
        public int hashCode() {
            return Objects.hash(key, compiledPattern.pattern(), compiledPattern.flags(), reason);
        }

        @Override
        public String toString() {
            return "ForbidValuePattern[key=" + key + ", pattern=" + compiledPattern.pattern() + ", reason=" + reason + "]";
        }

        private static Pattern compileOrThrow(String pattern) {
            if (pattern == null || pattern.isBlank()) {
                throw new IllegalArgumentException("forbidValuePattern pattern must not be blank");
            }
            try {
                return Pattern.compile(pattern);
            } catch (PatternSyntaxException e) {
                throw new IllegalArgumentException("Invalid regex pattern '" + pattern + "': " + e.getMessage(), e);
            }
        }
    }

    private static void rejectUnexpectedKeys(Map<String, Object> payload, Set<String> allowed) {
        for (String key : payload.keySet()) {
            if (!allowed.contains(key)) {
                throw new IllegalArgumentException("Unexpected field '" + key + "' in denyRule");
            }
        }
    }

    private static String requireNonBlankString(Map<String, Object> payload, String key) {
        Object value = payload.get(key);
        if (!(value instanceof String str) || str.isBlank()) {
            throw new IllegalArgumentException("Missing or invalid string field '" + key + "' in denyRule");
        }
        return str;
    }

    private static Set<String> requireStringSet(Map<String, Object> payload, String key) {
        Object value = payload.get(key);
        if (!(value instanceof List<?> list)) {
            throw new IllegalArgumentException("Field '" + key + "' in denyRule must be a list of strings");
        }
        Set<String> items = new LinkedHashSet<>();
        for (Object elem : list) {
            if (!(elem instanceof String str) || str.isBlank()) {
                throw new IllegalArgumentException("Field '" + key + "' in denyRule must contain non-blank strings");
            }
            items.add(str);
        }
        return items;
    }

    private static long requireLong(Map<String, Object> payload, String key) {
        Object value = payload.get(key);
        if (!(value instanceof Number number) || value instanceof Double || value instanceof Float) {
            throw new IllegalArgumentException("Field '" + key + "' in denyRule must be an integer");
        }
        return number.longValue();
    }
}
