package io.github.msbtff.toolguard.core;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

public final class DenyRules {
    private static final int MAX_DEPTH = 64;

    private DenyRules() {}

    public static DenyRule forbidKeys(Set<String> forbiddenKeys) {
        Objects.requireNonNull(forbiddenKeys, "forbiddenKeys");
        Set<String> normalized = new LinkedHashSet<>();
        for (String key : forbiddenKeys) {
            Objects.requireNonNull(key, "forbiddenKeys element");
            normalized.add(key.trim().toLowerCase(Locale.ROOT));
        }
        Set<String> keys = Set.copyOf(normalized);
        return (toolName, args) -> findForbiddenKey(args, keys, "", 0)
            .map(found -> "Forbidden parameter '" + found + "' is not allowed for tool '" + toolName + "'");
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

    public static DenyRule allowedKeys(Set<String> allowedKeys) {
        Objects.requireNonNull(allowedKeys, "allowedKeys");
        Set<String> allowed = new LinkedHashSet<>();
        for (String key : allowedKeys) {
            Objects.requireNonNull(key, "allowedKeys element");
            allowed.add(key);
        }
        Set<String> immutableAllowed = Set.copyOf(allowed);
        return (toolName, args) -> {
            List<String> unexpected = new ArrayList<>();
            for (String key : args.keySet()) {
                if (key == null || !immutableAllowed.contains(key)) {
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
        };
    }

    public static DenyRule forbidValuePattern(String key, Pattern forbiddenPattern, String reason) {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(forbiddenPattern, "forbiddenPattern");
        Objects.requireNonNull(reason, "reason");
        return (toolName, args) -> {
            Object value = args.get(key);
            if (value != null && forbiddenPattern.matcher(String.valueOf(value)).find()) {
                return Optional.of(reason);
            }
            return Optional.empty();
        };
    }

    public static DenyRule integerRange(String key, long min, long max) {
        Objects.requireNonNull(key, "key");
        BigInteger minBig = BigInteger.valueOf(min);
        BigInteger maxBig = BigInteger.valueOf(max);
        return (toolName, args) -> {
            Object value = args.get(key);
            if (value == null) {
                return Optional.empty();
            }
            BigInteger actual = toExactInteger(value);
            if (actual == null) {
                return Optional.of("Parameter '" + key + "' must be an integer");
            }
            if (actual.compareTo(minBig) < 0 || actual.compareTo(maxBig) > 0) {
                return Optional.of("Parameter '" + key + "' must be within [" + min + ", " + max + "]");
            }
            return Optional.empty();
        };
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
