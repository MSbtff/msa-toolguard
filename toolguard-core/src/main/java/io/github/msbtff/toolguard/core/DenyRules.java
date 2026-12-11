package io.github.msbtff.toolguard.core;

import java.util.Set;
import java.util.regex.Pattern;

public final class DenyRules {
    private DenyRules() {}

    public static DenyRule forbidKeys(Set<String> forbiddenKeys) {
        return new DeclarativeDenyRule.ForbidKeys(forbiddenKeys);
    }

    public static DenyRule allowedKeys(Set<String> allowedKeys) {
        return new DeclarativeDenyRule.AllowedKeys(allowedKeys);
    }

    public static DenyRule forbidValuePattern(String key, Pattern forbiddenPattern, String reason) {
        return new DeclarativeDenyRule.ForbidValuePattern(key, forbiddenPattern, reason);
    }

    public static DenyRule forbidValuePattern(String key, String pattern, String reason) {
        return new DeclarativeDenyRule.ForbidValuePattern(key, pattern, reason);
    }

    public static DenyRule integerRange(String key, long min, long max) {
        return new DeclarativeDenyRule.IntegerRange(key, min, max);
    }
}
