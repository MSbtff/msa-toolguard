package io.github.msbtff.toolguard.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Deterministic SHA-256 canonical JSON digest utility shared across policies, approvals, and stores.
 */
public final class CanonicalDigest {
    private CanonicalDigest() {}

    public static String sha256(Object value) {
        String canonical = CanonicalJson.stringifySorted(value);
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(canonical.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
