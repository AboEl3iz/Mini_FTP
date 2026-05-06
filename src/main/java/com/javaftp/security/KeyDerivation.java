package com.javaftp.security;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;

/**
 * HKDF (HMAC-based Key Derivation Function) for deriving AES-256 session keys
 * from the ECDH shared secret (PRD §6.5).
 *
 * <p>Implements RFC 5869 HKDF using HMAC-SHA-256.
 * No Bouncy Castle required — uses {@link javax.crypto.Mac} from JCA.
 *
 * <h3>Usage</h3>
 * <pre>
 *   byte[] secret = handshake.computeSharedSecret(peerPubKey);
 *   byte[] sessionKey = KeyDerivation.deriveKey(secret, "JavaFTP", 32);
 *   // sessionKey is a 256-bit AES key
 * </pre>
 */
public final class KeyDerivation {

    private static final String HMAC_ALGO = "HmacSHA256";

    /** Salt to use when none is provided (RFC 5869 §2.2). */
    private static final byte[] DEFAULT_SALT = new byte[32]; // 32 zero bytes

    private KeyDerivation() {}

    /**
     * Derives {@code keyLengthBytes} of keying material from {@code ikm}
     * using HKDF-SHA-256.
     *
     * @param ikm           input key material (ECDH shared secret)
     * @param info          application-specific context string (e.g., "JavaFTP-AES-GCM")
     * @param keyLengthBytes desired output length in bytes (≤ 32 for HKDF-SHA-256)
     * @return derived key bytes
     */
    public static byte[] deriveKey(byte[] ikm, String info, int keyLengthBytes)
            throws GeneralSecurityException {
        // ── Extract ───────────────────────────────────────────────────────
        byte[] prk = hmac(DEFAULT_SALT, ikm);

        // ── Expand ────────────────────────────────────────────────────────
        byte[] infoBytes = info.getBytes(StandardCharsets.UTF_8);
        byte[] t         = new byte[0];
        byte[] okm       = new byte[keyLengthBytes];
        int    generated = 0;
        int    counter   = 1;

        while (generated < keyLengthBytes) {
            byte[] input = concat(t, infoBytes, new byte[]{(byte) counter});
            t = hmac(prk, input);
            int toCopy = Math.min(t.length, keyLengthBytes - generated);
            System.arraycopy(t, 0, okm, generated, toCopy);
            generated += toCopy;
            counter++;
        }
        return okm;
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    private static byte[] hmac(byte[] key, byte[] data) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(HMAC_ALGO);
        mac.init(new SecretKeySpec(key, HMAC_ALGO));
        return mac.doFinal(data);
    }

    private static byte[] concat(byte[]... arrays) {
        int total = 0;
        for (byte[] a : arrays) total += a.length;
        byte[] result = new byte[total];
        int pos = 0;
        for (byte[] a : arrays) {
            System.arraycopy(a, 0, result, pos, a.length);
            pos += a.length;
        }
        return result;
    }
}
