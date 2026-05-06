package com.javaftp.integrity;

import java.io.IOException;
import java.io.InputStream;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.zip.CRC32;

/**
 * Checksum utilities for JavaFTP's two-level integrity verification:
 *
 * <ul>
 *   <li><b>Per-chunk CRC32</b> — 4 bytes, stored in frame header (§6.4)</li>
 *   <li><b>Full-file SHA-256</b> — 32 bytes, sent in UPLOAD_DONE / DOWNLOAD_DONE</li>
 * </ul>
 *
 * CRC32 is computed over the <em>raw (post-compression, pre-encryption)</em> payload.
 * SHA-256 is computed over the <em>original plaintext file bytes</em>.
 */
public final class ChecksumUtil {

    private ChecksumUtil() {}

    // ── CRC32 ─────────────────────────────────────────────────────────────

    /**
     * Computes CRC32 over {@code data[offset..offset+length-1]}.
     *
     * @return CRC32 value as an unsigned 32-bit int (stored in a Java int)
     */
    public static int crc32(byte[] data, int offset, int length) {
        CRC32 crc = new CRC32();
        crc.update(data, offset, length);
        return (int) crc.getValue();
    }

    /** Convenience: CRC32 over the full array. */
    public static int crc32(byte[] data) {
        return crc32(data, 0, data.length);
    }

    // ── SHA-256 ───────────────────────────────────────────────────────────

    /**
     * Computes SHA-256 over a complete byte array.
     *
     * @return 32-byte digest
     */
    public static byte[] sha256(byte[] data) {
        return sha256Digest().digest(data);
    }

    /**
     * Computes SHA-256 incrementally by reading an {@link InputStream}.
     * The stream is NOT closed by this method.
     *
     * @return 32-byte digest
     */
    public static byte[] sha256(InputStream in) throws IOException {
        MessageDigest md = sha256Digest();
        byte[] buffer = new byte[65536];
        int n;
        while ((n = in.read(buffer)) != -1) {
            md.update(buffer, 0, n);
        }
        return md.digest();
    }

    /**
     * Converts a SHA-256 digest byte array to a lowercase hex string.
     */
    public static String toHex(byte[] digest) {
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }

    /**
     * Constant-time comparison of two digest arrays to prevent timing attacks.
     */
    public static boolean digestsEqual(byte[] a, byte[] b) {
        if (a.length != b.length) return false;
        int result = 0;
        for (int i = 0; i < a.length; i++) {
            result |= a[i] ^ b[i];
        }
        return result == 0;
    }

    private static MessageDigest sha256Digest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }
}
