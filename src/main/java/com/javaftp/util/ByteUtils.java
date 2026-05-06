package com.javaftp.util;

/**
 * Low-level helpers for converting Java primitives to/from big-endian byte arrays.
 * <p>
 * All JavaFTP wire values are big-endian (network byte order).
 * No external dependencies — pure {@code java.lang} operations.
 */
public final class ByteUtils {

    private ByteUtils() {}

    // ── int (4 bytes) ─────────────────────────────────────────────────────

    public static byte[] intToBytes(int value) {
        return new byte[]{
            (byte) (value >>> 24),
            (byte) (value >>> 16),
            (byte) (value >>>  8),
            (byte)  value
        };
    }

    public static int bytesToInt(byte[] bytes, int offset) {
        return ((bytes[offset]     & 0xFF) << 24)
             | ((bytes[offset + 1] & 0xFF) << 16)
             | ((bytes[offset + 2] & 0xFF) <<  8)
             |  (bytes[offset + 3] & 0xFF);
    }

    // ── short (2 bytes) ───────────────────────────────────────────────────

    public static byte[] shortToBytes(short value) {
        return new byte[]{
            (byte) (value >>> 8),
            (byte)  value
        };
    }

    public static short bytesToShort(byte[] bytes, int offset) {
        return (short) (((bytes[offset]     & 0xFF) << 8)
                      |  (bytes[offset + 1] & 0xFF));
    }

    // ── long (8 bytes) ────────────────────────────────────────────────────

    public static byte[] longToBytes(long value) {
        byte[] result = new byte[8];
        for (int i = 7; i >= 0; i--) {
            result[i] = (byte) (value & 0xFF);
            value >>>= 8;
        }
        return result;
    }

    public static long bytesToLong(byte[] bytes, int offset) {
        long result = 0;
        for (int i = 0; i < 8; i++) {
            result = (result << 8) | (bytes[offset + i] & 0xFF);
        }
        return result;
    }

    // ── Hex dump (for debugging) ──────────────────────────────────────────

    public static String toHex(byte[] bytes) {
        if (bytes == null) return "<null>";
        StringBuilder sb = new StringBuilder(bytes.length * 3);
        for (byte b : bytes) {
            sb.append(String.format("%02X ", b & 0xFF));
        }
        return sb.toString().trim();
    }

    /** Concatenates multiple byte arrays into one. */
    public static byte[] concat(byte[]... arrays) {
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
