package com.javaftp.integrity;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for {@link ChecksumUtil}.
 */
class ChecksumTest {

    // ── CRC32 ─────────────────────────────────────────────────────────────

    @Test
    void crc32_knownValue() {
        // CRC32("123456789") = 0xCBF43926 — stored as signed int in Java = -872187034
        // Compare as unsigned by masking both sides to long
        byte[] data = "123456789".getBytes();
        long actual   = ChecksumUtil.crc32(data) & 0xFFFFFFFFL;
        long expected = 0xCBF43926L;
        assertEquals(expected, actual);
    }

    @Test
    void crc32_emptyArray_isZero() {
        assertEquals(0, ChecksumUtil.crc32(new byte[0]));
    }

    @Test
    void crc32_offsetAndLength_subArray() {
        byte[] data = {0x00, 0x31, 0x32, 0x33, 0x00}; // "123" in middle
        int full = ChecksumUtil.crc32("123".getBytes());
        int sub  = ChecksumUtil.crc32(data, 1, 3);
        assertEquals(full, sub);
    }

    @Test
    void crc32_differentData_differentChecksum() {
        assertNotEquals(
                ChecksumUtil.crc32("hello".getBytes()),
                ChecksumUtil.crc32("world".getBytes())
        );
    }

    // ── SHA-256 ───────────────────────────────────────────────────────────

    @Test
    void sha256_emptyString_knownHash() {
        // SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        byte[] digest = ChecksumUtil.sha256(new byte[0]);
        String hex = ChecksumUtil.toHex(digest);
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", hex);
    }

    @Test
    void sha256_knownString_knownHash() {
        // SHA-256("hello") = 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
        byte[] digest = ChecksumUtil.sha256("hello".getBytes());
        String hex    = ChecksumUtil.toHex(digest);
        assertEquals("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", hex);
    }

    @Test
    void sha256_stream_matchesByteArray() throws Exception {
        byte[] data = "JavaFTP checksum test data".getBytes();
        byte[] fromBytes  = ChecksumUtil.sha256(data);
        byte[] fromStream = ChecksumUtil.sha256(new java.io.ByteArrayInputStream(data));
        assertArrayEquals(fromBytes, fromStream);
    }

    @Test
    void sha256_digest32Bytes() {
        assertEquals(32, ChecksumUtil.sha256("anything".getBytes()).length);
    }

    // ── digestsEqual ──────────────────────────────────────────────────────

    @Test
    void digestsEqual_sameDigests_returnsTrue() {
        byte[] a = ChecksumUtil.sha256("same".getBytes());
        byte[] b = ChecksumUtil.sha256("same".getBytes());
        assertTrue(ChecksumUtil.digestsEqual(a, b));
    }

    @Test
    void digestsEqual_differentDigests_returnsFalse() {
        byte[] a = ChecksumUtil.sha256("aaa".getBytes());
        byte[] b = ChecksumUtil.sha256("bbb".getBytes());
        assertFalse(ChecksumUtil.digestsEqual(a, b));
    }

    @Test
    void digestsEqual_differentLengths_returnsFalse() {
        assertFalse(ChecksumUtil.digestsEqual(new byte[32], new byte[16]));
    }
}
