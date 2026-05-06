package com.javaftp.protocol;

import com.javaftp.util.ByteUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for the binary frame codec round-trip.
 *
 * Tests: encode → decode must produce a frame identical to the input,
 * for every field, including edge cases (empty payload, max int values,
 * all flag bits set).
 */
class FrameCodecTest {

    // ── Basic round-trip ──────────────────────────────────────────────────

    @Test
    void roundTrip_pingFrame_noPayload() throws IOException {
        Frame original = Frame.builder(Command.PING)
                .sessionId(42)
                .sequenceNumber(7)
                .build();

        byte[] wire = FrameEncoder.encodeToBytes(original);
        Frame decoded = FrameDecoder.decodeFromBytes(wire);

        assertEquals(Command.PING,  decoded.getCommand());
        assertEquals(42,            decoded.getSessionId());
        assertEquals(7,             decoded.getSequenceNumber());
        assertEquals(0,             decoded.getPayloadLength());
        assertEquals(0,             decoded.getFlags());
        assertEquals(0,             decoded.getChecksum());
    }

    @Test
    void roundTrip_frameWithPayload() throws IOException {
        byte[] payload = "Hello, JavaFTP!".getBytes();
        Frame original = Frame.builder(Command.AUTH)
                .sessionId(100)
                .sequenceNumber(3)
                .checksum(0xDEADBEEF)
                .payload(payload)
                .build();

        Frame decoded = FrameDecoder.decodeFromBytes(FrameEncoder.encodeToBytes(original));

        assertEquals(Command.AUTH,    decoded.getCommand());
        assertEquals(100,             decoded.getSessionId());
        assertEquals(3,               decoded.getSequenceNumber());
        assertEquals(0xDEADBEEF,      decoded.getChecksum());
        assertArrayEquals(payload,    decoded.getPayload());
    }

    @Test
    void roundTrip_allFlagsSet() throws IOException {
        short allFlags = (short) (ProtocolConstants.FLAG_ENCRYPTED
                                | ProtocolConstants.FLAG_COMPRESSED
                                | ProtocolConstants.FLAG_PARTIAL
                                | ProtocolConstants.FLAG_LAST_CHUNK
                                | ProtocolConstants.FLAG_RESUME);

        Frame original = Frame.builder(Command.UPLOAD_CHUNK)
                .sessionId(999)
                .sequenceNumber(255)
                .flags(allFlags)
                .checksum(0x12345678)
                .payload(new byte[]{0x01, 0x02, 0x03})
                .build();

        Frame decoded = FrameDecoder.decodeFromBytes(FrameEncoder.encodeToBytes(original));

        assertTrue(decoded.isEncrypted());
        assertTrue(decoded.isCompressed());
        assertTrue(decoded.isPartial());
        assertTrue(decoded.isLastChunk());
        assertTrue(decoded.isResume());
        assertEquals(allFlags, decoded.getFlags());
    }

    @Test
    void roundTrip_largePayload() throws IOException {
        byte[] large = new byte[256 * 1024]; // 256 KB
        for (int i = 0; i < large.length; i++) large[i] = (byte) (i & 0xFF);

        Frame original = Frame.builder(Command.UPLOAD_CHUNK)
                .sessionId(1)
                .sequenceNumber(10)
                .flag(ProtocolConstants.FLAG_PARTIAL)
                .payload(large)
                .build();

        Frame decoded = FrameDecoder.decodeFromBytes(FrameEncoder.encodeToBytes(original));

        assertEquals(large.length, decoded.getPayloadLength());
        assertArrayEquals(large, decoded.getPayload());
    }

    // ── Header size ───────────────────────────────────────────────────────

    @Test
    void encodedSize_noPayload_is21Bytes() throws IOException {
        Frame f = Frame.builder(Command.PING).build();
        byte[] wire = FrameEncoder.encodeToBytes(f);
        assertEquals(ProtocolConstants.HEADER_SIZE, wire.length);
    }

    @Test
    void encodedSize_withPayload_isHeaderPlusPayload() throws IOException {
        byte[] payload = new byte[512];
        Frame f = Frame.builder(Command.UPLOAD_CHUNK).payload(payload).build();
        byte[] wire = FrameEncoder.encodeToBytes(f);
        assertEquals(ProtocolConstants.HEADER_SIZE + 512, wire.length);
    }

    // ── Magic bytes ───────────────────────────────────────────────────────

    @Test
    void encodedFrame_startsWithMagicBytes() throws IOException {
        Frame f = Frame.builder(Command.PING).build();
        byte[] wire = FrameEncoder.encodeToBytes(f);
        assertEquals(ProtocolConstants.MAGIC_BYTE_0, wire[0]);
        assertEquals(ProtocolConstants.MAGIC_BYTE_1, wire[1]);
    }

    @Test
    void decode_badMagic_throwsProtocolException() {
        byte[] corrupted = new byte[ProtocolConstants.HEADER_SIZE];
        corrupted[0] = 0x00;  // wrong magic
        corrupted[1] = 0x00;
        corrupted[2] = Command.PING.getCode();

        assertThrows(ProtocolException.class,
                () -> FrameDecoder.decodeFromBytes(corrupted));
    }

    @Test
    void decode_unknownCommand_throwsProtocolException() throws IOException {
        // Build a valid PING frame then corrupt the command byte
        byte[] wire = FrameEncoder.encodeToBytes(Frame.builder(Command.PING).build());
        wire[2] = (byte) 0xAA;  // unknown command code

        assertThrows(ProtocolException.class,
                () -> FrameDecoder.decodeFromBytes(wire));
    }

    // ── All commands round-trip ───────────────────────────────────────────

    @ParameterizedTest
    @EnumSource(Command.class)
    void roundTrip_allCommands(Command cmd) throws IOException {
        Frame original = Frame.builder(cmd)
                .sessionId(1)
                .sequenceNumber(0)
                .build();

        Frame decoded = FrameDecoder.decodeFromBytes(FrameEncoder.encodeToBytes(original));
        assertEquals(cmd, decoded.getCommand());
    }

    // ── Command.fromCode ──────────────────────────────────────────────────

    @Test
    void command_fromCode_roundTrip() {
        for (Command c : Command.values()) {
            assertEquals(c, Command.fromCode(c.getCode()));
        }
    }

    @Test
    void command_fromCode_unknownCode_throws() {
        assertThrows(IllegalArgumentException.class, () -> Command.fromCode((byte) 0xAA));
    }

    // ── ByteUtils ─────────────────────────────────────────────────────────

    @Test
    void byteUtils_intRoundTrip() {
        int[] values = {0, 1, -1, Integer.MAX_VALUE, Integer.MIN_VALUE, 0xDEADBEEF};
        for (int v : values) {
            byte[] bytes = ByteUtils.intToBytes(v);
            assertEquals(v, ByteUtils.bytesToInt(bytes, 0),
                    "Failed for value: " + v);
        }
    }

    @Test
    void byteUtils_shortRoundTrip() {
        short[] values = {0, 1, -1, Short.MAX_VALUE, Short.MIN_VALUE};
        for (short v : values) {
            byte[] bytes = ByteUtils.shortToBytes(v);
            assertEquals(v, ByteUtils.bytesToShort(bytes, 0),
                    "Failed for value: " + v);
        }
    }

    @Test
    void byteUtils_longRoundTrip() {
        long[] values = {0L, 1L, -1L, Long.MAX_VALUE, Long.MIN_VALUE};
        for (long v : values) {
            byte[] bytes = ByteUtils.longToBytes(v);
            assertEquals(v, ByteUtils.bytesToLong(bytes, 0),
                    "Failed for value: " + v);
        }
    }
}
