package com.javaftp.protocol;

import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;

/**
 * Deserializes bytes from a {@link DataInputStream} into a {@link Frame}.
 *
 * Uses {@link DataInputStream#readFully(byte[])} for exact-byte reads so
 * partial-read bugs are impossible even under TCP segmentation.
 *
 * Throws {@link ProtocolException} on magic-byte mismatch or unknown command.
 */
public final class FrameDecoder {

    private FrameDecoder() {}

    /**
     * Blocks until a complete frame has been read from {@code in}.
     *
     * @param in source stream (typically a BufferedInputStream)
     * @return the decoded Frame
     * @throws ProtocolException if magic bytes are wrong or command is unknown
     * @throws EOFException      if the stream closes before a full frame is read
     * @throws IOException       on any other I/O error
     */
    public static Frame decode(InputStream in) throws IOException {
        DataInputStream dis = (in instanceof DataInputStream)
                ? (DataInputStream) in
                : new DataInputStream(in);

        // ── Read and validate magic ───────────────────────────────────────
        byte m0 = dis.readByte();
        byte m1 = dis.readByte();
        if (m0 != ProtocolConstants.MAGIC_BYTE_0 || m1 != ProtocolConstants.MAGIC_BYTE_1) {
            throw new ProtocolException(
                    String.format("Invalid magic bytes: 0x%02X 0x%02X (expected 0x4A 0x46)",
                            m0 & 0xFF, m1 & 0xFF));
        }

        // ── Command ───────────────────────────────────────────────────────
        byte    cmdByte  = dis.readByte();
        Command command;
        try {
            command = Command.fromCode(cmdByte);
        } catch (IllegalArgumentException e) {
            throw new ProtocolException("Unknown command code: 0x"
                    + Integer.toHexString(cmdByte & 0xFF).toUpperCase(), e);
        }

        // ── Remaining header fields ───────────────────────────────────────
        int   sessionId      = dis.readInt();
        int   payloadLength  = dis.readInt();
        short flags          = dis.readShort();
        int   sequenceNumber = dis.readInt();
        int   checksum       = dis.readInt();

        if (payloadLength < 0) {
            throw new ProtocolException("Negative payload length: " + payloadLength);
        }

        // ── Payload ───────────────────────────────────────────────────────
        byte[] payload = new byte[payloadLength];
        if (payloadLength > 0) {
            dis.readFully(payload);   // guarantees exact read, no partial
        }

        return Frame.builder(command)
                .sessionId(sessionId)
                .flags(flags)
                .sequenceNumber(sequenceNumber)
                .checksum(checksum)
                .payload(payload)
                .build();
    }

    /**
     * Convenience: decode from a raw byte array (useful for testing).
     */
    public static Frame decodeFromBytes(byte[] bytes) throws IOException {
        return decode(new java.io.ByteArrayInputStream(bytes));
    }
}
