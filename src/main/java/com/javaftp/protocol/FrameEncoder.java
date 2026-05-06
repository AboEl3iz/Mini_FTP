package com.javaftp.protocol;

import com.javaftp.util.ByteUtils;

import java.io.DataOutputStream;
import java.io.IOException;
import java.io.OutputStream;

/**
 * Serializes a {@link Frame} to a {@link DataOutputStream}.
 *
 * Wire format (big-endian):
 * <pre>
 *  [0-1]   MAGIC       2 bytes  0x4A 0x46
 *  [2]     CMD         1 byte   command code
 *  [3-6]   SESSION_ID  4 bytes
 *  [7-10]  PAY_LEN     4 bytes  payload length
 *  [11-12] FLAGS       2 bytes
 *  [13-16] SEQ_NUM     4 bytes
 *  [17-20] CHECKSUM    4 bytes  CRC32
 *  [21..]  PAYLOAD     N bytes
 * </pre>
 */
public final class FrameEncoder {

    private FrameEncoder() {}

    /**
     * Encodes {@code frame} and writes it atomically to {@code out}.
     * The caller is responsible for flushing {@code out} if needed.
     *
     * @param frame the frame to encode
     * @param out   destination stream (typically a BufferedOutputStream)
     * @throws IOException on any I/O error
     */
    public static void encode(Frame frame, OutputStream out) throws IOException {
        DataOutputStream dos = (out instanceof DataOutputStream)
                ? (DataOutputStream) out
                : new DataOutputStream(out);

        // ── Header ────────────────────────────────────────────────────────
        dos.writeByte(ProtocolConstants.MAGIC_BYTE_0);          // [0]
        dos.writeByte(ProtocolConstants.MAGIC_BYTE_1);          // [1]
        dos.writeByte(frame.getCommand().getCode());             // [2]
        dos.writeInt(frame.getSessionId());                      // [3-6]
        dos.writeInt(frame.getPayloadLength());                  // [7-10]
        dos.writeShort(frame.getFlags());                        // [11-12]
        dos.writeInt(frame.getSequenceNumber());                 // [13-16]
        dos.writeInt(frame.getChecksum());                       // [17-20]

        // ── Payload ───────────────────────────────────────────────────────
        if (frame.getPayloadLength() > 0) {
            dos.write(frame.getPayload());                       // [21..]
        }

        dos.flush();
    }

    /**
     * Convenience: encode to a raw byte array (useful for testing / buffering).
     */
    public static byte[] encodeToBytes(Frame frame) throws IOException {
        java.io.ByteArrayOutputStream baos =
                new java.io.ByteArrayOutputStream(
                        ProtocolConstants.HEADER_SIZE + frame.getPayloadLength());
        encode(frame, baos);
        return baos.toByteArray();
    }
}
