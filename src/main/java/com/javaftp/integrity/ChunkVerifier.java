package com.javaftp.integrity;

import com.javaftp.protocol.Frame;
import com.javaftp.util.Logger;

/**
 * Verifies the CRC32 checksum embedded in a received {@link Frame} against
 * the actual CRC32 of its payload.
 *
 * <p>Per PRD §6.4: CRC32 is computed over the raw (post-compression,
 * pre-encryption) payload bytes.
 */
public final class ChunkVerifier {

    private static final Logger log = Logger.forClass(ChunkVerifier.class);

    private ChunkVerifier() {}

    /**
     * Checks that the frame's embedded CRC32 matches a fresh CRC32 computed
     * over its payload.
     *
     * @param frame the received frame
     * @return {@code true} if the checksum is valid
     */
    public static boolean verify(Frame frame) {
        if (frame.getPayloadLength() == 0) {
            // Empty payload: checksum field should be 0
            return frame.getChecksum() == 0;
        }
        int expected = frame.getChecksum();
        int actual   = ChecksumUtil.crc32(frame.getPayload());
        boolean ok   = (expected == actual);
        if (!ok) {
            log.warn("CRC32 mismatch on seq={}: expected=0x{}, actual=0x{}",
                    frame.getSequenceNumber(),
                    Integer.toHexString(expected).toUpperCase(),
                    Integer.toHexString(actual  ).toUpperCase());
        }
        return ok;
    }
}
