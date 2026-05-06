package com.javaftp.protocol;

/**
 * Protocol-wide constants for JavaFTP.
 *
 * Frame layout (21-byte header):
 * <pre>
 *  Offset  Size  Field
 *  0       2     MAGIC          (0x4A 0x46 = "JF")
 *  2       1     CMD            command code
 *  3       4     SESSION_ID
 *  7       4     PAYLOAD_LENGTH (bytes in payload)
 *  11      2     FLAGS          bitmask
 *  13      4     SEQUENCE_NUM
 *  17      4     CHECKSUM       CRC32 over payload
 *  21      N     PAYLOAD
 * </pre>
 */
public final class ProtocolConstants {

    private ProtocolConstants() {}

    // ── Magic ──────────────────────────────────────────────────────────────
    public static final byte MAGIC_BYTE_0 = 0x4A; // 'J'
    public static final byte MAGIC_BYTE_1 = 0x46; // 'F'

    // ── Header dimensions ─────────────────────────────────────────────────
    public static final int HEADER_SIZE          = 21;
    public static final int MAGIC_OFFSET         = 0;
    public static final int CMD_OFFSET           = 2;
    public static final int SESSION_ID_OFFSET    = 3;
    public static final int PAYLOAD_LEN_OFFSET   = 7;
    public static final int FLAGS_OFFSET         = 11;
    public static final int SEQ_NUM_OFFSET       = 13;
    public static final int CHECKSUM_OFFSET      = 17;
    public static final int PAYLOAD_OFFSET       = 21;

    // ── Flag bits ─────────────────────────────────────────────────────────
    public static final int FLAG_ENCRYPTED    = 1 << 0;  // 0x0001
    public static final int FLAG_COMPRESSED   = 1 << 1;  // 0x0002
    public static final int FLAG_PARTIAL      = 1 << 2;  // 0x0004
    public static final int FLAG_LAST_CHUNK   = 1 << 3;  // 0x0008
    public static final int FLAG_RESUME       = 1 << 4;  // 0x0010

    // ── Transfer defaults ─────────────────────────────────────────────────
    /** Default chunk size: 512 KB */
    public static final int DEFAULT_CHUNK_SIZE = 512 * 1024;

    /** ACK window size (server ACKs every N chunks) */
    public static final int DEFAULT_WINDOW_SIZE = 4;

    // ── Session ───────────────────────────────────────────────────────────
    public static final int  NO_SESSION = 0;
    public static final long SESSION_TTL_SECONDS = 3600L;

    // ── Server defaults ───────────────────────────────────────────────────
    public static final int DEFAULT_PORT = 9000;
}
