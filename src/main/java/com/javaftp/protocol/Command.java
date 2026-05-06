package com.javaftp.protocol;

/**
 * All command codes defined by the JavaFTP binary protocol (§5.2).
 * <p>
 * Each constant matches its 1-byte wire value exactly so it can be cast
 * directly to/from the byte in the frame header.
 */
public enum Command {

    // ── Authentication ────────────────────────────────────────────────────
    AUTH            ((byte) 0x01, "Authenticate",              Direction.CLIENT_TO_SERVER),
    AUTH_OK         ((byte) 0x02, "Authentication accepted",   Direction.SERVER_TO_CLIENT),

    // ── Directory ─────────────────────────────────────────────────────────
    LIST            ((byte) 0x03, "List directory",            Direction.CLIENT_TO_SERVER),

    // ── Upload ────────────────────────────────────────────────────────────
    UPLOAD_INIT     ((byte) 0x10, "Begin upload session",      Direction.CLIENT_TO_SERVER),
    UPLOAD_CHUNK    ((byte) 0x11, "Send file chunk",           Direction.CLIENT_TO_SERVER),
    UPLOAD_DONE     ((byte) 0x12, "Finalize upload",           Direction.CLIENT_TO_SERVER),

    // ── Download ──────────────────────────────────────────────────────────
    DOWNLOAD_INIT   ((byte) 0x20, "Begin download session",    Direction.CLIENT_TO_SERVER),
    DOWNLOAD_CHUNK  ((byte) 0x21, "Receive file chunk",        Direction.SERVER_TO_CLIENT),
    DOWNLOAD_DONE   ((byte) 0x22, "Finalize download",         Direction.SERVER_TO_CLIENT),

    // ── Resume ────────────────────────────────────────────────────────────
    RESUME_QUERY    ((byte) 0x30, "Query resume offset",       Direction.CLIENT_TO_SERVER),
    RESUME_ACK      ((byte) 0x31, "Resume offset response",    Direction.SERVER_TO_CLIENT),

    // ── Control ───────────────────────────────────────────────────────────
    ACK             ((byte) 0x40, "Positive acknowledgement",  Direction.BOTH),
    NACK            ((byte) 0x41, "Negative acknowledgement",  Direction.BOTH),
    PING            ((byte) 0x50, "Keepalive ping",            Direction.BOTH),
    DISCONNECT      ((byte) 0xFF, "Graceful disconnect",       Direction.BOTH),

    // ── Handshake (encryption) ────────────────────────────────────────────
    CLIENT_HELLO    ((byte) 0x60, "ECDH client public key",    Direction.CLIENT_TO_SERVER),
    SERVER_HELLO    ((byte) 0x61, "ECDH server public key",    Direction.SERVER_TO_CLIENT);

    // ─────────────────────────────────────────────────────────────────────

    public enum Direction { CLIENT_TO_SERVER, SERVER_TO_CLIENT, BOTH }

    private final byte code;
    private final String description;
    private final Direction direction;

    Command(byte code, String description, Direction direction) {
        this.code        = code;
        this.description = description;
        this.direction   = direction;
    }

    public byte getCode()            { return code; }
    public String getDescription()   { return description; }
    public Direction getDirection()  { return direction; }

    /**
     * Reverse-lookup: byte → Command.
     *
     * @throws IllegalArgumentException if the code is unknown
     */
    public static Command fromCode(byte code) {
        for (Command c : values()) {
            if (c.code == code) return c;
        }
        throw new IllegalArgumentException(
                String.format("Unknown command code: 0x%02X", code & 0xFF));
    }

    @Override
    public String toString() {
        return String.format("%s(0x%02X)", name(), code & 0xFF);
    }
}
