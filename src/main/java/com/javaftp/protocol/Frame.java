package com.javaftp.protocol;

import java.util.Arrays;

/**
 * Immutable representation of a single JavaFTP protocol frame.
 *
 * <pre>
 *  Field           Size    Description
 *  ─────────────────────────────────────────────────────────
 *  magic           2       0x4A 0x46  ("JF")
 *  command         1       Command code (see Command enum)
 *  sessionId       4       Per-connection session identifier
 *  payloadLength   4       Byte length of payload[]
 *  flags           2       Bitmask (ENC | COMP | PARTIAL | LAST | RESUME)
 *  sequenceNumber  4       Monotonically increasing chunk counter
 *  checksum        4       CRC32 over payload (post-compress, pre-encrypt)
 *  payload         N       Variable-length body
 *  ─────────────────────────────────────────────────────────
 *  Total header    21 bytes
 * </pre>
 *
 * Use {@link Frame.Builder} to construct instances.
 */
public final class Frame {

    private final Command command;
    private final int     sessionId;
    private final short   flags;
    private final int     sequenceNumber;
    private final int     checksum;        // CRC32 stored as unsigned int
    private final byte[]  payload;

    private Frame(Builder b) {
        this.command        = b.command;
        this.sessionId      = b.sessionId;
        this.flags          = b.flags;
        this.sequenceNumber = b.sequenceNumber;
        this.checksum       = b.checksum;
        this.payload        = b.payload != null ? b.payload : new byte[0];
    }

    // ── Accessors ─────────────────────────────────────────────────────────

    public Command getCommand()        { return command; }
    public int     getSessionId()      { return sessionId; }
    public short   getFlags()          { return flags; }
    public int     getSequenceNumber() { return sequenceNumber; }
    public int     getChecksum()       { return checksum; }
    public byte[]  getPayload()        { return Arrays.copyOf(payload, payload.length); }
    public int     getPayloadLength()  { return payload.length; }

    // ── Flag helpers ──────────────────────────────────────────────────────

    public boolean isEncrypted()   { return (flags & ProtocolConstants.FLAG_ENCRYPTED)  != 0; }
    public boolean isCompressed()  { return (flags & ProtocolConstants.FLAG_COMPRESSED) != 0; }
    public boolean isPartial()     { return (flags & ProtocolConstants.FLAG_PARTIAL)    != 0; }
    public boolean isLastChunk()   { return (flags & ProtocolConstants.FLAG_LAST_CHUNK) != 0; }
    public boolean isResume()      { return (flags & ProtocolConstants.FLAG_RESUME)     != 0; }

    // ── Builder ───────────────────────────────────────────────────────────

    public static Builder builder(Command command) {
        return new Builder(command);
    }

    public static final class Builder {
        private final Command command;
        private int    sessionId      = ProtocolConstants.NO_SESSION;
        private short  flags          = 0;
        private int    sequenceNumber = 0;
        private int    checksum       = 0;
        private byte[] payload        = new byte[0];

        private Builder(Command command) {
            if (command == null) throw new IllegalArgumentException("command must not be null");
            this.command = command;
        }

        public Builder sessionId(int sessionId)           { this.sessionId      = sessionId;      return this; }
        public Builder flags(short flags)                 { this.flags          = flags;          return this; }
        public Builder flag(int flagBit)                  { this.flags         |= (short) flagBit; return this; }
        public Builder sequenceNumber(int seq)            { this.sequenceNumber = seq;            return this; }
        public Builder checksum(int checksum)             { this.checksum       = checksum;       return this; }
        public Builder payload(byte[] payload)            { this.payload        = payload;        return this; }

        public Frame build() { return new Frame(this); }
    }

    // ─────────────────────────────────────────────────────────────────────

    @Override
    public String toString() {
        return String.format("Frame{cmd=%s, session=%d, seq=%d, flags=0x%04X, payloadLen=%d}",
                command, sessionId, sequenceNumber, flags & 0xFFFF, payload.length);
    }
}
