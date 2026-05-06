package com.javaftp.server;

import com.javaftp.compression.CompressionStrategy;
import com.javaftp.integrity.ChecksumUtil;
import com.javaftp.integrity.ChunkVerifier;
import com.javaftp.protocol.*;
import com.javaftp.util.Logger;
import com.javaftp.util.MimeDetector;

import java.io.*;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Properties;

/**
 * Per-client connection handler — Stage 4: compression-aware.
 *
 * <h3>Upload protocol</h3>
 * Client negotiates algorithm in {@code UPLOAD_INIT} payload.
 * Each {@code UPLOAD_CHUNK} may have {@code COMPRESSED} flag set.
 * Server decompresses before writing to disk; CRC32 is verified over
 * the compressed (wire) bytes.
 *
 * <h3>Download protocol</h3>
 * Server compresses chunks before sending; sets {@code COMPRESSED} flag.
 * CRC32 is computed over compressed bytes. Meta ACK includes algorithm.
 */
public class ClientHandler implements Runnable {

    private static final Logger log = Logger.forClass(ClientHandler.class);

    // NACK error codes
    public static final byte ERR_UNKNOWN_CMD  = 0x01;
    public static final byte ERR_AUTH_FAIL    = 0x02;
    public static final byte ERR_DISK_FULL    = 0x03;
    public static final byte ERR_CRC_FAIL     = 0x04;
    public static final byte ERR_DECRYPT_FAIL = 0x05;
    public static final byte ERR_NOT_FOUND    = 0x06;

    protected final Socket          socket;
    protected final Properties      config;
    protected final FileStore       fileStore;
    protected final SessionManager  sessionManager;

    protected       int             sessionId     = 0;
    protected       boolean         authenticated = false;

    protected InputStream  rawIn;
    protected OutputStream rawOut;

    // Upload state
    private String              uploadToken;
    private String              uploadFilename;
    private long                uploadTotalSize;
    private long                uploadBytesReceived;
    private int                 windowSize;
    private CompressionStrategy uploadDecompressor;

    public ClientHandler(Socket socket, Properties config,
                         FileStore fileStore, SessionManager sessionManager) {
        this.socket         = socket;
        this.config         = config;
        this.fileStore      = fileStore;
        this.sessionManager = sessionManager;
        this.windowSize     = intProp(config, "transfer.window.size", 4);
    }

    // ── Runnable ──────────────────────────────────────────────────────────

    @Override
    public void run() {
        sessionId = sessionManager.newSession();
        String remote = socket.getRemoteSocketAddress().toString();
        log.info("Session {} started: {}", sessionId, remote);
        try {
            rawIn  = new BufferedInputStream (socket.getInputStream(),  65536);
            rawOut = new BufferedOutputStream(socket.getOutputStream(), 65536);
            loop();
        } catch (EOFException e) {
            log.info("Session {} closed (EOF): {}", sessionId, remote);
        } catch (IOException e) {
            // Log full stack trace so bugs are visible in server terminal
            log.warn("Session {} I/O error: {} — {}", sessionId, e.getClass().getSimpleName(), e.getMessage());
            log.warn("Stack trace:", e);
        } catch (Exception e) {
            // Catch RuntimeExceptions (NPE, NumberFormat, etc.) that would otherwise silently kill the thread
            log.warn("Session {} unexpected error: {} — {}", sessionId, e.getClass().getSimpleName(), e.getMessage());
            log.warn("Stack trace:", e);
        } finally {
            closeQuietly();
            log.info("Session {} ended: {}", sessionId, remote);
        }
    }

    // ── Dispatch loop ─────────────────────────────────────────────────────

    protected void loop() throws IOException {
        while (!socket.isClosed()) {
            Frame frame = FrameDecoder.decode(rawIn);
            log.frame("IN", frame);
            dispatch(frame);
        }
    }

    protected void dispatch(Frame frame) throws IOException {
        switch (frame.getCommand()) {
            case PING          -> handlePing(frame);
            case DISCONNECT    -> handleDisconnect(frame);
            case AUTH          -> handleAuth(frame);
            case LIST          -> handleList(frame);
            case UPLOAD_INIT   -> handleUploadInit(frame);
            case UPLOAD_CHUNK  -> handleUploadChunk(frame);
            case UPLOAD_DONE   -> handleUploadDone(frame);
            case DOWNLOAD_INIT -> handleDownloadInit(frame);
            case RESUME_QUERY  -> handleResumeQuery(frame);
            default            -> handleUnknown(frame);
        }
    }

    // ── AUTH ──────────────────────────────────────────────────────────────

    protected void handleAuth(Frame frame) throws IOException {
        String body = new String(frame.getPayload(), StandardCharsets.UTF_8);
        String[] parts = body.split("\0", 2);
        if (parts.length != 2) { sendNack(sessionId, 0, ERR_AUTH_FAIL); return; }

        String cfgUser = config.getProperty("server.auth.username", "admin");
        String cfgPass = config.getProperty("server.auth.password", "secret");
        if (cfgUser.equals(parts[0]) && cfgPass.equals(parts[1])) {
            authenticated = true;
            send(Frame.builder(Command.AUTH_OK)
                    .sessionId(sessionId)
                    .payload(intToBytes(sessionId))
                    .build());
            log.info("Session {} authenticated as '{}'", sessionId, parts[0]);
        } else {
            log.warn("Session {} auth failed for '{}'", sessionId, parts[0]);
            sendNack(sessionId, 0, ERR_AUTH_FAIL);
        }
    }

    // ── LIST ──────────────────────────────────────────────────────────────

    protected void handleList(Frame frame) throws IOException {
        String listing = fileStore.listFiles();
        send(Frame.builder(Command.ACK)
                .sessionId(sessionId)
                .payload(listing.getBytes(StandardCharsets.UTF_8))
                .build());
    }

    // ── UPLOAD_INIT ───────────────────────────────────────────────────────

    protected void handleUploadInit(Frame frame) throws IOException {
        byte[] payload = frame.getPayload();
        if (payload == null || payload.length == 0) {
            log.warn("Session {} UPLOAD_INIT: empty payload", sessionId);
            sendNack(sessionId, 0, ERR_UNKNOWN_CMD);
            return;
        }
        String body    = new String(payload, StandardCharsets.UTF_8);
        String[] parts = body.split("\0", 4);
        log.debug("Session {} UPLOAD_INIT payload parts: {}", sessionId, parts.length);

        if (parts.length < 3) {
            log.warn("Session {} UPLOAD_INIT malformed payload (parts={}): '{}'",
                    sessionId, parts.length, body.replace("\0", "|"));
            sendNack(sessionId, 0, ERR_UNKNOWN_CMD);
            return;
        }

        uploadFilename      = parts[0];
        uploadTotalSize     = Long.parseLong(parts[1].trim());
        uploadToken         = parts[2];
        String algorithm    = parts.length > 3 ? parts[3].trim() : "NONE";
        uploadDecompressor  = CompressionStrategy.forName(algorithm);
        uploadBytesReceived = fileStore.getPartialSize(uploadFilename);

        sessionManager.createUploadSession(sessionId, uploadToken, uploadFilename, uploadTotalSize);
        log.info("Session {} UPLOAD_INIT: file='{}', size={}, compression={}",
                sessionId, uploadFilename, uploadTotalSize, algorithm);

        String ackBody = uploadToken + "\0" + uploadBytesReceived;
        send(Frame.builder(Command.ACK)
                .sessionId(sessionId)
                .payload(ackBody.getBytes(StandardCharsets.UTF_8))
                .build());
    }

    // ── UPLOAD_CHUNK ──────────────────────────────────────────────────────

    protected void handleUploadChunk(Frame frame) throws IOException {
        // 1. Verify CRC32 over wire (compressed) bytes
        if (!ChunkVerifier.verify(frame)) {
            sendNack(sessionId, frame.getSequenceNumber(), ERR_CRC_FAIL);
            return;
        }

        // 2. Decompress if needed
        byte[] data = frame.isCompressed()
                ? uploadDecompressor.decompress(frame.getPayload())
                : frame.getPayload();

        // 3. Write to disk
        try {
            fileStore.writeChunk(uploadFilename, uploadBytesReceived, data);
        } catch (IOException e) {
            byte errCode = (e.getMessage() != null && e.getMessage().contains("No space"))
                    ? ERR_DISK_FULL : ERR_UNKNOWN_CMD;
            sendNack(sessionId, frame.getSequenceNumber(), errCode);
            return;
        }

        uploadBytesReceived += data.length;
        sessionManager.updateBytesReceived(uploadToken, uploadBytesReceived);
        log.debug("Session {} chunk seq={}: {} plain bytes (total {}/{})",
                sessionId, frame.getSequenceNumber(), data.length, uploadBytesReceived, uploadTotalSize);

        // 4. ACK every window or on last chunk
        if (frame.isLastChunk() || (frame.getSequenceNumber() + 1) % windowSize == 0) {
            sendAck(sessionId, frame.getSequenceNumber());
        }
    }

    // ── UPLOAD_DONE ───────────────────────────────────────────────────────

    protected void handleUploadDone(Frame frame) throws IOException {
        String expectedHex = new String(frame.getPayload(), StandardCharsets.UTF_8).trim();
        log.info("Session {} UPLOAD_DONE: expected SHA-256={}", sessionId, expectedHex);

        try (InputStream is = new FileInputStream(fileStore.partPath(uploadFilename).toFile())) {
            byte[] actualDigest = ChecksumUtil.sha256(is);
            String actualHex    = ChecksumUtil.toHex(actualDigest);

            if (actualHex.equalsIgnoreCase(expectedHex)) {
                fileStore.finalizeUpload(uploadFilename);
                sessionManager.completeSession(uploadToken);
                log.info("Session {} upload verified OK: {}", sessionId, uploadFilename);
                send(Frame.builder(Command.ACK)
                        .sessionId(sessionId)
                        .payload("OK".getBytes(StandardCharsets.UTF_8))
                        .build());
            } else {
                fileStore.abortUpload(uploadFilename);
                log.warn("Session {} SHA-256 MISMATCH: expected={}, actual={}",
                        sessionId, expectedHex, actualHex);
                sendNack(sessionId, 0, ERR_CRC_FAIL);
            }
        }
    }

    // ── DOWNLOAD_INIT ─────────────────────────────────────────────────────

    protected void handleDownloadInit(Frame frame) throws IOException {
        String filename = new String(frame.getPayload(), StandardCharsets.UTF_8).trim();
        log.info("Session {} DOWNLOAD_INIT: file='{}'", sessionId, filename);

        if (!fileStore.exists(filename)) {
            sendNack(sessionId, 0, ERR_NOT_FOUND);
            return;
        }

        long   totalSize  = fileStore.fileSize(filename);
        int    chunkSize  = intProp(config, "server.chunk.size.bytes", 512 * 1024);

        // Decide compression for this download
        String reqAlgorithm = config.getProperty("transfer.compression", "NONE");
        String algorithm    = MimeDetector.effectiveAlgorithm(filename, reqAlgorithm);
        CompressionStrategy compressor = CompressionStrategy.forName(algorithm);

        // Compute SHA-256 of the plaintext file
        byte[] sha256;
        try (InputStream hashIn = fileStore.openForDownload(filename)) {
            sha256 = ChecksumUtil.sha256(hashIn);
        }
        String meta = totalSize + "\0" + ChecksumUtil.toHex(sha256) + "\0" + algorithm;
        send(Frame.builder(Command.ACK)
                .sessionId(sessionId)
                .payload(meta.getBytes(StandardCharsets.UTF_8))
                .build());

        // Stream compressed chunks
        try (InputStream dataIn = fileStore.openForDownload(filename)) {
            byte[] buf = new byte[chunkSize];
            int    seq  = 0;
            long   sent = 0;
            int    n;

            while ((n = dataIn.read(buf)) != -1) {
                byte[] plain     = (n == buf.length) ? buf : Arrays.copyOf(buf, n);
                byte[] wireChunk = compressor.compress(plain);
                sent            += n;
                boolean isLast   = (sent >= totalSize);

                Frame.Builder fb = Frame.builder(Command.DOWNLOAD_CHUNK)
                        .sessionId(sessionId)
                        .sequenceNumber(seq)
                        .checksum(ChecksumUtil.crc32(wireChunk))
                        .flag(ProtocolConstants.FLAG_PARTIAL)
                        .payload(wireChunk);

                if (!"NONE".equals(algorithm)) fb.flag(ProtocolConstants.FLAG_COMPRESSED);
                if (isLast) fb.flag(ProtocolConstants.FLAG_LAST_CHUNK);
                send(fb.build());
                seq++;
            }
        }

        send(Frame.builder(Command.DOWNLOAD_DONE).sessionId(sessionId).build());
        log.info("Session {} download complete: {}", sessionId, filename);
    }

    // ── RESUME_QUERY ──────────────────────────────────────────────────────

    protected void handleResumeQuery(Frame frame) throws IOException {
        String token = new String(frame.getPayload(), StandardCharsets.UTF_8).trim();
        long offset  = sessionManager.getResumeOffset(token);
        log.info("Session {} RESUME_QUERY token={} → offset={}", sessionId, token, offset);
        send(Frame.builder(Command.RESUME_ACK)
                .sessionId(sessionId)
                .payload(longToBytes(offset))
                .build());
    }

    // ── PING / DISCONNECT / UNKNOWN ───────────────────────────────────────

    protected void handlePing(Frame frame) throws IOException {
        send(Frame.builder(Command.PING)
                .sessionId(sessionId)
                .sequenceNumber(frame.getSequenceNumber())
                .build());
    }

    protected void handleDisconnect(Frame frame) throws IOException {
        sendAck(sessionId, 0);
        socket.close();
    }

    protected void handleUnknown(Frame frame) throws IOException {
        log.warn("Unknown command {} from session {}", frame.getCommand(), sessionId);
        sendNack(sessionId, 0, ERR_UNKNOWN_CMD);
    }

    // ── I/O helpers ───────────────────────────────────────────────────────

    protected void send(Frame frame) throws IOException {
        log.frame("OUT", frame);
        FrameEncoder.encode(frame, rawOut);
        rawOut.flush();
    }

    protected void sendAck(int sid, int seq) throws IOException {
        send(Frame.builder(Command.ACK).sessionId(sid).sequenceNumber(seq).build());
    }

    protected void sendNack(int sid, int seq, byte errorCode) throws IOException {
        send(Frame.builder(Command.NACK).sessionId(sid).sequenceNumber(seq)
                .payload(new byte[]{errorCode}).build());
    }

    protected void closeQuietly() {
        try { socket.close(); } catch (IOException ignored) {}
    }

    private static byte[] intToBytes(int v) {
        return new byte[]{(byte)(v>>>24),(byte)(v>>>16),(byte)(v>>>8),(byte)v};
    }

    private static byte[] longToBytes(long v) {
        byte[] b = new byte[8];
        for (int i = 7; i >= 0; i--) { b[i] = (byte)(v & 0xFF); v >>>= 8; }
        return b;
    }

    private static int intProp(Properties p, String key, int def) {
        try { return Integer.parseInt(p.getProperty(key, String.valueOf(def)).trim()); }
        catch (NumberFormatException e) { return def; }
    }
}
