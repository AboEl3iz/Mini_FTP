package com.javaftp.client;

import com.javaftp.compression.CompressionStrategy;
import com.javaftp.integrity.ChecksumUtil;
import com.javaftp.protocol.*;
import com.javaftp.util.Logger;
import com.javaftp.util.MimeDetector;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Properties;

/**
 * Orchestrates chunked file upload and download with compression support (Stage 4).
 *
 * <h3>Upload flow</h3>
 * <ol>
 *   <li>Determine effective compression algorithm (MIME-aware)</li>
 *   <li>Send {@code UPLOAD_INIT} with filename, size, token, algorithm</li>
 *   <li>Read ACK (contains resume offset)</li>
 *   <li>Seek file to offset; compress each chunk; compute CRC32 over compressed bytes;
 *       send {@code UPLOAD_CHUNK} with {@code COMPRESSED} flag</li>
 *   <li>ACK every {@code windowSize} chunks</li>
 *   <li>Send {@code UPLOAD_DONE} with original-file SHA-256; verify server ACK</li>
 * </ol>
 *
 * <h3>Download flow</h3>
 * <ol>
 *   <li>Send {@code DOWNLOAD_INIT} with filename</li>
 *   <li>Read ACK (size + SHA-256 + algorithm)</li>
 *   <li>Receive {@code DOWNLOAD_CHUNK} frames; decompress if {@code COMPRESSED} flag is set;
 *       verify CRC32; write plaintext bytes to disk</li>
 *   <li>Read {@code DOWNLOAD_DONE}; verify full-file SHA-256</li>
 * </ol>
 */
public class TransferManager {

    private static final Logger log = Logger.forClass(TransferManager.class);

    private final FTPClient client;
    private final int       chunkSize;
    private final int       windowSize;
    private final String    configuredAlgorithm;

    public TransferManager(FTPClient client, Properties config) {
        this.client               = client;
        this.chunkSize            = intProp(config, "server.chunk.size.bytes", 512 * 1024);
        this.windowSize           = intProp(config, "transfer.window.size",    4);
        this.configuredAlgorithm  = config.getProperty("transfer.compression", "NONE").toUpperCase();
    }

    // ── Upload ────────────────────────────────────────────────────────────

    public void upload(Path localPath, String remoteName) throws IOException {
        if (!Files.exists(localPath)) {
            throw new FileNotFoundException("Local file not found: " + localPath);
        }
        long totalSize = Files.size(localPath);
        String token   = SessionManager.generateToken(remoteName, totalSize);

        // MIME-aware compression selection
        String algorithm = MimeDetector.effectiveAlgorithm(remoteName, configuredAlgorithm);
        CompressionStrategy compressor = CompressionStrategy.forName(algorithm);
        log.info("Upload starting: {} → '{}' ({} bytes) compression={}", localPath, remoteName, totalSize, algorithm);

        // ── UPLOAD_INIT ───────────────────────────────────────────────────
        String meta = remoteName + "\0" + totalSize + "\0" + token + "\0" + algorithm;
        client.send(Frame.builder(Command.UPLOAD_INIT)
                .sessionId(client.getSessionId())
                .payload(meta.getBytes(StandardCharsets.UTF_8))
                .build());

        Frame initAck = client.receive();
        assertCommand(initAck, Command.ACK, "UPLOAD_INIT ACK");
        long resumeOffset = parseResumeOffset(initAck);
        if (resumeOffset > 0) log.info("Resuming from byte offset: {}", resumeOffset);

        // ── Compute full-file SHA-256 (original plaintext) ────────────────
        byte[] fileHash;
        try (InputStream hashIn = new BufferedInputStream(Files.newInputStream(localPath))) {
            fileHash = ChecksumUtil.sha256(hashIn);
        }
        String hashHex = ChecksumUtil.toHex(fileHash);

        // ── Stream chunks ─────────────────────────────────────────────────
        long compressedTotal = 0;
        try (InputStream fileIn = new BufferedInputStream(Files.newInputStream(localPath), 65536)) {
            if (resumeOffset > 0) {
                long skipped = fileIn.skip(resumeOffset);
                if (skipped != resumeOffset) throw new IOException("Cannot seek to offset " + resumeOffset);
            }

            byte[] buf         = new byte[chunkSize];
            int    seq         = 0;
            long   totalSent   = resumeOffset;
            int    windowCount = 0;
            int    n;

            while ((n = fileIn.read(buf)) != -1) {
                byte[] rawChunk = (n == buf.length) ? buf.clone() : copyOf(buf, n);
                totalSent      += n;
                boolean isLast  = (totalSent >= totalSize);

                // Compress chunk
                byte[] wireChunk = compressor.compress(rawChunk);
                compressedTotal += wireChunk.length;
                int crc32        = ChecksumUtil.crc32(wireChunk);  // CRC32 over post-compressed bytes

                Frame.Builder fb = Frame.builder(Command.UPLOAD_CHUNK)
                        .sessionId(client.getSessionId())
                        .sequenceNumber(seq)
                        .checksum(crc32)
                        .flag(ProtocolConstants.FLAG_PARTIAL)
                        .payload(wireChunk);

                if (!"NONE".equals(algorithm)) fb.flag(ProtocolConstants.FLAG_COMPRESSED);
                if (isLast) fb.flag(ProtocolConstants.FLAG_LAST_CHUNK);
                client.send(fb.build());

                windowCount++;
                seq++;

                if (isLast || windowCount % windowSize == 0) {
                    Frame ack = client.receive();
                    if (ack.getCommand() == Command.NACK) {
                        throw new IOException("Server NACK on seq=" + seq + " — CRC32 failure");
                    }
                    assertCommand(ack, Command.ACK, "chunk window ACK");
                    log.debug("ACK seq={}, sent {}/{} bytes", seq - 1, totalSent, totalSize);
                }
            }
        }

        // Log compression ratio
        if (!"NONE".equals(algorithm) && totalSize > 0) {
            double ratio = 100.0 * compressedTotal / (totalSize - resumeOffset);
            log.info("Compression ratio ({}): {:.1f}% of original", algorithm, ratio);
        }

        // ── UPLOAD_DONE ───────────────────────────────────────────────────
        client.send(Frame.builder(Command.UPLOAD_DONE)
                .sessionId(client.getSessionId())
                .payload(hashHex.getBytes(StandardCharsets.UTF_8))
                .build());

        Frame doneAck = client.receive();
        if (doneAck.getCommand() == Command.NACK) throw new IOException("Upload FAILED: SHA-256 mismatch");
        assertCommand(doneAck, Command.ACK, "UPLOAD_DONE ACK");
        log.info("Upload complete: '{}' ({} bytes) SHA-256={}", remoteName, totalSize, hashHex);
    }

    // ── Download ──────────────────────────────────────────────────────────

    public void download(String remoteName, Path localPath) throws IOException {
        log.info("Download starting: '{}' → {}", remoteName, localPath);

        client.send(Frame.builder(Command.DOWNLOAD_INIT)
                .sessionId(client.getSessionId())
                .payload(remoteName.getBytes(StandardCharsets.UTF_8))
                .build());

        Frame metaAck = client.receive();
        if (metaAck.getCommand() == Command.NACK) {
            throw new FileNotFoundException("File not found on server: " + remoteName);
        }
        assertCommand(metaAck, Command.ACK, "DOWNLOAD_INIT ACK");

        // Parse meta: "totalSize\0sha256hex\0algorithm"
        String   meta      = new String(metaAck.getPayload(), StandardCharsets.UTF_8);
        String[] parts     = meta.split("\0", 3);
        long     totalSize = Long.parseLong(parts[0]);
        String   expected  = parts.length > 1 ? parts[1] : "";
        String   algorithm = parts.length > 2 ? parts[2] : "NONE";

        CompressionStrategy decompressor = CompressionStrategy.forName(algorithm);
        log.info("Download metadata: size={}, SHA-256={}, compression={}", totalSize, expected, algorithm);

        Files.createDirectories(localPath.getParent() == null ? Paths.get(".") : localPath.getParent());

        java.security.MessageDigest md;
        try { md = java.security.MessageDigest.getInstance("SHA-256"); }
        catch (Exception e) { throw new RuntimeException(e); }

        try (OutputStream out = new BufferedOutputStream(Files.newOutputStream(localPath), 65536)) {
            boolean done = false;
            while (!done) {
                Frame chunk = client.receive();
                switch (chunk.getCommand()) {
                    case DOWNLOAD_CHUNK -> {
                        if (!com.javaftp.integrity.ChunkVerifier.verify(chunk)) {
                            throw new IOException("CRC32 mismatch on download chunk seq=" + chunk.getSequenceNumber());
                        }
                        byte[] wireData  = chunk.getPayload();
                        byte[] plainData = chunk.isCompressed()
                                ? decompressor.decompress(wireData)
                                : wireData;
                        out.write(plainData);
                        md.update(plainData);
                        log.debug("Chunk seq={}: {} wire bytes → {} plain bytes",
                                chunk.getSequenceNumber(), wireData.length, plainData.length);
                    }
                    case DOWNLOAD_DONE -> done = true;
                    case NACK -> throw new IOException("Server NACK during download");
                    default -> throw new ProtocolException("Unexpected frame: " + chunk.getCommand());
                }
            }
        }

        byte[] actualDigest = md.digest();
        String actualHex    = ChecksumUtil.toHex(actualDigest);
        if (!expected.isEmpty() && !actualHex.equalsIgnoreCase(expected)) {
            Files.deleteIfExists(localPath);
            throw new IOException("Download FAILED: SHA-256 mismatch. expected=" + expected + " actual=" + actualHex);
        }
        log.info("Download complete: '{}' ({} bytes) SHA-256 verified", remoteName, totalSize);
    }

    // ── LIST ──────────────────────────────────────────────────────────────

    public String list() throws IOException {
        client.send(Frame.builder(Command.LIST).sessionId(client.getSessionId()).build());
        Frame resp = client.receive();
        assertCommand(resp, Command.ACK, "LIST response");
        return new String(resp.getPayload(), StandardCharsets.UTF_8);
    }

    // ── AUTH ──────────────────────────────────────────────────────────────

    public void auth(String username, String password) throws IOException {
        String body = username + "\0" + password;
        client.send(Frame.builder(Command.AUTH)
                .sessionId(client.getSessionId())
                .payload(body.getBytes(StandardCharsets.UTF_8))
                .build());

        Frame resp = client.receive();
        if (resp.getCommand() == Command.NACK) throw new IOException("Authentication failed");
        assertCommand(resp, Command.AUTH_OK, "AUTH response");

        if (resp.getPayloadLength() >= 4) {
            byte[] p = resp.getPayload();
            int sid = ((p[0] & 0xFF) << 24) | ((p[1] & 0xFF) << 16)
                    | ((p[2] & 0xFF) <<  8) |  (p[3] & 0xFF);
            client.setSessionId(sid);
            log.info("Authenticated — session ID: {}", sid);
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    private static void assertCommand(Frame frame, Command expected, String ctx) throws IOException {
        if (frame.getCommand() != expected) {
            throw new ProtocolException(ctx + ": expected " + expected + ", got " + frame.getCommand());
        }
    }

    private static long parseResumeOffset(Frame ack) {
        try {
            String body = new String(ack.getPayload(), StandardCharsets.UTF_8);
            String[] parts = body.split("\0", 2);
            return parts.length > 1 ? Long.parseLong(parts[1]) : 0L;
        } catch (Exception e) { return 0L; }
    }

    private static byte[] copyOf(byte[] src, int len) {
        byte[] dst = new byte[len];
        System.arraycopy(src, 0, dst, 0, len);
        return dst;
    }

    private static int intProp(Properties p, String key, int def) {
        try { return Integer.parseInt(p.getProperty(key, String.valueOf(def)).trim()); }
        catch (NumberFormatException e) { return def; }
    }

    private static class SessionManager {
        static String generateToken(String f, long s) {
            return com.javaftp.server.SessionManager.generateToken(f, s);
        }
    }
}
