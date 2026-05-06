package com.javaftp.server;

import com.javaftp.util.Logger;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Manages per-connection sessions and upload resume state.
 *
 * <h3>Stage 3: disk-persisted session files</h3>
 * On every chunk window ACK, the session's {@code bytesReceived} is flushed to
 * {@code <sessionPath>/<token>.session} (a simple Java properties file).  On
 * reconnect, a {@code RESUME_QUERY} looks up the token on disk before falling
 * back to in-memory state, so resume survives process restarts.
 *
 * <pre>
 * .jftp_sessions/
 *   ├── &lt;token&gt;.session   ← filename, offset, totalSize, timestamp
 *   └── &lt;token&gt;.chunks    ← (future: bitmap of received chunks)
 * </pre>
 *
 * <h3>Session GC</h3>
 * A background thread removes session files older than {@code server.session.ttl.seconds}.
 */
public class SessionManager {

    private static final Logger log = Logger.forClass(SessionManager.class);

    // ── Inner session state ───────────────────────────────────────────────

    public static class SessionState {
        public final int    sessionId;
        public final String token;
        public final String filename;
        public final long   totalSize;
        public volatile long  bytesReceived;
        public final Instant  createdAt;

        SessionState(int id, String token, String filename, long totalSize) {
            this.sessionId     = id;
            this.token         = token;
            this.filename      = filename;
            this.totalSize     = totalSize;
            this.bytesReceived = 0;
            this.createdAt     = Instant.now();
        }
    }

    // ── State ─────────────────────────────────────────────────────────────

    private final AtomicInteger              nextId      = new AtomicInteger(1);
    private final Map<Integer, SessionState> byId        = new ConcurrentHashMap<>();
    private final Map<String,  SessionState> byToken     = new ConcurrentHashMap<>();
    private final long                       ttlSeconds;
    private final Path                       sessionDir;
    private final ScheduledExecutorService   gcExecutor;

    public SessionManager(Properties config) {
        this.ttlSeconds  = longProp(config, "server.session.ttl.seconds", 3600L);
        this.sessionDir  = Paths.get(
                config.getProperty("server.session.path", ".jftp_sessions"));

        try { Files.createDirectories(sessionDir); }
        catch (IOException e) {
            throw new RuntimeException("Cannot create session directory: " + sessionDir, e);
        }

        this.gcExecutor = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "session-gc");
            t.setDaemon(true);
            return t;
        });
        gcExecutor.scheduleAtFixedRate(this::gc, 5, 5, TimeUnit.MINUTES);
        log.info("SessionManager started — sessionDir={}, TTL={}s", sessionDir, ttlSeconds);
    }

    // ── Session creation ──────────────────────────────────────────────────

    public int newSession() {
        return nextId.getAndIncrement();
    }

    public SessionState createUploadSession(int sessionId, String token,
                                            String filename, long totalSize) {
        SessionState s = new SessionState(sessionId, token, filename, totalSize);

        // Check disk for pre-existing resume state (survives server restarts)
        long diskOffset = loadOffsetFromDisk(token);
        if (diskOffset > 0) {
            s.bytesReceived = diskOffset;
            log.info("Loaded resume state from disk: token={}, offset={}", token, diskOffset);
        }

        byId.put(sessionId, s);
        byToken.put(token, s);
        persistToDisk(s);
        log.debug("Upload session created: id={}, token={}, file={}, size={}",
                sessionId, token, filename, totalSize);
        return s;
    }

    // ── Resume ────────────────────────────────────────────────────────────

    /**
     * Returns the confirmed resume offset for a token.
     * Checks in-memory first, falls back to disk.
     *
     * @return offset ≥ 0, or 0 if no session found
     */
    public long getResumeOffset(String token) {
        SessionState s = byToken.get(token);
        if (s != null) return s.bytesReceived;
        // Disk fallback
        long diskOffset = loadOffsetFromDisk(token);
        log.info("Resume query (disk fallback): token={}, offset={}", token, diskOffset);
        return Math.max(0, diskOffset);
    }

    public void updateBytesReceived(String token, long bytes) {
        SessionState s = byToken.get(token);
        if (s != null) {
            s.bytesReceived = bytes;
            persistToDisk(s);   // flush to disk for crash-safety
        }
    }

    public void completeSession(String token) {
        SessionState s = byToken.remove(token);
        if (s != null) {
            byId.remove(s.sessionId);
            deleteSessionFiles(token);
            log.debug("Session completed and removed: token={}", token);
        }
    }

    // ── Token generation ──────────────────────────────────────────────────

    public static String generateToken(String filename, long fileSize) {
        try {
            String input = filename + ":" + fileSize + ":" + System.currentTimeMillis();
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(64);
            for (byte b : hash) sb.append(String.format("%02x", b & 0xFF));
            return sb.toString();
        } catch (Exception e) {
            throw new RuntimeException("SHA-256 unavailable", e);
        }
    }

    // ── Disk persistence ──────────────────────────────────────────────────

    private Path sessionFile(String token) {
        return sessionDir.resolve(token + ".session");
    }

    private void persistToDisk(SessionState s) {
        Properties p = new Properties();
        p.setProperty("filename",       s.filename);
        p.setProperty("totalSize",      String.valueOf(s.totalSize));
        p.setProperty("bytesReceived",  String.valueOf(s.bytesReceived));
        p.setProperty("createdAt",      s.createdAt.toString());
        p.setProperty("token",          s.token);

        try (OutputStream out = Files.newOutputStream(sessionFile(s.token))) {
            p.store(out, "JavaFTP Session State");
        } catch (IOException e) {
            log.warn("Failed to persist session state for token={}: {}", s.token, e.getMessage());
        }
    }

    private long loadOffsetFromDisk(String token) {
        Path file = sessionFile(token);
        if (!Files.exists(file)) return -1L;
        Properties p = new Properties();
        try (InputStream in = Files.newInputStream(file)) {
            p.load(in);
            return Long.parseLong(p.getProperty("bytesReceived", "-1"));
        } catch (Exception e) {
            return -1L;
        }
    }

    private void deleteSessionFiles(String token) {
        try { Files.deleteIfExists(sessionFile(token)); } catch (IOException ignored) {}
        try { Files.deleteIfExists(sessionDir.resolve(token + ".chunks")); } catch (IOException ignored) {}
    }

    // ── GC ────────────────────────────────────────────────────────────────

    private void gc() {
        Instant cutoff = Instant.now().minusSeconds(ttlSeconds);

        // In-memory GC
        byToken.entrySet().removeIf(e -> {
            boolean expired = e.getValue().createdAt.isBefore(cutoff);
            if (expired) {
                byId.remove(e.getValue().sessionId);
                deleteSessionFiles(e.getKey());
                log.info("Expired session GC'd: token={}", e.getKey());
            }
            return expired;
        });

        // Disk GC — delete orphaned .session files
        try (var stream = Files.list(sessionDir)) {
            stream.filter(p -> p.toString().endsWith(".session"))
                  .filter(p -> {
                      try {
                          return Files.getLastModifiedTime(p).toInstant().isBefore(cutoff);
                      } catch (IOException e) { return false; }
                  })
                  .forEach(p -> {
                      try {
                          Files.deleteIfExists(p);
                          log.info("GC deleted orphaned session file: {}", p.getFileName());
                      } catch (IOException ignored) {}
                  });
        } catch (IOException e) {
            log.warn("GC error listing session dir: {}", e.getMessage());
        }
    }

    public void shutdown() {
        gcExecutor.shutdownNow();
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    private static long longProp(Properties p, String key, long def) {
        try { return Long.parseLong(p.getProperty(key, String.valueOf(def)).trim()); }
        catch (NumberFormatException e) { return def; }
    }
}
