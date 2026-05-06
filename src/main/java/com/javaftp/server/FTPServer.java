package com.javaftp.server;

import com.javaftp.util.Logger;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Properties;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * JavaFTP Server — accepts inbound TCP connections and spawns a
 * {@link ClientHandler} thread per connection.
 *
 * <p>TCP socket options (from PRD §7):
 * <ul>
 *   <li>{@code SO_REUSEADDR = true} — fast restart without TIME_WAIT</li>
 *   <li>{@code SO_RCVBUF   = 256 KB}</li>
 *   <li>Per-client: {@code TCP_NODELAY = true}, {@code SO_KEEPALIVE = true},
 *       {@code SO_SNDBUF = 256 KB}, read timeout = 30 s</li>
 * </ul>
 */
public class FTPServer {

    private static final Logger log = Logger.forClass(FTPServer.class);

    private final int             port;
    private final int             sendBuf;
    private final int             recvBuf;
    private final int             readTimeoutMs;
    private final ExecutorService executor;
    private final Properties      config;
    private final FileStore       fileStore;
    private final SessionManager  sessionManager;
    private final AtomicBoolean   running = new AtomicBoolean(false);

    private ServerSocket serverSocket;

    // ── Constructor ───────────────────────────────────────────────────────

    public FTPServer(Properties config) {
        this.config        = config;
        this.port          = intProp(config, "server.port",           9000);
        this.sendBuf       = intProp(config, "tcp.send.buffer.bytes", 262144);
        this.recvBuf       = intProp(config, "tcp.recv.buffer.bytes", 262144);
        this.readTimeoutMs = intProp(config, "tcp.read.timeout.ms",   30_000);
        int threads        = intProp(config, "server.threads",        50);
        this.executor      = Executors.newFixedThreadPool(threads);
        this.fileStore     = new FileStore(
                config.getProperty("server.storage.path", "./jftp_storage"));
        this.sessionManager = new SessionManager(config);
    }

    // ── Lifecycle ─────────────────────────────────────────────────────────

    public void start() throws IOException {
        serverSocket = new ServerSocket();
        serverSocket.setReuseAddress(true);
        serverSocket.setReceiveBufferSize(recvBuf);
        serverSocket.bind(new java.net.InetSocketAddress(port));

        running.set(true);
        log.info("JavaFTP Server listening on port {}", port);

        while (running.get()) {
            try {
                Socket client = serverSocket.accept();
                configureClientSocket(client);
                log.info("Accepted connection from {}", client.getRemoteSocketAddress());
                executor.submit(new ClientHandler(client, config, fileStore, sessionManager));
            } catch (IOException e) {
                if (running.get()) log.error("Accept error", e);
            }
        }
    }

    public void stop() {
        running.set(false);
        try {
            if (serverSocket != null && !serverSocket.isClosed()) serverSocket.close();
        } catch (IOException e) {
            log.warn("Error closing server socket: {}", e.getMessage());
        }
        sessionManager.shutdown();
        executor.shutdown();
        try {
            if (!executor.awaitTermination(10, TimeUnit.SECONDS)) executor.shutdownNow();
        } catch (InterruptedException e) {
            executor.shutdownNow();
            Thread.currentThread().interrupt();
        }
        log.info("JavaFTP Server stopped.");
    }

    // ── TCP tuning ────────────────────────────────────────────────────────

    private void configureClientSocket(Socket s) throws IOException {
        s.setTcpNoDelay(true);
        s.setKeepAlive(true);
        s.setSoLinger(false, 0);
        s.setSendBufferSize(sendBuf);
        s.setReceiveBufferSize(recvBuf);
        s.setSoTimeout(readTimeoutMs);
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    private static int intProp(Properties p, String key, int def) {
        try { return Integer.parseInt(p.getProperty(key, String.valueOf(def)).trim()); }
        catch (NumberFormatException e) { return def; }
    }

    // ── Entry point ───────────────────────────────────────────────────────

    public static void main(String[] args) throws Exception {
        Properties config = loadProperties();
        FTPServer server = new FTPServer(config);
        Runtime.getRuntime().addShutdownHook(new Thread(server::stop, "shutdown-hook"));
        server.start();
    }

    static Properties loadProperties() throws Exception {
        Properties p = new Properties();
        try (var in = FTPServer.class.getClassLoader()
                                     .getResourceAsStream("jftp.properties")) {
            if (in != null) p.load(in);
        }
        return p;
    }
}
