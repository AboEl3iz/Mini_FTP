package com.javaftp.client;

import com.javaftp.protocol.*;
import com.javaftp.util.Logger;

import java.io.*;
import java.net.Socket;
import java.util.Properties;

/**
 * JavaFTP Client — low-level TCP connection to the JavaFTP server.
 *
 * <p>Stage 1 API:
 * <ul>
 *   <li>{@link #connect()} — establish TCP connection, apply socket options</li>
 *   <li>{@link #ping()} — send PING, wait for PING response, return RTT (ms)</li>
 *   <li>{@link #disconnect()} — send DISCONNECT, close socket</li>
 * </ul>
 *
 * Higher-level transfer operations are delegated to {@link TransferManager}
 * in Stage 2.
 */
public class FTPClient {

    private static final Logger log = Logger.forClass(FTPClient.class);

    private final String host;
    private final int    port;
    private final int    sendBuf;
    private final int    recvBuf;
    private final int    readTimeoutMs;

    private Socket       socket;
    private InputStream  rawIn;
    private OutputStream rawOut;

    private int sessionId = 0;

    // ── Constructor ───────────────────────────────────────────────────────

    public FTPClient(Properties config) {
        this.host          = config.getProperty("server.host", "localhost");
        this.port          = intProp(config, "server.port",          9000);
        this.sendBuf       = intProp(config, "tcp.send.buffer.bytes", 262144);
        this.recvBuf       = intProp(config, "tcp.recv.buffer.bytes", 262144);
        this.readTimeoutMs = intProp(config, "tcp.read.timeout.ms",   30_000);
    }

    // ── Connection ────────────────────────────────────────────────────────

    /**
     * Opens a TCP connection to the server and applies all socket options.
     *
     * @throws IOException on connection failure
     */
    public void connect() throws IOException {
        socket = new Socket();
        socket.setTcpNoDelay(true);
        socket.setKeepAlive(true);
        socket.setSoLinger(false, 0);
        socket.setSendBufferSize(sendBuf);
        socket.setReceiveBufferSize(recvBuf);
        socket.setSoTimeout(readTimeoutMs);
        socket.connect(new java.net.InetSocketAddress(host, port));

        rawIn  = new BufferedInputStream (socket.getInputStream(),  65536);
        rawOut = new BufferedOutputStream(socket.getOutputStream(), 65536);

        log.info("Connected to {}:{}", host, port);
    }

    /**
     * Sends a PING frame and waits for the server's PING echo response.
     *
     * @return round-trip time in milliseconds
     * @throws IOException if the response is not PING or an I/O error occurs
     */
    public long ping() throws IOException {
        ensureConnected();
        Frame request = Frame.builder(Command.PING)
                .sessionId(sessionId)
                .sequenceNumber(1)
                .build();

        long start = System.currentTimeMillis();
        send(request);

        Frame response = receive();
        long rtt = System.currentTimeMillis() - start;

        if (response.getCommand() != Command.PING) {
            throw new ProtocolException("Expected PING response, got: " + response.getCommand());
        }
        log.info("PONG received — RTT {} ms", rtt);
        return rtt;
    }

    /**
     * Sends a DISCONNECT frame, waits for ACK, then closes the socket.
     */
    public void disconnect() throws IOException {
        if (socket == null || socket.isClosed()) return;
        try {
            Frame disc = Frame.builder(Command.DISCONNECT)
                    .sessionId(sessionId)
                    .build();
            send(disc);
            // best-effort: read the ACK, don't fail if it's missing
            try { receive(); } catch (IOException ignored) {}
        } finally {
            socket.close();
            log.info("Disconnected from {}:{}", host, port);
        }
    }

    // ── Low-level I/O ─────────────────────────────────────────────────────

    /**
     * Sends a frame to the server.
     */
    public void send(Frame frame) throws IOException {
        log.frame("OUT", frame);
        FrameEncoder.encode(frame, rawOut);
        rawOut.flush();
    }

    /**
     * Blocks until a complete frame is received from the server.
     */
    public Frame receive() throws IOException {
        Frame frame = FrameDecoder.decode(rawIn);
        log.frame("IN", frame);
        return frame;
    }

    // ── Accessors ─────────────────────────────────────────────────────────

    public int     getSessionId()          { return sessionId; }
    public void    setSessionId(int id)    { this.sessionId = id; }
    public boolean isConnected()           { return socket != null && socket.isConnected() && !socket.isClosed(); }

    // ── Helpers ───────────────────────────────────────────────────────────

    private void ensureConnected() throws IOException {
        if (!isConnected()) throw new IOException("Not connected to server");
    }

    private static int intProp(Properties p, String key, int def) {
        try { return Integer.parseInt(p.getProperty(key, String.valueOf(def)).trim()); }
        catch (NumberFormatException e) { return def; }
    }

    // ── Entry point ───────────────────────────────────────────────────────

    public static void main(String[] args) throws Exception {
        Properties config = loadProperties();

        // If "ping" arg given: just ping and exit
        if (args.length > 0 && "ping".equalsIgnoreCase(args[0])) {
            FTPClient client = new FTPClient(config);
            client.connect();
            long rtt = client.ping();
            System.out.printf("PONG received from server — RTT: %d ms%n", rtt);
            client.disconnect();
            return;
        }

        // Interactive CLI
        FTPClient client = new FTPClient(config);
        client.connect();
        new CLI(client, config).run();
    }

    static Properties loadProperties() throws Exception {
        Properties p = new Properties();
        try (var in = FTPClient.class.getClassLoader()
                                     .getResourceAsStream("jftp.properties")) {
            if (in != null) p.load(in);
        }
        return p;
    }
}
