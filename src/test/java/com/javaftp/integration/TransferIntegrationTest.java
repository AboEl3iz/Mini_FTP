package com.javaftp.integration;

import com.javaftp.client.FTPClient;
import com.javaftp.client.TransferManager;
import com.javaftp.integrity.ChecksumUtil;
import com.javaftp.server.FTPServer;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.*;
import java.util.Properties;
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/**
 * End-to-end integration tests for JavaFTP file transfer.
 *
 * Each test:
 * <ol>
 *   <li>Starts a real {@link FTPServer} on a random port in a background thread</li>
 *   <li>Connects a {@link FTPClient}</li>
 *   <li>Performs upload and/or download</li>
 *   <li>Verifies the round-tripped file via SHA-256</li>
 *   <li>Shuts down server and cleans up temp files</li>
 * </ol>
 */
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class TransferIntegrationTest {

    private static final int TEST_PORT = 19090;

    private FTPServer      server;
    private Thread         serverThread;
    private FTPClient      client;
    private TransferManager transfer;
    private Path           serverStorage;
    private Path           clientDownloadDir;

    @BeforeEach
    void setUp() throws Exception {
        serverStorage     = Files.createTempDirectory("jftp_test_storage_");
        clientDownloadDir = Files.createTempDirectory("jftp_test_dl_");

        Properties config = buildConfig(TEST_PORT, serverStorage);
        server = new FTPServer(config);

        CountDownLatch ready = new CountDownLatch(1);
        serverThread = new Thread(() -> {
            try {
                ready.countDown();
                server.start();
            } catch (IOException e) {
                if (!e.getMessage().contains("closed")) {
                    System.err.println("Server error: " + e.getMessage());
                }
            }
        }, "test-server");
        serverThread.setDaemon(true);
        serverThread.start();

        // Give server time to bind
        assertTrue(ready.await(3, TimeUnit.SECONDS), "Server did not start in time");
        Thread.sleep(200); // small extra wait for bind

        client = new FTPClient(config);
        client.connect();
        transfer = new TransferManager(client, config);
    }

    @AfterEach
    void tearDown() throws Exception {
        try { client.disconnect(); } catch (Exception ignored) {}
        server.stop();
        serverThread.join(3000);
        deleteRecursive(serverStorage);
        deleteRecursive(clientDownloadDir);
    }

    // ── Tests ─────────────────────────────────────────────────────────────

    @Test
    @Order(1)
    void ping_roundTrip() throws IOException {
        long rtt = client.ping();
        assertTrue(rtt >= 0, "RTT should be non-negative");
    }

    @Test
    @Order(2)
    void upload_smallFile_sha256Matches() throws Exception {
        Path local = createTempFile("hello_world.txt", "Hello, JavaFTP!\n".getBytes());
        transfer.upload(local, "hello_world.txt");

        // Server should have the file
        Path stored = serverStorage.resolve("hello_world.txt");
        assertTrue(Files.exists(stored), "File should exist on server");
        assertArrayEquals(Files.readAllBytes(local), Files.readAllBytes(stored));
    }

    @Test
    @Order(3)
    void upload_thenDownload_sha256Matches() throws Exception {
        // Generate 5 MB of random data
        byte[] data = randomBytes(5 * 1024 * 1024);
        Path local  = createTempFile("test5mb.bin", data);

        transfer.upload(local, "test5mb.bin");

        Path downloaded = clientDownloadDir.resolve("test5mb_dl.bin");
        transfer.download("test5mb.bin", downloaded);

        // SHA-256 of uploaded file must match downloaded file
        byte[] originalHash   = ChecksumUtil.sha256(data);
        byte[] downloadedHash = ChecksumUtil.sha256(Files.readAllBytes(downloaded));
        assertArrayEquals(originalHash, downloadedHash,
                "SHA-256 mismatch after upload→download round-trip");
    }

    @ParameterizedTest
    @Order(4)
    @ValueSource(ints = {1, 512, 1024, 65536, 524288, 1048576})
    void upload_variousSizes_integrityOk(int sizeBytes) throws Exception {
        byte[] data = randomBytes(sizeBytes);
        Path local  = createTempFile("size_" + sizeBytes + ".bin", data);

        transfer.upload(local, "size_" + sizeBytes + ".bin");

        Path dl = clientDownloadDir.resolve("dl_" + sizeBytes + ".bin");
        transfer.download("size_" + sizeBytes + ".bin", dl);

        assertArrayEquals(data, Files.readAllBytes(dl),
                "Data mismatch for size=" + sizeBytes);
    }

    @Test
    @Order(5)
    void list_returnsUploadedFiles() throws Exception {
        byte[] data = randomBytes(1024);
        Path local  = createTempFile("listed.txt", data);
        transfer.upload(local, "listed.txt");

        String listing = transfer.list();
        assertTrue(listing.contains("listed.txt"),
                "Listing should contain 'listed.txt', got: " + listing);
    }

    @Test
    @Order(6)
    void download_nonExistentFile_throwsIOException() {
        assertThrows(IOException.class,
                () -> transfer.download("no_such_file.bin",
                        clientDownloadDir.resolve("out.bin")));
    }

    @Test
    @Order(7)
    void upload_multipleFiles_allIntact() throws Exception {
        int fileCount = 5;
        Path[] locals = new Path[fileCount];
        byte[][] datas = new byte[fileCount][];

        for (int i = 0; i < fileCount; i++) {
            datas[i] = randomBytes(200 * 1024);
            locals[i] = createTempFile("multi_" + i + ".bin", datas[i]);
            transfer.upload(locals[i], "multi_" + i + ".bin");
        }

        for (int i = 0; i < fileCount; i++) {
            Path dl = clientDownloadDir.resolve("multi_dl_" + i + ".bin");
            transfer.download("multi_" + i + ".bin", dl);
            assertArrayEquals(datas[i], Files.readAllBytes(dl),
                    "Mismatch for file " + i);
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    private static Properties buildConfig(int port, Path storage) {
        Properties p = new Properties();
        p.setProperty("server.host",              "localhost");
        p.setProperty("server.port",              String.valueOf(port));
        p.setProperty("server.threads",           "10");
        p.setProperty("server.storage.path",      storage.toAbsolutePath().toString());
        p.setProperty("server.session.path",      storage.resolve("sessions").toAbsolutePath().toString());
        p.setProperty("server.session.ttl.seconds", "3600");
        p.setProperty("server.auth.username",     "admin");
        p.setProperty("server.auth.password",     "secret");
        p.setProperty("server.chunk.size.bytes",  String.valueOf(512 * 1024));
        p.setProperty("transfer.window.size",     "4");
        p.setProperty("transfer.compression",     "NONE");
        p.setProperty("transfer.encryption",      "NONE");
        p.setProperty("tcp.send.buffer.bytes",    "262144");
        p.setProperty("tcp.recv.buffer.bytes",    "262144");
        p.setProperty("tcp.read.timeout.ms",      "10000");
        return p;
    }

    private static byte[] randomBytes(int size) {
        byte[] data = new byte[size];
        new Random(42).nextBytes(data);
        return data;
    }

    private static Path createTempFile(String name, byte[] data) throws IOException {
        Path f = Files.createTempFile("jftp_", "_" + name);
        Files.write(f, data);
        f.toFile().deleteOnExit();
        return f;
    }

    private static void deleteRecursive(Path root) throws IOException {
        if (!Files.exists(root)) return;
        try (var walk = Files.walk(root)) {
            walk.sorted(java.util.Comparator.reverseOrder())
                .map(Path::toFile)
                .forEach(java.io.File::delete);
        }
    }
}
