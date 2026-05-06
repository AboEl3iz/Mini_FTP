package com.javaftp.server;

import com.javaftp.util.Logger;

import java.io.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.stream.Collectors;

/**
 * Server-side file storage layer.
 *
 * <p>Responsibilities:
 * <ul>
 *   <li>Atomic partial writes (append-with-offset via {@link RandomAccessFile})</li>
 *   <li>Directory listing</li>
 *   <li>Final file verification gate (rename temp → final)</li>
 * </ul>
 *
 * Files are written to {@code storageRoot} configured in {@code jftp.properties}.
 * Incomplete uploads are written to {@code <name>.part} until {@link #finalizeUpload}
 * is called.
 */
public class FileStore {

    private static final Logger log = Logger.forClass(FileStore.class);

    private final Path storageRoot;

    public FileStore(String storagePath) {
        this.storageRoot = Paths.get(storagePath);
        try {
            Files.createDirectories(storageRoot);
        } catch (IOException e) {
            throw new RuntimeException("Cannot create storage directory: " + storagePath, e);
        }
        log.info("FileStore initialized at: {}", storageRoot.toAbsolutePath());
    }

    // ── Upload path ───────────────────────────────────────────────────────

    /**
     * Returns the temporary partial-upload file path for {@code filename}.
     */
    public Path partPath(String filename) {
        return storageRoot.resolve(sanitize(filename) + ".part");
    }

    /**
     * Returns the final storage path for {@code filename}.
     */
    public Path finalPath(String filename) {
        return storageRoot.resolve(sanitize(filename));
    }

    /**
     * Writes {@code data} at byte {@code offset} in the partial upload file.
     * Creates the file if it does not exist.
     *
     * @param filename target filename
     * @param offset   byte offset to write at (enables resume)
     * @param data     chunk bytes to write
     */
    public void writeChunk(String filename, long offset, byte[] data) throws IOException {
        Path part = partPath(filename);
        Files.createDirectories(part.getParent());

        try (RandomAccessFile raf = new RandomAccessFile(part.toFile(), "rw")) {
            raf.seek(offset);
            raf.write(data);
        }
        log.debug("Wrote {} bytes at offset {} to {}", data.length, offset, part.getFileName());
    }

    /**
     * Returns the current byte length of the partial upload file (0 if it doesn't exist).
     * Used for resume offset calculation.
     */
    public long getPartialSize(String filename) {
        Path part = partPath(filename);
        if (!Files.exists(part)) return 0L;
        return part.toFile().length();
    }

    /**
     * Renames the {@code .part} file to its final name once the upload is verified.
     *
     * @throws IOException if the rename fails
     */
    public void finalizeUpload(String filename) throws IOException {
        Path part  = partPath(filename);
        Path final_ = finalPath(filename);
        Files.move(part, final_, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        log.info("Upload finalized: {}", final_.getFileName());
    }

    /**
     * Deletes the partial upload (called when SHA-256 verification fails).
     */
    public void abortUpload(String filename) {
        try {
            Files.deleteIfExists(partPath(filename));
            log.warn("Aborted upload, deleted partial: {}", filename);
        } catch (IOException e) {
            log.error("Failed to delete partial upload: {}", filename, e);
        }
    }

    // ── Download path ─────────────────────────────────────────────────────

    /**
     * Returns an InputStream for an existing file (for download).
     *
     * @throws FileNotFoundException if the file does not exist
     */
    public InputStream openForDownload(String filename) throws IOException {
        Path path = finalPath(filename);
        if (!Files.exists(path)) {
            throw new FileNotFoundException("File not found: " + filename);
        }
        return new BufferedInputStream(Files.newInputStream(path), 65536);
    }

    /**
     * Returns the byte length of an existing file (for DOWNLOAD_INIT metadata).
     */
    public long fileSize(String filename) throws IOException {
        return Files.size(finalPath(filename));
    }

    /**
     * Returns true if the file exists in the store (upload complete).
     */
    public boolean exists(String filename) {
        return Files.exists(finalPath(filename));
    }

    // ── Directory listing ─────────────────────────────────────────────────

    /**
     * Returns a newline-separated listing of all completed files in the store.
     * Format: {@code <filename>\t<size_bytes>}
     */
    public String listFiles() throws IOException {
        try (var stream = Files.list(storageRoot)) {
            return stream
                    .filter(p -> !p.getFileName().toString().endsWith(".part"))
                    .map(p -> {
                        try {
                            return p.getFileName() + "\t" + Files.size(p) + " bytes";
                        } catch (IOException e) {
                            return p.getFileName().toString();
                        }
                    })
                    .sorted()
                    .collect(Collectors.joining("\n"));
        }
    }

    // ── Safety ────────────────────────────────────────────────────────────

    /**
     * Strips path traversal attempts from filenames.
     */
    static String sanitize(String filename) {
        // Remove any path separators and traversal sequences
        return Paths.get(filename).getFileName().toString()
                .replaceAll("\\.\\.", "")
                .replaceAll("[/\\\\]", "_");
    }
}
