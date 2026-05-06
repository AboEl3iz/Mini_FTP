package com.javaftp.util;

import java.util.Set;

/**
 * Extension-based MIME type detector for determining whether a file should be
 * compressed before transfer.
 *
 * <p>Per PRD §6.3, compression is skipped for already-compressed file types
 * (e.g., {@code .zip}, {@code .gz}, {@code .mp4}, {@code .jpg}).
 *
 * <p>Detection is purely extension-based — no Apache Tika dependency,
 * keeping the project zero-extra-dependency.
 */
public final class MimeDetector {

    private MimeDetector() {}

    /**
     * File extensions that are already compressed.
     * Adding compression would only increase size and CPU usage.
     */
    private static final Set<String> COMPRESSED_EXTENSIONS = Set.of(
            // Archives
            "zip", "gz", "bz2", "xz", "zst", "7z", "rar", "tar",
            // Images
            "jpg", "jpeg", "png", "gif", "webp", "heic", "avif",
            // Video
            "mp4", "mkv", "avi", "mov", "webm", "flv", "m4v",
            // Audio
            "mp3", "aac", "ogg", "flac", "m4a",
            // Documents
            "pdf", "docx", "xlsx", "pptx", "epub",
            // JVM
            "jar", "war", "ear"
    );

    /**
     * Returns {@code true} if the given filename's extension indicates the file
     * is already compressed and should not be compressed again.
     *
     * @param filename  file name (with or without path prefix)
     * @return {@code true} if compression should be skipped
     */
    public static boolean isAlreadyCompressed(String filename) {
        if (filename == null || filename.isBlank()) return false;
        int dot = filename.lastIndexOf('.');
        if (dot < 0 || dot == filename.length() - 1) return false;
        String ext = filename.substring(dot + 1).toLowerCase();
        return COMPRESSED_EXTENSIONS.contains(ext);
    }

    /**
     * Returns the appropriate compression algorithm name for the given filename.
     * If the file is already compressed, returns {@code "NONE"}.
     *
     * @param filename          file name to check
     * @param requestedAlgorithm the algorithm requested by config (e.g., "DEFLATE")
     * @return effective algorithm name to use
     */
    public static String effectiveAlgorithm(String filename, String requestedAlgorithm) {
        if (isAlreadyCompressed(filename)) {
            return "NONE";
        }
        return requestedAlgorithm != null ? requestedAlgorithm : "NONE";
    }
}
