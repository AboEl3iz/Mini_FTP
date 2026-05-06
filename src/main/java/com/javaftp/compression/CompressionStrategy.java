package com.javaftp.compression;

import java.io.IOException;

/**
 * Strategy interface for per-chunk compression.
 * Implementations: {@link DeflateCompressor}, {@link GZIPCompressor}, {@link NoOpCompressor}.
 *
 * <p>Per PRD §6.3, compression is negotiated during {@code UPLOAD_INIT} /
 * {@code DOWNLOAD_INIT} and applied per-chunk before CRC32 is computed.
 * The {@code COMPRESSED} flag (bit 1) is set in every compressed frame's header.
 */
public interface CompressionStrategy {

    /**
     * Compresses {@code data} and returns the compressed bytes.
     *
     * @param data raw (uncompressed) chunk bytes
     * @return compressed bytes
     * @throws IOException on compression error
     */
    byte[] compress(byte[] data) throws IOException;

    /**
     * Decompresses {@code data} and returns the original bytes.
     *
     * @param data compressed chunk bytes
     * @return decompressed bytes
     * @throws IOException on decompression error
     */
    byte[] decompress(byte[] data) throws IOException;

    /**
     * Returns the algorithm name used in protocol negotiation.
     * Values: "NONE", "DEFLATE", "GZIP"
     */
    String algorithmName();

    /**
     * Factory method: returns the strategy for the given name.
     * Falls back to {@link NoOpCompressor} for unknown names.
     */
    static CompressionStrategy forName(String name) {
        if (name == null) return new NoOpCompressor();
        return switch (name.toUpperCase()) {
            case "DEFLATE" -> new DeflateCompressor();
            case "GZIP"    -> new GZIPCompressor();
            default        -> new NoOpCompressor();
        };
    }
}
