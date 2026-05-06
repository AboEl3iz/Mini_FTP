package com.javaftp.compression;

/**
 * Pass-through compressor — no compression applied.
 * Used when {@code transfer.compression=NONE} or when the MIME type
 * indicates the file is already compressed.
 */
public class NoOpCompressor implements CompressionStrategy {

    @Override
    public byte[] compress(byte[] data) { return data; }

    @Override
    public byte[] decompress(byte[] data) { return data; }

    @Override
    public String algorithmName() { return "NONE"; }
}
