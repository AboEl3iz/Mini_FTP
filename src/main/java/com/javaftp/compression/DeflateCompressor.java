package com.javaftp.compression;

import java.io.*;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;

/**
 * DEFLATE compression strategy using {@link java.util.zip.Deflater}.
 *
 * <p>Compression level is configurable (default: 6). The raw DEFLATE format
 * (not wrapped in ZLIB or GZIP) is used for minimum overhead.
 */
public class DeflateCompressor implements CompressionStrategy {

    private final int level;

    public DeflateCompressor() {
        this(Deflater.DEFAULT_COMPRESSION);
    }

    public DeflateCompressor(int level) {
        this.level = level;
    }

    @Override
    public byte[] compress(byte[] data) throws IOException {
        Deflater deflater = new Deflater(level, true); // nowrap=true → raw DEFLATE
        deflater.setInput(data);
        deflater.finish();

        try (ByteArrayOutputStream baos = new ByteArrayOutputStream(data.length)) {
            byte[] buf = new byte[8192];
            while (!deflater.finished()) {
                int n = deflater.deflate(buf);
                baos.write(buf, 0, n);
            }
            return baos.toByteArray();
        } finally {
            deflater.end();
        }
    }

    @Override
    public byte[] decompress(byte[] data) throws IOException {
        Inflater inflater = new Inflater(true); // nowrap=true → raw DEFLATE
        inflater.setInput(data);

        try (ByteArrayOutputStream baos = new ByteArrayOutputStream(data.length * 3)) {
            byte[] buf = new byte[8192];
            while (!inflater.finished()) {
                try {
                    int n = inflater.inflate(buf);
                    if (n == 0 && !inflater.finished()) break; // avoid infinite loop on malformed data
                    baos.write(buf, 0, n);
                } catch (java.util.zip.DataFormatException e) {
                    throw new IOException("DEFLATE decompression error", e);
                }
            }
            return baos.toByteArray();
        } finally {
            inflater.end();
        }
    }

    @Override
    public String algorithmName() { return "DEFLATE"; }
}
