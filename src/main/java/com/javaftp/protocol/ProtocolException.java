package com.javaftp.protocol;

/**
 * Thrown when a received byte stream violates the JavaFTP protocol:
 * bad magic bytes, unknown command codes, or malformed headers.
 */
public class ProtocolException extends java.io.IOException {

    public ProtocolException(String message) {
        super(message);
    }

    public ProtocolException(String message, Throwable cause) {
        super(message, cause);
    }
}
