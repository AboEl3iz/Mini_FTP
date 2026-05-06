package com.javaftp.util;

import org.slf4j.LoggerFactory;

/**
 * Thin structured logger wrapper around SLF4J.
 * <p>
 * Usage: {@code Logger log = Logger.forClass(MyClass.class);}
 */
public final class Logger {

    private final org.slf4j.Logger delegate;

    private Logger(Class<?> clazz) {
        this.delegate = LoggerFactory.getLogger(clazz);
    }

    public static Logger forClass(Class<?> clazz) {
        return new Logger(clazz);
    }

    // ── Delegate methods ──────────────────────────────────────────────────

    public void debug(String msg, Object... args) { delegate.debug(msg, args); }
    public void info (String msg, Object... args) { delegate.info (msg, args); }
    public void warn (String msg, Object... args) { delegate.warn (msg, args); }
    public void error(String msg, Object... args) { delegate.error(msg, args); }
    public void error(String msg, Throwable t)    { delegate.error(msg, t); }

    /** Logs a frame at DEBUG level with full field breakdown. */
    public void frame(String direction, com.javaftp.protocol.Frame frame) {
        delegate.debug("[{}] {}", direction, frame);
    }
}
