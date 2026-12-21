package io.github.msbtff.toolguard.core;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Clock;
import java.util.Objects;
import java.util.function.Consumer;

/**
 * Thread-safe, append-only JSONL file sink for {@link ToolExecutionEvent} and {@link EvidenceRecord}
 * audit streams. Implements both {@link ToolExecutionListener} (for direct session attachment)
 * and {@link Consumer}{@code <String>} (for {@link AuditTrailListener} streaming).
 */
public final class JsonlFileAuditSink implements ToolExecutionListener, Consumer<String>, AutoCloseable {
    private final Path filePath;
    private final AuditLogFormatter formatter;
    private final Clock clock;
    private final boolean flushOnWrite;
    private final Object writeLock = new Object();
    private final BufferedWriter writer;
    private boolean closed;

    public JsonlFileAuditSink(Path filePath) {
        this(filePath, AuditLogFormatter.defaults(), Clock.systemUTC(), true);
    }

    public JsonlFileAuditSink(Path filePath, AuditLogFormatter formatter, Clock clock, boolean flushOnWrite) {
        this.filePath = Objects.requireNonNull(filePath, "filePath");
        this.formatter = Objects.requireNonNull(formatter, "formatter");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.flushOnWrite = flushOnWrite;
        this.writer = openWriter(filePath);
    }

    public Path filePath() {
        return filePath;
    }

    @Override
    public void onEvent(ToolExecutionEvent event) {
        Objects.requireNonNull(event, "event");
        writeLine(formatter.formatEventJson(event, clock.instant()));
    }

    public void writeEvidence(EvidenceRecord record) {
        Objects.requireNonNull(record, "record");
        writeLine(formatter.formatEvidenceJson(record));
    }

    @Override
    public void accept(String jsonLine) {
        writeLine(jsonLine);
    }

    public void writeLine(String jsonLine) {
        Objects.requireNonNull(jsonLine, "jsonLine");
        String singleLine = jsonLine.replace("\r", " ").replace("\n", " ");
        synchronized (writeLock) {
            if (closed) {
                throw new IllegalStateException("JsonlFileAuditSink is closed: " + filePath);
            }
            try {
                writer.write(singleLine);
                writer.newLine();
                if (flushOnWrite) {
                    writer.flush();
                }
            } catch (IOException e) {
                throw new UncheckedIOException("Failed to append audit JSONL line to " + filePath, e);
            }
        }
    }

    public void flush() {
        synchronized (writeLock) {
            if (closed) {
                return;
            }
            try {
                writer.flush();
            } catch (IOException e) {
                throw new UncheckedIOException("Failed to flush audit JSONL sink " + filePath, e);
            }
        }
    }

    @Override
    public void close() {
        synchronized (writeLock) {
            if (closed) {
                return;
            }
            closed = true;
            try {
                writer.flush();
                writer.close();
            } catch (IOException e) {
                throw new UncheckedIOException("Failed to close audit JSONL sink " + filePath, e);
            }
        }
    }

    private static BufferedWriter openWriter(Path path) {
        try {
            Path parent = path.toAbsolutePath().getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            return Files.newBufferedWriter(
                path,
                StandardCharsets.UTF_8,
                StandardOpenOption.CREATE,
                StandardOpenOption.APPEND,
                StandardOpenOption.WRITE
            );
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to open audit JSONL file " + path, e);
        }
    }
}
