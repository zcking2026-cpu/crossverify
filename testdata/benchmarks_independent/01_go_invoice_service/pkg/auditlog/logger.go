package auditlog

import (
	"bufio"
	"fmt"
	"os"
	"sync"
)

// Logger writes structured invoice lifecycle events to a file with explicit teardown.
type Logger struct {
	mu   sync.Mutex
	file *os.File
	buf  *bufio.Writer
}

// Open creates or opens an append-only audit log file.
func Open(path string) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	return &Logger{file: f, buf: bufio.NewWriter(f)}, nil
}

// Record appends a single audit line and flushes it safely.
func (l *Logger) Record(event string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := fmt.Fprintln(l.buf, event); err != nil {
		return fmt.Errorf("write audit event: %w", err)
	}
	return l.buf.Flush()
}

// Close flushes and closes the underlying file handle.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.buf.Flush(); err != nil {
		_ = l.file.Close()
		return err
	}
	return l.file.Close()
}
