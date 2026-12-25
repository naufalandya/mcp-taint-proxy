package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/naufalandya/mcp-taint-proxy/internal/domain"
)

// Logger writes append-only JSONL audit records without ever persisting raw tool arguments or secrets.
type Logger struct {
	mu     sync.Mutex
	w      io.Writer
	closer io.Closer
}

// NewWriterLogger creates an audit logger backed by any io.Writer.
func NewWriterLogger(w io.Writer) *Logger {
	return &Logger{w: w}
}

// NewFileLogger opens or creates an append-only JSONL audit log file with 0600 permissions.
func NewFileLogger(path string) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("create audit directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit file: %w", err)
	}
	return &Logger{w: f, closer: f}, nil
}

// NopLogger returns a logger that silently discards records.
func NopLogger() *Logger {
	return &Logger{w: io.Discard}
}

// Log marshals rec as a single JSON line and appends it to the underlying writer.
func (l *Logger) Log(rec domain.AuditRecord) error {
	if l == nil || l.w == nil {
		return nil
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal audit record: %w", err)
	}
	data = append(data, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.w.Write(data); err != nil {
		return fmt.Errorf("write audit record: %w", err)
	}
	return nil
}

// Close closes the underlying file handle if owned by the logger.
func (l *Logger) Close() error {
	if l == nil || l.closer == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.closer.Close()
}

// HashArguments returns a deterministic SHA-256 hex digest of canonicalized JSON arguments.
// Raw argument payloads are never logged to audit streams.
func HashArguments(raw json.RawMessage) string {
	trimmed := canonicalizeJSON(raw)
	sum := sha256.Sum256(trimmed)
	return hex.EncodeToString(sum[:])
}

func canonicalizeJSON(raw json.RawMessage) []byte {
	if len(raw) == 0 {
		return []byte("{}")
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return raw
	}
	canonical, err := json.Marshal(parsed)
	if err != nil {
		return raw
	}
	return canonical
}
