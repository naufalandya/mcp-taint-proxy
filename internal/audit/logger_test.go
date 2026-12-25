package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/naufalandya/mcp-taint-proxy/internal/domain"
)

func TestHashArgumentsCanonicalAndDeterministic(t *testing.T) {
	a := json.RawMessage(`{"b": 2, "a": "secret-value-123"}`)
	b := json.RawMessage(`{  "a":"secret-value-123", "b":2 }`)
	c := json.RawMessage(`{"a": "different", "b": 2}`)

	ha := HashArguments(a)
	hb := HashArguments(b)
	hc := HashArguments(c)

	if len(ha) != 64 {
		t.Fatalf("expected 64-char SHA-256 hex digest, got %d chars", len(ha))
	}
	if ha != hb {
		t.Fatalf("expected identical canonical hashes, got %s vs %s", ha, hb)
	}
	if ha == hc {
		t.Fatalf("expected distinct hashes for different payloads")
	}
}

func TestLoggerWritesJSONLWithoutRawSecrets(t *testing.T) {
	var buf bytes.Buffer
	logger := NewWriterLogger(&buf)

	secretArg := json.RawMessage(`{"token":"sk-live-supersecretvalue9999999"}`)
	rec := domain.AuditRecord{
		Timestamp:      time.Now().UTC(),
		SessionID:      "sess-1",
		Transport:      "http",
		RPCMethod:      "tools/call",
		ToolName:       "http_post",
		ArgsSHA256:     HashArguments(secretArg),
		Decision:       domain.ActionDeny,
		RuleID:         "deny-secret-to-egress",
		Reason:         "blocked",
		ActiveTaints:   []domain.TaintLabel{domain.TaintSecretData},
		DurationMicros: 42,
	}

	if err := logger.Log(rec); err != nil {
		t.Fatalf("Log failed: %v", err)
	}

	line := buf.String()
	if strings.Contains(line, "sk-live-supersecretvalue9999999") {
		t.Fatalf("raw secret leaked into audit log: %s", line)
	}
	if !strings.HasSuffix(line, "\n") {
		t.Fatalf("expected newline-delimited JSONL record")
	}

	var decoded domain.AuditRecord
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &decoded); err != nil {
		t.Fatalf("unmarshal logged record: %v", err)
	}
	if decoded.ArgsSHA256 != rec.ArgsSHA256 || decoded.RuleID != "deny-secret-to-egress" {
		t.Fatalf("unexpected decoded record: %+v", decoded)
	}
}

func TestFileLoggerAppendsJSONL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit", "events.jsonl")

	logger, err := NewFileLogger(path)
	if err != nil {
		t.Fatalf("NewFileLogger: %v", err)
	}
	defer logger.Close()

	for i := range 2 {
		if err := logger.Log(domain.AuditRecord{
			Timestamp: time.Now().UTC(),
			SessionID: "s",
			ToolName:  "read_file",
			Decision:  domain.ActionAllow,
			RuleID:    "default_allow",
			Reason:    "ok",
		}); err != nil {
			t.Fatalf("Log %d failed: %v", i, err)
		}
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSONL lines, got %d", len(lines))
	}
}
