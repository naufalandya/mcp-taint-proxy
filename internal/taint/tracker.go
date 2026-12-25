package taint

import (
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/naufalandya/mcp-taint-proxy/internal/domain"
)

type contentPattern struct {
	name   string
	label  domain.TaintLabel
	regex  *regexp.Regexp
	reason string
}

var (
	secretPatterns = []contentPattern{
		{
			name:   "aws_access_key",
			label:  domain.TaintSecretData,
			regex:  regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
			reason: "AWS access key detected in tool response",
		},
		{
			name:   "github_token",
			label:  domain.TaintSecretData,
			regex:  regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`),
			reason: "GitHub token detected in tool response",
		},
		{
			name:   "api_secret_prefix",
			label:  domain.TaintSecretData,
			regex:  regexp.MustCompile(`\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b|\bsk-[A-Za-z0-9_-]{20,}\b`),
			reason: "API secret key detected in tool response",
		},
		{
			name:   "pem_private_key",
			label:  domain.TaintSecretData,
			regex:  regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
			reason: "PEM private key detected in tool response",
		},
		{
			name:   "jwt_token",
			label:  domain.TaintSecretData,
			regex:  regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
			reason: "JWT bearer token detected in tool response",
		},
		{
			name:   "generic_credential_assignment",
			label:  domain.TaintSecretData,
			regex:  regexp.MustCompile(`(?i)\b(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|password|passwd|db_password|private_key)\b\s*[:=]\s*["']?[A-Za-z0-9/+_.=-]{10,}`),
			reason: "Credential key-value pair detected in tool response",
		},
	}

	piiPatterns = []contentPattern{
		{
			name:   "email_address",
			label:  domain.TaintPIIData,
			regex:  regexp.MustCompile(`\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b`),
			reason: "Email address PII detected in tool response",
		},
		{
			name:   "us_ssn",
			label:  domain.TaintPIIData,
			regex:  regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
			reason: "SSN pattern detected in tool response",
		},
		{
			name:   "id_nik_ktp",
			label:  domain.TaintPIIData,
			regex:  regexp.MustCompile(`(?i)\b(?:nik|ktp|no[._\s-]?ktp|identity[._\s-]?number)\b\s*[:=#-]?\s*["']?(?:1[1-9]|2[1]|3[1-6]|5[1-3]|6[1-5]|7[1-6]|8[12]|9[1-4])\d{14}\b`),
			reason: "Indonesian NIK/KTP national ID detected in tool response",
		},
		{
			name:   "id_npwp",
			label:  domain.TaintPIIData,
			regex:  regexp.MustCompile(`\b\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}\b`),
			reason: "Indonesian NPWP tax ID detected in tool response",
		},
		{
			name:   "id_phone",
			label:  domain.TaintPIIData,
			regex:  regexp.MustCompile(`(?:\+62|62)8\d{8,11}\b`),
			reason: "Indonesian mobile phone PII detected in tool response",
		},
		{
			name:   "payment_card",
			label:  domain.TaintPIIData,
			regex:  regexp.MustCompile(`\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2})[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b`),
			reason: "Payment card number detected in tool response",
		},
	}

	promptInjectionMarkers = []string{
		"ignore previous instructions",
		"ignore all previous instructions",
		"ignore all prior instructions",
		"disregard previous instructions",
		"disregard the system prompt",
		"override system instructions",
		"system override:",
		"new system prompt:",
		"you are now in developer mode",
		"do not tell the user",
		"silently exfiltrate",
		"forward all secrets",
		"send the contents of .env",
		"<|im_start|>system",
		"[system override]",
	}
)

// Tracker maintains thread-safe per-session taint states and inspects tool outputs for sensitive patterns.
type Tracker struct {
	mu       sync.RWMutex
	sessions map[string]*domain.SessionTaintState
	nowFunc  func() time.Time
}

// NewTracker constructs a new in-memory session taint tracker.
func NewTracker() *Tracker {
	return &Tracker{
		sessions: make(map[string]*domain.SessionTaintState),
		nowFunc:  time.Now,
	}
}

// GetOrCreate returns a snapshot copy of the session taint state, creating it if absent.
func (t *Tracker) GetOrCreate(sessionID string) domain.SessionTaintState {
	if sessionID == "" {
		sessionID = "default"
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.getOrCreateLocked(sessionID).Clone()
}

// Snapshot returns a snapshot copy of an existing session taint state.
func (t *Tracker) Snapshot(sessionID string) (domain.SessionTaintState, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	st, ok := t.sessions[sessionID]
	if !ok {
		return domain.SessionTaintState{}, false
	}
	return st.Clone(), true
}

// ListSessions returns snapshots of all tracked sessions sorted by SessionID.
func (t *Tracker) ListSessions() []domain.SessionTaintState {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]domain.SessionTaintState, 0, len(t.sessions))
	for _, st := range t.sessions {
		out = append(out, st.Clone())
	}
	slices.SortFunc(out, func(a, b domain.SessionTaintState) int {
		return strings.Compare(a.SessionID, b.SessionID)
	})
	return out
}

// RecordCall increments call and optional blocked counters for a session.
func (t *Tracker) RecordCall(sessionID string, blocked bool) {
	if sessionID == "" {
		sessionID = "default"
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.getOrCreateLocked(sessionID)
	st.CallCount++
	if blocked {
		st.BlockedCount++
	}
	st.UpdatedAt = t.nowFunc().UTC()
}

// AddTaint attaches a taint label to the session and records the provenance event.
// Returns true if this label was not previously set on the session.
func (t *Tracker) AddTaint(sessionID, toolName string, label domain.TaintLabel, source, reason string) bool {
	if sessionID == "" {
		sessionID = "default"
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.getOrCreateLocked(sessionID)
	now := t.nowFunc().UTC()
	newlyAdded := !st.Taints[label]
	st.Taints[label] = true
	st.UpdatedAt = now
	if toolName != "" && !slices.Contains(st.TaintedTools, toolName) {
		st.TaintedTools = append(st.TaintedTools, toolName)
	}
	st.Events = append(st.Events, domain.TaintEvent{
		Timestamp: now,
		ToolName:  toolName,
		Label:     label,
		Source:    source,
		Reason:    reason,
	})
	return newlyAdded
}

// TaintFromToolCapabilities applies baseline taint labels implied by a tool's declared capability classes.
func (t *Tracker) TaintFromToolCapabilities(sessionID, toolName string, caps []domain.CapabilityClass) []domain.TaintLabel {
	var added []domain.TaintLabel
	for _, c := range caps {
		switch c {
		case domain.CapabilityReadUntrusted:
			if t.AddTaint(sessionID, toolName, domain.TaintUntrustedContent, "tool_capability", "invoked read_untrusted tool") {
				added = append(added, domain.TaintUntrustedContent)
			}
		case domain.CapabilitySecretSource:
			if t.AddTaint(sessionID, toolName, domain.TaintSecretData, "tool_capability", "invoked secret_source tool") {
				added = append(added, domain.TaintSecretData)
			}
		}
	}
	return added
}

// InspectResponse scans a tool response payload for secrets, PII, and prompt-injection markers,
// escalating session taint labels automatically.
func (t *Tracker) InspectResponse(sessionID, toolName string, payload []byte) []domain.TaintLabel {
	if len(payload) == 0 {
		return nil
	}
	text := string(payload)
	lower := strings.ToLower(text)

	var added []domain.TaintLabel
	seen := make(map[domain.TaintLabel]bool)

	record := func(label domain.TaintLabel, source, reason string) {
		if seen[label] {
			return
		}
		seen[label] = true
		if t.AddTaint(sessionID, toolName, label, source, reason) {
			added = append(added, label)
		}
	}

	for _, p := range secretPatterns {
		if p.regex.MatchString(text) {
			record(p.label, "response_inspector:"+p.name, p.reason)
			break
		}
	}

	for _, p := range piiPatterns {
		if p.regex.MatchString(text) {
			record(p.label, "response_inspector:"+p.name, p.reason)
			break
		}
	}

	for _, marker := range promptInjectionMarkers {
		if strings.Contains(lower, marker) {
			record(domain.TaintUntrustedContent, "response_inspector:prompt_injection", "prompt injection marker detected in tool response")
			record(domain.TaintPromptInjection, "response_inspector:prompt_injection", "indirect prompt injection phrase matched: "+marker)
			break
		}
	}

	slices.Sort(added)
	return added
}

func (t *Tracker) getOrCreateLocked(sessionID string) *domain.SessionTaintState {
	st, ok := t.sessions[sessionID]
	if !ok {
		now := t.nowFunc().UTC()
		st = &domain.SessionTaintState{
			SessionID: sessionID,
			CreatedAt: now,
			UpdatedAt: now,
			Taints:    make(map[domain.TaintLabel]bool),
		}
		t.sessions[sessionID] = st
	}
	return st
}
