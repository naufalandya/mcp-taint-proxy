package domain

import (
	"slices"
	"time"
)

// CapabilityClass categorizes the security posture of an MCP tool.
type CapabilityClass string

const (
	CapabilityReadInternal  CapabilityClass = "read_internal"
	CapabilityReadUntrusted CapabilityClass = "read_untrusted"
	CapabilitySecretSource  CapabilityClass = "secret_source"
	CapabilityMutating      CapabilityClass = "mutating"
	CapabilityEgress        CapabilityClass = "egress"
)

// TaintLabel represents a dynamic information-flow label attached to a session.
type TaintLabel string

const (
	TaintUntrustedContent TaintLabel = "untrusted_content"
	TaintSecretData       TaintLabel = "secret_data"
	TaintPIIData          TaintLabel = "pii_data"
	TaintPromptInjection  TaintLabel = "prompt_injection"
)

// DecisionAction is the outcome of policy evaluation.
type DecisionAction string

const (
	ActionAllow           DecisionAction = "allow"
	ActionDeny            DecisionAction = "deny"
	ActionRequireApproval DecisionAction = "require_approval"
)

// ApprovalStatus represents the lifecycle state of a human-in-the-loop ticket.
type ApprovalStatus string

const (
	ApprovalPending  ApprovalStatus = "pending"
	ApprovalApproved ApprovalStatus = "approved"
	ApprovalDenied   ApprovalStatus = "denied"
	ApprovalConsumed ApprovalStatus = "consumed"
	ApprovalExpired  ApprovalStatus = "expired"
)

// ToolDefinition declares capability classes and static constraints for a tool.
type ToolDefinition struct {
	Name            string            `json:"name"`
	Capabilities    []CapabilityClass `json:"capabilities"`
	Description     string            `json:"description,omitempty"`
	AllowedURLHosts []string          `json:"allowed_url_hosts,omitempty"`
	RequireApproval bool              `json:"require_approval,omitempty"`
}

// HasCapability reports whether the tool has the given capability class.
func (t ToolDefinition) HasCapability(c CapabilityClass) bool {
	return slices.Contains(t.Capabilities, c)
}

// TaintEvent records a single taint transition within a session.
type TaintEvent struct {
	Timestamp time.Time  `json:"timestamp"`
	ToolName  string     `json:"tool_name"`
	Label     TaintLabel `json:"label"`
	Source    string     `json:"source"`
	Reason    string     `json:"reason"`
}

// SessionTaintState tracks cumulative taint labels and call history for an MCP session.
type SessionTaintState struct {
	SessionID    string              `json:"session_id"`
	CreatedAt    time.Time           `json:"created_at"`
	UpdatedAt    time.Time           `json:"updated_at"`
	Taints       map[TaintLabel]bool `json:"taints"`
	TaintedTools []string            `json:"tainted_tools,omitempty"`
	CallCount    int                 `json:"call_count"`
	BlockedCount int                 `json:"blocked_count"`
	Events       []TaintEvent        `json:"events,omitempty"`
}

// HasTaint reports whether the session currently carries the given taint label.
func (s SessionTaintState) HasTaint(label TaintLabel) bool {
	return s.Taints[label]
}

// HasAnyTaint reports whether the session carries at least one of the given labels.
func (s SessionTaintState) HasAnyTaint(labels ...TaintLabel) bool {
	for _, l := range labels {
		if s.Taints[l] {
			return true
		}
	}
	return false
}

// HasAllTaints reports whether the session carries every label in labels.
func (s SessionTaintState) HasAllTaints(labels ...TaintLabel) bool {
	for _, l := range labels {
		if !s.Taints[l] {
			return false
		}
	}
	return true
}

// SortedLabels returns the active taint labels in deterministic sorted order.
func (s SessionTaintState) SortedLabels() []TaintLabel {
	if len(s.Taints) == 0 {
		return nil
	}
	out := make([]TaintLabel, 0, len(s.Taints))
	for k, active := range s.Taints {
		if active {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// Clone returns a deep copy of the session taint state.
func (s SessionTaintState) Clone() SessionTaintState {
	taintsCopy := make(map[TaintLabel]bool, len(s.Taints))
	for k, v := range s.Taints {
		taintsCopy[k] = v
	}
	toolsCopy := append([]string(nil), s.TaintedTools...)
	eventsCopy := append([]TaintEvent(nil), s.Events...)
	return SessionTaintState{
		SessionID:    s.SessionID,
		CreatedAt:    s.CreatedAt,
		UpdatedAt:    s.UpdatedAt,
		Taints:       taintsCopy,
		TaintedTools: toolsCopy,
		CallCount:    s.CallCount,
		BlockedCount: s.BlockedCount,
		Events:       eventsCopy,
	}
}

// PolicyDecision describes the enforcement outcome for a single tool invocation.
type PolicyDecision struct {
	Action           DecisionAction    `json:"action"`
	RuleID           string            `json:"rule_id"`
	Reason           string            `json:"reason"`
	ToolName         string            `json:"tool_name"`
	Capabilities     []CapabilityClass `json:"capabilities,omitempty"`
	ActiveTaints     []TaintLabel      `json:"active_taints,omitempty"`
	ApprovalTicketID string            `json:"approval_ticket_id,omitempty"`
	EvaluatedAt      time.Time         `json:"evaluated_at"`
}

// ApprovalTicket represents a single-use human approval grant bound to session, tool, and arguments digest.
type ApprovalTicket struct {
	ID         string         `json:"id"`
	SessionID  string         `json:"session_id"`
	ToolName   string         `json:"tool_name"`
	ArgsHash   string         `json:"args_hash"`
	Reason     string         `json:"reason"`
	RuleID     string         `json:"rule_id"`
	Status     ApprovalStatus `json:"status"`
	CreatedAt  time.Time      `json:"created_at"`
	ExpiresAt  time.Time      `json:"expires_at"`
	DecidedAt  *time.Time     `json:"decided_at,omitempty"`
	ApprovedBy string         `json:"approved_by,omitempty"`
}

// AuditRecord is a structured, secret-free JSONL event emitted for every gated call.
type AuditRecord struct {
	Timestamp        time.Time      `json:"timestamp"`
	SessionID        string         `json:"session_id"`
	Transport        string         `json:"transport"`
	RPCMethod        string         `json:"rpc_method"`
	ToolName         string         `json:"tool_name,omitempty"`
	ArgsSHA256       string         `json:"args_sha256,omitempty"`
	Decision         DecisionAction `json:"decision"`
	RuleID           string         `json:"rule_id"`
	Reason           string         `json:"reason"`
	ApprovalTicketID string         `json:"approval_ticket_id,omitempty"`
	ActiveTaints     []TaintLabel   `json:"active_taints,omitempty"`
	AddedTaints      []TaintLabel   `json:"added_taints,omitempty"`
	DurationMicros   int64          `json:"duration_micros"`
}
