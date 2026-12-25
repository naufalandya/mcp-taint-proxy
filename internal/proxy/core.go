package proxy

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/naufalandya/mcp-taint-proxy/internal/audit"
	"github.com/naufalandya/mcp-taint-proxy/internal/domain"
	"github.com/naufalandya/mcp-taint-proxy/internal/policy"
	"github.com/naufalandya/mcp-taint-proxy/internal/taint"
)

// Interceptor coordinates policy evaluation, session taint tracking, approval verification,
// and structured secret-free audit logging across stdio, HTTP, and simulation transports.
type Interceptor struct {
	Engine  *policy.Engine
	Tracker *taint.Tracker
	Audit   *audit.Logger
}

// NewInterceptor constructs an Interceptor. A nil audit logger defaults to audit.NopLogger().
func NewInterceptor(engine *policy.Engine, tracker *taint.Tracker, logger *audit.Logger) *Interceptor {
	if logger == nil {
		logger = audit.NopLogger()
	}
	return &Interceptor{
		Engine:  engine,
		Tracker: tracker,
		Audit:   logger,
	}
}

// BeforeToolCall evaluates an incoming MCP tools/call invocation before it reaches downstream.
// If blocked or approval-gated, it updates counters and emits an audit record immediately.
func (i *Interceptor) BeforeToolCall(
	sessionID string,
	transport string,
	toolName string,
	rawArgs json.RawMessage,
	approvalTicketID string,
) (domain.PolicyDecision, json.RawMessage, time.Time) {
	start := time.Now()
	if sessionID == "" {
		sessionID = "default"
	}

	inlineTicket, cleanedArgs := ExtractAndStripApprovalTicket(rawArgs)
	if approvalTicketID == "" {
		approvalTicketID = inlineTicket
	}

	state := i.Tracker.GetOrCreate(sessionID)
	decision := i.Engine.Evaluate(state, toolName, cleanedArgs, approvalTicketID)

	if decision.Action != domain.ActionAllow {
		i.Tracker.RecordCall(sessionID, true)
		_ = i.Audit.Log(domain.AuditRecord{
			Timestamp:        time.Now().UTC(),
			SessionID:        sessionID,
			Transport:        transport,
			RPCMethod:        "tools/call",
			ToolName:         toolName,
			ArgsSHA256:       audit.HashArguments(cleanedArgs),
			Decision:         decision.Action,
			RuleID:           decision.RuleID,
			Reason:           decision.Reason,
			ApprovalTicketID: decision.ApprovalTicketID,
			ActiveTaints:     decision.ActiveTaints,
			DurationMicros:   time.Since(start).Microseconds(),
		})
	}

	return decision, cleanedArgs, start
}

// AfterToolCall updates session taint state based on both tool capability classes and
// content inspection of the downstream response payload, then writes an audit record.
func (i *Interceptor) AfterToolCall(
	sessionID string,
	transport string,
	toolName string,
	cleanedArgs json.RawMessage,
	responsePayload []byte,
	start time.Time,
	decision domain.PolicyDecision,
) []domain.TaintLabel {
	if sessionID == "" {
		sessionID = "default"
	}
	i.Tracker.RecordCall(sessionID, false)

	var added []domain.TaintLabel
	if def, ok := i.Engine.ToolDefinition(toolName); ok {
		added = append(added, i.Tracker.TaintFromToolCapabilities(sessionID, toolName, def.Capabilities)...)
	}
	inspected := i.Tracker.InspectResponse(sessionID, toolName, responsePayload)
	added = append(added, inspected...)

	state, _ := i.Tracker.Snapshot(sessionID)
	_ = i.Audit.Log(domain.AuditRecord{
		Timestamp:        time.Now().UTC(),
		SessionID:        sessionID,
		Transport:        transport,
		RPCMethod:        "tools/call",
		ToolName:         toolName,
		ArgsSHA256:       audit.HashArguments(cleanedArgs),
		Decision:         decision.Action,
		RuleID:           decision.RuleID,
		Reason:           decision.Reason,
		ApprovalTicketID: decision.ApprovalTicketID,
		ActiveTaints:     state.SortedLabels(),
		AddedTaints:      added,
		DurationMicros:   time.Since(start).Microseconds(),
	})

	return added
}

// AfterResourceRead applies URI-based and content-based taints after an MCP resources/read call.
func (i *Interceptor) AfterResourceRead(
	sessionID string,
	transport string,
	uri string,
	responsePayload []byte,
	start time.Time,
) []domain.TaintLabel {
	if sessionID == "" {
		sessionID = "default"
	}
	i.Tracker.RecordCall(sessionID, false)

	lowerURI := strings.ToLower(uri)
	var added []domain.TaintLabel
	switch {
	case strings.HasPrefix(lowerURI, "http://"), strings.HasPrefix(lowerURI, "https://"):
		if i.Tracker.AddTaint(sessionID, "resources/read", domain.TaintUntrustedContent, "resource_uri", "read external HTTP resource") {
			added = append(added, domain.TaintUntrustedContent)
		}
	case strings.HasPrefix(lowerURI, "secret://"), strings.HasPrefix(lowerURI, "env://"), strings.HasPrefix(lowerURI, "vault://"):
		if i.Tracker.AddTaint(sessionID, "resources/read", domain.TaintSecretData, "resource_uri", "read secret resource URI") {
			added = append(added, domain.TaintSecretData)
		}
	}

	added = append(added, i.Tracker.InspectResponse(sessionID, "resources/read", responsePayload)...)
	state, _ := i.Tracker.Snapshot(sessionID)

	rawURI, _ := json.Marshal(map[string]string{"uri": uri})
	_ = i.Audit.Log(domain.AuditRecord{
		Timestamp:      time.Now().UTC(),
		SessionID:      sessionID,
		Transport:      transport,
		RPCMethod:      "resources/read",
		ToolName:       "resources/read",
		ArgsSHA256:     audit.HashArguments(rawURI),
		Decision:       domain.ActionAllow,
		RuleID:         "resource_read_monitored",
		Reason:         "monitored resource read",
		ActiveTaints:   state.SortedLabels(),
		AddedTaints:    added,
		DurationMicros: time.Since(start).Microseconds(),
	})
	return added
}
