package proxy

import (
	"encoding/json"
	"strings"

	"github.com/naufalandya/mcp-taint-proxy/internal/domain"
)

const (
	JSONRPCVersion = "2.0"

	// Standard JSON-RPC 2.0 error codes
	ErrCodeParseError     = -32700
	ErrCodeInvalidRequest = -32600
	ErrCodeInternalError  = -32603

	// Custom MCP security gateway error codes (JSON-RPC server error range -32000 to -32099)
	ErrCodePolicyDenied     = -32001
	ErrCodeApprovalRequired = -32002
	ErrCodeUpstreamError    = -32003
)

// Request models a JSON-RPC 2.0 request or notification frame.
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// IsNotification reports whether the frame has no request ID.
func (r Request) IsNotification() bool {
	trimmed := strings.TrimSpace(string(r.ID))
	return trimmed == "" || trimmed == "null"
}

// Response models a JSON-RPC 2.0 response frame.
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError models a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// ToolCallMeta holds optional MCP request metadata such as approval ticket IDs.
type ToolCallMeta struct {
	ApprovalTicketID string `json:"approval_ticket_id,omitempty"`
}

// ToolCallParams parses the params object of an MCP tools/call request.
type ToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
	Meta      *ToolCallMeta   `json:"_meta,omitempty"`
}

// ResourceReadParams parses the params object of an MCP resources/read request.
type ResourceReadParams struct {
	URI string `json:"uri"`
}

// NewPolicyErrorResponse builds a JSON-RPC 2.0 error response for denied or approval-gated calls.
func NewPolicyErrorResponse(id json.RawMessage, decision domain.PolicyDecision) Response {
	code := ErrCodePolicyDenied
	msg := "MCP tool call blocked by taint policy: " + decision.Reason
	if decision.Action == domain.ActionRequireApproval {
		code = ErrCodeApprovalRequired
		msg = "MCP tool call requires human approval: " + decision.Reason
	}
	data := map[string]any{
		"action":        decision.Action,
		"rule_id":       decision.RuleID,
		"tool_name":     decision.ToolName,
		"active_taints": decision.ActiveTaints,
	}
	if decision.ApprovalTicketID != "" {
		data["approval_ticket_id"] = decision.ApprovalTicketID
	}
	return Response{
		JSONRPC: JSONRPCVersion,
		ID:      id,
		Error: &RPCError{
			Code:    code,
			Message: msg,
			Data:    data,
		},
	}
}

// NewErrorResponse builds a generic JSON-RPC 2.0 error response.
func NewErrorResponse(id json.RawMessage, code int, message string) Response {
	return Response{
		JSONRPC: JSONRPCVersion,
		ID:      id,
		Error: &RPCError{
			Code:    code,
			Message: message,
		},
	}
}

// ExtractAndStripApprovalTicket checks arguments for an inline "_approval_ticket_id" field,
// returning the ticket ID and cleaned arguments so the canonical argument hash matches
// the original blocked request and the downstream tool never sees proxy-internal fields.
func ExtractAndStripApprovalTicket(rawArgs json.RawMessage) (string, json.RawMessage) {
	if len(rawArgs) == 0 {
		return "", json.RawMessage(`{}`)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(rawArgs, &obj); err != nil || obj == nil {
		return "", rawArgs
	}
	rawTicket, exists := obj["_approval_ticket_id"]
	if !exists {
		return "", rawArgs
	}
	var ticketID string
	_ = json.Unmarshal(rawTicket, &ticketID)
	delete(obj, "_approval_ticket_id")
	cleaned, err := json.Marshal(obj)
	if err != nil {
		return ticketID, rawArgs
	}
	return ticketID, cleaned
}
