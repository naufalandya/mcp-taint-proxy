package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/naufalandya/mcp-taint-proxy/internal/domain"
	"github.com/naufalandya/mcp-taint-proxy/internal/policy"
)

// UpstreamFunc forwards a JSON-RPC request frame to an upstream MCP server and returns the raw response JSON.
type UpstreamFunc func(ctx context.Context, payload []byte) ([]byte, error)

// HTTPProxy exposes an HTTP MCP JSON-RPC gateway along with human-in-the-loop approval
// and live session taint inspection APIs.
type HTTPProxy struct {
	Interceptor *Interceptor
	Upstream    UpstreamFunc
	mux         *http.ServeMux
}

// NewHTTPProxy creates an HTTPProxy forwarding allowed MCP requests to upstreamURL.
func NewHTTPProxy(interceptor *Interceptor, upstreamURL string, client *http.Client) *HTTPProxy {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	var upstream UpstreamFunc
	if strings.TrimSpace(upstreamURL) != "" {
		upstream = func(ctx context.Context, payload []byte) ([]byte, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, upstreamURL, bytes.NewReader(payload))
			if err != nil {
				return nil, err
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err != nil {
				return nil, err
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
			if err != nil {
				return nil, err
			}
			if resp.StatusCode >= 400 {
				return nil, fmt.Errorf("upstream status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
			}
			return body, nil
		}
	}
	return NewHTTPProxyWithUpstream(interceptor, upstream)
}

// NewHTTPProxyWithUpstream creates an HTTPProxy using a custom upstream transport callback.
func NewHTTPProxyWithUpstream(interceptor *Interceptor, upstream UpstreamFunc) *HTTPProxy {
	p := &HTTPProxy{
		Interceptor: interceptor,
		Upstream:    upstream,
		mux:         http.NewServeMux(),
	}
	p.registerRoutes()
	return p
}

// ServeHTTP dispatches HTTP requests to the registered MCP and control-plane endpoints.
func (p *HTTPProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mux.ServeHTTP(w, r)
}

func (p *HTTPProxy) registerRoutes() {
	p.mux.HandleFunc("GET /health", p.handleHealth)
	p.mux.HandleFunc("POST /mcp", p.handleMCP)
	p.mux.HandleFunc("POST /rpc", p.handleMCP)
	p.mux.HandleFunc("GET /v1/sessions", p.handleListSessions)
	p.mux.HandleFunc("GET /v1/sessions/{id}/taint", p.handleSessionTaint)
	p.mux.HandleFunc("GET /v1/approvals", p.handleListApprovals)
	p.mux.HandleFunc("GET /v1/approvals/{id}", p.handleGetApproval)
	p.mux.HandleFunc("POST /v1/approvals/{id}/approve", p.handleApproveTicket)
	p.mux.HandleFunc("POST /v1/approvals/{id}/deny", p.handleDenyTicket)
}

func (p *HTTPProxy) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "ok",
		"service":  "mcp-taint-proxy",
		"sessions": len(p.Interceptor.Tracker.ListSessions()),
	})
}

func (p *HTTPProxy) handleMCP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, NewErrorResponse(nil, ErrCodeParseError, "failed to read request body"))
		return
	}

	var req Request
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, NewErrorResponse(nil, ErrCodeParseError, "invalid JSON-RPC payload"))
		return
	}

	sessionID := strings.TrimSpace(r.Header.Get("X-MCP-Session-ID"))
	if sessionID == "" {
		sessionID = "default"
	}
	headerTicket := strings.TrimSpace(r.Header.Get("X-MCP-Approval-Ticket"))

	if req.Method == "tools/call" {
		var params ToolCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
			writeJSON(w, http.StatusBadRequest, NewErrorResponse(req.ID, ErrCodeInvalidRequest, "invalid tools/call params"))
			return
		}
		ticketID := headerTicket
		if ticketID == "" && params.Meta != nil {
			ticketID = params.Meta.ApprovalTicketID
		}

		decision, cleanedArgs, start := p.Interceptor.BeforeToolCall(sessionID, "http", params.Name, params.Arguments, ticketID)
		if decision.Action != domain.ActionAllow {
			status := http.StatusForbidden
			if decision.Action == domain.ActionRequireApproval {
				status = http.StatusAccepted
			}
			writeJSON(w, status, NewPolicyErrorResponse(req.ID, decision))
			return
		}

		if p.Upstream == nil {
			writeJSON(w, http.StatusBadGateway, NewErrorResponse(req.ID, ErrCodeUpstreamError, "no upstream MCP server configured"))
			return
		}

		forwardReq := req
		if cleanedParams, err := json.Marshal(ToolCallParams{Name: params.Name, Arguments: cleanedArgs}); err == nil {
			forwardReq.Params = cleanedParams
		}
		forwardPayload, err := json.Marshal(forwardReq)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, NewErrorResponse(req.ID, ErrCodeInternalError, "marshal forwarded request failed"))
			return
		}

		upstreamResp, err := p.Upstream(r.Context(), forwardPayload)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, NewErrorResponse(req.ID, ErrCodeUpstreamError, err.Error()))
			return
		}

		p.Interceptor.AfterToolCall(sessionID, "http", params.Name, cleanedArgs, upstreamResp, start, decision)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(upstreamResp)
		return
	}

	if p.Upstream == nil {
		writeJSON(w, http.StatusBadGateway, NewErrorResponse(req.ID, ErrCodeUpstreamError, "no upstream MCP server configured"))
		return
	}

	start := time.Now()
	upstreamResp, err := p.Upstream(r.Context(), body)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, NewErrorResponse(req.ID, ErrCodeUpstreamError, err.Error()))
		return
	}

	if req.Method == "resources/read" {
		var params ResourceReadParams
		_ = json.Unmarshal(req.Params, &params)
		p.Interceptor.AfterResourceRead(sessionID, "http", params.URI, upstreamResp, start)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(upstreamResp)
}

func (p *HTTPProxy) handleListSessions(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"sessions": p.Interceptor.Tracker.ListSessions(),
	})
}

func (p *HTTPProxy) handleSessionTaint(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, ok := p.Interceptor.Tracker.Snapshot(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "session not found"})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (p *HTTPProxy) handleListApprovals(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"approvals": p.Interceptor.Engine.Approvals().List(),
	})
}

func (p *HTTPProxy) handleGetApproval(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ticket, ok := p.Interceptor.Engine.Approvals().Get(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "approval ticket not found"})
		return
	}
	writeJSON(w, http.StatusOK, ticket)
}

type approvalDecisionPayload struct {
	ApprovedBy string `json:"approved_by"`
}

func (p *HTTPProxy) handleApproveTicket(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var payload approvalDecisionPayload
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&payload)

	ticket, err := p.Interceptor.Engine.Approvals().Approve(id, payload.ApprovedBy)
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ticket)
}

func (p *HTTPProxy) handleDenyTicket(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var payload approvalDecisionPayload
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&payload)

	ticket, err := p.Interceptor.Engine.Approvals().Deny(id, payload.ApprovedBy)
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ticket)
}

func writeApprovalErr(w http.ResponseWriter, err error) {
	status := http.StatusConflict
	if errors.Is(err, policy.ErrTicketNotFound) {
		status = http.StatusNotFound
	} else if errors.Is(err, policy.ErrTicketExpired) {
		status = http.StatusGone
	}
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
