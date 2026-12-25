package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"time"

	"github.com/naufalandya/mcp-taint-proxy/internal/domain"
)

// StdioProxy transparently intercepts newline-delimited MCP JSON-RPC 2.0 traffic
// between an MCP client (host) and a downstream MCP server over stdio pipes.
type StdioProxy struct {
	Interceptor *Interceptor
	SessionID   string
}

// NewStdioProxy constructs a transparent stdio proxy bound to a session ID.
func NewStdioProxy(interceptor *Interceptor, sessionID string) *StdioProxy {
	if sessionID == "" {
		sessionID = "stdio-session"
	}
	return &StdioProxy{
		Interceptor: interceptor,
		SessionID:   sessionID,
	}
}

// RunSubprocess spawns a downstream MCP server command and proxies clientIn/clientOut to it.
func (p *StdioProxy) RunSubprocess(
	ctx context.Context,
	command string,
	args []string,
	clientIn io.Reader,
	clientOut io.Writer,
	stderrOut io.Writer,
) error {
	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Stderr = stderrOut

	serverIn, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("downstream stdin pipe: %w", err)
	}
	serverOut, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("downstream stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start downstream mcp server %q: %w", command, err)
	}

	serveErr := p.ServePipes(ctx, clientIn, clientOut, serverIn, serverOut)
	_ = serverIn.Close()
	waitErr := cmd.Wait()
	if serveErr != nil {
		return serveErr
	}
	if waitErr != nil && ctx.Err() == nil {
		return fmt.Errorf("downstream server exited: %w", waitErr)
	}
	return nil
}

// ServePipes proxies MCP JSON-RPC 2.0 frames over arbitrary reader/writer pairs.
func (p *StdioProxy) ServePipes(
	ctx context.Context,
	clientIn io.Reader,
	clientOut io.Writer,
	serverIn io.Writer,
	serverOut io.Reader,
) error {
	cReader := bufio.NewReaderSize(clientIn, 64*1024)
	sReader := bufio.NewReaderSize(serverOut, 64*1024)

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		line, err := readLine(cReader)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("read client frame: %w", err)
		}
		if len(line) == 0 {
			continue
		}

		var req Request
		if err := json.Unmarshal(line, &req); err != nil {
			resp := NewErrorResponse(nil, ErrCodeParseError, "invalid JSON-RPC frame")
			if wErr := writeJSONLine(clientOut, resp); wErr != nil {
				return wErr
			}
			continue
		}

		// Handle tools/call with policy gating and post-call taint propagation.
		if req.Method == "tools/call" {
			var params ToolCallParams
			if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
				resp := NewErrorResponse(req.ID, ErrCodeInvalidRequest, "invalid tools/call params")
				if wErr := writeJSONLine(clientOut, resp); wErr != nil {
					return wErr
				}
				continue
			}

			ticketID := ""
			if params.Meta != nil {
				ticketID = params.Meta.ApprovalTicketID
			}

			decision, cleanedArgs, start := p.Interceptor.BeforeToolCall(
				p.SessionID,
				"stdio",
				params.Name,
				params.Arguments,
				ticketID,
			)
			if decision.Action != domain.ActionAllow {
				resp := NewPolicyErrorResponse(req.ID, decision)
				if wErr := writeJSONLine(clientOut, resp); wErr != nil {
					return wErr
				}
				continue
			}

			// Forward cleaned arguments downstream (stripping proxy-only _approval_ticket_id).
			forwardReq := req
			cleanedParams, err := json.Marshal(ToolCallParams{
				Name:      params.Name,
				Arguments: cleanedArgs,
			})
			if err == nil {
				forwardReq.Params = cleanedParams
			}
			forwardBytes, err := json.Marshal(forwardReq)
			if err != nil {
				return fmt.Errorf("marshal forwarded tools/call: %w", err)
			}

			if err := writeRawLine(serverIn, forwardBytes); err != nil {
				return fmt.Errorf("write downstream tools/call: %w", err)
			}
			if req.IsNotification() {
				continue
			}

			respLine, err := readLine(sReader)
			if err != nil {
				return fmt.Errorf("read downstream response: %w", err)
			}

			p.Interceptor.AfterToolCall(p.SessionID, "stdio", params.Name, cleanedArgs, respLine, start, decision)

			if err := writeRawLine(clientOut, respLine); err != nil {
				return fmt.Errorf("write client response: %w", err)
			}
			continue
		}

		// Handle resources/read with post-call taint inspection.
		if req.Method == "resources/read" {
			start := time.Now()
			var params ResourceReadParams
			_ = json.Unmarshal(req.Params, &params)

			if err := writeRawLine(serverIn, line); err != nil {
				return fmt.Errorf("write downstream resources/read: %w", err)
			}
			if req.IsNotification() {
				continue
			}
			respLine, err := readLine(sReader)
			if err != nil {
				return fmt.Errorf("read downstream resources/read response: %w", err)
			}
			p.Interceptor.AfterResourceRead(p.SessionID, "stdio", params.URI, respLine, start)
			if err := writeRawLine(clientOut, respLine); err != nil {
				return fmt.Errorf("write client resources/read response: %w", err)
			}
			continue
		}

		// Pass all other MCP methods (initialize, tools/list, notifications/*, ping) through verbatim.
		if err := writeRawLine(serverIn, line); err != nil {
			return fmt.Errorf("write downstream frame: %w", err)
		}
		if req.IsNotification() {
			continue
		}
		respLine, err := readLine(sReader)
		if err != nil {
			return fmt.Errorf("read downstream frame: %w", err)
		}
		if err := writeRawLine(clientOut, respLine); err != nil {
			return fmt.Errorf("write client frame: %w", err)
		}
	}
}

func readLine(r *bufio.Reader) ([]byte, error) {
	line, err := r.ReadBytes('\n')
	trimmed := bytes.TrimSpace(line)
	if err != nil && len(trimmed) > 0 && errors.Is(err, io.EOF) {
		return trimmed, nil
	}
	return trimmed, err
}

func writeRawLine(w io.Writer, line []byte) error {
	buf := make([]byte, len(line)+1)
	copy(buf, line)
	buf[len(line)] = '\n'
	_, err := w.Write(buf)
	return err
}

func writeJSONLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeRawLine(w, b)
}
