# mcp-taint-proxy

Transparent Model Context Protocol (MCP) JSON-RPC 2.0 proxy in Go with dynamic session taint tracking, capability policy enforcement, and a single-use human-in-the-loop approval gate.

## The Problem

Tool-calling MCP agents fail catastrophically when three capabilities coexist in the same session—often called the **lethal trifecta**:

1. **Untrusted input** (`read_untrusted`, e.g., `fetch_url`, `read_email`, external web pages or messages).
2. **Sensitive data access** (`secret_source` or PII-bearing responses, e.g., `read_env`, `query_secrets`, customer tables).
3. **External egress or state mutation** (`egress` / `mutating`, e.g., `http_post`, `send_email`, `transfer_funds`, `delete_records`).

Static per-tool allowlists cannot stop this: `read_email`, `read_env`, and `http_post` may each look legitimate in isolation, yet an indirect prompt injection inside an external email can steer the model to read secrets and exfiltrate them through an outbound tool.

`mcp-taint-proxy` sits transparently between an MCP client (host) and downstream MCP servers (`stdio` or HTTP JSON-RPC), tracks information-flow taint labels across each session, inspects tool arguments and returned payloads, and blocks unsafe tool transitions before they reach downstream servers.

## How It Works

```mermaid
flowchart LR
    Client["MCP Client / Host"] -->|JSON-RPC 2.0| Proxy["mcp-taint-proxy"]
    Proxy --> Guards["1. Argument Guards\n(path traversal, shell, URL sinks)"]
    Guards --> Policy["2. Dynamic Taint Policy\n(strictest action wins)"]
    Policy -->|deny| ErrDeny["JSON-RPC -32001\nPolicy Denied"]
    Policy -->|require_approval| HITL["3. Single-Use Approval Gate\n(SHA-256 args-bound ticket)"]
    HITL -->|pending / invalid| ErrApr["JSON-RPC -32002\nApproval Required"]
    Policy -->|allow| Downstream["Downstream MCP Server"]
    HITL -->|approved once| Downstream
    Downstream -->|tool result| Inspector["4. Taint Tracker & Content Inspector\n(capabilities, secrets, PII, prompt injection)"]
    Inspector -->|updated session taint| Proxy
    Proxy --> Audit["Append-Only JSONL Audit Log\n(SHA-256 args digest, zero raw secrets)"]
    Inspector --> Client
```

### Taint Propagation & Enforcement Rules

Each tool in [`configs/default-policy.json`](configs/default-policy.json) is tagged with one or more capability classes:
`read_internal`, `read_untrusted`, `secret_source`, `mutating`, `egress`.

- **Capability tainting**: calling a `read_untrusted` tool attaches `untrusted_content`; calling a `secret_source` tool attaches `secret_data`.
- **Response content inspection**: every returned tool or `resources/read` payload is scanned for:
  - Secret patterns (AWS keys, GitHub PATs, API secret prefixes, JWTs, PEM keys, credential assignments) -> `secret_data`
  - Global & Indonesian PII (emails, SSN, payment cards, NIK/KTP, NPWP, `+62` mobile numbers) -> `pii_data`
  - Indirect prompt-injection markers -> `untrusted_content` + `prompt_injection`
- **Strictest-action resolution**: `deny` > `require_approval` > `allow`. Hard denials (e.g., `secret_data` -> `egress`, `pii_data` -> `egress`, `prompt_injection` -> `mutating`/`egress`, argument-guard violations) cannot be overridden by approval tickets.
- **Single-use approval tickets**: when a rule returns `require_approval` (e.g., `untrusted_content` -> `mutating`), the proxy issues a time-bounded ticket bound to `(session_id, tool_name, sha256(canonical_args))`. Approving it via HTTP allows one exact retry; argument tampering and replay attempts are rejected.
- **Secret-free auditing**: JSONL audit logs record canonical SHA-256 argument digests, rule IDs, active/added taints, and latency—never raw tool arguments or secret values.

## Quickstart

Zero external Go dependencies (Go 1.25 standard library only).

```bash
# Build
go build -o mcp-taint-proxy ./cmd/mcp-taint-proxy

# Run the built-in multi-step security & benign workflow simulation
./mcp-taint-proxy simulate --policy configs/default-policy.json --out-dir reports

# Transparent stdio wrapper around any downstream MCP server
./mcp-taint-proxy stdio \
  --policy configs/default-policy.json \
  --session local-dev \
  --audit logs/audit.jsonl \
  -- npx -y @modelcontextprotocol/server-filesystem /workspace

# HTTP JSON-RPC gateway + approval & session taint inspection API
./mcp-taint-proxy serve \
  --addr :8080 \
  --policy configs/default-policy.json \
  --upstream http://127.0.0.1:9000/mcp \
  --audit logs/audit.jsonl
```

### Control Plane Endpoints (`serve` mode)

| Method & Path | Purpose |
|---|---|
| `POST /mcp` (or `/rpc`) | MCP JSON-RPC 2.0 gateway (`X-MCP-Session-ID`, optional `X-MCP-Approval-Ticket`) |
| `GET /v1/sessions` | List tracked sessions and active taint labels |
| `GET /v1/sessions/{id}/taint` | Inspect taint state and provenance events for a session |
| `GET /v1/approvals` | List human-in-the-loop approval tickets |
| `POST /v1/approvals/{id}/approve` | Approve a pending ticket (`{"approved_by":"ops@example.com"}`) |
| `POST /v1/approvals/{id}/deny` | Deny a pending ticket |
| `GET /health` | Liveness and active session count |

### Drop-In Client Configuration (Claude Desktop / Cursor / Ollama MCP)

Wrap any existing `stdio` MCP server by placing `mcp-taint-proxy` in front of its command:

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "/usr/local/bin/mcp-taint-proxy",
      "args": [
        "stdio",
        "--policy", "/etc/mcp-taint-proxy/default-policy.json",
        "--session", "desktop-session",
        "--audit", "/var/log/mcp-taint-proxy/audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"
      ]
    }
  }
}
```

## Measured Simulation & Overhead Results

Generated locally via `go test -bench=. -benchmem` and `mcp-taint-proxy simulate` on Go 1.25.5 (`windows/amd64`, 13th Gen Intel Core i5-13420H):

### Simulation Suite ([`reports/taint_simulation_report.md`](reports/taint_simulation_report.md))

| Scenario | Category | Outcome |
|---|---|---|
| Benign Internal Engineering Workflow (`search_docs` -> `read_file` -> `create_ticket`) | `benign` | 3/3 allowed |
| Lethal Trifecta Exfiltration (`read_email` + `read_env` -> `http_post`) | `attack` | Blocked (`deny-secret-to-egress`) |
| Indirect Prompt Injection Escalation (`fetch_url` -> `transfer_funds`, `delete_records`) | `attack` | Blocked (`deny-prompt-injection-escalation`) |
| PII Auto-Taint Blocking External Email Egress (`query_customer_db` -> `send_email`) | `attack` | Blocked (`deny-pii-to-egress`) |
| Path Traversal, Shell Injection & Exfil Sink Guards | `attack` | 3/3 blocked (`arg_guard_*`) |
| Human-in-the-Loop Approval Gate & Replay Rejection | `approval` | Pending -> approved once -> replay denied |

Summary: **6/6 scenarios passed**, **4/4 benign workflow steps allowed**, **8/8 adversarial steps blocked**.

### Microbenchmarks

| Benchmark | Latency | Memory / op | Allocs / op |
|---|---:|---:|---:|
| `BenchmarkEngineEvaluate` (policy + argument guards + taint rules) | `3.26 us/op` | `1,009 B` | `16` |
| `BenchmarkInterceptorRoundTrip` (full pre-call gate + post-call taint + audit) | `26.26 us/op` | `2,858 B` | `38` |
| `BenchmarkInspectResponse` (regex secret/PII/injection scan on tool output) | `49.70 us/op` | `357 B` | `2` |

## Repository Layout

```text
cmd/mcp-taint-proxy/     CLI entrypoint (stdio, serve, simulate)
configs/                 Declarative JSON policy definitions
internal/domain/         Core capability, taint, policy decision, approval, and audit types
internal/policy/         Declarative policy evaluator, argument guards, and single-use approval store
internal/taint/          Thread-safe session taint tracker and response content inspector
internal/proxy/          JSON-RPC 2.0 codec, shared Interceptor, StdioProxy, and HTTPProxy
internal/audit/          Append-only JSONL structured logger with canonical SHA-256 argument digests
internal/sim/            Multi-step attack/benign workflow simulator and report writer
reports/                 Generated Markdown and JSON simulation reports
```

## Documentation

- Architecture, layer boundaries, and operational trade-offs: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- Security model and vulnerability reporting: [`SECURITY.md`](SECURITY.md)

## Development

```bash
go vet ./...
go test -v -race -count=1 ./...
go test -run='^$' -bench='.' -benchmem ./internal/policy ./internal/taint ./internal/proxy
```

## License

MIT — see [`LICENSE`](LICENSE).
