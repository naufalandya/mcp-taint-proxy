# Architecture — `mcp-taint-proxy`

`mcp-taint-proxy` is a transparent Model Context Protocol (MCP) JSON-RPC 2.0 proxy that enforces dynamic session-level information-flow control, argument safety guards, and single-use human-in-the-loop approvals across `stdio` and HTTP transports using the Go standard library only.

## 1. Layer Boundaries & Dependency Graph

The codebase follows a strict inward dependency hierarchy enforced by [`internal/domain/arch_test.go`](../internal/domain/arch_test.go):

| Layer | Packages | Responsibilities | Allowed Internal Dependencies |
|---|---|---|---|
| **Domain** | `internal/domain` | Capabilities, taint labels, policy decisions, approval ticket lifecycle, audit record types | None (stdlib `slices`, `time` only; zero `net/http`, `os/exec`, `os`) |
| **Core Services** | `internal/taint`, `internal/audit`, `internal/policy` | Thread-safe session taint tracker & response scanner; secret-free JSONL logger & canonical SHA-256 argument hashing; declarative policy engine, argument guards, and single-use approval store | `internal/domain` (and `policy` -> `audit` for canonical argument hashing); zero `net/http` or `os/exec` |
| **Transport & Adapters** | `internal/proxy` | Shared `Interceptor` coordinator, JSON-RPC 2.0 codec, `StdioProxy` child process wrapper, `HTTPProxy` gateway & control-plane endpoints | `internal/domain`, `internal/audit`, `internal/policy`, `internal/taint` |
| **Harnesses & Entrypoint** | `internal/sim`, `cmd/mcp-taint-proxy` | Multi-step attack/benign workflow simulator, report generation, CLI wiring (`stdio`, `serve`, `simulate`) | All internal packages |

## 2. Request & Information-Flow Lifecycle

```mermaid
flowchart TD
    Client["MCP Client / Host<br/>(stdio or HTTP)"] --> Transport["Transport Adapter<br/>(StdioProxy / HTTPProxy)"]
    Transport --> Codec["JSON-RPC 2.0 Codec<br/>(tools/call, resources/read)"]
    Codec --> Pre["Interceptor.BeforeToolCall"]

    subgraph Core["Pure Core Enforcement (Zero Transport Coupling)"]
        Pre --> TrackerGet["taint.Tracker.GetOrCreate<br/>(SessionTaintState snapshot)"]
        TrackerGet --> Engine["policy.Engine.Evaluate"]
        Engine --> Guards["1. Static Argument Guards<br/>(path traversal, shell metachars, URL allowlist, exfil sinks)"]
        Guards --> Rules["2. Dynamic Taint Rules<br/>(strictest action: deny > require_approval > allow)"]
        Rules --> Approval["3. ApprovalStore<br/>(single-use ticket bound to session + tool + SHA-256 args)"]
    end

    Approval -->|deny| DenyRPC["JSON-RPC -32001<br/>Policy Denied"]
    Approval -->|require_approval| AprRPC["JSON-RPC -32002<br/>Approval Required + Ticket ID"]
    Approval -->|allow / approved once| Downstream["Downstream MCP Server"]

    Downstream --> Post["Interceptor.AfterToolCall / AfterResourceRead"]
    Post --> CapTaint["Capability-Based Tainting<br/>(read_untrusted, secret_source, URI schemes)"]
    CapTaint --> ContentScan["Response Content Inspector<br/>(secrets, PII, indirect prompt injection)"]
    ContentScan --> TrackerMut["taint.Tracker<br/>(monotonic session taint update)"]
    TrackerMut --> Audit["audit.Logger<br/>(append-only JSONL, SHA-256 args digest)"]
    DenyRPC --> Audit
    AprRPC --> Audit
    Post --> Client
```

## 3. Security Invariants & Guarantees

- **Strictest-Action Dominance:** Rule evaluation resolves deterministically with `deny > require_approval > allow`. Hard denials (e.g., `secret_data` or `pii_data` flowing to `egress`, `prompt_injection` escalating to `mutating`/`egress`, or argument-guard violations) cannot be bypassed by approval tickets.
- **Monotonic Session Tainting:** Once a session acquires a taint label (`untrusted_content`, `secret_data`, `pii_data`, `prompt_injection`) from either a tool capability class, a resource URI scheme, or returned content inspection, the label persists for the lifetime of that session.
- **Cryptographic Argument Binding & Replay Prevention:** Every human-in-the-loop `ApprovalTicket` is bound to `(session_id, tool_name, sha256(canonical_args))` with an explicit TTL (`approval_ttl_seconds`). Consuming an approved ticket atomically transitions it to `consumed`; replaying the ticket or altering any argument field fails closed.
- **Secret-Free Structured Auditing:** Audit records persist canonical SHA-256 argument digests (`args_sha256`), active/added taint labels, rule IDs, and microsecond latencies—never raw tool arguments or response payloads.
- **Bounded Frame & Body Reads:** HTTP request and upstream response reads are capped (`io.LimitReader` at 4 MiB) to mitigate unbounded memory allocation.

## 4. Operational Trade-Offs

| Area | Design Choice | Trade-Off & Mitigation |
|---|---|---|
| **Session & Approval State** | In-memory `sync.RWMutex`-protected maps in `taint.Tracker` and `policy.ApprovalStore` | Sub-30 µs local interception with zero external infrastructure; does not survive restarts or share state across horizontally scaled replicas without sticky session routing or a shared backing store. |
| **Content Inspection** | Compiled regex detectors for credentials, global/Indonesian PII, and prompt-injection markers | Predictable microsecond latency and deterministic behavior; obfuscated, encrypted, or novel secret formats require capability-level tainting (`secret_source` / `read_untrusted`) as the primary defense. |
| **Control-Plane Auth** | `HTTPProxy` exposes `/v1/sessions` and `/v1/approvals/{id}/approve` directly on its `http.ServeMux` | Simple local/sidecar deployment; production multi-user deployments must place `/v1/*` behind an authenticated reverse proxy, mTLS, or loopback-only network policy. |
| **Monotonic Tainting** | Taint labels never decay automatically within a session | Prevents stealthy multi-turn laundering, at the cost of requiring a fresh session ID when an operator intentionally begins an unrelated clean workflow. |
