# Security Policy

## Scope

`mcp-taint-proxy` enforces dynamic session-level taint policies, static argument guards, single-use approval tickets, and secret-free JSONL auditing at the Model Context Protocol (MCP) JSON-RPC 2.0 boundary.

### In-Scope Vulnerability Classes

- Bypasses of strictest-action policy resolution (`deny > require_approval > allow`).
- Argument-guard evasion (path traversal, shell metacharacters, URL allowlist/exfil sink bypasses).
- Approval ticket replay, cross-session reuse, TTL bypass, or argument-hash mismatch bypasses.
- Taint-state loss, race conditions in `internal/taint`, or leakage of raw secrets/arguments into JSONL audit logs.

### Operational Hardening Requirements

- **Protect Control-Plane Endpoints:** In `serve` mode, `/v1/sessions` and `/v1/approvals/*` do not include built-in authentication. Bind to loopback (`127.0.0.1`) or place behind an authenticated reverse proxy / mTLS gateway before exposing across a network.
- **Pair Content Inspection with Capability Tagging:** Regex secret/PII scanners are defense-in-depth; classify sensitive and untrusted tools explicitly via `secret_source` and `read_untrusted` in your policy file.
- **Default-Deny Unknown Tools:** Keep `unknown_tool_action` set to `deny` or `require_approval` in production configurations.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

1. Use GitHub's **Private Vulnerability Reporting** ("Report a vulnerability" under the repository's **Security** tab), or contact the repository maintainer privately.
2. Include a minimal reproduction (policy file, JSON-RPC sequence, and expected vs. observed decision).
3. Expect an initial acknowledgment within 3 business days and coordinated disclosure once a fix is verified.
