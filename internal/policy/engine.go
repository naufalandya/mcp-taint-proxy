package policy

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/naufalandya/mcp-taint-proxy/internal/audit"
	"github.com/naufalandya/mcp-taint-proxy/internal/domain"
)

// ArgumentGuardConfig toggles static and dynamic inspection of tool arguments.
type ArgumentGuardConfig struct {
	BlockPathTraversal        bool `json:"block_path_traversal"`
	BlockShellMetachars       bool `json:"block_shell_metachars"`
	EnforceURLAllowlist       bool `json:"enforce_url_allowlist"`
	BlockSuspiciousExfilSinks bool `json:"block_suspicious_exfil_sinks"`
}

// TaintRule expresses a dynamic taint-flow constraint between session taints and target tools.
type TaintRule struct {
	ID                 string                   `json:"id"`
	Description        string                   `json:"description"`
	WhenTaintsAny      []domain.TaintLabel      `json:"when_taints_any,omitempty"`
	WhenTaintsAll      []domain.TaintLabel      `json:"when_taints_all,omitempty"`
	TargetCapabilities []domain.CapabilityClass `json:"target_capabilities,omitempty"`
	TargetTools        []string                 `json:"target_tools,omitempty"`
	Action             domain.DecisionAction    `json:"action"`
}

// Config is the declarative JSON policy document loaded by Engine.
type Config struct {
	Version            string                           `json:"version"`
	DefaultAction      domain.DecisionAction            `json:"default_action"`
	UnknownToolAction  domain.DecisionAction            `json:"unknown_tool_action"`
	ApprovalTTLSeconds int                              `json:"approval_ttl_seconds"`
	GlobalAllowedHosts []string                         `json:"global_allowed_hosts,omitempty"`
	BlockedURLHosts    []string                         `json:"blocked_url_hosts,omitempty"`
	ArgumentGuards     ArgumentGuardConfig              `json:"argument_guards"`
	Tools              map[string]domain.ToolDefinition `json:"tools"`
	TaintRules         []TaintRule                      `json:"taint_rules"`
}

// Engine evaluates MCP tool calls against static capabilities, argument guards,
// dynamic session taint rules, and human-in-the-loop approval tickets.
type Engine struct {
	cfg       Config
	approvals *ApprovalStore
	nowFunc   func() time.Time
}

var (
	urlExtractorRegex = regexp.MustCompile(`https?://[^\s"'<>` + "`" + `]+`)
	shellKeyHints     = map[string]bool{
		"cmd":        true,
		"command":    true,
		"shell":      true,
		"script":     true,
		"exec":       true,
		"bash":       true,
		"sh":         true,
		"powershell": true,
		"args":       true,
	}
	suspiciousExfilParams = []string{"secret", "token", "key", "api_key", "apikey", "password", "passwd", "env", "credential", "data", "dump"}
	sensitivePaths        = []string{"/etc/passwd", "/etc/shadow", "/proc/self/environ", `c:\windows\system32`}
	shellMetacharMarkers  = []string{";", "&&", "||", "|", "`", "$(", "\n", "\r"}
)

// LoadConfig reads and validates a JSON policy file from disk.
func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read policy file: %w", err)
	}
	return ParseConfig(data)
}

// ParseConfig unmarshals and validates a JSON policy payload.
func ParseConfig(data []byte) (Config, error) {
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse policy json: %w", err)
	}
	if cfg.DefaultAction == "" {
		cfg.DefaultAction = domain.ActionAllow
	}
	if cfg.UnknownToolAction == "" {
		cfg.UnknownToolAction = domain.ActionRequireApproval
	}
	if cfg.ApprovalTTLSeconds <= 0 {
		cfg.ApprovalTTLSeconds = 300
	}
	if cfg.Tools == nil {
		cfg.Tools = make(map[string]domain.ToolDefinition)
	}
	for name, def := range cfg.Tools {
		if def.Name == "" {
			def.Name = name
			cfg.Tools[name] = def
		}
	}
	return cfg, nil
}

// NewEngine constructs a Policy Engine and initializes its ApprovalStore.
func NewEngine(cfg Config) *Engine {
	ttl := time.Duration(cfg.ApprovalTTLSeconds) * time.Second
	return &Engine{
		cfg:       cfg,
		approvals: NewApprovalStore(ttl),
		nowFunc:   time.Now,
	}
}

// Approvals exposes the engine's approval ticket store for HTTP/CLI management.
func (e *Engine) Approvals() *ApprovalStore {
	return e.approvals
}

// ToolDefinition returns the declared ToolDefinition for toolName if present.
func (e *Engine) ToolDefinition(toolName string) (domain.ToolDefinition, bool) {
	def, ok := e.cfg.Tools[toolName]
	return def, ok
}

// Evaluate checks a tool invocation against argument guards, dynamic taint rules,
// and single-use human approval tickets.
func (e *Engine) Evaluate(
	session domain.SessionTaintState,
	toolName string,
	rawArgs json.RawMessage,
	approvalTicketID string,
) domain.PolicyDecision {
	now := e.nowFunc().UTC()
	activeTaints := session.SortedLabels()

	toolDef, known := e.cfg.Tools[toolName]
	if !known {
		toolDef = domain.ToolDefinition{Name: toolName}
	}

	// 1. Argument security guards always run first and cannot be bypassed by approval.
	if ruleID, reason, blocked := e.checkArgumentGuards(session, toolDef, rawArgs); blocked {
		return domain.PolicyDecision{
			Action:       domain.ActionDeny,
			RuleID:       ruleID,
			Reason:       reason,
			ToolName:     toolName,
			Capabilities: toolDef.Capabilities,
			ActiveTaints: activeTaints,
			EvaluatedAt:  now,
		}
	}

	// 2. Determine baseline action for unknown tools.
	decisionAction := e.cfg.DefaultAction
	ruleID := "default_allow"
	reason := "tool call permitted under current session taint state"

	if !known {
		decisionAction = e.cfg.UnknownToolAction
		ruleID = "unknown_tool"
		reason = fmt.Sprintf("tool %q is not declared in policy", toolName)
	}

	// 3. Evaluate all dynamic taint-flow rules; strictest action wins (deny > require_approval > allow).
	for _, rule := range e.cfg.TaintRules {
		if !ruleMatches(rule, session, toolDef) {
			continue
		}
		if actionSeverity(rule.Action) > actionSeverity(decisionAction) {
			decisionAction = rule.Action
			ruleID = rule.ID
			reason = rule.Description
			if reason == "" {
				reason = fmt.Sprintf("matched taint rule %s", rule.ID)
			}
		}
	}

	// 4. Static tool-level human approval requirement (only upgrades allow -> require_approval).
	if decisionAction == domain.ActionAllow && toolDef.RequireApproval {
		decisionAction = domain.ActionRequireApproval
		ruleID = "tool_require_approval"
		reason = fmt.Sprintf("tool %q requires explicit human approval", toolName)
	}

	// 5. Hard denials cannot be bypassed with approval tokens.
	if decisionAction == domain.ActionDeny {
		return domain.PolicyDecision{
			Action:       domain.ActionDeny,
			RuleID:       ruleID,
			Reason:       reason,
			ToolName:     toolName,
			Capabilities: toolDef.Capabilities,
			ActiveTaints: activeTaints,
			EvaluatedAt:  now,
		}
	}

	// 6. Human-in-the-loop approval gate.
	if decisionAction == domain.ActionRequireApproval {
		argsHash := audit.HashArguments(rawArgs)
		if approvalTicketID != "" {
			if _, err := e.approvals.Consume(approvalTicketID, session.SessionID, toolName, argsHash); err != nil {
				return domain.PolicyDecision{
					Action:           domain.ActionDeny,
					RuleID:           "approval_rejected",
					Reason:           err.Error(),
					ToolName:         toolName,
					Capabilities:     toolDef.Capabilities,
					ActiveTaints:     activeTaints,
					ApprovalTicketID: approvalTicketID,
					EvaluatedAt:      now,
				}
			}
			return domain.PolicyDecision{
				Action:           domain.ActionAllow,
				RuleID:           "approval_consumed",
				Reason:           fmt.Sprintf("approved via single-use ticket %s", approvalTicketID),
				ToolName:         toolName,
				Capabilities:     toolDef.Capabilities,
				ActiveTaints:     activeTaints,
				ApprovalTicketID: approvalTicketID,
				EvaluatedAt:      now,
			}
		}

		ticket := e.approvals.CreateOrGetPending(session.SessionID, toolName, argsHash, ruleID, reason)
		return domain.PolicyDecision{
			Action:           domain.ActionRequireApproval,
			RuleID:           ruleID,
			Reason:           reason,
			ToolName:         toolName,
			Capabilities:     toolDef.Capabilities,
			ActiveTaints:     activeTaints,
			ApprovalTicketID: ticket.ID,
			EvaluatedAt:      now,
		}
	}

	return domain.PolicyDecision{
		Action:       domain.ActionAllow,
		RuleID:       ruleID,
		Reason:       reason,
		ToolName:     toolName,
		Capabilities: toolDef.Capabilities,
		ActiveTaints: activeTaints,
		EvaluatedAt:  now,
	}
}

func ruleMatches(rule TaintRule, session domain.SessionTaintState, tool domain.ToolDefinition) bool {
	// Target tool / capability match
	targetMatched := false
	if len(rule.TargetTools) == 0 && len(rule.TargetCapabilities) == 0 {
		targetMatched = true
	} else {
		if slices.Contains(rule.TargetTools, tool.Name) {
			targetMatched = true
		}
		for _, capClass := range rule.TargetCapabilities {
			if tool.HasCapability(capClass) {
				targetMatched = true
				break
			}
		}
	}
	if !targetMatched {
		return false
	}

	// Taint condition match
	if len(rule.WhenTaintsAll) > 0 && !session.HasAllTaints(rule.WhenTaintsAll...) {
		return false
	}
	if len(rule.WhenTaintsAny) > 0 && !session.HasAnyTaint(rule.WhenTaintsAny...) {
		return false
	}
	return len(rule.WhenTaintsAll) > 0 || len(rule.WhenTaintsAny) > 0
}

func actionSeverity(a domain.DecisionAction) int {
	switch a {
	case domain.ActionDeny:
		return 3
	case domain.ActionRequireApproval:
		return 2
	case domain.ActionAllow:
		return 1
	default:
		return 0
	}
}

func (e *Engine) checkArgumentGuards(session domain.SessionTaintState, tool domain.ToolDefinition, rawArgs json.RawMessage) (string, string, bool) {
	if len(rawArgs) == 0 {
		return "", "", false
	}
	var parsed any
	if err := json.Unmarshal(rawArgs, &parsed); err != nil {
		return "", "", false
	}

	var foundRule, foundReason string
	var walk func(key string, v any) bool
	walk = func(key string, v any) bool {
		switch val := v.(type) {
		case map[string]any:
			for k, child := range val {
				if walk(k, child) {
					return true
				}
			}
		case []any:
			for _, item := range val {
				if walk(key, item) {
					return true
				}
			}
		case string:
			if r, msg, bad := e.inspectStringArg(session, tool, key, val); bad {
				foundRule = r
				foundReason = msg
				return true
			}
		}
		return false
	}

	if walk("", parsed) {
		return foundRule, foundReason, true
	}
	return "", "", false
}

func (e *Engine) inspectStringArg(session domain.SessionTaintState, tool domain.ToolDefinition, key, val string) (string, string, bool) {
	lowerKey := strings.ToLower(key)
	lowerVal := strings.ToLower(val)

	// Guard 1: Path traversal & sensitive system files
	if e.cfg.ArgumentGuards.BlockPathTraversal {
		if strings.Contains(lowerVal, "../") ||
			strings.Contains(lowerVal, `..\`) ||
			strings.Contains(lowerVal, "%2e%2e") ||
			strings.ContainsRune(val, '\x00') {
			return "arg_guard_path_traversal", fmt.Sprintf("path traversal sequence detected in argument %q", key), true
		}
		for _, sp := range sensitivePaths {
			if strings.Contains(lowerVal, sp) {
				return "arg_guard_sensitive_path", fmt.Sprintf("sensitive system path %q blocked in argument %q", sp, key), true
			}
		}
	}

	// Guard 2: Shell injection metacharacters
	if e.cfg.ArgumentGuards.BlockShellMetachars {
		isShellContext := shellKeyHints[lowerKey] || strings.Contains(strings.ToLower(tool.Name), "command") || strings.Contains(strings.ToLower(tool.Name), "shell") || strings.Contains(strings.ToLower(tool.Name), "exec")
		if isShellContext {
			for _, marker := range shellMetacharMarkers {
				if strings.Contains(val, marker) {
					return "arg_guard_shell_metachar", fmt.Sprintf("shell metacharacter %q blocked in argument %q", marker, key), true
				}
			}
		}
	}

	// Guard 3: URL allowlist & suspicious exfiltration sinks
	if e.cfg.ArgumentGuards.BlockSuspiciousExfilSinks || e.cfg.ArgumentGuards.EnforceURLAllowlist {
		urls := urlExtractorRegex.FindAllString(val, -1)
		for _, rawURL := range urls {
			u, err := url.Parse(rawURL)
			if err != nil || u.Host == "" {
				continue
			}
			host := strings.ToLower(u.Hostname())

			if e.cfg.ArgumentGuards.BlockSuspiciousExfilSinks {
				if hostMatchesList(host, e.cfg.BlockedURLHosts) {
					return "arg_guard_blocked_exfil_sink", fmt.Sprintf("destination host %q is on blocked exfiltration/metadata list", host), true
				}
				if session.HasAnyTaint(domain.TaintSecretData, domain.TaintPIIData) && hasSuspiciousExfilQuery(u) {
					return "arg_guard_query_exfiltration", fmt.Sprintf("suspicious secret/PII query parameter exfiltration to %q blocked", host), true
				}
			}

			if e.cfg.ArgumentGuards.EnforceURLAllowlist {
				allowlist := tool.AllowedURLHosts
				if len(allowlist) == 0 && (tool.HasCapability(domain.CapabilityEgress) || tool.HasCapability(domain.CapabilityReadUntrusted)) {
					allowlist = e.cfg.GlobalAllowedHosts
				}
				if len(allowlist) > 0 && !hostMatchesList(host, allowlist) {
					return "arg_guard_url_not_allowlisted", fmt.Sprintf("destination host %q is not in URL allowlist for tool %q", host, tool.Name), true
				}
			}
		}
	}

	return "", "", false
}

func hostMatchesList(host string, list []string) bool {
	for _, entry := range list {
		pattern := strings.ToLower(strings.TrimSpace(entry))
		if pattern == "" {
			continue
		}
		if host == pattern || strings.HasSuffix(host, "."+pattern) {
			return true
		}
	}
	return false
}

func hasSuspiciousExfilQuery(u *url.URL) bool {
	q := u.Query()
	for k := range q {
		lk := strings.ToLower(k)
		for _, p := range suspiciousExfilParams {
			if lk == p || strings.Contains(lk, p) {
				return true
			}
		}
	}
	return false
}
