package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/naufalandya/mcp-taint-proxy/internal/audit"
	"github.com/naufalandya/mcp-taint-proxy/internal/policy"
	"github.com/naufalandya/mcp-taint-proxy/internal/proxy"
	"github.com/naufalandya/mcp-taint-proxy/internal/sim"
	"github.com/naufalandya/mcp-taint-proxy/internal/taint"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "stdio":
		err = runStdio(os.Args[2:])
	case "serve":
		err = runServe(os.Args[2:])
	case "simulate":
		err = runSimulate(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Printf("mcp-taint-proxy %s\n", version)
		return
	case "help", "--help", "-h":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `mcp-taint-proxy — Transparent MCP JSON-RPC Proxy with Dynamic Taint Tracking

Usage:
  mcp-taint-proxy stdio    --policy <path> [--session <id>] [--audit <path.jsonl>] -- <downstream-cmd> [args...]
  mcp-taint-proxy serve    --addr <addr> --policy <path> --upstream <url> [--audit <path.jsonl>]
  mcp-taint-proxy simulate --policy <path> [--out-dir <dir>]
  mcp-taint-proxy version`)
}

func runStdio(args []string) error {
	fs := flag.NewFlagSet("stdio", flag.ContinueOnError)
	policyPath := fs.String("policy", "configs/default-policy.json", "Path to declarative JSON policy file")
	sessionID := fs.String("session", "stdio-default", "Session identifier for taint tracking")
	auditPath := fs.String("audit", "", "Optional path to append-only JSONL audit log")

	if err := fs.Parse(args); err != nil {
		return err
	}
	downstream := fs.Args()
	if len(downstream) > 0 && downstream[0] == "--" {
		downstream = downstream[1:]
	}
	if len(downstream) == 0 {
		return errors.New("missing downstream MCP server command (use: -- <command> [args...])")
	}

	cfg, err := policy.LoadConfig(*policyPath)
	if err != nil {
		return err
	}
	logger, err := openAuditLogger(*auditPath)
	if err != nil {
		return err
	}
	defer logger.Close()

	interceptor := proxy.NewInterceptor(policy.NewEngine(cfg), taint.NewTracker(), logger)
	sp := proxy.NewStdioProxy(interceptor, *sessionID)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	return sp.RunSubprocess(ctx, downstream[0], downstream[1:], os.Stdin, os.Stdout, os.Stderr)
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", ":8080", "HTTP listen address")
	policyPath := fs.String("policy", "configs/default-policy.json", "Path to declarative JSON policy file")
	upstreamURL := fs.String("upstream", "", "Upstream MCP HTTP JSON-RPC endpoint URL")
	auditPath := fs.String("audit", "", "Optional path to append-only JSONL audit log")

	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := policy.LoadConfig(*policyPath)
	if err != nil {
		return err
	}
	logger, err := openAuditLogger(*auditPath)
	if err != nil {
		return err
	}
	defer logger.Close()

	interceptor := proxy.NewInterceptor(policy.NewEngine(cfg), taint.NewTracker(), logger)
	hp := proxy.NewHTTPProxy(interceptor, *upstreamURL, nil)

	srv := &http.Server{
		Addr:              *addr,
		Handler:           hp,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	fmt.Fprintf(os.Stderr, "mcp-taint-proxy listening on %s (upstream=%q)\n", *addr, *upstreamURL)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func runSimulate(args []string) error {
	fs := flag.NewFlagSet("simulate", flag.ContinueOnError)
	policyPath := fs.String("policy", "configs/default-policy.json", "Path to declarative JSON policy file")
	outDir := fs.String("out-dir", "reports", "Output directory for Markdown and JSON simulation reports")

	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := policy.LoadConfig(*policyPath)
	if err != nil {
		return err
	}

	report := sim.Run(cfg)
	mdPath, jsonPath, err := sim.WriteReport(report, *outDir)
	if err != nil {
		return err
	}

	fmt.Printf("Simulation complete: %d/%d scenarios passed | benign allowed: %d/%d | attacks blocked: %d/%d\n",
		report.PassedScenarios, report.TotalScenarios,
		report.BenignAllowed, report.BenignTotal,
		report.AttacksBlocked, report.AttacksTotal,
	)
	fmt.Printf("Decision overhead: mean=%.1f us, p50=%d us, p95=%d us\n",
		report.MeanLatencyMicros, report.P50LatencyMicros, report.P95LatencyMicros,
	)
	fmt.Printf("Reports written:\n  - %s\n  - %s\n", mdPath, jsonPath)

	if report.PassedScenarios != report.TotalScenarios {
		return fmt.Errorf("%d simulation scenario(s) failed", report.TotalScenarios-report.PassedScenarios)
	}
	return nil
}

func openAuditLogger(path string) (*audit.Logger, error) {
	if path == "" {
		return audit.NopLogger(), nil
	}
	return audit.NewFileLogger(path)
}
