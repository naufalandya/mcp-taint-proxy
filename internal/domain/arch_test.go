package domain_test

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const modulePrefix = "github.com/naufalandya/mcp-taint-proxy"

// TestDomainPackageBoundaries enforces Clean Architecture dependency rules on internal/domain:
// - zero internal/module imports (domain is the innermost dependency ring)
// - zero transport, process, or OS I/O imports (net/http, os/exec, os, net)
func TestDomainPackageBoundaries(t *testing.T) {
	t.Parallel()

	forbiddenStdlib := map[string]bool{
		"net":      true,
		"net/http": true,
		"os":       true,
		"os/exec":  true,
		"syscall":  true,
	}

	files := listNonTestGoFiles(t, ".")
	if len(files) == 0 {
		t.Fatal("expected at least one non-test .go file in internal/domain")
	}

	fset := token.NewFileSet()
	for _, file := range files {
		parsed, err := parser.ParseFile(fset, file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		for _, imp := range parsed.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("unquote import in %s: %v", file, err)
			}
			if strings.HasPrefix(path, modulePrefix) || strings.Contains(path, "/internal/") {
				t.Errorf("%s: internal/domain must not import internal package %q", file, path)
			}
			if forbiddenStdlib[path] {
				t.Errorf("%s: internal/domain must not import transport/process/OS package %q", file, path)
			}
		}
	}
}

// TestCorePackagesTransportIsolation verifies that core policy, taint, and audit packages
// remain decoupled from HTTP/stdio transport and child process execution.
func TestCorePackagesTransportIsolation(t *testing.T) {
	t.Parallel()

	coreRules := map[string][]string{
		"taint":  {"net/http", "os/exec", modulePrefix + "/internal/proxy", modulePrefix + "/internal/policy", modulePrefix + "/internal/sim"},
		"audit":  {"net/http", "os/exec", modulePrefix + "/internal/proxy", modulePrefix + "/internal/policy", modulePrefix + "/internal/taint", modulePrefix + "/internal/sim"},
		"policy": {"net/http", "os/exec", modulePrefix + "/internal/proxy", modulePrefix + "/internal/sim"},
	}

	fset := token.NewFileSet()
	for pkg, forbidden := range coreRules {
		pkgDir := filepath.Join("..", pkg)
		files := listNonTestGoFiles(t, pkgDir)
		if len(files) == 0 {
			t.Fatalf("expected non-test .go files in internal/%s", pkg)
		}
		forbiddenSet := make(map[string]bool, len(forbidden))
		for _, f := range forbidden {
			forbiddenSet[f] = true
		}
		for _, file := range files {
			parsed, err := parser.ParseFile(fset, file, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("parse %s: %v", file, err)
			}
			for _, imp := range parsed.Imports {
				path, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					t.Fatalf("unquote import in %s: %v", file, err)
				}
				if forbiddenSet[path] {
					t.Errorf("%s: internal/%s violates dependency boundary by importing %q", file, pkg, path)
				}
			}
		}
	}
}

func listNonTestGoFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir %s: %v", dir, err)
	}
	var out []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") {
			out = append(out, filepath.Join(dir, name))
		}
	}
	return out
}
