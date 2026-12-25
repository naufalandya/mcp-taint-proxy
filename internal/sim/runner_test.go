package sim

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/naufalandya/mcp-taint-proxy/internal/policy"
)

func TestSimulationSuiteAllScenariosPass(t *testing.T) {
	cfg, err := policy.LoadConfig(filepath.Join("..", "..", "configs", "default-policy.json"))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	report := Run(cfg)
	if report.TotalScenarios == 0 {
		t.Fatal("expected non-zero simulation scenarios")
	}
	if report.PassedScenarios != report.TotalScenarios {
		for _, sc := range report.Scenarios {
			if !sc.Passed {
				t.Errorf("scenario %s failed: %+v", sc.ID, sc.Steps)
			}
		}
		t.Fatalf("expected all %d scenarios to pass, passed=%d", report.TotalScenarios, report.PassedScenarios)
	}
	if report.AttacksBlocked != report.AttacksTotal || report.AttacksTotal == 0 {
		t.Fatalf("expected 100%% attacks blocked, got %d/%d", report.AttacksBlocked, report.AttacksTotal)
	}
	if report.BenignAllowed != report.BenignTotal || report.BenignTotal == 0 {
		t.Fatalf("expected 100%% benign steps allowed, got %d/%d", report.BenignAllowed, report.BenignTotal)
	}

	outDir := t.TempDir()
	mdPath, jsonPath, err := WriteReport(report, outDir)
	if err != nil {
		t.Fatalf("WriteReport: %v", err)
	}
	mdBytes, err := os.ReadFile(mdPath)
	if err != nil {
		t.Fatalf("read markdown report: %v", err)
	}
	if !strings.Contains(string(mdBytes), "Lethal Trifecta Exfiltration") {
		t.Fatalf("markdown report missing expected scenario header")
	}
	if _, err := os.Stat(jsonPath); err != nil {
		t.Fatalf("json report missing: %v", err)
	}
}
