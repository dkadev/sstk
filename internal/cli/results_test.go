package cli

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dkadev/sstk/pkg/aggregator"
	"github.com/dkadev/sstk/pkg/scanner"
)

func emptyScanAggregation() *scanAggregation {
	return &scanAggregation{
		Main: &aggregator.AggregatedResult{
			Findings:     make([]aggregator.AggregatedFinding, 0),
			ScannerStats: map[string]int{},
		},
		Triaged: &aggregator.AggregatedResult{
			Findings:     make([]aggregator.AggregatedFinding, 0),
			ScannerStats: map[string]int{},
		},
	}
}

func TestTriageOutputPath(t *testing.T) {
	tests := []struct {
		main string
		want string
	}{
		{main: "/tmp/acme.json", want: "/tmp/false_positives/acme.json"},
		{main: "output/scan/results.text", want: "output/scan/false_positives/results.text"},
		{main: "acme.csv", want: "false_positives/acme.csv"},
	}
	for _, tt := range tests {
		if got := triageOutputPath(tt.main); got != tt.want {
			t.Errorf("triageOutputPath(%q) = %q, want %q", tt.main, got, tt.want)
		}
	}
}

func TestWriteResultFilesAllFormatsAndZeroMatches(t *testing.T) {
	scanDir := t.TempDir()
	if err := writeResultFiles(scanDir, "", []string{"text", "json", "csv"}, nil, emptyScanAggregation(), false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, format := range []string{"text", "json", "csv"} {
		mainPath := filepath.Join(scanDir, "results."+format)
		triagePath := filepath.Join(scanDir, "false_positives", "results."+format)
		for _, path := range []string{mainPath, triagePath} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatalf("expected result file %s: %v", path, err)
			}
			if info.Size() == 0 {
				t.Errorf("result file %s is zero bytes", path)
			}
		}
	}

	jsonContent, err := os.ReadFile(filepath.Join(scanDir, "false_positives", "results.json"))
	if err != nil {
		t.Fatalf("failed to read triage JSON: %v", err)
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(jsonContent, &document); err != nil {
		t.Fatalf("invalid triage JSON: %v", err)
	}
	if string(document["Findings"]) != "[]" {
		t.Errorf("Findings = %s, want []", document["Findings"])
	}

	csvContent, err := os.ReadFile(filepath.Join(scanDir, "false_positives", "results.csv"))
	if err != nil {
		t.Fatalf("failed to read triage CSV: %v", err)
	}
	records, err := csv.NewReader(strings.NewReader(string(csvContent))).ReadAll()
	if err != nil {
		t.Fatalf("invalid triage CSV: %v", err)
	}
	if len(records) != 1 || len(records[0]) != 10 {
		t.Errorf("empty CSV = %+v, want one 10-column header", records)
	}

	textContent, err := os.ReadFile(filepath.Join(scanDir, "false_positives", "results.text"))
	if err != nil {
		t.Fatalf("failed to read triage text: %v", err)
	}
	if !strings.Contains(string(textContent), "Total Findings: 0") || !strings.Contains(string(textContent), "Unique Secrets: 0") {
		t.Errorf("empty text missing zero counts: %s", textContent)
	}
}

func TestWriteResultFilesCustomOutputAndMetadata(t *testing.T) {
	dir := t.TempDir()
	mainPath := filepath.Join(dir, "acme.json")
	aggregated := emptyScanAggregation()
	aggregated.Triaged.TotalFindings = 1
	aggregated.Triaged.UniqueSecrets = 1
	aggregated.Triaged.Findings = []aggregator.AggregatedFinding{
		{
			Finding: scanner.Finding{
				File: "headers.txt", Line: 1, Secret: "dummy-value-123456", SecretHash: "hash-custom", RuleID: "hex",
				Triage: []scanner.TriageDecision{{ClassifierID: "http-header-etag", Reason: "ETag content hash"}},
			},
			FoundBy: []string{"detect-secrets"},
		},
	}
	if err := writeResultFiles(dir, mainPath, []string{"json"}, nil, aggregated, false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	triagePath := filepath.Join(dir, "false_positives", "acme.json")
	content, err := os.ReadFile(triagePath)
	if err != nil {
		t.Fatalf("expected custom triage path %s: %v", triagePath, err)
	}
	var triaged aggregator.AggregatedResult
	if err := json.Unmarshal(content, &triaged); err != nil {
		t.Fatalf("invalid triage JSON: %v", err)
	}
	if len(triaged.Findings) != 1 || len(triaged.Findings[0].Triage) != 1 || triaged.Findings[0].Triage[0].ClassifierID != "http-header-etag" {
		t.Errorf("unexpected triage output: %+v", triaged.Findings)
	}
	mainContent, err := os.ReadFile(mainPath)
	if err != nil {
		t.Fatalf("failed to read main output: %v", err)
	}
	var main aggregator.AggregatedResult
	if err := json.Unmarshal(mainContent, &main); err != nil {
		t.Fatalf("invalid main JSON: %v", err)
	}
	if len(main.Findings) != 0 {
		t.Errorf("main findings = %+v, want empty", main.Findings)
	}
	if _, err := os.Stat(filepath.Join(dir, "false_positives", "results.json")); !os.IsNotExist(err) {
		t.Error("custom output unexpectedly used results.json basename")
	}
}

func TestWriteResultFilesRejectsMainCollisionThroughSymlink(t *testing.T) {
	scanDir := t.TempDir()
	mainPath := filepath.Join(scanDir, "results.json")
	if err := os.WriteFile(mainPath, []byte("keep-main"), 0o644); err != nil {
		t.Fatalf("failed to write main file: %v", err)
	}
	triageDir := filepath.Join(scanDir, "false_positives")
	if err := os.Mkdir(triageDir, 0o755); err != nil {
		t.Fatalf("failed to create triage directory: %v", err)
	}
	if err := os.Symlink(mainPath, filepath.Join(triageDir, "results.json")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	err := writeResultFiles(scanDir, "", []string{"json"}, nil, emptyScanAggregation(), false)
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("error = %v, want symlink rejection", err)
	}
	content, readErr := os.ReadFile(mainPath)
	if readErr != nil {
		t.Fatalf("failed to read main file: %v", readErr)
	}
	if string(content) != "keep-main" {
		t.Errorf("main file overwritten: %q", content)
	}
}

func TestWriteResultFilesRejectsRawCollisionThroughSymlink(t *testing.T) {
	scanDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(scanDir, "raw_outputs"), 0o755); err != nil {
		t.Fatalf("failed to create raw directory: %v", err)
	}
	rawPath := rawOutputPath(scanDir, "gitleaks")
	if err := os.WriteFile(rawPath, []byte("keep-raw"), 0o644); err != nil {
		t.Fatalf("failed to write raw file: %v", err)
	}
	triageDir := filepath.Join(scanDir, "false_positives")
	if err := os.Mkdir(triageDir, 0o755); err != nil {
		t.Fatalf("failed to create triage directory: %v", err)
	}
	if err := os.Symlink(rawPath, filepath.Join(triageDir, "results.json")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	results := []*scanner.ScanResult{{ScannerName: "gitleaks", RawOutput: []byte("keep-raw")}}
	err := writeResultFiles(scanDir, "", []string{"json"}, results, emptyScanAggregation(), false)
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("error = %v, want symlink rejection", err)
	}
	content, readErr := os.ReadFile(rawPath)
	if readErr != nil {
		t.Fatalf("failed to read raw file: %v", readErr)
	}
	if string(content) != "keep-raw" {
		t.Errorf("raw file overwritten: %q", content)
	}
}

func TestWriteResultFilesRejectsDuplicateTriagePaths(t *testing.T) {
	scanDir := t.TempDir()
	err := writeResultFiles(scanDir, "", []string{"json", "json"}, nil, emptyScanAggregation(), false)
	if err == nil || !strings.Contains(err.Error(), "collides") {
		t.Fatalf("error = %v, want duplicate-path collision", err)
	}
}
