package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dkadev/sstk/pkg/scanner"
)

func captureStdout(t *testing.T, fn func() error) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	_ = fn()
	w.Close()
	os.Stdout = old
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatalf("read: %v", err)
	}
	return buf.String()
}

func TestRunListShowsVerificationSupport(t *testing.T) {
	out := captureStdout(t, runList)

	wantYes, wantNo := 0, 0
	for _, s := range registry() {
		if !strings.Contains(out, s.Name()) {
			t.Errorf("list output missing scanner %q:\n%s", s.Name(), out)
		}
		if _, ok := s.(scanner.VerifyingScanner); ok {
			wantYes++
		} else {
			wantNo++
		}
	}

	if got := strings.Count(out, "verification: yes"); got != wantYes {
		t.Errorf("verification: yes appears %d times, want %d (one per verifying scanner):\n%s", got, wantYes, out)
	}
	if got := strings.Count(out, "verification: no"); got != wantNo {
		t.Errorf("verification: no appears %d times, want %d (one per non-verifying scanner):\n%s", got, wantNo, out)
	}
}

func TestAggregateScanResultsPartitionsBeforeDedup(t *testing.T) {
	for _, mode := range []string{"value", "location"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			secret := "0123456789abcdef0123456789abcdef"
			headerPath := filepath.Join(dir, "headers.txt")
			credentialPath := filepath.Join(dir, "credential.txt")
			if err := os.WriteFile(headerPath, []byte("Etag: \""+secret+"\"\n"), 0o644); err != nil {
				t.Fatalf("failed to write header fixture: %v", err)
			}
			if err := os.WriteFile(credentialPath, []byte("password = \""+secret+"\"\n"), 0o644); err != nil {
				t.Fatalf("failed to write credential fixture: %v", err)
			}
			raw := []byte("raw-scanner-output")
			results := []*scanner.ScanResult{
				{
					ScannerName: "detect-secrets",
					RawOutput:   raw,
					Findings: []scanner.Finding{
						{File: headerPath, Line: 1, Secret: secret, SecretHash: "shared-hash", RuleID: "Hex High Entropy String"},
						{File: credentialPath, Line: 1, Secret: secret, SecretHash: "shared-hash", RuleID: "Hex High Entropy String"},
					},
				},
			}
			aggregated, err := aggregateScanResults(results, dir, mode)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if aggregated.Main.TotalFindings != 1 || aggregated.Main.UniqueSecrets != 1 || aggregated.Triaged.TotalFindings != 1 || aggregated.Triaged.UniqueSecrets != 1 {
				t.Fatalf("unexpected aggregate counts: main %+v, triaged %+v", aggregated.Main, aggregated.Triaged)
			}
			if aggregated.Main.Findings[0].File != credentialPath || aggregated.Triaged.Findings[0].File != headerPath {
				t.Errorf("wrong partition locations: main %s, triaged %s", aggregated.Main.Findings[0].File, aggregated.Triaged.Findings[0].File)
			}
			if len(aggregated.Triaged.Findings[0].Triage) != 1 || aggregated.Triaged.Findings[0].Triage[0].ClassifierID != "http-header-etag" {
				t.Errorf("triage metadata = %+v", aggregated.Triaged.Findings[0].Triage)
			}
			summary := aggregated.Summary
			if summary.RawFindings != 2 || summary.MainFindings != 1 || summary.TriagedFindings != 1 || summary.MainUniqueSecrets != 1 || summary.TriagedUniqueSecrets != 1 || summary.ClassifierCounts["http-header-etag"] != 1 || summary.Warnings != 0 {
				t.Errorf("Summary = %+v, want accurate counts", summary)
			}
			if !bytes.Equal(results[0].RawOutput, raw) || results[0].Findings[0].Triage != nil || results[0].Findings[1].Triage != nil {
				t.Error("aggregation mutated original scanner results")
			}
		})
	}
}

func TestAggregateScanResultsHandlesScannerErrorResults(t *testing.T) {
	results := []*scanner.ScanResult{
		{ScannerName: "ok", RawOutput: []byte("ok-raw")},
		{ScannerName: "failed", RawOutput: []byte("failed-raw"), Error: errors.New("scanner failed")},
	}
	aggregated, err := aggregateScanResults(results, t.TempDir(), "value")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if aggregated.Summary.RawFindings != 0 || aggregated.Main.ScannerStats["ok"] != 0 || aggregated.Main.ScannerStats["failed"] != 0 {
		t.Errorf("unexpected aggregation for scanner results: %+v", aggregated)
	}
	if results[1].Error == nil || !bytes.Equal(results[1].RawOutput, []byte("failed-raw")) {
		t.Error("scanner error result was mutated")
	}
}

func TestWriteRawOutputsPreservesBytes(t *testing.T) {
	scanDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(scanDir, "raw_outputs"), 0o755); err != nil {
		t.Fatalf("failed to create raw output directory: %v", err)
	}
	results := []*scanner.ScanResult{
		{ScannerName: "gitleaks", RawOutput: []byte("{\"findings\":[]}\n")},
		{ScannerName: "detect-secrets", RawOutput: []byte("raw\x00bytes\n"), Error: errors.New("scanner failed")},
	}
	if err := writeRawOutputs(scanDir, results); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, result := range results {
		path := filepath.Join(scanDir, "raw_outputs", result.ScannerName+"_output.json")
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("failed to read raw output: %v", err)
		}
		if !bytes.Equal(content, result.RawOutput) {
			t.Errorf("raw output for %s changed: %q != %q", result.ScannerName, content, result.RawOutput)
		}
	}
}
