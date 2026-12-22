package triage

import (
	"bytes"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/dkadev/sstk/pkg/scanner"
)

func TestPartitionSplitsMixedContextsWithoutMutatingOriginals(t *testing.T) {
	dir := t.TempDir()
	headerPath := filepath.Join(dir, "headers.txt")
	credentialPath := filepath.Join(dir, "credential.txt")
	writeTriageFile(t, headerPath, "Etag: \"shared-value\"\n")
	writeTriageFile(t, credentialPath, "password = \"shared-value\"\n")
	raw := []byte("raw-scanner-output")
	result := &scanner.ScanResult{
		ScannerName: "gitleaks",
		RawOutput:   raw,
		Findings: []scanner.Finding{
			{File: headerPath, Line: 1, Secret: "shared-value", SecretHash: "shared-hash"},
			{File: credentialPath, Line: 1, Secret: "shared-value", SecretHash: "shared-hash"},
		},
	}
	originalFindings := append([]scanner.Finding(nil), result.Findings...)
	classifier := ClassifierFunc(func(evidence Evidence) (scanner.TriageDecision, bool, error) {
		matched := strings.Contains(evidence.LineText, "Etag")
		return scanner.TriageDecision{ClassifierID: "http-header-etag", Reason: "ETag header"}, matched, nil
	})
	engine := NewEngine(dir, []Classifier{classifier})
	partitioned := engine.Partition([]*scanner.ScanResult{result})

	if len(partitioned.Main) != 1 || len(partitioned.Main[0].Findings) != 1 || partitioned.Main[0].Findings[0].File != credentialPath {
		t.Errorf("Main = %+v, want credential occurrence", partitioned.Main)
	}
	if len(partitioned.Triaged) != 1 || len(partitioned.Triaged[0].Findings) != 1 || partitioned.Triaged[0].Findings[0].File != headerPath {
		t.Errorf("Triaged = %+v, want header occurrence", partitioned.Triaged)
	}
	if len(partitioned.Triaged[0].Findings[0].Triage) != 1 || partitioned.Triaged[0].Findings[0].Triage[0].ClassifierID != "http-header-etag" {
		t.Errorf("Triage metadata = %+v, want classifier decision", partitioned.Triaged[0].Findings[0].Triage)
	}
	if partitioned.Summary.RawFindings != 2 || partitioned.Summary.MainFindings != 1 || partitioned.Summary.TriagedFindings != 1 || partitioned.Summary.ClassifierCounts["http-header-etag"] != 1 || partitioned.Summary.Warnings != 0 {
		t.Errorf("Summary = %+v, want accurate partition counts", partitioned.Summary)
	}
	if !bytes.Equal(result.RawOutput, raw) || !bytes.Equal(partitioned.Main[0].RawOutput, raw) || !bytes.Equal(partitioned.Triaged[0].RawOutput, raw) {
		t.Error("raw scanner output changed during partitioning")
	}
	if !reflect.DeepEqual(result.Findings, originalFindings) {
		t.Errorf("original findings mutated: %+v", result.Findings)
	}
}

func TestPartitionCountsEveryClassifierMatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "match.txt")
	writeTriageFile(t, path, "dummy-value\n")
	result := &scanner.ScanResult{ScannerName: "gitleaks", Findings: []scanner.Finding{{File: path, Line: 1, Secret: "dummy-value"}}}
	engine := NewEngine(dir, []Classifier{staticClassifier("first", true), staticClassifier("second", true)})
	partitioned := engine.Partition([]*scanner.ScanResult{result})
	if partitioned.Summary.TriagedFindings != 1 || partitioned.Summary.ClassifierCounts["first"] != 1 || partitioned.Summary.ClassifierCounts["second"] != 1 {
		t.Errorf("Summary = %+v, want one finding counted for each classifier", partitioned.Summary)
	}
	if len(partitioned.Triaged[0].Findings[0].Triage) != 2 {
		t.Errorf("Triage = %+v, want both decisions", partitioned.Triaged[0].Findings[0].Triage)
	}
}

func TestPartitionCountsWarningsAndKeepsFindingInMain(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "warning.txt")
	writeTriageFile(t, path, "different-value\n")
	result := &scanner.ScanResult{ScannerName: "gitleaks", Findings: []scanner.Finding{{File: path, Line: 1, Secret: "dummy-value"}}}
	engine := NewEngine(dir, []Classifier{staticClassifier("unused", true)})
	partitioned := engine.Partition([]*scanner.ScanResult{result})
	if partitioned.Summary.Warnings != 1 || partitioned.Summary.MainFindings != 1 || partitioned.Summary.TriagedFindings != 0 {
		t.Errorf("Summary = %+v, want one warning and one main finding", partitioned.Summary)
	}
	if len(partitioned.Main[0].Findings) != 1 || len(partitioned.Triaged[0].Findings) != 0 {
		t.Errorf("partition sizes = main %d, triaged %d; want 1 and 0", len(partitioned.Main[0].Findings), len(partitioned.Triaged[0].Findings))
	}
}

func TestPartitionSkipsNilAndPreservesEmptyScannerResults(t *testing.T) {
	engine := NewEngine(t.TempDir(), nil)
	partitioned := engine.Partition([]*scanner.ScanResult{nil, {ScannerName: "empty", Findings: []scanner.Finding{}}})
	if len(partitioned.Main) != 1 || len(partitioned.Triaged) != 1 {
		t.Fatalf("partition lengths = %d and %d, want one empty result each", len(partitioned.Main), len(partitioned.Triaged))
	}
	if partitioned.Main[0].ScannerName != "empty" || partitioned.Triaged[0].ScannerName != "empty" || len(partitioned.Main[0].Findings) != 0 || len(partitioned.Triaged[0].Findings) != 0 {
		t.Errorf("empty scanner result not preserved: %+v", partitioned)
	}
	if partitioned.Summary.ClassifierCounts == nil {
		t.Error("ClassifierCounts is nil, want stable empty map")
	}
}
