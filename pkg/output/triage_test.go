package output

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dkadev/sstk/pkg/aggregator"
	"github.com/dkadev/sstk/pkg/scanner"
	"github.com/dkadev/sstk/pkg/triage"
)

func makeOutputTriageResult(secret string) *aggregator.AggregatedResult {
	return &aggregator.AggregatedResult{
		TotalFindings: 1,
		UniqueSecrets: 1,
		Findings: []aggregator.AggregatedFinding{
			{
				Finding: scanner.Finding{
					File: "response.txt", Line: 14, Secret: secret, SecretHash: "hash-triage-output", RuleID: "hex-entropy",
					Triage: []scanner.TriageDecision{
						{ClassifierID: "http-header-etag", Reason: "ETag content hash"},
						{ClassifierID: "html-sri-integrity", Reason: "SRI integrity hash"},
					},
				},
				FoundBy: []string{"detect-secrets"},
			},
		},
		ScannerStats: map[string]int{"detect-secrets": 1},
	}
}

func TestWriteTriageTextMetadataAndSecretVisibility(t *testing.T) {
	secret := "dummy-value-123456"
	result := makeOutputTriageResult(secret)
	var masked bytes.Buffer
	if err := WriteTriageText(&masked, result, false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{"Likely False Positives", "http-header-etag; html-sri-integrity", "ETag content hash; SRI integrity hash", maskSecret(secret)} {
		if !strings.Contains(masked.String(), want) {
			t.Errorf("masked text missing %q:\n%s", want, masked.String())
		}
	}
	if strings.Contains(masked.String(), secret) {
		t.Error("masked text exposed full secret")
	}

	var shown bytes.Buffer
	if err := WriteTriageText(&shown, result, true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(shown.String(), secret) {
		t.Error("show-secrets text omitted raw secret")
	}

	var main bytes.Buffer
	if err := WriteText(&main, result, false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(main.String(), "Triage Classifiers") || strings.Contains(main.String(), "http-header-etag") {
		t.Error("main text exposed triage metadata")
	}
}

func TestWriteTriageJSONMetadataAndMainOmission(t *testing.T) {
	result := makeOutputTriageResult("dummy-value-123456")
	var triaged bytes.Buffer
	if err := WriteTriageJSON(&triaged, result); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var triagedResult aggregator.AggregatedResult
	if err := json.Unmarshal(triaged.Bytes(), &triagedResult); err != nil {
		t.Fatalf("invalid triage JSON: %v", err)
	}
	if len(triagedResult.Findings) != 1 || len(triagedResult.Findings[0].Triage) != 2 {
		t.Fatalf("triage JSON metadata = %+v, want two decisions", triagedResult.Findings)
	}
	if triagedResult.Findings[0].Triage[0].ClassifierID != "http-header-etag" || triagedResult.Findings[0].Triage[1].Reason != "SRI integrity hash" {
		t.Errorf("unexpected triage metadata: %+v", triagedResult.Findings[0].Triage)
	}

	var main bytes.Buffer
	if err := WriteJSON(&main, result); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var mainResult aggregator.AggregatedResult
	if err := json.Unmarshal(main.Bytes(), &mainResult); err != nil {
		t.Fatalf("invalid main JSON: %v", err)
	}
	if mainResult.Findings[0].Triage != nil {
		t.Errorf("main JSON metadata = %+v, want omitted", mainResult.Findings[0].Triage)
	}
}

func TestWriteTriageCSVMetadataAndMainSchema(t *testing.T) {
	secret := "dummy-value-123456"
	result := makeOutputTriageResult(secret)
	var triaged bytes.Buffer
	if err := WriteTriageCSV(&triaged, result, false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	records, err := csv.NewReader(strings.NewReader(triaged.String())).ReadAll()
	if err != nil {
		t.Fatalf("invalid triage CSV: %v", err)
	}
	if len(records) != 2 || len(records[0]) != 10 || len(records[1]) != 10 {
		t.Fatalf("triage CSV records = %+v, want header and record with 10 columns", records)
	}
	if records[0][8] != "Triage Classifiers" || records[0][9] != "Triage Reasons" || records[1][8] != "http-header-etag; html-sri-integrity" || records[1][9] != "ETag content hash; SRI integrity hash" {
		t.Errorf("unexpected triage CSV metadata: %+v", records)
	}
	if records[1][4] != maskSecret(secret) {
		t.Errorf("Secret = %q, want %q", records[1][4], maskSecret(secret))
	}

	var shown bytes.Buffer
	if err := WriteTriageCSV(&shown, result, true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	shownRecords, err := csv.NewReader(strings.NewReader(shown.String())).ReadAll()
	if err != nil {
		t.Fatalf("invalid show-secrets CSV: %v", err)
	}
	if shownRecords[1][4] != secret {
		t.Errorf("Secret = %q, want raw value", shownRecords[1][4])
	}

	var main bytes.Buffer
	if err := WriteCSV(&main, result, false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	mainRecords, err := csv.NewReader(strings.NewReader(main.String())).ReadAll()
	if err != nil {
		t.Fatalf("invalid main CSV: %v", err)
	}
	if len(mainRecords[0]) != 8 || len(mainRecords[1]) != 8 {
		t.Errorf("main CSV schema changed: %+v", mainRecords)
	}
}

func TestTriageMetadataRedactsSecret(t *testing.T) {
	secret := "dummy-value-123456"
	result := makeOutputTriageResult(secret)
	result.Findings[0].Triage = []scanner.TriageDecision{{ClassifierID: "classifier-" + secret, Reason: "leak " + secret}}

	var text bytes.Buffer
	if err := WriteTriageText(&text, result, false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(text.String(), secret) || !strings.Contains(text.String(), "[REDACTED]") {
		t.Errorf("text metadata was not redacted: %s", text.String())
	}

	var csvOutput bytes.Buffer
	if err := WriteTriageCSV(&csvOutput, result, false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	records, err := csv.NewReader(strings.NewReader(csvOutput.String())).ReadAll()
	if err != nil {
		t.Fatalf("invalid CSV: %v", err)
	}
	if strings.Contains(records[1][8]+records[1][9], secret) || !strings.Contains(records[1][8]+records[1][9], "[REDACTED]") {
		t.Errorf("CSV metadata was not redacted: %+v", records[1])
	}

	var jsonOutput bytes.Buffer
	if err := WriteTriageJSON(&jsonOutput, result); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var decoded aggregator.AggregatedResult
	if err := json.Unmarshal(jsonOutput.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	decision := decoded.Findings[0].Triage[0]
	if strings.Contains(decision.ClassifierID+decision.Reason, secret) || !strings.Contains(decision.ClassifierID+decision.Reason, "[REDACTED]") {
		t.Errorf("JSON metadata was not redacted: %+v", decision)
	}
}

func TestWriteTriageEmptyDocuments(t *testing.T) {
	result := &aggregator.AggregatedResult{ScannerStats: map[string]int{}}
	var jsonOutput bytes.Buffer
	if err := WriteTriageJSON(&jsonOutput, result); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(jsonOutput.Bytes(), &document); err != nil {
		t.Fatalf("invalid empty JSON: %v", err)
	}
	if string(document["Findings"]) != "[]" {
		t.Errorf("Findings = %s, want []", document["Findings"])
	}

	var csvOutput bytes.Buffer
	if err := WriteTriageCSV(&csvOutput, result, false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	records, err := csv.NewReader(strings.NewReader(csvOutput.String())).ReadAll()
	if err != nil {
		t.Fatalf("invalid empty CSV: %v", err)
	}
	if len(records) != 1 || len(records[0]) != 10 {
		t.Errorf("empty CSV records = %+v, want one 10-column header", records)
	}

	var text bytes.Buffer
	if err := WriteTriageText(&text, result, false); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(text.String(), "Total Findings: 0") || !strings.Contains(text.String(), "Unique Secrets: 0") {
		t.Errorf("empty text missing zero counts: %s", text.String())
	}
}

func TestWriteTriageDispatch(t *testing.T) {
	result := makeOutputTriageResult("dummy-value-123456")
	for _, format := range []string{"text", "json", "csv"} {
		t.Run(format, func(t *testing.T) {
			var buffer bytes.Buffer
			if err := WriteTriage(&buffer, format, result, false); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if buffer.Len() == 0 {
				t.Error("empty output")
			}
		})
	}
	if err := WriteTriage(&bytes.Buffer{}, "yaml", result, false); err == nil {
		t.Error("expected unsupported format error")
	}
}

func TestTriageReasonRedactionShortSecret(t *testing.T) {
	result := makeOutputTriageResult("void")
	result.Findings[0].Triage = []scanner.TriageDecision{{ClassifierID: "javascript-minified-default-void", Reason: "dynamic void leak"}}
	classifiers, reasons := triageMetadata(result.Findings[0])
	if classifiers != "javascript-minified-default-void" {
		t.Errorf("classifier ID changed for short incidental substring: %q", classifiers)
	}
	if strings.Contains(reasons, "void") || !strings.Contains(reasons, "[REDACTED]") {
		t.Errorf("short secret was not redacted from reason: %q", reasons)
	}
}

func TestWriteScanLogWithTriageSummary(t *testing.T) {
	result := &aggregator.AggregatedResult{ScannerStats: map[string]int{"gitleaks": 2}}
	summary := &triage.Summary{
		RawFindings: 3, MainFindings: 2, TriagedFindings: 1,
		MainUniqueSecrets: 2, TriagedUniqueSecrets: 1,
		ClassifierCounts: map[string]int{"http-header-etag": 1}, Warnings: 1,
	}
	var log bytes.Buffer
	if err := WriteScanLogWithTriage(&log, time.Unix(0, 0), "target", []string{"gitleaks"}, false, result, summary); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"=== Offline Triage ===",
		"Raw Findings: 3",
		"Main Findings: 2",
		"Likely False Positive Findings: 1",
		"Main Unique Secrets: 2",
		"Likely False Positive Unique Secrets: 1",
		"Triage Warnings: 1",
		"http-header-etag: 1",
	} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("scan log missing %q:\n%s", want, log.String())
		}
	}

	var legacy bytes.Buffer
	if err := WriteScanLog(&legacy, time.Unix(0, 0), "target", []string{"gitleaks"}, false, result); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(legacy.String(), "Offline Triage") {
		t.Error("legacy scan log unexpectedly contains triage section")
	}
}
