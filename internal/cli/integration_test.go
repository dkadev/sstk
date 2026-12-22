package cli

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dkadev/sstk/pkg/aggregator"
	"github.com/dkadev/sstk/pkg/output"
	"github.com/dkadev/sstk/pkg/scanner"
)

type integrationFixture struct {
	results      []*scanner.ScanResult
	mainFiles    map[string]bool
	triagedFiles map[string]bool
}

func writeIntegrationFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("failed to write fixture %s: %v", path, err)
	}
}

func integrationFinding(path, secret, hash, rule string) scanner.Finding {
	return scanner.Finding{File: path, Line: 1, Secret: secret, SecretHash: hash, RuleID: rule}
}

func newIntegrationFixture(t *testing.T, dir string) integrationFixture {
	t.Helper()
	hex := "0123456789abcdef0123456789abcdef"
	requestID := "H20L" + strings.Repeat("A", 23) + "="
	digest := sha512.Sum512([]byte("synthetic-integration"))
	sri := "sha512-" + base64.StdEncoding.EncodeToString(digest[:])
	verifiedHex := "fedcba9876543210fedcba9876543210"

	etagPath := filepath.Join(dir, "etag.txt")
	viaPath := filepath.Join(dir, "via.txt")
	apiPath := filepath.Join(dir, "apigw.txt")
	apiOutsidePath := filepath.Join(dir, "api-outside.txt")
	sriPath := filepath.Join(dir, "sri.html")
	sriOutsidePath := filepath.Join(dir, "sri-outside.html")
	jsPath := filepath.Join(dir, "app.js")
	jsStringPath := filepath.Join(dir, "string.js")
	verifiedPath := filepath.Join(dir, "verified.txt")
	writeIntegrationFile(t, etagPath, "Etag: \""+hex+"\"\n")
	writeIntegrationFile(t, viaPath, "Via: \""+hex+"\"\n")
	writeIntegrationFile(t, apiPath, "X-Amz-Apigw-Id: "+requestID+"\n")
	writeIntegrationFile(t, apiOutsidePath, "X-Request-Id: "+requestID+"\n")
	writeIntegrationFile(t, sriPath, "<script integrity=\""+sri+"\"></script>\n")
	writeIntegrationFile(t, sriOutsidePath, "<script>var value = \""+sri+"\";</script>\n")
	writeIntegrationFile(t, jsPath, ";t.default=void 0;\n")
	writeIntegrationFile(t, jsStringPath, "\"t.default=void 0\"\n")
	writeIntegrationFile(t, verifiedPath, "Etag: \""+verifiedHex+"\"\n")

	jsFinding := integrationFinding(jsPath, "t.default=void 0", "hash-js", "generic-api-key")
	jsFinding.Match = "t.default=void 0"
	jsStringFinding := integrationFinding(jsStringPath, "t.default=void 0", "hash-js-string", "generic-api-key")
	jsStringFinding.Match = "\"t.default=void 0\""
	verifiedFinding := integrationFinding(verifiedPath, verifiedHex, "hash-verified", "Hex High Entropy String")
	verifiedFinding.VerificationStatus = scanner.VerificationStatusVerified

	results := []*scanner.ScanResult{
		{
			ScannerName: "detect-secrets",
			RawOutput:   []byte("raw-detect-secrets\n"),
			Findings: []scanner.Finding{
				integrationFinding(etagPath, hex, "hash-etag", "Hex High Entropy String"),
				integrationFinding(viaPath, hex, "hash-etag", "Hex High Entropy String"),
				integrationFinding(sriPath, sri, "hash-sri", "Base64 High Entropy String"),
				integrationFinding(sriOutsidePath, sri, "hash-sri-outside", "Base64 High Entropy String"),
			},
		},
		{
			ScannerName: "gitleaks",
			RawOutput:   []byte("raw-gitleaks\n"),
			Findings: []scanner.Finding{
				integrationFinding(apiPath, requestID, "hash-api", "generic-api-key"),
				integrationFinding(apiOutsidePath, requestID, "hash-api-outside", "generic-api-key"),
				jsFinding,
				jsStringFinding,
			},
		},
		{
			ScannerName: "trufflehog",
			RawOutput:   []byte("raw-trufflehog\n"),
			Findings:    []scanner.Finding{verifiedFinding},
		},
	}
	return integrationFixture{
		results: results,
		mainFiles: map[string]bool{
			"via.txt": true, "api-outside.txt": true, "sri-outside.html": true, "string.js": true, "verified.txt": true,
		},
		triagedFiles: map[string]bool{
			"etag.txt": true, "apigw.txt": true, "sri.html": true, "app.js": true,
		},
	}
}

func assertFindingFiles(t *testing.T, result *aggregator.AggregatedResult, expected map[string]bool) {
	t.Helper()
	actual := make(map[string]bool)
	for _, finding := range result.Findings {
		actual[filepath.Base(finding.File)] = true
	}
	if !reflect.DeepEqual(actual, expected) {
		t.Errorf("finding files = %v, want %v", actual, expected)
	}
	if result.TotalFindings != len(expected) || result.UniqueSecrets != len(expected) || len(result.Findings) != len(expected) {
		t.Errorf("result counts = total %d, unique %d, findings %d; want %d", result.TotalFindings, result.UniqueSecrets, len(result.Findings), len(expected))
	}
}

func assertClassifierIDs(t *testing.T, result *aggregator.AggregatedResult) {
	t.Helper()
	actual := make(map[string]bool)
	for _, finding := range result.Findings {
		for _, decision := range finding.Triage {
			actual[decision.ClassifierID] = true
			if strings.Contains(decision.Reason, finding.Secret) {
				t.Errorf("reason exposes finding value for %s", decision.ClassifierID)
			}
		}
	}
	expected := map[string]bool{
		"http-header-etag": true, "http-header-x-amz-apigw-id": true, "html-sri-integrity": true, "javascript-minified-default-void": true,
	}
	if !reflect.DeepEqual(actual, expected) {
		t.Errorf("classifier IDs = %v, want %v", actual, expected)
	}
}

func assertRawOutputFiles(t *testing.T, scanDir string, results []*scanner.ScanResult) {
	t.Helper()
	for _, result := range results {
		content, err := os.ReadFile(rawOutputPath(scanDir, result.ScannerName))
		if err != nil {
			t.Fatalf("failed to read raw output for %s: %v", result.ScannerName, err)
		}
		if !bytes.Equal(content, result.RawOutput) {
			t.Errorf("raw output changed for %s", result.ScannerName)
		}
	}
}

func TestOfflineTriageEndToEnd(t *testing.T) {
	for _, mode := range []string{aggregator.DedupByValue, aggregator.DedupByLocation} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			fixture := newIntegrationFixture(t, dir)
			aggregated, err := aggregateScanResults(fixture.results, dir, mode)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			assertFindingFiles(t, aggregated.Main, fixture.mainFiles)
			assertFindingFiles(t, aggregated.Triaged, fixture.triagedFiles)
			assertClassifierIDs(t, aggregated.Triaged)
			expectedCounts := map[string]int{
				"http-header-etag": 1, "http-header-x-amz-apigw-id": 1, "html-sri-integrity": 1, "javascript-minified-default-void": 1,
			}
			if aggregated.Summary.RawFindings != 9 || aggregated.Summary.MainFindings != 5 || aggregated.Summary.TriagedFindings != 4 || aggregated.Summary.MainUniqueSecrets != 5 || aggregated.Summary.TriagedUniqueSecrets != 4 || aggregated.Summary.Warnings != 0 || !reflect.DeepEqual(aggregated.Summary.ClassifierCounts, expectedCounts) {
				t.Errorf("Summary = %+v, want raw 9, main 5, triaged 4 and classifier counts %v", aggregated.Summary, expectedCounts)
			}
			for _, result := range fixture.results {
				for _, finding := range result.Findings {
					if finding.Triage != nil {
						t.Error("original scanner finding gained triage metadata")
					}
				}
			}

			scanDir := filepath.Join(dir, "scan")
			if err := os.MkdirAll(filepath.Join(scanDir, "raw_outputs"), 0o755); err != nil {
				t.Fatalf("failed to create scan directory: %v", err)
			}
			if err := writeRawOutputs(scanDir, fixture.results); err != nil {
				t.Fatalf("failed to write raw outputs: %v", err)
			}
			assertRawOutputFiles(t, scanDir, fixture.results)
			if err := writeResultFiles(scanDir, "", []string{"text", "json", "csv"}, fixture.results, aggregated, false); err != nil {
				t.Fatalf("failed to write result files: %v", err)
			}

			for _, format := range []string{"text", "json", "csv"} {
				for _, path := range []string{filepath.Join(scanDir, "results."+format), filepath.Join(scanDir, "false_positives", "results."+format)} {
					if info, err := os.Stat(path); err != nil || info.Size() == 0 {
						t.Errorf("expected nonempty result file %s: info %v, err %v", path, info, err)
					}
				}
			}
			mainJSON, err := os.ReadFile(filepath.Join(scanDir, "results.json"))
			if err != nil {
				t.Fatalf("failed to read main JSON: %v", err)
			}
			triageJSON, err := os.ReadFile(filepath.Join(scanDir, "false_positives", "results.json"))
			if err != nil {
				t.Fatalf("failed to read triage JSON: %v", err)
			}
			var mainResult, triageResult aggregator.AggregatedResult
			if err := json.Unmarshal(mainJSON, &mainResult); err != nil {
				t.Fatalf("invalid main JSON: %v", err)
			}
			if err := json.Unmarshal(triageJSON, &triageResult); err != nil {
				t.Fatalf("invalid triage JSON: %v", err)
			}
			assertFindingFiles(t, &mainResult, fixture.mainFiles)
			assertFindingFiles(t, &triageResult, fixture.triagedFiles)
			assertClassifierIDs(t, &triageResult)

			mainCSV, err := os.ReadFile(filepath.Join(scanDir, "results.csv"))
			if err != nil {
				t.Fatalf("failed to read main CSV: %v", err)
			}
			triageCSV, err := os.ReadFile(filepath.Join(scanDir, "false_positives", "results.csv"))
			if err != nil {
				t.Fatalf("failed to read triage CSV: %v", err)
			}
			mainRecords, err := csv.NewReader(strings.NewReader(string(mainCSV))).ReadAll()
			if err != nil {
				t.Fatalf("invalid main CSV: %v", err)
			}
			triageRecords, err := csv.NewReader(strings.NewReader(string(triageCSV))).ReadAll()
			if err != nil {
				t.Fatalf("invalid triage CSV: %v", err)
			}
			if len(mainRecords) != 6 || len(mainRecords[0]) != 8 || len(triageRecords) != 5 || len(triageRecords[0]) != 10 {
				t.Errorf("unexpected CSV dimensions: main %d, triage %d", len(mainRecords), len(triageRecords))
			}
			triageText, err := os.ReadFile(filepath.Join(scanDir, "false_positives", "results.text"))
			if err != nil {
				t.Fatalf("failed to read triage text: %v", err)
			}
			for classifierID := range expectedCounts {
				if !strings.Contains(string(triageText), classifierID) {
					t.Errorf("triage text missing classifier %s", classifierID)
				}
			}

			logFile, err := os.Create(filepath.Join(scanDir, "scan.log"))
			if err != nil {
				t.Fatalf("failed to create scan log: %v", err)
			}
			if err := output.WriteScanLogWithTriage(logFile, time.Unix(0, 0), dir, []string{"detect-secrets", "gitleaks", "trufflehog"}, false, aggregated.Main, &aggregated.Summary); err != nil {
				logFile.Close()
				t.Fatalf("failed to write scan log: %v", err)
			}
			if err := logFile.Close(); err != nil {
				t.Fatalf("failed to close scan log: %v", err)
			}
			logContent, err := os.ReadFile(filepath.Join(scanDir, "scan.log"))
			if err != nil {
				t.Fatalf("failed to read scan log: %v", err)
			}
			for _, want := range []string{"Raw Findings: 9", "Main Findings: 5", "Likely False Positive Findings: 4", "Main Unique Secrets: 5", "Likely False Positive Unique Secrets: 4", "Triage Warnings: 0"} {
				if !strings.Contains(string(logContent), want) {
					t.Errorf("scan log missing %q", want)
				}
			}

			customDir := filepath.Join(dir, "custom")
			if err := os.Mkdir(customDir, 0o755); err != nil {
				t.Fatalf("failed to create custom directory: %v", err)
			}
			customPath := filepath.Join(customDir, "acme.json")
			if err := writeResultFiles(scanDir, customPath, []string{"json"}, fixture.results, aggregated, false); err != nil {
				t.Fatalf("failed to write custom output: %v", err)
			}
			customTriage, err := os.ReadFile(filepath.Join(customDir, "false_positives", "acme.json"))
			if err != nil {
				t.Fatalf("failed to read custom triage output: %v", err)
			}
			var customResult aggregator.AggregatedResult
			if err := json.Unmarshal(customTriage, &customResult); err != nil {
				t.Fatalf("invalid custom triage JSON: %v", err)
			}
			assertFindingFiles(t, &customResult, fixture.triagedFiles)
			assertClassifierIDs(t, &customResult)
		})
	}
}

func TestOfflineTriageEndToEndZeroMatches(t *testing.T) {
	dir := t.TempDir()
	results := []*scanner.ScanResult{{ScannerName: "detect-secrets", RawOutput: []byte("empty-raw\n"), Findings: []scanner.Finding{}}}
	aggregated, err := aggregateScanResults(results, dir, aggregator.DedupByValue)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if aggregated.Summary.RawFindings != 0 || aggregated.Summary.MainFindings != 0 || aggregated.Summary.TriagedFindings != 0 || len(aggregated.Main.Findings) != 0 || len(aggregated.Triaged.Findings) != 0 {
		t.Fatalf("unexpected zero-match aggregation: %+v", aggregated)
	}
	scanDir := filepath.Join(dir, "scan")
	if err := os.MkdirAll(filepath.Join(scanDir, "raw_outputs"), 0o755); err != nil {
		t.Fatalf("failed to create scan directory: %v", err)
	}
	if err := writeRawOutputs(scanDir, results); err != nil {
		t.Fatalf("failed to write raw output: %v", err)
	}
	assertRawOutputFiles(t, scanDir, results)
	if err := writeResultFiles(scanDir, "", []string{"text", "json", "csv"}, results, aggregated, false); err != nil {
		t.Fatalf("failed to write zero-match outputs: %v", err)
	}
	content, err := os.ReadFile(filepath.Join(scanDir, "false_positives", "results.json"))
	if err != nil {
		t.Fatalf("failed to read empty JSON: %v", err)
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(content, &document); err != nil {
		t.Fatalf("invalid empty JSON: %v", err)
	}
	if string(document["Findings"]) != "[]" {
		t.Errorf("Findings = %s, want []", document["Findings"])
	}
	csvContent, err := os.ReadFile(filepath.Join(scanDir, "false_positives", "results.csv"))
	if err != nil {
		t.Fatalf("failed to read empty CSV: %v", err)
	}
	records, err := csv.NewReader(strings.NewReader(string(csvContent))).ReadAll()
	if err != nil {
		t.Fatalf("invalid empty CSV: %v", err)
	}
	if len(records) != 1 || len(records[0]) != 10 {
		t.Errorf("empty CSV = %+v, want one 10-column header", records)
	}
	textContent, err := os.ReadFile(filepath.Join(scanDir, "false_positives", "results.text"))
	if err != nil {
		t.Fatalf("failed to read empty text: %v", err)
	}
	if !strings.Contains(string(textContent), "Total Findings: 0") || !strings.Contains(string(textContent), "Unique Secrets: 0") {
		t.Errorf("empty text missing zero counts: %s", textContent)
	}
}
