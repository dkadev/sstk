package triage

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/dkadev/sstk/pkg/scanner"
)

func columnOccurrenceFinding(path, lineText, secret string, occurrence int, status string) scanner.Finding {
	searchStart := 0
	start := -1
	for i := 0; i < occurrence; i++ {
		relative := strings.Index(lineText[searchStart:], secret)
		if relative < 0 {
			return scanner.Finding{}
		}
		start = searchStart + relative
		searchStart = start + len(secret)
	}
	return scanner.Finding{
		File: path, Line: 1, Secret: secret, SecretHash: "shared-identity", Match: secret, RuleID: "generic-api-key",
		StartColumn: start + 1, EndColumn: start + len(secret), VerificationStatus: status,
	}
}

func TestPartitionVerifiedIdentityIncludesSecretSpan(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "headers.txt")
	secret := "0123456789abcdef0123456789abcdef"
	line := "Etag: \"" + secret + "\" and \"" + secret + "\""
	writeTriageFile(t, path, line)
	verified := columnOccurrenceFinding(path, line, secret, 1, scanner.VerificationStatusVerified)
	unverifiedSame := columnOccurrenceFinding(path, line, secret, 1, scanner.VerificationStatusUnverified)
	unverifiedDistinct := columnOccurrenceFinding(path, line, secret, 2, scanner.VerificationStatusUnverified)
	results := []*scanner.ScanResult{
		{ScannerName: "trufflehog", Findings: []scanner.Finding{verified}},
		{ScannerName: "gitleaks", Findings: []scanner.Finding{unverifiedSame, unverifiedDistinct}},
	}
	engine := NewEngine(dir, []Classifier{staticClassifier("matched", true)})
	partitioned := engine.Partition(results)
	if partitioned.Summary.MainFindings != 2 || partitioned.Summary.TriagedFindings != 1 {
		t.Errorf("Summary = %+v, want two main and one distinct triaged occurrence", partitioned.Summary)
	}
	if len(partitioned.Triaged[1].Findings) != 1 || partitioned.Triaged[1].Findings[0].StartColumn != unverifiedDistinct.StartColumn {
		t.Errorf("Triaged = %+v, want only the distinct column occurrence", partitioned.Triaged)
	}
}

func TestPartitionVerifiedIdentityResolvesReporterPaths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "headers.txt")
	secret := "0123456789abcdef0123456789abcdef"
	line := "Etag: \"" + secret + "\""
	writeTriageFile(t, path, line)
	verified := columnOccurrenceFinding("headers.txt", line, secret, 1, scanner.VerificationStatusVerified)
	unverified := columnOccurrenceFinding(path, line, secret, 1, scanner.VerificationStatusUnverified)
	results := []*scanner.ScanResult{
		{ScannerName: "trufflehog", Findings: []scanner.Finding{verified}},
		{ScannerName: "gitleaks", Findings: []scanner.Finding{unverified}},
	}
	engine := NewEngine(dir, []Classifier{staticClassifier("matched", true)})
	partitioned := engine.Partition(results)
	if partitioned.Summary.MainFindings != 2 || partitioned.Summary.TriagedFindings != 0 {
		t.Errorf("Summary = %+v, want relative and absolute duplicates in main", partitioned.Summary)
	}
}

func TestPartitionVerifiedAmbiguousIdentityFailsOpen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "headers.txt")
	secret := "0123456789abcdef0123456789abcdef"
	line := "Etag: \"" + secret + "\" and \"" + secret + "\""
	writeTriageFile(t, path, line)
	verified := scanner.Finding{File: "headers.txt", Line: 1, Secret: secret, VerificationStatus: scanner.VerificationStatusVerified}
	unverified := columnOccurrenceFinding(path, line, secret, 2, scanner.VerificationStatusUnverified)
	results := []*scanner.ScanResult{
		{ScannerName: "trufflehog", Findings: []scanner.Finding{verified}},
		{ScannerName: "gitleaks", Findings: []scanner.Finding{unverified}},
	}
	engine := NewEngine(dir, []Classifier{staticClassifier("matched", true)})
	partitioned := engine.Partition(results)
	if partitioned.Summary.MainFindings != 2 || partitioned.Summary.TriagedFindings != 0 {
		t.Errorf("Summary = %+v, want ambiguous verified identity to fail open", partitioned.Summary)
	}
}
