package triage

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/dkadev/sstk/pkg/scanner"
)

func TestEngineEvaluateRepeatedSecretWithoutColumnsFailsOpen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "repeated.txt")
	secret := "0123456789abcdef0123456789abcdef"
	writeTriageFile(t, path, "Etag: \""+secret+"\" and \""+secret+"\"\n")
	engine := NewEngine(dir, []Classifier{staticClassifier("matched", true)})
	evaluation := engine.Evaluate("detect-secrets", scanner.Finding{File: path, Line: 1, Secret: secret})
	if !evaluation.Warning || len(evaluation.Decisions) != 0 {
		t.Errorf("Evaluation = %+v, want ambiguous same-line fail-open", evaluation)
	}
}

func TestEngineEvaluateUsesColumnsForSameLineOccurrences(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mixed.js")
	match := "t.default=void"
	line := "\"" + match + "\";" + match + ";"
	writeTriageFile(t, path, line+"\n")
	first := strings.Index(line, match)
	second := strings.Index(line[first+len(match):], match) + first + len(match)
	engine := NewEngine(dir, []Classifier{JavaScriptClassifier{}})

	insideString := engine.Evaluate("gitleaks", scanner.Finding{
		File: path, Line: 1, Secret: match, Match: match, RuleID: "generic-api-key",
		StartColumn: first + 1, EndColumn: first + len(match),
	})
	if insideString.Warning || len(insideString.Decisions) != 0 {
		t.Errorf("string occurrence Evaluation = %+v, want quiet non-match", insideString)
	}

	codeOccurrence := engine.Evaluate("gitleaks", scanner.Finding{
		File: path, Line: 1, Secret: match, Match: match, RuleID: "generic-api-key",
		StartColumn: second + 1, EndColumn: second + len(match),
	})
	if codeOccurrence.Warning || len(codeOccurrence.Decisions) != 1 || codeOccurrence.Decisions[0].ClassifierID != "javascript-minified-default-void" {
		t.Errorf("code occurrence Evaluation = %+v, want JavaScript match", codeOccurrence)
	}
	if codeOccurrence.Span.MatchStart != second {
		t.Errorf("MatchStart = %d, want %d", codeOccurrence.Span.MatchStart, second)
	}
}

func TestPartitionVerifiedOccurrencePreventsDuplicateTriage(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "headers.txt")
	secret := "0123456789abcdef0123456789abcdef"
	writeTriageFile(t, path, "Etag: \""+secret+"\"\nother\nEtag: \""+secret+"\"\n")
	verified := scanner.Finding{File: path, Line: 1, Secret: secret, SecretHash: "shared", VerificationStatus: scanner.VerificationStatusVerified}
	unverifiedSame := scanner.Finding{File: path, Line: 1, Secret: secret, SecretHash: "shared"}
	unverifiedOtherLine := scanner.Finding{File: path, Line: 3, Secret: secret, SecretHash: "shared"}
	results := []*scanner.ScanResult{
		{ScannerName: "trufflehog", Findings: []scanner.Finding{verified}},
		{ScannerName: "detect-secrets", Findings: []scanner.Finding{unverifiedSame, unverifiedOtherLine}},
	}
	engine := NewEngine(dir, []Classifier{staticClassifier("matched", true)})
	partitioned := engine.Partition(results)
	if partitioned.Summary.RawFindings != 3 || partitioned.Summary.MainFindings != 2 || partitioned.Summary.TriagedFindings != 1 {
		t.Errorf("Summary = %+v, want two main and one triaged occurrence", partitioned.Summary)
	}
	if len(partitioned.Triaged) != 2 || len(partitioned.Triaged[1].Findings) != 1 || partitioned.Triaged[1].Findings[0].Line != 3 {
		t.Errorf("Triaged = %+v, want only the distinct line-3 occurrence", partitioned.Triaged)
	}
	if len(partitioned.Summary.ClassifierCounts) != 1 || partitioned.Summary.ClassifierCounts["matched"] != 1 {
		t.Errorf("ClassifierCounts = %v, want one distinct occurrence", partitioned.Summary.ClassifierCounts)
	}
}

func TestPartitionPropagatesUniqueLineRepair(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "repair.txt")
	secret := "0123456789abcdef0123456789abcdef"
	line := "Etag: \"" + secret + "\""
	writeTriageFile(t, path, "wrong line\n"+line+"\n")
	result := &scanner.ScanResult{ScannerName: "detect-secrets", Findings: []scanner.Finding{{File: path, Line: 1, Secret: secret}}}
	engine := NewEngine(dir, []Classifier{staticClassifier("matched", true)})
	partitioned := engine.Partition([]*scanner.ScanResult{result})
	if len(partitioned.Triaged) != 1 || len(partitioned.Triaged[0].Findings) != 1 {
		t.Fatalf("Triaged = %+v, want one repaired finding", partitioned.Triaged)
	}
	finding := partitioned.Triaged[0].Findings[0]
	if finding.Line != 2 {
		t.Errorf("Line = %d, want repaired line 2", finding.Line)
	}
	start := strings.Index(line, secret)
	if finding.StartColumn != start+1 || finding.EndColumn != start+len(secret) {
		t.Errorf("columns = %d-%d, want %d-%d", finding.StartColumn, finding.EndColumn, start+1, start+len(secret))
	}
}
