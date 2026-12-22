package triage

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dkadev/sstk/internal/source"
	"github.com/dkadev/sstk/pkg/scanner"
)

func writeTriageFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("failed to write temp file: %v", err)
	}
}

func staticClassifier(id string, matched bool) Classifier {
	return ClassifierFunc(func(Evidence) (scanner.TriageDecision, bool, error) {
		return scanner.TriageDecision{ClassifierID: id, Reason: id + " reason"}, matched, nil
	})
}

func TestEngineEvaluateCollectsAllMatches(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "headers.txt")
	secret := "0123456789abcdef0123456789abcdef"
	writeTriageFile(t, path, "first\nEtag: \""+secret+"\"\n")
	match := "Etag: \"" + secret + "\""
	first := ClassifierFunc(func(evidence Evidence) (scanner.TriageDecision, bool, error) {
		if evidence.ScannerName != "detect-secrets" || filepath.Base(evidence.SourcePath) != "headers.txt" || evidence.Line != 2 || !strings.Contains(evidence.LineText, secret) || !strings.Contains(evidence.Content, "first") || evidence.Finding.Match != match {
			t.Errorf("unexpected evidence: %+v", evidence)
		}
		return scanner.TriageDecision{ClassifierID: "http-header", Reason: "header reason"}, true, nil
	})
	engine := NewEngine(dir, []Classifier{first, staticClassifier("second", true)})
	evaluation := engine.Evaluate("detect-secrets", scanner.Finding{File: path, Line: 2, Secret: secret, Match: match})
	if evaluation.Warning {
		t.Fatal("unexpected warning")
	}
	if len(evaluation.Decisions) != 2 || evaluation.Decisions[0].ClassifierID != "http-header" || evaluation.Decisions[1].ClassifierID != "second" {
		t.Errorf("Decisions = %+v, want both classifier matches", evaluation.Decisions)
	}
}

func TestEngineEvaluateNonMatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.txt")
	writeTriageFile(t, path, "dummy-value\n")
	engine := NewEngine(dir, []Classifier{staticClassifier("unused", false)})
	evaluation := engine.Evaluate("gitleaks", scanner.Finding{File: path, Line: 1, Secret: "dummy-value"})
	if evaluation.Warning || len(evaluation.Decisions) != 0 {
		t.Errorf("Evaluation = %+v, want quiet non-match", evaluation)
	}
}

func TestEngineEvaluateVerifiedBypassesClassifiers(t *testing.T) {
	called := false
	classifier := ClassifierFunc(func(Evidence) (scanner.TriageDecision, bool, error) {
		called = true
		return scanner.TriageDecision{}, true, nil
	})
	engine := NewEngine(t.TempDir(), []Classifier{classifier})
	evaluation := engine.Evaluate("trufflehog", scanner.Finding{File: "missing.txt", Secret: "dummy-value", VerificationStatus: scanner.VerificationStatusVerified})
	if called || evaluation.Warning || len(evaluation.Decisions) != 0 {
		t.Errorf("Evaluation = %+v, called = %v; want verified bypass", evaluation, called)
	}
}

func TestEngineEvaluateMissingFileFailsOpenQuietly(t *testing.T) {
	called := false
	classifier := ClassifierFunc(func(Evidence) (scanner.TriageDecision, bool, error) {
		called = true
		return scanner.TriageDecision{}, true, nil
	})
	engine := NewEngine(t.TempDir(), []Classifier{classifier})
	evaluation := engine.Evaluate("gitleaks", scanner.Finding{File: "missing.txt", Line: 1, Secret: "dummy-value"})
	if called || evaluation.Warning || len(evaluation.Decisions) != 0 {
		t.Errorf("Evaluation = %+v, called = %v; want quiet fail-open", evaluation, called)
	}
}

func TestEngineEvaluateUnreadableFileFailsOpenQuietly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "unreadable.txt")
	writeTriageFile(t, path, "dummy-value\n")
	if err := os.Chmod(path, 0); err != nil {
		t.Fatalf("failed to remove file permissions: %v", err)
	}
	defer func() {
		if err := os.Chmod(path, 0o644); err != nil {
			t.Errorf("failed to restore file permissions: %v", err)
		}
	}()
	called := false
	classifier := ClassifierFunc(func(Evidence) (scanner.TriageDecision, bool, error) {
		called = true
		return scanner.TriageDecision{ClassifierID: "matched"}, true, nil
	})
	engine := NewEngine(dir, []Classifier{classifier})
	evaluation := engine.Evaluate("gitleaks", scanner.Finding{File: path, Line: 1, Secret: "dummy-value"})
	if called {
		t.Skip("file permissions are not enforced for this user")
	}
	if evaluation.Warning || len(evaluation.Decisions) != 0 {
		t.Errorf("Evaluation = %+v, want quiet fail-open", evaluation)
	}
}

func TestEngineEvaluateOversizedFileFailsOpenQuietly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "large.txt")
	writeTriageFile(t, path, strings.Repeat("a", int(source.DefaultMaxBytes)+1))
	engine := NewEngine(dir, []Classifier{staticClassifier("unused", true)})
	evaluation := engine.Evaluate("gitleaks", scanner.Finding{File: path, Line: 1, Secret: "dummy-value"})
	if evaluation.Warning || len(evaluation.Decisions) != 0 {
		t.Errorf("Evaluation = %+v, want quiet fail-open", evaluation)
	}
}

func TestEngineEvaluateRepairsUniqueOccurrence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "repair.txt")
	writeTriageFile(t, path, "wrong line\ndummy-value\n")
	classifier := ClassifierFunc(func(evidence Evidence) (scanner.TriageDecision, bool, error) {
		if evidence.Line != 2 {
			t.Errorf("Line = %d, want repaired line 2", evidence.Line)
		}
		return scanner.TriageDecision{ClassifierID: "repaired"}, true, nil
	})
	engine := NewEngine(dir, []Classifier{classifier})
	evaluation := engine.Evaluate("gitleaks", scanner.Finding{File: path, Line: 1, Secret: "dummy-value"})
	if evaluation.Warning || len(evaluation.Decisions) != 1 || evaluation.Decisions[0].ClassifierID != "repaired" {
		t.Errorf("Evaluation = %+v, want unique-occurrence match", evaluation)
	}
}

func TestEngineEvaluateMultipleCandidatesWarnAndFailOpen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "multiple.txt")
	writeTriageFile(t, path, "dummy-value\ndummy-value\n")
	called := false
	classifier := ClassifierFunc(func(Evidence) (scanner.TriageDecision, bool, error) {
		called = true
		return scanner.TriageDecision{}, true, nil
	})
	engine := NewEngine(dir, []Classifier{classifier})
	evaluation := engine.Evaluate("gitleaks", scanner.Finding{File: path, Line: 99, Secret: "dummy-value"})
	if called || !evaluation.Warning || len(evaluation.Decisions) != 0 {
		t.Errorf("Evaluation = %+v, called = %v; want ambiguous fail-open", evaluation, called)
	}
}

func TestEngineEvaluateMissingValueWarnsAndFailsOpen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "absent.txt")
	writeTriageFile(t, path, "different value\n")
	engine := NewEngine(dir, []Classifier{staticClassifier("unused", true)})
	evaluation := engine.Evaluate("gitleaks", scanner.Finding{File: path, Line: 1, Secret: "dummy-value"})
	if !evaluation.Warning || len(evaluation.Decisions) != 0 {
		t.Errorf("Evaluation = %+v, want missing-value warning", evaluation)
	}
}

func TestEngineEvaluateClassifierErrorDiscardsMatches(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "error.txt")
	writeTriageFile(t, path, "dummy-value\n")
	failing := ClassifierFunc(func(Evidence) (scanner.TriageDecision, bool, error) {
		return scanner.TriageDecision{}, false, errors.New("classifier failed")
	})
	engine := NewEngine(dir, []Classifier{staticClassifier("matched", true), failing})
	evaluation := engine.Evaluate("gitleaks", scanner.Finding{File: path, Line: 1, Secret: "dummy-value"})
	if !evaluation.Warning || len(evaluation.Decisions) != 0 {
		t.Errorf("Evaluation = %+v, want error fail-open without decisions", evaluation)
	}
}

func TestEngineEvaluateEmptyAndRedactedSecretsBypassClassifiers(t *testing.T) {
	called := false
	classifier := ClassifierFunc(func(Evidence) (scanner.TriageDecision, bool, error) {
		called = true
		return scanner.TriageDecision{}, true, nil
	})
	engine := NewEngine(t.TempDir(), []Classifier{classifier})
	for _, secret := range []string{"", scanner.RedactedSecret} {
		evaluation := engine.Evaluate("detect-secrets", scanner.Finding{File: "missing.txt", Secret: secret})
		if evaluation.Warning || len(evaluation.Decisions) != 0 {
			t.Errorf("Evaluation for %q = %+v, want quiet bypass", secret, evaluation)
		}
	}
	if called {
		t.Error("classifier called for empty or redacted secret")
	}
}
