package aggregator

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/dkadev/sstk/pkg/scanner"
)

func writeTempFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "target.txt")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("failed to write temp file: %v", err)
	}
	return path
}

func TestLineCacheReadsFileOnce(t *testing.T) {
	path := writeTempFile(t, "alpha\nbeta\ngamma\n")
	cache := newLineCache(1 << 20)

	lines, ok := cache.lines(path)
	if !ok {
		t.Fatal("expected readable file to return lines")
	}
	if want := []string{"alpha", "beta", "gamma"}; !reflect.DeepEqual(lines, want) {
		t.Errorf("lines = %q, want %q", lines, want)
	}

	again, ok := cache.lines(path)
	if !ok || !reflect.DeepEqual(again, lines) {
		t.Errorf("second access = %q, ok = %v, want cached %q", again, ok, lines)
	}
	if cache.reads[path] != 1 {
		t.Errorf("reads = %d, want 1 (file read once and reused)", cache.reads[path])
	}
}

func TestLineCacheSkipsOversizedFiles(t *testing.T) {
	path := writeTempFile(t, "this file is larger than the cap")
	cache := newLineCache(4)
	if _, ok := cache.lines(path); ok {
		t.Fatal("expected oversized file to be skipped")
	}
	if _, ok := cache.lines(path); ok {
		t.Fatal("expected oversized file to stay skipped")
	}
	if cache.reads[path] != 1 {
		t.Errorf("reads = %d, want 1 (miss remembered)", cache.reads[path])
	}
}

func TestLineCacheSkipsMissingFiles(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.txt")
	cache := newLineCache(1 << 20)
	if _, ok := cache.lines(missing); ok {
		t.Fatal("expected missing file to be skipped")
	}
	if _, ok := cache.lines(missing); ok {
		t.Fatal("expected missing file to stay skipped")
	}
	if cache.reads[missing] != 1 {
		t.Errorf("reads = %d, want 1 (miss remembered)", cache.reads[missing])
	}
}

func TestLineCacheSkipsBinaryFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blob.bin")
	if err := os.WriteFile(path, []byte("text\x00binary"), 0o644); err != nil {
		t.Fatalf("failed to write temp file: %v", err)
	}
	cache := newLineCache(1 << 20)
	if _, ok := cache.lines(path); ok {
		t.Fatal("expected binary-looking file to be skipped")
	}
}

func TestLineCacheSkipsNonRegularFiles(t *testing.T) {
	dir := t.TempDir()
	cache := newLineCache(1 << 20)
	if _, ok := cache.lines(dir); ok {
		t.Fatal("expected non-regular file to be skipped")
	}
	if cache.reads[dir] != 1 {
		t.Errorf("reads = %d, want 1 (miss remembered)", cache.reads[dir])
	}
}

const (
	mongoEncoded = "mongodb://admin:M0ng0_Adm1n_P%40ss@localhost:27017/shopflow"
	mongoLiteral = "mongodb://admin:M0ng0_Adm1n_P@ss@localhost:27017/shopflow"
)

// writeMongoFile returns a temp file whose line 17 holds the MongoDB URI;
// lines 1-16 are filler that does not contain it
func writeMongoFile(t *testing.T) string {
	t.Helper()
	var sb strings.Builder
	for i := 1; i <= 16; i++ {
		sb.WriteString(fmt.Sprintf("filler line %d\n", i))
	}
	sb.WriteString("MONGO_URI=" + mongoLiteral + "\n")
	return writeTempFile(t, sb.String())
}

// Scenario: wrong line replaced by a verifiable one
func TestVerifyCorrectsWrongPrimaryLine(t *testing.T) {
	path := writeMongoFile(t)
	got, err := Aggregate([]*scanner.ScanResult{
		{ScannerName: "trufflehog", Findings: []scanner.Finding{
			{File: path, Line: 1, Secret: mongoEncoded, SecretHash: "hash-enc", RuleID: "MongoDB"},
		}},
		{ScannerName: "titus", Findings: []scanner.Finding{
			{File: path, Line: 17, Secret: mongoLiteral, SecretHash: "hash-lit", RuleID: "MongoDB"},
		}},
	}, DedupByValue)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if got.UniqueSecrets != 1 {
		t.Fatalf("UniqueSecrets = %d, want 1", got.UniqueSecrets)
	}
	f := got.Findings[0]
	if len(f.FoundBy) != 2 {
		t.Errorf("FoundBy = %v, want both scanners", f.FoundBy)
	}
	if f.File != path || f.Line != 17 {
		t.Errorf("primary location = %s:%d, want %s:17", f.File, f.Line, path)
	}
}

// Scenario: occurrence list excludes unverifiable lines
func TestVerifyDropsUnverifiableOccurrence(t *testing.T) {
	path := writeMongoFile(t)
	got, err := Aggregate([]*scanner.ScanResult{
		{ScannerName: "trufflehog", Findings: []scanner.Finding{
			{File: path, Line: 1, Secret: mongoLiteral, SecretHash: "hash", RuleID: "MongoDB"},
		}},
		{ScannerName: "titus", Findings: []scanner.Finding{
			{File: path, Line: 17, Secret: mongoLiteral, SecretHash: "hash", RuleID: "MongoDB"},
		}},
	}, DedupByValue)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	f := got.Findings[0]
	if f.File != path || f.Line != 17 {
		t.Errorf("primary location = %s:%d, want %s:17", f.File, f.Line, path)
	}
	want := []Occurrence{{File: path, Line: 17}}
	if !reflect.DeepEqual(f.Occurrences, want) {
		t.Errorf("Occurrences = %v, want %v (unverified line 1 dropped)", f.Occurrences, want)
	}
}

// Scenario: unverifiable everywhere keeps reported location
func TestVerifyKeepsReportedLocationsWhenNothingVerifies(t *testing.T) {
	// The file is readable but does not contain the secret anywhere
	path := writeTempFile(t, "line one\nline two\nline three\n")
	got, err := Aggregate([]*scanner.ScanResult{
		{ScannerName: "gitleaks", Findings: []scanner.Finding{
			{File: path, Line: 1, Secret: "super-secret-value", SecretHash: "hash-x", RuleID: "r"},
		}},
		{ScannerName: "trufflehog", Findings: []scanner.Finding{
			{File: path, Line: 3, Secret: "super-secret-value", SecretHash: "hash-x", RuleID: "r"},
		}},
	}, DedupByValue)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	f := got.Findings[0]
	if f.File != path || f.Line != 1 {
		t.Errorf("primary location = %s:%d, want reported %s:1", f.File, f.Line, path)
	}
	want := []Occurrence{{File: path, Line: 1}, {File: path, Line: 3}}
	if !reflect.DeepEqual(f.Occurrences, want) {
		t.Errorf("Occurrences = %v, want %v (all reported values kept)", f.Occurrences, want)
	}
}

// Location mode verifies single-scanner findings too: a trufflehog-style
// finding with the chunk-start fallback (line 1, columns 0) adopts the line
// that actually contains the secret
func TestVerifyRepairsSingleScannerFindingInLocationMode(t *testing.T) {
	path := writeMongoFile(t)
	got, err := Aggregate([]*scanner.ScanResult{
		{ScannerName: "trufflehog", Findings: []scanner.Finding{
			{File: path, Line: 1, Secret: mongoLiteral, SecretHash: "hash", RuleID: "MongoDB", StartColumn: 0, EndColumn: 0},
		}},
	}, DedupByLocation)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	f := got.Findings[0]
	if f.Line != 17 {
		t.Errorf("Line = %d, want repaired 17", f.Line)
	}
}

func TestVerifyKeepsReportedLineOnUnreadableFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.txt")
	got, err := Aggregate([]*scanner.ScanResult{
		{ScannerName: "trufflehog", Findings: []scanner.Finding{
			{File: missing, Line: 1, Secret: mongoLiteral, SecretHash: "hash", RuleID: "MongoDB", StartColumn: 0, EndColumn: 0},
		}},
	}, DedupByLocation)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	f := got.Findings[0]
	if f.Line != 1 {
		t.Errorf("Line = %d, want reported 1 unchanged", f.Line)
	}
}
