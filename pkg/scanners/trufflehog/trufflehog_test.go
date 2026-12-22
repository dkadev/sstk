package trufflehog

import (
	"reflect"
	"strings"
	"testing"

	scannerpkg "github.com/dkadev/sstk/pkg/scanner"
)

const sampleNDJSON = `
{"SourceMetadata":{"Data":{"Filesystem":{"file":"src/auth.js","line":42}}},"DetectorName":"github-token","Raw":"ghp_abcdefghijklmnop","Verified":false}
not a json line
{"SourceMetadata":{"Data":{"Filesystem":{"file":"src/app.js","line":7}}},"DetectorName":"aws-key","Raw":"AKIAIOSFODNN7EXAMPLE","Verified":true}`

func TestParseTrufflehogOutput(t *testing.T) {
	findings, err := parseTrufflehogOutput([]byte(sampleNDJSON))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2 (invalid line skipped)", len(findings))
	}

	f := findings[0]
	if f.File != "src/auth.js" {
		t.Errorf("File = %q", f.File)
	}
	if f.Line != 42 {
		t.Errorf("Line = %d", f.Line)
	}
	if f.RuleID != "github-token" {
		t.Errorf("RuleID = %q", f.RuleID)
	}
	if f.Secret != "ghp_abcdefghijklmnop" {
		t.Errorf("Secret = %q", f.Secret)
	}
	if f.SecretHash == "" {
		t.Error("SecretHash is empty")
	}

	// Last line without trailing newline must be parsed
	if findings[1].File != "src/app.js" || findings[1].Line != 7 {
		t.Errorf("last line not parsed correctly: %+v", findings[1])
	}

	// Statuses map to the shared vocabulary: Verified false without
	// VerificationError -> unverified; Verified true -> verified
	if findings[0].VerificationStatus != scannerpkg.VerificationStatusUnverified {
		t.Errorf("status = %q, want unverified", findings[0].VerificationStatus)
	}
	if findings[1].VerificationStatus != scannerpkg.VerificationStatusVerified {
		t.Errorf("status = %q, want verified", findings[1].VerificationStatus)
	}
	// Verification no longer leaks into the Description text
	if strings.Contains(findings[0].Description, "Verified:") {
		t.Errorf("Description carries verification text: %q", findings[0].Description)
	}
}

func TestParseTrufflehogOutputVerificationError(t *testing.T) {
	ndjson := `{"SourceMetadata":{"Data":{"Filesystem":{"file":"src/auth.js","line":42}}},"DetectorName":"AWS","Raw":"AKIAIOSFODNN7EXAMPLE","Verified":false,"VerificationError":"connection refused"}`
	findings, err := parseTrufflehogOutput([]byte(ndjson))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	if findings[0].VerificationStatus != scannerpkg.VerificationStatusUnknown {
		t.Errorf("status = %q, want unknown (verification attempted, errored)", findings[0].VerificationStatus)
	}
}

func TestScanArgs(t *testing.T) {
	defaults := &Scanner{}
	got := defaults.scanArgs("/repo")
	want := []string{"filesystem", "/repo", "--json", "--no-verification"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("default scanArgs = %v, want %v (verification off by default)", got, want)
	}

	enabled := &Scanner{}
	enabled.SetVerify(true)
	if !enabled.SupportsVerification() {
		t.Error("SupportsVerification must be true")
	}
	got = enabled.scanArgs("/repo")
	want = []string{"filesystem", "/repo", "--json"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("scanArgs with verify = %v, want %v (no --no-verification)", got, want)
	}
}

func TestParseTrufflehogOutputSkipsIncomplete(t *testing.T) {
	incomplete := `{"SourceMetadata":{"Data":{"Filesystem":{"file":"","line":1}}},"DetectorName":"","Raw":""}`
	findings, err := parseTrufflehogOutput([]byte(incomplete))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("got %d findings, want 0", len(findings))
	}
}

func TestParseTrufflehogOutputEmpty(t *testing.T) {
	findings, err := parseTrufflehogOutput([]byte{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("got %d findings, want 0", len(findings))
	}
}
