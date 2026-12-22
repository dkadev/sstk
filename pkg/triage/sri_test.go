package triage

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/dkadev/sstk/pkg/scanner"
)

func syntheticSRI(algorithm string) string {
	switch algorithm {
	case "sha256":
		digest := sha256.Sum256([]byte("dummy"))
		return algorithm + "-" + base64.StdEncoding.EncodeToString(digest[:])
	case "sha384":
		digest := sha512.Sum384([]byte("dummy"))
		return algorithm + "-" + base64.StdEncoding.EncodeToString(digest[:])
	case "sha512":
		digest := sha512.Sum512([]byte("dummy"))
		return algorithm + "-" + base64.StdEncoding.EncodeToString(digest[:])
	default:
		return ""
	}
}

func sriEvidence(content string, line int, secret, scannerName string, occurrence ...int) Evidence {
	evidence := Evidence{
		ScannerName: scannerName,
		Content:     content,
		Line:        line,
		Finding:     scanner.Finding{Secret: secret},
		Span:        OccurrenceSpan{MatchStart: -1, MatchEnd: -1, SecretStart: -1, SecretEnd: -1},
	}
	lines := strings.Split(content, "\n")
	if line < 1 || line > len(lines) {
		return evidence
	}
	for i := 0; i < line-1; i++ {
		evidence.LineOffset += len(lines[i]) + 1
	}
	evidence.LineText = lines[line-1]
	target := 1
	if len(occurrence) > 0 {
		target = occurrence[0]
	} else if strings.Count(evidence.LineText, secret) != 1 {
		return evidence
	}
	if target < 1 || strings.Count(evidence.LineText, secret) < target {
		return evidence
	}
	searchStart := 0
	secretStart := -1
	for i := 0; i < target; i++ {
		relative := strings.Index(evidence.LineText[searchStart:], secret)
		if relative < 0 {
			return evidence
		}
		secretStart = searchStart + relative
		searchStart = secretStart + len(secret)
	}
	evidence.Span = OccurrenceSpan{
		MatchStart: secretStart, MatchEnd: secretStart + len(secret),
		SecretStart: secretStart, SecretEnd: secretStart + len(secret),
	}
	return evidence
}

func TestSRIClassifierPositiveContexts(t *testing.T) {
	sha256Value := syntheticSRI("sha256")
	sha384Value := syntheticSRI("sha384")
	sha512Value := syntheticSRI("sha512")
	tests := []struct {
		name        string
		content     string
		line        int
		secret      string
		scannerName string
	}{
		{name: "script SHA256", content: "<script integrity=\"" + sha256Value + "\"></script>", line: 1, secret: sha256Value, scannerName: "detect-secrets"},
		{name: "link SHA384 single quotes", content: "<link rel=\"stylesheet\" integrity='" + sha384Value + "'>", line: 1, secret: sha384Value, scannerName: "gitleaks"},
		{name: "multiline script SHA512", content: "<script\n integrity=\"" + sha512Value + "\">\n</script>", line: 2, secret: sha512Value, scannerName: "trufflehog"},
		{name: "uppercase tag and attribute", content: "<SCRIPT INTEGRITY=\"" + sha512Value + "\"></SCRIPT>", line: 1, secret: sha512Value, scannerName: "detect-secrets"},
		{name: "self-closing link", content: "<link integrity=\"" + sha384Value + "\"/>", line: 1, secret: sha384Value, scannerName: "gitleaks"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			decision, matched, err := (SRIClassifier{}).Classify(sriEvidence(tt.content, tt.line, tt.secret, tt.scannerName))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !matched || decision.ClassifierID != "html-sri-integrity" {
				t.Errorf("decision = %+v, matched = %v; want SRI match", decision, matched)
			}
			if strings.Contains(decision.Reason, tt.secret) {
				t.Error("reason exposes secret value")
			}
		})
	}
}

func TestSRIClassifierNearMisses(t *testing.T) {
	value := syntheticSRI("sha512")
	sha256Value := syntheticSRI("sha256")
	tests := []struct {
		name    string
		content string
		line    int
		secret  string
	}{
		{name: "outside attribute", content: "<script>" + value + "</script>", line: 1, secret: value},
		{name: "unsupported tag", content: "<div integrity=\"" + value + "\"></div>", line: 1, secret: value},
		{name: "wrong algorithm", content: "<script integrity=\"sha1-" + strings.TrimPrefix(sha256Value, "sha256-") + "\"></script>", line: 1, secret: "sha1-" + strings.TrimPrefix(sha256Value, "sha256-")},
		{name: "invalid padding", content: "<script integrity=\"" + strings.TrimRight(value, "=") + "\"></script>", line: 1, secret: strings.TrimRight(value, "=")},
		{name: "invalid base64", content: "<script integrity=\"sha512-" + strings.Repeat("*", 86) + "==\"></script>", line: 1, secret: "sha512-" + strings.Repeat("*", 86) + "=="},
		{name: "wrong digest length", content: "<script integrity=\"sha256-" + base64.StdEncoding.EncodeToString(make([]byte, 64)) + "\"></script>", line: 1, secret: "sha256-" + base64.StdEncoding.EncodeToString(make([]byte, 64))},
		{name: "partial finding value", content: "<script integrity=\"" + value + "\"></script>", line: 1, secret: value[:len(value)-1]},
		{name: "multiple attribute values", content: "<script integrity=\"" + value + " " + value + "\"></script>", line: 1, secret: value},
		{name: "attribute on different line", content: "<script integrity=\"" + value + "\"></script>\n" + value, line: 2, secret: value},
		{name: "malformed start tag", content: "<script integrity=\"" + value, line: 1, secret: value},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			decision, matched, err := (SRIClassifier{}).Classify(sriEvidence(tt.content, tt.line, tt.secret, "detect-secrets"))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if matched {
				t.Errorf("unexpected match with decision %+v", decision)
			}
		})
	}
}

func TestSRIClassifierSameLineOccurrenceSpans(t *testing.T) {
	value := syntheticSRI("sha512")
	sha256Value := syntheticSRI("sha256")
	mixedTags := "<script integrity=\"" + value + "\"></script><script>var x=\"" + value + "\";</script>"
	dataAndIntegrity := "<script data-value=\"" + value + "\" integrity=\"" + value + "\"></script>"
	duplicateValues := "<script integrity=\"" + value + "\" integrity=\"" + value + "\"></script>"
	duplicateDifferent := "<script integrity=\"" + sha256Value + "\" integrity=\"" + value + "\"></script>"
	tests := []struct {
		name       string
		content    string
		occurrence int
		secret     string
		want       bool
	}{
		{name: "integrity occurrence", content: mixedTags, occurrence: 1, want: true},
		{name: "outside occurrence", content: mixedTags, occurrence: 2, want: false},
		{name: "data attribute occurrence", content: dataAndIntegrity, occurrence: 1, want: false},
		{name: "integrity after data attribute", content: dataAndIntegrity, occurrence: 2, want: true},
		{name: "duplicate integrity first", content: duplicateValues, occurrence: 1, want: false},
		{name: "duplicate integrity second", content: duplicateValues, occurrence: 2, want: false},
		{name: "duplicate different first", content: duplicateDifferent, occurrence: 1, secret: sha256Value, want: false},
		{name: "duplicate different second", content: duplicateDifferent, occurrence: 1, secret: value, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secret := tt.secret
			if secret == "" {
				secret = value
			}
			_, matched, err := (SRIClassifier{}).Classify(sriEvidence(tt.content, 1, secret, "gitleaks", tt.occurrence))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if matched != tt.want {
				t.Errorf("matched = %v, want %v", matched, tt.want)
			}
		})
	}
}
