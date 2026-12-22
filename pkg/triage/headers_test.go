package triage

import (
	"strings"
	"testing"

	"github.com/dkadev/sstk/pkg/scanner"
)

func TestHTTPHeaderClassifiersPositiveContexts(t *testing.T) {
	hex := "0123456789abcdef0123456789abcdef"
	requestID := "H20L" + strings.Repeat("A", 23) + "="
	tests := []struct {
		name           string
		classifier     int
		line           string
		secret         string
		scannerName    string
		wantClassifier string
	}{
		{name: "plain ETag", classifier: 0, line: "Etag: " + hex, secret: hex, scannerName: "detect-secrets", wantClassifier: "http-header-etag"},
		{name: "quoted mixed-case ETag", classifier: 0, line: "eTaG:   \"" + hex + "\"  ", secret: hex, scannerName: "gitleaks", wantClassifier: "http-header-etag"},
		{name: "weak ETag", classifier: 0, line: "ETAG: W/\"" + hex + "\"", secret: hex, scannerName: "trufflehog", wantClassifier: "http-header-etag"},
		{name: "API Gateway request ID", classifier: 1, line: "X-Amz-Apigw-Id: " + requestID, secret: requestID, scannerName: "gitleaks", wantClassifier: "http-header-x-amz-apigw-id"},
		{name: "quoted mixed-case request ID", classifier: 1, line: "x-amz-apigw-id: \"" + requestID + "\"", secret: requestID, scannerName: "detect-secrets", wantClassifier: "http-header-x-amz-apigw-id"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			classifier := HTTPHeaderClassifiers()[tt.classifier]
			decision, matched, err := classifier.Classify(Evidence{ScannerName: tt.scannerName, LineText: tt.line, Finding: scanner.Finding{Secret: tt.secret}})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !matched || decision.ClassifierID != tt.wantClassifier {
				t.Errorf("decision = %+v, matched = %v; want %s", decision, matched, tt.wantClassifier)
			}
			if strings.Contains(decision.Reason, tt.secret) {
				t.Error("reason exposes secret value")
			}
		})
	}
}

func TestHTTPHeaderClassifiersNearMisses(t *testing.T) {
	hex := "0123456789abcdef0123456789abcdef"
	requestID := "H20L" + strings.Repeat("A", 23) + "="
	tests := []struct {
		name       string
		classifier int
		line       string
		secret     string
	}{
		{name: "same hash under Via", classifier: 0, line: "Via: " + hex, secret: hex},
		{name: "request ID under other header", classifier: 1, line: "X-Request-Id: " + requestID, secret: requestID},
		{name: "short hex", classifier: 0, line: "Etag: " + hex[:31], secret: hex[:31]},
		{name: "long hex", classifier: 0, line: "Etag: " + hex + "0", secret: hex + "0"},
		{name: "non-hex value", classifier: 0, line: "Etag: " + strings.Repeat("g", 32), secret: strings.Repeat("g", 32)},
		{name: "partial finding value", classifier: 0, line: "Etag: " + hex, secret: hex[:16]},
		{name: "different finding value", classifier: 0, line: "Etag: " + hex, secret: strings.Repeat("f", 32)},
		{name: "trailing content", classifier: 0, line: "Etag: \"" + hex + "\" trailing", secret: hex},
		{name: "leading whitespace", classifier: 0, line: " Etag: " + hex, secret: hex},
		{name: "whitespace before colon", classifier: 0, line: "Etag : " + hex, secret: hex},
		{name: "malformed quote", classifier: 0, line: "Etag: \"" + hex, secret: hex},
		{name: "unquoted weak ETag", classifier: 0, line: "Etag: W/" + hex, secret: hex},
		{name: "request ID wrong length", classifier: 1, line: "X-Amz-Apigw-Id: " + requestID[:27], secret: requestID[:27]},
		{name: "request ID wrong padding", classifier: 1, line: "X-Amz-Apigw-Id: " + requestID[:27] + "A", secret: requestID[:27] + "A"},
		{name: "request ID invalid base64", classifier: 1, line: "X-Amz-Apigw-Id: " + strings.Repeat("*", 27) + "=", secret: strings.Repeat("*", 27) + "="},
		{name: "weak prefix on request ID", classifier: 1, line: "X-Amz-Apigw-Id: W/" + requestID, secret: requestID},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			decision, matched, err := HTTPHeaderClassifiers()[tt.classifier].Classify(Evidence{LineText: tt.line, Finding: scanner.Finding{Secret: tt.secret}})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if matched {
				t.Errorf("unexpected match with decision %+v", decision)
			}
		})
	}
}

func TestHTTPHeaderClassifiersHaveStableIDs(t *testing.T) {
	classifiers := HTTPHeaderClassifiers()
	if len(classifiers) != 2 {
		t.Fatalf("got %d classifiers, want 2", len(classifiers))
	}
	configured := []HeaderClassifier{classifiers[0].(HeaderClassifier), classifiers[1].(HeaderClassifier)}
	if configured[0].Decision.ClassifierID != "http-header-etag" || configured[1].Decision.ClassifierID != "http-header-x-amz-apigw-id" {
		t.Errorf("classifier IDs changed: %+v", configured)
	}
}

func TestHeaderClassifierRejectsInvalidConfiguration(t *testing.T) {
	classifier := HeaderClassifier{Header: "Etag"}
	if _, _, err := classifier.Classify(Evidence{}); err == nil {
		t.Fatal("expected invalid classifier configuration to return an error")
	}
}
