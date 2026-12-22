package triage

import (
	"strings"
	"testing"

	"github.com/dkadev/sstk/pkg/scanner"
)

func javaScriptEvidence(match, line, secret, scannerName, ruleID string) Evidence {
	evidence := Evidence{
		ScannerName: scannerName,
		LineText:    line,
		Content:     line,
		Finding: scanner.Finding{
			Secret: secret,
			Match:  match,
			RuleID: ruleID,
		},
		Span: OccurrenceSpan{MatchStart: -1, MatchEnd: -1, SecretStart: -1, SecretEnd: -1},
	}
	if match != "" && strings.Count(line, match) == 1 {
		matchStart := strings.Index(line, match)
		evidence.Span.MatchStart = matchStart
		evidence.Span.MatchEnd = matchStart + len(match)
		if relativeSecret := strings.Index(match, secret); relativeSecret >= 0 {
			evidence.Span.SecretStart = matchStart + relativeSecret
			evidence.Span.SecretEnd = evidence.Span.SecretStart + len(secret)
		}
	}

	return evidence
}

func TestJavaScriptClassifierPositiveContexts(t *testing.T) {
	tests := []struct {
		name   string
		match  string
		line   string
		secret string
	}{
		{name: "plain assignment", match: "t.default=void", line: ";t.default=void;", secret: "t.default=void"},
		{name: "void zero", match: "t.default=void 0", line: ";t.default=void 0,", secret: "t.default=void 0"},
		{name: "parenthesized assignment", match: "t.default=void", line: "foo(t.default=void)", secret: "t.default=void"},
		{name: "minified identifier and whitespace", match: "_$1.default = void 0", line: ";" + "_$1.default = void 0;", secret: "_$1.default = void 0"},
		{name: "captured right hand side", match: "t.default=void 0", line: ";t.default=void 0;", secret: "void 0"},
		{name: "code after closed string", match: "t.default=void", line: "\"foo\";t.default=void", secret: "t.default=void"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			decision, matched, err := (JavaScriptClassifier{}).Classify(javaScriptEvidence(tt.match, tt.line, tt.secret, "gitleaks", "generic-api-key"))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !matched || decision.ClassifierID != "javascript-minified-default-void" {
				t.Errorf("decision = %+v, matched = %v; want JavaScript match", decision, matched)
			}
			if strings.Contains(decision.Reason, tt.secret) {
				t.Error("reason exposes secret value")
			}
		})
	}
}

func TestJavaScriptClassifierNearMisses(t *testing.T) {
	tests := []struct {
		name        string
		match       string
		line        string
		secret      string
		scannerName string
		ruleID      string
	}{
		{name: "other scanner", match: "t.default=void", line: "t.default=void", secret: "t.default=void", scannerName: "detect-secrets", ruleID: "generic-api-key"},
		{name: "other rule", match: "t.default=void", line: "t.default=void", secret: "t.default=void", scannerName: "gitleaks", ruleID: "aws-access-token"},
		{name: "missing match", match: "", line: "t.default=void", secret: "t.default=void", scannerName: "gitleaks", ruleID: "generic-api-key"},
		{name: "arbitrary string", match: "t.default=void", line: "\"t.default=void\"", secret: "t.default=void", scannerName: "gitleaks", ruleID: "generic-api-key"},
		{name: "delimiter inside string", match: "t.default=void", line: "\"foo;t.default=void\"", secret: "t.default=void", scannerName: "gitleaks", ruleID: "generic-api-key"},
		{name: "line comment", match: "t.default=void", line: "//t.default=void", secret: "t.default=void", scannerName: "gitleaks", ruleID: "generic-api-key"},
		{name: "block comment", match: "t.default=void", line: "/*;t.default=void*/", secret: "t.default=void", scannerName: "gitleaks", ruleID: "generic-api-key"},
		{name: "regex-like prefix", match: "t.default=void", line: "/;t.default=void/", secret: "t.default=void", scannerName: "gitleaks", ruleID: "generic-api-key"},
		{name: "control-statement regex", match: "t.default=void", line: "if (x) /;t.default=void/", secret: "t.default=void", scannerName: "gitleaks", ruleID: "generic-api-key"},
		{name: "partial secret", match: "t.default=void", line: "t.default=void", secret: "t.default=voi", scannerName: "gitleaks", ruleID: "generic-api-key"},
		{name: "secret outside expression", match: "t.default=void", line: "t.default=void", secret: "other-void-value", scannerName: "gitleaks", ruleID: "generic-api-key"},
		{name: "expression absent from source line", match: "t.default=void", line: "different-source", secret: "t.default=void", scannerName: "gitleaks", ruleID: "generic-api-key"},
		{name: "identifier prefix", match: "xt.default=void", line: "xt.default=void", secret: "t.default=void", scannerName: "gitleaks", ruleID: "generic-api-key"},
		{name: "chained property", match: "foo.t.default=void", line: "foo.t.default=void", secret: "t.default=void", scannerName: "gitleaks", ruleID: "generic-api-key"},
		{name: "identifier suffix", match: "t.default=voided", line: "t.default=voided", secret: "t.default=void", scannerName: "gitleaks", ruleID: "generic-api-key"},
		{name: "property suffix", match: "t.default=void.foo", line: "t.default=void.foo", secret: "t.default=void", scannerName: "gitleaks", ruleID: "generic-api-key"},
		{name: "invalid zero suffix", match: "t.default=void 00", line: "t.default=void 00", secret: "void", scannerName: "gitleaks", ruleID: "generic-api-key"},
		{name: "zero identifier suffix", match: "t.default=void 0foo", line: "t.default=void 0foo", secret: "void", scannerName: "gitleaks", ruleID: "generic-api-key"},
		{name: "wrong case", match: "t.default=Void", line: "t.default=Void", secret: "t.default=Void", scannerName: "gitleaks", ruleID: "generic-api-key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			decision, matched, err := (JavaScriptClassifier{}).Classify(javaScriptEvidence(tt.match, tt.line, tt.secret, tt.scannerName, tt.ruleID))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if matched {
				t.Errorf("unexpected match with decision %+v", decision)
			}
		})
	}
}

func TestJavaScriptCodePrefix(t *testing.T) {
	tests := []struct {
		prefix string
		want   bool
	}{
		{prefix: "", want: true},
		{prefix: ";", want: true},
		{prefix: "\"foo\";", want: true},
		{prefix: "\"foo;", want: false},
		{prefix: "// comment\n;", want: true},
		{prefix: "// comment", want: false},
		{prefix: "/* comment */;", want: true},
		{prefix: "/* comment", want: false},
		{prefix: "/regex/;", want: true},
		{prefix: "/regex", want: false},
		{prefix: "value / other;", want: true},
		{prefix: "foo() / other;", want: true},
		{prefix: "if (x) /regex/;", want: true},
		{prefix: "if (x) /regex", want: false},
		{prefix: "if (foo()) /regex/;", want: true},
		{prefix: ") /regex", want: false},
		{prefix: "`template", want: false},
		{prefix: "`template`;", want: true},
		{prefix: "return /regex/;", want: true},
		{prefix: "return /regex", want: false},
	}
	for _, tt := range tests {
		if got := javaScriptCodePrefix(tt.prefix); got != tt.want {
			t.Errorf("javaScriptCodePrefix(%q) = %v, want %v", tt.prefix, got, tt.want)
		}
	}
}
