package triage

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/dkadev/sstk/pkg/scanner"
)

func TestEngineEvaluateMultilineJavaScriptContexts(t *testing.T) {
	match := "t.default=void"
	tests := []struct {
		name    string
		content string
		line    int
		want    bool
	}{
		{name: "multiline block comment", content: "/*\n;" + match + "\n*/", line: 2, want: false},
		{name: "multiline template", content: "`\n;" + match + "\n`", line: 2, want: false},
		{name: "closed multiline comment", content: "/*\n*/\n;" + match, line: 3, want: true},
		{name: "else regex", content: "if(x){}else /;" + match + "/.test(x);", line: 1, want: false},
		{name: "do regex", content: "do /;" + match + "/.test(x); while(x);", line: 1, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "context.js")
			writeTriageFile(t, path, tt.content)
			line := strings.Split(tt.content, "\n")[tt.line-1]
			start := strings.Index(line, match)
			if start < 0 {
				t.Fatal("test fixture missing match")
			}
			engine := NewEngine(dir, []Classifier{JavaScriptClassifier{}})
			evaluation := engine.Evaluate("gitleaks", scanner.Finding{
				File: path, Line: tt.line, Secret: match, Match: match, RuleID: "generic-api-key",
				StartColumn: start + 1, EndColumn: start + len(match),
			})
			if evaluation.Warning {
				t.Fatalf("unexpected warning: %+v", evaluation)
			}
			matched := len(evaluation.Decisions) != 0
			if matched != tt.want {
				t.Errorf("matched = %v, want %v", matched, tt.want)
			}
		})
	}
}
