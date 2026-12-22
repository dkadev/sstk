package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dkadev/sstk/pkg/aggregator"
	"github.com/dkadev/sstk/pkg/scanner"
)

func TestAggregateScanResultsPropagatesRepairInBothModes(t *testing.T) {
	for _, mode := range []string{aggregator.DedupByValue, aggregator.DedupByLocation} {
		for _, test := range []struct {
			header  string
			triaged bool
		}{
			{header: "Etag", triaged: true},
			{header: "Via", triaged: false},
		} {
			t.Run(mode+"/"+test.header, func(t *testing.T) {
				dir := t.TempDir()
				path := filepath.Join(dir, "repair.txt")
				secret := "0123456789abcdef0123456789abcdef"
				line := test.header + ": \"" + secret + "\""
				if err := os.WriteFile(path, []byte("wrong line\n"+line+"\n"), 0o644); err != nil {
					t.Fatalf("failed to write fixture: %v", err)
				}
				results := []*scanner.ScanResult{
					{ScannerName: "detect-secrets", Findings: []scanner.Finding{{File: path, Line: 1, Secret: secret, SecretHash: "shared-repair", RuleID: "Hex High Entropy String"}}},
				}
				aggregated, err := aggregateScanResults(results, dir, mode)
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				result := aggregated.Main
				if test.triaged {
					result = aggregated.Triaged
				}
				if len(result.Findings) != 1 || result.Findings[0].Line != 2 {
					t.Fatalf("findings = %+v, want one finding on repaired line 2", result.Findings)
				}
				finding := result.Findings[0]
				start := strings.Index(line, secret)
				if finding.StartColumn != start+1 || finding.EndColumn != start+len(secret) {
					t.Errorf("columns = %d-%d, want %d-%d", finding.StartColumn, finding.EndColumn, start+1, start+len(secret))
				}
				if mode == aggregator.DedupByValue && (len(finding.Occurrences) != 1 || finding.Occurrences[0].Line != 2) {
					t.Errorf("Occurrences = %+v, want repaired line 2", finding.Occurrences)
				}
				if results[0].Findings[0].Line != 1 {
					t.Error("original scanner location was mutated")
				}
			})
		}
	}
}
